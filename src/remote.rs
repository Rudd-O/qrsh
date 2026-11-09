//! remote.rs — the remote role (this spec section 4.4).
//!
//! The run is a typestate chain — `Start → Parsed → Handshake →
//! Spawn → Session` — one state per phase, each a struct holding exactly the
//! members its successors need; each state's `step` does the phase's
//! work and produces the next state (or the `Outcome` the phase
//! settles on); the terminal state's `step` settles the run (the
//! shared `Drive` machinery lives in main.rs; the boot work's child
//! branch diverges — every tail ends in `_exit`).
//!
//! One poll loop, four uniform wake sources
//! (`[channel(0), child_stdout_r, child_stderr_r, chld_rd]`), branch
//! order child stdout → child stderr → death → channel (section 4.4.6,
//! the §2.3 D3 wake order).  The child's boot is the section 4.4.3
//! spawn: one fork, child-first, parent-only-confirmed through
//! the err lane (its `CLOEXEC` write end makes a clean `exec` end with
//! `EOF` on the read end; a failure leaves one classified byte).  The
//! parent is the sole writer of the confirmation for the whole role.
//!
//! Refusals before spawn (section 4.4.2): the command handshake's
//! one refusal class (wire spec §3.3) — a command block length over the
//! 4 MiB cap, an EOF before the command block or the promised bytes
//! completes (including `N = 0`), a block without its terminating
//! NUL — ⇒ the
//! lengthless `ExecNAK` frame on the channel,
//! one line to the caller's stderr, `exit(125)`, no spawn report,
//! ever; the master side reads that NAK (or, at the same point,
//! just channel EOF) and settles the same 125 — one user-visible
//! outcome.  The stderr line lands on the caller's terminal, outside
//! the frame lane (no-trace-clean, section 1.3 goal 4).  The command
//! itself is raw bytes end to
//! end: no UTF-8 check, no re-encoding — the kernel's `MAX_ARG_STRLEN`
//! at `execve()` time is the only per-argument limit (wire spec §3.3: kernel
//! judges).

use std::ffi::{OsStr, OsString};
use std::os::unix::io::RawFd;

use crate::frame::{
    self, ControlFrame, ExecAck, ExecNAK, ExecRequest, FrameAcc, Ready, MAX_MUX_READ,
};
use crate::log;
use crate::procx::{self, WaitStatus};
use crate::protocol::{End, Outcome, Protocol};
use crate::sigpipe;

/// The `-s` probe CLI face is a pinned contract (section 4.4.1):
/// `qrsh -s [-d]` — **no trailing tokens at all**: under
/// the session command rides the channel (the wire spec §3.3 handshake),
/// never the argv.  Anything else is a usage error: one line to
/// stderr, `exit 1` (the crash class — the remote's own terminal is
/// the caller's; it never reaches the call VM's journal under the
/// real service launch, so the line stays no-trace-clean, section
/// 1.3 goal 4).
pub fn parse_args(args: &[OsString]) -> Result<bool, &'static str> {
    match args.len() {
        1 => {
            if args[0].as_encoded_bytes() == b"-s" {
                Ok(false)
            } else {
                Err("Bad remote usage")
            }
        }
        2 => {
            if args[0].as_encoded_bytes() == b"-s" && args[1].as_encoded_bytes() == b"-d" {
                Ok(true)
            } else {
                Err("Bad remote usage")
            }
        }
        _ => Err("Bad remote usage"),
    }
}

/// The remote role (section 4.4), driven as a typestate chain —
///
/// ```text
/// Start ──▶ Parsed ──▶ Handshake ──▶ Spawn ──▶ Session (terminal)
///  the face   the start line            the session
///  the wire spec §3.3 handshake           the child boot
/// ```
///
/// Parse the pinned `-s [-d]` face, take the command
/// off the channel in the wire spec §3.3 handshake (the "refuse" classes live
/// there), boot the child (section 4.4.3), send the one clean
/// confirmation, then run the single loop (section 4.4.6).
/// Each state does its phase's work and produces the next state —
/// a struct holding exactly the members that phase's successors
/// need — or the `Outcome` the phase settles on; the terminal
/// state's `step` settles the run.  The boot work's child
/// branch diverges (every tail ends in `_exit`), so the hand-off it
/// can produce is the parent's only.  Every terminal status is
/// converted exactly once, at the single status point (section 4.7).
pub fn remote_main(args: &[OsString]) -> Outcome {
    Start { args }.drive()
}

// --- the typestate chain (section 4.4, one state per phase) -----------

/// State 0 (initial): the role's own argv — nothing parsed yet, no
/// identity pinned.
struct Start<'a> {
    /// The pinned probe face `qrsh -s [-d]` — **no trailing tokens
    /// at all** (section 4.4.1) — minus the program name.
    args: &'a [OsString],
}

impl<'a> Protocol for Start<'a> {
    type Next = Parsed;

    fn step(self) -> Result<Parsed, Outcome> {
        // the runtime identity: comm reads `qrsh` (section 4.2 pin;
        // the kernel `comm` budget is not involved —
        // the name fits; argv can carry anything, but the pinned
        // display is the name, not argv)
        procx::prctl_set_name("qrsh");
        log::set_debug(false);
        let debug = match parse_args(self.args) {
            Ok(d) => d,
            Err(_) => {
                eprintln!("qrsh: remote: usage: qrsh -s [-d]");
                return Err(Outcome::Code(1));
            }
        };
        log::set_debug(debug);

        Ok(Parsed {
            debug,
            argv: super::quoted_ellipsized(self.args),
        })
    }
}

/// State 1: the parsed face.  Work: the unconditional start line
/// (section 4.4.1 — placed before the command decode so a refused
/// handshake still shows it in the journal).
struct Parsed {
    /// `-d` — this run's debug switch.
    debug: bool,
    /// The pinned argv's display form — the one member the start
    /// line quotes.
    argv: String,
}

impl Protocol for Parsed {
    type Next = Handshake;

    fn step(self) -> Result<Handshake, Outcome> {
        // the remote's first line, the moment its logger opens — before
        // the command handshake, unconditional (section 4.8: the default-path
        // line set is pinned; the placement precedes the command decode,
        // so a refusal of the handshake still shows it in the journal)
        log::remote_info(&format!("Started with arguments: {}", self.argv));

        Ok(Handshake { debug: self.debug })
    }
}

/// State 2: the wire spec §3.3 command handshake (section 4.4.2) — the command
/// received off the channel, start to final ack: the `Ready` frame
/// write, the `ExecRequest` frame read, the exec reply — a lengthless
/// `ExecAck` (accepted) or `ExecNAK` (refused).  The handshake runs
/// BEFORE the death pipe exists and before the child is born; the
/// channel is plain stdio (`0` in, `1` out) — the same lane the
/// frames will use — so no channel member rides the state.
///
/// One refusal class (section 4.4.2, wire spec section 3.3): each refusal
/// answers the `ExecNAK` frame on the channel, one line to the
/// caller's stderr, and settles 125 through the caller — no
/// confirmation is ever sent.
struct Handshake {
    /// `-d` — this run's debug switch.
    debug: bool,
}

impl Protocol for Handshake {
    type Next = Spawn;

    fn step(self) -> Result<Spawn, Outcome> {
        // section 4.4.2 / wire spec section 3.3: the command handshake, start
        // to final ack — the only boot-phase conversation this role
        // speaks; it runs BEFORE the death pipe exists and before the
        // child is born (section 4.4.2): the `Ready` frame write (the
        // remote proves it is on the lane before any command byte
        // moves), the `ExecRequest` frame read, then the exec reply —
        // a lengthless `ExecAck` (accepted) or `ExecNAK` (refused).
        // The channel is plain stdio here (`0` in, `1` out) — the same
        // lane the frames will use; every handshake frame rides the
        // not-yet-session stream.

        // step a: the readiness frame — the remote proves liveness
        // before the master publishes the command frame; a failed
        // write settles the dead-channel class of the one refusal
        // (section 4.4.2): the master is gone.
        if let Err(e) = Ready.try_write(1) {
            refusal_report(&format!("Ready command frame could not be written: {e}"));
            return Err(Outcome::Code(125));
        }

        // step b: command read from the master, acked or NAKed here.
        // One refusal class (section 4.4.2, wire spec section 3.3):
        // a command block length over the 4 MiB cap, an EOF before the
        // promised bytes completes (including `N = 0`), a block without
        // its terminating NUL.  Each sends the lengthless `ExecNAK`
        // frame, one line to stderr (the caller's call), and exits 125
        // through the caller — no spawn report is ever sent.
        let cmd = match ExecRequest::try_read(0) {
            Err(e) => {
                refusal_report(&format!("master command rejected: {e}"));
                let _ = ExecNAK.try_write(1);
                return Err(Outcome::Code(125));
            }
            Ok(cmd) => {
                let _ = ExecAck.try_write(1);
                cmd.0
            }
        };

        if self.debug {
            log::remote_debug(&format!(
                "Received command: {}",
                super::quoted_ellipsized(&cmd)
            ));
        }

        Ok(Spawn { cmd })
    }
}

/// The refusal report (section 4.4.2): every member of the one
/// refusal class settles with the same two lines — one to the
/// caller's stderr, one unconditional error line to the journal.
fn refusal_report(line: &str) {
    eprintln!("qrsh: {line}");
    log::remote_error(line);
}

/// State 3: the child boot and the spawn confirmation (section
/// 4.4.3 / section 4.4.4 / section 4.4.5) — the received command,
/// booted: the death pipe wired before the fork, the fork itself,
/// the err-lane phase, and the spawn report — the lengthless
/// `SpawnConfirmation` on the spawn rows, the fault-coded
/// `SpawnFault` on the failure rows (section 4.5 invariant 2: the
/// parent is the sole writer of the confirmation for the whole
/// role).  The channel is plain stdio (`0` in, `1` out) — the same
/// lane the frames will use — so no channel member rides the state.
struct Spawn {
    /// The decoded command block — the `ExecRequest` payload the
    /// handshake received (wire spec section 3.3).
    cmd: Vec<OsString>,
}

impl Protocol for Spawn {
    type Next = Session;

    fn step(self) -> Result<Session, Outcome> {
        let nice = super::quoted_ellipsized(&self.cmd);

        // section 4.9: the death pipe is wired BEFORE the fork — a
        // child that dies at exec still wakes the loop
        let (chld_rd, chld_wr) = sigpipe::death_pipe();

        // the parent is the only confirmation writer (section 4.5
        // invariant 2): the spawn report leaves here, at the fork
        // decision — the lengthless SpawnConfirmation on the spawn
        // rows, the fault-coded SpawnFault on the failure rows (the
        // code rides the frame, the process exit is carried
        // separately: exit 0 on the exec rows — the frame carries
        // the code; every pre-fork boot failure — pipe, wiring,
        // fork — and the err-lane phase's corrupt-lane row exit 1).  The
        // pinned order: the frame leaves before the `Started` line
        // `finish` writes next.
        match boot_child(&self.cmd, chld_rd) {
            Boot::Spawned {
                pid,
                stdin_w,
                out_r,
                err_r,
            } => {
                if frame::SpawnConfirmation.try_write(1).is_err() {
                    // the confirmation lane is dead (masterside gone):
                    // the session cannot run
                    log::remote_error("the confirmation channel died before the session");
                    return Err(Outcome::Code(1));
                }
                log::remote_debug("Sent confirmation on channel 1: 0 (clean)");
                Ok(Session {
                    pid,
                    stdin_w,
                    out_r,
                    err_r,
                    chld_rd,
                    _chld_wr: chld_wr,
                    nice,
                })
            }
            Boot::Failed {
                code,
                msg,
                process_exit,
            } => {
                log::remote_error(&msg);
                frame::SpawnFault {
                    code,
                    msg: msg.into_bytes(),
                }
                .try_write(1)
                .ok();
                Err(Outcome::Code(process_exit))
            }
        }
    }
}

/// State 4 (terminal): the spawned child and its session pipes — the
/// section 2.4 fd inventory made concrete.  Work: the pinned-order
/// start line (the clean confirmation already left in the spawn
/// step, section 4.4.5) and the single loop (section 4.4.6) — every
/// remote terminal status settles here, at the single status point.
struct Session {
    /// The child's pid — the remote's only direct child.
    pid: libc::pid_t,
    /// The child's stdin — the keyboard sink (the P9 EPIPE-demotion
    /// target).
    stdin_w: RawFd,
    /// The child's stdout read end — session stream 0.
    out_r: RawFd,
    /// The child's stderr read end — session stream 1.
    err_r: RawFd,
    /// The death pipe's read end — the loop's uniform wake fd
    /// (section 4.9).
    chld_rd: RawFd,
    /// The death pipe's write end — held open until the run settles
    /// so its fd number is never reused under the `SIGCHLD` handler
    /// (which addresses it by number); dropped with the state the run
    /// settles.
    _chld_wr: RawFd,
    /// The command's display form — the one member the `Started`
    /// line quotes.
    nice: String,
}

impl Protocol for Session {
    /// The terminal state: no next state — the run settles with the
    /// session's `Outcome` (the single status point, section 4.7).
    type Next = End;

    fn step(self) -> Result<End, Outcome> {
        Err(self.finish())
    }
}

impl Session {
    /// The session run: the pinned-order start line (the clean
    /// confirmation already left in the spawn step, section
    /// 4.4.5), then the single loop (section 4.4.6).  Wake order =
    /// drain order: on the wake that ends the session the child's
    /// output is delivered first, and any keystroke of that wake is
    /// never framed (the same-wake invariant, section 2.3 D3).
    fn finish(self) -> Outcome {
        log::remote_info(&format!("Started {}", self.nice));

        let mut acc = FrameAcc::new();
        let mut scratch = vec![0u8; MAX_MUX_READ];
        let mut live = [true, true]; // stream 0 (child stdout), stream 1 (stderr)
        let mut stdin_open = true; // child stdin sink alive
                                   // the channel is the role's own stdio: stdin (0) is frame input,
                                   // stdout (1) frame + confirmation output — the two are separate
                                   // fds with separate roles, never one shared constant
        let ch_in = 0i32;
        let ch_out = 1i32;

        loop {
            // poll list order is the index ground: [0]=channel, [1]=child
            // stdout, [2]=child stderr, [3]=death pipe — the branch bits
            // below are that list, not the branch processing order
            let ready = procx::poll_wait(&[ch_in, self.out_r, self.err_r, self.chld_rd]);
            let mut channel_dead = false;

            // (1) child stdout, (2) child stderr — the drain order
            for (idx, stream, fd) in [(1usize, 0u16, self.out_r), (2usize, 1u16, self.err_r)] {
                if !live[stream as usize] || !ready.has(idx) {
                    continue;
                }
                match procx::read_some(fd, &mut scratch) {
                    Ok(0) => {
                        // EOF: close the fd, close-frame ONCE, out of poll
                        live[stream as usize] = false;
                        procx::close(fd);
                        if frame::send_frame(ch_out, stream, false, &[]).is_err() {
                            log::remote_error(&format!("can't close stream {stream} frame"));
                            channel_dead = true;
                            break;
                        }
                    }
                    Ok(n) => {
                        if frame::send_frame(ch_out, stream, true, &scratch[..n]).is_err() {
                            // P10: the channel write failed — per-wake
                            // guard, lose the rest of this wake only
                            log::remote_error("channel write failed");
                            channel_dead = true;
                            break;
                        }
                    }
                    Err(_) => {
                        log::remote_error("child output read failed");
                        channel_dead = true;
                        break;
                    }
                }
            }

            // (3) child death — the waitable end of the session; reaping
            // lives at the wake, once, here (P5 — the only reaping site
            // the remote end holds): abandon, don't drain; grand-children
            // are orphaned, never group-killed (section 4.6 no-`killpg`)
            if !channel_dead && ready.has(3) {
                let _ = procx::read_some(self.chld_rd, &mut [0u8; 64]);
                return match procx::waitpid_nb(self.pid) {
                    Some(WaitStatus::Exited(c)) => {
                        // the remote's one unconditional death line (section
                        // 4.8: the status only — there is no closing pair
                        // in the line set)
                        log::remote_info(&format!("child exited, status {c}"));
                        Outcome::Code(c)
                    }
                    Some(WaitStatus::Signaled(sig)) => {
                        // the same single line for a signal death, with
                        // the status in the -signum convention (section
                        // 4.8: `child exited, status -N`)
                        log::remote_info(&format!("child exited, status -{sig}"));
                        Outcome::Child(WaitStatus::Signaled(sig))
                    }
                    // the defensive disagreement arm: the death byte
                    // and the status must agree; a disagreement is a
                    // defensive 1 (re-recorded, unreachable)
                    None => Outcome::Code(1),
                };
            }

            // (4) channel input — last: any keystroke in the fatal wake is
            // never framed (the same-wake invariant)
            if !channel_dead && ready.has(0) {
                match procx::read_some(ch_in, &mut scratch) {
                    Ok(0) => {
                        // P6: channel EOF — the child's subtree is
                        // orphaned; no `killpg` (section 4.6)
                        log::remote_error("channel closed, child still alive");
                        return Outcome::Code(1);
                    }
                    Ok(n) => {
                        acc.extend(&scratch[..n]);
                        while let Some(f) = acc.pop() {
                            if !f.active {
                                // P7/P8: close frame — the child's stdin
                                // closes once; repeated closes are no-ops,
                                // never errors; a stream-1 close has
                                // nothing to close (the master no longer
                                // speaks stream 1)
                                if f.stream == 0 && stdin_open {
                                    procx::close(self.stdin_w);
                                    stdin_open = false;
                                    log::remote_debug("child stdin closed by peer");
                                }
                                continue;
                            }
                            if f.stream == 0 {
                                if stdin_open {
                                    // P9: keyboard → child stdin, under
                                    // the EPIPE demotion contract (close +
                                    // drop, continue — never fatal)
                                    if procx::write_all(self.stdin_w, f.body).is_err() {
                                        log::remote_debug("child stdin dead");
                                        procx::close(self.stdin_w);
                                        stdin_open = false;
                                    }
                                }
                                // a stream-0 frame with the sink dropped is
                                // discarded, never an error
                            }
                            // stream 1 and any other stream number:
                            // discarded silently, per P11 — signals are
                            // a master-local event and no stream-1 frame
                            // crosses the channel any more
                        }
                    }
                    Err(_) => {
                        // a channel read anomaly (EINTR is re-read inside
                        // `read_some`): log and re-wake — this branch is
                        // last, so the session-liveness flag has nothing
                        // left to guard; the real exits are the P5 death
                        // wake and the channel EOF above
                        log::remote_error("channel read failed");
                    }
                }
            }
        }
    }
}

enum Boot {
    /// `exec` succeeded: the child is the user command; the parent
    /// confirms clean (the clean SpawnConfirmation) and the session
    /// enters the loop.
    Spawned {
        pid: libc::pid_t,
        stdin_w: RawFd,
        out_r: RawFd,
        err_r: RawFd,
    },
    /// The err lane (or the spawn itself) classified the outcome;
    /// `code` and the message ride the confirmation, `process_exit`
    /// the remote process's own exit.
    Failed {
        code: u16,
        msg: String,
        process_exit: u8,
    },
}

/// section 4.4.3: one fork, child-first, parent-only-confirmed.
///
/// The err pipe is opened before the fork (invariant 1); its write
/// end is CLOEXEC, so *success is its EOF* — no close dance anywhere
/// in the child.  Its read end is non-blocking from birth: the err-lane
/// phase's death-wake branch must drain it without blocking (the signal-death
/// child writes nothing).
fn boot_child(cmd: &[OsString], chld_rd: RawFd) -> Boot {
    let nice = super::quoted_ellipsized(cmd);

    let (err_r, err_w) = match procx::pipe() {
        Ok(p) => p,
        Err(e) => {
            return Boot::Failed {
                code: 126,
                msg: format!("cannot spawn {nice}: {}", procx::strerror(e)),
                process_exit: 1,
            };
        }
    };
    let spawn_plumbed = procx::set_cloexec(err_w).is_ok() && procx::set_nonblock(err_r).is_ok();
    if !spawn_plumbed {
        return Boot::Failed {
            code: 126,
            msg: format!("cannot spawn {nice}: composing the child failed"),
            process_exit: 1,
        };
    }
    let (ks_r, ks_w) = match procx::pipe() {
        Ok(p) => p,
        Err(e) => {
            return Boot::Failed {
                code: 126,
                msg: format!("cannot spawn {nice}: {}", procx::strerror(e)),
                process_exit: 1,
            };
        }
    };
    let (co_r, co_w) = match procx::pipe() {
        Ok(p) => p,
        Err(e) => {
            return Boot::Failed {
                code: 126,
                msg: format!("cannot spawn {nice}: {}", procx::strerror(e)),
                process_exit: 1,
            };
        }
    };
    let (ce_r, ce_w) = match procx::pipe() {
        Ok(p) => p,
        Err(e) => {
            return Boot::Failed {
                code: 126,
                msg: format!("cannot spawn {nice}: {}", procx::strerror(e)),
                process_exit: 1,
            };
        }
    };

    match procx::fork() {
        Ok(procx::Spawn::InChild) => child_side(cmd, err_w, ks_r, co_w, ce_w),
        Ok(procx::Spawn::InParent(pid)) => {
            // close the child-side ends; the parent keeps the
            // write-end of the child's stdin and the read-ends of
            // the child's stdout/stderr.  The parent's copy of the
            // err lane's write end goes too: its closing (here in
            // the parent, at exec in the child) is precisely what
            // makes *EOF == exec succeeded* (invariant 1 of
            // section 4.5) — a parent-held write end would keep
            // the lane open and starve the err-lane phase of the only clean
            // outcome
            procx::close(ks_r);
            procx::close(co_w);
            procx::close(ce_w);
            procx::close(err_w);
            // D4 invariant 1: one defensive `waitpid(WNOHANG)` right
            // after spawn (the first of the reaping sites per end) —
            // an instant `exec` failure must not make anything wait
            // on a quiet pipe forever
            let _ = procx::waitpid_nb(pid);
            gate(nice, chld_rd, err_r, pid, ks_w, co_r, ce_r)
        }
        Err(e) => Boot::Failed {
            code: 126,
            msg: format!("cannot spawn {nice}: {}", procx::strerror(e)),
            process_exit: 1,
        },
    }
}

/// The fork child (section 4.4.3 child branch): own session, the
/// three pipes into `0/1/2`, the `close_fds=True` sweep, `execvp` —
/// and, on `exec` failure, the classified byte on the err lane.
/// This branch never returns to the loop: every tail ends in `_exit`.
fn child_side(cmd: &[OsString], err_w: RawFd, ks_r: RawFd, co_w: RawFd, ce_w: RawFd) -> ! {
    // an empty command list is the `ENOENT` class before any syscall
    // (it lands in the same 127 class as a missing binary)
    if cmd.is_empty() {
        child_abort(libc::ENOENT, err_w);
    }
    // section 4.5 invariant 4: own session and process group —
    // group-wide signals (the call VM's own console Ctrl-C) never
    // reach the child; signals are a master-local event and do not
    // cross the channel
    if let Err(e) = procx::setsid() {
        child_abort(e, err_w);
    }
    let wired = procx::dup2(ks_r, 0).is_ok()
        && procx::dup2(co_w, 1).is_ok()
        && procx::dup2(ce_w, 2).is_ok();
    if !wired {
        child_abort(libc::EIO, err_w);
    }
    // the session-pipe ends now living under 0/1/2 must survive the
    // `execve`: the CLOEXEC flag is cleared on the kept fds after
    // the dup2s
    // best effort: the flag fiddle cannot change the exec outcome the
    // err-lane phase is about to classify
    let _ = procx::clear_cloexec(0);
    let _ = procx::clear_cloexec(1);
    let _ = procx::clear_cloexec(2);
    // section 4.5 invariant 5: the user command inherits NO
    // session-parent fd — the sweep covers the displacement that the
    // dup2s made at 0/1 (the channel's own ends), both death-pipe
    // ends, the err lane's read end, and every other pipe end —
    // everything except `err_w` itself (its classified byte is the
    // failure report, invariant 3; its CLOEXEC is the success signal)
    procx::close_all_but_stdio(err_w);
    // the raw-byte pass-through (wire spec section 3.3): the
    // handshake's decoded bytes are the `execve` bytes — no re-
    // encoding, no check
    let argv: Vec<&OsStr> = cmd.iter().map(OsString::as_os_str).collect();
    match procx::execvp(&argv) {
        Ok(()) => unreachable!("execvp returns only on failure"),
        Err(e) => child_abort(e, err_w),
    }
}

/// One classified byte on the err lane, then `_exit` — the byte is
/// the whole report (section 4.5 invariant 3):
///   `1` = `{ENOENT, EACCES, ENOEXEC}` — the not-found/permission
///   class → 127; `2` = every other errno — the catch-all → 126.
/// The `_exit` code matches the confirmation the parent will send;
/// the parent ignores it either way.
fn child_abort(errno: i32, err_w: RawFd) -> ! {
    let byte: i32 = if matches!(errno, libc::ENOENT | libc::EACCES | libc::ENOEXEC) {
        1
    } else {
        2
    };
    let _ = procx::write_all(err_w, &[byte as u8]);
    procx::die(if byte == 1 { 127 } else { 126 });
}

/// The parent's err-lane phase (section 4.4.4): `poll([err_r, chld_rd])` — the
/// lane resolves by exactly one of three events, with no spinning and
/// no time-out (section 4.4.4: bounded by construction):
///
///   * `err_r` EOF (the `CLOEXEC` write end closed itself at the
///     successful `exec`) ⇒ clean: `Spawned`, the caller confirms `0`;
///   * `err_r` byte `1`/`2` ⇒ the child reported a classified `exec`
///     failure ⇒ confirmation 127/126, `process_exit = 0` (the
///     confirmation carries the code; the process exits 0);
///   * the death byte first (the child lost the race) ⇒ one
///     non-blocking drain of `err_r`: a byte present is the same
///     confirmation as above; an EOF means the `exec` had already
///     completed before the death, so `Spawned` (the session loop reaps
///     the child and reports its real status); any other
///     byte settles the 126 `child died before exec` with
///     `process_exit = 1` (the err-lane phase of section 4.4.4).
fn gate(
    nice: String,
    chld_rd: RawFd,
    err_r: RawFd,
    pid: libc::pid_t,
    stdin_w: RawFd,
    out_r: RawFd,
    session_err_r: RawFd,
) -> Boot {
    loop {
        let ready = procx::poll_wait(&[err_r, chld_rd]);
        if ready.has(0) {
            match read_gate(err_r) {
                GateRead::Eof => {
                    // the err lane is spent; the parent closes it —
                    // the child's session pipes come back with it
                    procx::close(err_r);
                    return Boot::Spawned {
                        pid,
                        stdin_w,
                        out_r,
                        err_r: session_err_r,
                    };
                }
                GateRead::Byte(1) => {
                    return Boot::Failed {
                        code: 127,
                        msg: format!("cannot execute {nice}: no such file or directory"),
                        process_exit: 0,
                    };
                }
                GateRead::Byte(2) => {
                    return Boot::Failed {
                        code: 126,
                        msg: format!("cannot execute {nice}: exec failed"),
                        process_exit: 0,
                    };
                }
                GateRead::Again | GateRead::Fault => continue,
                // a lane byte that is neither `1` nor `2`: corruption
                // class — the report is garbage, and the err-lane phase settles
                // it the way it settles a death without a byte
                GateRead::Byte(_) => {
                    return Boot::Failed {
                        code: 126,
                        msg: "child died before exec".to_owned(),
                        process_exit: 1,
                    };
                }
            }
        }
        if ready.has(1) {
            // drain the wake byte(s); the err lane's byte, if any,
            // must still be in the pipe — the child writes it before
            // its `_exit`, so it cannot be behind this wake
            let _ = procx::read_some(chld_rd, &mut [0u8; 64]);
            match read_gate(err_r) {
                GateRead::Byte(1) => {
                    return Boot::Failed {
                        code: 127,
                        msg: format!("cannot execute {nice}: no such file or directory"),
                        process_exit: 0,
                    };
                }
                GateRead::Byte(2) => {
                    return Boot::Failed {
                        code: 126,
                        msg: format!("cannot execute {nice}: exec failed"),
                        process_exit: 0,
                    };
                }
                GateRead::Eof => {
                    // the write end closed itself at a successful `exec`
                    // before the death arrived: a spawned child that
                    // later died; the session loop reaps it and the
                    // master gets the child's real status
                    procx::close(err_r);
                    return Boot::Spawned {
                        pid,
                        stdin_w,
                        out_r,
                        err_r: session_err_r,
                    };
                }
                GateRead::Byte(_) => {
                    return Boot::Failed {
                        code: 126,
                        msg: "child died before exec".to_owned(),
                        process_exit: 1,
                    };
                }
                GateRead::Again | GateRead::Fault => continue,
            }
        }
    }
}

enum GateRead {
    Byte(u8),
    Eof,
    Again,
    Fault,
}

/// One byte off the (non-blocking) err lane; `Again` is the
/// signal-death empty pipe; `Fault` a real read error (defensive
/// class — the err-lane phase re-polls, the death wake will settle it).
fn read_gate(err_r: RawFd) -> GateRead {
    let mut buf = [0u8; 1];
    match procx::read_some(err_r, &mut buf) {
        Ok(0) => GateRead::Eof,
        Ok(_) => GateRead::Byte(buf[0]),
        Err(libc::EAGAIN) => GateRead::Again,
        Err(_) => GateRead::Fault,
    }
}
