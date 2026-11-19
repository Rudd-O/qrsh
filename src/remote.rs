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
//! (`[channel(0), child_stdout_r, child_stderr_r, chld_rd]`), the
//! list reshaping per wake — the child's output sources enter it only
//! while the outbound slot is empty (source exclusion, wire spec section
//! 3.5.4), and the channel enters it as a POLLOUT entry while a frame
//! is in flight — branch order child stdout → child stderr → death →
//! channel (section 4.4.6, the §2.3 D3 wake order).  The child's boot is the section 4.4.3
//! spawn: one fork, child-first, parent-only-confirmed through
//! the stderr (its `CLOEXEC` write end makes a clean `exec` end with
//! `EOF` on the read end; a failure leaves one classified byte).  The
//! parent is the sole writer of the confirmation for the whole role.
//!
//! Refusals before spawn (section 4.4.2): the command handshake's
//! one refusal class (wire spec §3.3) — a command block length over
//! the 4 MiB cap, an EOF before the command block or the promised
//! bytes completes (including `N = 0`), a block without its
//! terminating NUL — ⇒ the `ExecNAK` frame on the channel, one line
//! to the caller's stderr, `exit(125)`, no spawn report, ever; the
//! master side reads that NAK (or, at the same point,
//! just channel EOF) and settles the same 125 — one user-visible
//! outcome.  The stderr line lands on the caller's terminal, outside
//! the channel (no-trace-clean, section 1.3 goal 4).  The command
//! itself is raw bytes end to
//! end: no UTF-8 check, no re-encoding — the kernel's `MAX_ARG_STRLEN`
//! at `execve()` time is the only per-argument limit (wire spec §3.3: kernel
//! judges).

use std::ffi::{OsStr, OsString};
use std::os::unix::io::RawFd;

use crate::frame::{self, ExecAck, ExecNAK, ExecRequest, Ready, TLVFrame};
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
/// Implements the remote side of qrsh.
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
                return Err(Outcome::Code(124));
            }
        };
        log::set_debug(debug);
        // the step bracket (section 4.8) — this step establishes the
        // debug flag, so its enter is the first line it can log; the
        // usage-failure exit (above) predates the flag and logs no
        // bracket
        log::remote_debug("step Start enter");

        log::remote_debug("step Start exit ok");
        Ok(Parsed {
            debug,
            argv: super::quoted_ellipsized(self.args),
        })
    }
}

/// State 1: the parsed face — the start line (section 4.4.1) is
/// next.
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
        log::remote_debug("step Parsed enter");
        // the remote's first line, the moment its logger opens — before
        // the command handshake, unconditional (section 4.8: the default-path
        // line set is pinned; the placement precedes the command decode,
        // so a refusal of the handshake still shows it in the journal)
        log::remote_info(&format!("Started with arguments: {}", self.argv));

        log::remote_debug("step Parsed exit ok");
        Ok(Handshake { debug: self.debug })
    }
}

/// State 2: the start line is out — the wire spec §3.3 command
/// handshake (section 4.4.2) is next; it runs before the death pipe
/// exists and before the child is born, on plain stdio (`0` in,
/// `1` out).  `Spawn` follows only the accepted handshake; the one
/// refusal class settles 125, no confirmation ever sent.
struct Handshake {
    /// `-d` — this run's debug switch.
    debug: bool,
}

impl Protocol for Handshake {
    type Next = Spawn;

    fn step(self) -> Result<Spawn, Outcome> {
        log::remote_debug("step Handshake enter");
        // section 4.4.2 / wire spec section 3.3: the command handshake, start
        // to final ack — the only boot-phase conversation this role
        // speaks; it runs BEFORE the death pipe exists and before the
        // child is born (section 4.4.2): the `Ready` frame write (the
        // remote proves it is on the channel before any command byte
        // moves), the `ExecRequest` frame read, then the exec reply —
        // an `ExecAck` (accepted) or `ExecNAK` (refused).  The
        // channel is plain stdio here (`0` in, `1` out) — the same
        // channel the frames will use; every handshake frame rides the
        // not-yet-session stream.

        // step a: the readiness frame — the remote proves liveness
        // before the master publishes the command frame; a failed
        // write settles the dead-channel class of the one refusal
        // (section 4.4.2): the master is gone.
        if let Err(e) = Ready.try_write(1) {
            refusal_report(&format!("Ready command frame could not be written: {e}"));
            log::remote_debug("step Handshake exit err");
            return Err(Outcome::Code(125));
        }

        // step b: command read from the master, acked or NAKed here.
        // One refusal class (section 4.4.2, wire spec section 3.3):
        // a command block length over the 4 MiB cap, an EOF before the
        // promised bytes completes (including `N = 0`), a block without
        // its terminating NUL.  Each sends the `ExecNAK` frame, one
        // line to stderr (the caller's call), and exits 125 through
        // the caller — no spawn report is ever sent.
        let cmd = match ExecRequest::try_read(0) {
            Err(e) => {
                refusal_report(&format!("master command rejected: {e}"));
                let _ = ExecNAK.try_write(1);
                log::remote_debug("step Handshake exit err");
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

        log::remote_debug("step Handshake exit ok");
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

/// State 3: the command was accepted — the child boot (section
/// 4.4.3) is next, still on plain stdio (`0` in, `1` out) with no
/// death pipe and no child yet; `Session` follows the spawn report
/// (sections 4.4.4 / 4.4.5).
struct Spawn {
    /// The decoded command block — the `ExecRequest` payload the
    /// handshake received (wire spec section 3.3).
    cmd: Vec<OsString>,
}

impl Protocol for Spawn {
    type Next = Session;

    fn step(self) -> Result<Session, Outcome> {
        log::remote_debug("step Spawn enter");
        let nice = super::quoted_ellipsized(&self.cmd);

        // section 4.9: the death pipe is wired BEFORE the fork — a
        // child that dies at exec still wakes the loop
        let (chld_rd, chld_wr) = sigpipe::death_pipe();

        // the parent is the only confirmation writer (section 4.5
        // invariant 2): the spawn report leaves here, at the fork
        // decision — the SpawnConfirmation on the spawn rows, the
        // fault-coded SpawnFault on the failure rows (the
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
                    log::remote_debug("step Spawn exit err");
                    return Err(Outcome::Code(124));
                }
                log::remote_debug("Sent confirmation on channel 1: 0 (clean)");
                log::remote_debug("step Spawn exit ok");
                Ok(Session {
                    pid,
                    child_stdin_w: stdin_w,
                    child_stdout_r: out_r,
                    child_stderr_r: err_r,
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
                log::remote_debug("step Spawn exit err");
                Err(Outcome::Code(process_exit))
            }
        }
    }
}

/// The keyboard sink's pending bytes (section 4.4.6): framed
/// keystrokes the child's stdin has not taken yet.  The sink is
/// `O_NONBLOCK` from spawn, so a full child-stdin pipe cannot block
/// the loop — the bytes wait here and leave on the `child_stdin_w`
/// POLLOUT wake (the flush branch).  `close` carries the peer's
/// `StdinClosed` (P7): the close is deferred until the pending bytes
/// are out, so the child sees every framed byte before the EOF.
/// `buf` is bounded (about two frames — see the session loop's list-build
/// comment); it is dropped on the child's death (the sink is dead —
/// P9) and by the channel-EOF settle (the frame discards, wire spec
/// section 3.5.4).  The loop never touches `buf` or `off` directly —
/// framing appends through `append`, flushing through `flush`.
struct KbdPending {
    /// The framed bytes, `off..` still owed to the sink.
    buf: Vec<u8>,
    /// The flush offset into `buf`.
    off: usize,
    /// The deferred `StdinClosed` (P7): close the sink when `off`
    /// reaches `buf.len()`.
    close: bool,
}

impl KbdPending {
    /// Append a `StdinData` payload (P13) behind the flush offset —
    /// the child's stdin takes the remainder first, then the
    /// appendage, on the same lane.
    fn append(&mut self, payload: &[u8]) {
        self.buf.extend_from_slice(payload);
    }

    /// Write the remainder to the sink in one `write_some` (the
    /// sink is `O_NONBLOCK`: a full pipe returns a short count,
    /// never blocks the loop).  `Ok(None)` — the remainder is out;
    /// `Ok(Some(self))` — a short write re-parks the remainder for
    /// the next POLLOUT wake; `Err(errno)` — the write failed (the
    /// P9 demotion is the caller's).
    fn flush(mut self, fd: RawFd) -> Result<Option<KbdPending>, i32> {
        let n = procx::write_some(fd, &self.buf[self.off..])?;
        self.off += n;
        if self.off < self.buf.len() {
            Ok(Some(self))
        } else {
            Ok(None)
        }
    }
}

/// State 4 (terminal): the child is booted and the clean spawn
/// report sent — the session (section 4.4.6); every remote terminal
/// status settles here, at the single status point.
struct Session {
    /// The child's pid — the remote's only direct child.
    pid: libc::pid_t,
    /// The child's stdin — the keyboard sink (the P9 EPIPE-demotion
    /// target).
    child_stdin_w: RawFd,
    /// The child's stdout read end — the `StdoutData` lane (the
    /// remote to master stream 0 successor).
    child_stdout_r: RawFd,
    /// The child's stderr read end — the `StderrData` lane (the
    /// remote to master stream 1 successor).
    child_stderr_r: RawFd,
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
    /// output is delivered first, any pending keystroke bytes are
    /// dropped (the child's stdin is a dead sink — P9), and any
    /// keystroke of that wake is never framed (the same-wake
    /// invariant, section 2.3 D3).
    fn finish(self) -> Outcome {
        // the terminal step's bracket (section 4.8): Session always
        // settles with the run's outcome, so its exit carries no
        // ok/err suffix — the status rides on the death line
        // (`child exited, status …`)
        log::remote_debug("step Session enter");
        log::remote_info(&format!("Started {}", self.nice));

        let mut parser = frame::SessionParser::remote();
        let mut sender = frame::FrameWriter::new();
        let mut source = frame::SourceReader::new();
        let mut stdout_open = true; // child stdout has not received a close
        let mut stderr_open = true; // child stderr has not received a close
        let mut stdin_open = true; // child stdin sink alive
                                   // the P5 status, remembered: the loop settles it on the first
                                   // listed wake after the death where the child's lanes hold
                                   // no data at the poll snapshot — every line the child wrote
                                   // is out (D3: wake order = drain order)
        let mut death: Option<Outcome> = None;
        // the channel is the role's own stdio: stdin (0) is frame input,
        // stdout (1) frame output — the two are separate fds with
        // separate roles, never one shared constant
        let stdin = 0i32;
        let stdout = 1i32;

        // the keyboard sink's pending bytes (section 4.4.6): the
        // child's stdin write end is `O_NONBLOCK` from spawn, so a
        // full child-stdin pipe cannot block the loop — the bytes
        // wait here and leave on the `child_stdin_w` POLLOUT wake.  `close`
        // carries the peer's `StdinClosed` (P7): the close is
        // deferred until the pending bytes are out, so the child
        // sees every framed byte before the EOF.  Bounded: while
        // `buf` is non-empty the channel entry asks for `POLLHUP`
        // only (the list build) — at most one frame more can
        // arrive (the peer's 0-or-1 sender plus the channel pipe's
        // own buffer), so the buffer holds about two frames at most.
        // Dropped on the child's death (a dead stdin is a dead sink
        // — P9) and by the channel-EOF settle (the frame discards,
        // wire spec section 3.5.4).
        let mut receiver: Option<KbdPending> = None;
        // the child-stdin-close report is owed (wire spec section
        // 3.5.2, code 26 remote to master): set by the HUP watch on
        // the child's stdin and by the P9 demotion, consumed at the
        // top of the wake while the outbound slot is empty — the
        // child's own EOF on its stdin read end, reported to the
        // master so the master can close its own stdin and stop
        // framing
        let mut child_stdin_report_pending = false;

        loop {
            log::remote_debug("Loop iteration");
            // the child-stdin-close report (code 26, remote to
            // master) prepares while the slot is empty — prepared
            // before the list build, so this wake's drain branches
            // are excluded by the filled slot (their `unreachable!`
            // prepare-on-a-filled-slot guards stay whole) and the
            // report's own advance slot [0] enters the list the same
            // wake
            if child_stdin_report_pending && death.is_none() && sender.empty() {
                child_stdin_report_pending = false;
                log::remote_debug("reporting child stdin close to master");
                sender = match sender {
                    frame::FrameWriter::Empty(e) => e.frame_stdin(frame::StdinClosed),
                    frame::FrameWriter::InFlight(_) => {
                        unreachable!("prepare on a filled slot — the source exclusion regressed")
                    }
                };
            }
            // the poll list reshapes per wake — source exclusion (wire spec
            // section 3.5.4): the child's output sources enter it only
            // while the outbound slot is empty (the 0-or-1 sender holds
            // one frame, so at most one source is read per wake; the
            // other ready source waits in its kernel pipe buffer), and
            // the channel out enters it as a POLLOUT entry while a
            // frame is in flight; the child's stdin enters it as a
            // POLLOUT entry while keyboard bytes are pending (the
            // flush) or, with nothing pending while the sink is
            // alive, as a POLLHUP entry (the close watch — every
            // reader of the child's stdin gone, section 4.4.6).  One
            // entry per fd per wait: the channel IN stays in the list
            // in every state, and the child's stdin keeps its one
            // entry with the event asked changing with the keyboard
            // state (POLLOUT the flush, POLLHUP the close watch),
            // never a second entry (the same fd twice is undefined
            // under `poll`, section 4.4.6).  The slots are ordered as
            // the branches below act on them.  Index ground:
            // [0]=channel out (POLLOUT, the in-flight advance),
            // [1]=child stdout, [2]=child stderr, [3]=death pipe,
            // [4]=child stdin (POLLOUT the flush / POLLHUP the close
            // watch), [5]=channel in — a `None` slot is one that left
            // the list on this wake; after `poll_wait`, each entry's
            // `ready` is the wake's branch bit at that index
            let mut list: [Option<procx::PollEntry>; 6] = [
                // We have a frame to send, so we will check if stdout
                // connected to the master can receive data.
                (!sender.empty()).then(|| {
                    log::remote_debug("Polling stdout");
                    procx::PollEntry::writable(stdout)
                }),
                // We don't have a frame to send to the master, but our state for
                // the child stdout was open last time we checked, so check if the
                // child has sent us data or closed its stdout fd.  We skip this
                // check if we have sent a StdoutClose frame back to the master in
                // the past, or the sender is currently busy, because we couldn't
                // safely read from self.child_stdout_r under such circumstances.
                (sender.empty() && stdout_open).then(|| {
                    log::remote_debug("Polling child stdout");
                    procx::PollEntry::readable(self.child_stdout_r)
                }),
                // We don't have a frame to send to the master, but child stderr
                // was open for business last time we checked, so check if the
                // child has sent us data or closed its stderr fd.  We skip this
                // check if we have sent a StderrClose frame back to the master in
                // the past, or the sender is currently busy, because we couldn't
                // safely read from self.child_stderr_r under such circumstances.
                (sender.empty() && stderr_open).then(|| {
                    log::remote_debug("Polling child stderr");
                    procx::PollEntry::readable(self.child_stderr_r)
                }),
                // Check if the child has died.
                Some(procx::PollEntry::readable(self.chld_rd)),
                // We have something to write to the child stdin, so we
                // will check if the child is accepting any input.
                receiver
                    .is_some()
                    .then(|| {
                        log::remote_debug("Polling child stdin");
                        procx::PollEntry::writable(self.child_stdin_w)
                    })
                    // With nothing pending we still watch the pipe:
                    // the POLLHUP wake is every reader of the child's
                    // stdin being gone — the child closed its own
                    // stdin while alive — and it reports the close to
                    // the master (code 26, remote to master, at most
                    // once per lane; the lane leaves the list with the
                    // sink, wire spec section 3.5.2).  The master
                    // closes its own stdin on the report and stops
                    // framing.  The report frame is prepared at the
                    // top of the next wake while the outbound slot is
                    // empty.
                    .or_else(|| {
                        stdin_open.then(|| {
                            log::remote_debug("Polling child stdin");
                            procx::PollEntry::hup_only(self.child_stdin_w)
                        })
                    }),
                // We must check if the server has sent us frames,
                // or has closed the pipe.  We only check if the server
                // has sent us frames when we don't have anything pending
                // to write to the child via stdin — if we have stuff
                // pending to write to the child, we only check whether
                // the server has hanged up on us.
                {
                    log::remote_debug("Polling stdin");
                    Some(if receiver.is_some() {
                        procx::PollEntry::hup_only(stdin)
                    } else {
                        procx::PollEntry::readable(stdin)
                    })
                },
            ];

            // pre-death: -1 — every exit path (child death, channel
            // EOF, protocol error) needs an event, and each is on the
            // list.  Post-death: 0 — the settle state may hold zero
            // ready events (the incident, section 4.6: a grand-child
            // holds the lanes open, the child is reaped, the channel is
            // idle — nothing ever wakes `-1`), so a quiet poll is the
            // settle signal; the wake-end check below acts on it
            procx::poll_wait(&mut list, if death.is_some() { 0 } else { -1 });
            log::remote_debug("Poll complete");
            let mut channel_dead = false;

            // the in-flight frame advances first — the top of the
            // wake, one `write_some` chunk (the channel is
            // poll-writable at the call; POLLOUT guarantees room for
            // at least one byte — the frame is pipe-bounded, so the
            // write may still wait for the peer's drain, and a dead
            // peer tears it with EPIPE)
            if list[0].is_some_and(|stdout_fd| stdout_fd.ready) {
                log::remote_debug("sending frame back to master");
                sender = if let frame::FrameWriter::InFlight(s) = sender {
                    match s.write_some(stdout) {
                        Ok(s) => s,
                        Err(_) => {
                            // P10: the channel write failed.  The pipe
                            // is single-writer and poll-driven, so the
                            // failure is an EPIPE: the master is
                            // already gone.  No line — the channel's
                            // settle reports the fate (the `channel
                            // closed, child still alive` line while
                            // the child lives); per-wake guard, lose
                            // the rest of this wake only
                            channel_dead = true;
                            frame::FrameWriter::Empty(frame::WriterEmpty)
                        }
                    }
                } else {
                    unreachable!(
                        "advance on an empty slot — the POLLOUT slot exists only while filled"
                    )
                }
            }

            // (1) child stdout, (2) child stderr — the drain order; at
            // most one source per wake (the 0-or-1 sender holds one
            // frame — a second source read of the same wake would
            // overwrite the slot, so the stderr lane is read only
            // when the stdout lane was not read on this wake)
            let out_ready = list[1].is_some_and(|stdout_fd| stdout_fd.ready);
            let err_ready = list[2].is_some_and(|stderr_fd| stderr_fd.ready);

            if out_ready {
                match source.read_stdout(self.child_stdout_r) {
                    Ok(frame::Either::Left(bytes)) => {
                        log::remote_debug("reading stdout of child");
                        sender = match sender {
                            frame::FrameWriter::Empty(e) => e.frame_stdout(bytes),
                            frame::FrameWriter::InFlight(_) => {
                                unreachable!("prepare on a filled slot — the source exclusion regressed")
                            }
                        };
                    }
                    Ok(frame::Either::Right(close)) => {
                        // EOF: close the fd, close-frame ONCE, the lane
                        // leaves the poll list
                        log::remote_debug("master closed stdout, closing stdout of child");
                        stdout_open = false;
                        procx::close(self.child_stdout_r);
                        sender = match sender {
                            frame::FrameWriter::Empty(e) => e.frame_stdout(close),
                            frame::FrameWriter::InFlight(_) => {
                                unreachable!("prepare on a filled slot — the source exclusion regressed")
                            }
                        };
                    }
                    Err(e) => {
                        log::remote_error(&format!(
                            "child output read failed: {}",
                            procx::strerror(e)
                        ));
                        channel_dead = true;
                    }
                }
            }

            if !out_ready && err_ready {
                match source.read_stderr(self.child_stderr_r) {
                    Ok(frame::Either::Left(bytes)) => {
                        log::remote_debug("reading stderr of child");
                        sender = match sender {
                            frame::FrameWriter::Empty(e) => e.frame_stderr(bytes),
                            frame::FrameWriter::InFlight(_) => {
                                unreachable!("prepare on a filled slot — the source exclusion regressed")
                            }
                        };
                    }
                    Ok(frame::Either::Right(close)) => {
                        // EOF: close the fd, close-frame ONCE, the lane
                        // leaves the poll list
                        log::remote_debug("master closed stderr, closing stderr of child");
                        stderr_open = false;
                        procx::close(self.child_stderr_r);
                        sender = match sender {
                            frame::FrameWriter::Empty(e) => e.frame_stderr(close),
                            frame::FrameWriter::InFlight(_) => {
                                unreachable!("prepare on a filled slot — the source exclusion regressed")
                            }
                        };
                    }
                    Err(e) => {
                        log::remote_error(&format!(
                            "child output read failed: {}",
                            procx::strerror(e)
                        ));
                        channel_dead = true;
                    }
                }
            }

            // (3) child death — the waitable end of the session; reaping
            // lives at the wake, once, here (P5 — the only reaping site
            // the remote end holds): remember, don't drain — the
            // child's output lines finish first (D3); grand-children
            // are orphaned, never group-killed (section 4.6 no-`killpg`)
            if !channel_dead && list[3].is_some_and(|e| e.ready) {
                let _ = procx::read_some(self.chld_rd, &mut [0u8; 64]);
                let remembered = match procx::waitpid_nb(self.pid) {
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
                    // defensive 124 (re-recorded, unreachable)
                    None => Outcome::Code(124),
                };
                // the pending keyboard bytes die with the child (the
                // child's stdin is a dead sink — P9); a deferred close
                // (P7) is honored with the drop
                if let Some(k) = receiver.take() {
                    if k.close {
                        procx::close(self.child_stdin_w);
                        stdin_open = false;
                        log::remote_debug("child stdin closed by peer");
                    }
                }
                death = Some(remembered);
            }

            // (3b) keyboard flush — the pending bytes leave the child's
            // stdin on its POLLOUT wake (section 4.4.6): one
            // `write_some` of the remainder — the sink is
            // `O_NONBLOCK`, so the write returns a short count instead
            // of blocking on a full pipe, and the remainder re-parks
            // for the next POLLOUT wake (the flush keeps writing
            // until the remainder is out or the pipe stops accepting);
            // the deferred close (P7) leaves only after the bytes; an
            // `EPIPE` is the P9 demotion (close + drop, continue —
            // never fatal)
            if !channel_dead
                && death.is_none()
                && receiver.is_some()
                && list[4].is_some_and(|e| e.ready)
            {
                // the branch condition holds `kbd` on this wake: the only taker
                // before this branch is the death branch, and it sets
                // `death`, which the condition requires be none
                let k = receiver.take().expect("the flush condition holds the pending");
                let close = k.close;
                log::remote_debug("attempting write to child stdin");
                match k.flush(self.child_stdin_w) {
                    Ok(Some(k)) => {
                        // a short write: the pipe stopped accepting —
                        // re-park the remainder for the next POLLOUT
                        // wake
                        receiver = Some(k);
                    }
                    Ok(None) => {
                        // the remainder is out; the deferred close (P7)
                        // leaves only after the bytes
                        if close {
                            procx::close(self.child_stdin_w);
                            stdin_open = false;
                            log::remote_debug("child stdin closed by peer");
                        }
                    }
                    Err(_) => {
                        // P9: the child's stdin died (the child — or
                        // every reader of it — is gone): the sink is
                        // demoted, the pending drops with it; with
                        // the death not remembered the child closed
                        // its own stdin while alive — report it (the
                        // master closes its own stdin on the 26)
                        log::remote_debug("child stdin dead");
                        procx::close(self.child_stdin_w);
                        stdin_open = false;
                        child_stdin_report_pending = true;
                    }
                }
            }

            // (3c) child-stdin close watch — the HUP-only wake on the
            // child's stdin with nothing pending: every reader of the
            // child's stdin is gone while the child lives (the child
            // closed its own stdin read end — `exec 0<&-`): close the
            // sink, owe the report (prepared at the top of the next
            // wake, wire spec section 3.5.2).  The entry's own event
            // disambiguates it from the flush state: the writable
            // entry (pending bytes) is the (3b) flush's, and a
            // writable entry that wakes on the HUP resolves there as
            // the P9 demotion instead.  The death branch runs first
            // on the same wake: a close coinciding with the child's
            // exit is the death's own (the P5 status wins, the
            // report is owed to no one)
            if !channel_dead
                && death.is_none()
                && stdin_open
                && list[4].is_some_and(|e| {
                    e.ready && matches!(e.event, procx::Event::HupOnly)
                })
            {
                log::remote_debug("child closed its stdin");
                procx::close(self.child_stdin_w);
                stdin_open = false;
                child_stdin_report_pending = true;
            }

            // (4) channel input — last.  Read even while a frame is
            // in flight: the read lands in the keyboard buffer (or
            // is discarded with the child), never in the slot, so it
            // cannot disturb the in-flight frame; withholding it
            // while the slot is filled is the bidirectional-fill
            // circular wait (the frame finishes only when the proxy
            // receives from the channel, the proxy's pending send
            // only when this read drains the ring).  The in-flight
            // frame gets its advance first, at the top of the wake;
            // on the wake that ends the session the unfinished frame
            // is dropped with the settle — at most one frame, and
            // only in the state that would otherwise hang.  The
            // ready bit is the entry's state-dependent ask (the list
            // build): readable while the keyboard is empty, HUP only
            // while bytes are pending — a live channel with data
            // does not wake the HUP-only entry (consuming it while
            // the pending buffer is full would grow that buffer
            // unbounded; a live channel with data is
            // indistinguishable from HUP at the `poll` level), while
            // the HUP wake still reads the channel — the peer's read
            // ends are gone, the remaining drain is bounded by the
            // pipe's own contents, and the EOF must be observed
            // (never reading would hang the session).  A keystroke is
            // written only while the child lives — on the death wake
            // and after, an inbound frame is consumed but never
            // framed (the child's stdin is a dead sink; the
            // same-wake invariant).  The sink close reports (codes
            // 27/28, master to remote — the master's local sinks
            // died) close the child's matching output read end, with
            // no death check (wire spec section 3.5.2)
            if !channel_dead && list[5].is_some_and(|e| e.ready) {
                log::remote_debug("Attempting read from stdin");
                match parser.step(stdin) {
                    Ok(Some(frame::SessionFrame::StdinData(payload))) => {
                        log::remote_debug("StdinData frame obtained");

                        // P9: keyboard → the child's stdin, via the
                        // pending buffer and its POLLOUT flush (the
                        // write never blocks the loop); a frame with
                        // the sink dropped, or the child already
                        // dead, is discarded, never an error
                        if death.is_none() && stdin_open {
                            if let Some(p) = receiver.as_mut() {
                                p.append(&payload);
                            } else {
                                receiver = Some(KbdPending {
                                    buf: payload,
                                    off: 0,
                                    close: false,
                                });
                            }
                        }
                    }
                    Ok(Some(frame::SessionFrame::StdinClosed)) => {
                        log::remote_debug("Remote stdin closed");
                        // P7: close frame — the child's stdin closes
                        // once; the parser's lane monotonicity makes a
                        // repeat impossible.  With bytes pending the
                        // close is DEFERRED (the child sees the
                        // pending bytes first, then the EOF) — the
                        // flush branch honors it
                        if death.is_none() && stdin_open {
                            if let Some(p) = receiver.as_mut() {
                                p.close = true;
                            } else {
                                procx::close(self.child_stdin_w);
                                stdin_open = false;
                                log::remote_debug("child stdin closed by peer");
                            }
                        }
                    }
                    Ok(Some(frame::SessionFrame::StdoutClosed)) => {
                        // code 27, master to remote: the master's
                        // local stdout died (its sink's flush EPIPEd)
                        // — close the child's stdout read end: the
                        // child's next write EPIPEs (local pipe
                        // semantics, the master's reader being gone).
                        // The lane leaves the list with the close;
                        // the master already knows (it sent the
                        // report), so no close frame back.  Applied
                        // while the lane is open, no death check: a
                        // grand-child holding the pipe past the
                        // child's death EPIPEs at its next write too
                        if stdout_open {
                            log::remote_debug("master sink 0 dead, closing stdout of child");
                            procx::close(self.child_stdout_r);
                            stdout_open = false;
                        }
                    }
                    Ok(Some(frame::SessionFrame::StderrClosed)) => {
                        // code 28, master to remote: the master's
                        // saved stderr died — the same close for the
                        // child's stderr read end
                        if stderr_open {
                            log::remote_debug("master sink 1 dead, closing stderr of child");
                            procx::close(self.child_stderr_r);
                            stderr_open = false;
                        }
                    }
                    Ok(Some(_)) => {
                        unreachable!("the parser selects only the set's codes")
                    }
                    Ok(None) => {
                        log::remote_debug("Stdin frame in flight");
                        // the frame is in flight: resume on the next
                        // wake
                    }
                    Err(frame::FrameReadError::IncompleteHeaderRead { .. })
                    | Err(frame::FrameReadError::IncompletePayloadRead { .. }) => {
                        // channel EOF settles the session: on the
                        // remembered status if the child has died (the
                        // peer is simply done), on P6's defensive 124
                        // while the child lives (the child's subtree is
                        // orphaned; no `killpg`, section 4.6)
                        if death.is_none() {
                            log::remote_error("channel closed, child still alive");
                        }
                        log::remote_debug("step Session exit");
                        return match death {
                            Some(o) => o,
                            None => Outcome::Code(124),
                        };
                    }
                    Err(frame::FrameReadError::Eio(e)) => {
                        // a channel read anomaly (EINTR is re-read
                        // inside `read_some`): log and re-wake — this
                        // branch is last, so there is no flag to set
                        log::remote_error(&format!("channel read failed: {e}"));
                    }
                    Err(e) => {
                        // a lane protocol error (an out-of-set code, a
                        // length violation): while the child lives the
                        // defensive default settles (124, Exit
                        // codes.md); after the death the remembered
                        // status wins — the legacy wire discarded such
                        // frames and settled the child's status
                        log::remote_error(&format!("channel protocol error: {e}"));
                        log::remote_debug("step Session exit");
                        return match death {
                            Some(o) => o,
                            None => Outcome::Code(124),
                        };
                    }
                }
            }

            // the remembered death settles on the first listed wake
            // where neither child lane holds data at the poll
            // snapshot — the settle demands the evidence: an open
            // lane must have been in the list (Some) and not ready.
            // A `None` entry for an open lane is an unlisted wake (the
            // sender slot was filled at the list build, the drain did not
            // run): the lane was not polled, so it holds no evidence
            // and the re-test waits for the next wake.  On a true
            // listed wake a lane that was not ready held an empty
            // buffer at the snapshot, and the child is reaped —
            // every line it wrote is out (or lost by a P10 write
            // failure), and the in-flight frame is out (a slot that
            // stays empty on an unlisted wake is one the drain never
            // filled).  A lane held open by a grand-child (the
            // incident, section 4.6) never EOFs: settling here is
            // what ends the session — the orphan EPIPEs at its next
            // write
            if let Some(o) = death {
                let out_ok = !stdout_open || matches!(list[1], Some(e) if !e.ready);
                let err_ok = !stderr_open || matches!(list[2], Some(e) if !e.ready);
                if sender.empty() && out_ok && err_ok {
                    log::remote_debug("step Session exit");
                    return o;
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
                code: 125,
                msg: format!("cannot spawn {nice}: {}", procx::strerror(e)),
                process_exit: 124,
            };
        }
    };
    let spawn_plumbed = procx::set_cloexec(err_w).is_ok() && procx::set_nonblock(err_r).is_ok();
    if !spawn_plumbed {
        return Boot::Failed {
            code: 125,
            msg: format!("cannot spawn {nice}: composing the child failed"),
            process_exit: 124,
        };
    }
    let (ks_r, ks_w) = match procx::pipe() {
        Ok(p) => p,
        Err(e) => {
            return Boot::Failed {
                code: 125,
                msg: format!("cannot spawn {nice}: {}", procx::strerror(e)),
                process_exit: 124,
            };
        }
    };
    // the keyboard pipe's WRITE end is `O_NONBLOCK` from birth
    // (section 4.4.6): the session's keyboard flush must never block
    // the loop on a child that does not read stdin — the child holds
    // the read end (its own `0`), which stays blocking
    if procx::set_nonblock(ks_w).is_err() {
        return Boot::Failed {
            code: 125,
            msg: format!("cannot spawn {nice}: composing the child failed"),
            process_exit: 124,
        };
    }
    let (co_r, co_w) = match procx::pipe() {
        Ok(p) => p,
        Err(e) => {
            return Boot::Failed {
                code: 125,
                msg: format!("cannot spawn {nice}: {}", procx::strerror(e)),
                process_exit: 124,
            };
        }
    };
    let (ce_r, ce_w) = match procx::pipe() {
        Ok(p) => p,
        Err(e) => {
            return Boot::Failed {
                code: 125,
                msg: format!("cannot spawn {nice}: {}", procx::strerror(e)),
                process_exit: 124,
            };
        }
    };

    match procx::fork() {
        Ok(procx::Spawn::InChild) => child_exec(cmd, err_w, ks_r, co_w, ce_w),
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
            settle_boot(nice, chld_rd, err_r, pid, ks_w, co_r, ce_r)
        }
        Err(e) => Boot::Failed {
            code: 125,
            msg: format!("cannot spawn {nice}: {}", procx::strerror(e)),
            process_exit: 124,
        },
    }
}

/// The child's half of the spawn (section 4.4.3): make the user
/// command run — `setsid`, the session pipes onto `0/1/2`, the
/// inherited-fd sweep, `execvp` — or report on the err lane why it
/// cannot.  The branch never returns: every tail ends in `_exit`.
fn child_exec(cmd: &[OsString], err_w: RawFd, ks_r: RawFd, co_w: RawFd, ce_w: RawFd) -> ! {
    // an empty command list is the `ENOENT` class before any syscall
    // (it lands in the same 127 class as a missing binary)
    if cmd.is_empty() {
        report_exec_failure(libc::ENOENT, err_w);
    }
    // section 4.5 invariant 4: own session and process group —
    // group-wide signals (the call VM's own console Ctrl-C) never
    // reach the child; signals are a master-local event and do not
    // cross the channel
    if let Err(e) = procx::setsid() {
        report_exec_failure(e, err_w);
    }
    let wired = procx::dup2(ks_r, 0).is_ok()
        && procx::dup2(co_w, 1).is_ok()
        && procx::dup2(ce_w, 2).is_ok();
    if !wired {
        report_exec_failure(libc::EIO, err_w);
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
    // section 4.5 invariant 6: the remote's own `SIGPIPE` ignore
    // (its per-sink demotion policy, section 4.1) is inherited across
    // the fork, and an ignored disposition survives the `execve` —
    // reset it to the default, so the user command's own write into a
    // gone reader (wire spec section 3.5.2, codes 27/28) ends it with
    // the signal, as a local pipeline ends its writer
    procx::sigpipe_default();
    // the raw-byte pass-through (wire spec section 3.3): the
    // handshake's decoded bytes are the `execve` bytes — no re-
    // encoding, no check
    let argv: Vec<&OsStr> = cmd.iter().map(OsString::as_os_str).collect();
    match procx::execvp(&argv) {
        Ok(()) => unreachable!("execvp returns only on failure"),
        Err(e) => report_exec_failure(e, err_w),
    }
}

/// The child's only failure exit: report the failed `exec` to the
/// parent — one classified byte on the err lane (section 4.5
/// invariant 3: the byte is the whole report) — then `_exit` with
/// the matching code.  The class: `1` = `{ENOENT, EACCES,
/// ENOEXEC}` (not-found/permission) → 127; `2` = every other errno
/// (the catch-all) → 125.  The `_exit` code matches the
/// confirmation the parent will send; the parent ignores it either
/// way.
fn report_exec_failure(errno: i32, err_w: RawFd) -> ! {
    let byte: i32 = if matches!(errno, libc::ENOENT | libc::EACCES | libc::ENOEXEC) {
        1
    } else {
        2
    };
    let _ = procx::write_all(err_w, &[byte as u8]);
    procx::die(if byte == 1 { 127 } else { 125 });
}

/// The parent's half of the spawn (section 4.4.4): settle how the
/// child's `exec` went — clean, a classified failure, or a child
/// that died before it could report — and hand back the `Boot` the
/// spawn step confirms.  Poll the err lane against the death pipe
/// (`poll([err_r, chld_rd])`), no spinning, no time-out (section
/// 4.4.4: bounded by construction), until exactly one event decides:
///
///   * `err_r` EOF (the `CLOEXEC` write end closed itself at the
///     successful `exec`) ⇒ clean: `Spawned`, the caller confirms `0`;
///   * `err_r` byte `1`/`2` (the child's classified report) ⇒
///     confirmation 127/125, `process_exit = 0` (the confirmation
///     carries the code; the process exits 0);
///   * the death byte first (the child lost the race) ⇒ one
///     non-blocking drain of `err_r`: a byte present is the same
///     confirmation as above; an EOF means the `exec` had already
///     completed before the death, so `Spawned` (the session loop reaps
///     the child and reports its real status); any other
///     byte settles the 125 `child died before exec` with
///     `process_exit = 124` (the err-lane phase of section 4.4.4).
fn settle_boot(
    nice: String,
    chld_rd: RawFd,
    err_r: RawFd,
    pid: libc::pid_t,
    stdin_w: RawFd,
    out_r: RawFd,
    session_err_r: RawFd,
) -> Boot {
    loop {
        // -1: every boot exit path (err-lane EOF/byte, death byte)
        // needs an event, and both are on the list
        let mut list = [
            Some(procx::PollEntry::readable(err_r)),
            Some(procx::PollEntry::readable(chld_rd)),
        ];
        procx::poll_wait(&mut list, -1);
        if list[0].is_some_and(|e| e.ready) {
            match read_err_lane(err_r) {
                ErrLaneRead::Eof => {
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
                ErrLaneRead::Byte(1) => {
                    return Boot::Failed {
                        code: 127,
                        msg: format!("cannot execute {nice}: no such file or directory"),
                        process_exit: 0,
                    };
                }
                ErrLaneRead::Byte(2) => {
                    return Boot::Failed {
                        code: 125,
                        msg: format!("cannot execute {nice}: exec failed"),
                        process_exit: 0,
                    };
                }
                ErrLaneRead::Again | ErrLaneRead::Fault => continue,
                // a lane byte that is neither `1` nor `2`: corruption
                // class — the report is garbage, and the err-lane phase settles
                // it the way it settles a death without a byte
                ErrLaneRead::Byte(_) => {
                    return Boot::Failed {
                        code: 125,
                        msg: "child died before exec".to_owned(),
                        process_exit: 124,
                    };
                }
            }
        }
        if list[1].is_some_and(|e| e.ready) {
            // drain the wake byte(s); the err lane's byte, if any,
            // must still be in the pipe — the child writes it before
            // its `_exit`, so it cannot be behind this wake
            let _ = procx::read_some(chld_rd, &mut [0u8; 64]);
            match read_err_lane(err_r) {
                ErrLaneRead::Byte(1) => {
                    return Boot::Failed {
                        code: 127,
                        msg: format!("cannot execute {nice}: no such file or directory"),
                        process_exit: 0,
                    };
                }
                ErrLaneRead::Byte(2) => {
                    return Boot::Failed {
                        code: 125,
                        msg: format!("cannot execute {nice}: exec failed"),
                        process_exit: 0,
                    };
                }
                ErrLaneRead::Eof => {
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
                ErrLaneRead::Byte(_) => {
                    return Boot::Failed {
                        code: 125,
                        msg: "child died before exec".to_owned(),
                        process_exit: 124,
                    };
                }
                ErrLaneRead::Again | ErrLaneRead::Fault => continue,
            }
        }
    }
}

enum ErrLaneRead {
    Byte(u8),
    Eof,
    Again,
    Fault,
}

/// One byte off the (non-blocking) err lane; `Again` is the
/// signal-death empty pipe; `Fault` a real read error (defensive
/// class — the err-lane phase re-polls, the death wake will settle it).
fn read_err_lane(err_r: RawFd) -> ErrLaneRead {
    let mut buf = [0u8; 1];
    match procx::read_some(err_r, &mut buf) {
        Ok(0) => ErrLaneRead::Eof,
        Ok(_) => ErrLaneRead::Byte(buf[0]),
        Err(libc::EAGAIN) => ErrLaneRead::Again,
        Err(_) => ErrLaneRead::Fault,
    }
}
