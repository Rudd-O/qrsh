//! master.rs — the master role (this spec section 4.3) plus the
//! bootstrap deltas: the self-artifact read (section 4.3.2), the
//! helper-line generation (wire spec section 3.2), the helper-line +
//! exactly-N-byte payload delivery, and the in-channel command
//! handshake (wire spec section 3.3).
//!
//! The run is a typestate chain — `Start → ReadyForConnection →
//! QrexecRunning → BootstrapDelivery → Handshake → AwaitSpawn →
//! Session` — one
//! state per phase, each a struct holding exactly the members its
//! successors need; each state's `step` does the phase's work and
//! produces the next state (or the `Outcome` the phase settles on);
//! the terminal state's `step` settles the run (the shared `Protocol`
//! driver lives in protocol.rs; the fork state's child branch
//! diverges — wire, sweep, `exec` — or die classified).
//!
//! The master's only direct child is the `qrexec-client-vm` proxy,
//! spawned in its own process group (the §2.2 `setpgid(0, 0)`).
//! Its stdout is the channel; its stdin carries the boot data and
//! the session frames; its stderr is left inherited — the calling
//! terminal itself, where the script-side bash errors land (wire
//! spec section 3.2.3 row 4: `noexec`, the one unwatchable edge, is
//! *actionable* precisely because of this).
//!
//! Reaping sites (spec section 5.3 "the seven named places" — this
//! end holds five): the defensive `waitpid(WNOHANG)` right after the
//! fork; the proxy-death reaping (inside `proxy_death_report`,
//! which settles any pre-session channel failure — the delivery write,
//! the readiness frame read, the exec-request write, the exec-reply
//! read — on the proxy's status; the delivery position alone
//! scrapes the wire spec §3.2.3 residue first and falls through); the
//! confirmation-phase early death; the P17 session-loop death
//! branch; the P18 closeout (which holds the program's one
//! permitted BLOCKING waitpid, section 4.3.7).
//!
//! Polling: the uniform `procx::poll_wait` call pattern, two loops on
//! this end (the confirmation phase and the session loop).  The call-
//! site count exceeds section 5.3's literal "2 poll sites" because
//! each end runs its own polling loops (the remote err-lane phase in
//! remote.rs adds one more) — the waiting semantics (no time-outs,
//! SIGCHLD self-pipe, reap-at-wake) are the actual D2 contract
//! (recorded, per spec section 2.3 D2): no time-bound ever appears in
//! any waiting call of the crate (spec section 5.3's forbidden
//! timeout argument forms).

use std::ffi::{OsStr, OsString};
use std::os::unix::io::RawFd;

use crate::frame::{self, ExecRequest, Ready, TLVFrame};
use crate::log;
use crate::procx::{self, Spawn};
use crate::protocol::{End, Outcome, Protocol};
use crate::sigpipe;

/// The wire spec §3.2 script body — one physical line, entirely
/// inside its single quotes, containing NO `'` and no newlines
/// (section 5.5: the harness consumes it as one logical line; the
/// absence of any inner quote keeps every consumer unambiguous).
/// The only non-literal parts are
/// `<N>` (it rides in two places — the `head` length and the
/// staged-length check) and the `[ -d ]` slot (outside the quotes, after
/// `sh`) — the two fields of wire spec section 3.2.2's substitution-only rule.
/// The command is NOT a helper argument: it is delivered in-channel
/// after the artifact (wire spec section 3.3), so the line's last token is `sh`
/// (plus `-d`) itself.  `$EUID` stays literal: it is bash's own
/// variable (wire spec section 3.2.1 "no `id` fork"), expanded by the bash that
/// runs the script on the called VM.
const HELPER_BODY: &str = r#"d=""; for b in /run/user/$EUID /tmp /var/tmp; do d=$(mktemp -d "$b/.bsh.XXXXXXXX" 2>/dev/null) && break; done; [ -z "$d" ] && { printf "\000\175\000\000\000\033""bootstrap failed: workspace"; exit 125; }; head -c "<N>" >"$d/b" || { printf "\000\175\000\000\000\031""bootstrap failed: payload"; exit 125; }; chmod 700 "$d/b" || { printf "\000\175\000\000\000\033""bootstrap failed: workspace"; exit 125; }; sz=$(wc -c <"$d/b" 2>/dev/null); [ "$sz" = "<N>" ] || { printf "\000\175\000\000\000\030""bootstrap failed: length"; exit 125; }; exec 3<"$d/b"; rm -f "$d/b" || { printf "\000\175\000\000\000\033""bootstrap failed: workspace"; exit 125; }; rmdir "$d" || { printf "\000\175\000\000\000\033""bootstrap failed: workspace"; exit 125; }; exec -a "qrsh" /proc/self/fd/3 -s "$@""#;

/// wire spec §3.2.2 generation: substitute `N` and wrap the body in
/// the canonical single line `exec bash -c '<script>' sh [-d]` (the
/// command is not a helper argument; it is delivered in-channel,
/// wire spec section 3.3).  The shape asserts are the machine guard for
/// section 5.5 L3 (one quoted region, zero inner `'`, no embedded
/// newlines, the trailing ` sh` / ` sh -d`, the ≤ 4 KiB budget, no
/// drift in the constant).
fn build_helper_line(n: usize, debug: bool) -> String {
    let body = HELPER_BODY.replace("<N>", &n.to_string());
    assert!(
        !body.contains('\'') && !body.contains('\n'),
        "helper body drifted: inner quote or newline"
    );
    assert!(!body.contains("<N>"), "unsubstituted helper field");
    let mut line = String::with_capacity("exec bash -c '".len() + body.len() + 1 + " sh -d".len());
    line.push_str("exec bash -c '");
    line.push_str(&body);
    line.push('\'');
    if debug {
        line.push_str(" sh -d");
    } else {
        line.push_str(" sh");
    }
    assert_eq!(line.matches('\'').count(), 2, "exactly one quoted region");
    assert!(
        line.ends_with(" sh") || line.ends_with(" sh -d"),
        "helper tail drifted: the command is not a helper argument"
    );
    assert!(
        line.len() <= 4 * 1024,
        "helper line exceeds the 4 KiB shape budget"
    );
    line
}

/// State 1: the parsed CLI — the session to the remote side is still
/// unopened.
struct ReadyForConnection {
    /// `-d` — this run's debug switch (section 4.8).
    debug: bool,
    /// `--exe <path>` (probe-only artifact source, section 4.3.2)
    /// — an `OsString` path: under the raw-byte model (wire spec section 3.3)
    /// there is no UTF-8 check on the CLI face, so arbitrary bytes are
    /// legal and judge themselves at `open(2)`.
    exe: Option<OsString>,
    /// The called VM — the first non-flag token (arbitrary bytes —
    /// it is a domain name, not a command).
    vm: OsString,
    /// The remote command as raw bytes — NUL-joined and delivered
    /// in-channel (wire spec section 3.3); no codec, no check.
    cmd: Vec<OsString>,
}

#[derive(Debug)]
enum ParseError {
    Usage,
}

/// `qrsh [-d] [--exe <path>] <vm> <cmd...>`.  Flags are
/// optional and order-insensitive; the first non-flag token is the
/// VM name (arbitrary bytes — it is a domain name, not a command);
/// the rest are the remote command, raw bytes (wire spec section 3.3): the
/// master ships exactly the bytes it was given; an overlong or
/// awkward argument is the kernel's to judge at `execve()` time,
/// not the wire's.
fn parse_args(args: &[OsString]) -> Result<ReadyForConnection, ParseError> {
    let mut i = 0usize;
    let mut debug = false;
    let mut exe: Option<OsString> = None;
    while i < args.len() {
        match args[i].as_encoded_bytes() {
            b"-d" => debug = true,
            b"--exe" => {
                i += 1;
                if i >= args.len() {
                    return Err(ParseError::Usage);
                }
                exe = Some(args[i].clone());
            }
            _ => break,
        }
        i += 1;
    }
    // then `<vm>` and at least one command argument (a missing
    // command argument lands at exit 1 through the usage line)
    if i + 1 >= args.len() {
        return Err(ParseError::Usage);
    }
    Ok(ReadyForConnection {
        debug,
        exe,
        vm: args[i].clone(),
        cmd: args[i + 1..].to_vec(),
    })
}

/// The §4.3.2 self-artifact read: `/proc/self/exe` by default (the
/// master delivers the very binary it runs — no embedding, no drift,
/// section 5.1), the named file under `--exe` (arbitrary bytes;
/// `open_rd` takes an `&OsStr` and no check stands in front of it).
/// Any miss is the "cannot execute" class: 127, before the proxy is
/// born.
fn read_artifact(exe: Option<&OsStr>) -> Result<Vec<u8>, String> {
    let path: &OsStr = match exe {
        Some(p) => p,
        None => OsStr::new("/proc/self/exe"),
    };
    let fd = procx::open_rd(path).map_err(|e| {
        format!(
            "cannot open the artifact {}: {}",
            path.to_string_lossy(),
            procx::strerror(e)
        )
    })?;
    let data = procx::read_file_all(fd).map_err(|e| {
        format!(
            "cannot read the artifact {}: {}",
            path.to_string_lossy(),
            procx::strerror(e)
        )
    })?;
    procx::close(fd);
    if data.is_empty() {
        return Err(format!("the artifact {} is empty", path.to_string_lossy()));
    }
    Ok(data)
}

/// The master role (section 4.3: the bootstrap, then the session),
/// driven as a typestate chain —
///
/// ```text
/// Start ──▶ ReadyForConnection ──▶ QrexecRunning ──▶ BootstrapDelivery
///  the CLI      the boot data prep    the fork    the boot delivery
///    ──▶ Handshake ──▶ AwaitSpawn ──▶ Session (terminal)
///     the wire spec §3.3      the confirmation  the session loop
///      handshake           phase
/// ```
///
/// Each state does its phase's work and produces the next state — a
/// struct holding exactly the members that phase's successors need —
/// or the `Outcome` the phase settles on; the terminal state's
/// `step` settles the run.  The fork state's child branch
/// diverges (every tail is an `exec` or a classified `_exit`), so the
/// hand-off it can produce is the parent's only.  Every terminal
/// status converges at the single status point (section 4.7) exactly
/// once.
pub fn master_main(args: &[OsString]) -> Outcome {
    Start { args }.drive()
}

// --- the typestate chain (section 4.3, one state per phase) ------------

/// State 0 (initial): the role's own argv — nothing parsed yet, no
/// identity pinned, no journal line out.
struct Start<'a> {
    /// The master CLI face `qrsh [-d] [--exe <path>] <vm> <cmd...>`
    /// (section 4.3.1), minus the program name.
    args: &'a [OsString],
}

impl<'a> Protocol for Start<'a> {
    type Next = ReadyForConnection;

    fn step(self) -> Result<ReadyForConnection, Outcome> {
        let parsed = match parse_args(self.args) {
            Ok(p) => p,
            Err(ParseError::Usage) => {
                eprintln!("qrsh: master: usage: qrsh [-d] [--exe <path>] <vm> <cmd...>");
                return Err(Outcome::Code(124));
            }
        };

        // the runtime identity: both roles pin `comm` to `qrsh`
        // (section 4.2 pin; the kernel `comm` budget is not involved —
        // the name fits)
        procx::prctl_set_name("qrsh");
        log::set_debug(parsed.debug);
        // the step bracket (section 4.8) — this step establishes the
        // debug flag, so its enter is the first line it can log; the
        // usage-failure exit (above) predates the flag and logs no
        // bracket
        log::master_debug("step Start enter");
        log::master_info(&format!(
            "Started with arguments: {}",
            super::quoted_ellipsized(self.args)
        ));

        log::master_debug("step Start exit ok");
        Ok(parsed)
    }
}

impl Protocol for ReadyForConnection {
    type Next = QrexecRunning;

    fn step(self) -> Result<QrexecRunning, Outcome> {
        log::master_debug("step ReadyForConnection enter");
        // section 4.3.2: the artifact the master delivers
        // is the artifact it runs (self, or the probe corpus under
        // `--exe`).  Its length is measured from this read at run time
        // (no build-time length is saved for it) and published
        // inside the helper (wire spec section 3.2); the script
        // checks the staged file's byte count against it before any
        // exec.
        let payload = match read_artifact(self.exe.as_deref()) {
            Ok(p) => p,
            Err(msg) => {
                log::master_error(&msg);
                log::master_debug("step ReadyForConnection exit err");
                return Err(Outcome::Code(127));
            }
        };
        // wire spec section 3.2.2: the helper line carries no command
        // at all — only the length `N` and the debug flag are substituted;
        // the command is delivered in-channel after the artifact.
        let line = build_helper_line(payload.len(), self.debug);
        // the command block the handshake will promise: the raw bytes of
        // the caller's own argv, NUL-joined, no codec (wire spec section 3.3)

        // the saved-stderr construction (section 2.4, the `dup(2)` row):
        // the original stderr untouched, a dup kept open as the stream-1 sink
        let saved_stderr = match procx::dup(2) {
            Ok(fd) => fd,
            Err(e) => {
                log::master_error(&format!("cannot dup stderr: {}", procx::strerror(e)));
                log::master_debug("step ReadyForConnection exit err");
                return Err(Outcome::Code(124));
            }
        };

        // D2 invariant: the SIGCHLD self-pipe is wired BEFORE the fork —
        // the proxy is the master's only direct child, and a child that
        // dies at exec must still wake the loop
        let (chld_rd, chld_wr) = sigpipe::death_pipe();

        let (proxy_in_r, proxy_in_w) = match procx::pipe() {
            Ok(p) => p,
            Err(e) => {
                log::master_error(&format!(
                    "cannot launch qrexec-client-vm: {}",
                    procx::strerror(e)
                ));
                log::master_debug("step ReadyForConnection exit err");
                return Err(Outcome::Code(127));
            }
        };
        let (proxy_out_r, proxy_out_w) = match procx::pipe() {
            Ok(p) => p,
            Err(e) => {
                log::master_error(&format!(
                    "cannot launch qrexec-client-vm: {}",
                    procx::strerror(e)
                ));
                log::master_debug("step ReadyForConnection exit err");
                return Err(Outcome::Code(127));
            }
        };

        log::master_debug("step ReadyForConnection exit ok");
        Ok(QrexecRunning {
            vm: self.vm,
            payload,
            line,
            argv: self.cmd,
            proxy_in_r,
            proxy_in_w,
            proxy_out_r,
            proxy_out_w,
            chld_rd,
            chld_wr,
            saved_stderr,
        })
    }
}

/// State 2: the boot data and the proxy pipes are ready — the proxy
/// fork (section 4.3.3) is next.
struct QrexecRunning {
    /// The called VM — the `qrexec-client-vm` argument (child-side
    /// only; the parent never needs it again).
    vm: OsString,
    /// The artifact bytes (section 4.3.2) — the exact `N` the helper
    /// line publishes.
    payload: Vec<u8>,
    /// The helper line (wire spec section 3.2.2) — one quoted region, no
    /// command.
    line: String,
    argv: Vec<OsString>,
    /// The proxy-stdin pipe ends: the child takes the read end onto
    /// fd `0`, the parent keeps the write end as the channel.
    proxy_in_r: RawFd,
    proxy_in_w: RawFd,
    /// The proxy-stdout pipe ends: the child takes the write end
    /// onto fd `1`, the parent keeps the read end as the channel.
    proxy_out_r: RawFd,
    proxy_out_w: RawFd,
    /// The death pipe's read end — the uniform wake fd of both
    /// polling loops (section 4.9).
    chld_rd: RawFd,
    /// The death pipe's write end — held open across the session so
    /// its fd number is never reused under the `SIGCHLD` handler
    /// (which addresses it by number); dropped with the state the
    /// run settles.
    chld_wr: RawFd,
    /// The saved stderr (section 2.4 `dup(2)`) — the stream-1 sink.
    saved_stderr: RawFd,
}

impl Protocol for QrexecRunning {
    type Next = BootstrapDelivery;

    fn step(self) -> Result<BootstrapDelivery, Outcome> {
        // the step bracket (section 4.8): the child branch never
        // returns (exec or die), so the exit line is the parent's
        // alone
        log::master_debug("step QrexecRunning enter");
        match procx::fork() {
            Ok(Spawn::InChild) => {
                // the section 5.3 `setpgid(0, 0)` call site: the proxy
                // joins its own process group before the exec
                let _ = procx::setpgid_self();
                let wired = procx::dup2(self.proxy_in_r, 0).is_ok()
                    && procx::dup2(self.proxy_out_w, 1).is_ok();
                // the kept fds must survive the exec: the CLOEXEC flag
                // is cleared on 0/1 after the dup2s
                // best effort: a closing failure here is classified by
                // the `wired`/exec check below, not by the flag fiddle
                let _ = procx::clear_cloexec(0);
                let _ = procx::clear_cloexec(1);
                if !wired {
                    eprintln!(
                        "qrsh: master: cannot launch qrexec-client-vm: cannot wire the proxy stdio"
                    );
                    procx::die(127);
                }
                // fd 2 stays the calling terminal: the proxy's stderr
                // (and with it the script-side bash diagnostics) never
                // enters the frame lane (wire spec section 3.2.3 row 4)
                procx::close_all_but_stdio(-1);
                let prog = OsStr::new("qrexec-client-vm");
                let shell = OsStr::new("qubes.VMShell");
                match procx::execvp(&[prog, self.vm.as_os_str(), shell]) {
                    Ok(()) => unreachable!("execvp returns only on failure"),
                    Err(e) => {
                        eprintln!(
                            "qrsh: master: cannot launch qrexec-client-vm: {} (vm {})",
                            procx::strerror(e),
                            self.vm.to_string_lossy(),
                        );
                        procx::die(127);
                    }
                }
            }
            Ok(Spawn::InParent(pid)) => {
                procx::close(self.proxy_in_r);
                procx::close(self.proxy_out_w);
                // master reaping site 1: one defensive `waitpid(WNOHANG)`
                // right after spawn (section 4.3.3; section 5.3 "the six
                // named places")
                let _ = procx::waitpid_nb(pid);
                log::master_debug("step QrexecRunning exit ok");
                Ok(BootstrapDelivery {
                    payload: self.payload,
                    line: self.line,
                    argv: self.argv,
                    pid,
                    proxy_in: self.proxy_in_w,
                    proxy_out: self.proxy_out_r,
                    chld_rd: self.chld_rd,
                    _chld_wr: self.chld_wr,
                    saved_stderr: self.saved_stderr,
                })
            }
            Err(e) => {
                log::master_error(&format!(
                    "cannot launch qrexec-client-vm: {}",
                    procx::strerror(e)
                ));
                log::master_debug("step QrexecRunning exit err");
                Err(Outcome::Code(127))
            }
        }
    }
}

/// State 3: the proxy is up, the channel is open, the boot data in
/// hand — the boot delivery (section 4.3.4, first half) is next.
struct BootstrapDelivery {
    /// The artifact bytes (section 4.3.2) — the exact `N` the helper
    /// line publishes, streamed after the helper line.
    payload: Vec<u8>,
    /// The helper line (wire spec section 3.2.2) — the first boot-delivery
    /// byte run, with its trailing newline.
    line: String,
    argv: Vec<OsString>,
    /// The proxy's pid — the master's only direct child.
    pid: libc::pid_t,
    /// The channel master→proxy (the proxy's stdin) — boot
    /// traffic and the session frames leave here.
    proxy_in: RawFd,
    /// The channel proxy→master (the proxy's stdout) — the
    /// confirmations and the session frames arrive here.
    proxy_out: RawFd,
    /// The death pipe's read end — the uniform wake fd of the
    /// confirmation phase and the session loop (section 4.9).
    chld_rd: RawFd,
    /// The death pipe's write end — held open until the run settles
    /// (see `QrexecRunning`).
    _chld_wr: RawFd,
    /// The saved stderr (section 2.4 `dup(2)`) — the stream-1 sink.
    saved_stderr: RawFd,
}

impl Protocol for BootstrapDelivery {
    type Next = Handshake;

    fn step(self) -> Result<Handshake, Outcome> {
        log::master_debug("step BootstrapDelivery enter");
        // section 4.3.4, first half: boot data on the
        // not-yet-session channel.  One writer, the partial-write loop,
        // completely: the helper line with its trailing newline, then
        // exactly N raw artifact bytes — the fake harness (and the real
        // service) hand the remainder of this stdin to the delivered
        // command (section 5.5).  A write failure here (EPIPE mid-boot —
        // the proxy died while the payload was being streamed) is the
        // lane-dead class at the one position where the wire spec
        // §3.2.3 residue is readable — the partial-delivery race
        // (the remote fails after the helper line but before the
        // artifact, the client relays the residue, then dies
        // mid-stream) parks it on the lane with nothing read off it
        // yet: scrape it first, and
        // with none to read fall through to the proxy-death report
        // (section 4.3.4 item 3) — the proxy's status is the report,
        // not the 125 silence.
        let mut boot: Vec<u8> = Vec::with_capacity(self.line.len() + 1 + self.payload.len());
        // Add the command line.
        boot.extend_from_slice(self.line.as_bytes());
        // Add a new line.
        boot.push(0x0a);
        // Add the payload.
        boot.extend_from_slice(&self.payload);
        log::master_debug("Writing the helper text into the other side");
        if procx::write_all(self.proxy_in, &boot).is_err() {
            log::master_debug("step BootstrapDelivery exit err");
            return Err(match scrape_confirmation(self.proxy_out, &mut [0u8; 64]) {
                Some((code, msg)) => settle_conf(code, &msg),
                None => proxy_death_report(
                    self.chld_rd,
                    self.pid,
                    "channel closed while delivering the bootstrap",
                ),
            });
        }

        log::master_debug("step BootstrapDelivery exit ok");
        Ok(Handshake {
            argv: self.argv,
            pid: self.pid,
            proxy_in: self.proxy_in,
            proxy_out: self.proxy_out,
            chld_rd: self.chld_rd,
            _chld_wr: self._chld_wr,
            saved_stderr: self.saved_stderr,
        })
    }
}

/// State 4: the boot is delivered — the command handshake (wire
/// spec section 3.3, the section 4.3.4 second half) is next; the
/// confirmation phase (`AwaitSpawn`, section 4.3.5) follows only
/// the accepted handshake.
struct Handshake {
    /// The NUL-joined command block the handshake promises
    /// (wire spec section 3.3).
    argv: Vec<OsString>,
    /// The proxy's pid — the master's only direct child.
    pid: libc::pid_t,
    /// The channel master→proxy (the proxy's stdin) — the
    /// session frames leave here.
    proxy_in: RawFd,
    /// The channel proxy→master (the proxy's stdout) — the
    /// confirmation arrives here.
    proxy_out: RawFd,
    /// The death pipe's read end — the uniform wake fd (section 4.9).
    chld_rd: RawFd,
    /// The death pipe's write end — held open until the run settles
    /// (see `QrexecRunning`).
    _chld_wr: RawFd,
    /// The saved stderr (section 2.4 `dup(2)`) — the stream-1 sink.
    saved_stderr: RawFd,
}

impl Protocol for Handshake {
    type Next = AwaitSpawn;

    fn step(self) -> Result<AwaitSpawn, Outcome> {
        log::master_debug("step Handshake enter");
        // --- the command handshake (section 4.3.4, second half /
        // wire spec section 3.3): the readiness frame read (the
        // remote proves it is on the lane before any command byte
        // moves), the ExecRequest frame write, then the exec reply
        // frame read (ExecAck or ExecNAK).  All synchronous boot
        // traffic on the lane the frames use (the ExecRequest frame
        // rides the master->channel pipe, the exec reply rides
        // channel->master back — the two distinct pipe ends); every
        // lane-fault settles by the proxy-death report (section
        // 4.3.4 item 3) — the same settlement as the delivery
        // write's.

        // step b: the readiness read, before the command frame is
        // published.  A genuine EIO keeps its own line (code 124,
        // mirroring `AwaitSpawn`).  The two channel-fault classes
        // settle by the proxy-death report (section 4.3.4 item 3):
        // EOF — the channel closed; the refused-request race can land
        // here (the delivery write won, the proxy died before the
        // readiness frame).  A wrong code byte — the parked wire spec §3.2.3
        // residue surfaces here as its leading byte (unknown control
        // frame code 0), which this failed read has already
        // consumed: the unframed shape is unreadable, no scrape.
        // Either way the proxy's status is the report.
        match Ready::try_read(self.proxy_out) {
            Ok(_) => {}
            Err(frame::FrameReadError::Eio(e)) => {
                log::master_error(&format!(
                    "while receiving the readiness frame: {}",
                    procx::strerror(e)
                ));
                log::master_debug("step Handshake exit err");
                return Err(Outcome::Code(124));
            }
            Err(frame::FrameReadError::IncompleteHeaderRead { .. }) => {
                log::master_debug("step Handshake exit err");
                return Err(proxy_death_report(
                    self.chld_rd,
                    self.pid,
                    "channel closed while receiving the readiness frame",
                ));
            }
            // a wrong code byte — the residue's leading byte, or a
            // protocol violation; the payload-read variants are
            // structurally unreachable from the `Ready`
            Err(e) => {
                log::master_debug("step Handshake exit err");
                return Err(proxy_death_report(
                    self.chld_rd,
                    self.pid,
                    &format!("readiness frame read failed: {e}"),
                ));
            }
        }
        // Up to here, the readiness frame has been read correctly.

        // step c: the command write — a write failure is the same
        // proof as the delivery's EPIPE: the proxy's read end is
        // closed, the proxy is dead.  No scrape — `Ready` has
        // landed, the residue moment is over, nothing can be parked.
        if ExecRequest(self.argv).try_write(self.proxy_in).is_err() {
            log::master_debug("step Handshake exit err");
            return Err(proxy_death_report(
                self.chld_rd,
                self.pid,
                "channel closed while sending the exec request",
            ));
        }
        // Up to here, the command has been written successfully.

        // step d: the exec reply — the remote's one reply frame:
        // ExecAck (the command was accepted) or ExecNAK (it was
        // refused).  A genuine EIO keeps its own line (code
        // 1).  The channel-fault classes settle by the proxy-death
        // report.  No scrape — the residue moment is over (`Ready`
        // has landed; section 4.4.2: the remote sends it before the
        // child is born); the framed spawn report that follows the
        // reply is `AwaitSpawn`'s to read, and it never replaces
        // it.  A wrong frame here is protocol violation or
        // corruption — the remote sends only ExecAck/ExecNAK at
        // this position.
        match frame::read_either::<frame::ExecAck, frame::ExecNAK>(self.proxy_out) {
            Ok(frame::Either::Left(_)) => {} // the confirmation phase follows
            Ok(frame::Either::Right(_)) => {
                log::master_error("remote refused the command");
                log::master_debug("step Handshake exit err");
                return Err(Outcome::Code(125));
            }
            Err(frame::FrameReadError::Eio(e)) => {
                log::master_error(&format!(
                    "while receiving the exec reply: {}",
                    procx::strerror(e)
                ));
                log::master_debug("step Handshake exit err");
                return Err(Outcome::Code(124));
            }
            Err(frame::FrameReadError::IncompleteHeaderRead { .. }) => {
                log::master_debug("step Handshake exit err");
                return Err(proxy_death_report(
                    self.chld_rd,
                    self.pid,
                    "channel closed while receiving the exec reply",
                ));
            }
            // a wrong code byte — protocol violation or corruption
            // (the residue moment is over); the payload-read
            // variants are structurally unreachable from the
            // `ExecAck`/`ExecNAK`
            Err(e) => {
                log::master_debug("step Handshake exit err");
                return Err(proxy_death_report(
                    self.chld_rd,
                    self.pid,
                    &format!("exec reply read failed: {e}"),
                ));
            }
        }

        log::master_debug("step Handshake exit ok");
        Ok(AwaitSpawn {
            pid: self.pid,
            proxy_in: self.proxy_in,
            proxy_out: self.proxy_out,
            chld_rd: self.chld_rd,
            _chld_wr: self._chld_wr,
            saved_stderr: self.saved_stderr,
        })
    }
}

/// State 5: the handshake was accepted — the confirmation phase
/// (section 4.3.5) is next; the session follows only the clean spawn
/// report.
struct AwaitSpawn {
    /// The proxy's pid — the master's only direct child.
    pid: libc::pid_t,
    /// The channel master→proxy (the proxy's stdin) — the
    /// session frames leave here.
    proxy_in: RawFd,
    /// The channel proxy→master (the proxy's stdout) — the
    /// confirmation arrives here.
    proxy_out: RawFd,
    /// The death pipe's read end — the uniform wake fd (section 4.9).
    chld_rd: RawFd,
    /// The death pipe's write end — held open until the run settles
    /// (see `QrexecRunning`).
    _chld_wr: RawFd,
    /// The saved stderr (section 2.4 `dup(2)`) — the stream-1 sink.
    saved_stderr: RawFd,
}

impl Protocol for AwaitSpawn {
    type Next = Session;

    fn step(self) -> Result<Session, Outcome> {
        log::master_debug("step AwaitSpawn enter");
        // --- the confirmation phase (section 4.3.5)
        // — the TTY stays out of the read list until the session loop.
        // The proxy may die before the confirmation arrives; the two
        // possibilities are distinguished here, never polled.  The
        // read is the spawn report — the SpawnConfirmation (clean)
        // or the SpawnFault, read as a one-of-two by
        // frame::read_either — all-or-nothing, no accumulator: the
        // remote writes it with one full-or-error write, so
        // poll-ready on the lane means the frame (or its death) is
        // on it (wire spec section 3.3: the confirmation follows the
        // reply).
        loop {
            // -1: every exit path (confirmation, fault, proxy death)
            // needs an event, and both are on the list
            let mut list = [
                Some(procx::PollEntry::readable(self.proxy_out)),
                Some(procx::PollEntry::readable(self.chld_rd)),
            ];
            procx::poll_wait(&mut list, -1);
            if list[0].is_some_and(|e| e.ready) {
                match frame::read_either::<frame::SpawnConfirmation, frame::SpawnFault>(
                    self.proxy_out,
                ) {
                    Ok(frame::Either::Left(_)) => {
                        // clean confirmation: the session starts
                        break;
                    }
                    Ok(frame::Either::Right(fault)) => {
                        log::master_debug("step AwaitSpawn exit err");
                        return Err(settle_conf(fault.code, &fault.msg));
                    }
                    Err(frame::FrameReadError::Eio(e)) => {
                        log::master_error(&format!(
                            "confirmation read failed: {}",
                            procx::strerror(e)
                        ));
                        log::master_debug("step AwaitSpawn exit err");
                        return Err(Outcome::Code(124));
                    }
                    Err(_) => {
                        // EOF before the frame completed: the wire spec §3.4
                        // "domain does not exist / the service did
                        // not report" — including the wire spec section 3.2.3
                        // row 4 non-covered edges (where the calling
                        // terminal gets the bash stderr detail)
                        log::master_error("remote sent no confirmation: channel closed");
                        log::master_debug("step AwaitSpawn exit err");
                        return Err(Outcome::Code(125));
                    }
                }
            }
            if list[1].is_some_and(|e| e.ready) {
                // reaping site 3: the confirmation-phase early death
                let _ = procx::read_some(self.chld_rd, &mut [0u8; 64]);
                match procx::waitpid_nb(self.pid) {
                    Some(st) => {
                        log::master_error(&format!(
                            "proxy died before confirmation, status {}",
                            u8::from(Outcome::Child(st))
                        ));
                        log::master_debug("step AwaitSpawn exit err");
                        return Err(Outcome::Child(st));
                    }
                    None => {
                        log::master_error("proxy died before confirmation, status unknown");
                        log::master_debug("step AwaitSpawn exit err");
                        return Err(Outcome::Code(125));
                    }
                }
            }
        }

        log::master_debug("step AwaitSpawn exit ok");
        Ok(Session {
            pid: self.pid,
            proxy_in: self.proxy_in,
            proxy_out: self.proxy_out,
            chld_rd: self.chld_rd,
            _chld_wr: self._chld_wr,
            saved_stderr: self.saved_stderr,
        })
    }
}

/// A local sink's pending bytes (section 4.3.7): child-output frames
/// the sink has not taken yet.  The sinks are `O_NONBLOCK` for the
/// session's duration (the `NonblockGuard` at the session's entry),
/// so a full sink pipe cannot block the loop — the bytes wait here
/// and leave on the sink's POLLOUT wake (the flush branch).  `close`
/// carries the remote's `*Closed` frame (P16): the close is deferred
/// until the pending bytes are out, so the caller's pipeline sees
/// every relayed byte before the EOF.  `buf` is bounded (about two
/// frames — see the session loop's read-side hold comment); it is
/// dropped by the flush's `EPIPE` demotion (P15).
struct SinkPending {
    /// The relayed bytes, `off..` still owed to the sink.
    buf: Vec<u8>,
    /// The flush offset into `buf`.
    off: usize,
    /// The deferred `*Closed` frame (P16): close the sink when `off`
    /// reaches `buf.len()`.
    close: bool,
}

/// State 6 (terminal): the spawn was confirmed clean — the session
/// (section 4.3.7); every master terminal status settles here,
/// through the single status point (section 4.7).
struct Session {
    /// The proxy's pid — the master's only direct child.
    pid: libc::pid_t,
    /// The channel master→proxy (the proxy's stdin) — the
    /// session frames leave here.
    proxy_in: RawFd,
    /// The channel proxy→master (the proxy's stdout) — the
    /// session frames arrive here.
    proxy_out: RawFd,
    /// The death pipe's read end — the uniform wake fd of the session
    /// loop (section 4.9).
    chld_rd: RawFd,
    /// The death pipe's write end — held open until the run settles
    /// (see `QrexecRunning`).
    _chld_wr: RawFd,
    /// The saved stderr (section 2.4 `dup(2)`) — the stream-1 sink.
    saved_stderr: RawFd,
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
    /// The session run: the session loop (section 4.3.7) and the
    /// P18 closeout — one session, one call; every master terminal
    /// status settles here.
    fn finish(self) -> Outcome {
        // the terminal step's bracket (section 4.8): Session always
        // settles with the run's outcome, so its exit carries no
        // ok/err suffix — the status rides on the closeout line
        // (`proxy exit status …`)
        log::master_debug("step Session enter");
        // --- the session loop (section 4.3.7):
        // the poll list re-shapes per wake — the TTY entry leaves it
        // once the keyboard's close frame has been prepared or the
        // child-stdin-close report (code 26, remote to master) has
        // been honored, and while a frame is in flight (source
        // exclusion, wire spec section 3.5.4); the channel is a POLLOUT entry while the outbound
        // slot is filled, and leaves the read side once the lane is
        // protocol-dead; the local sinks are POLLOUT entries while
        // their pending buffers are full (the flush).  No signal
        // entry any more: signals are a master-local event (spec
        // section 4.3.6).  The slots are ordered as the branches
        // below act on them.  Index ground: [0]=proxy stdin (POLLOUT,
        // the in-flight advance), [1]=local stdout sink (POLLOUT),
        // [2]=saved-stderr sink (POLLOUT), [3]=channel read,
        // [4]=death pipe, [5]=keyboard — a `None` slot is one that
        // left the list on this wake; after `poll_wait`, each
        // entry's `ready` is the wake's branch bit at that index
        //
        // the session non-blocking guard (section 4.3.7): both local
        // sinks AND the proxy-stdin pipe are `O_NONBLOCK` for the
        // session's duration — the POLLOUT-driven flush must return
        // (a short count, or an `EPIPE`), never block, and the
        // in-flight advance on the proxy-stdin pipe must be a short
        // write: a blocking advance is what locks the bidirectional
        // pipe-pair fill (the advance waits on the proxy to drain
        // this pipe, the proxy waits on this loop to read its
        // stdout, which holds the frame the advance is sending) —
        // and the guard restores all three on every exit, unwind
        // included: the saved stderr shares its description with fd
        // 2, and the post-session `eprintln!` (the catch-all,
        // section 4.1) would EAGAIN-panic on a non-blocking stderr
        let _sink_guard = procx::NonblockGuard::new(1, self.saved_stderr, self.proxy_in);
        let mut parser = frame::SessionParser::master();
        let mut sender = frame::FrameWriter::new();
        let mut source = frame::SourceReader::new();
        let mut stdout_live = true; // stream 0: the local stdout
        let mut stderr_live = true; // stream 1: saved_stderr
        let mut kbd_live = true;
        // the lane is untrusted: a protocol error (an out-of-set code,
        // a length violation) took the channel out of the read side —
        // the session settles through the normal P17/P18
        let mut proto_dead = false;
        // the P17 status, remembered: the loop settles it once the
        // in-flight frame is out, the channel's final lines are
        // drained, and the sinks' pending buffers are empty (D3:
        // wake order = drain order)
        let mut death: Option<Outcome> = None;
        // the local sinks' pending bytes (section 4.3.7) — the
        // stream-0 lane rides the local stdout, the stream-1 lane
        // the saved stderr
        let mut out_pending: Option<SinkPending> = None;
        let mut err_pending: Option<SinkPending> = None;
        // the sink close reports (wire spec section 3.5.2, codes
        // 27/28, master to remote): owed by the P15 demotions — the
        // dead sink's death leaves to the remote, which closes the
        // child's matching read end so the child's next write
        // EPIPEs (local pipe semantics).  The demotion fires on the
        // sink's flush wake, which need not see the outbound slot
        // free (a keyboard frame in flight), so the report waits for
        // the consumption point after the in-flight advance; at most
        // one report per lane per session (the demotion fires once,
        // behind the sink's liveness flag)
        let mut out_close_report_pending = false;
        let mut err_close_report_pending = false;

        loop {
            log::master_debug("Loop iteration");
            let mut list: [Option<procx::PollEntry>; 6] = [
                // We have a frame of data to send to the proxy, so we will poll
                // the stdin to the proxy.
                (!sender.empty()).then(|| {
                    log::master_debug("Polling proxy stdin");
                    procx::PollEntry::writable(self.proxy_in)
                }),
                // We have data to write to stdout, so we will poll
                // stdout to see if we can write it.
                out_pending.is_some().then(|| {
                    log::master_debug("Polling stdout");
                    procx::PollEntry::writable(1)
                }),
                // We have data to write to stderr, so we will poll
                // stderr to see if we can write it.
                err_pending.is_some().then(|| {
                    log::master_debug("Polling stderr");
                    procx::PollEntry::writable(self.saved_stderr)
                }),
                // The protocol is alive and we have nothing to write to
                // either stdout or stderr, so we will check if the proxy
                // has anything to send to us.
                (!proto_dead && out_pending.is_none() && err_pending.is_none()).then(|| {
                    log::master_debug("Polling proxy stdout");
                    procx::PollEntry::readable(self.proxy_out)
                }),
                // Check if the child (qrexec-client-vm) has died on us.
                Some(procx::PollEntry::readable(self.chld_rd)),
                // Stdin is open, we have nothing to send to the proxy, and
                // the process has not died on us yet, so we will check if
                // stdin has anything for us.
                (kbd_live && sender.empty() && death.is_none()).then(|| {
                    log::master_debug("Polling stdin");
                    procx::PollEntry::readable(0)
                }),
            ];

            // timeout -1: every exit path (channel EOF, proxy death, the
            // protocol-error settle) needs an event, and each is on
            // the list — the wake-end check settles before the next
            // poll
            procx::poll_wait(&mut list, -1);
            log::master_debug("Poll complete");
            let mut channel_dead = false;

            // The pipe to the proxy is writable now — the in-flight
            // frame advances with one SHORT write: the pipe is
            // `O_NONBLOCK` (the guard), so the call cannot block —
            // an `EAGAIN` is impossible at the call, because POLLOUT
            // was seen at the list build (the pipe holds at least one
            // byte of room) and this loop is the pipe's only writer.
            // A blocking advance here is the bidirectional pipe-pair
            // lock: the advance waits on the proxy to drain this
            // pipe, the proxy waits on this loop to read its stdout,
            // which holds the frame the advance is sending.
            // Invariant: this can only ever be true if the sender has
            // data to send, because otherwise we don't poll that pipe.
            if list[0].is_some_and(|proxy_in_fd| proxy_in_fd.ready) {
                sender = if let frame::FrameWriter::InFlight(s) = sender {
                    match s.write_some(self.proxy_in) {
                        Ok(s) => s,
                        Err(_) => {
                            // the frame is lost (the slot clears with
                            // the error).  The pipe is single-writer
                            // and poll-driven, so the failure is an
                            // EPIPE: the proxy is already dead.  No
                            // line — its death wake (P17) ends the
                            // session, the closeout reporting the
                            // status (no state change here)
                            frame::FrameWriter::Empty(frame::WriterEmpty)
                        }
                    }
                } else {
                    unreachable!(
                        "advance on an empty slot — the POLLOUT slot exists only while filled"
                    )
                }
            }

            // the sink close reports — one per wake while the slot is
            // empty (the advance above may have just freed it): the
            // demoted sink's death leaves to the remote, which closes
            // the child's matching read end (wire spec section 3.5.2,
            // codes 27/28, master to remote).  Fixed order — the
            // reports close different child fds and interact with
            // nothing
            if sender.empty() && (out_close_report_pending || err_close_report_pending) {
                let out = out_close_report_pending;
                if out {
                    out_close_report_pending = false;
                } else {
                    err_close_report_pending = false;
                }
                log::master_debug(if out {
                    "reporting local sink 0 dead to remote"
                } else {
                    "reporting local sink 1 dead to remote"
                });
                sender = match sender {
                    frame::FrameWriter::Empty(e) => {
                        if out {
                            e.frame_stdout(frame::StdoutClosed)
                        } else {
                            e.frame_stderr(frame::StderrClosed)
                        }
                    }
                    frame::FrameWriter::InFlight(_) => {
                        unreachable!("prepare on a filled slot — the slot check above is broken")
                    }
                };
            }

            // Stdout of the master is writable now.
            // Invariant: this can only ever be true if there is pending
            // standard output coming from the remote to write to stdout.
            // Local sink flush — before the channel demux, so
            // the final lines leave before any end (D3: wake order =
            // drain order): one `write_some` of each sink's
            // remainder on its POLLOUT wake — the sinks are
            // `O_NONBLOCK` (the guard at the session's entry), so a
            // full pipe returns a short count instead of blocking the
            // loop; the deferred close (P16) leaves only after the
            // bytes; an `EPIPE` is the P15 demotion (close + drop,
            // debug `local sink <n> dead`, owe the sink close
            // report, continue — never fatal)
            if list[1].is_some_and(|e| e.ready) {
                if let Some(p) = out_pending.take() {
                    match procx::write_some(1, &p.buf[p.off..]) {
                        Ok(n) => {
                            let off = p.off + n;
                            if off == p.buf.len() {
                                if p.close {
                                    procx::close(1);
                                    stdout_live = false;
                                    log::master_debug("remote closed stream 0");
                                }
                            } else {
                                out_pending = Some(SinkPending {
                                    buf: p.buf,
                                    off,
                                    close: p.close,
                                });
                            }
                        }
                        Err(_) => {
                            // P15: the sink died (its reader is
                            // gone) — demote it, drop the pending,
                            // owe the close report: the remote
                            // closes the child's stdout read end on
                            // it, the child's next write EPIPEs
                            // (local pipe semantics)
                            log::master_debug("local sink 0 dead");
                            procx::close(1);
                            stdout_live = false;
                            out_close_report_pending = true;
                        }
                    }
                }
            }

            // Stderr of the master is writable now.
            // Same as above.
            // Invariant: this can only ever be true if there is pending
            // standard error coming from the remote to write to stderr.
            if list[2].is_some_and(|e| e.ready) {
                if let Some(p) = err_pending.take() {
                    match procx::write_some(self.saved_stderr, &p.buf[p.off..]) {
                        Ok(n) => {
                            let off = p.off + n;
                            if off == p.buf.len() {
                                if p.close {
                                    procx::close(self.saved_stderr);
                                    stderr_live = false;
                                    log::master_debug("remote closed stream 1");
                                }
                            } else {
                                err_pending = Some(SinkPending {
                                    buf: p.buf,
                                    off,
                                    close: p.close,
                                });
                            }
                        }
                        Err(_) => {
                            // P15: the sink died (its reader is
                            // gone) — demote it, drop the pending,
                            // owe the close report: the remote
                            // closes the child's stderr read end on
                            // it, the child's next write EPIPEs
                            // (local pipe semantics)
                            log::master_debug("local sink 1 dead");
                            procx::close(self.saved_stderr);
                            stderr_live = false;
                            err_close_report_pending = true;
                        }
                    }
                }
            }

            // Remote has data they want us to read.
            // Invariant: this can only ever be true if the protocol is
            // not marked as dead, and the sinks hold no pending bytes
            // (the entry leaves the read side while the pending is
            // non-empty — the read-side hold; a HUP'd channel is ready on
            // every poll, so reading it while the sinks are full would
            // busy-wake the loop until they drain, and a live channel
            // with data would grow the pending buffers unbounded)
            let demux = list[3].is_some_and(|e| e.ready);
            if demux {
                match parser.step(self.proxy_out) {
                    // one remote frame onto its local sink:
                    // `StdoutData` → the local stdout, `StderrData` →
                    // `saved_stderr`; per-sink demotion — P15: a
                    // failed data write closes and drops the sink;
                    // P16: a close frame closes the sink once
                    // (honoring the stream-0 close is `close(1)`,
                    // the master's own stdout being the write side
                    // of the caller's pipeline).  The parser's lane
                    // monotonicity rejects a post-close frame as a
                    // protocol error, so each sink sees its close at
                    // most once; the liveness flags record the
                    // demotion a failed write caused
                    Ok(Some(f)) => match f {
                        frame::SessionFrame::StdoutData(payload) => {
                            // P15: onto the sink's pending buffer —
                            // the flush branch leaves it on the
                            // sink's POLLOUT wake (the demux itself
                            // never writes: the sink is
                            // non-blocking, and the write must not
                            // block the loop); the sink stays live
                            // unless its flush fails (an
                            // unconditional close here would drop
                            // the sink on the first data frame and
                            // lose every later frame)
                            if stdout_live {
                                if let Some(p) = out_pending.as_mut() {
                                    p.buf.extend_from_slice(&payload);
                                } else {
                                    out_pending = Some(SinkPending {
                                        buf: payload,
                                        off: 0,
                                        close: false,
                                    });
                                }
                            }
                        }
                        frame::SessionFrame::StdoutClosed => {
                            // P16: the local stdout closes once — a
                            // downstream `| program` sees EOF the
                            // moment the remote child's stdout
                            // closes; with bytes pending the close is
                            // DEFERRED (the caller sees the pending
                            // bytes first, then the EOF) — the flush
                            // branch honors it
                            if stdout_live {
                                if let Some(p) = out_pending.as_mut() {
                                    p.close = true;
                                } else {
                                    log::master_debug("remote closed stream 0");
                                    procx::close(1);
                                    stdout_live = false;
                                }
                            }
                        }
                        frame::SessionFrame::StderrData(payload) => {
                            if stderr_live {
                                if let Some(p) = err_pending.as_mut() {
                                    p.buf.extend_from_slice(&payload);
                                } else {
                                    err_pending = Some(SinkPending {
                                        buf: payload,
                                        off: 0,
                                        close: false,
                                    });
                                }
                            }
                        }
                        frame::SessionFrame::StderrClosed => {
                            if stderr_live {
                                if let Some(p) = err_pending.as_mut() {
                                    p.close = true;
                                } else {
                                    log::master_debug("remote closed stream 1");
                                    procx::close(self.saved_stderr);
                                    stderr_live = false;
                                }
                            }
                        }
                        // code 26, remote to master: the child closed
                        // its own stdin while alive — close the local
                        // stdin (fd 0) and stop framing: the keyboard
                        // entry leaves the poll list with `kbd_live`.
                        // Idempotent behind `kbd_live`: if the TTY EOF
                        // fired too (both directions in one session)
                        // the second close is a no-op — the parser's
                        // lane monotonicity keeps the report to one
                        // frame regardless
                        frame::SessionFrame::StdinClosed => {
                            if kbd_live {
                                log::master_debug("child stdin closed, closing local stdin");
                                procx::close(0);
                                kbd_live = false;
                            }
                        }
                        // the keystroke data lane (code 23) never
                        // reaches the master's channel input — the
                        // parser's expected set rejects it (the
                        // keystroke direction is master to remote)
                        frame::SessionFrame::StdinData(_) => {}
                    },
                    Ok(None) => {
                        // the frame is in flight: resume on the
                        // next wake
                    }
                    Err(frame::FrameReadError::IncompleteHeaderRead { .. })
                    | Err(frame::FrameReadError::IncompletePayloadRead { .. }) => {
                        // P18: channel EOF — the remote's exit
                        // closed the channel; the in-flight frame
                        // (if any) is discarded (port design
                        // section 4.3).  The sinks are provably
                        // empty here: the read-side hold keeps the
                        // channel out of the read side while the
                        // pending is non-empty, so the EOF is read
                        // only on a wake where the caller's final
                        // lines are already out (D3) — this wake
                        // settles, no re-test
                        log::master_debug("channel EOF");
                        match death {
                            // the final lines are drained:
                            // settle on the remembered status
                            Some(o) => {
                                log::master_debug("step Session exit");
                                return o;
                            }
                            // the proxy's status is not yet known —
                            // break to the closeout (P18)
                            None => break,
                        }
                    }
                    Err(frame::FrameReadError::Eio(e)) => {
                        log::master_error(&format!("channel read failed: {}", procx::strerror(e)));
                        channel_dead = true;
                    }
                    Err(e) => {
                        // a lane protocol error (an out-of-set
                        // code, a length violation): the lane is
                        // untrusted — no more channel reads; the
                        // session settles through the normal
                        // P17/P18
                        log::master_error(&format!("channel protocol error: {e}"));
                        proto_dead = true;
                        channel_dead = true;
                    }
                }
            }

            // (2) proxy death — the master's session-end detector;
            // reaping site 4 (P17)
            if !channel_dead && list[4].is_some_and(|e| e.ready) {
                let _ = procx::read_some(self.chld_rd, &mut [0u8; 64]);
                match procx::waitpid_nb(self.pid) {
                    Some(st) => {
                        // the proxy exits with the remote session's
                        // status — the qrexec-client-vm convention;
                        // remembered: the in-flight frame and the
                        // channel's final lines finish first (D3)
                        death = Some(proxy_exit_closeout(st));
                    }
                    None => {
                        log::master_debug("step Session exit");
                        return Outcome::Code(124);
                    }
                }
            }

            // the remembered death settles once the lane is drained:
            // with the channel still in the read side the final lines
            // are coming — the channel-EOF arm above settles them;
            // with the lane protocol-dead (out of the read side)
            // nothing is left to drain — settle when the slot is
            // empty and the sinks' pending buffers are (the pending
            // bytes are the caller's own output — the flush branches
            // finish them first)
            if proto_dead && sender.empty() && out_pending.is_none() && err_pending.is_none() {
                if let Some(o) = death {
                    log::master_debug("step Session exit");
                    return o;
                }
            }

            // (3) keyboard → StdinData frames; EOF → StdinClosed (sent
            // at most once) and the TTY leaves the poll list.
            // The read runs only on a poll-ready TTY: an unguarded
            // read would block inside the loop and
            // starve the channel-EOF (P18) and death-wake (P17) branches
            // until the keyboard happened to end
            if !channel_dead && death.is_none() && list[5].is_some_and(|e| e.ready) {
                match source.read_stdin(0) {
                    Ok(frame::Either::Left(bytes)) => {
                        sender = match sender {
                            frame::FrameWriter::Empty(e) => e.frame_stdin(bytes),
                            frame::FrameWriter::InFlight(_) => {
                                unreachable!("prepare on a filled slot — the source exclusion regressed")
                            }
                        };
                    }
                    Ok(frame::Either::Right(close)) => {
                        // TTY EOF: the close frame, once; the TTY
                        // leaves the list
                        sender = match sender {
                            frame::FrameWriter::Empty(e) => e.frame_stdin(close),
                            frame::FrameWriter::InFlight(_) => {
                                unreachable!("prepare on a filled slot — the source exclusion regressed")
                            }
                        };
                        kbd_live = false;
                    }
                    Err(e) => {
                        // a fd-0 read anomaly (EINTR is re-read inside
                        // `read_some`): log and re-wake — this is the
                        // loop's last branch, so there is no flag to set
                        log::master_error(&format!("keyboard read failed: {}", procx::strerror(e)));
                    }
                }
            }
        }

        // P18 closeout: the remote's exit closed the channel, which ends
        // the proxy — reaping site 5.  Take the status non-blockingly; if
        // the proxy has not been reaped yet it needs a few milliseconds
        // of its own teardown after the channel goes (section 4.3.7) — so
        // this is the ONE blocking waitpid the program is allowed.  The
        // old spec's Q5 hang-kill contingency is recorded, not adopted
        // (section 4.3.7): its trigger is an observed configuration in
        // which the proxy never ends, and the default until then is the
        // plain blocking wait.  A blanket signal here would kill an
        // ordinary proxy mid-cleanup and report that self-inflicted
        // signal status as the session status (a signalable 131 instead
        // of the remote's own status).  No time-out polling anywhere.
        let settled = match procx::waitpid_nb(self.pid) {
            Some(st) => proxy_exit_closeout(st),
            None => proxy_exit_closeout(procx::waitpid_block(self.pid)),
        };
        log::master_debug("step Session exit");
        settled
    }
}

/// The session-end line (master side — unconditional): the proxy's own
/// exit status, annotated that the proxy exits
/// with the remote session's status (the qrexec-client-vm convention).
/// Every master session path that holds the waited status settles
/// through it, so the caller's journal gets the line before the
/// process itself ends.
fn proxy_exit_closeout(st: procx::WaitStatus) -> Outcome {
    log::master_info(&format!(
        "proxy exit status {} (== remote session status)",
        u8::from(Outcome::Child(st))
    ));
    Outcome::Child(st)
}

/// The §4.3.5 nonzero-confirmation settlement, shared by the
/// confirmation phase and the §4.3.4 fault paths (spec section 5.5
/// L2/L3): the log shape `remote: <msg>` — the failure class
/// the confirmation names — and the confirmation's code becomes the
/// master's own exit.
fn settle_conf(code: u16, msg: &[u8]) -> Outcome {
    let text = String::from_utf8_lossy(msg);
    log::master_error(&format!("remote: {text}"));
    Outcome::Code(code as u8)
}

/// Scrape the channel→master lane to EOF and judge whether the dead
/// remote's residue settles on a wire spec §3.4 confirmation.  Called from the
/// delivery write only — the one boot-phase position where the
/// wire spec §3.2.3 residue is readable whole (nothing has been read off the
/// lane yet).  Returns the parsed confirmation, or None.
fn scrape_confirmation(ch_r: RawFd, scratch: &mut [u8]) -> Option<(u16, Vec<u8>)> {
    let mut acc: Vec<u8> = Vec::new();
    loop {
        match procx::read_some(ch_r, scratch) {
            Ok(0) => break,
            Ok(m) => acc.extend_from_slice(&scratch[..m]),
            Err(_) => break,
        }
        if let Some((code, msg)) = frame::parse_confirmation(&acc) {
            return Some((code, msg.to_vec()));
        }
    }
    frame::parse_confirmation(&acc).map(|(c, m)| (c, m.to_vec()))
}

/// §4.3.4 pre-session channel-fault settlement (spec section 5.5
/// L2/L3): the proxy-death report, shared by all four pre-session
/// positions — the delivery write (the bootstrap) and the readiness
/// frame read, the exec-request write, the exec-reply read (the
/// handshake).  The lane is not read here (the wire spec §3.2.3 residue is
/// scraped at its own position — the delivery write, the one where
/// it is readable); the proxy's own death is the report — a refused
/// request (the real client's "Request refused") dies the proxy
/// with the channel empty — so the master reaps it (reaping site 2:
/// drain the death pipe, non-blocking `waitpid`, section 5.3) and
/// settles on the proxy's status; only when that status is also
/// unreadable (the defensive post-fork reap already took it — or
/// the proxy is still alive, the wrong-frame protocol-violation
/// case) does the wire spec §3.4 125 "no confirmation / the service did not
/// report" silence class rule.  `context` names the failed
/// position and the channel state — a closed channel (a write EPIPE, a
/// read EOF) or a wrong frame on the channel — and rides both
/// settlement lines.
fn proxy_death_report(chld_rd: RawFd, pid: libc::pid_t, context: &str) -> Outcome {
    // reaping site 2: the proxy-death reaping — a closed channel
    // (write EPIPE, read EOF) proves the proxy is gone and its
    // status is the report; a wrong frame on the channel is the dead
    // remote's residue (the proxy is gone — same report) or a
    // protocol violation (the proxy may be alive — the 125 class
    // below)
    let _ = procx::read_some(chld_rd, &mut [0u8; 64]);
    match procx::waitpid_nb(pid) {
        Some(st) => {
            log::master_error(&format!(
                "proxy died, status {}: {context}",
                u8::from(Outcome::Child(st))
            ));
            Outcome::Child(st)
        }
        None => {
            log::master_error(&format!("remote sent no confirmation: {context}"));
            Outcome::Code(125)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStringExt; // raw-byte test argvs

    /// The Appendix A corpus: an artifact of N = 1_048_576 bytes,
    /// no `-d` — wire spec §3.2.2's canonical single line.
    /// `$EUID` stays literal in the generated line (wire spec
    /// §3.2.1: bash's own variable; the master cannot know the
    /// remote's UID).  The session command does not appear on the
    /// line at all (wire spec §3.2.2): the tail is ` sh` (or
    /// ` sh -d`).
    #[test]
    fn appendix_a_golden_line() {
        let got = build_helper_line(1_048_576, false);
        assert_eq!(got, GOLDEN_NO_D);
        let got_d = build_helper_line(1_048_576, true);
        assert_eq!(
            got_d,
            format!(
                "{}{}",
                &GOLDEN_NO_D[..GOLDEN_NO_D.len() - " sh".len()],
                " sh -d"
            )
        );
    }

    const GOLDEN_NO_D: &str = r#"exec bash -c 'd=""; for b in /run/user/$EUID /tmp /var/tmp; do d=$(mktemp -d "$b/.bsh.XXXXXXXX" 2>/dev/null) && break; done; [ -z "$d" ] && { printf "\000\175\000\000\000\033""bootstrap failed: workspace"; exit 125; }; head -c "1048576" >"$d/b" || { printf "\000\175\000\000\000\031""bootstrap failed: payload"; exit 125; }; chmod 700 "$d/b" || { printf "\000\175\000\000\000\033""bootstrap failed: workspace"; exit 125; }; sz=$(wc -c <"$d/b" 2>/dev/null); [ "$sz" = "1048576" ] || { printf "\000\175\000\000\000\030""bootstrap failed: length"; exit 125; }; exec 3<"$d/b"; rm -f "$d/b" || { printf "\000\175\000\000\000\033""bootstrap failed: workspace"; exit 125; }; rmdir "$d" || { printf "\000\175\000\000\000\033""bootstrap failed: workspace"; exit 125; }; exec -a "qrsh" /proc/self/fd/3 -s "$@"' sh"#;

    #[test]
    fn parse_forms() {
        let ok = parse_args(&osvec(&["-d", "vm", "bash", "-c", "echo hi"])).unwrap();
        assert!(ok.debug);
        assert_eq!(ok.vm, OsString::from("vm"));
        assert_eq!(
            ok.cmd,
            vec![
                OsString::from("bash"),
                OsString::from("-c"),
                OsString::from("echo hi")
            ]
        );
        assert!(parse_args(&osvec(&["vm"])).is_err()); // no command args
        assert!(parse_args(&osvec(&[])).is_err());
        assert!(parse_args(&osvec(&["--exe"])).is_err()); // missing path
        let exe = parse_args(&osvec(&["--exe", "/tmp/x", "vm", "true"])).unwrap();
        assert_eq!(exe.exe.as_deref(), Some(OsStr::new("/tmp/x")));
    }

    /// Non-UTF-8 argv is raw-byte-legal (no UTF-8 check — the kernel
    /// judges at `execve`; wire spec §3.3, section 4.3.1): the
    /// `--exe` path and the command arguments carry arbitrary bytes.
    #[test]
    fn parse_raw_byte_argv() {
        let args: Vec<OsString> = vec![
            OsString::from("--exe"),
            // é + ☃ (UTF-8) followed by a lone 0xEF — not UTF-8
            OsString::from_vec(vec![0x61, 0xC3, 0xA9, 0xF0, 0x9F, 0x8C, 0x83, 0xEF]),
            OsString::from("vm"),
            // `tak` + a raw high byte
            OsString::from_vec(vec![0x74, 0x61, 0x6B, 0xC3, 0xAF]),
        ];
        let ok = parse_args(&args).unwrap();
        assert_eq!(
            ok.exe,
            Some(OsString::from_vec(vec![
                0x61, 0xC3, 0xA9, 0xF0, 0x9F, 0x8C, 0x83, 0xEF
            ]))
        );
        assert_eq!(
            ok.cmd,
            vec![OsString::from_vec(vec![0x74, 0x61, 0x6B, 0xC3, 0xAF])]
        );
    }

    fn osvec(v: &[&str]) -> Vec<OsString> {
        v.iter().map(|s| OsString::from(*s)).collect()
    }

    /// The wire spec §3.4 confirmation wire shape: `!H` code + `!I` len + msg.
    fn conf_wire(code: u16, msg: &[u8]) -> Vec<u8> {
        let mut w = Vec::new();
        w.extend_from_slice(&code.to_be_bytes());
        w.extend_from_slice(&(msg.len() as u32).to_be_bytes());
        w.extend_from_slice(msg);
        w
    }

    /// L2/L3 scrape: a dead remote's confirmation parked on the channel
    /// (then EOF) settles on the confirmation; a dead channel with
    /// nothing on it and a truncated one both settle on None (the 125
    /// "no confirmation" class).
    #[test]
    fn scrape_confirmation_roads() {
        let msg = b"bootstrap failed: length";
        let (rd, wr) = procx::pipe().unwrap();
        procx::write_all(wr, &conf_wire(125, msg)).unwrap();
        procx::close(wr);
        assert_eq!(
            scrape_confirmation(rd, &mut [0u8; 8]),
            Some((125, msg.to_vec()))
        );
        procx::close(rd);

        let (rd, wr) = procx::pipe().unwrap();
        procx::close(wr); // pure EOF: the wire spec §3.2.3 row 4 degradation
        assert_eq!(scrape_confirmation(rd, &mut [0u8; 8]), None);
        procx::close(rd);

        let (rd, wr) = procx::pipe().unwrap();
        procx::write_all(wr, b"\x00\x7e\x00").unwrap(); // mid-confirmation
        procx::close(wr); // then the channel dies: never becomes complete
        assert_eq!(scrape_confirmation(rd, &mut [0u8; 8]), None);
        procx::close(rd);
    }
}
