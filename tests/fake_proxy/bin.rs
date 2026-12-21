//! fake_proxy.rs — the fake qrexec-client-vm: the local stand-in
//! for the real proxy that the master-side suites run against
//! (spec section 5.5).
//!
//! One role, re-exec'd per session: the master's only direct child.
//! It consumes the bootstrap the master streams — the helper
//! LOGICAL line, byte-exact off the raw fd — then hands "the
//! remainder of the proxy's standard in" to the command untouched:
//! `exec /bin/bash -c <line>`, which mktemp's the staged artifact,
//! checks it against the published length, unlinks it, and
//! fileless-execs the remote role over the proxy's own stdio.  Exit
//! status propagates, mirroring qrexec (T9).
//!
//! Consumption rules (inherited from the real qubes.VMShell
//! service): physical lines until the command
//! is syntactically complete, judged at line boundaries with bash's
//! own state rules for this helper's legal form — a `'` opens a
//! region only the next unquoted `'` closes; a `"` likewise; outside
//! quotes a backslash hides the next character.  Each physical line
//! is read ONE BYTE PER.read(2): over-pulling would swallow stream
//! bytes past the line (the artifact payload follows the helper
//! line on the same socket, and the length row depends on every byte
//! surviving to the helper's head).  Completion is checked at
//! physical-line boundaries only: quote state mid-line is an
//! unfinished command, never read further.
//!
//! Opt-in lane-level hooks (bootstrap-suite L3/L2 basis):
//!   BSH_FAKE_CAPTURE=<path>   write the consumed logical line to
//!                             <path> before exec (verbatim bytes,
//!                             trailing newline included) — the
//!                             frozen-line basis of L3
//!   BSH_FAKE_TAMPER=short-n   rewrite `head -c "<N>"` in the consumed
//!                             line to a smaller N', so the staged
//!                             file ends up shorter than the
//!                             published length and the length row
//!                             fires — L2
//!   BSH_FAKE_TAMPER=<other>   hook fault: report to stderr, exit 1
//!
//! Wire contract: the qrsh protocol (main spec sections 1.2/5.5,
//! wire spec section 3.3);
//! the argv is unchanged from the real proxy (`<vm>
//! qubes.VMShell`); `<vm>` starting with "refuse" refuses — stderr
//! 'Request refused', exit 126 (the M4 class — the real proxy's
//! permission-denied status, which the master carries through).

use std::io::{ErrorKind, Write};
use std::time::{Duration, Instant};

fn read_byte() -> Option<u8> {
    let mut b = [0u8; 1];
    match unsafe { libc::read(0, b.as_mut_ptr() as *mut libc::c_void, 1) } {
        n if n > 0 => Some(b[0]),
        0 => None,
        _ => {
            let e = std::io::Error::last_os_error();
            if e.kind() == ErrorKind::Interrupted {
                return read_byte();
            }
            None
        }
    }
}

/// The quote region bash considers open at the end of buf (None =
/// the command is complete, else the quote character).  The state
/// rules above, applied byte-wise.
fn open_quote_chars(buf: &[u8]) -> Option<u8> {
    let mut in_q: Option<u8> = None;
    let mut i = 0;
    while i < buf.len() {
        let c = buf[i];
        match in_q {
            Some(q) => {
                if c == q {
                    in_q = None;
                }
            }
            None => match c {
                0x27 => in_q = Some(c), // '
                0x22 => in_q = Some(c), // "
                0x5c => {
                    i += 1; // backslash hides the next char
                }
                _ => {}
            },
        }
        i += 1;
    }
    in_q
}

/// One physical line off raw fd 0, byte for byte; fd 0 sits exactly
/// where the line ended (the read stops at the newline, inclusive).
fn read_physical_line() -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(byte) = read_byte() {
        out.push(byte);
        if byte == b'\n' {
            return out;
        }
    }
    out
}

/// Consume the command as one LOGICAL line: physical lines until the
/// quote-state rules judge it complete.  On unclean EOF the consumed
/// bytes are returned as-is (an empty command is refused below).
fn read_logical_line() -> Vec<u8> {
    let mut buf = Vec::new();
    loop {
        let line = read_physical_line();
        if line.is_empty() {
            return buf;
        }
        buf.extend_from_slice(&line);
        if open_quote_chars(&buf).is_none() {
            return buf;
        }
    }
}

// ------------------------------------------------------------------
// the scripted-peer mode (Extended test plan §3.2): a hook set that
// replaces the helper's exec — the fake proxy speaks the channel
// directly, sending a fixed script as "the remote" and capturing
// everything the master writes back.  Env:
//   BSH_FAKE_SCRIPT=<path>          the bytes the peer sends
//   BSH_FAKE_SCRIPT_CAPTURE=<path>  append the master's writes here
//   BSH_FAKE_SCRIPT_EXIT=<n>        the peer's exit status (def 0)
//   BSH_FAKE_SCRIPT_QUIET=<ms>      idle drain window (def 200)
//   BSH_FAKE_SCRIPT_HOLD=1          drain to stdin EOF (the 125-silence
//                                   arm's lifecycle), no idle exit
//   BSH_FAKE_SCRIPT_DONE=<path>     written as the peer exits — the
//                                   capture-complete signal for the
//                                   driver (no read-before-exit race)
// ------------------------------------------------------------------

/// The artifact length the helper line publishes (`head -c "<N>"`).
fn published_n(line: &[u8]) -> Option<u64> {
    const NEEDLE: &[u8] = b"head -c \"";
    let start = line.windows(NEEDLE.len()).position(|w| w == NEEDLE)?;
    let ds = start + NEEDLE.len();
    let de = ds + line[ds..].iter().position(|b| *b == b'"')?;
    let mut n: u64 = 0;
    for d in &line[ds..de] {
        if !d.is_ascii_digit() {
            return None;
        }
        n = n * 10 + u64::from(d - b'0');
    }
    Some(n)
}

fn write_all_fd(fd: i32, mut buf: &[u8]) {
    while !buf.is_empty() {
        let n = unsafe { libc::write(fd, buf.as_ptr() as *const libc::c_void, buf.len()) };
        if n > 0 {
            buf = &buf[n as usize..];
        } else if n < 0 {
            if std::io::Error::last_os_error().kind() == ErrorKind::Interrupted {
                continue;
            }
            break; // EPIPE: the master's read end is gone
        } else {
            break;
        }
    }
}

fn discard_n(fd: i32, mut n: u64) {
    let mut buf = [0u8; 65536];
    while n > 0 {
        let want = n.min(buf.len() as u64) as usize;
        let r = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, want) };
        if r > 0 {
            n -= r as u64;
        } else if r < 0 {
            if std::io::Error::last_os_error().kind() == ErrorKind::Interrupted {
                continue;
            }
            break;
        } else {
            break; // EOF
        }
    }
}

enum Drain {
    Timeout,
    Eof,
    Data(usize),
    Err,
}

/// One `poll`+`read` on `fd`, EINTR retried in place: the peer's only
/// blocking primitive, so a silent channel can never wedge it past the
/// caller's timeout.
fn poll_read_timeout(fd: i32, buf: &mut [u8], timeout_ms: i64) -> Drain {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let r = loop {
        let t = if timeout_ms < 0 {
            -1
        } else {
            timeout_ms as libc::c_int
        };
        let r = unsafe { libc::poll(&mut pfd, 1, t) };
        if r < 0 && std::io::Error::last_os_error().kind() == ErrorKind::Interrupted {
            continue;
        }
        break r;
    };
    if r < 0 {
        return Drain::Err;
    }
    if r == 0 {
        return Drain::Timeout;
    }
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n < 0 {
            if std::io::Error::last_os_error().kind() == ErrorKind::Interrupted {
                continue;
            }
            return Drain::Err;
        }
        return if n == 0 { Drain::Eof } else { Drain::Data(n as usize) };
    }
}

fn hand_to_script(line: &[u8], script_path: &str) -> ! {
    let script = std::fs::read(script_path)
        .unwrap_or_else(|e| panic!("BSH_FAKE_SCRIPT read {script_path}: {e}"));
    let exit_code: i32 = std::env::var("BSH_FAKE_SCRIPT_EXIT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let quiet_ms: i64 = std::env::var("BSH_FAKE_SCRIPT_QUIET")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(200);
    let hold = std::env::var("BSH_FAKE_SCRIPT_HOLD")
        .ok()
        .map(|s| s == "1")
        .unwrap_or(false);
    let capture = std::env::var("BSH_FAKE_SCRIPT_CAPTURE")
        .ok()
        .filter(|s| !s.is_empty());

    // 1. discard the artifact: the master streams it after the helper
    //    line, and a peer that does not consume it wedges the master on
    //    a full pipe before the channel phase begins
    if let Some(n) = published_n(line) {
        discard_n(0, n);
    }
    // 2. the script bytes to the channel (the peer's stdout)
    write_all_fd(1, &script);
    // 3. drain stdin, capturing every byte; exit per lifecycle
    let mut cap = capture
        .as_ref()
        .and_then(|p| std::fs::OpenOptions::new().create(true).append(true).open(p).ok());
    let mut buf = [0u8; 4096];
    let mut last = Instant::now();
    loop {
        let timeout_ms = if hold {
            -1
        } else {
            let idle = Duration::from_millis(quiet_ms as u64).saturating_sub(last.elapsed());
            if idle.is_zero() {
                break; // idle window expired
            }
            idle.as_millis() as i64
        };
        match poll_read_timeout(0, &mut buf, timeout_ms) {
            Drain::Timeout | Drain::Eof | Drain::Err => break,
            Drain::Data(n) => {
                if let Some(f) = &mut cap {
                    let _ = f.write_all(&buf[..n]);
                }
                last = Instant::now();
            }
        }
    }
    // the done marker (Extended test plan §3.2): the drain loop has
    // ended, so the capture is complete; signal it before exiting so
    // the driver reads the capture without racing the peer's exit.
    if let Ok(done) = std::env::var("BSH_FAKE_SCRIPT_DONE") {
        if !done.is_empty() {
            let _ = std::fs::write(&done, format!("{exit_code}\n"));
        }
    }
    std::process::exit(exit_code);
}

fn main() {
    let vm = std::env::args().nth(1).unwrap_or_default();
    let mut line = read_logical_line();
    if line.is_empty() {
        std::process::exit(1);
    }
    if vm.starts_with("refuse") {
        eprintln!("Request refused");
        std::process::exit(126);
    }
    // the section 5.5 hooks: capture the frozen line and apply the
    // lane-level tamper, both AFTER the line is off stdin and BEFORE
    // the exec (the delivered line is the only thing that moves from
    // here to the helper's shell)
    if let Ok(capture) = std::env::var("BSH_FAKE_CAPTURE") {
        if !capture.is_empty() {
            if let Err(e) = std::fs::write(&capture, &line) {
                eprintln!("BSH_FAKE_CAPTURE=hook fault: {e}");
                std::process::exit(1);
            }
        }
    }
    // the scripted-peer mode (Extended test plan §3.2): replaces the
    // helper's exec — the peer speaks the channel directly.  Mutually
    // exclusive with the tamper hook (a tampered length mis-counts the
    // artifact discard).
    if let Ok(script) = std::env::var("BSH_FAKE_SCRIPT") {
        if !script.is_empty() {
            if let Ok(t) = std::env::var("BSH_FAKE_TAMPER") {
                if !t.is_empty() {
                    eprintln!("BSH_FAKE_SCRIPT excludes BSH_FAKE_TAMPER");
                    std::process::exit(1);
                }
            }
            hand_to_script(&line, &script);
        }
    }
    if let Ok(tamper) = std::env::var("BSH_FAKE_TAMPER") {
        if tamper == "short-n" {
            const NEEDLE: &[u8] = b"head -c \"";
            assert!(
                line.len() > NEEDLE.len(),
                "hook fault: line shorter than the needle"
            );
            let start = line
                .windows(NEEDLE.len())
                .position(|w| w == NEEDLE)
                .expect("BSH_FAKE_TAMPER=hook fault: no head -c length");
            let digits_start = start + NEEDLE.len();
            let digits_end = line[digits_start..]
                .iter()
                .position(|b| *b == b'"')
                .expect("BSH_FAKE_TAMPER=hook fault: unterminated length");
            let digits = &line[digits_start..digits_start + digits_end];
            let n: u64 = digits
                .iter()
                .fold(0u64, |acc, d| acc * 10 + u64::from(d - b'0'));
            let small = (n / 2).to_string().into_bytes();
            line.splice(
                digits_start..digits_start + digits_end,
                small.iter().copied(),
            );
        } else if !tamper.is_empty() {
            eprintln!("BSH_FAKE_TAMPER=unknown kind {tamper:?}");
            std::process::exit(1);
        }
    }
    hand_to_bash(&line)
}

/// Exec `/bin/bash -c <line>` in place (the proxy IS the helper's
/// shell from here on; its exit status is the session's).  Every fd
/// beyond stdio goes CLOEXEC first: the child receives only 0/1/2,
/// and the whole no-trace/session-tree behavior the suites assert
/// on holds only if the exec leaks no inherited ends (a leaked
/// master-output pipe would hold the driver's drainers open, for
/// example).
fn cloexec_beyond_stdio() {
    for fd in 3..=4096 {
        let fl = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if fl >= 0 {
            let _ = unsafe { libc::fcntl(fd, libc::F_SETFD, fl | libc::FD_CLOEXEC) };
        }
    }
}

fn hand_to_bash(line: &[u8]) {
    cloexec_beyond_stdio();
    let script =
        String::from_utf8(line.to_vec()).expect("the helper line is utf-8 by construction");
    // argv[0] must be the plain name, not the path: execv already
    // carries the path, and passing it twice makes bash interpret the
    // quoted copy as a command word (`bash bash -c ...`)
    let argv = [
        std::ffi::CString::new("bash").expect("argv0"),
        std::ffi::CString::new("-c").expect("-c"),
        std::ffi::CString::new(script.as_str()).expect("the script"),
    ];
    let ptrs: Vec<*const libc::c_char> = argv
        .iter()
        .map(|a| a.as_ptr())
        .chain(std::iter::once(std::ptr::null()))
        .collect();
    let exe = std::ffi::CString::new("/bin/bash").expect("bash path");
    unsafe { libc::execv(exe.as_ptr(), ptrs.as_ptr()) };
    // execv returns only on failure
    eprintln!(
        "fake proxy: exec /bin/bash failed: {}",
        std::io::Error::last_os_error()
    );
    std::process::exit(1);
}
