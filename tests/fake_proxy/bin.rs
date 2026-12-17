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

use std::io::ErrorKind;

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
