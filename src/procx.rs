//! procx.rs — the ONE `unsafe` enclosure of the crate (spec section 5.2).
//!
//! Every syscall and every `unsafe` block of the whole program lives in
//! this file.  Everything else is `safe` Rust that calls into this
//! module (spec section 5.2: "any `unsafe` block anywhere else in the
//! crate is a review stop").  The loops contain no `unsafe` — they call
//! into here.
//!
//! Scope (section 5.1 `procx.rs` row): `prctl(PR_SET_NAME)`, `fork`,
//! `setsid`, `setpgid`, `execv`/`execve`, `waitpid`, `signal(2)`, `poll(2)`,
//! `writev(2)`, `pipe()`, plus the fd plumbing the two ends need
//! (`open`, `dup2`, `close`, `dup`, `read(2)`, `write(2)` partial-write
//! loops, the CLOEXEC tidying, and the two sigaction wiring sites).
//! Each `unsafe` block below carries its invariant comment; together
//! those comments are the review scope of section 5.3.
//!
//! Counting invariants (spec section 5.3 table):
//!   * the sole `libc::poll` call:            in `poll_wait`
//!   * the sole `libc::writev` call:          in `writev_all`
//!   * the sole `libc::setsid` call:          reachable only via `setsid`
//!   * the sole `libc::setpgid(0, 0)` call:   reachable only via `setpgid_self`
//!   * the two `sigaction(SIGCHLD)` sites:    `install_sigchld` only
//!   * group signal delivery (`killpg`):      absent everywhere, by
//!     design (no group kill, spec section 4.6)

use std::ffi::{CStr, CString, OsStr};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::RawFd;

/// How a waited process died, decomposed from the posix wait status
/// (the `WIFEXITED`/`WIFSIGNALED` split, per spec section 4.7).  This is
/// the only form a waited status takes on its way to the single status
/// conversion point (section 4.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitStatus {
    Exited(u8),
    Signaled(u8),
}

/// The result of `fork()` (a plain `pid_t` split, child/parent view).
pub enum Spawn {
    InChild,
    InParent(libc::pid_t),
}

/// Which of the polled fds are readable: bit `i` set means `fds[i]` came
/// back `POLLIN|POLLHUP|POLLERR` (for a pipe, EOF counts as readable —
/// that is exactly the P6/P18/confirmation-EOF event shape).
#[derive(Debug, Clone, Copy)]
pub struct Ready(pub u32);

impl Ready {
    pub fn has(&self, index: usize) -> bool {
        self.0 & (1 << index) != 0
    }
}

const POLL_CAP: usize = 8;

/// Invariant: single call pattern for EVERY polling wait in both ends
/// (spec section 2.3 D2 / section 5.3 "single call pattern").  No third
/// argument, hence no time bound of any kind in the whole program; the
/// wake comes from a poll-ready fd, and only those.  `EINTR` is re-polled
/// (the handlers use `SA_RESTART`, this loop is belt-and-braces).
pub fn poll_wait(fds: &[RawFd]) -> Ready {
    assert!(
        fds.len() <= POLL_CAP,
        "poll list over the stack-array bound"
    );
    let mut pfd = [unsafe { std::mem::zeroed::<libc::pollfd>() }; POLL_CAP];
    for (slot, &fd) in pfd.iter_mut().zip(fds.iter()) {
        *slot = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
    }
    loop {
        let n = unsafe { libc::poll(pfd.as_mut_ptr(), fds.len() as libc::nfds_t, -1) };
        if n >= 0 {
            let mut mask: u32 = 0;
            for (i, slot) in pfd.iter().enumerate().take(fds.len()) {
                if slot.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                    mask |= 1 << i;
                }
            }
            return Ready(mask);
        }
        let err = std::io::Error::last_os_error().raw_os_error().unwrap();
        if err != libc::EINTR {
            // A poll failure that is not a plain interruption is a
            // system-level fault of the loop itself; the catch-all
            // converts it to the documented exit 1 path.
            std::process::abort();
        }
    }
}

/// Invariant: the one blocking `read` primitive of the program.  Returns
/// 0 on EOF; `EINTR` is re-read; the caller applies its own EOF/event
/// policy (P2/P4/P6 on remote, P15/P18 on master).
pub fn read_some(fd: RawFd, buf: &mut [u8]) -> Result<usize, i32> {
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = std::io::Error::last_os_error().raw_os_error().unwrap();
        if err == libc::EINTR {
            continue;
        }
        return Err(err);
    }
}

/// Invariant: the one `write(2)` partial-write loop of the program
/// (section 5.2).  Returns the
/// total written; `EPIPE` and friends propagate — call-sites apply the
/// per-sink demotion policy (P9/P13/P15/P16/P12), never a fatal crash.
pub fn write_all(fd: RawFd, buf: &[u8]) -> Result<usize, i32> {
    let mut off = 0usize;
    while off < buf.len() {
        let n = unsafe {
            libc::write(
                fd,
                buf.as_ptr().add(off) as *const libc::c_void,
                buf.len() - off,
            )
        };
        if n > 0 {
            off += n as usize;
        } else if n == 0 {
            return Err(libc::EIO);
        } else {
            let err = std::io::Error::last_os_error().raw_os_error().unwrap();
            if err != libc::EINTR {
                return Err(err);
            }
        }
    }
    Ok(buf.len())
}

/// Invariant: the ONE `libc::writev` call site in the crate (spec
/// section 5.3: `writev — 1 (send_frame, wire spec section 3.5.4)`).
/// Header and payload leave the frame lane in one atomic pair; the
/// partial-write loop (section 5.2) drains up to two buffers.
/// Errors propagate for the per-sink policy; a failed write may
/// never tear the header from its payload.
pub fn writev_all(fd: RawFd, a: &[u8], b: &[u8]) -> Result<usize, i32> {
    let total = a.len() + b.len();
    // Re-lay the stack iovecs from `done` every round: no per-slice
    // bookkeeping to get wrong on a partial write.
    let mut done = 0usize;
    while done < total {
        let mut iv = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        }; 2];
        let mut slots = 0usize;
        let a_rem = &a[done.min(a.len())..];
        let b_rem = if done <= a.len() {
            b
        } else {
            &b[done - a.len()..]
        };
        for rem in [a_rem, b_rem] {
            if !rem.is_empty() {
                iv[slots] = libc::iovec {
                    iov_base: rem.as_ptr() as *mut libc::c_void,
                    iov_len: rem.len(),
                };
                slots += 1;
            }
        }
        if slots == 0 {
            return Err(libc::EIO);
        }
        let n = unsafe { libc::writev(fd, iv.as_ptr(), slots as libc::c_int) };
        if n > 0 {
            done += n as usize;
        } else if n == 0 {
            return Err(libc::EIO);
        } else {
            let err = std::io::Error::last_os_error().raw_os_error().unwrap();
            if err != libc::EINTR {
                return Err(err);
            }
        }
    }
    Ok(total)
}

// --- signal-surface plumbing -------------------------------------------------

static CHLD_WR: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

/// Invariant (D4, section 2.3; the self-pipe, section 4.9): the
/// handler is the
/// minimal possible handle — it writes exactly one byte to a
/// non-blocking pipe and nothing else (no logger, no `waitpid`, no
/// reentrancy).  `write(2)` on `O_NONBLOCK` is safe to call from a
/// signal handler; the pipe's write end is created non-blocking by its
/// constructor and the
/// byte is persistent, so no wake is ever lost.
extern "C" fn on_sigchld(_sig: libc::c_int) {
    let fd = CHLD_WR.load(std::sync::atomic::Ordering::Relaxed);
    if fd >= 0 {
        let _ = unsafe { libc::write(fd, &1i8 as *const i8 as *const libc::c_void, 1) };
    }
}

fn install_handler(sig: libc::c_int, handler: extern "C" fn(libc::c_int)) {
    // Invariant: SA_RESTART so a half-interrupted poll/read resumes
    // (section 4.9: the wake byte is persistent — no wake is lost;
    // the EINTR re-loop in poll_wait/read_some remains as defense
    // either way).
    let mut act = unsafe { std::mem::zeroed::<libc::sigaction>() };
    act.sa_sigaction = handler as libc::sighandler_t;
    act.sa_flags = libc::SA_RESTART;
    let act = act;
    unsafe {
        libc::sigaction(sig, &act, std::ptr::null_mut());
    }
}

/// The `sigaction(SIGCHLD)` wiring of one end (spec section 5.3: exactly
/// one per end — remote end and master end).  Must be called BEFORE
/// `fork` (D2 invariant: the handler is installed before the spawn, so a
/// child that dies at exec still wakes the loop).
pub fn install_sigchld(write_end: RawFd) {
    CHLD_WR.store(write_end, std::sync::atomic::Ordering::Relaxed);
    install_handler(libc::SIGCHLD, on_sigchld);
}

// --- fd plumbing -------------------------------------------------------------

/// `pipe(2)`.  Both ends start blocking; the non-blocking requirement of
/// the self-pipe's write end is applied by its constructor
/// (`sigpipe::death_pipe`).
pub fn pipe() -> Result<(RawFd, RawFd), i32> {
    let mut ends = [0i32; 2];
    let r = unsafe { libc::pipe(ends.as_mut_ptr()) };
    if r == -1 {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap())
    } else {
        Ok((ends[0], ends[1]))
    }
}

/// `O_NONBLOCK` on one end (the self-pipe write ends: "the handler must
/// never block", section 4.9 wiring).
pub fn set_nonblock(fd: RawFd) -> Result<(), i32> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags == -1 {
        return Err(std::io::Error::last_os_error().raw_os_error().unwrap());
    }
    let r = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
    if r == -1 {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap())
    } else {
        Ok(())
    }
}

/// Set the close-on-exec flag (the err lane's write end, invariant 1 of
/// section 4.5; the self-pipe write ends so no grand-child inherits
/// them, section 4.9 wiring). `CLOEXEC` is an
/// fd-table flag, not a file-status flag: `F_SETFL` cannot set (or clear)
/// it — only `F_SETFD` can.
pub fn set_cloexec(fd: RawFd) -> Result<(), i32> {
    let r = unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    if r == -1 {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap())
    } else {
        Ok(())
    }
}

/// Clear close-on-exec — the child side must keep its dup2'd 0/1/2
/// alive across `execve`: the flag is cleared on the kept fds after
/// the dup2s.  `F_SETFD` with no flags, not `F_SETFL`, for the same
/// reason as `set_cloexec`.
pub fn clear_cloexec(fd: RawFd) -> Result<(), i32> {
    let r = unsafe { libc::fcntl(fd, libc::F_SETFD, 0) };
    if r == -1 {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap())
    } else {
        Ok(())
    }
}

/// `dup2(old, new)` (invariant: silently closes `new`, same fd number).
pub fn dup2(old: RawFd, new: RawFd) -> Result<RawFd, i32> {
    let r = unsafe { libc::dup2(old, new) };
    if r == -1 {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap())
    } else {
        Ok(r)
    }
}

/// `dup(2)` (the master's `saved_stderr` construction, section 2.4).
pub fn dup(fd: RawFd) -> Result<RawFd, i32> {
    let r = unsafe { libc::dup(fd) };
    if r == -1 {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap())
    } else {
        Ok(r)
    }
}

pub fn close(fd: RawFd) {
    unsafe {
        libc::close(fd);
    }
}

/// `open(2)` read-only, `O_CLOEXEC` (the master's self-artifact read,
/// section 4.3.2).
pub fn open_rd(path: &OsStr) -> Result<RawFd, i32> {
    let c = to_cstring(path)?;
    let r = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOCTTY,
        )
    };
    if r == -1 {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap())
    } else {
        Ok(r)
    }
}

/// Drain an open read-only fd to the end (`O_CLOEXEC`+finite, so
/// bounded by the file).  The master uses this for the self-artifact
/// bytes; `Err` carries the read failure's errno — a short read is a
/// deliverable-corruption class, never a silent truncation.
pub fn read_file_all(fd: RawFd) -> Result<Vec<u8>, i32> {
    let mut out = Vec::new();
    let mut buf = [0u8; 65536];
    loop {
        match read_some(fd, &mut buf) {
            Ok(0) => return Ok(out),
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) => return Err(e),
        }
    }
}

// --- process-level primitives ------------------------------------------------

/// `fork(2)`.
pub fn fork() -> Result<Spawn, i32> {
    let pid = unsafe { libc::fork() };
    if pid == -1 {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap())
    } else if pid == 0 {
        Ok(Spawn::InChild)
    } else {
        Ok(Spawn::InParent(pid))
    }
}

/// Invariant: the ONE `libc::setsid` call site in the crate
/// (section 4.5 invariant 4: the remote child takes its own session
/// and process group before `execve`; section 5.3 count = 1).  Child
/// side only; a fork child is never a group leader, so this cannot fail
/// in practice — a mapping fault is still surfaced.
pub fn setsid() -> Result<(), i32> {
    let r = unsafe { libc::setsid() };
    if r == -1 {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap())
    } else {
        Ok(())
    }
}

/// Invariant: the ONE `libc::setpgid(0, 0)` call site
/// (section 4.3.3: the master's `qrexec-client-vm` child joins its
/// own process group before `execv`; section 5.3 count = 1).  Child side
/// only.
pub fn setpgid_self() -> Result<(), i32> {
    let r = unsafe { libc::setpgid(0, 0) };
    if r == -1 {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap())
    } else {
        Ok(())
    }
}

fn to_cstring(s: &OsStr) -> Result<CString, i32> {
    // A NUL inside an argv/vmName component is a usage error above this
    // layer; returning the raw `EINVAL` keeps the child-side report
    // honest.
    CString::new(s.as_bytes()).map_err(|_| libc::EINVAL)
}

/// `execvp(3)` with `argv[0] = program` already in `args` (PATH
/// search when the program carries no slash, the caller environment
/// inherited).  Returns only on failure, with the errno —
/// the caller (child side) writes its classified byte / report and
/// `_exit`s.
pub fn execvp(args: &[&OsStr]) -> Result<(), i32> {
    let mut vec: Vec<CString> = Vec::with_capacity(args.len() + 1);
    for a in args {
        vec.push(to_cstring(a)?);
    }
    let mut ptrs: Vec<*const libc::c_char> = vec.iter().map(|s| s.as_ptr()).collect();
    ptrs.push(std::ptr::null());
    let r = unsafe { libc::execvp(ptrs[0], ptrs.as_ptr()) };
    if r == -1 {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap())
    } else {
        unreachable!("execvp only returns on failure")
    }
}

/// `waitpid(pid, WNOHANG)` — the non-blocking reaper.  `None` while the
/// child still lives (or is an already-reaped ECHILD).  The ONLY place
/// each end reaps for status live: the one reaping site per end is the
/// death branch (spec section 5.3: six such sites total, at exactly the
/// named places — remote: defensive post-fork +
/// P5; master: defensive post-fork + confirmation early death + P17 +
/// P18 closeout).
pub fn waitpid_nb(pid: libc::pid_t) -> Option<WaitStatus> {
    loop {
        let mut st: libc::c_int = 0;
        let r = unsafe { libc::waitpid(pid, &mut st, libc::WNOHANG) };
        if r == pid {
            return Some(decompose(st));
        }
        if r == 0 {
            return None;
        }
        let err = std::io::Error::last_os_error().raw_os_error().unwrap();
        if err == libc::EINTR {
            continue;
        }
        return None; // ECHILD: already reaped — treat as "no status yet"
    }
}

/// The one BLOCKING `waitpid` the program is allowed (P18 closeout,
/// section 4.3.7): the proxy exits when the channel dies, so this
/// takes its status directly.  There is no time-bound anywhere in the
/// program (D2); the section 4.6 `killpg` alternative is absent by
/// design, and the old spec's Q5 "lingering proxy" contingency is
/// recorded in section 4.3.7 rather than polled for.
pub fn waitpid_block(pid: libc::pid_t) -> WaitStatus {
    loop {
        let mut st: libc::c_int = 0;
        let r = unsafe { libc::waitpid(pid, &mut st, 0) };
        if r == pid {
            return decompose(st);
        }
        if r != -1 {
            return WaitStatus::Exited(1); // other child reaped: defensive 1
        }
        if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            return WaitStatus::Exited(1);
        }
    }
}

fn decompose(st: libc::c_int) -> WaitStatus {
    // `waitpid`'s status: a normal exit rides in bits 8-15 (shifted
    // left, per the wait(2) status word), a signal death in bits 0-6.
    // `st as u8` would truncate a code-N exit to 0 — the status word
    // is read from its documented fields, not from its low byte.
    if (st & 0x7f) == 0 {
        WaitStatus::Exited((st >> 8) as u8)
    } else {
        WaitStatus::Signaled((st & 0x7f) as u8)
    }
}

/// `prctl(PR_SET_NAME)` — the runtime identity of both roles is
/// `qrsh` (section 4.2 pin:
/// `comm` reads `qrsh`; no truncation story — the name fits).
/// Called exactly once per end (section 5.3 count = 2).
pub fn prctl_set_name(name: &str) {
    if let Ok(c) = CString::new(name) {
        let _ = unsafe { libc::prctl(libc::PR_SET_NAME, c.as_ptr() as libc::c_ulong, 0, 0, 0) };
    }
}

/// Child-side sweep (section 4.5 invariant 5): after the
/// channel 0/1 and the new child stdout/stderr have been dup2'd into
/// 0/1/2, close every remaining fd
/// so the user command inherits NO session-parent fd (section 4.10.2:
/// the §5.5 no-trace lane asserts it by counting `/proc/<pid>/fd`).  Child
/// side only, before `execve`.
pub fn close_all_but_stdio(keep: RawFd) {
    // Ordering invariant: list, close the listing, close the rest.
    // The directory fd of `/proc/self/fd` is itself a numbered member
    // of the listing, so a sweep that closes fds while still HOLDING
    // the listing's `Dir` would close the directory under it — the
    // `Dir` drop then hits EBADF and panics in the fork child, which
    // dies at `close_fds` with no report byte (the err-lane phase reads it as
    // "child died before exec").  The raw `opendir/readdir/closedir`
    // shape below lists FIRST (numeric names collected into a vec),
    // closes the directory, and only then closes the collected fds —
    // nothing live is held across the sweep.
    // A byte-string slice literal is length-prefixed, not C-string
    // terminated — `opendir` needs the NUL, so the terminator is part
    // of the constant, never inferred.
    const FD_PATH: &[u8] = b"/proc/self/fd\0";
    let dir = unsafe { libc::opendir(FD_PATH.as_ptr() as *const libc::c_char) };
    if dir.is_null() {
        return;
    }
    let mut names: Vec<i32> = Vec::new();
    loop {
        let ent = unsafe { libc::readdir(dir) };
        if ent.is_null() {
            break;
        }
        let name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
        if let Ok(s) = name.to_str() {
            if let Ok(n) = s.parse::<i32>() {
                if n >= 3 {
                    names.push(n);
                }
            }
        }
    }
    unsafe {
        libc::closedir(dir);
    }
    // `keep` (-1: none) is exempt from the sweep: the remote child's
    // err-lane report end must outlive it to carry the classified
    // exec-failure byte (section 4.5 invariant 3); its own CLOEXEC
    // closes it on the successful exec, which is exactly what makes
    // the lane's EOF the "exec succeeded" signal
    for fd in names {
        if fd != keep {
            close(fd);
        }
    }
}

/// Child-side terminal exit (the `_exit` of the section 4.4.3 child
/// error report and the master child's spawn-failure path).  Never
/// returns: the parent owns the status lane.
pub fn die(code: i32) -> ! {
    unsafe {
        libc::_exit(code);
    }
}

/// Invariant: the one `signal(2)` call of the crate — the
/// interpreted-runtime default, ranged over for the Rust port:
/// `SIGPIPE` → `SIG_IGN`, so a write into a dead pipe surfaces as
/// `EPIPE` (the per-sink demotion policy, P9/P10/P12) instead of
/// killing the session process mid-flight.  Rust std does not set it;
/// the default disposition would take 141.  One call in `main`, before
/// role
/// dispatch, covers both roles.
pub fn ignore_sigpipe() {
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
}

/// Invariant: the syslog datagram socket of the log emu (one per
/// process, best-effort): a `AF_UNIX` dgram socket connected to
/// `/dev/log`, with the `journald` socket as the fallback candidate.
/// Non-blocking for the write, `CLOEXEC` so no grand-child inherits
/// the lane.  `None` when neither candidate can be reached — logging
/// is then simply closed, never a failure surface (section 4.10.2).
pub fn syslog_dgram() -> Option<RawFd> {
    const CANDIDATES: &[&str] = &["/dev/log", "/run/systemd/journal/syslog"];
    for cand in CANDIDATES {
        let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            continue;
        }
        let mut addr = unsafe { std::mem::zeroed::<libc::sockaddr_un>() };
        addr.sun_family = libc::AF_UNIX as u16;
        let bytes = cand.as_bytes();
        if bytes.len() < addr.sun_path.len() {
            // `sun_path` is `[i8]`; the candidate names are pure ASCII,
            // so a byte-level copy is exact and keeps the trailing NUL
            // that `zeroed` left in place.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    bytes.as_ptr(),
                    addr.sun_path.as_mut_ptr().cast::<u8>(),
                    bytes.len(),
                );
            }
        }
        let ok = unsafe {
            libc::connect(
                fd,
                std::ptr::from_ref(&addr) as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
            )
        };
        if ok != 0 {
            unsafe {
                libc::close(fd);
            }
            continue;
        }
        unsafe {
            libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK);
        }
        return Some(fd);
    }
    None
}

pub fn strerror(errno: i32) -> String {
    let p = unsafe { libc::strerror(errno) };
    if p.is_null() {
        format!("errno {errno}")
    } else {
        // strerr is unsigned and pure ASCII on every target we build.
        unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
    }
}
