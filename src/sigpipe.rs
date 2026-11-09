//! sigpipe.rs — the self-pipe (section 4.9).
//!
//! The SIGCHLD death pipe (both ends) is a pipe pair whose WRITE end
//! is non-blocking (the handler must never block) and CLOEXEC (no
//! grand-child inherits it), wired to the one-byte handler (safe to
//! call from a signal handler: a single `write(2)` and nothing else)
//! in `procx` before the fork.  The write end never enters a
//! `poll` list; the read end is the uniform wake fd of the loop
//! (the spec section 4.9 "never in poll list").  `signalfd(2)` stays
//! rejected as there (batch semantics, mask surgery): Rust is not an
//! excuse to reach for the first kernel facility.  There is no other
//! self-pipe any more: signals are a master-local event, and no
//! signal lane crosses the channel (spec section 4.3.6; the master's
//! stream-1 lane is no-traffic, wire spec section 3.5.2).

use std::os::unix::io::RawFd;

/// Invariant: the death self-pipe of one end, and its SIGCHLD wiring
/// (spec section 5.3: two `sigaction(SIGCHLD)` sites total — one per
/// end; handler writes 1 byte — D4).  Call BEFORE `fork`: a child that
/// dies at exec still wakes the loop; the loop follows with one
/// defensive `waitpid(WNOHANG)`.
pub fn death_pipe() -> (RawFd, RawFd) {
    let (rd, wr) = match crate::procx::pipe() {
        Ok(p) => p,
        Err(e) => {
            // A self-pipe that cannot be born is a loop that cannot
            // exist; the catch-all takes the documented exit 1 path
            // (this message is the payload it reports).
            panic!("death pipe: {}", crate::procx::strerror(e));
        }
    };
    if let Err(e) = crate::procx::set_nonblock(wr) {
        panic!("death pipe nonblock: {}", crate::procx::strerror(e));
    }
    if let Err(e) = crate::procx::set_cloexec(wr) {
        panic!("death pipe cloexec: {}", crate::procx::strerror(e));
    }
    crate::procx::install_sigchld(wr);
    (rd, wr)
}
