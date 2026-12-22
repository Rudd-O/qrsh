//! log.rs — the syslog emulation (spec section 5.1 `log.rs` row;
//! section 4.8; section 4.10.2).
//!
//! The syslog emulation is one `openlog` site per role —
//! `qrsh.master` / `qrsh.remote` (the `qrsh.<end>` ident shape,
//! section 4.8) — with the `%.3f` offset from process start on
//! every line.  The dgram datagram is the one the syslog C lattice
//! writes:
//! `"<Priority>ident: "%.3f  <end>: <msg>">` (facility `user`),
//! which is what the section 4.10.2/section 5.5 journal filter keys on
//! by `SYSLOG_IDENTIFIER`.
//!
//! Emission (section 4.8, *normative* — the fixed line set
//! on both ends):
//!   * every role opens the socket lazily and logs the unconditional
//!     classes without the flag: both roles' `info` and
//!     `error` lines fire on the default path (the remote's
//!     default-path set: `Started with arguments`,
//!     `Started <cmd>`, `child exited, status …`, the
//!     error class);
//!   * the `debug` class fires only under `-d` on both roles
//!     (section 4.8);
//!   * if the syslog socket cannot be opened the lines vanish
//!     silently — logging must never be a failure surface for the
//!     session;
//!   * the socket is `/dev/log` (journald fallback), or the one
//!     `QRSH_LOG_SOCK` names when set — the exclusive override of
//!     `procx::syslog_dgram` (section 4.8), which the test harness
//!     points at a private tap so a run stays out of the journal
//!     (section 5.5).
//!
//! UTF-8 is composed once here (the lossy composition point):
//! argv and then the carrier can hold anything; the datagram
//! stays encodable.

use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::Instant;

/// The syslog idents the dgrams carry (`openlog` arguments): the
/// program name `qrsh`, per section 4.8 (`qrsh.<end>`).
const IDENT_MASTER: &str = "qrsh.master";
const IDENT_REMOTE: &str = "qrsh.remote";

/// Facility `user` (the syslog default facility).
const FAC_USER: u32 = 8 << 3;
const P_INFO: u32 = 6;
const P_DEBUG: u32 = 7;
const P_ERR: u32 = 3;

static FD: AtomicI32 = AtomicI32::new(-1);
static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
static DEBUG: AtomicBool = AtomicBool::new(false);

/// Process start — the `%.3f` offset anchor (captured in `main`
/// before any role runs).
pub fn set_process_start(start: Instant) {
    let _ = START.set(start);
}

/// The `-d` switch, set at arg parse in both roles.
pub fn set_debug(flag: bool) {
    DEBUG.store(flag, Ordering::Relaxed);
}

fn debug() -> bool {
    DEBUG.load(Ordering::Relaxed)
}

/// Log fd acquisition, at most one per process (both roles call it
/// lazily on their first unconditional line; the debug lines can reach it
/// first under `-d`).  Never a failure surface: on any miss the emu
/// is simply closed.
fn ensure_fd() -> RawFd {
    let held = FD.load(Ordering::Relaxed);
    if held >= 0 {
        return held;
    }
    let fd = crate::procx::syslog_dgram().unwrap_or(-1);
    if FD
        .compare_exchange(-1, fd, Ordering::Relaxed, Ordering::Relaxed)
        .is_ok()
        || fd < 0
    {
        if fd >= 0 {
            return fd;
        }
        -1
    } else {
        FD.load(Ordering::Relaxed)
    }
}

fn emit(ident: &str, prio: u32, msg: &str) {
    if FD.load(Ordering::Relaxed) < 0 && ensure_fd() < 0 {
        return; // the emu is closed: the session proceeds
    }
    let fd = if FD.load(Ordering::Relaxed) >= 0 {
        FD.load(Ordering::Relaxed)
    } else {
        return;
    };
    let start = START.get().copied().unwrap_or_else(Instant::now);
    let off = start.elapsed().as_secs_f64();
    let line = format!(
        "<{}>{}: {:.3}  {}: {}\n",
        FAC_USER + prio,
        ident,
        off,
        ident.rsplit('.').next().unwrap_or(""),
        msg
    );
    // the dgram send is the syslog write; failure is the "closed"
    // class — the session never dies on a log line
    let _ = crate::procx::write_all(fd, line.as_bytes());
}

fn emit_debug(ident: &str, prio: u32, msg: &str) {
    if debug() {
        emit(ident, prio, msg);
    }
}

// --- master role (always open; the §4.8 line set) ------------------

pub fn master_info(msg: &str) {
    emit(IDENT_MASTER, P_INFO, msg);
}

pub fn master_debug(msg: &str) {
    emit_debug(IDENT_MASTER, P_DEBUG, msg);
}

pub fn master_error(msg: &str) {
    emit(IDENT_MASTER, P_ERR, msg);
}

// --- remote role (info/error always; `-d` adds debug) -----------------

pub fn remote_info(msg: &str) {
    emit(IDENT_REMOTE, P_INFO, msg);
}

pub fn remote_debug(msg: &str) {
    emit_debug(IDENT_REMOTE, P_DEBUG, msg);
}

pub fn remote_error(msg: &str) {
    emit(IDENT_REMOTE, P_ERR, msg);
}
