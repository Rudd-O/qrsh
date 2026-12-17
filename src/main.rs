//! qrsh — the threadless shell bridge (one binary, both roles).
//!
//! One statically linked ELF carrying BOTH roles (spec section 5.1):
//! the master (on the calling VM) and the remote role (on the called
//! VM).  Role dispatch: `-s` first means the remote probe form
//! (`qrsh -s [-d]` with no trailing tokens — the session
//! command rides the channel, wire spec section 3.3; the fixed probe
//! contract, spec section 4.4.1); anything else is the master CLI
//! (`qrsh [-d] --exe <path>] <vm> <cmd...>`; the `--exe`
//! artifact source is probe-only, spec section 4.3.2).
//!
//! Top-level catch-all (spec section 4.1): an unhandled panic becomes
//! one line to stderr (the master end adds the syslog line; the remote
//! end adds one only when `-d` was set) and exit 124 — the top-level
//! handler the spec fixes (exit 124 + report).  The panic policy is
//! unwind (the section 4.7 choice, declared in Cargo.toml), caught here;
//! every normal terminal status is converted exactly once, at the
//! single status point (section 4.7), before `std::process::exit`.

mod argv;
mod frame;
mod log;
mod master;
mod procx;
mod protocol;
mod remote;
mod sigpipe;

use std::ffi::OsString;
use std::panic::{self, AssertUnwindSafe};
use std::time::Instant;

use crate::protocol::Outcome;

#[derive(PartialEq, Debug)]
enum Role {
    Master,
    Remote,
}

/// CLI dispatch shape (section 4.1): `-s` as the first token selects
/// the remote probe form; everything else is the master.  Recomputed
/// from argv by the catch-all after a panic (the unwind happened
/// inside or around dispatch — the role is always knowable from argv
/// alone).
fn role_of(args: &[OsString]) -> Role {
    if args.first().is_some_and(|a| a == "-s") {
        Role::Remote
    } else {
        Role::Master
    }
}

fn main() {
    // Rust std does not set the interpreted-runtime default of
    // `SIGPIPE -> SIG_IGN`; without it, a write into a dead pipe would
    // take disposition 141 instead of surfacing as `EPIPE` for the
    // per-sink demotion policy (P9/P10/P12/P15/P16)
    procx::ignore_sigpipe();
    log::set_process_start(Instant::now());

    let args: Vec<OsString> = std::env::args_os().skip(1).collect();

    let outcome = match panic::catch_unwind(AssertUnwindSafe(|| dispatch(&args))) {
        Ok(o) => o,
        Err(boxed) => {
            // the catch-all (spec section 4.1/section 4.7): one line to
            // stderr (both roles); then the crash pair to syslog on
            // the role's ident, unconditional — a crash is an error-class
            // event, not a debug one (the section 4.8 emission rule);
            // the exit is the catch-all's own `Code(124)` through the
            // single status point
            let msg = panic_message(&boxed);
            eprintln!("qrsh: unhandled error in the main loop: {msg}");
            match role_of(&args) {
                Role::Master => {
                    log::master_error("unhandled exception in the main loop");
                    log::master_error(&format!("traceback: {msg}"));
                }
                Role::Remote => {
                    log::remote_error("unhandled exception in the main loop");
                    log::remote_error(&format!("traceback: {msg}"));
                }
            }
            Outcome::Code(124)
        }
    };
    std::process::exit(u8::from(outcome) as i32);
}

fn dispatch(args: &[OsString]) -> Outcome {
    match role_of(args) {
        Role::Remote => remote::remote_main(args),
        Role::Master => master::master_main(args),
    }
}

/// The panic payload rendered as one line (no backtrace: the
/// `traceback:` line of the crash pair carries this message).
fn panic_message(boxed: &Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = boxed.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = boxed.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown payload".to_string()
    }
}

// --- shared display helpers (the quoted-argv renderers) ---

/// A token that display quoting wraps in single quotes: anything
/// outside the ASCII word characters plus `@%+=:,./-`.
fn quote_unsafe(c: char) -> bool {
    !(c.is_ascii_alphanumeric()
        || c == '_'
        || matches!(c, '@' | '%' | '+' | '=' | ':' | ',' | '.' | '/' | '-'))
}

/// Display quoting: bare when safe, otherwise single-quoted with
/// each inner `'` escaped as `'"'"'`.  The argv tokens are whatever
/// the caller typed (the command is raw bytes on the channel — wire spec §3.3;
/// it never rides the argv) — display only, never load-bearing.
fn quote_os(s: &std::ffi::OsStr) -> String {
    let ts = s.to_string_lossy();
    if ts.is_empty() {
        return String::from("''");
    }
    if !ts.chars().any(quote_unsafe) {
        return ts.into_owned();
    }
    let mut out = String::with_capacity(ts.len() + 2);
    out.push('\'');
    for c in ts.chars() {
        if c == '\'' {
            out.push_str("'\"'\"'");
        } else {
            out.push(c);
        }
    }
    out.push('\'');
    out
}

/// The quoted argv: the argv tail, space-joined, display-quoted.
pub fn quoted_argv<T: AsRef<std::ffi::OsStr>>(items: &[T]) -> String {
    items
        .iter()
        .map(|i| quote_os(i.as_ref()))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The ellipsized quoted argv: the 80-character display cap
/// (77 + `...`).
pub fn quoted_ellipsized<T: AsRef<std::ffi::OsStr>>(items: &[T]) -> String {
    let text = quoted_argv(items);
    if text.chars().count() > 80 {
        let head: String = text.chars().take(77).collect();
        format!("{head}...")
    } else {
        text
    }
}
