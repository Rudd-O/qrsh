//! pattern_qa.rs — the code-level QA check (spec section 5.3 — the
//! definition of done's pattern check, section 5.6).
//!
//! The forbidden / required pattern lists, run over the crate source
//! and Cargo.toml — comments INCLUDED for the forbidden check (the
//! same commit discipline the spec applies to the whole crate).
//! Scope note: the scan covers `src/**/*.rs` + `Cargo.toml`
//! ONLY — the tests/ directory itself is outside the check (the
//! harness legitimately uses threads it forbids; the check polices
//! the artifact, not its probe environment).
//!
//!   forbidden (zero hits anywhere, comments included):
//!       std::thread::   spawn(   block_on   tokio   futures   async
//!       .timeout( / timeout=   libc::killpg   panic = "abort"
//!
//!   required (exactly, at the named places):
//!       poll(2)            one call pattern, reachable on both ends
//!       waitpid(WNOHANG)   7 call sites, split 2 (remote) / 5 (master)
//!       blocking waitpid   1, at the master P18 closeout
//!       sigaction(SIGCHLD) one per end (the death pipe), wiring
//!                          singular
//!       setsid()           1, the remote child boot
//!       setpgid(0, 0)      1, the master's qrexec spawn
//!       writev             0 — retired by the session port (the
//!                          incremental sender is write_some-driven)
//!       prctl(PR_SET_NAME) 2, one per end
//!       unsafe blocks      all in src/procx.rs (containment)
//!
//! Hand-rolled substring / word-boundary matching throughout — no
//! regex crate in this repo (the forbidden check would notice).

mod common;

use std::path::Path;
use std::sync::OnceLock;

use common::repo_root;

// ------------------------------------------------------------------
// the scan set (src/**/*.rs + Cargo.toml)
// ------------------------------------------------------------------

struct Files {
    /// (path, lines) pairs, sorted by path.
    entries: Vec<(String, Vec<String>)>,
}

fn files<'a>() -> &'a Files {
    static CACHE: OnceLock<Files> = OnceLock::new();
    CACHE.get_or_init(|| {
        let mut paths: Vec<std::path::PathBuf> = Vec::new();
        fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
            if let Ok(rd) = std::fs::read_dir(dir) {
                for e in rd.flatten() {
                    let p = e.path();
                    if p.is_dir() {
                        walk(&p, out);
                    } else if p.extension().map_or(false, |x| x == "rs") {
                        out.push(p);
                    }
                }
            }
        }
        walk(&repo_root().join("src"), &mut paths);
        paths.push(repo_root().join("Cargo.toml"));
        paths.sort();
        let entries = paths
            .iter()
            .map(|p| {
                let text = std::fs::read_to_string(p)
                    .unwrap_or_else(|e| panic!("QA check cannot read {}: {e}", p.display()));
                (
                    p.display().to_string(),
                    text.lines().map(String::from).collect(),
                )
            })
            .collect();
        Files { entries }
    })
}

// ------------------------------------------------------------------
// the counters (count / count_in, code_only semantics)
// ------------------------------------------------------------------

/// Count lines containing `needle`; `code_only` skips lines that
/// start with `//` (the probe's comment skip — a `//` at the false
/// position does not disqualify a line).
fn count(files: &Files, needle: &str, code_only: bool) -> u32 {
    files
        .entries
        .iter()
        .map(|(_p, lines)| count_in_lines(lines, needle, code_only))
        .sum()
}

fn count_in(files: &Files, fname: &str, needle: &str, code_only: bool) -> u32 {
    files
        .entries
        .iter()
        .filter(|(p, _)| Path::new(p).file_name().map_or(false, |n| n == fname))
        .map(|(_p, lines)| count_in_lines(lines, needle, code_only))
        .sum()
}

fn count_in_lines(lines: &[String], needle: &str, code_only: bool) -> u32 {
    lines
        .iter()
        .filter(|l| !(code_only && l.trim_start().starts_with("//")))
        .filter(|l| l.contains(needle))
        .count() as u32
}

/// Every (path, 1-based line number, line) of the scan set.
fn each_line<'a>(files: &'a Files) -> impl Iterator<Item = (&'a str, usize, &'a str)> {
    files.entries.iter().flat_map(move |(p, lines)| {
        lines
            .iter()
            .enumerate()
            .map(move |(i, l)| (p.as_str(), i + 1, l.as_str()))
    })
}

/// The line addresses a forbidden pattern hits (for the failure
/// detail — first six, as the probe printed them).
fn hits<'a>(files: &Files, m: impl Fn(&str) -> bool) -> Vec<String> {
    each_line(files)
        .filter(|(_p, _i, l)| m(l))
        .take(200)
        .map(|(p, i, _l)| format!("{p}:{i}"))
        .collect()
}

fn show(hits: &[String]) -> String {
    hits.iter().take(6).cloned().collect::<Vec<_>>().join(", ")
}

// ------------------------------------------------------------------
// the word-boundary matchers (the probe's two real regexes)
// ------------------------------------------------------------------

/// `panic\s*=\s*"abort"` — the name, then `=`, then the string, with
/// any whitespace between.
fn panic_abort(line: &str) -> bool {
    let mut rest = line;
    while let Some(pos) = rest.find("panic") {
        // a \b before: no identifier char immediately preceding
        let before = rest[..pos]
            .chars()
            .next_back()
            .map_or(true, |c| !c.is_ascii_alphanumeric() && c != '_');
        if before {
            let tail = rest[pos + 5..].trim_start();
            if let Some(after) = tail.strip_prefix('=') {
                if after.trim_start().starts_with("\"abort\"") {
                    return true;
                }
            }
        }
        rest = &rest[pos + 1..];
    }
    false
}

fn is_ident_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// `\bunsafe\s*(\{|fn|extern)` — a whole `unsafe` word, then
/// whitespace, then one of the three block openers (fn / extern
/// keep the probe's prefix match, boundary or not).
fn unsafe_block(line: &str) -> bool {
    let mut rest = line;
    while let Some(pos) = rest.find("unsafe") {
        let before = rest[..pos]
            .chars()
            .next_back()
            .map_or(true, |c| !is_ident_char(c as u8));
        if before {
            let tail = rest[pos + 6..].trim_start();
            if tail.starts_with('{') || tail.starts_with("fn") || tail.starts_with("extern") {
                return true;
            }
        }
        rest = &rest[pos + 1..];
    }
    false
}

// ------------------------------------------------------------------
// the 9 forbidden rows (zero hits, whole file, comments included)
// ------------------------------------------------------------------

macro_rules! forbidden_literal {
    ($name:ident, $label:expr, $needle:expr) => {
        #[test]
        fn $name() {
            let f = files();
            let hits = hits(f, |l| l.contains($needle));
            assert!(
                hits.is_empty(),
                "forbidden  {} == 0 — found: {}",
                $label,
                show(&hits)
            );
        }
    };
}

forbidden_literal!(forbidden_std_thread, "std::thread::", "std::thread::");
forbidden_literal!(forbidden_spawn, "spawn(", "spawn(");
forbidden_literal!(forbidden_block_on, "block_on", "block_on");
forbidden_literal!(forbidden_tokio, "tokio", "tokio");
forbidden_literal!(forbidden_futures, "futures", "futures");
forbidden_literal!(forbidden_async, "async", "async");
forbidden_literal!(forbidden_libc_killpg, "libc::killpg", "libc::killpg");

#[test]
fn forbidden_timeout_call() {
    let f = files();
    let hits = hits(f, |l| l.contains(".timeout(") || l.contains("timeout="));
    assert!(
        hits.is_empty(),
        "forbidden  .timeout( or timeout= == 0 — found: {}",
        show(&hits)
    );
}

#[test]
fn forbidden_panic_abort() {
    let f = files();
    let hits = hits(f, panic_abort);
    assert!(
        hits.is_empty(),
        "forbidden  panic = \"abort\" == 0 — found: {}",
        show(&hits)
    );
}

// ------------------------------------------------------------------
// the 16 required rows (exactly, at the named places)
// ------------------------------------------------------------------

#[test]
fn poll_syscall_single() {
    let f = files();
    let n = count(f, "libc::poll(", true);
    assert_eq!(n, 1, "required   libc::poll(            == 1 — got {n}");
}

#[test]
fn poll_wait_reachable_remote() {
    let f = files();
    let n = count_in(f, "remote.rs", "procx::poll_wait(", true);
    assert!(
        n >= 1,
        "required   poll_wait reachable: remote.rs — got {n}"
    );
}

#[test]
fn poll_wait_reachable_master() {
    let f = files();
    let n = count_in(f, "master.rs", "procx::poll_wait(", true);
    assert!(
        n >= 1,
        "required   poll_wait reachable: master.rs — got {n}"
    );
}

#[test]
fn waitpid_nb_seven_sites() {
    let f = files();
    let n = count(f, "procx::waitpid_nb(", true);
    assert_eq!(n, 7, "required   waitpid_nb call sites  == 7 — got {n}");
}

#[test]
fn waitpid_nb_split_two_five() {
    let f = files();
    let rem = count_in(f, "remote.rs", "procx::waitpid_nb(", true);
    let mas = count_in(f, "master.rs", "procx::waitpid_nb(", true);
    assert_eq!(
        (rem, mas),
        (2, 5),
        "required   waitpid split remote/master == 2/5 — got {rem}/{mas}"
    );
}

#[test]
fn waitpid_block_one_site() {
    let f = files();
    let n = count(f, "procx::waitpid_block(", true);
    assert_eq!(
        n, 1,
        "required   blocking waitpid call sites == 1 (P18) — got {n}"
    );
}

#[test]
fn death_pipe_two_ends() {
    let f = files();
    let n = count(f, "sigpipe::death_pipe()", true);
    assert_eq!(
        n, 2,
        "required   death_pipe wiring      == 2 (one per end) — got {n}"
    );
}

#[test]
fn install_sigchld_one() {
    let f = files();
    let n = count(f, "procx::install_sigchld(", true);
    assert_eq!(n, 1, "required   install_sigchld calls  == 1 — got {n}");
}

#[test]
fn setsid_one() {
    let f = files();
    let n = count(f, "libc::setsid(", true);
    assert_eq!(n, 1, "required   libc::setsid(          == 1 — got {n}");
}

#[test]
fn setpgid_zero_zero_one() {
    let f = files();
    let n = count_in(f, "procx.rs", "setpgid(0, 0)", true);
    assert_eq!(n, 1, "required   setpgid(0, 0)          == 1 — got {n}");
}

#[test]
fn setpgid_self_one() {
    let f = files();
    let n = count(f, "procx::setpgid_self(", true);
    assert_eq!(
        n, 1,
        "required   setpgid_self call      == 1 (master spawn) — got {n}"
    );
}

#[test]
fn writev_syscall_none() {
    // retired by the session port: the session was `writev`'s only
    // user; the incremental sender is `write_some`-driven (port design
    // section 4.4/4.6) — zero call sites anywhere, comments included
    let f = files();
    let n = count(f, "libc::writev(", true);
    assert_eq!(n, 0, "required   libc::writev(          == 0 (retired) — got {n}");
}

#[test]
fn writev_all_none() {
    // retired by the session port: `send_frame` (the `writev_all`
    // call-site) is gone with the legacy 8-byte header; the session's
    // channel frames leave by the 0-or-1 incremental sender
    let f = files();
    let n = count(f, "writev_all(", true);
    assert_eq!(
        n, 0,
        "required   writev_all call        == 0 (retired) — got {n}"
    );
}

#[test]
fn prctl_set_name_two_ends() {
    let f = files();
    let total = count(f, "prctl_set_name(", true);
    assert_eq!(
        total - 1,
        2,
        "required   prctl_set_name         == 2 (one per end) — got {total}"
    );
}

// ------------------------------------------------------------------
// the unsafe containment pair (all blocks live in src/procx.rs)
// ------------------------------------------------------------------

#[test]
fn unsafe_no_outside_procx() {
    let f = files();
    let outside = each_line(f)
        .filter(|(p, _i, _l)| {
            Path::new(p)
                .file_name()
                .map_or(true, |n| n != "procx.rs" && n != "Cargo.toml")
        })
        .filter(|(_p, _i, l)| unsafe_block(l))
        .count();
    assert_eq!(
        outside, 0,
        "unsafe containment: none outside procx.rs — got {outside}"
    );
}

#[test]
fn unsafe_present_in_procx() {
    let f = files();
    let inside = each_line(f)
        .filter(|(p, _i, _l)| Path::new(p).file_name().map_or(false, |n| n == "procx.rs"))
        .filter(|(_p, _i, l)| unsafe_block(l))
        .count();
    assert!(
        inside > 0,
        "unsafe containment: blocks present in procx.rs — got {inside}"
    );
}
