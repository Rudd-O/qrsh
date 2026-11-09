//! qubes_matrix.rs — the Qubes matrix (spec section 5.5): the
//! T8..T17 scenarios with the three section 5.5 adjustments
//!
//! Drives `qrsh` against a REAL Qubes domain over the
//! real qrexec-client-vm proxy — the full master -> proxy -> remote ->
//! child chain, no fakes.  Requirement: the target domain name comes from
//!
//!     QUBES_TEST_VM=<vm-name>      (or: make test-qubes VM=<vm-name>)
//!
//! WITHOUT it the whole matrix skips (never fails) — the same
//! contract as the probe's usage exit.  The matrix deliberately
//! leaves orphans behind (T8's tail, T10/T13's `sleep 300`; no-
//! `killpg` documents they are NOT killed) and T15 writes
//! /tmp/bs15.trace on the domain.
//!
//! The section 5.5 adjustments, visible throughout:
//!   * the ps/command-line assertions (T8e, T15's process
//!     identification) run in the native form: the remote's
//!     command line IS short by construction (`qrsh -s`)
//!   * the remote-role journal lines are read inside a throwaway
//!     session on the VM (vm_journal): journalctl rides the session;
//!     SKIP the in-VM journal assertions — never fail — when the
//!     journal is unreadable from the session user
//!   * T15 additionally asserts the strace shows no clone(2) (or
//!     vfork / clone3) originating the remote — single-threaded Rust

mod common;

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Instant;

use common::{
    binary, find_child_of, harvest, keystroke, kill_pid, now_wall, repo_root, s, start_master,
    wait_for_confirmation_done, wall_stamp, IDENT_REMOTE, SIZE_BUDGET,
};

const CASE: std::time::Duration = std::time::Duration::from_secs(60);

// ------------------------------------------------------------------
// the case ledger (one row per the probe's case() call; the matrix
// fails once with every failed row at the end)
// ------------------------------------------------------------------

struct Rows {
    v: Vec<(String, bool, String)>,
}

impl Rows {
    fn new() -> Self {
        Rows { v: Vec::new() }
    }

    fn add(&mut self, name: &str, ok: bool, detail: String) {
        println!("{name:27} {} {}", if ok { "ok" } else { "FAIL" }, detail);
        self.v.push((name.to_string(), ok, detail));
    }

    fn finish(&self) {
        let bad: Vec<&(String, bool, String)> = self.v.iter().filter(|(_n, ok, _d)| !ok).collect();
        assert!(
            bad.is_empty(),
            "Qubes matrix (T8-T17) — {} failed rows:\n  {}",
            bad.len(),
            bad.iter()
                .map(|(n, _ok, d)| format!("{n}: {d}"))
                .collect::<Vec<_>>()
                .join("\n  ")
        );
    }
}

// ------------------------------------------------------------------
// session plumbing (the probe's start / keystroke / drain set, on
// the master side of common)
// ------------------------------------------------------------------

type Master = common::Master;

fn start_session(
    vm: &str,
    cmd: &[&str],
    flags: &[&str],
    bin: Option<&[String]>,
    keep_stdin: bool,
) -> Master {
    let base = bin
        .map(|b| b.to_vec())
        .unwrap_or_else(|| vec![binary().to_string()]);
    start_master(None, &base, flags, vm, cmd, &[], None, keep_stdin)
}

/// Block until the master has consumed its confirmation phase or
/// died (the early exit code, or None).
fn wait_conf(m: &mut Master) -> Option<i32> {
    wait_for_confirmation_done(m, CASE)
}

/// One session to exit; the master's code (None after the deadline —
/// teardown), stdout, stderr.  The probe's drain_session swallowed
/// its TimeoutError into `(None, b"", b"")`; the rows judge it.
fn drain(
    vm: &str,
    cmd: &[&str],
    flags: &[&str],
    bin: Option<&[String]>,
    deadline: std::time::Duration,
) -> (Option<i32>, Vec<u8>, Vec<u8>) {
    let mut m = start_session(vm, cmd, flags, bin, false);
    match harvest(&mut m, deadline) {
        Ok((rc, out, err)) => (Some(rc), out, err),
        Err(_) => (None, Vec::new(), Vec::new()),
    }
}

/// Run one bash -c script IN THE VM.  The script
/// brackets its own output between J0/J1 markers (its own streams
/// are delivered framed; the markers keep the parsing side from
/// fighting the prompt).  Returns (rc, out, err, section).
fn in_session(
    vm: &str,
    script: &str,
    deadline: std::time::Duration,
) -> (Option<i32>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let full = format!("echo J0\n{script}\necho J1\n");
    let mut m = start_session(vm, &["bash", "-c", &full], &[], None, false);
    match harvest(&mut m, deadline) {
        Ok((rc, out, err)) => {
            let sec = between(&out, b"J0\n", b"\nJ1\n");
            (Some(rc), out, err, sec)
        }
        Err(_) => (None, Vec::new(), Vec::new(), Vec::new()),
    }
}

/// The bytes between two markers (the in-session MARK-* / J0 / S0
/// sections): empty when the opening marker is absent, the remainder
/// after it when the closing marker is absent (the probe's
/// `section()` split semantics, verbatim).
fn between(out: &[u8], open: &[u8], close: &[u8]) -> Vec<u8> {
    let Some(i) = out.windows(open.len()).position(|w| w == open) else {
        return Vec::new();
    };
    let so = &out[i + open.len()..];
    match so.windows(close.len()).position(|w| w == close) {
        Some(j) => so[..j].to_vec(),
        None => so.to_vec(),
    }
}

// ------------------------------------------------------------------
// in-VM observation (journal, native ps, filesystem snapshot)
// ------------------------------------------------------------------

/// The native remote command line: `qrsh\0-s\0` exactly (two
/// NUL-terminated argv items; the artifact is exec'd with -a, so
/// argv[0] is `qrsh` and nothing else rides the line).
const SCAN_NATIVE: &str = "\
for f in /proc/[0-9]*/cmdline; do
  [ -r \"$f\" ] || continue
  d=${f%/cmdline}; pid=${d#/proc/}
  n=$(tr -cd '\\000' < \"$f\" | wc -c)
  s=$(tr '\\000' ' ' < \"$f\")
  [ \"$n\" -eq 2 ] && [ \"$s\" = \"qrsh -s \" ] || continue
  c=-
  cs=-
  for g in /proc/[0-9]*/stat; do
    [ -r \"$g\" ] || continue
    st=$(cat \"$g\" 2>/dev/null) || continue
    p=${st%% *}; rest=${st#*) }
    set -- $rest
    [ \"$2\" = \"$pid\" ] || continue
    c=$p; cs=$(tr \"\\000\" \" \" < \"/proc/$p/cmdline\")
  done
  echo REMOTE $pid CHILD $c CS $cs
done
";

/// Live native-form remotes in the VM, with their child's spaced
/// command line.  Returns `[(pid, child_pid, child_cs)]` — the
/// scanning session's OWN remote is among them and must be expected
/// by the caller.
fn scan_native(vm: &str) -> Vec<(u32, u32, String)> {
    let (_rc, _out, _err, sec) = in_session(vm, &format!("echo S0\n{SCAN_NATIVE}echo S1\n"), CASE);
    let mut out = Vec::new();
    for l in sec.split(|&b| b == b'\n') {
        let p: Vec<&[u8]> = l.split(|&b| b == b' ').filter(|s| !s.is_empty()).collect();
        if p.len() >= 5 && p[0] == b"REMOTE" && p[2] == b"CHILD" {
            let pid = std::str::from_utf8(p[1]).ok().and_then(|t| t.parse().ok());
            let child = match std::str::from_utf8(p[3]) {
                Ok(t) if t != "-" && t != "-1" => t.parse().ok(),
                _ => Some(0),
            };
            if let (Some(pid), Some(child)) = (pid, child) {
                let cs = p[4..]
                    .iter()
                    .map(|t| String::from_utf8_lossy(t))
                    .collect::<Vec<_>>()
                    .join(" ");
                out.push((pid, child, cs));
            }
        }
    }
    out
}

/// REMOTE-role journal lines in a WALL-TIME window, read inside a
/// throwaway session on the VM (the journalctl run and its rc ride
/// the same session; the JRC marker reports the rc so the caller can
/// tell 'no lines' from 'journal unreadable').  None when the journal
/// is unreadable from the session user at all (the section 5.5 SKIP
/// class: report SKIP, never fail).
fn vm_journal(vm: &str, since: f64, until: f64) -> Option<Vec<String>> {
    let script = format!(
        "journalctl -q --no-pager -o short -t {ident} --since '{si}' --until '{un}' 2>/dev/null; c=$?; echo JRC$c",
        ident = IDENT_REMOTE,
        si = wall_stamp(since),
        un = wall_stamp(until),
    );
    let (_rc, _out, _err, sec) = in_session(vm, &script, CASE);
    let jrc = find_jrc(&sec)?;
    if jrc != 0 {
        return None;
    }
    Some(
        sec.split(|&b| b == b'\n')
            .filter(|l| String::from_utf8_lossy(l).contains(IDENT_REMOTE) && !l.starts_with(b"JRC"))
            .map(|l| String::from_utf8_lossy(l).into_owned())
            .collect(),
    )
}

/// The `JRC<n>` sentinel: the journalctl rc echoed by vm_journal's
/// script.
fn find_jrc(sec: &[u8]) -> Option<i32> {
    let i = sec.windows(3).position(|w| w == b"JRC")?;
    let mut j = i + 3;
    let start = j;
    while j < sec.len() && sec[j].is_ascii_digit() {
        j += 1;
    }
    if j == start {
        return None;
    }
    std::str::from_utf8(&sec[start..j]).ok()?.parse().ok()
}

/// The default-path line set (spec section 4.10.2 / section 4.8):
/// the info lines of a
/// clean run — `Started with arguments`, `Started <cmd>`, the
/// child-exit line — present, the `-d`-class lines and the error
/// class absent.
fn journal_default_set_ok(lines: &[String], cmd_word: &str, rc: i32) -> bool {
    let has = |f: &str| lines.iter().any(|l| l.contains(f));
    has("remote: Started with arguments")
        && has(&format!("remote: Started {cmd_word}"))
        && has(&format!("child exited, status {rc}"))
        && !has("Received command")
}

/// Filesystem snapshot lines (path + inode) under the ephemeral trees
/// the helper may stage into (/run/user/$EUID first, then /tmp,
/// /var/tmp — wire spec section 3.2.2).
fn fs_snapshot_in_vm(vm: &str) -> Vec<String> {
    let (rc, out, err, sec) = in_session(
        vm,
        "find /run/user/$EUID /tmp /var/tmp -xdev -printf '%p %i\\n' 2>/dev/null",
        std::time::Duration::from_secs(120),
    );
    // `l.strip()`-style: a line with at least one non-space char
    let lines: Vec<String> = sec
        .split(|&b| b == b'\n')
        .filter(|l| l.iter().any(|&b| !b.is_ascii_whitespace()))
        .map(|l| String::from_utf8_lossy(l).into_owned())
        .collect();
    if lines.is_empty() {
        eprintln!(
            "    snapshot diagnostic: rc={rc:?} out={:?} err={:?}",
            &out[..out.len().min(80)],
            &err[..err.len().min(80)]
        );
    }
    lines
}

// ------------------------------------------------------------------
// the rows (T8..T17, in the probe's order)
// ------------------------------------------------------------------

struct Windows {
    t8: Option<(f64, f64)>,
    t10: Option<(f64, f64)>,
    t12: Option<(f64, f64)>,
    t16_pre: Vec<String>,
}

fn preflight(vm: &str) {
    let (rc, out, _err) = drain(vm, &["bash", "-c", "echo preflight-ok"], &[], None, CASE);
    if rc == Some(125) {
        eprintln!("VM {vm:?} refused the domain (does it exist / run the qubes.VMShell service?)");
        std::process::exit(2);
    }
    if rc != Some(0) || !contains_b(&out, b"preflight-ok\n") {
        eprintln!(
            "preflight through {vm} failed (rc={rc:?}, out={:?}",
            &out[..out.len().min(80)]
        );
        std::process::exit(2);
    }
    eprintln!("preflight ok: {vm} is reachable (binary {})", binary());
}

fn t8(vm: &str, rows: &mut Rows, windows: &mut Windows) {
    let mut p = start_session(vm, &["bash"], &[], None, true);
    let early = wait_conf(&mut p);
    if early.is_some() {
        // the master died during the boot phase (the masked first
        // connect is the usual cause): report each row as a failure
        // with the diagnostic instead of crashing on the keystroke to
        // a dead master; the T16 window stays unrecorded
        let (bo, be) = match harvest(&mut p, s(10.0)) {
            Ok((_r, o, e)) => (o, e),
            Err(_) => (Vec::new(), Vec::new()),
        };
        for name in [
            "T8a incident-end-<2s",
            "T8b next-session-clean",
            "T8c orphan+no-zombie",
            "T8e ps-native-cmdline",
            "T8d remote-journal-default-set-t8-window",
        ] {
            rows.add(
                name,
                false,
                format!(
                    "skipped: master died during boot rc={early:?} out={:?} err={:?}",
                    &bo[..bo.len().min(50)],
                    &be[..be.len().min(50)]
                ),
            );
        }
        windows.t8 = None;
        return;
    }
    let t8_0 = now_wall();
    keystroke(
        &mut p,
        b"touch /tmp/t8pin\ntail -F /tmp/t8pin >/dev/null 2>&1 &\n",
        s(0.6),
    );
    let tsend = Instant::now();
    use std::io::Write;
    p.stdin
        .as_mut()
        .expect("T8: stdin was open")
        .write_all(b"exit\n")
        .expect("T8: exit keystroke");
    let (rc, _out, _err) =
        harvest(&mut p, CASE).expect("T8: the incident session regressed to a hang");
    let dt = tsend.elapsed();
    windows.t8 = Some((t8_0, now_wall()));
    rows.add(
        "T8a incident-end-<2s",
        rc == 0 && dt < s(2.0),
        format!("rc={rc} dt={dt:?}"),
    );

    let (rc2, out2, _e) = drain(vm, &["bash", "-c", "echo clean-session"], &[], None, CASE);
    rows.add(
        "T8b next-session-clean",
        rc2 == Some(0) && contains_b(&out2, b"clean-session\n"),
        format!("rc={rc2:?} out={:?}", &out2[..out2.len().min(40)]),
    );

    let (_rc, out, _err, _sec) = in_session(
        vm,
        "echo MARK-T\nps -eo pid,ppid,stat,args -ww | grep -F 'tail -F /tmp/t8pin'\necho MARK-Z\nps -eo stat,args -ww | awk '$1 ~ /^Z/'\necho MARK-R",
        CASE,
    );
    let tail_live = contains_b(&out, b"tail -F /tmp/t8pin");
    let zsec = between(&out, b"MARK-Z\n", b"MARK-R\n");
    // the probe's `if l.strip()`: one line per non-blank
    let nzombies = zsec
        .split(|&b| b == b'\n')
        .filter(|l| l.iter().any(|&b| !b.is_ascii_whitespace()))
        .count();
    rows.add(
        "T8c orphan+no-zombie",
        tail_live && nzombies == 0,
        format!("tail_live={tail_live} zombies={nzombies}"),
    );

    // T8e: a native-form ps in the VM mid-session shows exactly two
    // live natives (the keep-alive's remote AND the scanning
    // session's own remote); exactly one of the two carries the
    // keep-alive marker in its child.  The sleeper outlives the scan
    // itself (the same slow-boot hazard the 8 s sleeper absorbs).
    let mut p_ka = start_session(vm, &["bash", "-c", "sleep 8"], &[], None, true);
    let _ = wait_conf(&mut p_ka);
    let natives = scan_native(vm);
    let p_ka_rc = match harvest(&mut p_ka, CASE) {
        Ok((r, _o, _e)) => r,
        Err(_) => i32::MIN,
    };
    let marked = natives.iter().filter(|r| r.2.contains("sleep 8")).count();
    rows.add(
        "T8e ps-native-cmdline",
        natives.len() == 2 && marked == 1 && p_ka_rc == 0,
        format!(
            "natives={} marked={} rc={p_ka_rc} sample={:?}",
            natives.len(),
            marked,
            natives
                .first()
                .map(|r| trunc_str_min::<60>(&r.2))
                .unwrap_or_default()
        ),
    );

    // T8d: over the incident session's own wall window, the remote
    // journal carries the default-path set and nothing else
    // (the incident command is `bash`, clean exit).
    if let Some((a, b)) = windows.t8 {
        match vm_journal(vm, a, b + 3.0) {
            None => rows.add(
                "T8d remote-journal-default-set-t8-window",
                true,
                "SKIP: journal unreadable in-VM".to_string(),
            ),
            Some(lines) => rows.add(
                "T8d remote-journal-default-set-t8-window",
                journal_default_set_ok(&lines, "bash", 0),
                format!(
                    "lines={} {:?}",
                    lines.len(),
                    lines
                        .iter()
                        .map(|l| trunc_str_tail::<60>(l))
                        .collect::<Vec<_>>()
                ),
            ),
        }
    }
}

fn t9(vm: &str, rows: &mut Rows) {
    for (script, expected, label) in [
        ("exit 42", 42, "T9 42-fidelity"),
        ("kill -9 $$", 137, "T9 kill-9-fidelity"),
        ("true", 0, "T9 true-fidelity"),
    ] {
        let (rc, _out, _err) = drain(vm, &["bash", "-c", script], &[], None, CASE);
        rows.add(
            label,
            rc == Some(expected),
            format!("rc={rc:?} expected={expected}"),
        );
    }
}

fn t10(vm: &str, rows: &mut Rows, windows: &mut Windows) {
    let mut p = start_session(vm, &["bash", "-c", "sleep 300"], &["-d"], None, true);
    let _ = wait_conf(&mut p);
    let t10_0 = now_wall();
    std::thread::sleep(s(1.0)); // remote bash is idling in poll
    let proxy = find_child_of(p.pid());
    match proxy {
        None => {
            let _ = harvest(&mut p, s(15.0));
            windows.t10 = Some((t10_0, now_wall()));
            rows.add(
                "T10 proxy-kill-<2s",
                false,
                "proxy pid not found".to_string(),
            );
            return;
        }
        Some(proxy) => {
            kill_pid(proxy, libc::SIGKILL);
            let t0 = Instant::now();
            let (rc, _out, _err) =
                harvest(&mut p, s(15.0)).expect("T10: master hung past the proxy kill");
            let dt = t0.elapsed();
            windows.t10 = Some((t10_0, now_wall()));
            rows.add(
                "T10 proxy-kill-<2s",
                rc == 137 && dt < s(2.0),
                format!("rc={rc} dt={dt:?}"),
            );
        }
    }
    std::thread::sleep(s(2.0)); // let the remote log P6, if so fated
    let (_rc, ps_out, _err, _sec) =
        in_session(vm, "ps -eo pid,stat,args -ww | grep -F ' sleep 300'", CASE);
    rows.add(
        "T10 sleep-orphans-in-vm",
        contains_b(&ps_out, b"sleep 300"),
        format!("ps={:?}", &ps_out[..ps_out.len().min(60)]),
    );
    if let Some((a, b)) = windows.t10 {
        match vm_journal(vm, a, b + 3.0) {
            None => rows.add(
                "T10 remote-journal-P6",
                true,
                "SKIP: journal unreadable in-VM".to_string(),
            ),
            Some(lines) => {
                let p6 = lines
                    .iter()
                    .any(|l| l.contains("channel closed, child still alive"));
                rows.add(
                    "T10 remote-journal-P6",
                    p6,
                    format!("lines={} p6={p6}", lines.len()),
                );
            }
        }
    }
}

fn t11(vm: &str, rows: &mut Rows) {
    let (rc, out, err) = drain(
        vm,
        &["bash", "-c", r#"head -c 10485760 /dev/zero | tr "\0" a"#],
        &[],
        None,
        std::time::Duration::from_secs(120),
    );
    let mut want = Vec::with_capacity(10485760);
    want.extend(std::iter::repeat(0x61u8).take(10485760));
    rows.add(
        "T11 10MiB-exact",
        rc == Some(0) && out == want && err.is_empty(),
        format!("rc={rc:?} got={} err={}", out.len(), err.len()),
    );
}

fn t12(vm: &str, rows: &mut Rows, windows: &mut Windows) {
    let mut p = start_session(vm, &["bash"], &[], None, true);
    let _ = wait_conf(&mut p);
    let t12_0 = now_wall();
    std::thread::sleep(s(1.0)); // bash is idling at its read
    let t0 = Instant::now();
    p.stdin = None; // Ctrl-D -> the master's close frame
    let (rc, _out, _err) = harvest(&mut p, CASE).expect("T12: the session regressed to a hang");
    let dt = t0.elapsed();
    windows.t12 = Some((t12_0, now_wall()));
    rows.add(
        "T12 ctrl-d-end-<2s",
        rc == 0 && dt < s(2.0),
        format!("rc={rc} dt={dt:?}"),
    );
}

fn t13(vm: &str, rows: &mut Rows) {
    // SIGINT to the master is a LOCAL event (the signal removal,
    // §4.3.6 — ssh -T semantics): the master dies by its own default
    // (128+2 = 130); the channel dies and the remote child is orphaned,
    // never killed — the backgrounded sleep survives as a documented
    // orphan (no killpg).  The kernel never delivers the TTY's SIGINT
    // to the remote child anyway (it is in its own session).
    let mut p = start_session(vm, &["bash"], &[], None, true);
    let _ = wait_conf(&mut p);
    keystroke(&mut p, b"sleep 300 &\n", s(0.7));
    kill_pid(p.pid(), libc::SIGINT);
    let (rc, _out, _err) = harvest(&mut p, CASE).expect("T13: the session regressed to a hang");
    rows.add("T13 sigint-local-death", rc == 130, format!("rc={rc}"));
    let (_rc, ps_out, _err, _sec) =
        in_session(vm, "ps -eo pid,stat,args -ww | grep -F ' sleep 300'", CASE);
    rows.add(
        "T13 sleep-orphans-in-vm",
        contains_b(&ps_out, b"sleep 300"),
        format!("ps={:?}", &ps_out[..ps_out.len().min(60)]),
    );
}

fn t14(vm: &str, rows: &mut Rows) {
    let (rc, out, err) = drain(
        vm,
        &["bash", "-c", "echo A; echo B >&2; echo C"],
        &[],
        None,
        CASE,
    );
    rows.add(
        "T14 stream-separation",
        rc == Some(0) && out == b"A\nC\n" && err == b"B\n",
        format!(
            "out={:?} err={:?}",
            &out[..out.len().min(20)],
            &err[..err.len().min(20)]
        ),
    );
}

// ------------------------------------------------------------------
// T15: the strace window (the probe's parse, hand-rolled — no regex
// crate in this repo)
// ------------------------------------------------------------------

static MARK_SEQ: AtomicU32 = AtomicU32::new(0x9e37_79b9);

/// The session's unique marker (the probe's uuid4 hex[:8]: anything
/// unique across the matrix).
fn mark8() -> String {
    let c = MARK_SEQ
        .fetch_add(1, Ordering::Relaxed)
        .wrapping_mul(2654435761);
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u32)
        .unwrap_or(0)
        ^ std::process::id();
    format!("{:08x}", c ^ (n << 1))
}

/// `needle` at a whole-word position (no identifier char before),
/// the first one from `start`; None when it never occurs.
fn word_at(hay: &str, needle: &str, start: usize) -> Option<usize> {
    let mut i = start;
    while hay.len() >= i + needle.len() {
        let pos = hay[i..].find(needle)?;
        let abs = i + pos;
        let before = hay.get(abs.saturating_sub(1)..abs).map_or(false, |b| {
            b.chars()
                .next()
                .map_or(false, |c| c.is_ascii_alphanumeric() || c == '_')
        });
        if !before {
            return Some(abs);
        }
        i = abs + 1;
    }
    None
}

/// True when the line carries one of the eight syscalls T15 records
/// (the probe's alternation: fork|vfork|clone3?|poll|wait4|waitpid|
/// execve followed by `(` — `vfork(` rides the `fork(` substring).
fn t15_line(l: &str) -> bool {
    l.contains("fork(")
        || l.contains("clone(")
        || l.contains("poll(")
        || l.contains("wait4(")
        || l.contains("waitpid(")
        || l.contains("execve(")
}

/// The poll shape pin: `poll([ ... ], N, -1)` — one body, the
/// nfds count, the blocking sentinel.  Returns the nfds (the probe's
/// group 1) when the call is fully blocking.
fn poll_shape(line: &str) -> Option<u32> {
    let mut start = 0;
    while let Some(abs) = word_at(line, "poll(", start) {
        let after = &line[abs + 5..];
        if after.starts_with('[') {
            if let Some(close) = after.find(']') {
                if let Some(rest) = after[close + 1..].strip_prefix(", ") {
                    let mut j = 0;
                    while j < rest.len() && rest.as_bytes()[j].is_ascii_digit() {
                        j += 1;
                    }
                    if j > 0 && rest[j..].starts_with(", -1)") {
                        return rest[..j].parse().ok();
                    }
                }
            }
        }
        start = abs + 1;
    }
    None
}

/// The single-WNOHANG-reap form:
/// `wait4|waitpid(PID, ... ) = PID` at end of line, PID == the arg
/// (group 1 == group 2).
fn wait_reap_pid(line: &str) -> Option<u32> {
    let mut start = 0;
    for word in ["waitpid(", "wait4("] {
        while let Some(abs) = word_at(line, word, start) {
            let rest = &line[abs + word.len()..];
            let mut j = 0;
            while j < rest.len() && rest.as_bytes()[j].is_ascii_digit() {
                j += 1;
            }
            if j > 0 {
                let mut lp = None;
                let mut k = line.len();
                while k > 0 {
                    let k2 = k - 1;
                    if line.as_bytes()[k2] == b')' {
                        lp = Some(k2);
                        break;
                    }
                    k = k2;
                }
                if let Some(lp) = lp {
                    if lp > abs + word.len() + j {
                        let tail = line[lp + 1..].trim_start();
                        if let Some(t2) = tail.strip_prefix('=') {
                            let t2 = t2.trim_start();
                            let mut n = 0;
                            while n < t2.len() && t2.as_bytes()[n].is_ascii_digit() {
                                n += 1;
                            }
                            if n > 0 && t2[n..].is_empty() {
                                let g1 = rest[..j].parse::<u32>().ok();
                                let g2 = t2[..n].parse::<u32>().ok();
                                if g1 == g2 {
                                    return g1;
                                }
                            }
                        }
                    }
                }
            }
            start = abs + 1;
        }
    }
    None
}

/// The `SEL <pid> <childpid>` sentinel, first match; None when the
/// scanning session found no session-A remote.
fn find_sel(spout: &[u8]) -> Option<(u32, u32)> {
    let mut i = 0;
    while i + 4 <= spout.len() {
        let pos = spout[i..].windows(4).position(|w| w == b"SEL ")?;
        let abs = i + pos;
        let j = abs + 4;
        let n1 = spout[j..]
            .iter()
            .take_while(|&&b| b.is_ascii_digit())
            .count();
        if n1 > 0 && spout.get(j + n1) == Some(&b' ') {
            let j2 = j + n1 + 1;
            let n2 = spout[j2..]
                .iter()
                .take_while(|&&b| b.is_ascii_digit())
                .count();
            if n2 > 0 {
                let a = std::str::from_utf8(&spout[j..j + n1]).ok()?.parse().ok()?;
                let b = std::str::from_utf8(&spout[j2..j2 + n2])
                    .ok()?
                    .parse()
                    .ok()?;
                return Some((a, b));
            }
        }
        i = abs + 1;
    }
    None
}

fn trunc_str_tail<const N: usize>(l: &str) -> String {
    l.chars()
        .rev()
        .take(N)
        .collect::<String>()
        .chars()
        .rev()
        .collect()
}

fn trunc_str_min<const N: usize>(l: &str) -> String {
    l.chars().take(N).collect()
}

fn contains_b(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// `l.strip() == needle` for byte lines (the probe's `.strip()`
/// comparisons; this toolchain's `str` has no `count(pat)`, and
/// byte lines have no `trim` either).
fn trimmed_eq(l: &[u8], needle: &[u8]) -> bool {
    let mut i = 0;
    let mut j = l.len();
    while i < j && l[i].is_ascii_whitespace() {
        i += 1;
    }
    while j > i && l[j - 1].is_ascii_whitespace() {
        j -= 1;
    }
    &l[i..j] == needle
}

fn t15(vm: &str) -> Vec<(String, bool, String)> {
    let mark = mark8();
    // the sleeper keeps the session alive through the scanning
    // session's boot AND the strace attach
    let mut p = start_session(
        vm,
        &["bash", "-c", &format!("echo mark-{mark}; sleep 8; exit 7")],
        &[],
        None,
        true,
    );
    let _ = wait_conf(&mut p);
    std::thread::sleep(s(1.2));

    let script = format!(
        "LIST=$({SCAN_NATIVE})\n\
         printf '%s\\n' \"$LIST\"\n\
         sel=$(printf '%s\\n' \"$LIST\" | awk -v m=\"mark-{mark}\" '$1==\"REMOTE\" && index($0, \"echo \" m) > 0 {{print $2\" \"$4}}')\n\
         if [ -z \"$sel\" ]; then echo NO_SEL; exit 0; fi\n\
         set -- $sel\n\
         echo SEL \"$1\" \"$2\"\n\
         strace -p \"$1\" -o /tmp/bs15.trace -e trace=fork,vfork,clone,clone3,poll,wait4,waitpid,execve 2>/dev/null &\n\
         sp=$!\n\
         sleep 5.5\n\
         kill $sp 2>/dev/null\n\
         sleep 0.3\n\
         echo TRACE_DUMP\n\
         cat /tmp/bs15.trace 2>/dev/null\n\
         rm -f /tmp/bs15.trace\n\
         echo TRACE_EOF\n"
    );
    let mut sp = start_session(vm, &["bash", "-c", &script], &[], None, true);
    let spout = match harvest(&mut sp, s(40.0)) {
        Ok((_r, o, _e)) => o,
        Err(_) => Vec::new(),
    };
    let rc_a = match harvest(&mut p, s(30.0)) {
        Ok((r, _o, _e)) => r,
        Err(_) => i32::MIN,
    };

    let mut rows: Vec<(String, bool, String)> = Vec::new();
    rows.push((
        "T15 session-status".to_string(),
        rc_a == 7,
        format!("session-A rc={rc_a}"),
    ));

    let sel = find_sel(&spout);
    let no_sel = spout
        .split(|&b| b == b'\n')
        .any(|l| trimmed_eq(l, b"NO_SEL"));
    if no_sel || sel.is_none() {
        // the sentinel is echoed on its own line; a bare substring
        // test false-positives on the scanning session's OWN native
        // row, whose child command line carries the script source
        rows.push((
            "T15 remote-identified".to_string(),
            false,
            format!("session-A remote not found in native form (sel={sel:?})"),
        ));
        for name in [
            "T15 fork-once",
            "T15 no-clone",
            "T15 poll-all-blocking",
            "T15 single-wnohang-reap",
            "T15 no-execve-in-remote",
        ] {
            rows.push((
                name.to_string(),
                false,
                "skipped (no remote pid)".to_string(),
            ));
        }
        return rows;
    }
    let (remote_pid, child_pid) = sel.unwrap();
    rows.push((
        "T15 remote-identified".to_string(),
        true,
        format!("remote={remote_pid} child={child_pid}"),
    ));

    let head = spout
        .windows(11)
        .position(|w| w == b"TRACE_DUMP\n")
        .map(|i| &spout[i + 11..])
        .unwrap_or(&spout[..0]);
    let trace_end = head.windows(10).position(|w| w == b"TRACE_EOF\n");
    let trace = head
        .get(..trace_end.unwrap_or(head.len()))
        .unwrap_or(&spout[..0]);
    let lines: Vec<String> = String::from_utf8_lossy(trace)
        .lines()
        .filter(|l| t15_line(l))
        .map(String::from)
        .collect();

    let forks: Vec<&String> = lines
        .iter()
        .filter(|l| word_at(l, "fork()", 0).is_some())
        .collect();
    rows.push((
        "T15 no-fork-in-window".to_string(),
        forks.is_empty(),
        format!(
            "forks={} sample={:?}",
            forks.len(),
            forks
                .iter()
                .take(1)
                .map(|l| trunc_str_min::<80>(*l))
                .collect::<Vec<_>>()
        ),
    ));

    let no_thread: Vec<&String> = lines
        .iter()
        .filter(|l| {
            word_at(l, "clone3(", 0).is_some()
                || word_at(l, "clone(", 0).is_some()
                || word_at(l, "vfork(", 0).is_some()
        })
        .collect();
    rows.push((
        "T15 no-clone".to_string(),
        no_thread.is_empty(),
        format!(
            "threads={} sample={:?}",
            no_thread.len(),
            no_thread
                .iter()
                .take(1)
                .map(|l| trunc_str_min::<60>(*l))
                .collect::<Vec<_>>()
        ),
    ));

    let polls: Vec<&String> = lines
        .iter()
        .filter(|l| l.contains("poll(") && word_at(l, "poll(", 0).is_some())
        .collect();
    let mut nfds = BTreeSet::new();
    let mut bad_poll: Vec<&String> = Vec::new();
    for l in polls.iter() {
        match poll_shape(l) {
            Some(n) => {
                nfds.insert(n);
            }
            None => bad_poll.push(*l),
        }
    }
    rows.push((
        "T15 poll-all-blocking".to_string(),
        !polls.is_empty()
            && bad_poll.is_empty()
            && nfds.iter().all(|&n| n == 2 || n == 4)
            && nfds.contains(&4),
        format!(
            "polls={} nfds={:?} bad={:?}",
            polls.len(),
            nfds.iter().collect::<Vec<_>>(),
            bad_poll
                .iter()
                .take(1)
                .map(|l| trunc_str_min::<70>(*l))
                .collect::<Vec<_>>()
        ),
    ));

    let waits: Vec<&String> = lines
        .iter()
        .filter(|l| word_at(l, "waitpid(", 0).is_some() || word_at(l, "wait4(", 0).is_some())
        .collect();
    let non_no: Vec<&String> = waits
        .iter()
        .copied()
        .filter(|l| !l.contains("WNOHANG"))
        .collect();
    let mut reaps: Vec<u32> = Vec::new();
    for l in waits.iter() {
        if let Some(pid) = wait_reap_pid(l) {
            reaps.push(pid);
        }
    }
    rows.push((
        "T15 single-wnohang-reap".to_string(),
        non_no.is_empty() && reaps.len() == 1 && reaps[0] == child_pid,
        format!(
            "waits={} non-nohang={} reaps={reaps:?} wanted-child={child_pid}",
            waits.len(),
            non_no.len()
        ),
    ));

    let execs: Vec<&String> = lines
        .iter()
        .filter(|l| word_at(l, "execve(", 0).is_some())
        .collect();
    rows.push((
        "T15 no-execve-in-remote".to_string(),
        execs.is_empty(),
        format!(
            "execves={} sample={:?}",
            execs.len(),
            execs
                .iter()
                .take(1)
                .map(|l| trunc_str_min::<80>(*l))
                .collect::<Vec<_>>()
        ),
    ));

    rows
}

// ------------------------------------------------------------------
// T16: the audit run from INSIDE the VM
// ------------------------------------------------------------------

fn t16(vm: &str, rows: &mut Rows, windows: &Windows) {
    let post = fs_snapshot_in_vm(vm);
    let pre = &windows.t16_pre;
    if !pre.is_empty() && !post.is_empty() {
        let diff: Vec<&String> = post.iter().filter(|l| !pre.contains(*l)).collect();
        let allowed = diff.iter().filter(|l| l.starts_with("/tmp/t8pin ")).count();
        let unexpected = diff.len() - allowed;
        rows.add(
            "T16-fs-snapshot-diff-empty",
            unexpected == 0,
            format!(
                "delta={} allowed-t8pin={allowed} unexpected={:?}",
                diff.len(),
                &diff[..diff.len().min(3)]
            ),
        );
    } else {
        rows.add(
            "T16-fs-snapshot-diff-empty",
            false,
            format!(
                "snapshot missing (pre={} post={})",
                !pre.is_empty(),
                !post.is_empty()
            ),
        );
    }

    // both default-path windows carry the line set and nothing
    // else — both sessions ran plain `bash` to a clean exit
    for (name, win) in [
        ("T16-journal-default-set-t8-window", windows.t8),
        ("T16-journal-default-set-t12-window", windows.t12),
    ] {
        match win {
            None => rows.add(name, false, "window not recorded".to_string()),
            Some((a, b)) => match vm_journal(vm, a, b + 3.0) {
                None => rows.add(name, true, "SKIP: journal unreadable in-VM".to_string()),
                Some(lines) => rows.add(
                    name,
                    journal_default_set_ok(&lines, "bash", 0),
                    format!(
                        "lines={} {:?}",
                        lines.len(),
                        lines
                            .iter()
                            .map(|l| trunc_str_tail::<60>(l))
                            .collect::<Vec<_>>()
                    ),
                ),
            },
        }
    }

    // process residue: the scanning session's own remote is the only
    // live native-form remote; user-command orphans are documented
    // survivors; no zombie; the live remote's exe link is (deleted)
    let script = format!(
        "echo MARK-R\n\
         {SCAN_NATIVE}\
         echo MARK-E\n\
         for f in /proc/[0-9]*/cmdline; do\n\
           [ -r \"$f\" ] || continue\n\
           d=${{f%/cmdline}}; pid=${{d#/proc/}}\n\
           n=$(tr -cd '\\000' < \"$f\" | wc -c)\n\
           s=$(tr '\\000' ' ' < \"$f\")\n\
           [ \"$n\" -eq 2 ] && [ \"$s\" = \"qrsh -s \" ] || continue\n\
           echo EXE $pid $(readlink \"/proc/$pid/exe\")\n\
         done\n\
         echo MARK-Z\n\
         ps -eo pid,ppid,stat,args -ww | awk '$3 ~ /^Z/'\n\
         echo MARK-D\n"
    );
    let (_rc, out, _err, _sec) = in_session(vm, &script, CASE);
    let remotes: Vec<String> = between(&out, b"MARK-R\n", b"MARK-E\n")
        .split(|&b| b == b'\n')
        .map(|l| String::from_utf8_lossy(l).into_owned())
        .filter(|l| l.starts_with("REMOTE "))
        .collect();
    let exes: Vec<String> = t16_section(&out, b"MARK-E\n", b"MARK-Z")
        .split(|&b| b == b'\n')
        .map(|l| String::from_utf8_lossy(l).into_owned())
        .filter(|l| l.starts_with("EXE "))
        .collect();
    let zlines: Vec<String> = t16_section(&out, b"MARK-Z\n", b"MARK-D")
        .split(|&b| b == b'\n')
        .map(|l| String::from_utf8_lossy(l).into_owned())
        .filter(|l| !l.trim().is_empty() && !l.starts_with("PID"))
        .collect();
    rows.add(
        "T16-no-session-residue",
        remotes.len() == 1 && zlines.is_empty(),
        format!(
            "remotes={} zombies={} remotes={:?}",
            remotes.len(),
            zlines.len(),
            remotes
                .iter()
                .map(|l| trunc_str_min::<70>(l))
                .collect::<Vec<_>>()
        ),
    );
    rows.add(
        "T16-exe-deleted-midsession",
        !exes.is_empty() && exes.iter().all(|l| l.contains(" (deleted)")),
        format!(
            "exes={:?}",
            exes.iter()
                .map(|l| trunc_str_tail::<60>(l))
                .collect::<Vec<_>>()
        ),
    );
}

/// T16's section extraction: the script's FINAL marker loses its
/// newline when the session splits the \nJ1\n boundary, so the
/// closing marker is tried with and without its newline.
fn t16_section(out: &[u8], open: &[u8], bare: &[u8]) -> Vec<u8> {
    let io = out.windows(open.len()).position(|w| w == open);
    let so: &[u8] = match io {
        Some(i) => &out[i + open.len()..],
        None => return Vec::new(),
    };
    let end_n = {
        let mut v = Vec::from(bare);
        v.push(b'\n');
        v
    };
    if let Some(j) = so.windows(end_n.len()).position(|w| w == end_n) {
        return so[..j].to_vec();
    }
    if let Some(j) = so.windows(bare.len()).position(|w| w == bare) {
        return so[..j].to_vec();
    }
    so.to_vec()
}

// ------------------------------------------------------------------
// T17: bootstrap latency vs the 1.5 MiB budget
// ------------------------------------------------------------------

fn t17(vm: &str, rows: &mut Rows) {
    let size = std::fs::metadata(binary())
        .map(|m| m.len())
        .unwrap_or(u64::MAX);
    rows.add(
        "T17 artifact-under-budget",
        size < SIZE_BUDGET,
        format!("size={size} budget={SIZE_BUDGET}"),
    );
    let cases: [(&str, &[&str], &[u8]); 2] = [
        ("T17-a true", &["true"], &[]),
        ("T17-b echo-x", &["bash", "-c", "echo x"], b"x\n"),
    ];
    for (name, cmd, want) in cases {
        let t0 = now_wall();
        let (rc, out, _err) = drain(vm, &cmd, &[], None, CASE);
        let dt = now_wall() - t0;
        rows.add(
            &format!("{name} <2s"),
            rc == Some(0) && out.as_slice() == want && dt < 2.0,
            format!("rc={rc:?} dt={dt:.2} out={:?}", &out[..out.len().min(20)]),
        );
    }
}

// ------------------------------------------------------------------

#[test]
fn qubes_matrix() {
    let vm = match std::env::var("QUBES_TEST_VM") {
        Ok(v) if !v.is_empty() => v,
        _ => {
            eprintln!(
                "SKIP: QUBES_TEST_VM unset — the matrix audits a REAL Qubes \
domain (the local suites already cover the byte discipline)\n  \
usage: QUBES_TEST_VM=<vm-name> cargo test --test qubes_matrix \
(or: make test-qubes VM=<vm-name>)"
            );
            return;
        }
    };
    let mut rows = Rows::new();
    // the snapshot brackets EVERY session of the matrix: AFTER a
    // green preflight, BEFORE the incident (the first connect to a
    // still-warming-up domain can be masked); a successful session
    // leaves no disk trace, so the baseline is clean
    preflight(&vm);
    let fs = fs_snapshot_in_vm(&vm);
    rows.add(
        "T16-fs-snapshot-taken",
        !fs.is_empty(),
        format!("lines={}", fs.len()),
    );
    let mut windows = Windows {
        t8: None,
        t10: None,
        t12: None,
        t16_pre: fs,
    };
    t8(&vm, &mut rows, &mut windows);
    t9(&vm, &mut rows);
    t10(&vm, &mut rows, &mut windows);
    t11(&vm, &mut rows);
    t12(&vm, &mut rows, &mut windows);
    t13(&vm, &mut rows);
    t14(&vm, &mut rows);
    for (name, ok, detail) in t15(&vm) {
        rows.add(&name, ok, detail);
    }
    t16(&vm, &mut rows, &windows);
    t17(&vm, &mut rows);
    rows.finish();
}
