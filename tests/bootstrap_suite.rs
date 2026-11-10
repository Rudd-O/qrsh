//! bootstrap_suite.rs — the bootstrap sandbox (spec section 5.5) +
//! the no-trace audit half that is observable locally (section 5.5).
//! Drives the master against the fake qrexec-client-vm lane so the
//! whole bootstrap lane runs on this machine: the master streams its
//! own artifact behind the helper one-liner; the helper mktemp's it,
//! checks the staged file against
//! the published length, unlinks it, and fileless-execs the remote
//! over the proxy's stdio.
//!
//! ONE sequential test: L1's window judgments read machine-global
//! state, so the flights run in order inside this test.  Concurrent
//! `make test` runs overlap freely — every global read is scoped to
//! this run: the journal wait on this run's remote pid (the `[pid]:`
//! tag in every line), the residue scan on this run's lane in the
//! process env, the snapshot on the `.bsh` staging namespace judged
//! on persistence (a concurrent run's millisecond helper dir can
//! straddle at most one snapshot) and on the flight's own window (a
//! concurrent run's by-design tamper residue is born seconds away
//! from this flight), and `sweep_bsh_residue` never touches a dir a
//! live flight holds.
//!
//!   L1  baseline: `bash -c 'echo L1; sleep 1; exit 7'` — master rc 7,
//!       stream-#0 carries `L1\n`; the no-trace snapshot diff under
//!       /tmp /var/tmp /run/user/$EUID is empty — judged on the
//!       `.bsh` staging namespace (wire spec section 3.2.2, the
//!       helper's only writable place), entry vs post-flight
//!       persistence; mid-session the remote's /proc/<pid>/exe reads
//!       `(deleted)` (fileless, wire spec section 3.2); the 1 s
//!       flight keeps the remote observable under /proc mid-session,
//!       and the session ends with exactly the default-path journal
//!       set over its own window
//!   L2  lane-level short-N tamper (BSH_FAKE_TAMPER=short-n): the
//!       length row must fire — 125, empty out/err
//!   L3  the frozen-line shape assertion (section 5.5): BSH_FAKE_CAPTURE
//!       records the helper's consumed logical line; byte-exact vs a
//!       harness re-render of the wire spec section 3.2.2 template
//!
//! The journal assertions SKIP (never fail) when the journal is
//! unreadable from the test user at all (section 5.5's self-test: the
//! remote role runs on the test machine, so its syslog lines land in
//! the local journal under the same ident; the hard enforcement stays
//! with the in-VM run).

mod common;

use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::process::Command;

use common::{
    cmdline_of, fake_lane, harvest, now_wall, proc_alive, run_master, s, scavenge_cmdline,
    start_master, uid, wait_journal_lines, wait_journal_lines_for, wait_remote_ready,
    IDENT_REMOTE,
};

// ------------------------------------------------------------------
// residue hygiene (the section 3.2.2 staging namespace)
// ------------------------------------------------------------------

/// The paths any live process currently holds open (the
/// /proc/*/fd/* readlinks) — the sweep's live-holder test: a flight
/// staging into its own `.bsh.X` dir keeps the staged file open
/// (`exec 3<"$d/b"`) from the length check to the remote exec, so it
/// is never swept from under a live helper.
fn open_paths() -> std::collections::HashSet<String> {
    let mut set = std::collections::HashSet::new();
    let Ok(entry) = fs::read_dir("/proc") else {
        return set;
    };
    for d in entry.flatten() {
        let name = d.file_name().to_string_lossy().into_owned();
        if !name.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let Ok(fds) = fs::read_dir(format!("/proc/{name}/fd")) else {
            continue;
        };
        for f in fds.flatten() {
            if let Ok(t) = fs::read_link(f.path()) {
                set.insert(t.to_string_lossy().into_owned());
            }
        }
    }
    set
}

/// A helper anywhere mid-bootstrap (any run): its cmdline carries
/// the section 3.2.2 body until it exec's the remote over itself, so
/// the marker is live exactly while a `.bsh.X` dir is being staged.
/// While one is in flight the sweep defers its fresh-tamper
/// deletions: a concurrent tamper flight's dir is holderless for the
/// milliseconds between its length check and its `exec 3<`, and
/// sweeping it would break that flight's exec (its rc would settle
/// 1, not 125).
fn helper_in_flight() -> bool {
    let mark = b"bootstrap failed: length";
    let Ok(entry) = fs::read_dir("/proc") else {
        return false;
    };
    for d in entry.flatten() {
        let name = d.file_name().to_string_lossy().into_owned();
        if !name.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        if let Ok(cl) = fs::read(format!("/proc/{name}/cmdline")) {
            if cl.windows(mark.len()).any(|w| w == mark) {
                return true;
            }
        }
    }
    false
}

/// Clear the helper temp-namespace residue (`.bsh.XXXXXXXX` under the
/// three stage roots, section 3.2.2) left by flights that died before
/// their own `rm`/`rmdir` — the short-N tamper flight leaves it by
/// design, and a killed master orphans its helper mid-staging.  Run
/// at test entry and after the tamper flight, so a dead run cannot
/// poison the next run's L1 window and the machine stops accumulating
/// junk.  A dir a live flight stages into is protected: its staged
/// file is held open until the helper exec's the remote, and while
/// any helper is in flight the fresh tamper residue (the one moment
/// a tamper dir is holderless) waits for a later sweep.  The rest —
/// holderless, aged past 1 s — goes regardless of shape.
fn sweep_bsh_residue(artifact_len: u64) {
    let held = open_paths();
    let defer = helper_in_flight();
    for root in ["/tmp", "/var/tmp", &format!("/run/user/{}", uid())] {
        let Ok(rd) = fs::read_dir(root) else {
            continue;
        };
        for e in rd.flatten() {
            let name = e.file_name();
            if !name.as_os_str().as_bytes().starts_with(b".bsh.") || !e.path().is_dir() {
                continue;
            }
            let dir = e.path();
            let b = dir.join("b");
            let live = held.contains(dir.to_string_lossy().as_ref())
                || held.contains(b.to_string_lossy().as_ref());
            if live {
                continue;
            }
            let stale = fs::metadata(&dir)
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.elapsed().ok())
                .map_or(false, |age| age > s(1.0));
            let tamper = fs::metadata(&b).map_or(false, |m| m.len() == artifact_len / 2);
            if stale || (!defer && tamper) {
                let _ = fs::remove_dir_all(&dir);
            }
        }
    }
}

/// The `.bsh.XXXXXXXX` staging dirs (section 3.2.2) under the three
/// candidate roots, as a set of paths: the L1 no-trace snapshot,
/// scoped to the helper's only writable namespace, so machine
/// activity outside it never counts as this flight's trace.
fn bsh_snapshot() -> std::collections::HashSet<String> {
    let mut set = std::collections::HashSet::new();
    for root in ["/tmp", "/var/tmp", &format!("/run/user/{}", uid())] {
        let Ok(rd) = fs::read_dir(root) else {
            continue;
        };
        for e in rd.flatten() {
            let name = e.file_name();
            if name.as_os_str().as_bytes().starts_with(b".bsh.") && e.path().is_dir() {
                set.insert(e.path().to_string_lossy().into_owned());
            }
        }
    }
    set
}

// ------------------------------------------------------------------
// the case ledger (the probe prints one row per case; the test fails
// once with every failed row at the end)
// ------------------------------------------------------------------

struct Rows {
    v: Vec<(String, bool, String)>,
}

impl Rows {
    fn new() -> Self {
        Rows { v: Vec::new() }
    }

    fn add(&mut self, name: &str, ok: bool, detail: String) {
        println!("{name:29} {} {}", if ok { "ok" } else { "FAIL" }, detail);
        self.v.push((name.to_string(), ok, detail));
    }

    fn finish(self) {
        let bad: Vec<&(String, bool, String)> = self.v.iter().filter(|(_n, ok, _d)| !ok).collect();
        assert!(
            bad.is_empty(),
            "bootstrap sandbox + no-trace audit: {} failed:\n  {}",
            bad.len(),
            bad.iter()
                .map(|(n, _ok, d)| format!("{n}: {d}"))
                .collect::<Vec<_>>()
                .join("\n  ")
        );
    }
}

// ------------------------------------------------------------------
// the wire spec section 3.2.2 template, one constant (L3's byte-exact basis)
// ------------------------------------------------------------------
// Mirrors src/master.rs's HELPER_BODY: the `<N>` placeholder is the
// only field the master substitutes (it rides in two places — the
// `head` length and the staged-length check); the command does not
// appear on the line at all (wire spec section 3.2.2 — the tail is ` sh [-d]`,
// nothing else).
const TEMPLATE_BODY: &str = r#"d=""; for b in /run/user/$EUID /tmp /var/tmp; do d=$(mktemp -d "$b/.bsh.XXXXXXXX" 2>/dev/null) && break; done; [ -z "$d" ] && { printf "\000\175\000\000\000\033""bootstrap failed: workspace"; exit 125; }; head -c "<N>" >"$d/b" || { printf "\000\175\000\000\000\031""bootstrap failed: payload"; exit 125; }; chmod 700 "$d/b" || { printf "\000\175\000\000\000\033""bootstrap failed: workspace"; exit 125; }; sz=$(wc -c <"$d/b" 2>/dev/null); [ "$sz" = "<N>" ] || { printf "\000\175\000\000\000\030""bootstrap failed: length"; exit 125; }; exec 3<"$d/b"; rm -f "$d/b" || { printf "\000\175\000\000\000\033""bootstrap failed: workspace"; exit 125; }; rmdir "$d" || { printf "\000\175\000\000\000\033""bootstrap failed: workspace"; exit 125; }; exec -a "qrsh" /proc/self/fd/3 -s "$@""#;

/// Re-render the expected helper line, harness-style: one template
/// constant + N + the -d flag (section 5.5 L3).
fn render_helper_line(n: u64, debug: bool) -> String {
    let body = TEMPLATE_BODY.replace("<N>", &n.to_string());
    let mut line = String::from("exec bash -c '");
    line.push_str(&body);
    line.push_str("' sh");
    if debug {
        line.push_str(" -d");
    }
    line
}

// ------------------------------------------------------------------

#[test]
fn bootstrap_sandbox_and_audit() {
    let n = fs::metadata(common::binary()).expect("artifact metadata").len();
    sweep_bsh_residue(n);
    let mut rows = Rows::new();
    let lane = fake_lane();

    // --- L1: the baseline session (default path — the zero-trace run) ---
    let snap_pre = bsh_snapshot();
    let t0 = now_wall();
    let mut m = start_master(
        Some(&lane),
        &[common::binary().to_string()],
        &[],
        "fakevm",
        &["bash", "-c", "echo L1; sleep 1; exit 7"],
        &[],
        None,
        false,
    );
    // one flight: the `sleep 1` keeps the remote alive long enough to
    // be observable under /proc mid-session
    let got = wait_remote_ready(m.pid(), b"qrsh\0-s\0", s(40.0));
    let (rc, out, err) = harvest(&mut m, s(45.0)).expect("L1: the session regressed to a hang");
    let t1 = now_wall();
    // persistence + flight window: a concurrent run's helper dir
    // (mktemp -> rmdir, milliseconds) can straddle exactly one
    // snapshot, and its tamper residue (the short-N flight leaves
    // `.bsh.X/b` by design) is born ~5 s into that run — outside
    // this flight's own window.  Only an entry present in BOTH the
    // settle (t1 + 1 s) and the final (t1 + 3.5 s) snapshots, absent
    // at entry, AND created during this flight ([t0, t1]) counts as
    // this flight's trace
    let now = std::time::Instant::now();
    let settle_at = now + s(1.0);
    let final_at = now + s(3.5);
    std::thread::sleep(settle_at - now);
    let snap_settle = bsh_snapshot();
    std::thread::sleep(final_at - settle_at);
    let snap_final = bsh_snapshot();
    let mut diff = 0;
    for p in snap_settle.intersection(&snap_final) {
        if snap_pre.contains(p) {
            continue;
        }
        let created = fs::metadata(p)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|age| age.as_secs_f64());
        if created.map_or(true, |c| !(t0..=t1).contains(&c)) {
            continue;
        }
        diff += 1;
    }
    rows.add("L1 snapshot-diff-empty", diff == 0, format!("delta={diff}"));
    rows.add(
        "L1 status-7-fidelity + stream-0",
        rc == 7 && out.windows(3).any(|w| w == b"L1\n"),
        format!(
            "rc={rc} out={:?} lane={} err={}",
            &out[..out.len().min(40)],
            lane.display(),
            String::from_utf8_lossy(&err)
        ),
    );
    let exe_ok = match &got {
        Some((_pid, exe)) => exe.as_deref().map_or(false, |e| e.ends_with(" (deleted)")),
        None => false,
    };
    rows.add(
        "L1 fileless-exe-(deleted)",
        exe_ok,
        match &got {
            Some((pid, exe)) => format!("pid={pid} exe={exe:?}"),
            None => "remote never observable mid-session".to_string(),
        },
    );
    // the remote is reaped by its parent (the master) at session end:
    // no zombie, no survivor under the recorded pid
    let gone = got.as_ref().map_or(false, |(pid, _)| !proc_alive(*pid));
    rows.add(
        "L1 remote-reaped-post-session",
        gone,
        format!("pid={:?}", got.as_ref().map(|(p, _)| *p)),
    );
    // belt: if the flight had to be killed, its command child may
    // survive — find it under its exact cmdline, scoped to this
    // run's lane (a concurrent run's own child is its flight), and
    // stop it
    let _ = scavenge_cmdline(
        b"bash\0-c\0echo L1; sleep 1; exit 7\0",
        lane.as_os_str().as_bytes(),
        libc::SIGTERM,
    );

    // --- L2: lane-level short-N tamper — the length row must fire ---
    let (rc, out, err, _l2_t0, _l2_t1) = run_master(
        None,
        Some(&lane),
        &["-d"],
        "fakevm",
        &["bash", "-c", "echo should-not-run; exit 7"],
        &[("BSH_FAKE_TAMPER", "short-n")],
        s(60.0),
    );
    rows.add(
        "L2 short-file-length-125",
        rc == 125 && out.is_empty() && err.is_empty(),
        format!(
            "rc={rc} out={:?} lane={} err={}",
            &out[..out.len().min(40)],
            lane.display(),
            String::from_utf8_lossy(&err)
        ),
    );
    // the tamper flight's residue is by design (the helper exits 125
    // before its `rm`/`rmdir`); sweep it now, so it never reaches the
    // next run's L1 window
    sweep_bsh_residue(n);

    // --- L3: the frozen-line shape assertion (section 5.5 contract) ---
    // this run's own scratch subdir under target/ (unique per run,
    // outside the snapshot roots): the captured frozen line
    let cap_dir = common::repo_root()
        .join("target")
        .join(format!("bsh-cap-{}", std::process::id()));
    let _ = fs::create_dir_all(&cap_dir);
    let cap = format!("{}/frozen-line.txt", cap_dir.to_str().expect("utf-8 path"));
    let _ = fs::remove_file(&cap);
    let (rc, _out, _err, l3_t0, l3_t1) = run_master(
        None,
        Some(&lane),
        &["-d"],
        "fakevm",
        &["true"],
        &[("BSH_FAKE_CAPTURE", cap.as_str())],
        s(60.0),
    );
    let frozen = fs::read(&cap);
    let _ = fs::remove_file(&cap);
    let _ = fs::remove_dir_all(&cap_dir);
    let expected = render_helper_line(n, true);
    match frozen {
        Err(e) => rows.add(
            "L3 frozen-line-shape",
            false,
            format!("capture missing: {e:?}"),
        ),
        Ok(frozen) => {
            let line = String::from_utf8_lossy(&frozen).into_owned();
            // the capture carries the consumed line including its
            // trailing newline; the on-wire command is the line minus
            // that newline
            let text = line.strip_suffix('\n').unwrap_or(&line).to_string();
            let mut checks: Vec<(String, bool)> = vec![
                ("session succeeded (rc 0)".to_string(), rc == 0),
                (
                    "one physical line".to_string(),
                    line.ends_with('\n') && line.matches('\n').count() == 1,
                ),
                (
                    "starts with exec bash -c '".to_string(),
                    text.starts_with("exec bash -c '"),
                ),
                ("trailing ` sh -d`".to_string(), text.ends_with(" sh -d")),
                // two closing quotes: three `split` regions (this toolchain's
                // `str` has no `count(pat)` — `split().count()` is the idiom)
                (
                    "one single-quoted region".to_string(),
                    text.split('\'').count() == 3,
                ),
                (
                    "zero inner '".to_string(),
                    text.split('\'')
                        .nth(1)
                        .map_or(true, |region| !region.contains('\'')),
                ),
                ("no unsubstituted <N>".to_string(), !text.contains("<N>")),
                (
                    "N substituted (both places)".to_string(),
                    text.contains(&format!("head -c \"{}\"", n))
                        && text.contains(&format!("[ \"$sz\" = \"{}\"", n)),
                ),
                (
                    "no command-tail field".to_string(),
                    // the probe's rsplit("'", 1)[1]: everything AFTER the
                    // final closing quote — the tail field, and nothing
                    // else
                    text.rsplit('\'').nth(0).unwrap_or("") == " sh -d",
                ),
                ("total <= 4 KiB".to_string(), line.len() <= 4 * 1024),
                (
                    "byte-exact vs harness re-render".to_string(),
                    line == format!("{expected}\n"),
                ),
            ];
            let b = Command::new("bash").args(["-n", "-c", &line]).output();
            checks.push((
                "bash -n clean".to_string(),
                b.map_or(false, |o| o.status.code() == Some(0)),
            ));
            let ok = checks.iter().all(|(_n, o)| *o);
            let mut detail = format!("N={n} len={} rc={rc}", line.len());
            if !ok {
                detail += " failed=";
                detail += &checks
                    .iter()
                    .filter(|(_n, o)| !*o)
                    .map(|(n, _)| n.as_str())
                    .collect::<Vec<_>>()
                    .join(",");
                // the first differing byte, evidence for the re-render
                for (i, (a, b)) in line
                    .chars()
                    .zip(format!("{expected}\n").chars())
                    .enumerate()
                {
                    if a != b {
                        detail += &format!(" first-diff@{i}");
                        break;
                    }
                }
            }
            rows.add("L3 frozen-line-shape", ok, detail);
        }
    }

    // --- section 5.5: the journal audit over the wall-time windows ---
    // concurrent runs emit the identical default-path line set, so
    // L1's wait is scoped to this run's remote pid (the `[pid]:` tag
    // in every line); the unscoped wait only runs when the remote
    // was never observed (the failure path)
    let got_pid = got.as_ref().map(|(pid, _)| *pid);
    let j_l1_raw = match got_pid {
        Some(pid) => wait_journal_lines_for(
            pid,
            IDENT_REMOTE,
            t0,
            t1 + 3.0,
            s(20.0),
            "child exited, status 7",
        ),
        None => wait_journal_lines(IDENT_REMOTE, t0, t1 + 3.0, s(20.0), Some("child exited, status 7"), 1),
    };
    let j_l3 = wait_journal_lines(
        IDENT_REMOTE,
        l3_t0,
        l3_t1 + 3.0,
        s(20.0),
        Some("child exited"),
        1,
    );
    let j_l1 = match (&j_l1_raw, got_pid) {
        (Some(lines), Some(pid)) => Some(
            lines
                .iter()
                .filter(|l| l.contains(&format!("[{pid}]:")))
                .cloned()
                .collect(),
        ),
        (cur, _) => cur.clone(),
    };
    if j_l1.is_none() || j_l3.is_none() {
        // the journal is not queryable from the test user at all:
        // report SKIP, never fail (section 5.5)
        for n in [
            "journal-visibility-self-test",
            "default-window-default-set",
            "debug-window-nonzero-remote-lines",
        ] {
            rows.add(n, true, "SKIP journal unreadable".to_string());
        }
    } else {
        let j_l1 = j_l1.unwrap();
        let j_l3 = j_l3.unwrap();
        rows.add(
            "journal-visibility-self-test",
            !j_l3.is_empty(),
            format!("{} remote lines in the -d window", j_l3.len()),
        );
        // section 4.10.2/4.8: the default-path remote journal
        // carries the line set and nothing else — exactly the three
        // info lines
        let has = |frag: &str, lines: &[String]| lines.iter().any(|l| l.contains(frag));
        let l1_word = r"bash -c 'echo L1; sleep 1; exit 7'";
        let default_set = j_l1.len() == 3
            && has("remote: Started with arguments: -s", &j_l1)
            && has(&format!("remote: Started {l1_word}"), &j_l1)
            && has("child exited, status 7", &j_l1)
            && !has("Received command", &j_l1)
            && !has("-s -d", &j_l1);
        rows.add(
            "default-window-default-set",
            default_set,
            format!(
                "{} remote lines in L1's default window: {:?}",
                j_l1.len(),
                j_l1.iter().take(3).collect::<Vec<_>>()
            ),
        );
        rows.add(
            "debug-window-nonzero-remote-lines",
            !j_l3.is_empty(),
            format!("{} remote lines in the -d window", j_l3.len()),
        );
    }

    // --- section 5.5: process residue after all flights ---
    // scoped to THIS run: a survivor must carry this run's fake lane
    // in its environment (PATH — inherited from the master through
    // the helper to the remote and the command), so another suite's
    // live remote (its own lane) is not this run's residue.  The
    // env survives the orphaning a killed master causes, so a true
    // survivor is still caught.
    let lane_mark = lane.as_os_str().as_bytes();
    let residue: Vec<u32> = std::fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let pid = name.parse::<u32>().ok()?;
            let cl = cmdline_of(pid)?;
            let pats: &[&[u8]] = &[
                b"qrsh\0-s\0",
                b"qrsh\0-s\0-d\0",
                b"bash\0-c\0echo should-not-run; exit 7\0",
            ];
            if !pats.iter().any(|p| cl.as_slice() == *p) {
                return None;
            }
            let mine = std::fs::read(format!("/proc/{pid}/environ"))
                .map(|env| env.windows(lane_mark.len()).any(|w| w == lane_mark))
                .unwrap_or(false);
            mine.then_some(pid)
        })
        .collect();
    rows.add(
        "no-session-residue",
        residue.is_empty(),
        format!("survivors={residue:?}"),
    );

    rows.finish();
}
