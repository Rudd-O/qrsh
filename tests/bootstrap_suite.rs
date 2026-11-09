//! bootstrap_suite.rs — the bootstrap sandbox (spec section 5.5) +
//! the no-trace audit half that is observable locally (section 5.5).
//! Drives the master against the fake qrexec-client-vm lane so the
//! whole bootstrap lane runs on this machine: the master streams its
//! own artifact behind the helper one-liner; the helper mktemp's it,
//! checks the staged file against
//! the published length, unlinks it, and fileless-execs the remote
//! over the proxy's stdio.
//!
//! ONE sequential test: the global state (journal identity,
//! /proc residue, the /tmp capture file) forbids parallelizing the
//! flights — L1's default-path window is judged against what every
//! later flight leaves behind.
//!
//!   L1  baseline: `bash -c 'echo L1; sleep 8; exit 7'` — master rc 7,
//!       stream-#0 carries `L1\n`; the pre/post filesystem snapshot
//!       diff under /tmp /var/tmp /run/user/$EUID is empty; mid-session
//!       the remote's /proc/<pid>/exe reads `(deleted)` (fileless,
//!       wire spec section 3.2); the 8 s flight makes the remote observable
//!       under /proc mid-session, and the session ends with exactly
//!       the default-path journal set over its own window
//!   L2  lane-level short-N tamper (BSH_FAKE_TAMPER=short-n): the
//!       length row must fire — 126, empty out/err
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
use std::process::Command;

use common::{
    cmdline_of, fake_lane, fs_snapshot, harvest, now_wall, proc_alive, run_master, s,
    scavenge_cmdline, start_master, wait_journal_lines, wait_remote_ready, IDENT_REMOTE,
};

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
const TEMPLATE_BODY: &str = r#"d=""; for b in /run/user/$EUID /tmp /var/tmp; do d=$(mktemp -d "$b/.bsh.XXXXXXXX" 2>/dev/null) && break; done; [ -z "$d" ] && { printf "\000\176\000\000\000\033""bootstrap failed: workspace"; exit 126; }; head -c "<N>" >"$d/b" || { printf "\000\176\000\000\000\031""bootstrap failed: payload"; exit 126; }; chmod 700 "$d/b" || { printf "\000\176\000\000\000\033""bootstrap failed: workspace"; exit 126; }; sz=$(wc -c <"$d/b" 2>/dev/null); [ "$sz" = "<N>" ] || { printf "\000\176\000\000\000\030""bootstrap failed: length"; exit 126; }; exec 3<"$d/b"; rm -f "$d/b" || { printf "\000\176\000\000\000\033""bootstrap failed: workspace"; exit 126; }; rmdir "$d" || { printf "\000\176\000\000\000\033""bootstrap failed: workspace"; exit 126; }; exec -a "qrsh" /proc/self/fd/3 -s "$@""#;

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
    let mut rows = Rows::new();
    let lane = fake_lane();

    // --- L1: the baseline session (default path — the zero-trace run) ---
    let snap_pre = fs_snapshot();
    let t0 = now_wall();
    let mut m = start_master(
        Some(&lane),
        &[common::binary().to_string()],
        &[],
        "fakevm",
        &["bash", "-c", "echo L1; sleep 8; exit 7"],
        &[],
        None,
        false,
    );
    // one flight: the `sleep 8` keeps the remote alive long enough to
    // be observable under /proc mid-session
    let got = wait_remote_ready(m.pid(), b"qrsh\0-s\0", s(40.0));
    let (rc, out, _err) = harvest(&mut m, s(45.0)).expect("L1: the session regressed to a hang");
    let t1 = now_wall();
    let snap_post = fs_snapshot();
    let diff = snap_pre.symmetric_difference(&snap_post).count();
    rows.add("L1 snapshot-diff-empty", diff == 0, format!("delta={diff}"));
    rows.add(
        "L1 status-7-fidelity + stream-0",
        rc == 7 && out.windows(3).any(|w| w == b"L1\n"),
        format!("rc={rc} out={:?}", &out[..out.len().min(40)]),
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
    // belt: if the flight had to be killed, its sleep child may
    // survive — find it under its exact cmdline and stop it
    let _ = scavenge_cmdline(b"bash\0-c\0echo L1; sleep 8; exit 7\0", libc::SIGTERM);

    // journal windows are padded by +3 s on the tail (second-granularity
    // clock); the default-window judgment is content-strict
    std::thread::sleep(s(3.0));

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
        "L2 short-file-length-126",
        rc == 126 && out.is_empty() && err.is_empty(),
        format!("rc={rc} out={:?}", &out[..out.len().min(40)]),
    );

    // --- L3: the frozen-line shape assertion (section 5.5 contract) ---
    let n = fs::metadata(common::binary())
        .expect("artifact metadata")
        .len();
    let cap = format!("/tmp/opencode_bsh_cap_{}.txt", std::process::id());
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
    let j_l1 = wait_journal_lines(
        IDENT_REMOTE,
        t0,
        t1 + 3.0,
        s(20.0),
        Some("child exited, status 7"),
        1,
    );
    let j_l3 = wait_journal_lines(
        IDENT_REMOTE,
        l3_t0,
        l3_t1 + 3.0,
        s(20.0),
        Some("child exited"),
        1,
    );
    let j_l1 = match (&j_l1, &got) {
        (Some(lines), Some((pid, _))) => {
            // strict identities pierce the wall-clock padding: judge
            // the window on L1's own lines only
            Some(
                lines
                    .iter()
                    .filter(|l| l.contains(&format!("[{pid}]:")))
                    .cloned()
                    .collect(),
            )
        }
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
        let l1_word = r"bash -c 'echo L1; sleep 8; exit 7'";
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
            pats.iter().any(|p| cl.as_slice() == *p).then_some(pid)
        })
        .collect();
    rows.add(
        "no-session-residue",
        residue.is_empty(),
        format!("survivors={residue:?}"),
    );

    rows.finish();
}
