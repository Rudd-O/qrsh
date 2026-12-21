//! protocol_matrix.rs — the level-1 curated exhaustive matrix
//! (Extended test plan §4).  Phase 1 ships the harness extensions
//! (§3.1–§3.3), the curated cells (r1 exec position, r2 session lane,
//! m3 readiness, m4 exec reply, m5 spawn report), and the all-256
//! code sweep (§4.4).  Phase 2 ships the sequence cases (§4.6 — r3
//! lane monotonicity in both child-lifetime arms, m6 demux), the
//! sink-death cells (m7, main P15, over the §3.3 spawn variant), the
//! err-lane byte-2 cell (§4.2, main §4.4.4), and the length-boundary
//! sweep (§4.5).
//!
//! The plan (§4.1) restates no expectation: each cell's resolution is
//! the canonical document's, so every test is named for its
//! expectation and carries a comment citing the spec item it
//! implements.  The curated cells compare a golden triple (status,
//! log lines, channel record) against `tests/golden/matrix/<case>.
//! golden`; the sweep compares each behavior class against
//! `tests/golden/sweep/<position>__<class>.golden`.  Both regenerate
//! with `BSH_REGEN_MATRIX=1`.
//!
//! The r2 cells orphan their `sleep 30` child when the protocol error
//! settles 124 with the child alive (main P8: the remote never kills
//! its child); the env-marked scavenge reaps the stray after the
//! drive.  The master cells run the scripted peer (§3.2): the fake
//! proxy consumes the helper line, discards the artifact, then speaks
//! a fixed script as "the remote" and captures the master's writes.

mod common;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use common::{
    drive_remote, enc, scavenge_cmdline, split_confirmation, s, Action, CASE_TIMEOUT, DriveOpts,
    DriveRes,
};

/// The session frame cap (the crate's `MAX_MUX_READ`, wire spec
/// §3.5): the max data-frame payload — the length sweep's boundary.
const SESSION_CAP: u32 = 64 * 1024 - 4;
/// The exec block cap (`MAX_CMD_BLOCK`, wire spec §3.3): 4 MiB.
const MAX_CMD_BLOCK: u32 = 4 * 1024 * 1024;
/// The spawn-fault payload cap (`MAX_SPAWN_FAULT`, wire spec §3.4):
/// 1 KiB, with a 2-byte floor (the u16 code head).
const MAX_SPAWN_FAULT: u32 = 1024;

// ------------------------------------------------------------------
// the golden runner (Extended test plan §3.3)
// ------------------------------------------------------------------

fn golden_dir() -> PathBuf {
    common::repo_root()
        .join("tests")
        .join("golden")
        .join("matrix")
}

fn regen() -> bool {
    std::env::var("BSH_REGEN_MATRIX")
        .map(|v| v == "1")
        .unwrap_or(false)
}

fn golden_path(case: &str) -> PathBuf {
    golden_dir().join(format!("{case}.golden"))
}

/// Compare the observed triple against the case's golden, or write it
/// under `BSH_REGEN_MATRIX=1`.  A missing golden is a hard error — the
/// matrix is the completeness claim, so a cell with no recorded
/// settlement is not a pass.
fn check_golden(case: &str, observed: &str) {
    let path = golden_path(case);
    if regen() {
        std::fs::create_dir_all(golden_dir()).expect("create the golden dir");
        std::fs::write(&path, observed)
            .unwrap_or_else(|e| panic!("write golden {}: {e}", path.display()));
        return;
    }
    match std::fs::read_to_string(&path) {
        Ok(golden) => {
            if golden != observed {
                panic!(
                    "{case}: golden mismatch\n--- recorded ---\n{golden}\n--- observed ---\n{observed}"
                );
            }
        }
        Err(_) => panic!(
            "{case}: golden missing ({}) — run with BSH_REGEN_MATRIX=1 to record it",
            path.display()
        ),
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The remote-side observed triple: status, the exec reply, the
/// remote's stderr (the deterministic `eprintln` surface), and the
/// channel record past the reply.  The lane is demuxed to its report
/// and frames; the `StdinClosed` report (wire code 26, demuxed as the
/// stream-2 close) is omitted — for a child that exits, its emission
/// races the death reap (main P9: "with the death remembered, the
/// report is not emitted") — and the frames are sorted, the close
/// order being load-dependent.  The golden records the deterministic set.
fn observe_remote(r: &DriveRes) -> String {
    let lane = if r.raw.is_empty() {
        "empty".to_string()
    } else {
        match split_confirmation(&r.raw) {
            Ok((ret, mut frames)) => {
                frames.sort_by_key(|f| (f.stream, f.active));
                let mut parts = vec![format!("report={ret}")];
                for f in frames.iter().filter(|f| !(f.stream == 2 && !f.active)) {
                    parts.push(format!(
                        "frame(stream={},active={},payload={})",
                        f.stream,
                        f.active,
                        hex(&f.payload)
                    ));
                }
                parts.join("|")
            }
            Err(e) => format!("undemuxed: {e} | raw={}", hex(&r.raw)),
        }
    };
    format!(
        "status={}\nexec_reply={}\nstderr={}\nlane={}\n",
        r.rc,
        r.exec_reply
            .map(|x| x.to_string())
            .unwrap_or_else(|| "-".to_string()),
        String::from_utf8_lossy(&r.err),
        lane,
    )
}

/// The dead-arm cell's observer: the contract only — the status, the
/// exec reply, the remote's stderr.  Which child-EOF close frame
/// (27 or 28) drains before the protocol error cuts the drain is
/// schedule-dependent under load (the close order and the SIGCHLD
/// delivery race the wakes), so the fingerprint is not recorded; the
/// cell's claim is the status — main P8: the remembered status wins
/// over the defensive 124 — and that is what the golden records.
fn observe_dead_arm_contract(r: &DriveRes) -> String {
    format!(
        "status={}\nexec_reply={}\nstderr={}\n",
        r.rc,
        r.exec_reply
            .map(|x| x.to_string())
            .unwrap_or_else(|| "-".to_string()),
        String::from_utf8_lossy(&r.err),
    )
}

/// The master-side observed triple: the caller-visible status, the
/// master's stdout and stderr (hex — empty for the boot cells; the
/// handler lines are journal-only, §3.3), and the scripted peer's
/// capture (what the master wrote to the channel).
fn observe_master(rc: i32, out: &[u8], err: &[u8], capture: &[u8]) -> String {
    format!(
        "status={}\nstdout_hex={}\nstderr_hex={}\ncapture_hex={}\n",
        rc,
        hex(out),
        hex(err),
        hex(capture),
    )
}

// ------------------------------------------------------------------
// r1 — the exec position (wire §3.3 step d; the refusal class)
// ------------------------------------------------------------------

/// A refusal-class drive: the exact bytes ride the channel in place of
/// the constructed `ExecRequest`; `eof` closes the write end after the
/// write (the premature-EOF classes).
fn r1_drive(exec_raw: Vec<u8>, eof: bool) -> DriveRes {
    drive_remote(DriveOpts {
        block_len: 0,
        block: None,
        exec_raw: Some(exec_raw),
        exec_eof: eof,
        actions: vec![],
        deadline: CASE_TIMEOUT,
        argv: None,
        env: None,
        stderr_pipe: true,
        on_spawn: None,
    })
    .expect("r1: the handshake regressed to a hang")
}

// Spec: wire §3.3 step d — the refusal class covers "EOF before the
// frame is complete — the 3-byte length"; the remote answers ExecNAK
// and exits 125 (exit §2), the harness reads the NAK (wire §3.3 e).
// The §3.1 extension (exec_raw + exec_eof) is what makes a header cut
// mid-length expressible — the fixed handshake cannot.
#[test]
fn r1_exec_premature_eof_length_refusal_class_nak_exit125() {
    let r = r1_drive(vec![18, 0x00, 0x00], true);
    assert_eq!(r.exec_reply, Some(19), "the refusal answers ExecNAK");
    assert_eq!(r.rc, 125, "the refusal class settles 125");
    assert!(r.raw.is_empty(), "a refusal sends no spawn report");
    check_golden(
        "r1_exec_premature_eof_length_refusal_class_nak_exit125",
        &observe_remote(&r),
    );
}

// Spec: wire §3.3 step d — the refusal class covers "EOF before ...
// the promised `N` bytes"; IncompletePayloadRead, the same refusal.
#[test]
fn r1_exec_premature_eof_payload_refusal_class_nak_exit125() {
    let mut raw = vec![18, 0x00, 0x00, 0x05];
    raw.extend_from_slice(b"ab");
    let r = r1_drive(raw, true);
    assert_eq!(r.exec_reply, Some(19), "the refusal answers ExecNAK");
    assert_eq!(r.rc, 125, "the refusal class settles 125");
    assert!(r.raw.is_empty(), "a refusal sends no spawn report");
    check_golden(
        "r1_exec_premature_eof_payload_refusal_class_nak_exit125",
        &observe_remote(&r),
    );
}

// Spec: wire §3.3 step d — a valid block is accepted (ExecAck, code
// 20); the session begins and the child's clean exit settles 0 (main
// P5).  The known-good baseline the refusals and the sweep read
// against (a sweep that cannot show the accepted path proves nothing).
#[test]
fn r1_exec_valid_block_accepts_ack_settles_child_status_0() {
    let block = enc(&["true"]);
    let r = drive_remote(DriveOpts {
        block_len: block.len() as u32,
        block: Some(block),
        exec_raw: None,
        exec_eof: false,
        actions: vec![],
        deadline: CASE_TIMEOUT,
        argv: None,
        env: None,
        stderr_pipe: true,
        on_spawn: None,
    })
    .expect("r1 control: the handshake regressed to a hang");
    assert_eq!(r.exec_reply, Some(20), "a valid block is accepted");
    assert_eq!(r.rc, 0, "the child's status 0 settles the session");
    check_golden(
        "r1_exec_valid_block_accepts_ack_settles_child_status_0",
        &observe_remote(&r),
    );
}

// ------------------------------------------------------------------
// r2 — the session lane (wire §3.5.2/§3.5.4; the P6/P8 settlements)
// ------------------------------------------------------------------

/// An r2 drive: a valid handshake, a `sleep 30` child (alive at the
/// settlement — the 124 arm), then the malformed bytes on the lane.
/// The orphaned child is scavenged by its env mark (main P8: the
/// remote never kills its child).
fn r2_drive(malformed: Vec<u8>, case: &str) -> DriveRes {
    let cmd = enc(&["sleep", "30"]);
    let mark = format!("BSH_MATRIX_MARK={case}");
    let r = drive_remote(DriveOpts {
        block_len: cmd.len() as u32,
        block: Some(cmd.clone()),
        exec_raw: None,
        exec_eof: false,
        actions: vec![Action::Sleep(s(0.5)), Action::Raw(malformed)],
        deadline: CASE_TIMEOUT,
        argv: None,
        env: Some(vec![("BSH_MATRIX_MARK".to_string(), case.to_string())]),
        stderr_pipe: true,
        on_spawn: None,
    })
    .expect("r2: the session regressed to a hang");
    scavenge_cmdline(&cmd, mark.as_bytes(), libc::SIGKILL);
    r
}

// Spec: wire §3.5.2 — a close frame carries no payload; a close code
// with a nonzero length fails the read as a protocol error (§3.5.4
// length discipline), settling 124 with the child alive (main P8).
// Confirmed against frame.rs (the parser's FrameExpectationViolated
// arm) — the plan §4.2 "confirm at curation" cell.
#[test]
fn r2_session_close_nonzero_length_protocol_error_124() {
    let mut raw = vec![26, 0, 0, 5];
    raw.extend_from_slice(b"abcde");
    let r = r2_drive(raw, "r2_session_close_nonzero_length_protocol_error_124");
    assert_eq!(r.rc, 124, "the protocol error settles the defensive 124");
    check_golden(
        "r2_session_close_nonzero_length_protocol_error_124",
        &observe_remote(&r),
    );
}

// Spec: wire §3.5.4 — "the length cap at the select step": a length
// over MAX_MUX_READ fails the read as a protocol error before any
// payload byte; 124 with the child alive (main P8).
#[test]
fn r2_session_data_length_over_cap_protocol_error_124() {
    let r = r2_drive(
        vec![23, 0xff, 0xff, 0xff],
        "r2_session_data_length_over_cap_protocol_error_124",
    );
    assert_eq!(r.rc, 124, "the length violation settles the defensive 124");
    check_golden(
        "r2_session_data_length_over_cap_protocol_error_124",
        &observe_remote(&r),
    );
}

// Spec: wire §3.5.4 — "EOF mid-frame discards the frame"; the session
// settles on its end path (main P6): 124 with the child alive.
#[test]
fn r2_session_eof_midframe_header_settles_p6_124() {
    let case = "r2_session_eof_midframe_header_settles_p6_124";
    let cmd = enc(&["sleep", "30"]);
    let r = drive_remote(DriveOpts {
        block_len: cmd.len() as u32,
        block: Some(cmd.clone()),
        exec_raw: None,
        exec_eof: false,
        actions: vec![
            Action::Sleep(s(0.5)),
            Action::Raw(vec![23, 0, 0]),
            Action::Eof,
        ],
        deadline: CASE_TIMEOUT,
        argv: None,
        env: Some(vec![("BSH_MATRIX_MARK".to_string(), case.to_string())]),
        stderr_pipe: true,
        on_spawn: None,
    })
    .expect("r2 eof-midframe: the session regressed to a hang");
    scavenge_cmdline(&cmd, format!("BSH_MATRIX_MARK={case}").as_bytes(), libc::SIGKILL);
    assert_eq!(r.rc, 124, "EOF with the child alive settles P6's 124");
    check_golden(case, &observe_remote(&r));
}

// Spec: wire §3.5.2 — a code outside the expected set fails the read
// as a protocol error; main P8 settles 124 with the child alive.  t2
// proves the class with code 24; the sweep covers all 256; this cell
// carries one out-of-set code the existing suite does not.
#[test]
fn r2_session_outofset_200_protocol_error_124() {
    let r = r2_drive(
        vec![200, 0, 0, 0],
        "r2_session_outofset_200_protocol_error_124",
    );
    assert_eq!(r.rc, 124, "the out-of-set code settles the defensive 124");
    check_golden(
        "r2_session_outofset_200_protocol_error_124",
        &observe_remote(&r),
    );
}

// ------------------------------------------------------------------
// r3 — the sequence cases (Extended test plan §4.6; lane monotonicity
// in both child-lifetime arms)
// ------------------------------------------------------------------

/// An r3 alive-arm drive: a `sleep 30` child (alive at the settlement —
/// the 124 arm) and a multi-frame script on the lane.  The orphaned
/// child is scavenged by its env mark (main P8: the remote never kills
/// its child).
fn r3_drive(actions: Vec<Action>, case: &str) -> DriveRes {
    let cmd = enc(&["sleep", "30"]);
    let mark = format!("BSH_MATRIX_MARK={case}");
    let r = drive_remote(DriveOpts {
        block_len: cmd.len() as u32,
        block: Some(cmd.clone()),
        exec_raw: None,
        exec_eof: false,
        actions,
        deadline: CASE_TIMEOUT,
        argv: None,
        env: Some(vec![("BSH_MATRIX_MARK".to_string(), case.to_string())]),
        stderr_pipe: true,
        on_spawn: None,
    })
    .expect("r3: the session regressed to a hang");
    scavenge_cmdline(&cmd, mark.as_bytes(), libc::SIGKILL);
    r
}

// Spec: wire §3.5.2 lane monotonicity / main P8 — a close is final: a
// data frame on the stdin lane after its close (code 26) fails the
// read as a protocol error (the dropped lane does not come back),
// settling 124 with the child alive.  The sequence, not a single
// frame, is the defense (§4.6).
#[test]
fn r3_seq_close_then_data_124() {
    let case = "r3_seq_close_then_data_124";
    let r = r3_drive(
        vec![
            Action::Io(0, b"x".to_vec()),
            Action::Close(0),
            Action::Io(0, b"y".to_vec()),
        ],
        case,
    );
    assert_eq!(r.rc, 124, "the dropped lane must not come back");
    check_golden(case, &observe_remote(&r));
}

// Spec: wire §3.5.2 / main P8 — a repeated close on the dropped lane
// is a protocol error (the lane is gone after the first close): 124
// with the child alive.
#[test]
fn r3_seq_close_repeat_124() {
    let case = "r3_seq_close_repeat_124";
    let r = r3_drive(vec![Action::Close(0), Action::Close(0)], case);
    assert_eq!(r.rc, 124, "the repeated close fails the dropped lane");
    check_golden(case, &observe_remote(&r));
}

// Spec: main P8 (the two-arm settlement) / wire §3.5.2 — a lane
// protocol error read after the child's death is remembered settles
// the remembered status (7), not the defensive 124.  The error read
// must land between the death and the settle, and the settle is
// microseconds after a quiet child's death — so two StdinData frames
// past the child's stdin pipe capacity park the remainder (the flush
// short-write re-parks), and the channel entry is HUP-only while the
// receiver is held: the malformed frame waits unread in the pipe.
// The grand-child keeps the stdin pipe unbroken past the death — a
// non-interactive bash gives an asynchronous command /dev/null on
// standard input absent an explicit redirection, so `0<&0` is what
// makes it inherit the real read end, held until 3 s (the child dies
// at ~0.3 s).  Without the hold the broken pipe EPIPEs the flush and
// the P9 demotion drops the receiver with the death unremembered —
// the malformed frame then settles 124.  The death branch's receiver
// take empties the parked receiver; the next wake's channel branch
// reads the malformed frame — ahead of the settle check — and the
// protocol error returns the remembered status.  Which child-EOF
// close frame (27 or 28) drains before the error cuts it is
// schedule-dependent, so the golden records the status only.
#[test]
fn r3_seq_dead_arm_remembered_status_7() {
    let case = "r3_seq_dead_arm_remembered_status_7";
    // the grand-child: `0<&0` keeps the real fd 0 (bash would put
    // /dev/null there for an asynchronous command with no explicit
    // stdin redirection); it holds the stdin read end 3 s and closes
    // its outputs so the lanes still EOF at the child's death
    let script = "sleep 3 0<&0 1>&- 2>&- & sleep 0.3; exit 7";
    let cmd = enc(&["sh", "-c", script]);
    let mark = format!("BSH_MATRIX_MARK={case}");
    let r = drive_remote(DriveOpts {
        block_len: cmd.len() as u32,
        block: Some(cmd.clone()),
        exec_raw: None,
        exec_eof: false,
        actions: vec![
            Action::Io(0, vec![b'A'; SESSION_CAP as usize]),
            Action::Io(0, vec![b'A'; SESSION_CAP as usize]),
            Action::Raw(vec![200, 0, 0, 0]),
        ],
        deadline: CASE_TIMEOUT,
        argv: None,
        env: Some(vec![("BSH_MATRIX_MARK".to_string(), case.to_string())]),
        stderr_pipe: true,
        on_spawn: None,
    })
    .expect("r3 dead arm: the session regressed to a hang");
    // the sh block (dies naturally) and the stdin-holding grand-child
    // (bounded 3 s orphan; its cmdline differs, so it needs its own
    // sweep under the same env mark)
    scavenge_cmdline(&cmd, mark.as_bytes(), libc::SIGKILL);
    scavenge_cmdline(&enc(&["sleep", "3"]), mark.as_bytes(), libc::SIGKILL);
    assert_eq!(r.rc, 7, "the dead arm settles the remembered status");
    check_golden(case, &observe_dead_arm_contract(&r));
}

// ------------------------------------------------------------------
// r4 — the err lane's classified-byte rows (main §4.4.4)
// ------------------------------------------------------------------

// Spec: main §4.4.4 — the err lane's classified-byte rows: byte 2 (any
// errno outside {ENOENT, EACCES, ENOEXEC}) classifies as "cannot
// execute: exec failed" — the SpawnFault report carries 125 and the
// remote process exits 0 (the report class's process exit).  The drive
// is self-contained: a path through the artifact itself (`<binary>/x`)
// fails execve with ENOTDIR — a byte-2 errno with no size or
// environment dependence.  (The byte-1 class — ENOENT — is t7's; the
// corrupt-byte class is unreachable in the baseline, plan §4.2.)
#[test]
fn r4_errlane_byte2_class_report125_exit0() {
    let case = "r4_errlane_byte2_class_report125_exit0";
    let path = format!("{}/x", common::binary());
    let block = enc(&[path.as_str()]);
    let r = drive_remote(DriveOpts {
        block_len: block.len() as u32,
        block: Some(block),
        exec_raw: None,
        exec_eof: false,
        actions: vec![],
        deadline: CASE_TIMEOUT,
        argv: None,
        env: None,
        stderr_pipe: true,
        on_spawn: None,
    })
    .expect("r4: the boot regressed to a hang");
    assert_eq!(
        r.exec_reply,
        Some(20),
        "the exec is accepted; the report follows the fork"
    );
    assert_eq!(r.rc, 0, "the report class exits the remote process 0");
    check_golden(case, &observe_remote(&r));
}

// ------------------------------------------------------------------
// the master-side harness (Extended test plan §3.2 — scripted peer)
// ------------------------------------------------------------------

/// Drive the master against the scripted peer: the script bytes ride
/// the channel as "the remote"; the peer's capture records what the
/// master writes.  `hold` selects the §3.2.1 lifecycle — `true` keeps
/// the peer alive to the case deadline (the 125-silence arm), `false`
/// lets it exit after the quiet window (the proxy-status arm).
fn drive_master_scripted(
    case: &str,
    script: &[u8],
    hold: bool,
    peer_exit: i32,
    cmd: &[&str],
) -> (i32, Vec<u8>, Vec<u8>, Vec<u8>) {
    let lane = common::fake_lane();
    drive_master_scripted_in_lane(&lane, case, script, hold, peer_exit, cmd)
}

/// The scripted-peer drive against a caller-supplied lane.  The sweep
/// reuses one lane across its codes — the lane is only the PATH home of
/// the fake proxy (a 1.2 MB copy per `fake_lane`), so a per-code lane
/// would balloon `target/`; the per-drive hooks ride the env, not the
/// lane.
fn drive_master_scripted_in_lane(
    lane: &std::path::Path,
    case: &str,
    script: &[u8],
    hold: bool,
    peer_exit: i32,
    cmd: &[&str],
) -> (i32, Vec<u8>, Vec<u8>, Vec<u8>) {
    let script_path = common::repo_root()
        .join("target")
        .join(format!("qrsh-matrix-{case}-script.bin"));
    let capture_path = common::repo_root()
        .join("target")
        .join(format!("qrsh-matrix-{case}-capture.bin"));
    let done_path = common::repo_root()
        .join("target")
        .join(format!("qrsh-matrix-{case}-done"));
    std::fs::write(&script_path, script).expect("write the script file");
    let _ = std::fs::remove_file(&capture_path);
    let _ = std::fs::remove_file(&done_path);
    let exit_str = peer_exit.to_string();
    let hold_str = if hold { "1" } else { "0" };
    let script_str = script_path.to_str().expect("script path").to_string();
    let capture_str = capture_path.to_str().expect("capture path").to_string();
    let done_str = done_path.to_str().expect("done path").to_string();
    let extra: Vec<(&str, &str)> = vec![
        ("BSH_FAKE_SCRIPT", &script_str),
        ("BSH_FAKE_SCRIPT_CAPTURE", &capture_str),
        ("BSH_FAKE_SCRIPT_EXIT", &exit_str),
        ("BSH_FAKE_SCRIPT_HOLD", hold_str),
        ("BSH_FAKE_SCRIPT_DONE", &done_str),
    ];
    let (rc, out, err, _t0, _t1) =
        common::run_master(None, Some(lane), &[], "fakevm", cmd, &extra, CASE_TIMEOUT);
    // the peer captures the master's writes asynchronously; wait for
    // its done marker (written as it exits, after the drain loop ends)
    // so the capture is complete before it is read — reading it earlier
    // races an empty or partial record under load.
    let done_deadline = Instant::now() + CASE_TIMEOUT;
    while !done_path.exists() {
        if Instant::now() >= done_deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    let capture = std::fs::read(&capture_path).unwrap_or_default();
    let _ = std::fs::remove_file(&script_path);
    let _ = std::fs::remove_file(&capture_path);
    let _ = std::fs::remove_file(&done_path);
    (rc, out, err, capture)
}

/// The command every master cell sends (its ExecRequest rides the
/// capture; a fixed command keeps the capture comparable).
const M_CMD: &[&str] = &["true"];

// ------------------------------------------------------------------
// m3 — the readiness position (main §4.3.4 items 2–3)
// ------------------------------------------------------------------

// Spec: main §4.3.4 items 2–3 — a wrong code at the readiness read is
// a lane fault settling by the proxy-death report.  The peer is held
// (BSH_FAKE_SCRIPT_HOLD), so it is alive at the reap and the 125
// silence arm rules (§3.2.1); the master faults before writing the
// ExecRequest, so the capture is empty.
#[test]
fn m3_readiness_wrong_code_proxy_death_silence_arm_125() {
    let case = "m3_readiness_wrong_code_proxy_death_silence_arm_125";
    let (rc, out, err, capture) = drive_master_scripted(case, &[99, 0, 0, 0], true, 0, M_CMD);
    assert_eq!(rc, 125, "the held peer takes the 125 silence arm");
    assert!(capture.is_empty(), "the fault precedes the ExecRequest write");
    check_golden(case, &observe_master(rc, &out, &err, &capture));
}

// Spec: main §4.3.4 item 3 — EOF before the readiness header is the
// proxy-death report.  The peer exits (an empty script), so the reap
// finds its status and the master settles on it (0).
#[test]
fn m3_readiness_eof_proxy_death_settles_peer_status_0() {
    let case = "m3_readiness_eof_proxy_death_settles_peer_status_0";
    let (rc, out, err, capture) = drive_master_scripted(case, &[], false, 0, M_CMD);
    assert_eq!(rc, 0, "the dead peer's status 0 settles the report");
    assert!(capture.is_empty(), "the fault precedes the ExecRequest write");
    check_golden(case, &observe_master(rc, &out, &err, &capture));
}

// ------------------------------------------------------------------
// m4 — the exec-reply position (wire §3.3 e; main §4.3.4)
// ------------------------------------------------------------------

// Spec: wire §3.3 step e / main §4.3.4 — an ExecNAK at the exec-reply
// position is the refusal class: the handler line "remote refused the
// command", exit 125.  Single arm (no proxy-death fork); the master
// wrote the ExecRequest before the reply, so the capture carries it.
#[test]
fn m4_reply_nak_refused_125() {
    let case = "m4_reply_nak_refused_125";
    let mut script = vec![17, 0, 0, 0];
    script.extend_from_slice(&[19, 0, 0, 0]);
    let (rc, out, err, capture) = drive_master_scripted(case, &script, true, 0, M_CMD);
    assert_eq!(rc, 125, "the refusal settles 125");
    assert!(!capture.is_empty(), "the ExecRequest was written");
    check_golden(case, &observe_master(rc, &out, &err, &capture));
}

// Spec: main §4.3.4 items 2–3 — a wrong code at the exec reply is a
// lane fault settling by the proxy-death report; the peer is held, so
// the 125 silence arm rules (§3.2.1).
#[test]
fn m4_reply_wrong_code_proxy_death_silence_arm_125() {
    let case = "m4_reply_wrong_code_proxy_death_silence_arm_125";
    let mut script = vec![17, 0, 0, 0];
    script.extend_from_slice(&[99, 0, 0, 0]);
    let (rc, out, err, capture) = drive_master_scripted(case, &script, true, 0, M_CMD);
    assert_eq!(rc, 125, "the held peer takes the 125 silence arm");
    assert!(!capture.is_empty(), "the ExecRequest was written");
    check_golden(case, &observe_master(rc, &out, &err, &capture));
}

// ------------------------------------------------------------------
// m5 — the spawn-report position (main §4.3.5; wire §3.4)
// ------------------------------------------------------------------

// Spec: main §4.3.5 / wire §3.4 — a wrong code at the report position
// is the no-report class: "remote sent no confirmation: channel
// closed", 125.  Single arm — the report position does not fork on
// proxy liveness (§3.2.1).
#[test]
fn m5_report_wrong_code_no_confirmation_125() {
    let case = "m5_report_wrong_code_no_confirmation_125";
    let mut script = vec![17, 0, 0, 0, 20, 0, 0, 0];
    script.extend_from_slice(&[99, 0, 0, 0]);
    let (rc, out, err, capture) = drive_master_scripted(case, &script, true, 0, M_CMD);
    assert_eq!(rc, 125, "the no-report class settles 125");
    assert!(!capture.is_empty(), "the ExecRequest was written");
    check_golden(case, &observe_master(rc, &out, &err, &capture));
}

// Spec: main §4.3.5 / wire §3.4 — the clean report (21) starts the
// session; the peer exits, the channel EOFs, and P18 settles on the
// proxy's status (0).
#[test]
fn m5_report_clean_confirmation_session_settles_peer_status_0() {
    let case = "m5_report_clean_confirmation_session_settles_peer_status_0";
    let script = [17, 0, 0, 0, 20, 0, 0, 0, 21, 0, 0, 0];
    let (rc, out, err, capture) = drive_master_scripted(case, &script, false, 0, M_CMD);
    assert_eq!(rc, 0, "the session settles on the peer's status 0");
    assert!(!capture.is_empty(), "the ExecRequest was written");
    check_golden(case, &observe_master(rc, &out, &err, &capture));
}

// Spec: main §4.3.5 / wire §3.4 — a SpawnFault (22) reports its code:
// the master logs "remote: <msg>" and returns the report's code (127
// here, the payload's u16 head).
#[test]
fn m5_report_spawnfault_returns_report_code_127() {
    let case = "m5_report_spawnfault_returns_report_code_127";
    // Ready, Ack, SpawnFault: length 4, payload = u16 127 + "AB"
    let script = [17, 0, 0, 0, 20, 0, 0, 0, 22, 0, 0, 4, 0x00, 0x7f, b'A', b'B'];
    let (rc, out, err, capture) = drive_master_scripted(case, &script, true, 0, M_CMD);
    assert_eq!(rc, 127, "the master returns the report's code");
    check_golden(case, &observe_master(rc, &out, &err, &capture));
}

// Spec: wire §3.4 / main §4.3.5 — a SpawnFault over MAX_SPAWN_FAULT
// (1 KiB) is refused at the length check, before any payload byte:
// the no-report class, 125.
#[test]
fn m5_report_spawnfault_over_cap_no_confirmation_125() {
    let case = "m5_report_spawnfault_over_cap_no_confirmation_125";
    // Ready, Ack, SpawnFault declaring 0x10000 (> 1 KiB), no payload
    let script = [17, 0, 0, 0, 20, 0, 0, 0, 22, 0x01, 0x00, 0x00];
    let (rc, out, err, capture) = drive_master_scripted(case, &script, true, 0, M_CMD);
    assert_eq!(rc, 125, "the length-check refusal settles the no-report class");
    check_golden(case, &observe_master(rc, &out, &err, &capture));
}

// ------------------------------------------------------------------
// m6 — the session demux (main §4.3.7; wire §3.5.2/§3.5.4)
// ------------------------------------------------------------------

// Spec: main §4.3.7 / wire §3.5.4 — EOF mid-frame at the demux: the
// torn frame is discarded with the channel, and the session settles on
// the proxy's status (the P18 closeout — the peer exits 7 after the
// quiet window, and the master's blocking reap reads it).  The
// script's last frame declares 10 payload bytes and delivers 2; the
// peer's exit is the EOF.
#[test]
fn m6_demux_eof_midframe_settles_peer_status_7() {
    let case = "m6_demux_eof_midframe_settles_peer_status_7";
    let mut script = vec![17, 0, 0, 0, 20, 0, 0, 0, 21, 0, 0, 0];
    script.extend_from_slice(&[24, 0, 0, 10, b'a', b'b']);
    let (rc, out, err, capture) = drive_master_scripted(case, &script, false, 7, M_CMD);
    assert_eq!(rc, 7, "the channel EOF settles on the peer's status");
    assert!(out.is_empty(), "the torn frame relays nothing");
    check_golden(case, &observe_master(rc, &out, &err, &capture));
}

// Spec: wire §3.5.2 lane monotonicity at the master demux / main
// §4.3.7 — a data frame on a lane whose close was already reported is
// a protocol error: the script relays "ab", reports the stdout close
// (27), then sends "cd" on the closed lane — the master faults at the
// second data frame and settles on the peer's status (7).  The
// relayed "ab" is the caller-visible stdout record.
#[test]
fn m6_seq_data_after_lane_close_settles_peer_status_7() {
    let case = "m6_seq_data_after_lane_close_settles_peer_status_7";
    let mut script = vec![17, 0, 0, 0, 20, 0, 0, 0, 21, 0, 0, 0];
    script.extend_from_slice(&[24, 0, 0, 2, b'a', b'b']);
    script.extend_from_slice(&[27, 0, 0, 0]);
    script.extend_from_slice(&[24, 0, 0, 2, b'c', b'd']);
    let (rc, out, err, capture) = drive_master_scripted(case, &script, false, 7, M_CMD);
    assert_eq!(rc, 7, "the demux fault settles on the peer's status");
    assert_eq!(&out, b"ab", "the first frame relayed before the fault");
    check_golden(case, &observe_master(rc, &out, &err, &capture));
}

// ------------------------------------------------------------------
// m7 — the sink-death reports (main P15; Extended test plan §3.3
// spawn variant, §4.3)
// ------------------------------------------------------------------

/// The m7 drive: the master spawned against the scripted peer (exit
/// lifecycle, declared 7) with one output sink's read end taken out of
/// the `Child` handle and closed at once — the master's next write to
/// that sink EPIPEs (P15 demotion), and the owed sink-death report
/// (code 27 for the local stdout, 28 for the saved stderr) rides the
/// channel into the peer's capture.  The drop races the master's boot
/// (the proxy spawn and the handshake reads) and wins by orders of
/// magnitude.
fn m7_drive(case: &str, script: &[u8], kill_stdout: bool) -> (i32, Vec<u8>, Vec<u8>, Vec<u8>) {
    let lane = common::fake_lane();
    let script_path = common::repo_root()
        .join("target")
        .join(format!("qrsh-matrix-{case}-script.bin"));
    let capture_path = common::repo_root()
        .join("target")
        .join(format!("qrsh-matrix-{case}-capture.bin"));
    let done_path = common::repo_root()
        .join("target")
        .join(format!("qrsh-matrix-{case}-done"));
    std::fs::write(&script_path, script).expect("write the script file");
    let _ = std::fs::remove_file(&capture_path);
    let _ = std::fs::remove_file(&done_path);
    let script_str = script_path.to_str().expect("script path").to_string();
    let capture_str = capture_path.to_str().expect("capture path").to_string();
    let done_str = done_path.to_str().expect("done path").to_string();
    let extra: Vec<(&str, &str)> = vec![
        ("BSH_FAKE_SCRIPT", &script_str),
        ("BSH_FAKE_SCRIPT_CAPTURE", &capture_str),
        ("BSH_FAKE_SCRIPT_EXIT", "7"),
        ("BSH_FAKE_SCRIPT_HOLD", "0"),
        ("BSH_FAKE_SCRIPT_DONE", &done_str),
    ];
    let mut m = common::start_master(
        Some(&lane),
        &[common::binary().to_string()],
        &[],
        "fakevm",
        M_CMD,
        &extra,
        None,
        false,
    );
    if kill_stdout {
        drop(m.child.stdout.take().expect("stdout pipe"));
    } else {
        drop(m.child.stderr.take().expect("stderr pipe"));
    }
    // the surviving sink: drained so the session's output flows while
    // the master is judged (the killed sink's read end is gone — the
    // master's writes there EPIPE, P15)
    let drain = if kill_stdout {
        common::drain_into(m.child.stderr.take().expect("stderr pipe"))
    } else {
        common::drain_into(m.child.stdout.take().expect("stdout pipe"))
    };
    assert!(
        common::wait_exited(&mut m.child, CASE_TIMEOUT),
        "m7: the master did not return within the case timeout"
    );
    let status = m.child.wait().expect("reap master");
    let rc = common::status_code(&status);
    let drained = drain.join().ok().unwrap_or_default();
    let (out, err) = if kill_stdout {
        (Vec::new(), drained)
    } else {
        (drained, Vec::new())
    };
    // the peer captures the master's writes asynchronously; wait for
    // its done marker (as the scripted-peer drive does) so the capture
    // is complete before it is read
    let done_deadline = Instant::now() + CASE_TIMEOUT;
    while !done_path.exists() {
        if Instant::now() >= done_deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    let capture = std::fs::read(&capture_path).unwrap_or_default();
    let _ = std::fs::remove_file(&script_path);
    let _ = std::fs::remove_file(&capture_path);
    let _ = std::fs::remove_file(&done_path);
    (rc, out, err, capture)
}

// Spec: main P15 / wire §3.5.2 — the master's local stdout sink dies
// (its flush EPIPEs): the demotion closes and drops it, owes the
// sink-0-death report (code 27, master to remote), and continues — the
// session settles on the peer's status (7) and the capture carries the
// owed report.  The case closes the master's stdout read end at once;
// the script's first StdoutData frame is the master's first write to
// it.  The trailing frame matters: the owed report waits for the
// consumption point on a later wake (one per wake, product design),
// and an idle channel has no wakes left — the trailing frame is
// consumed (the dead sink drops it) and wakes the loop, so the report
// rides the channel while the peer still drains.
#[test]
fn m7_sink0_death_owed_report_27() {
    let case = "m7_sink0_death_owed_report_27";
    let mut script = vec![17, 0, 0, 0, 20, 0, 0, 0, 21, 0, 0, 0];
    script.extend_from_slice(&[24, 0, 0, 2, b'a', b'b']);
    script.extend_from_slice(&[24, 0, 0, 2, b'c', b'd']);
    let (rc, out, err, capture) = m7_drive(case, &script, true);
    assert_eq!(rc, 7, "the session settles on the peer's status");
    assert!(out.is_empty(), "the dead sink relays nothing");
    assert!(
        capture.windows(4).any(|w| w == [27, 0, 0, 0]),
        "the owed report 27 rides the channel"
    );
    check_golden(case, &observe_master(rc, &out, &err, &capture));
}

// Spec: main P15 / wire §3.5.2 — the saved-stderr sink dies: the same
// demotion, the owed report is code 28.  The script's first StderrData
// frame is the master's first write to the sink; the trailing frame
// wakes the loop for the owed report (as in the sink-0 cell).
#[test]
fn m7_sink1_death_owed_report_28() {
    let case = "m7_sink1_death_owed_report_28";
    let mut script = vec![17, 0, 0, 0, 20, 0, 0, 0, 21, 0, 0, 0];
    script.extend_from_slice(&[25, 0, 0, 2, b'x', b'y']);
    script.extend_from_slice(&[25, 0, 0, 2, b'z', b'w']);
    let (rc, out, err, capture) = m7_drive(case, &script, false);
    assert_eq!(rc, 7, "the session settles on the peer's status");
    assert!(err.is_empty(), "the dead sink relays nothing");
    assert!(
        capture.windows(4).any(|w| w == [28, 0, 0, 0]),
        "the owed report 28 rides the channel"
    );
    check_golden(case, &observe_master(rc, &out, &err, &capture));
}

// ------------------------------------------------------------------
// the all-256 code sweep (Extended test plan §4.4)
// ------------------------------------------------------------------
//
// Six code-checked positions, each fed every code byte 0–255 in the
// canonical frame shape for its class.  Each code's resolution is
// asserted against the golden of its behavior class (§3.3: per class,
// not per code).  The class partition follows each position's expected
// code: the expected code(s) form the in-set class(es), every other
// code the refusal class.  Where the spec splits the wrong-code case
// further (e.g. Unknown vs. Unexpected frame code, §3.3 wire) but the
// split collapses observably — the distinguishing detail is
// journal-resolved, not status-resolved — the sub-classes share one
// golden.
//
// The master-side sweep runs the scripted peer in the `exit` lifecycle
// (§3.2.1) with the declared exit fixed at 7: an in-set boot frame
// settles on the peer's status, a wrong code settles on the 125-silence
// arm (the peer is still alive at the immediate fault).  Each master
// sweep test reuses one lane — the lane is only the PATH home of the
// fake proxy (a 1.2 MB copy per `fake_lane`), so a per-code lane would
// balloon `target/`; the per-drive hooks ride the env.

fn sweep_golden_dir() -> PathBuf {
    common::repo_root()
        .join("tests")
        .join("golden")
        .join("sweep")
}

fn sweep_golden_path(position: &str, class: &str) -> PathBuf {
    sweep_golden_dir().join(format!("{position}__{class}.golden"))
}

/// Under regen each class golden is written once — the first code of the
/// class to reach it — so the concurrent chunk tests stay idempotent.
static SWEEP_WRITTEN: std::sync::LazyLock<std::sync::Mutex<std::collections::HashSet<String>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashSet::new()));

fn check_sweep_golden(position: &str, class: &str, observed: &str) {
    let path = sweep_golden_path(position, class);
    if regen() {
        let mut written = SWEEP_WRITTEN.lock().unwrap_or_else(|e| e.into_inner());
        if written.insert(format!("{position}\u{1}{class}")) {
            std::fs::create_dir_all(sweep_golden_dir()).expect("create the sweep golden dir");
            std::fs::write(&path, observed)
                .unwrap_or_else(|e| panic!("write sweep golden {}: {e}", path.display()));
        }
        return;
    }
    match std::fs::read_to_string(&path) {
        Ok(golden) => {
            if golden != observed {
                panic!(
                    "{position}/{class}: sweep golden mismatch\n--- recorded ---\n{golden}\n--- observed ---\n{observed}"
                );
            }
        }
        Err(_) => panic!(
            "{position}/{class}: sweep golden missing ({}) — run with BSH_REGEN_MATRIX=1 to record it",
            path.display()
        ),
    }
}

fn run_sweep<F>(position: &str, codes: impl IntoIterator<Item = u8>, f: F)
where
    F: Fn(u8) -> (&'static str, String),
{
    for code in codes {
        let (class, observed) = f(code);
        check_sweep_golden(position, class, &observed);
    }
}

// --- the remote exec position (expects 18; wire §3.3 step d) ---
//
// The refusal stderr names the code (a per-code line), so the sweep
// observes the settlement only: the status and the exec reply.  Code 18
// with a valid block is accepted (ExecAck, the child settles 0); every
// other code is the refusal class (ExecNAK, 125).

fn sweep_remote_exec_code(code: u8) -> (&'static str, String) {
    let mut raw = vec![code, 0, 0, 5];
    raw.extend_from_slice(b"true\0");
    let r = drive_remote(DriveOpts {
        block_len: 0,
        block: None,
        exec_raw: Some(raw),
        exec_eof: false,
        actions: vec![],
        deadline: CASE_TIMEOUT,
        argv: None,
        env: None,
        stderr_pipe: true,
        on_spawn: None,
    })
    .expect("sweep: the remote exec drive regressed to a hang");
    let class = if code == 18 {
        "in_set_18_accepted"
    } else {
        "refused_125"
    };
    (
        class,
        format!(
            "status={} exec_reply={}",
            r.rc,
            r.exec_reply
                .map(|x| x.to_string())
                .unwrap_or_else(|| "-".to_string()),
        ),
    )
}

// --- the remote session lane (set {23, 26, 27, 28}; wire §3.5.2) ---
//
// An alive `sleep 30` child and a trailing Eof: an accepted frame
// settles P6 (124, child alive) on the EOF, a protocol error settles
// 124 too — the in-set/out-of-set split collapses to one observable
// triple here (the split is journal-resolved).  The spec classes are
// kept for the record.  The orphaned child is scavenged by its env mark.

fn sweep_remote_session_code(code: u8) -> (&'static str, String) {
    let cmd = enc(&["sleep", "30"]);
    let case = format!("sweep_sess_{code:03}");
    let mark = format!("BSH_MATRIX_MARK={case}");
    let r = drive_remote(DriveOpts {
        block_len: cmd.len() as u32,
        block: Some(cmd.clone()),
        exec_raw: None,
        exec_eof: false,
        actions: vec![Action::Raw(vec![code, 0, 0, 0]), Action::Eof],
        deadline: CASE_TIMEOUT,
        argv: None,
        env: Some(vec![("BSH_MATRIX_MARK".to_string(), case.to_string())]),
        stderr_pipe: true,
        on_spawn: None,
    })
    .expect("sweep: the remote session drive regressed to a hang");
    scavenge_cmdline(&cmd, mark.as_bytes(), libc::SIGKILL);
    let class = match code {
        23 => "in_set_data_23",
        26..=28 => "in_set_close_26_27_28",
        _ => "out_of_set",
    };
    (class, observe_remote(&r))
}

// --- the master readiness position (17; main §4.3.4) ---

fn sweep_master_readiness_code(code: u8, lane: &std::path::Path) -> (&'static str, String) {
    let case = format!("sweep_ready_{code}");
    let script = vec![code, 0, 0, 0];
    let (rc, out, err, capture) =
        drive_master_scripted_in_lane(lane, &case, &script, false, 7, M_CMD);
    let class = if code == 17 {
        "in_set_17_proceeds"
    } else {
        "silence_125"
    };
    (class, observe_master(rc, &out, &err, &capture))
}

// --- the master exec-reply position (one-of-two {19, 20}; wire §3.3 e) ---
//
// A clean report trails the swept reply so an accepted reply (20)
// proceeds to a distinguishable settlement; 19 and the out-of-set codes
// settle 125 at the reply itself.

fn sweep_master_reply_code(code: u8, lane: &std::path::Path) -> (&'static str, String) {
    let case = format!("sweep_reply_{code}");
    let script = vec![17, 0, 0, 0, code, 0, 0, 0, 21, 0, 0, 0];
    let (rc, out, err, capture) =
        drive_master_scripted_in_lane(lane, &case, &script, false, 7, M_CMD);
    let class = if code == 20 {
        "in_set_20_ack_proceeds"
    } else {
        "nak_or_other_125"
    };
    (class, observe_master(rc, &out, &err, &capture))
}

// --- the master spawn-report position (one-of-two {21, 22}; wire §3.4) ---
//
// Code 22 carries a valid SpawnFault payload (the u16 head 127 is the
// code the master returns); every other code is the no-confirmation
// class.

fn sweep_master_report_code(code: u8, lane: &std::path::Path) -> (&'static str, String) {
    let case = format!("sweep_report_{code}");
    let mut script = vec![17, 0, 0, 0, 20, 0, 0, 0];
    match code {
        21 => script.extend_from_slice(&[21, 0, 0, 0]),
        22 => script.extend_from_slice(&[22, 0, 0, 4, 0x00, 0x7f, b'A', b'B']),
        _ => script.extend_from_slice(&[code, 0, 0, 0]),
    }
    let (rc, out, err, capture) =
        drive_master_scripted_in_lane(lane, &case, &script, false, 7, M_CMD);
    let class = match code {
        21 => "in_set_21_clean_session",
        22 => "in_set_22_fault_reported",
        _ => "no_confirmation_125",
    };
    (class, observe_master(rc, &out, &err, &capture))
}

// --- the master session demux (set {24, 25, 26, 27, 28}; main §4.3.7) ---
//
// The data codes (24/25) carry a payload so the relay is observable; the
// close codes (26/27/28) and the out-of-set codes settle the same triple
// (peer status, no relay) — that split is journal-resolved.

fn sweep_master_demux_code(code: u8, lane: &std::path::Path) -> (&'static str, String) {
    let case = format!("sweep_demux_{code}");
    let mut script = vec![17, 0, 0, 0, 20, 0, 0, 0, 21, 0, 0, 0];
    match code {
        24 => script.extend_from_slice(&[24, 0, 0, 2, b'a', b'b']),
        25 => script.extend_from_slice(&[25, 0, 0, 2, b'x', b'y']),
        _ => script.extend_from_slice(&[code, 0, 0, 0]),
    }
    let (rc, out, err, capture) =
        drive_master_scripted_in_lane(lane, &case, &script, false, 7, M_CMD);
    let class = match code {
        24 => "in_set_24_stdout_relay",
        25 => "in_set_25_stderr_relay",
        _ => "no_relay_settle_peer_status",
    };
    (class, observe_master(rc, &out, &err, &capture))
}

#[test]
fn sweep_remote_exec() {
    run_sweep("remote_exec", 0..=255, sweep_remote_exec_code);
}

#[test]
fn sweep_remote_session_low() {
    run_sweep("remote_session", 0..=127, sweep_remote_session_code);
}

#[test]
fn sweep_remote_session_high() {
    run_sweep("remote_session", 128..=255, sweep_remote_session_code);
}

#[test]
fn sweep_master_readiness() {
    let lane = common::fake_lane();
    run_sweep("master_readiness", 0..=255, |code| {
        sweep_master_readiness_code(code, &lane)
    });
}

#[test]
fn sweep_master_reply() {
    let lane = common::fake_lane();
    run_sweep("master_reply", 0..=255, |code| {
        sweep_master_reply_code(code, &lane)
    });
}

#[test]
fn sweep_master_report() {
    let lane = common::fake_lane();
    run_sweep("master_report", 0..=255, |code| {
        sweep_master_report_code(code, &lane)
    });
}

#[test]
fn sweep_master_demux_0() {
    let lane = common::fake_lane();
    run_sweep("master_demux", 0..=63, |code| sweep_master_demux_code(code, &lane));
}

#[test]
fn sweep_master_demux_1() {
    let lane = common::fake_lane();
    run_sweep("master_demux", 64..=127, |code| sweep_master_demux_code(code, &lane));
}

#[test]
fn sweep_master_demux_2() {
    let lane = common::fake_lane();
    run_sweep("master_demux", 128..=191, |code| sweep_master_demux_code(code, &lane));
}

#[test]
fn sweep_master_demux_3() {
    let lane = common::fake_lane();
    run_sweep("master_demux", 192..=255, |code| sweep_master_demux_code(code, &lane));
}

// ------------------------------------------------------------------
// the length-boundary sweep (Extended test plan §4.5)
// ------------------------------------------------------------------
//
// The length space is 2^24 — not exhaustible; the boundaries are.
// Per the plan: length 0 (where valid — a data frame with an empty
// payload is whole at the length), 1, MAX_MUX_READ (64 KiB − 4),
// MAX_MUX_READ + 1, 0xFFFFFF at the session data positions; the boot
// caps — MAX_CMD_BLOCK (4 MiB) ± 1 at the exec position,
// MAX_SPAWN_FAULT (1 KiB) ± 1 and the 2-byte floor at the report;
// close codes with a nonzero length at every close position.  Class
// goldens per §3.3: where the observable triple collapses (the remote
// parser's accepted/over-cap split is journal-resolved), the spec
// classes keep their own files.

/// The demux length observation: the status and the sink byte counts
/// (the relayed payload is `length` bytes of 'A' — the golden records
/// the boundary resolution, not the payload), plus the capture.
fn observe_demux_len(rc: i32, out: &[u8], err: &[u8], capture: &[u8]) -> String {
    format!(
        "status={rc}\nstdout_len={}\nstderr_len={}\ncapture_hex={}\n",
        out.len(),
        err.len(),
        hex(capture),
    )
}

/// One session data length at the remote parser: the frame declares
/// `length` payload bytes (the payload rides for the accepted lengths;
/// the over-cap lengths refuse at the header — the cap check precedes
/// any payload byte).  An accepted frame settles P6 (124) on the
/// trailing EOF; the over-cap frame settles the protocol error 124 —
/// the split is journal-resolved, the settlement is not.
fn len_remote_session_data(length: u32) -> (&'static str, String) {
    let cmd = enc(&["sleep", "30"]);
    let case = format!("len_sess_{length}");
    let mark = format!("BSH_MATRIX_MARK={case}");
    let mut raw = vec![23, (length >> 16) as u8, (length >> 8) as u8, length as u8];
    if length <= SESSION_CAP {
        raw.extend_from_slice(&vec![b'A'; length as usize]);
    }
    let r = drive_remote(DriveOpts {
        block_len: cmd.len() as u32,
        block: Some(cmd.clone()),
        exec_raw: None,
        exec_eof: false,
        actions: vec![Action::Raw(raw), Action::Eof],
        deadline: CASE_TIMEOUT,
        argv: None,
        env: Some(vec![("BSH_MATRIX_MARK".to_string(), case.to_string())]),
        stderr_pipe: true,
        on_spawn: None,
    })
    .expect("len sess: the session regressed to a hang");
    scavenge_cmdline(&cmd, mark.as_bytes(), libc::SIGKILL);
    let class = if length <= SESSION_CAP {
        "data_accepted"
    } else {
        "data_over_cap"
    };
    (class, observe_remote(&r))
}

/// One session data length at the master demux: the script's
/// StdoutData frame declares `length` bytes (the payload rides for the
/// accepted lengths; the over-cap refusal precedes any payload byte).
/// The accepted frame relays and the session settles on the peer's
/// status (7); the over-cap frame faults the demux and settles the
/// same (the split is journal-resolved).
fn len_master_demux_data(length: u32) -> (&'static str, String) {
    let case = format!("len_demux_{length}");
    let mut script = vec![17, 0, 0, 0, 20, 0, 0, 0, 21, 0, 0, 0];
    script.extend_from_slice(&[24, (length >> 16) as u8, (length >> 8) as u8, length as u8]);
    if length <= SESSION_CAP {
        script.extend_from_slice(&vec![b'A'; length as usize]);
    }
    let (rc, out, err, capture) = drive_master_scripted(&case, &script, false, 7, M_CMD);
    let class = if length == 0 {
        "len_0"
    } else if length == 1 {
        "len_1"
    } else if length == SESSION_CAP {
        "len_65532"
    } else {
        "over_cap"
    };
    (class, observe_demux_len(rc, &out, &err, &capture))
}

/// One exec block length at the remote exec position: the block is a
/// single argument of `length - 1` 'A' bytes plus its NUL terminator.
/// At or under the cap the block is accepted (ExecAck) and the child's
/// exec fails E2BIG — past MAX_ARG_STRLEN, a single argument of this
/// size classifies byte 2: the SpawnFault 125 report, the remote
/// process exits 0.  Over the cap the refusal precedes any payload
/// byte: ExecNAK, 125, no report.
fn len_exec_block_cap(length: u32) -> (&'static str, String) {
    let mut block = vec![b'A'; length as usize - 1];
    block.push(0);
    let r = drive_remote(DriveOpts {
        block_len: length,
        block: if length > MAX_CMD_BLOCK {
            None
        } else {
            Some(block)
        },
        exec_raw: None,
        exec_eof: false,
        actions: vec![],
        deadline: CASE_TIMEOUT,
        argv: None,
        env: None,
        stderr_pipe: true,
        on_spawn: None,
    })
    .expect("len exec: the boot regressed to a hang");
    let class = if length > MAX_CMD_BLOCK {
        "over_cap_nak"
    } else {
        "at_or_under_cap_e2big"
    };
    (class, observe_remote(&r))
}

/// One spawn-fault payload length at the master's report position:
/// the SpawnFault (22) declares `length` payload bytes — the u16 head
/// 127 plus filler to the declared length (length ≥ 2); the bare
/// header (length 0) and the single byte (length 1) sit under the
/// 2-byte floor.  Under the floor or over the cap: the no-report
/// class, 125.  At or under the cap: the master returns the head's
/// code (127).
fn len_spawn_fault_cap(length: u32) -> (&'static str, String) {
    let case = format!("len_fault_{length}");
    let mut script = vec![17, 0, 0, 0, 20, 0, 0, 0];
    let mut frame = vec![22, (length >> 16) as u8, (length >> 8) as u8, length as u8];
    if length >= 2 {
        frame.extend_from_slice(&[0x00, 0x7f]); // the u16 head: 127
        frame.extend_from_slice(&vec![b'M'; (length - 2) as usize]);
    } else if length == 1 {
        frame.push(0x00);
    }
    script.extend_from_slice(&frame);
    let (rc, out, err, capture) = drive_master_scripted(&case, &script, false, 7, M_CMD);
    let class = if length <= 1 {
        "under_floor"
    } else if length <= MAX_SPAWN_FAULT {
        "valid"
    } else {
        "over_cap"
    };
    (class, observe_master(rc, &out, &err, &capture))
}

/// A close code with a nonzero length at the remote parser: the read
/// fails the frame expectation (wire §3.5.4 length discipline) — 124
/// with the child alive (main P8).  Every close position (26/27/28).
fn len_close_nonzero_remote(code: u8) -> (&'static str, String) {
    let cmd = enc(&["sleep", "30"]);
    let case = format!("len_close_r_{code}");
    let mark = format!("BSH_MATRIX_MARK={case}");
    let mut raw = vec![code, 0, 0, 5];
    raw.extend_from_slice(b"abcde");
    let r = drive_remote(DriveOpts {
        block_len: cmd.len() as u32,
        block: Some(cmd.clone()),
        exec_raw: None,
        exec_eof: false,
        actions: vec![Action::Raw(raw), Action::Eof],
        deadline: CASE_TIMEOUT,
        argv: None,
        env: Some(vec![("BSH_MATRIX_MARK".to_string(), case.to_string())]),
        stderr_pipe: true,
        on_spawn: None,
    })
    .expect("len close: the session regressed to a hang");
    scavenge_cmdline(&cmd, mark.as_bytes(), libc::SIGKILL);
    ("remote_124", observe_remote(&r))
}

/// A close code with a nonzero length at the master demux: the same
/// frame-expectation violation — the protocol error settles on the
/// peer's status (7).  Every close position (26/27/28).
fn len_close_nonzero_master(code: u8) -> (&'static str, String) {
    let case = format!("len_close_m_{code}");
    let mut script = vec![17, 0, 0, 0, 20, 0, 0, 0, 21, 0, 0, 0];
    script.extend_from_slice(&[code, 0, 0, 5, b'a', b'b', b'c', b'd', b'e']);
    let (rc, out, err, capture) = drive_master_scripted(&case, &script, false, 7, M_CMD);
    ("master_7", observe_master(rc, &out, &err, &capture))
}

#[test]
fn len_sess_data() {
    for length in [0u32, 1, SESSION_CAP, SESSION_CAP + 1, 0xFF_FFFF] {
        let (class, observed) = len_remote_session_data(length);
        check_sweep_golden("len_sess_data", class, &observed);
    }
}

#[test]
fn len_demux_data() {
    for length in [0u32, 1, SESSION_CAP, SESSION_CAP + 1, 0xFF_FFFF] {
        let (class, observed) = len_master_demux_data(length);
        check_sweep_golden("len_demux_data", class, &observed);
    }
}

#[test]
fn len_exec_cap() {
    for length in [MAX_CMD_BLOCK - 1, MAX_CMD_BLOCK, MAX_CMD_BLOCK + 1] {
        let (class, observed) = len_exec_block_cap(length);
        check_sweep_golden("len_exec_cap", class, &observed);
    }
}

#[test]
fn len_report_cap() {
    for length in [0u32, 1, MAX_SPAWN_FAULT - 1, MAX_SPAWN_FAULT, MAX_SPAWN_FAULT + 1] {
        let (class, observed) = len_spawn_fault_cap(length);
        check_sweep_golden("len_report_cap", class, &observed);
    }
}

#[test]
fn len_close_nonzero_length() {
    for code in [26u8, 27, 28] {
        let (class, observed) = len_close_nonzero_remote(code);
        check_sweep_golden("len_close_nonzero", class, &observed);
        let (class, observed) = len_close_nonzero_master(code);
        check_sweep_golden("len_close_nonzero", class, &observed);
    }
}