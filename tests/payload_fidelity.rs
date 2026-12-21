//! payload_fidelity.rs — supplemental raw-byte fidelity checks for
//! the in-channel command handshake (spec section 5.5: j1'..j5'):
//! the framed handshake's readiness frame / `ExecRequest` frame /
//! exec reply / spawn report shape, byte-exact.  The remote role is
//! driven over its own raw pipes with its own command block
//! lengths — no action schedule: the handshake IS the driver, and
//! every case is a pure readiness / request frame / exec reply /
//! spawn-report settle.  Per-case contract: the drive() ceiling
//! (10 s default; j5' rides 30 s for the 4 MiB block).

mod common;

use common::{drive_remote, enc, s, split_lenient, streamed, DriveOpts};

const CAP: u32 = 0x40_0000; // MAX_CMD_BLOCK: the frame's length-check cap (4 MiB)
const NAK: u8 = 19; // the ExecNAK frame code: the remote's one refusal class

fn drive(
    block_len: u32,
    block: Option<Vec<u8>>,
    deadline: std::time::Duration,
) -> common::DriveRes {
    drive_remote(DriveOpts {
        block_len,
        block,
        exec_raw: None,
        exec_eof: false,
        actions: vec![],
        deadline,
        argv: None,
        env: None,
        stderr_pipe: true,
        on_spawn: None,
    })
    .expect("the handshake regressed to a hang")
}

/// One refusal row: the `ExecNAK` reply (the frame code carries the
/// class), clean exit 125, nothing executed — the lane carries
/// NOTHING past the refusal (no spawn report, no frames).
fn assert_refusal(name: &str, r: &common::DriveRes, want_reply: u8) {
    assert_eq!(r.exec_reply, Some(want_reply), "{name}: exec reply");
    assert_eq!(r.rc, 125, "{name}: exit code");
    let (conf, frames) = split_lenient(&r.raw);
    assert!(
        conf.is_none(),
        "{name}: a refusal sends no spawn report, lane = {:?}",
        &r.raw[..r.raw.len().min(64)]
    );
    assert!(
        frames.is_empty(),
        "{name}: a refusal sends no frames, lane = {:?}",
        &r.raw[..r.raw.len().min(64)]
    );
    let err = String::from_utf8_lossy(&r.err);
    // the one-line stderr report (wire spec §3.3):
    assert!(
        !err.trim().is_empty(),
        "{name}: the refusal writes its one stderr line, got {err:?}"
    );
}

// j1' — UTF-8 fidelity: Latin-1 accented, CJK, emoji; the child
// echoes $0 so the execve bytes are visible on the channel.  The
// block is the raw NUL-join of the argv exactly as the master would
// send it (wire spec section 3.3).
#[test]
fn j1_utf8_fidelity() {
    let corpus = "héllo — 世界 😀 café";
    let block = enc(&["bash", "-c", "printf '%s' \"$0\"", corpus]);
    let r = drive(block.len() as u32, Some(block), s(10.0));
    assert_eq!(r.exec_reply, Some(20), "exec reply (the command was accepted)");
    assert_eq!(r.rc, 0, "remote exit code");
    let (conf, frames) = split_lenient(&r.raw);
    let (ret, _msg) = conf.expect("the clean run reports on the channel");
    assert_eq!(ret, 0, "spawn report code (clean)");
    let out = streamed(&frames, 0);
    assert_eq!(
        String::from_utf8(out).expect("stream-0 bytes are UTF-8"),
        corpus,
        "stream-0 substance (the execve bytes, echoed back)"
    );
}

// j2' — unterminated block: `x\0y`, final byte != NUL -> the one
// refusal class at the block decode
#[test]
fn j2_unterminated_block() {
    let r = drive(3, Some(vec![b'x', 0, b'y']), s(10.0));
    assert_refusal("j2' unterminated-block", &r, NAK);
}

// j3' — empty block: the frame carries N = 0, the promised block is
// empty and thus unterminated -> the same class
#[test]
fn j3_empty_block() {
    let r = drive(0, None, s(10.0));
    assert_refusal("j3' empty-block", &r, NAK);
}

// j4' — capacity refusal at the frame's length check: 4 MiB + 1
// refuses BEFORE any payload byte moves; the exchange is exactly the
// readiness frame + the length-prefixed request frame (no payload
// bytes written) + the NAK (assert the lane carries nothing past the
// refusal)
#[test]
fn j4_capacity_refusal() {
    let r = drive(CAP + 1, None, s(10.0));
    assert_refusal("j4' capacity-refusal", &r, NAK);
}

// j5' — exactly the cap (<= passes): one 4 MiB - 1 byte argument +
// NUL.  The handshake completes; `execve` then fails E2BIG and the
// spawn-failure class settles it: the `SpawnFault` frame carries
// code 125, `cannot execute ...: exec failed` — and the remote
// process itself exits 0 (the frame carries the code)
#[test]
fn j5_e2big_at_cap() {
    let mut big = vec![b'a'; (CAP - 1) as usize];
    big.push(0);
    let r = drive(CAP, Some(big), s(30.0));
    assert_eq!(r.exec_reply, Some(20), "exec reply (the command was accepted)");
    let (conf, frames) = split_lenient(&r.raw);
    let (ret, msg) = conf.expect("the E2BIG run reports its spawn fault on the channel");
    assert_eq!(ret, 125, "spawn fault code");
    let preview: Vec<u8> = msg.iter().take(48).copied().collect();
    assert!(
        msg.starts_with(b"cannot execute "),
        "message prefix: {preview:?}"
    );
    let tail: Vec<u8> = msg.iter().rev().take(20).copied().collect();
    assert!(msg.ends_with(b": exec failed"), "message suffix: {tail:?}");
    assert_eq!(r.rc, 0, "the remote exits 0 AFTER sending the frame");
    assert!(
        frames.is_empty(),
        "a spawn failure rides alone in its frame: {} frames after the spawn report",
        frames.len()
    );
}
