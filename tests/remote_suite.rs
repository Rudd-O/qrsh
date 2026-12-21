//! remote_suite.rs — the spec section 5.5 local cases
//! T1..T7b plus the supplemental p10 channel-loss spin regression.
//! The remote role is driven over a pair of
//! pipes that stand in for the qrexec channel; the handshake is the
//! wire spec section 3.3 boot traffic; frames are injected on the remote's
//! stdin and read back from its stdout; the channel is closed
//! (EOF) to end the session -- exactly what a qrexec-client-vm proxy
//! would do.  The launch is the DIRECT executable form (`qrsh -s
//! -d`, no trailing tokens); per-case assertions and the timing
//! contracts (< 2 s for T3/T4/psn/tsig/p10) are the spec's (§5.5).

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{
    binary_dir, cmdline_of, comm_of, drive_remote, enc, has_close, kill_pg, kill_pid, s,
    split_confirmation, streamed, Action, DriveOpts, Frame, CASE_TIMEOUT as DRIVET,
};

// psn: what a remote `ps` must show mid-session (spec section 5.5,
// the native check -- the launch form IS the minimal form, and the
// session command does not ride argv at all, in-channel, wire
// spec section 3.3):
//   /proc/<pid>/cmdline == `qrsh -s -d` (byte-exact -- the command
//       is invisible to `ps`, no rewritten text either)
//   /proc/<pid>/comm    == `qrsh`, the fixed runtime identity
//       (section 4.2; the kernel 15-char `comm` budget is not
//       involved -- the name fits, no truncation)
const PSN_CMDLINE: &[u8] = b"qrsh\0-s\0-d\0";
const PSN_COMM: &[u8] = b"qrsh";

/// The probe case builder: the command block length is the NUL-joined
/// block's length (the probe's handshake strictness: the exec reply
/// must be the `ExecAck`, asserted per case below, as the probe's
/// run() raised on a refused reply).
fn basic(cmd: &[&str], actions: Vec<Action>) -> DriveOpts {
    let block = enc(cmd);
    DriveOpts {
        block_len: block.len() as u32,
        block: Some(block),
        exec_raw: None,
        exec_eof: false,
        actions,
        deadline: DRIVET,
        argv: None,
        env: None,
        stderr_pipe: false,
        on_spawn: None,
    }
}

fn reply_ok(r: &common::DriveRes, ctx: &str) {
    assert_eq!(
        r.exec_reply,
        Some(20),
        "{ctx}: exec reply — the ExecAck (remote refused or channel dead)?"
    );
}

fn frames_of(r: &common::DriveRes, ctx: &str) -> (u16, Vec<Frame>) {
    split_confirmation(&r.raw)
        .map_err(|e| format!("{ctx}: {e}"))
        .unwrap()
}

/// The wire-method orphan tidy (spec section 4.6): the case command
/// reports the survivor's pid on stream 1 (`echo $$` for t2's own
/// loop, `echo $!` for t3's grand-child tail) -- the remote exits
/// when the session child dies, so the survivor is still mid-life at
/// tidy time.  It may be fully up, still becoming (the forked child
/// carries this case's own command until its first execve, and inside
/// the kernel's execve window `/proc/<pid>/cmdline` reads empty), or
/// already gone (t3's tail writes its cannot-open line to the channel
/// stderr a hair after the remote exits, and that write EPIPEs
/// (SIGPIPE) once the remote's read ends are closed -- the coin has
/// both sides).  Only a confirmed identity -- the survivor's own
/// settled or freshly-spawned cmdline, re-verified against the live
/// /proc entry -- is ever signalled; a number a foreign process is
/// carrying is never touched, and past the settle window an
/// unconfirmed number means, in practice, there is nothing left to
/// tidy (the survivor's number is reusable only once it is gone).
/// The stop is a group signal when the survivor leads its own
/// process group (the remote setsid's every session child, so that
/// is exactly the case that reported its own shell): the group is
/// closed to outsiders, and it also stops the loop's in-flight
/// `sleep 0.1`, which a bare process kill would orphan for the
/// fraction of a second it had left.  A group member (t3's
/// grand-child) is stopped as a process.
fn tidy_reported_pid(frames: &[Frame], settled_cmdline: &[u8], spawned_cmdline: &[u8], ctx: &str) {
    let s1 = streamed(&frames, 1);
    let pid: u32 = s1
        .split(|&b| b == b'\n')
        .find_map(|line| std::str::from_utf8(line).ok().and_then(|l| l.parse().ok()))
        .unwrap_or_else(|| panic!(
            "{ctx}: the case never reported its survivor's pid on stream 1 \
             (stream 1 = {:?})",
            String::from_utf8_lossy(&s1[..s1.len().min(200)])
        ));
    let ours = |cl: &[u8]| cl == settled_cmdline || cl == spawned_cmdline;
    for tick in 0..5 {
        if tick > 0 {
            std::thread::sleep(Duration::from_millis(5));
        }
        match cmdline_of(pid) {
            // gone, or an un-reaped zombie (empty cmdline): nothing
            // left to tidy -- init reaps the zombie, the stray is dead
            None => return,
            Some(cl) if ours(cl.as_slice()) => {
                // the orphan is alive under one of its own cmdlines:
                // stop it (SIGTERM's default disposition kills it in
                // either phase, so the stray never materialises)
                if leads_own_group(pid) {
                    let _ = kill_pg(pid, libc::SIGTERM);
                } else {
                    let _ = kill_pid(pid, libc::SIGTERM);
                }
                return;
            }
            // unconfirmed this tick: still becoming, or a number an
            // unrelated process carries -- look again
            _ => {}
        }
    }
}

/// Whether `pid` leads its own process group: field 5 of
/// `/proc/<pid>/stat` (pgrp) equals the pid itself.  The remote
/// setsid's every session child, so a reported survivor is a group
/// leader only when its case reported its own session shell; a
/// grand-child is a member of the leader's group.
fn leads_own_group(pid: u32) -> bool {
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        // field 2 (comm) is parenthesised and may contain spaces:
        // the pgrp field is the third token after the last ')'
        Ok(stat) => {
            stat.rsplit(')')
                .next()
                .and_then(|rest| rest.split_whitespace().nth(2))
                .and_then(|f| f.parse::<u32>().ok())
                == Some(pid)
        }
        // the entry vanished between the cmdline check and this
        // read: fall back to the process signal (a no-op)
        Err(_) => false,
    }
}

// T1: both streams, both close frames, stream identity.  The margin
// before eof is what makes the child's exit win the race against the
// channel EOF  --  rc is then the child's status (0), not P6's 1.
#[test]
fn t1_streams_and_closes() {
    let r = drive_remote(basic(
        &["bash", "-c", "echo OUT0; echo ERR1 >&2; exit 0"],
        vec![Action::Sleep(s(0.5)), Action::Eof],
    ))
    .expect("drive t1");
    reply_ok(&r, "t1");
    let (ret, frames) = frames_of(&r, "t1");
    assert_eq!(ret, 0, "confirmation code {ret}, expected 0");
    assert_eq!(r.rc, 0, "rc {}", r.rc);
    assert!(
        streamed(&frames, 0).windows(5).any(|w| w == b"OUT0\n"),
        "missing stdout payload"
    );
    assert!(
        streamed(&frames, 1).windows(5).any(|w| w == b"ERR1\n"),
        "missing stderr payload"
    );
    assert!(
        !streamed(&frames, 1).windows(4).any(|w| w == b"OUT0"),
        "stdout leaked to stream 1"
    );
    assert!(
        !streamed(&frames, 0).windows(4).any(|w| w == b"ERR1"),
        "stderr leaked to stream 0"
    );
    assert!(has_close(&frames, 0), "missing stream-0 close frame");
    assert!(has_close(&frames, 1), "missing stream-1 close frame");
    // no data (or second close) may follow a stream's close frame
    let mut closed: std::collections::HashSet<u16> = std::collections::HashSet::new();
    for f in &frames {
        assert!(
            !closed.contains(&f.stream),
            "frame after close on stream {}",
            f.stream
        );
        if !f.active {
            closed.insert(f.stream);
        }
    }
}

// T2: the stream-1 lane is gone (the signal removal, §4.3.6) — the
// remote's channel input takes only the keyboard lane
// ({StdinData, StdinClosed}); an out-of-set frame (here the injected
// StdoutData probe, the retired signal-relay frame's successor) fails
// the read as a protocol error and the remote settles the
// defensive-default 124 (Exit codes.md) — never a signal delivery: if
// the frame had been delivered the trap would write GOTINT to
// stderr.  The command's leading `echo $$` is this case's own pid
// probe for the orphan tidy below (ordinary child stderr on stream 1,
// not the rejected inbound frame).
#[test]
fn t2_inbound_stream1_discarded() {
    let cmd = [
        "bash",
        "-c",
        "echo $$ >&2; trap \"echo GOTINT >&2\" INT; while :; do sleep 0.1; done",
    ];
    let r = drive_remote(basic(
        &cmd,
        vec![
            Action::Sleep(s(0.5)),
            Action::Io(1, vec![0, 2]), // the out-of-set probe frame
            Action::Sleep(s(1.0)),
            Action::Eof,
        ],
    ))
    .expect("drive t2");
    reply_ok(&r, "t2");
    let (ret, frames) = frames_of(&r, "t2");
    assert_eq!(ret, 0, "confirmation code {ret}, expected 0");
    assert_eq!(
        r.rc, 124,
        "the out-of-set frame must settle the defensive default, got {}",
        r.rc
    );
    assert!(
        !streamed(&frames, 1).windows(7).any(|w| w == b"GOTINT\n"),
        "the out-of-set frame must fail the read, not be delivered"
    );
    // tidy the orphan: the loop outlives the protocol error by design
    // (spec 9.2 -- the remote never kills its child); its pid is the
    // `echo $$` probe line on stream 1 -- the loop never execs, so
    // its settled and spawned cmdlines are the same
    let ours = enc(&cmd);
    tidy_reported_pid(&frames, &ours, &ours, "t2");
}

// T3: THE INCIDENT in its minimal form  --  a grand-child (tail) holds
// the output pipes open yet the session must end in < 2 s with rc 5.  The
// command's `echo $!` is this case's own pid probe for the orphan
// tidy below (the grand-child tail outlives the child by design).
#[test]
fn t3_incident() {
    let cmd = [
        "bash",
        "-c",
        "echo start; tail -F /nonexistent & echo $! >&2; exit 5",
    ];
    let r = drive_remote(basic(&cmd, vec![Action::Sleep(s(0.5)), Action::Eof])).expect("drive t3");
    reply_ok(&r, "t3");
    let (ret, frames) = frames_of(&r, "t3");
    assert_eq!(ret, 0, "confirmation code {ret}, expected 0");
    assert_eq!(
        r.rc, 5,
        "child status must survive abandonment, got {}",
        r.rc
    );
    assert!(r.dt < 2.0, "incident regression: {:.2} s too slow", r.dt);
    // tidy the orphan: the grand-child tail outlives the child's
    // death by design (spec 9.2); its pid is the `echo $!` probe line
    // on stream 1 -- the forked child carries this case's command
    // until its execve, so both identities are accepted
    tidy_reported_pid(
        &frames,
        b"tail\0-F\0/nonexistent\0",
        enc(&cmd).as_slice(),
        "t3",
    );
}

// T4: the incident's late keystroke  --  input frame races the
// child's death; either written (P9 per-sink) or dropped, never
// fatal.  (Margin trimmed to 1.0 s so the < 2 s contract stays
// measurable.)
#[test]
fn t4_late_keystroke() {
    let r = drive_remote(basic(
        &["bash", "-c", "exit 9"],
        vec![
            Action::Io(0, vec![b'x', b'\n']),
            Action::Sleep(s(1.0)),
            Action::Eof,
        ],
    ))
    .expect("drive t4");
    reply_ok(&r, "t4");
    let (ret, _frames) = frames_of(&r, "t4");
    assert_eq!(ret, 0, "confirmation code {ret}, expected 0");
    assert_eq!(r.rc, 9, "rc {}", r.rc);
    assert!(
        r.dt < 2.0,
        "late keystroke must not stall the end: {:.2} s",
        r.dt
    );
}

// T5: keyboard input round-trip
#[test]
fn t5_keyboard_roundtrip() {
    let r = drive_remote(basic(
        &["bash", "-c", "read line; echo got-$line"],
        vec![
            Action::Io(0, b"hello\n".to_vec()),
            Action::Sleep(s(0.5)),
            Action::Eof,
        ],
    ))
    .expect("drive t5");
    reply_ok(&r, "t5");
    let (ret, frames) = frames_of(&r, "t5");
    assert_eq!(ret, 0, "confirmation code {ret}, expected 0");
    assert_eq!(r.rc, 0, "rc {}", r.rc);
    assert!(
        streamed(&frames, 0)
            .windows(10)
            .any(|w| w == b"got-hello\n"),
        "keyboard round-trip"
    );
}

// T6: chunking under MAX_MUX_READ  --  no frame loss over many
// frames.  The drain in the driver keeps the channel flowing during
// the margin; the channel must stay open until the child has fully
// finished.
#[test]
fn t6_chunking() {
    let r = drive_remote(basic(
        &[
            "bash",
            "-c",
            "for i in $(seq 1 20000); do echo line-$i; done",
        ],
        vec![Action::Sleep(s(3.0)), Action::Eof],
    ))
    .expect("drive t6");
    reply_ok(&r, "t6");
    let (ret, frames) = frames_of(&r, "t6");
    assert_eq!(ret, 0, "confirmation code {ret}, expected 0");
    assert_eq!(r.rc, 0, "rc {}", r.rc);
    let payload = streamed(&frames, 0);
    assert_eq!(
        payload.windows(5).filter(|w| *w == b"line-").count(),
        20000,
        "frame loss over {} bytes",
        payload.len()
    );
}

// t6b: keyboard back-pressure (the F1 regression test).  The child never
// reads its stdin, so two framed bursts of one `MAX_MUX_READ` each
// (131064 B total) overflow the child-stdin pipe (65536 B).  The
// remote's keyboard sink is `O_NONBLOCK` from spawn, so the overflow
// waits in the pending buffer and leaves on the `child_stdin_w`
// POLLOUT wake — the loop never blocks in the write, and the channel is
// read only on HUP while the buffer is full (the read-side hold).  With the
// child still alive, the channel EOF (the `Eof` action) settles P6
// -> 124, dropping the pending with the settle.  The blocking
// `write_all` shape this replaces would have blocked in the second
// burst's write until the child's `sleep 20` ended, then settled P5
// with the child's status 0 — so `rc == 124` (and the dt under 15 s)
// is what the pending-flush fix must produce.  The child sleeps 20 s
// on purpose: the driver's burst-2 write (and the `Eof` close after
// it) completes only when the remote has consumed the whole of
// burst-1, so a multi-second scheduling delay under load pushes the
// close back; with a shorter sleep that delay lands the close after
// the child's death, and the P5 settle it produces is indistinguishable
// from the blocking-write regression this test guards.
#[test]
fn t6b_keyboard_backpressure() {
    let burst = vec![0u8; 64 * 1024 - 4]; // one MAX_MUX_READ
    let r = drive_remote(basic(
        &["bash", "-c", "echo hello; sleep 20"],
        vec![
            Action::Io(0, burst.clone()),
            Action::Sleep(s(0.5)),
            Action::Io(0, burst),
            Action::Sleep(s(0.5)),
            Action::Eof,
        ],
    ))
    .expect("drive t6b");
    reply_ok(&r, "t6b");
    let (ret, frames) = frames_of(&r, "t6b");
    assert_eq!(ret, 0, "confirmation code {ret}, expected 0");
    assert_eq!(
        r.rc, 124,
        "channel EOF with the child alive must settle P6 (124), got {} \
         (the blocking-write regression settles P5 with the child's 0)",
        r.rc
    );
    assert!(
        r.dt < 15.0,
        "the P6 settle must be prompt, not waiting on the child's `sleep 20`: {:.2} s",
        r.dt
    );
    let s0 = streamed(&frames, 0);
    assert!(
        s0.windows(6).any(|w| w == b"hello\n"),
        "the child's stdout must still be relayed while the keyboard \
         is back-pressured (stream 0 = {:?})",
        String::from_utf8_lossy(&s0[..s0.len().min(64)])
    );
}

// T7: spawn failure  --  the confirmation carries the code, not the
// process exit (which is 0 and irrelevant to the master)
#[test]
fn t7_spawn_failure() {
    let r = drive_remote(basic(&["/nonexistent-binary"], vec![Action::Eof])).expect("drive t7");
    reply_ok(&r, "t7");
    let (ret, frames) = frames_of(&r, "t7");
    assert_eq!(ret, 127, "expected 127 confirmation, got {ret}");
    assert!(
        frames.is_empty(),
        "no frames expected after a 127 confirmation"
    );
    assert_eq!(
        r.rc, 0,
        "spawn-failure process exit should be 0, got {}",
        r.rc
    );
}

// T7b: stream-0 close frame (Ctrl-D analog): cat must exit on EOF
// and the death wake must end the session BEFORE the channel EOF
#[test]
fn t7b_stream0_close() {
    let r = drive_remote(basic(
        &["bash", "-c", "cat"],
        vec![
            Action::Io(0, vec![b'd', b'a', b't', b'a', b'\n']),
            Action::Close(0),
            Action::Sleep(s(1.0)),
            Action::Eof,
        ],
    ))
    .expect("drive t7b");
    reply_ok(&r, "t7b");
    let (ret, frames) = frames_of(&r, "t7b");
    assert_eq!(ret, 0, "confirmation code {ret}, expected 0");
    assert_eq!(
        r.rc, 0,
        "expected the child's 0, got {} (P6 instead of P5?)",
        r.rc
    );
    assert!(
        streamed(&frames, 0).windows(5).any(|w| w == b"data\n"),
        "cat echo missing"
    );
}

// T8: the child closes its own stdin while alive (the `exec 0<&-`
// class).  The remote's child-stdin pipe goes HUP on the close
// watch (slot [4], POLLHUP while nothing is pending), and the remote
// reports the close to the master with the same frame the master
// uses for its TTY EOF — code 26, remote to master, at most once
// (the child-stdin-close report, wire spec section 3.5.2).  The
// report leaves the child alive: the session runs on to the child's
// own exit (P5, rc 0), and a keystroke framed after the close is
// discarded (the sink is demoted — P9, never an error).  The report
// must not precede the child's last line (`done`): it is owed at the
// close, the last line leaves half a second later.  The report's
// order against the `after` line is a same-wake race (the data read
// on a wake prepares its frame before the close watch owes the
// report) and is not asserted.
#[test]
fn t8_child_closes_its_stdin() {
    let r = drive_remote(
        basic(
            &[
                "bash",
                "-c",
                "read -r x; echo \"got:$x\"; exec 0<&-; echo after; sleep 0.5; echo done",
            ],
            vec![
                Action::Io(0, b"hello\n".to_vec()),
                Action::Sleep(s(0.3)),
                Action::Io(0, b"second\n".to_vec()),
                Action::Sleep(s(0.7)),
                Action::Eof,
            ],
        ),
    )
    .expect("drive t8");
    reply_ok(&r, "t8");
    let (ret, frames) = frames_of(&r, "t8");
    assert_eq!(ret, 0, "confirmation code {ret}, expected 0");
    assert_eq!(
        r.rc,
        0,
        "the child's own exit must settle the session (P5), got {}",
        r.rc
    );
    let s0 = streamed(&frames, 0);
    assert!(
        s0.windows(10).any(|w| w == b"got:hello\n"),
        "the pre-close line must be delivered (stream 0 = {:?})",
        String::from_utf8_lossy(&s0[..s0.len().min(128)])
    );
    assert!(
        s0.windows(6).any(|w| w == b"after\n"),
        "the child's output after the stdin close must still be relayed"
    );
    assert!(
        s0.windows(5).any(|w| w == b"done\n"),
        "the session must run on to the child's own exit"
    );
    assert!(
        !s0.windows(7).any(|w| w == b"second\n"),
        "a keystroke framed after the child's stdin close must be discarded, \
         not delivered"
    );
    // exactly one child-stdin-close report (the stream-2 close, lane
    // monotonicity), and it must leave before the child's last line
    let report = frames.iter().filter(|f| f.stream == 2 && !f.active).count();
    assert_eq!(
        report, 1,
        "exactly one stream-2 close (the report), got {report}"
    );
    let report_at = frames
        .iter()
        .position(|f| f.stream == 2 && !f.active)
        .expect("the report above");
    let done_at = frames
        .iter()
        .position(|f| f.active && f.stream == 0 && f.payload.windows(5).any(|w| w == b"done\n"))
        .expect("a frame must carry `done`");
    assert!(
        report_at < done_at,
        "the report must leave before the child's last line \
         (report frame #{report_at}, the done frame #{done_at})"
    );
}

// T8b: the same report owed through the P9 demotion — the pending
// keyboard buffer is non-empty when the child closes its stdin, so
// the child-stdin slot is writable (the flush) when the HUP lands
// and the flush's write EPIPEs (the P9 arm: the sink is demoted, the
// pending drops, the report is owed).  Two one-`MAX_MUX_READ` framed
// bursts overflow the child-stdin pipe while the child's first
// `sleep 0.3` holds it unread: the second burst parks in the pending
// buffer, and the child's own close (not a channel event) is what
// unblocks the session.  The child's own exit (P5) wins over the
// channel EOF — rc 0.
#[test]
fn t8b_child_closes_stdin_with_pending_flush() {
    let burst = vec![0u8; 64 * 1024 - 4]; // one MAX_MUX_READ
    let r = drive_remote(
        basic(
            &["bash", "-c", "sleep 0.3; exec 0<&-; echo after; sleep 0.3"],
            vec![
                Action::Io(0, burst.clone()),
                Action::Sleep(s(0.1)),
                Action::Io(0, burst),
                Action::Sleep(s(0.8)),
                Action::Eof,
            ],
        ),
    )
    .expect("drive t8b");
    reply_ok(&r, "t8b");
    let (ret, frames) = frames_of(&r, "t8b");
    assert_eq!(ret, 0, "confirmation code {ret}, expected 0");
    assert_eq!(
        r.rc,
        0,
        "the child's own exit must win over the channel EOF (P5), got {}",
        r.rc
    );
    let s0 = streamed(&frames, 0);
    assert!(
        s0.windows(6).any(|w| w == b"after\n"),
        "the child's output after the stdin close must still be relayed \
         (stream 0 = {:?})",
        String::from_utf8_lossy(&s0[..s0.len().min(64)])
    );
    let report = frames.iter().filter(|f| f.stream == 2 && !f.active).count();
    assert_eq!(
        report,
        1,
        "exactly one stream-2 close (the report owed by the P9 demotion), got {report}"
    );
}

// T9: the sink-death report, the stdout half (wire spec section
// 3.5.2, code 27, master to remote).  The driver's stream-0 close
// frame is the master's local-stdout-death report: the remote closes
// the child's stdout read end, and the child's next write EPIPEs
// (SIGPIPE — local pipe semantics, the master's reader being gone).
// The session settles on the child's status 128+13 (141) — promptly,
// not after the loop's remaining rounds.  No stream-0 close frame
// comes back: the lane's read end was closed by the remote on the
// report, never EOF'd, so the remote's own EOF path (the only sender
// of that close) never fires; the master already knew.
#[test]
fn t9_stdout_sink_death_report() {
    let r = drive_remote(basic(
        &["bash", "-c", "while :; do echo line; sleep 0.1; done"],
        vec![
            Action::Sleep(s(0.5)),
            Action::Close(1), // stream-0 close = code 27, the sink-0 report
            Action::Sleep(s(1.0)),
            Action::Eof,
        ],
    ))
    .expect("drive t9");
    reply_ok(&r, "t9");
    let (ret, frames) = frames_of(&r, "t9");
    assert_eq!(ret, 0, "confirmation code {ret}, expected 0");
    assert_eq!(
        r.rc,
        141,
        "the child's next write must EPIPE (SIGPIPE, 128+13 = 141) \
         once the sink is dead, got {}",
        r.rc
    );
    assert!(
        r.dt < 2.0,
        "the session must end promptly after the sink death, not relay \
         until who knows when: {:.2} s",
        r.dt
    );
    // the relay stops at the sink's death: only the lines already
    // in flight when the close landed (0.5 s of 0.1-s rounds) — the
    // loop's remaining rounds never happen
    let s0 = streamed(&frames, 0);
    let lines = s0.windows(5).filter(|w| *w == b"line\n").count();
    assert!(
        (1..20).contains(&lines),
        "the relay must be bounded by the sink's death (lines = {lines}, \
         stream 0 = {:?})",
        String::from_utf8_lossy(&s0[..s0.len().min(128)])
    );
    assert!(
        !has_close(&frames, 0),
        "a stream-0 close must not come back (the master already knew)"
    );
}

// T9b: the sink-death report, the stderr half (wire spec section
// 3.5.2, code 28, master to remote).  The driver's stream-1 close
// frame is the master's saved-stderr-death report: the remote closes
// the child's stderr read end, the child's next write EPIPEs
// (SIGPIPE, 141), and the session settles on the child's status.
// The child's stdout pipe still EOFs on the child's death, so the
// stream-0 close comes back from the remote's own EOF path — no
// stream-1 close does: that lane's read end was closed by the
// report, never EOF'd.
#[test]
fn t9b_stderr_sink_death_report() {
    let r = drive_remote(basic(
        &["bash", "-c", "while :; do echo err >&2; sleep 0.1; done"],
        vec![
            Action::Sleep(s(0.5)),
            Action::Close(2), // stream-1 close = code 28, the sink-1 report
            Action::Sleep(s(1.0)),
            Action::Eof,
        ],
    ))
    .expect("drive t9b");
    reply_ok(&r, "t9b");
    let (ret, frames) = frames_of(&r, "t9b");
    assert_eq!(ret, 0, "confirmation code {ret}, expected 0");
    assert_eq!(
        r.rc,
        141,
        "the child's next stderr write must EPIPE (SIGPIPE, \
         128+13 = 141) once the sink is dead, got {}",
        r.rc
    );
    assert!(
        r.dt < 2.0,
        "the session must end promptly after the sink death: {:.2} s",
        r.dt
    );
    let s1 = streamed(&frames, 1);
    let lines = s1.windows(4).filter(|w| *w == b"err\n").count();
    assert!(
        (1..20).contains(&lines),
        "the relay must be bounded by the sink's death (lines = {lines}, \
         stream 1 = {:?})",
        String::from_utf8_lossy(&s1[..s1.len().min(128)])
    );
    assert!(
        has_close(&frames, 0),
        "the child's stdout must EOF on its death and close from the \
         remote's own path"
    );
    assert!(
        !has_close(&frames, 1),
        "a stream-1 close must not come back (the master already knew)"
    );
}

// tsig: THE STATUS CONVENTION (spec section 4.7 status note; local
// check of T9/T13 without Qubes): a child that dies BY SIGNAL must be
// reported to the caller as the shell convention 128+signum --
// converted at the tool's single exit boundary.  137 == 128 + SIGKILL.
#[test]
fn tsig_status_convention() {
    let r = drive_remote(basic(
        &["bash", "-c", "kill -9 $$"],
        vec![Action::Sleep(s(0.5)), Action::Eof],
    ))
    .expect("drive tsig");
    reply_ok(&r, "tsig");
    let (ret, _frames) = frames_of(&r, "tsig");
    assert_eq!(ret, 0, "confirmation code {ret}, expected 0");
    assert_eq!(
        r.rc, 137,
        "signal-killed child must report 128+9 (137), got {}",
        r.rc
    );
    assert!(
        r.dt < 2.0,
        "child death must end the session fast: {:.2} s",
        r.dt
    );
}

// p10: the P10 channel-write-failure spin regression.  The driver
// drops the channel's read end at 0.1 s -- before the child starts
// emitting -- so the remote's sends EPIPE mid-stream (channel_dead
// set) while its stdin stays open forever (no channel EOF for the
// remote).  The session must still end: the child's output is
// drained (discarded), the child exits, and P5 wins with the
// child's status  --  never a spin (the 30 s watchdog proves the
// "never" half).
#[test]
fn p10_channel_loss_spin() {
    let r = drive_remote(basic(
        &["bash", "-c", "sleep 0.2; seq 1 40000; sleep 0.5"],
        vec![Action::Sleep(s(0.1)), Action::Abort],
    ))
    .expect("drive p10");
    reply_ok(&r, "p10");
    // frames are not asserted: the raw capture can be truncated
    // mid-frame at the abort, so only the spawn report's code (first
    // byte — the clean report is no-payload) and the end path are
    // checked.
    let report = if r.raw.len() >= 1 {
        r.raw[0]
    } else {
        panic!("p10: raw capture empty: no spawn report at all")
    };
    assert_eq!(report, 21, "spawn report {report}, expected the clean 21");
    assert_eq!(r.rc, 0, "child status must win the end (P5), got {}", r.rc);
    assert!(
        r.dt < 2.0,
        "channel loss must not stall the end: {:.2} s",
        r.dt
    );
}

// psn: what a local `ps` sees on the remote mid-session (spec
// section 5.5): the launch IS the minimal form, and the session
// command does not ride argv at all (in-channel, wire spec section 3.3), so
// the case checks the native short identity -- /proc/<pid>/cmdline
// must read exactly `qrsh -s -d` (the command is invisible to `ps`)
// and /proc/<pid>/comm the fixed name `qrsh`.  The case launches
// the bare argv[0] the helper's `exec -a` delivers; the remote
// outlives the child so the driver gets a window to read the memory.
#[test]
fn psn_process_identity() {
    let captured = Arc::new(Mutex::new((Vec::new(), Vec::new())));
    let cap = Arc::clone(&captured);
    let mut opts = basic(
        &["bash", "-c", "sleep 1"],
        vec![Action::Sleep(s(1.5)), Action::Eof],
    );
    opts.argv = Some(vec!["qrsh".to_string(), "-s".to_string(), "-d".to_string()]);
    let old_path = std::env::var("PATH").unwrap_or_default();
    opts.env = Some(vec![(
        "PATH".to_string(),
        format!("{}:{}", binary_dir().display(), old_path),
    )]);
    opts.on_spawn = Some(Box::new(move |pid: u32| {
        let end = std::time::Instant::now() + s(2.0);
        loop {
            match (cmdline_of(pid), comm_of(pid)) {
                (Some(cl), Some(mut c)) => {
                    while c.last().map(|b| b.is_ascii_whitespace()).unwrap_or(false) {
                        c.pop();
                    }
                    let mut g = cap.lock().unwrap();
                    *g = (cl.clone(), c.clone());
                    if cl.as_slice() == PSN_CMDLINE && c.as_slice() == PSN_COMM {
                        return;
                    }
                }
                _ => return, // remote gone; keep what we saw
            }
            if std::time::Instant::now() >= end {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }));
    let r = drive_remote(opts).expect("drive psn");
    reply_ok(&r, "psn");
    let (ret, _frames) = frames_of(&r, "psn");
    assert_eq!(ret, 0, "confirmation code {ret}, expected 0");
    let guard = captured.lock().unwrap();
    let (cl, comm) = (&guard.0, &guard.1);
    assert_eq!(
        cl,
        PSN_CMDLINE,
        "remote cmdline must read exactly {:?}, got {:?}",
        &PSN_CMDLINE[..80],
        &cl[..cl.len().min(80)]
    );
    assert_eq!(
        comm, PSN_COMM,
        "remote comm must read {PSN_COMM:?}, got {comm:?}"
    );
    assert_eq!(r.rc, 0, "rc {}", r.rc);
    assert!(
        r.dt < 2.0,
        "psn must stay inside the incident budget: {:.2} s",
        r.dt
    );
}
