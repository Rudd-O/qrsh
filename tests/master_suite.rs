//! master_suite.rs — the local master-side suite (M1..M7).  The
//! master is driven against the fake qrexec-client-vm lane (the
//! local stand-in for the real proxy) that consumes the bootstrap
//! the master streams — the helper one-liner plus its N artifact
//! bytes, byte-exact off the shared stdin — so the full master ->
//! proxy -> fileless-exec'd remote -> child chain (spec section
//! 5.5, the master-side end-to-end) runs on
//! child chain (spec section 5.5, the master-side end-to-end) runs on
//! this machine.  No Qubes host involved; per-case assertions and
//! margins are unchanged (harvest ceilings 30 s, chain-wait 10 s,
//! post-kill dt < 2.0 s).

mod common;

use std::os::unix::ffi::OsStrExt;
use std::time::{Duration, Instant};

use common::{
    binary, fake_lane, harvest, kill_pid, now_wall, run_master, s, scavenge_cmdline, start_master,
    status_code, wait_journal_lines_for, wait_proxy_chain, Master, IDENT_REMOTE,
};

fn lane() -> std::path::PathBuf {
    fake_lane()
}

/// One read-to-end (optionally paced) over a pipe, off a helper thread:
/// `tick == 0` drains as fast as the kernel delivers; a non-zero tick
/// paces the drain — the F2 back-pressure cases hold the master's sink
/// pipe full, so the drain must be slow enough to keep the sink's
/// pending buffer live.  The thread ends at EOF (the master closed the
/// sink or exited) or a read fault (the pipe broke on a deadline kill).
fn drain_thread<P: std::io::Read + Send + 'static>(
    pipe: P,
    tick: Duration,
) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut v = Vec::new();
        let mut p = pipe;
        let mut buf = [0u8; 4096];
        loop {
            match p.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    v.extend_from_slice(&buf[..n]);
                    if !tick.is_zero() {
                        std::thread::sleep(tick);
                    }
                }
                Err(_) => break,
            }
        }
        v
    })
}

/// Reap the master within the deadline.  `Ok(rc)` on a natural exit;
/// on timeout the master is killed (the hang regression) and `Err`
/// returned — the drain threads' pipes break with the kill, so their
/// joins below always finish.
fn wait_master(m: &mut Master, deadline: Duration) -> Result<i32, String> {
    let end = Instant::now() + deadline;
    loop {
        if let Some(st) = m.child.try_wait().ok().flatten() {
            return Ok(status_code(&st));
        }
        if Instant::now() >= end {
            let _ = m.child.kill();
            let _ = m.child.wait();
            return Err(format!("the master did not return within {deadline:?}"));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// M1: child status fidelity (42) up the whole chain
#[test]
fn m1_status_42_fidelity() {
    let lane = lane();
    let (rc, _out, err, _t0, _t1) = run_master(
        None,
        Some(&lane),
        &[],
        "fakevm",
        &["bash", "-c", "exit 42"],
        &[],
        s(30.0),
    );
    assert_eq!(
        rc,
        42,
        "M1 status-42-fidelity: lane={} err={}",
        lane.display(),
        String::from_utf8_lossy(&err)
    );
}

/// M2: keyboard round-trip + Ctrl-D (stdin EOF -> close frame ->
/// session end)
#[test]
fn m2_keyboard_ctrl_d() {
    let lane = lane();
    let mut m = start_master(
        Some(&lane),
        &[binary().to_string()],
        &[],
        "fakevm",
        &["bash", "-c", "read line; echo answered-$line"],
        &[],
        Some(b"ping\n".as_slice()),
        false,
    );
    let (rc, out, err) = harvest(&mut m, s(30.0)).expect("M2: the session regressed to a hang");
    assert!(
        out.windows(14).any(|w| w == b"answered-ping\n"),
        "M2 keyboard+Ctrl-D: answered-ping on stream 0, lane={} rc={rc} out={:?} err={}",
        lane.display(),
        &out[..out.len().min(40)],
        String::from_utf8_lossy(&err)
    );
    assert_eq!(
        rc,
        0,
        "M2 keyboard+Ctrl-D: lane={} out={:?} err={}",
        lane.display(),
        &out[..out.len().min(40)],
        String::from_utf8_lossy(&err)
    );
}

/// M3: proxy SIGKILL mid-session -> master returns 137 (shell
/// 128+9) promptly
#[test]
fn m3_proxy_kill_137() {
    let lane = lane();
    let t0 = now_wall();
    let mut m = start_master(
        Some(&lane),
        &[binary().to_string()],
        &[],
        "fakevm",
        &["bash", "-c", "sleep 300"],
        &[],
        None,
        true, // keep_stdin_open
    );
    // the chain being up proves the fork, not the confirmation: the
    // remote writes its SpawnConfirmation only after fork + settle,
    // and the pinned `Started <cmd>` line leaves after that frame
    // (the remote's pinned order).  A kill that lands before the
    // frame would settle 125 (the confirmation-phase EOF), not 137 —
    // so the kill waits for this remote's own Started line, scoped
    // by its pid (concurrent runs run the identical command)
    let proxy = match wait_proxy_chain(m.pid(), 2, s(10.0)) {
        Some(p) => p,
        None => {
            let (rc, _out, err) =
                harvest(&mut m, Duration::from_secs(15)).expect("M3: harvest regressed to a hang");
            panic!(
                "M3 proxy-kill-137: remote chain not up within 10 s (lane={} rc={rc} err={})",
                lane.display(),
                String::from_utf8_lossy(&err)
            );
        }
    };
    match wait_journal_lines_for(
        proxy,
        IDENT_REMOTE,
        t0,
        t0 + 30.0,
        s(15.0),
        "remote: Started bash -c 'sleep 300'",
    ) {
        Some(_) => {}
        None => {
            let (rc, _out, err) =
                harvest(&mut m, Duration::from_secs(15)).expect("M3: harvest regressed to a hang");
            panic!(
                "M3 proxy-kill-137: the remote never confirmed within 15 s \
                 (the journal is unreadable, or the confirmation never left; lane={} rc={rc} err={})",
                lane.display(),
                String::from_utf8_lossy(&err)
            );
        }
    }
    kill_pid(proxy, libc::SIGKILL); // who crashed: the proxy itself
    let t0 = Instant::now();
    let (rc, _out, err) = harvest(&mut m, s(10.0)).expect("M3: the master did not return in 10 s");
    let dt = t0.elapsed();
    assert!(
        rc == 137 && dt < s(2.0),
        "M3 proxy-kill-137: lane={} rc={rc} dt={dt:?} err={}",
        lane.display(),
        String::from_utf8_lossy(&err)
    );
    // orphan per spec 9.2; tidy the local test artifact, scoped to
    // this run's lane (a concurrent run's own level-3 sleep is the
    // evidence its chain wait is watching for)
    let _ = scavenge_cmdline(b"sleep\0300\0", lane.as_os_str().as_bytes(), libc::SIGTERM);
}

/// M4: refused domain -> 126 (the proxy's permission-denied status,
/// carried through)
#[test]
fn m4_refused_domain_126() {
    let lane = lane();
    let (rc, _out, err, _t0, _t1) = run_master(
        None,
        Some(&lane),
        &[],
        "refusenode",
        &["true"],
        &[],
        s(30.0),
    );
    assert_eq!(
        rc,
        126,
        "M4 refused-domain-126: err={:?}",
        String::from_utf8_lossy(&err)
    );
    // the master's own spawn failure settles 127 with its "cannot
    // launch" line; the proxy's own refusal is the 126 carried
    // through (the exit-code spec, section 3)
    assert!(
        !err.windows(13).any(|w| w == b"cannot launch"),
        "M4 refused-domain-126: the 126 is a spawn failure, not the \
         proxy's refusal: lane={} err={}",
        lane.display(),
        String::from_utf8_lossy(&err)
    );
}

/// M5: SIGINT to the master is a LOCAL event (the signal removal,
/// §4.3.6, ssh -T semantics): the master dies by its own default
/// disposition — shell status 128+2 = 130 — and the channel dies;
/// the remote child is orphaned, never killed, and no frame carries
/// the signal (the trap would write GOTIT to stream 1 if the remote
/// had delivered it)
#[test]
fn m5_sigint_local() {
    // hermetic premise: the master's default SIGINT disposition is a
    // property of the process tree, not of the master — SIG_IGN
    // survives exec, so a backgrounded launch (POSIX async lists
    // ignore SIGINT/SIGQUIT) would reach it as an ignored signal:
    // the kill discards it (SigPnd never shows it) and the deadline
    // fires.  Reset the disposition in this process, the master's
    // parent; the kernel allows resetting entry-ignored signals,
    // only a non-interactive shell refuses
    unsafe {
        let mut act: libc::sigaction = std::mem::zeroed();
        act.sa_sigaction = libc::SIG_DFL;
        libc::sigaction(libc::SIGINT, &act, std::ptr::null_mut());
    }
    let trap_cmd = "trap \"echo GOTIT >&2\" INT; while :; do sleep 0.1; done";
    let lane = lane();
    let mut m = start_master(
        Some(&lane),
        &[binary().to_string()],
        &[],
        "fakevm",
        &["bash", "-c", trap_cmd],
        &[],
        None,
        true, // keep_stdin_open
    );
    // remote alive => confirmation relayed, trap installed
    let _proxy = match wait_proxy_chain(m.pid(), 2, s(10.0)) {
        Some(p) => p,
        None => {
            let (rc, _out, err) =
                harvest(&mut m, Duration::from_secs(15)).expect("M5: harvest regressed to a hang");
            panic!(
                "M5 sigint-local: remote chain not up within 10 s (lane={} rc={rc} err={})",
                lane.display(),
                String::from_utf8_lossy(&err)
            );
        }
    };
    kill_pid(m.pid(), libc::SIGINT); // local event: default disposition
    std::thread::sleep(s(0.5)); // drain time, in case a relay regression sneaks a frame in
    let t0 = Instant::now();
    let (rc, _out, err) = harvest(&mut m, s(10.0)).expect("M5: the master did not return in 10 s");
    let dt = t0.elapsed();
    assert_eq!(
        rc,
        130,
        "M5 sigint-local: the shell status must be 128+2 = 130, got {rc} \
         lane={} err={}",
        lane.display(),
        String::from_utf8_lossy(&err)
    );
    assert!(
        dt < s(2.0),
        "M5 sigint-local: the master must die promptly, dt={dt:?}"
    );
    assert!(
        !err.windows(5).any(|w| w == b"GOTIT"),
        "M5 sigint-local: the remote child must never see the signal, err={:?}",
        &err[..err.len().min(40)]
    );
    // the orphaned trap `bash` the channel-death left behind (spec 9.2);
    // tidy the local test artifact
    let trap_cmdline = format!("bash\0-c\0{trap_cmd}\0");
    let _ = scavenge_cmdline(trap_cmdline.as_bytes(), lane.as_os_str().as_bytes(), libc::SIGTERM);
}

/// M6: slow-sink fidelity (the F2 regression test).  The master's local
/// sinks are `O_NONBLOCK` for the session, so a caller that drains the
/// master's stdout slowly (4 KiB per 20 ms tick) keeps the sink pipe
/// full: the overflow waits in the sink's pending buffer and leaves on
/// the sink's POLLOUT wake, and the channel leaves the read side while the
/// buffer is full (bounded, never unbounded).  Every one of the
/// child's 200000 bytes must still arrive — in order, byte-exact —
/// with the clean status.
#[test]
fn m6_slow_sink_fidelity() {
    let lane = lane();
    let mut m = start_master(
        Some(&lane),
        &[binary().to_string()],
        &[],
        "fakevm",
        &["bash", "-c", "head -c 200000 /dev/zero | tr '\\0' a"],
        &[],
        None,
        true, // keep_stdin: the session ends on the child's exit
    );
    let out_pipe = m.child.stdout.take().expect("stdout pipe");
    let err_pipe = m.child.stderr.take().expect("stderr pipe");
    let do_ = drain_thread(out_pipe, s(0.02)); // paced: hold the sink pipe full
    let de = drain_thread(err_pipe, Duration::ZERO);
    match wait_master(&mut m, s(30.0)) {
        Ok(rc) => {
            let out = do_.join().unwrap_or_default();
            let err = de.join().unwrap_or_default();
            assert_eq!(
                rc,
                0,
                "M6 slow-sink: the child's 0 must survive the slow drain, \
                 lane={} err={}",
                lane.display(),
                String::from_utf8_lossy(&err)
            );
            assert_eq!(
                out.len(),
                200000,
                "M6 slow-sink: all 200000 bytes must arrive (got {}), lane={}",
                out.len(),
                lane.display()
            );
            assert!(
                out.iter().all(|&b| b == b'a'),
                "M6 slow-sink: the bytes must be the child's 'a' stream, \
                 lane={}",
                lane.display()
            );
            assert!(
                err.is_empty(),
                "M6 slow-sink: stream 1 must be empty, err={:?}",
                &err[..err.len().min(40)]
            );
        }
        Err(e) => {
            let _ = do_.join();
            let _ = de.join();
            panic!("M6 slow-sink: {e} (lane={})", lane.display());
        }
    }
}

/// M6b: reader death mid-stream (the F2 demotion + sink close report).
/// The caller's stdout reader dies after ~5 KiB (the read end is
/// dropped), so the master's sink-0 flush EPIPEs — P15 demotes the
/// sink and owes the close report (code 27, master to remote).  The
/// remote closes the child's stdout read end; the child's writer
/// EPIPEs at its next write (SIGPIPE — local pipe semantics) and the
/// session settles on the shell status 128+13 = 141 — promptly, no
/// hang on the dead sink, and no relay past the reader's death.
/// The child's stream (4 MiB) far exceeds the relay chain's pipe
/// buffers in sum (three 64 KiB pipes), so the child's writer is
/// still alive and blocked mid-write when the reader dies — the
/// close report finds a live writer to EPIPE.  A stream small
/// enough to land in those buffers would let the child exit 0
/// first, and the session would settle on that status instead of
/// 141.
#[test]
fn m6b_reader_death_demotion() {
    use std::io::Read;
    let lane = lane();
    let mut m = start_master(
        Some(&lane),
        &[binary().to_string()],
        &[],
        "fakevm",
        &["bash", "-c", "head -c 4000000 /dev/zero | tr '\\0' a"],
        &[],
        None,
        true, // keep_stdin: the session ends on the child's exit
    );
    let mut out_pipe = m.child.stdout.take().expect("stdout pipe");
    let err_pipe = m.child.stderr.take().expect("stderr pipe");
    let de = drain_thread(err_pipe, Duration::ZERO);
    // let ~5 KiB flow, then drop the read end (the reader died)
    let mut got = 0usize;
    let mut buf = [0u8; 5120];
    loop {
        match out_pipe.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                got += n;
                if got >= 5000 {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let t0 = Instant::now();
    drop(out_pipe); // close the read end: the master's sink-0 flush EPIPEs (P15)
    match wait_master(&mut m, s(30.0)) {
        Ok(rc) => {
            let dt = t0.elapsed();
            let err = de.join().unwrap_or_default();
            assert_eq!(
                rc,
                141,
                "M6b reader-death: the child's writer must EPIPE (SIGPIPE, \
                 128+13 = 141) once the master's sink is dead, got {rc}, lane={}",
                lane.display()
            );
            assert!(
                dt < s(2.0),
                "M6b reader-death: the session must end promptly after the \
                 reader dies, not relay until who knows when, dt={dt:?}, lane={}",
                lane.display()
            );
            assert!(
                err.is_empty(),
                "M6b reader-death: stream 1 must be empty, err={:?}",
                &err[..err.len().min(40)]
            );
        }
        Err(e) => {
            let _ = de.join();
            panic!("M6b reader-death: {e} (lane={})", lane.display());
        }
    }
}

/// M7: 16 MiB bidirectional echo (the large-scale check for the
/// bidirectional pipe-pair lock, section 4.3.7).  The remote child is
/// `cat`: every byte the caller feeds the master's keyboard rides a
/// `StdinData` frame down to cat's stdin, and every byte cat echoes
/// rides a stream-0 frame back up to the caller's stdout — both lanes
/// full at the same time (the bidirectional-fill state the pipe-pair
/// lock exists for).  The drain is paced — one full-pipe read per
/// 20 ms tick — so the master's stdout sink pipe stays full: the sink's
/// pending buffer stays live, the channel demux is held off while it is
/// full, and the in-flight advance on the proxy-stdin pipe must be the
/// non-blocking short write (a blocking advance there is the deadlock
/// the lock removes).  All 16 MiB must arrive byte-exact on stream 0
/// with the clean status, stream 1 empty.
///
/// Caveat: the local fake-proxy lane has no relay hop (the remote execs
/// straight onto the master's two pipes), so this checks the kbd/echo
/// path and the pipe-pair lock, not the real proxy's op-serialization.
#[test]
fn m7_bidirectional_echo_16mib() {
    use std::io::{Read, Write};
    const MB: usize = 1024 * 1024;
    const N: usize = 16 * MB;
    // a non-trivial deterministic pattern (not zeros, not a constant):
    // a 256-byte LCG cycle repeated, so a dropped, duplicated, or
    // reordered block is visible
    let mut table = [0u8; 256];
    let mut x: u32 = 0x1234_5678;
    for b in table.iter_mut() {
        x = x.wrapping_mul(1103515245).wrapping_add(12345);
        *b = (x >> 24) as u8;
    }
    let input: Vec<u8> = (0..N).map(|i| table[i & 0xff]).collect();
    let lane = lane();
    // keep the keyboard open and feed it from a writer thread once the
    // drain is running: a synchronous `start_master` write of 16 MiB
    // would block on the echo path, which is not being drained yet
    let mut m = start_master(
        Some(&lane),
        &[binary().to_string()],
        &[],
        "fakevm",
        &["cat"],
        &[],
        None,
        true, // keep_stdin: the caller feeds it and closes it
    );
    let out_pipe = m.child.stdout.take().expect("stdout pipe");
    let err_pipe = m.child.stderr.take().expect("stderr pipe");
    let stdin = m.stdin.take().expect("the keyboard was closed");
    // paced drain: one full-pipe read per tick keeps the master's stdout
    // sink pipe full (the pending buffer stays live) at ~3.2 MiB/s, so
    // the 16 MiB flight stays inside the deadline
    let do_ = std::thread::spawn(move || {
        let mut p = out_pipe;
        let mut v = Vec::new();
        let mut buf = [0u8; 65536];
        loop {
            match p.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    v.extend_from_slice(&buf[..n]);
                    std::thread::sleep(s(0.02));
                }
                Err(_) => break,
            }
        }
        v
    });
    let de = drain_thread(err_pipe, Duration::ZERO);
    let writer = std::thread::spawn(move || {
        let mut w = stdin;
        w.write_all(&input).expect("M7: stdin write");
        w.flush().expect("M7: stdin flush");
        // dropping `w` here is the Ctrl-D: the keyboard lane goes away
    });
    match wait_master(&mut m, s(30.0)) {
        Ok(rc) => {
            let _ = writer.join();
            let out = do_.join().unwrap_or_default();
            let err = de.join().unwrap_or_default();
            assert_eq!(
                rc,
                0,
                "M7 16 MiB echo: cat's 0 must survive the bidirectional flight, lane={} err={}",
                lane.display(),
                String::from_utf8_lossy(&err)
            );
            assert_eq!(
                out.len(),
                N,
                "M7 16 MiB echo: all 16 MiB must arrive (got {}), lane={}",
                out.len(),
                lane.display()
            );
            assert!(
                out.iter().enumerate().all(|(i, &b)| b == table[i & 0xff]),
                "M7 16 MiB echo: the echo must be byte-exact, lane={}",
                lane.display()
            );
            assert!(
                err.is_empty(),
                "M7 16 MiB echo: stream 1 must be empty, err={:?}",
                &err[..err.len().min(40)]
            );
        }
        Err(e) => {
            let _ = writer.join();
            let _ = do_.join();
            let _ = de.join();
            panic!("M7 16 MiB echo: {e} (lane={})", lane.display());
        }
    }
}

/// M8: the child-stdin-close report up the chain (wire spec section
/// 3.5.2, code 26 remote to master).  The child closes its own stdin
/// while alive (`exec 0<&-`); the remote reports it; the master must
/// close its own stdin (fd 0) and stop framing — after that, a write
/// to the master's keyboard pipe EPIPEs (the Rust runtime ignores
/// SIGPIPE, so `write_all` is a `BrokenPipe` error), and a keystroke
/// after the close never reaches the child.  The session runs on to
/// the child's own exit (rc 0).
#[test]
fn m8_child_closes_its_stdin() {
    use std::io::{Read, Write};
    use std::os::unix::io::AsRawFd;
    let lane = lane();
    let mut m = start_master(
        Some(&lane),
        &[binary().to_string()],
        &[],
        "fakevm",
        &[
            "bash",
            "-c",
            "read -r x; echo \"got:$x\"; exec 0<&-; sleep 0.5; echo after",
        ],
        &[],
        Some(b"hello\n".as_slice()),
        true, // keep_stdin: the case closes nothing — the master must
              // close its own fd 0 on the report
    );
    let mut out_pipe = m.child.stdout.take().expect("stdout pipe");
    let err_pipe = m.child.stderr.take().expect("stderr pipe");
    let de = drain_thread(err_pipe, Duration::ZERO);
    // read until the child's post-close line: by then the master has
    // seen the report and closed its own stdin (the report is owed at
    // the child's `exec 0<&-`, half a second before this line)
    let mut out = Vec::new();
    let end = Instant::now() + s(30.0);
    let mut buf = [0u8; 4096];
    loop {
        let mut pfd = [libc::pollfd {
            fd: out_pipe.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        }];
        let r = unsafe { libc::poll(pfd.as_mut_ptr(), 1, 100) };
        assert!(r >= 0, "M8: poll fault: {}", std::io::Error::last_os_error());
        if r > 0 {
            match out_pipe.read(&mut buf) {
                Ok(0) | Err(_) => break, // the sink ended / the master died
                Ok(n) => {
                    out.extend_from_slice(&buf[..n]);
                    if out.windows(6).any(|w| w == b"after\n") {
                        break;
                    }
                }
            }
        }
        if Instant::now() >= end {
            panic!(
                "M8: the child's post-close line never arrived \
                 (lane={} out={:?})",
                lane.display(),
                String::from_utf8_lossy(&out[..out.len().min(128)])
            );
        }
    }
    // the master's fd 0 is closed now: a further write to the
    // keyboard EPIPEs — the master must have closed it on the report
    match m.stdin.as_mut().expect("the keyboard was closed").write_all(b"second\n") {
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
        other => panic!(
            "M8: the master must have closed its stdin on the report, \
             got {other:?} (lane={})",
            lane.display()
        ),
    }
    // drain the rest and settle on the child's status
    let mut rest = [0u8; 4096];
    loop {
        match out_pipe.read(&mut rest) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&rest[..n]),
            Err(_) => break,
        }
    }
    let status = m.child.wait().expect("reap master");
    let err = de.join().unwrap_or_default();
    let rc = status_code(&status);
    assert_eq!(
        rc,
        0,
        "M8: the child's own exit must settle the session (lane={} err={})",
        lane.display(),
        String::from_utf8_lossy(&err)
    );
    assert!(
        out.windows(10).any(|w| w == b"got:hello\n"),
        "M8: the pre-close line must be relayed (out={:?})",
        String::from_utf8_lossy(&out[..out.len().min(128)])
    );
    assert!(
        !out.windows(7).any(|w| w == b"second\n"),
        "M8: a keystroke after the child's stdin close must never reach the \
         child (out={:?})",
        String::from_utf8_lossy(&out[..out.len().min(128)])
    );
}
