//! master_suite.rs — the local master-side suite (M1..M5).  The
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
    wait_journal_lines_for, wait_proxy_chain, IDENT_REMOTE,
};

fn lane() -> std::path::PathBuf {
    fake_lane()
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
