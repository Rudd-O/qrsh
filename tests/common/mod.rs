//! Shared driver and observation helpers for the Rust test suites
//! under tests/ (spec sections 5.5/5.3).
//!
//! Same wire codec as the crate itself (wire spec section 3.3/3.4/3.5), the
//! same per-case margins, and the same observation
//! conventions: raw /proc scans, the private syslog tap (dgram
//! capture off `QRSH_LOG_SOCK`), the
//! ephemeral-tree filesystem snapshot.  The remote-role harness
//! speaks the wire spec section 3.3 handshake on its own pipes and rides the
//! action schedule over the channel in one poll-bounded loop; the
//! master-side harness runs the fake-proxy lane (tests/fake_proxy.rs)
//! and waits on process chains.
//!
//! Driver I/O mirrors the crate's own single-threaded shape: one
//! poll(2) per wake on the channel path, no time-bound tricks beyond
//! the case watchdogs, no thread-per-socket machinery on the channel
//! path (the two small drainers below keep the master's own output
//! pipes flowing while the case thread judges the chain; the tap's
//! receiver thread is observation-side, section 5.5).
//!
//! `dead_code` is allowed for the whole module: the six suites each
//! compile this toolbox and each drives only its own slice of it, so
//! "never used" in one suite is the shape of the module, not a smell.

#![allow(dead_code)]

use std::fs;
use std::io::Read;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::io::AsRawFd;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const IDENT_REMOTE: &str = "qrsh.remote";
pub const SIZE_BUDGET: u64 = 1_572_864; // spec section 5.4: 1.5 MiB
/// The per-case hard ceiling of the driver: it only guards the
/// driver itself against a regress-to-hang implementation, so it
/// never has to beat a real session.
pub const CASE_TIMEOUT: Duration = Duration::from_secs(30);

static LANE_SEQ: AtomicU32 = AtomicU32::new(0);
static LANE_NONCE: std::sync::OnceLock<u32> = std::sync::OnceLock::new();

/// The artifact cargo built for THIS invocation (the same profile the
/// `make client` recipe installs): every driver points at it, so a
/// `cargo test` needs no build step first.
pub fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_qrsh")
}

pub fn binary_dir() -> PathBuf {
    Path::new(binary())
        .parent()
        .map(Path::to_path_buf)
        .expect("binary parent")
}

pub fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Wall seconds since the UNIX epoch (the wall-time window clock:
/// the in-VM journal windows and the snapshot windows).
pub fn now_wall() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as f64 + d.subsec_micros() as f64 / 1e6)
        .unwrap_or(0.0)
}

/// The probes' float-second margins, as a Duration.
pub fn s(x: f64) -> Duration {
    Duration::from_secs_f64(x)
}

// ------------------------------------------------------------------
// the fake-proxy lane (the local stand-in for the real proxy)
// ------------------------------------------------------------------

pub fn fake_proxy_bin() -> &'static str {
    env!("CARGO_BIN_EXE_fake-qrsh-proxy")
}

/// The lane identity's random half: pids wrap and get reused on a
/// loaded box, so a bare pid is not a stable identity — a reused pid
/// re-lands on a dead run's stale lane.  One 32-bit kernel random
/// per process; every lane of this process shares it.
fn lane_nonce() -> u32 {
    *LANE_NONCE.get_or_init(|| {
        let mut b = [0u8; 4];
        match fs::File::open("/dev/urandom")
            .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut b).map(|_| b))
        {
            Ok(b) => u32::from_ne_bytes(b),
            Err(_) => 0x0100_0001,
        }
    })
}

/// The calling thread's OS id, the ledger's per-row identity.
fn thread_id() -> u32 {
    // /proc/self/stat's first field is the TGID on this box, not the
    // thread's own id — gettid() is the source of truth
    unsafe { libc::gettid() as u32 }
}

/// The run key: the pid+nonce string every artifact of this test
/// run is named by — the lane dirs and the ledger file — so the
/// ledger and its lanes can never name different runs.
fn run_key() -> String {
    format!("{}-{}", std::process::id(), lane_nonce())
}

/// The lane-copy ledger: one append per staging, before and after
/// the copy, to the run's own file — `fakelanes-<run key>.log` in
/// target/, keyed like the run's lane dirs, never a shared append
/// across runs.  A lane file exec'd with `Text file busy` (ETXTBSY)
/// means some process held it open for writing at the exec; this
/// staging copy is the only writer, so the ledger's per-copy
/// start/end rows are the evidence of — or against — a concurrent
/// same-path copy (the ETXTBSY root-cause hunt, Nov 2026).
fn lane_ledger(tag: &str, lane: &Path) {
    let path = repo_root()
        .join("target")
        .join(format!("fakelanes-{}.log", run_key()));
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(path) {
        use std::io::Write;
        // format first, one write_all per line: this toolchain's
        // write_fmt is not atomic on an append fd, so the full line
        // must go out in a single write
        let line = format!(
            "{tag} {:.6} {} {} {}\n",
            now_wall(),
            std::process::id(),
            thread_id(),
            lane.display()
        );
        let _ = f.write_all(line.as_bytes());
    }
}

/// One private lane per call: a directory under target/ (deliberately
/// OUT of the ephemeral trees the section 5.5 snapshot diff scans --
/// /tmp, /var/tmp, /run/user/$EUID; the lanes are test machinery, not
/// session residue) carrying the fake proxy installed as
/// `qrexec-client-vm`, the name the master resolves through PATH.
/// Lanes are keyed by process id + a per-process nonce, so suites
/// and cases running in parallel do not share one, and a reused pid
/// never re-lands on a dead run's stale lane.
pub fn fake_lane() -> PathBuf {
    let n = LANE_SEQ.fetch_add(1, Ordering::Relaxed);
    let lane = repo_root()
        .join("target")
        .join(format!("fakelanes-{}-{n}", run_key()));
    lane_ledger("copy-start", &lane);
    fs::create_dir_all(&lane).expect("create the fake lane");
    fs::copy(fake_proxy_bin(), lane.join("qrexec-client-vm")).expect("stage the fake proxy");
    lane_ledger("copy-done", &lane);
    lane
}

/// Environment for a session that must reach the fake proxy: the
/// lane first on PATH, plus any
/// opt-in hooks (BSH_FAKE_CAPTURE / BSH_FAKE_TAMPER).  `lane = None`
/// runs against the inherited environment (the Qubes matrix).
pub fn env_for(lane: Option<&Path>, extra: &[(&str, &str)]) -> Vec<(String, String)> {
    let mut v = Vec::new();
    if let Some(lane) = lane {
        let old = std::env::var("PATH").unwrap_or_default();
        v.push(("PATH".to_string(), format!("{}:{}", lane.display(), old)));
    }
    for (k, value) in extra {
        v.push((k.to_string(), value.to_string()));
    }
    // the default tap unless the caller named one (the audit override)
    if let Some(pair) = default_tap_env(extra) {
        v.push(pair);
    }
    v
}

// ------------------------------------------------------------------
// master-side plumbing (M1..M5, L1..L3, and the Qubes matrix)
// ------------------------------------------------------------------

/// Spawn the master and return it mid-session.  `base` is the binary
/// argv (normally the one fixed artifact), `flags` the
/// master's own switches, then `<vm>` and the remote command (the
/// section 1.2 direct-exec form: no flag bounces the command to
/// another carrier; the command rides the channel, not the argv).
pub struct Master {
    pub child: Child,
    pub stdin: Option<std::process::ChildStdin>,
}

pub fn start_master(
    lane: Option<&Path>,
    base: &[String],
    flags: &[&str],
    vm: &str,
    cmd: &[&str],
    extra: &[(&str, &str)],
    stdin_data: Option<&[u8]>,
    keep_stdin: bool,
) -> Master {
    let argv: Vec<&str> = base
        .iter()
        .map(|s| s.as_str())
        .chain(flags.iter().copied())
        .chain(std::iter::once(vm))
        .chain(cmd.iter().copied())
        .collect();
    let mut child = Command::new(&base[0])
        .args(&argv[1..])
        .envs(env_for(lane, extra))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn master");
    let mut stdin = child.stdin.take();
    if let (Some(data), Some(w)) = (stdin_data, stdin.as_mut()) {
        use std::io::Write;
        w.write_all(data).expect("stdin write");
        w.flush().expect("stdin flush");
    }
    if !keep_stdin {
        stdin = None; // Ctrl-D semantics: the lane goes away
    }
    Master { child, stdin }
}

impl Master {
    /// The master's own pid (the /proc observations key off it).
    pub fn pid(&self) -> u32 {
        self.child.id()
    }
}

/// One full master session: devnull stdin, both output pipes drained
/// concurrently, collect until exit or deadline.  Returns
/// `(rc, out, err, t0, t1)` with t0/t1 WALL seconds bracketing the
/// flight (the section 5.5 window clocks).
pub fn run_master(
    bin: Option<&[String]>,
    lane: Option<&Path>,
    flags: &[&str],
    vm: &str,
    cmd: &[&str],
    extra: &[(&str, &str)],
    deadline: Duration,
) -> (i32, Vec<u8>, Vec<u8>, f64, f64) {
    let t0 = now_wall();
    let base: Vec<String> = bin
        .map(|b| b.to_vec())
        .unwrap_or_else(|| vec![binary().to_string()]);
    let argv: Vec<&str> = base
        .iter()
        .map(|s| s.as_str())
        .chain(flags.iter().copied())
        .chain(std::iter::once(vm))
        .chain(cmd.iter().copied())
        .collect();
    let mut child = Command::new(&base[0])
        .args(&argv[1..])
        .envs(env_for(lane, extra))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the master");
    let out_pipe = child.stdout.take().expect("stdout pipe");
    let err_pipe = child.stderr.take().expect("stderr pipe");
    let do_ = drain_into(out_pipe);
    let de = drain_into(err_pipe);
    if !wait_exited(&mut child, deadline) {
        let out = do_.join().ok().unwrap_or_default();
        let err = de.join().ok().unwrap_or_default();
        return (-1, out, err, t0, now_wall());
    }
    let status = child.wait().expect("reap the master");
    let out = do_.join().ok().unwrap_or_default();
    let err = de.join().ok().unwrap_or_default();
    (status_code(&status), out, err, t0, now_wall())
}

/// One read-to-end over a pipe off the case thread (the master-side
/// drainers keep the session's own output flowing while the chain is
/// judged).  Pub for the matrix's m7 drive, which drains the sink the
/// case does not kill.
pub fn drain_into<P: Read + Send + 'static>(pipe: P) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut v = Vec::new();
        let mut pipe = pipe;
        let _ = pipe.read_to_end(&mut v);
        v
    })
}

/// Collect the master's stdout/stderr until it exits (or the
/// deadline, in which case the session is torn down and Err).
pub fn harvest(m: &mut Master, deadline: Duration) -> Result<(i32, Vec<u8>, Vec<u8>), String> {
    let out_pipe = m.child.stdout.take().expect("stdout pipe");
    let err_pipe = m.child.stderr.take().expect("stderr pipe");
    let dt = drain_into(out_pipe);
    let de = drain_into(err_pipe);
    if !wait_exited(&mut m.child, deadline) {
        let _ = m.child.kill();
        let _ = m.child.wait();
        let _ = dt.join();
        let _ = de.join();
        return Err(format!(
            "harvest deadline {:?}: the master did not return",
            deadline
        ));
    }
    let status = m.child.wait().expect("reap master");
    let out = dt.join().ok().unwrap_or_default();
    let err = de.join().ok().unwrap_or_default();
    Ok((status_code(&status), out, err))
}

/// Poll-reap a child within the deadline (true on natural exit,
/// false after a SIGKILL at the deadline).  Pub for the matrix's m7
/// drive, which waits on the master itself (the sinks are taken out
/// of the `Child` handle first).
pub fn wait_exited(child: &mut Child, deadline: Duration) -> bool {
    let end = Instant::now() + deadline;
    loop {
        if child
            .try_wait()
            .ok()
            .flatten()
            .map(|_| true)
            .unwrap_or(false)
        {
            return true;
        }
        if Instant::now() >= end {
            let _ = child.kill();
            return false;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

pub fn status_code(s: &ExitStatus) -> i32 {
    s.code()
        .unwrap_or_else(|| s.signal().map(|sig| 128 + sig).unwrap_or(1))
}

/// Block until the master has consumed its confirmation phase or
/// died: not directly observable, so poll for the exit (the
/// immediate-death class) and give a generous margin otherwise (the
/// far side is programmed and up).
pub fn wait_for_confirmation_done(m: &mut Master, deadline: Duration) -> Option<i32> {
    let t0 = Instant::now();
    loop {
        if let Some(s) = m.child.try_wait().ok().flatten() {
            return Some(status_code(&s));
        }
        if t0.elapsed() > Duration::from_secs_f64(2.0) {
            return None; // the far side is programmed and up
        }
        thread::sleep(Duration::from_millis(100));
        if t0.elapsed() >= deadline {
            return None;
        }
    }
}

/// Send bytes then give the chain time to deliver them.
pub fn keystroke(m: &mut Master, data: &[u8], margin: Duration) {
    use std::io::Write;
    let w = m.stdin.as_mut().expect("keystroke: stdin was closed");
    w.write_all(data).expect("keystroke write");
    w.flush().expect("keystroke flush");
    thread::sleep(margin);
}

// ------------------------------------------------------------------
// /proc observation (scan /proc, read stat/cmdline/exe raw)
// ------------------------------------------------------------------

pub fn find_child_of(pid: u32) -> Option<u32> {
    let entry = fs::read_dir("/proc").ok()?;
    for d in entry.flatten() {
        let s = d.file_name().to_string_lossy().into_owned();
        if !s.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let stat = match fs::read_to_string(format!("/proc/{s}/stat")) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let Some(close) = stat.rfind(')') else {
            continue;
        };
        let fields = stat[close + 1..].split_whitespace().collect::<Vec<_>>();
        if fields.len() > 1 && fields[1].parse::<u32>().ok() == Some(pid) {
            return s.parse().ok();
        }
    }
    None
}

pub fn cmdline_of(pid: u32) -> Option<Vec<u8>> {
    fs::read(format!("/proc/{pid}/cmdline")).ok()
}

pub fn comm_of(pid: u32) -> Option<Vec<u8>> {
    fs::read(format!("/proc/{pid}/comm")).ok()
}

pub fn readlink_exe(pid: u32) -> Option<String> {
    fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
}

pub fn proc_alive(pid: u32) -> bool {
    Path::new(format!("/proc/{pid}").as_str()).exists()
}

pub fn kill_pid(pid: u32, sig: i32) {
    let _ = unsafe { libc::kill(pid as i32, sig) };
}

/// Signal every member of the process group led by `pgid`
/// (killpg(2)).  A group the test's own session child led with
/// setsid is closed to outsiders (setpgid(2) can only move a
/// process into its own or its parent's group), so such a group
/// contains only the test's artifacts -- and, unlike a bare process
/// signal, it also stops the loop's in-flight children.
pub fn kill_pg(pgid: u32, sig: i32) {
    let _ = unsafe { libc::killpg(pgid as i32, sig) };
}

/// Belt-and-brace sweep: stop the remnants a session left behind,
/// under their EXACT cmdline, scoped to THIS run — the match must
/// carry this run's lane in its environment (PATH — inherited from
/// the master through the helper to every session process), so an
/// identical flight in flight in a concurrent run is never signalled
/// (its level-2 process is exactly what that run's chain wait is
/// watching for).  Every exact match in this run's lane is signalled.
pub fn scavenge_cmdline(cmdline: &[u8], env_mark: &[u8], sig: i32) -> Vec<u32> {
    let entry = match fs::read_dir("/proc") {
        Ok(e) => e,
        _ => return Vec::new(),
    };
    let self_pid = std::process::id();
    let mut hit = Vec::new();
    for d in entry.flatten() {
        let s = d.file_name().to_string_lossy().into_owned();
        if !s.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let pid = match s.parse() {
            Ok(p) => p,
            Err(_) => continue,
        };
        if pid == self_pid || cmdline_of(pid).as_deref() != Some(cmdline) {
            continue;
        }
        let mine = fs::read(format!("/proc/{pid}/environ"))
            .map(|env| env.windows(env_mark.len()).any(|w| w == env_mark))
            .unwrap_or(false);
        if mine {
            kill_pid(pid, sig);
            hit.push(pid);
        }
    }
    hit
}

/// Wait for the master's child to be the fileless remote role
/// (`qrsh -s`): the helper finished mktemp/head/wc and exec'd the
/// artifact over the proxy's stdio.  Returns `(pid, exe-link)` or
/// None on timeout.
pub fn wait_remote_ready(
    master_pid: u32,
    want_cmdline: &[u8],
    deadline: Duration,
) -> Option<(u32, Option<String>)> {
    let end = Instant::now() + deadline;
    while Instant::now() < end {
        if let Some(c) = find_child_of(master_pid) {
            if cmdline_of(c).as_deref() == Some(want_cmdline) {
                return Some((c, readlink_exe(c)));
            }
        }
        thread::sleep(Duration::from_millis(20));
    }
    None
}

/// Wait until the master's descendant chain is `levels` deep — the
/// depth proves the fork, not the confirmation (the remote sends its
/// spawn report after fork + settle) — then a short grace; returns
/// the level-1 pid (the proxy) or None.
pub fn wait_proxy_chain(master_pid: u32, levels: usize, deadline: Duration) -> Option<u32> {
    let end = Instant::now() + deadline;
    while Instant::now() < end {
        let mut deeper = find_child_of(master_pid);
        for _ in 0..levels.saturating_sub(1) {
            match deeper {
                Some(d) => deeper = find_child_of(d),
                None => break,
            }
        }
        if deeper.is_some() {
            thread::sleep(Duration::from_millis(100));
            return find_child_of(master_pid);
        }
        thread::sleep(Duration::from_millis(50));
    }
    None
}

// ------------------------------------------------------------------
// section 5.5: the wall-time stamps + the private syslog tap
// ------------------------------------------------------------------

/// The local wall date of a unix timestamp (host zone, whole
/// seconds) — the in-VM journal window's time-argument format (the
/// Qubes matrix's `vm_journal`; the local suites read their tap).
pub fn wall_stamp(t: f64) -> String {
    let secs = t as i64;
    Command::new("date")
        .args(["-d", &format!("@{secs}"), "+%Y-%m-%d %H:%M:%S"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

/// The private syslog tap of the local suites (section 5.5).  A tap
/// binds one `AF_UNIX` dgram socket at a unique path under the temp
/// dir and hands the path to the binary through `QRSH_LOG_SOCK` (the
/// exclusive override of `procx::syslog_dgram`): every dgram the
/// master and the remote emit lands here instead of `/dev/log`, so a
/// run's syslog lines stay private to the run and never reach the
/// machine journal.
///
/// A receiver thread owns the socket: it parks in `poll(2)` and the
/// kernel wakes it the moment a dgram lands, so the pending queue
/// stays near-empty and nothing is dropped.  This matters: on some
/// build hosts the pending capacity of an `AF_UNIX` socket was
/// observed to be as small as 11 dgrams (a systemd-nspawn build
/// jail; the cap ignored `SO_RCVBUF`/`SO_SNDBUF` sizing), and the
/// binary's send is non-blocking and drops silently on `EAGAIN`, so
/// only a continuously draining receiver makes capture complete.
/// `wait_for` reads the accumulated lines; `drain` is a synchronous
/// sweep for callers that want a strict cut.  `Drop` wakes the
/// thread, joins it, closes the socket, unlinks the path.
pub struct LogTap {
    path: PathBuf,
    fd: libc::c_int,
    wake_r: libc::c_int,
    wake_w: libc::c_int,
    lines: Arc<Mutex<Vec<String>>>,
    rx: Option<thread::JoinHandle<()>>,
}

/// The outcome of a tap wait: the ident's captured lines at the
/// deadline, and whether the marker arrived (`hit`).  The tap is
/// private to one flight, so there is no 'unreadable' class — a miss
/// is a real absence the caller judges.
pub struct TapWait {
    pub lines: Vec<String>,
    pub hit: bool,
}

impl LogTap {
    /// Bind a tap at a unique path; `tag` keeps the concurrent taps
    /// of one test binary distinct.  A bind failure is a harness
    /// fault, so it panics rather than skipping.
    pub fn new(tag: &str) -> LogTap {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "qrsh-tap-{}-{}-{}.sock",
            std::process::id(),
            tag,
            n
        ));
        let _ = fs::remove_file(&path); // a stale socket of a prior run
        let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        assert!(fd >= 0, "LogTap: socket() failed");
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        addr.sun_family = libc::AF_UNIX as u16;
        let bytes = path.to_str().expect("tap path is utf-8").as_bytes();
        assert!(bytes.len() < addr.sun_path.len(), "LogTap: path too long");
        unsafe {
            std::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                addr.sun_path.as_mut_ptr().cast::<u8>(),
                bytes.len(),
            );
        }
        let ok = unsafe {
            libc::bind(
                fd,
                std::ptr::from_ref(&addr) as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
            )
        };
        assert_eq!(ok, 0, "LogTap: bind() failed at {}", path.display());
        // The receiver thread parks on the socket in poll(2); a pipe
        // carries the drop signal (the thread exits when the pipe's
        // read end becomes readable).
        let mut wake = [0i32; 2];
        assert_eq!(
            unsafe { libc::pipe(wake.as_mut_ptr()) },
            0,
            "LogTap: pipe() failed"
        );
        let (wake_r, wake_w) = (wake[0], wake[1]);
        let lines = Arc::new(Mutex::new(Vec::new()));
        let rx_lines = Arc::clone(&lines);
        let rx = thread::spawn(move || {
            let mut fds = [
                libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: wake_r,
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            let mut buf = [0u8; 4096];
            loop {
                let n = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
                if n < 0 {
                    // EINTR only: retry; anything else ends the tap.
                    if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
                if fds[1].revents != 0 {
                    break; // the drop signal
                }
                if fds[0].revents != 0 {
                    // Move every pending dgram; stop at EAGAIN.
                    loop {
                        let n = unsafe {
                            libc::recv(
                                fd,
                                buf.as_mut_ptr().cast::<libc::c_void>(),
                                buf.len(),
                                libc::MSG_DONTWAIT,
                            )
                        };
                        if n <= 0 {
                            break;
                        }
                        let line = String::from_utf8_lossy(&buf[..n as usize]).into_owned();
                        if let Ok(mut got) = rx_lines.lock() {
                            got.push(line);
                        }
                    }
                }
            }
        });
        LogTap {
            path,
            fd,
            wake_r,
            wake_w,
            lines,
            rx: Some(rx),
        }
    }

    /// The socket path — the value `QRSH_LOG_SOCK` must carry.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The env pair that points a qrsh process at this tap.
    pub fn env_pair(&self) -> (&'static str, &str) {
        ("QRSH_LOG_SOCK", self.path.to_str().expect("tap path is utf-8"))
    }

    /// Sweep the kernel queue directly into the captured lines.  The
    /// receiver thread already does this continuously, so the sweep
    /// normally finds an empty queue; it stays as the synchronous
    /// "everything so far has landed" cut for callers that want one.
    pub fn drain(&mut self) {
        let mut buf = [0u8; 4096];
        loop {
            let n = unsafe {
                libc::recv(
                    self.fd,
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if n <= 0 {
                break;
            }
            if let Ok(mut got) = self.lines.lock() {
                got.push(String::from_utf8_lossy(&buf[..n as usize]).into_owned());
            }
        }
    }

    /// Poll until one line carries both `ident` and `marker`, or the
    /// deadline passes; returns the ident's lines and `hit`.  The wait
    /// is the point: the dgrams can land a moment after the session's
    /// master returns, so a caller must not assume a single drain has
    /// them — this polls until the marker shows (M3 and the bootstrap
    /// audit both read this way).
    pub fn wait_for(&mut self, ident: &str, marker: &str, deadline: Duration) -> TapWait {
        let end = Instant::now() + deadline;
        loop {
            let hit = {
                let lines = self.lines.lock().unwrap();
                lines.iter().any(|l| l.contains(ident) && l.contains(marker))
            };
            if hit || Instant::now() >= end {
                let lines = self
                    .lines
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|l| l.contains(ident))
                    .cloned()
                    .collect();
                return TapWait { lines, hit };
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for LogTap {
    fn drop(&mut self) {
        if let Some(h) = self.rx.take() {
            // Wake the receiver thread and join it before the fds it
            // polls on go away.
            let one = [1u8];
            unsafe {
                libc::write(self.wake_w, one.as_ptr().cast::<libc::c_void>(), 1);
            }
            let _ = h.join();
        }
        unsafe {
            libc::close(self.fd);
            libc::close(self.wake_r);
            libc::close(self.wake_w);
        }
        let _ = fs::remove_file(&self.path);
    }
}

/// The process-wide default tap: every master and remote spawn that
/// does not name its own points `QRSH_LOG_SOCK` here, so no test
/// dgram reaches `/dev/log` or the machine journal.  It is a sink the
/// local audits never read (an audit creates a private tap per
/// flight); it exists to keep the journal clean.  A static keeps the
/// socket open for the whole binary; its receiver thread keeps the
/// queue drained and the lines simply accumulate in memory.
static DEFAULT_TAP: std::sync::OnceLock<LogTap> = std::sync::OnceLock::new();

fn default_tap() -> &'static LogTap {
    DEFAULT_TAP.get_or_init(|| LogTap::new("global"))
}

/// The default tap's env pair, unless `extra` already names a tap
/// (the per-flight audit override wins).
fn default_tap_env(extra: &[(&str, &str)]) -> Option<(String, String)> {
    if extra.iter().any(|(k, _)| *k == "QRSH_LOG_SOCK") {
        None
    } else {
        Some((
            "QRSH_LOG_SOCK".to_string(),
            default_tap().path.to_string_lossy().into_owned(),
        ))
    }
}

// ------------------------------------------------------------------
// section 5.5: the filesystem snapshot (deterministic test)
// ------------------------------------------------------------------

pub fn uid() -> u32 {
    unsafe { libc::getuid() }
}



// ------------------------------------------------------------------
// the channel codec (wire spec section 3.5 frame shape, wire spec
// section 3.3 handshake)
// ------------------------------------------------------------------

/// One session frame in the unified 4-byte header form (wire spec
/// section 3.5): `code (1B) + length (3B BE) + payload`.  The harness
/// writes the master→remote direction (the remote's channel input,
/// expected set {23 `StdinData`, 26 `StdinClosed`, 27
/// `StdoutClosed`, 28 `StderrClosed`}): stream 0 → `StdinData` (23)
/// data / `StdinClosed` (26) close; the stream 1 and 2 data codes
/// (24 `StdoutData`, 25 `StderrData`) are the out-of-set probe class
/// — the child's output only ever flows remote to master, so the
/// remote's parser rejects them as a protocol error; stream 1 close
/// → `StdoutClosed` (27, the master sink-0-death report), stream 2
/// close → `StderrClosed` (28, the master sink-1-death report).
/// Close frames are exactly `[code, 0, 0, 0]`.
pub fn frame(stream: u16, active: bool, payload: &[u8]) -> Vec<u8> {
    let code: u8 = match (stream, active) {
        (0, true) => 23, // StdinData
        (1, true) => 24, // StdoutData — the out-of-set probe
        (2, true) => 25, // StderrData — the out-of-set probe
        (0, false) => 26, // StdinClosed
        (1, false) => 27, // StdoutClosed — the sink-0-death report
        (2, false) => 28, // StderrClosed — the sink-1-death report
        _ => panic!("harness frame: only streams 0..2"),
    };
    if !active {
        return vec![code, 0, 0, 0];
    }
    let l = payload.len() as u32;
    let mut b = vec![code, (l >> 16) as u8, (l >> 8) as u8, l as u8];
    b.extend_from_slice(payload);
    b
}

/// The remote's single session bound (the crate's `MAX_MUX_READ`,
/// mirrored — the harness must byte-match the wire): the max frame
/// payload.  Sized one default pipe full minus the 4-byte header
/// (`4 + SESSION_CAP` = 65536), so a framed read fits one pipe.
const SESSION_CAP: usize = 64 * 1024 - 4;

pub struct Frame {
    pub stream: u16,
    pub active: bool,
    pub payload: Vec<u8>,
}

/// One 4-byte-header frame at the front of `b`, demuxed to the
/// stream/active view of the remote's channel output (the master's
/// channel input, expected set {24 `StdoutData`, 25 `StderrData`,
/// 26 `StdinClosed`, 27 `StdoutClosed`, 28 `StderrClosed`}):
/// 24 → stream 0 active, 25 → stream 1 active, 26 → stream 2 close
/// (the child-stdin-close report, wire spec section 3.5.2 — one
/// meaning per direction; it can also stray in when the child's
/// stdin read end closes on the child's own exit, the close/death
/// race), 27 → stream 0 close, 28 → stream 1 close.  `Whole` carries
/// the frame and the bytes it consumed (4 for a close, 4 + len for
/// data); `Partial` — the frame straddles the cut (the lenient parse
/// stops there); `Violation` — a code outside the set, a close with
/// a nonzero length, or a payload over the `SESSION_CAP` bound (the
/// strict parse fails the drive).
enum OneFrame {
    Whole(Frame, usize),
    Partial,
    Violation(String),
}

fn one_frame(b: &[u8]) -> OneFrame {
    if b.len() < 4 {
        return OneFrame::Partial;
    }
    let (stream, active) = match b[0] {
        24 => (0, true), // StdoutData
        25 => (1, true), // StderrData
        26 => (2, false), // StdinClosed — the child-stdin-close report
        27 => (0, false), // StdoutClosed
        28 => (1, false), // StderrClosed
        c => {
            return OneFrame::Violation(format!(
                "code {c} is not a session frame (the remote sends 24/25/26/27/28)"
            ))
        }
    };
    let ln = ((b[1] as usize) << 16) | ((b[2] as usize) << 8) | (b[3] as usize);
    if !active {
        if ln != 0 {
            return OneFrame::Violation(format!(
                "a close frame carries a {ln}-byte length (expected 0)"
            ));
        }
        return OneFrame::Whole(
            Frame {
                stream,
                active,
                payload: Vec::new(),
            },
            4,
        );
    }
    if ln > SESSION_CAP {
        return OneFrame::Violation(format!(
            "a data frame of {ln} bytes exceeds the {SESSION_CAP}-byte bound"
        ));
    }
    if b.len() < 4 + ln {
        return OneFrame::Partial;
    }
    OneFrame::Whole(
        Frame {
            stream,
            active,
            payload: b[4..4 + ln].to_vec(),
        },
        4 + ln,
    )
}

/// The framed spawn report at the front of `raw` (wire spec section 3.3: it
/// leaves after the exec reply, before any session frame): the
/// no-payload clean report (code `21`) or the fault report (code
/// `22` + 3-byte-BE payload len + u16-BE code + msg).  Returns the
/// report code (0 for clean), the message's start offset, and the
/// frame's end offset; None when the report is absent or truncated
/// at the cut.
fn spawn_report_head(raw: &[u8]) -> Option<(u16, usize, usize)> {
    match raw.first()? {
        21 => {
            if raw.len() < 4 || raw[1..4] != [0u8; 3] {
                return None;
            }
            Some((0, 4, 4)) // clean: no message
        }
        22 => {
            if raw.len() < 4 {
                return None;
            }
            let n =
                (((raw[1] as u32) << 16) | ((raw[2] as u32) << 8) | raw[3] as u32) as usize;
            if raw.len() < 4 + n || n < 2 {
                return None;
            }
            Some((u16::from_be_bytes([raw[4], raw[5]]), 6, 4 + n))
        }
        _ => None,
    }
}

/// Strip the framed spawn report off the front of the lane (strict:
/// a complete clean or fault report, per `spawn_report_head`), then
/// demux the whole frame stream.  Any torn frame is a driver failure
/// -- the accumulator contract (wire spec section 3.5.4) makes it
/// impossible unless the implementation regressed.
pub fn split_confirmation(raw: &[u8]) -> Result<(u16, Vec<Frame>), String> {
    let (ret, _msg, end) = spawn_report_head(raw).ok_or_else(|| {
        format!(
            "no complete spawn report ({} bytes: {:?})",
            raw.len(),
            &raw[..raw.len().min(64)]
        )
    })?;
    demux_frames(&raw[end..])
        .map(|frames| (ret, frames))
        .map_err(|e| format!("frame lane after the spawn report: {e}"))
}

fn demux_frames(raw: &[u8]) -> Result<Vec<Frame>, String> {
    let mut frames = Vec::new();
    let mut body = raw;
    while !body.is_empty() {
        match one_frame(body) {
            OneFrame::Whole(f, taken) => {
                frames.push(f);
                body = &body[taken..];
            }
            OneFrame::Partial => {
                return Err(format!(
                    "truncated frame at the lane's end: {:?}",
                    &body[..body.len().min(32)]
                ))
            }
            OneFrame::Violation(why) => return Err(why),
        }
    }
    Ok(frames)
}

/// The payload probe's lenient parse (its `drive`): the spawn
/// report only if complete, the frames stopping at a partial tail
/// or a code that is not a session frame.
pub fn split_lenient(raw: &[u8]) -> (Option<(u16, Vec<u8>)>, Vec<Frame>) {
    let mut frames = Vec::new();
    let mut body = raw;
    let conf = match spawn_report_head(raw) {
        None => None,
        Some((code, msg_start, end)) => {
            let msg = raw[msg_start..end].to_vec();
            body = &raw[end..];
            Some((code, msg))
        }
    };
    while !body.is_empty() {
        match one_frame(body) {
            OneFrame::Whole(f, taken) => {
                frames.push(f);
                body = &body[taken..];
            }
            OneFrame::Partial | OneFrame::Violation(_) => {
                break; // not a whole frame at the cut
            }
        }
    }
    (conf, frames)
}

pub fn streamed(frames: &[Frame], n: u16) -> Vec<u8> {
    let mut b = Vec::new();
    for f in frames {
        if f.active && f.stream == n {
            b.extend_from_slice(&f.payload);
        }
    }
    b
}

pub fn has_close(frames: &[Frame], n: u16) -> bool {
    frames.iter().any(|f| f.stream == n && !f.active)
}

/// The NUL-joined command block (wire spec section 3.3): each argument's raw
/// bytes plus its terminating NUL.
pub fn enc(cmd: &[&str]) -> Vec<u8> {
    let mut b = Vec::new();
    for a in cmd {
        b.extend_from_slice(a.as_bytes());
        b.push(0);
    }
    b
}

// ------------------------------------------------------------------
// the remote-role channel harness (probe/payload_fidelity ports):
// speak the wire spec section 3.3 handshake on raw pipes, then ride the action
// schedule over the channel
// ------------------------------------------------------------------

pub enum Action {
    Io(u16, Vec<u8>),
    Close(u16),
    Sleep(Duration),
    /// Close the channel (the peer went away), then keep draining
    /// until the remote exits.
    Eof,
    /// Close the channel's READ end mid-stream without closing its
    /// write end: the remote's next channel write EPIPEs (P10), but
    /// its stdin never sees EOF.
    Abort,
    /// Write exact bytes to the channel, bypassing the `frame()`
    /// codec (Extended test plan §3.1): the malformation vocabulary
    /// the framed actions cannot express — a truncated header, a
    /// corrupt length, a bare code byte, a code outside 23–28, a
    /// frame split across wakes.
    Raw(Vec<u8>),
}

pub struct DriveRes {
    pub rc: i32,
    pub raw: Vec<u8>,
    /// Session time: from the handshake round-trip to the child's
    /// reaping -- the full remote lifetime.
    pub dt: f64,
    /// The exec reply (the remote's one no-payload frame after the
    /// `ExecRequest`: 20 = the command was accepted, 19 = refused);
    /// None if the channel EOF'd before it.
    pub exec_reply: Option<u8>,
    /// The remote's stderr (one line per refusal, wire spec section 3.3).
    pub err: Vec<u8>,
}

pub struct DriveOpts {
    /// The command block length in the `ExecRequest` frame header
    /// (3-byte BE), usually `enc(cmd).len()`.
    pub block_len: u32,
    /// The `ExecRequest` payload (the NUL-joined command block) — or
    /// None to write NO payload bytes: the frame carries the code
    /// and the length only (the empty-block class, and the capacity
    /// check, which fires before a payload byte would move).
    pub block: Option<Vec<u8>>,
    /// Exact bytes replacing the constructed `ExecRequest` write
    /// (Extended test plan §3.1): the exec-position malformations
    /// the fixed handshake cannot express — a wrong code byte, a
    /// header cut mid-length, a payload cut short. None builds the
    /// standard frame from `block_len`/`block`.
    pub exec_raw: Option<Vec<u8>>,
    /// Close the channel's write end after the exec write and before
    /// the reply read: the remote sees EOF mid-handshake (the
    /// premature-EOF refusal classes). Only meaningful with
    /// `exec_raw`.
    pub exec_eof: bool,
    pub actions: Vec<Action>,
    pub deadline: Duration,
    /// Replacement argv (the psn case launches under the bare `qrsh`
    /// name the helper's `exec -a` delivers); None is the fixed
    /// direct-exec form `[qrsh, -s, -d]`, no trailing tokens.
    pub argv: Option<Vec<String>>,
    /// Environment prepended sector-style (the psn case points PATH
    /// at the artifact's own directory so argv[0] resolves bare).
    pub env: Option<Vec<(String, String)>>,
    /// Capture the remote's stderr (one line per refusal, section
    /// 4.8); false is the probe's DEVNULL form.
    pub stderr_pipe: bool,
    /// Called once with the remote's pid after spawn (the psn case
    /// watches /proc/<pid> mid-session).
    pub on_spawn: Option<Box<dyn FnOnce(u32)>>,
}

/// One channel read, ONE ~10 ms tick per call (the probe's
/// `select(..., 0.01)` cadence): the call returns on data, on EOF,
/// or with TimedOut after a single quiet poll window.  The CALLER
/// owns the rhythm: every returned tick is a chance to run the
/// action schedule and the case deadline, so a silent pipe can never
/// wedge the session (EINTR is retried in place -- it is not a tick).
fn chan_read(fd: &OwnedFd, buf: &mut [u8], deadline: &Instant) -> std::io::Result<usize> {
    use std::io::ErrorKind;
    let raw = fd.as_fd().as_raw_fd();
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::Error::new(ErrorKind::TimedOut, "channel deadline"));
        }
        let ms = (left.as_millis().min(10) as i32).clamp(1, 10);
        let mut pfd = [libc::pollfd {
            fd: raw,
            events: libc::POLLIN,
            revents: 0,
        }];
        let r = unsafe { libc::poll(pfd.as_mut_ptr(), 1, ms) };
        if r == 0 {
            // one quiet tick: yield to the caller's action schedule
            // (the probe's select 0.01 cadence)
            return Err(std::io::Error::new(ErrorKind::TimedOut, "quiet tick"));
        }
        if r < 0 {
            if unsafe { *libc::__errno_location() } == libc::EINTR {
                continue;
            }
            return Err(std::io::Error::last_os_error());
        }
        let n = unsafe { libc::read(raw, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

/// Write `buf` to the channel, bounded by the case deadline.  A raw
/// `write` on a full pipe blocks until the reader drains it; with the
/// remote gone and the harness still holding the read end (the
/// `Command` keeps it open past the child), no EPIPE ends the block,
/// so each slice polls POLLOUT first and the deadline turns a wedged
/// pipe into a visible failure instead of a hang.  `peer` is the
/// remote's stdout read end: it is polled alongside, and its POLLHUP
/// (the remote exited, so the channel read end will never drain) ends
/// the write as a broken pipe instead of waiting out the deadline.
fn chan_write(
    fd: &OwnedFd,
    mut buf: &[u8],
    deadline: &Instant,
    peer: Option<&OwnedFd>,
) -> std::io::Result<()> {
    use std::io::ErrorKind;
    let raw = fd.as_fd().as_raw_fd();
    let peer_raw = match peer {
        Some(p) => p.as_fd().as_raw_fd(),
        None => -1,
    };
    let npfds = if peer.is_some() { 2 } else { 1 };
    while !buf.is_empty() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::Error::new(ErrorKind::TimedOut, "channel deadline"));
        }
        let ms = (left.as_millis().min(10) as i32).clamp(1, 10);
        let mut pfd = [
            libc::pollfd {
                fd: raw,
                events: libc::POLLOUT,
                revents: 0,
            },
            libc::pollfd {
                fd: peer_raw,
                // POLLHUP/ERR/NVAL report regardless of the mask; data
                // on the peer must not wake this poll (a busy-spin
                // against a full channel pipe would follow)
                events: 0,
                revents: 0,
            },
        ];
        let r = unsafe { libc::poll(pfd.as_mut_ptr(), npfds as libc::nfds_t, ms) };
        if r < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        // remote exited: its stdout hung up, so the channel read end
        // is gone and the pipe will never drain — end the write here
        if peer.is_some()
            && pfd[1].revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0
        {
            return Err(std::io::Error::new(ErrorKind::BrokenPipe, "peer gone"));
        }
        if r == 0 {
            // no space yet within the slice: re-check the deadline and
            // poll again (the deadline, not the slice, ends the wait)
            continue;
        }
        let n = unsafe { libc::write(raw, buf.as_ptr() as *const libc::c_void, buf.len()) };
        if n >= 0 {
            buf = &buf[n as usize..];
        } else {
            let err = std::io::Error::last_os_error();
            // EAGAIN: the slice found no room after all (the poll said
            // ready, the write still yielded) — re-poll and retry; the
            // deadline, not the write, ends the wait
            if err.kind() == ErrorKind::Interrupted || err.kind() == ErrorKind::WouldBlock {
                continue;
            }
            return Err(err);
        }
    }
    Ok(())
}

/// One control frame off the channel, returning its code (section
/// 3.3).  Every control frame the remote sends before the frame lane
/// is no-payload, so a non-zero length is a protocol violation
/// (treated like EOF).  None on EOF, channel death, or a non-zero
/// length.
fn read_control_header(fd: &OwnedFd, deadline: &Instant) -> Option<u8> {
    use std::io::ErrorKind;
    let mut h = [0u8; 4];
    let mut got = 0usize;
    while got < h.len() {
        match chan_read(fd, &mut h[got..], deadline) {
            Ok(n) if n >= 1 => got += n,
            Ok(_) => return None, // EOF before the header completed
            Err(e) if e.kind() == ErrorKind::TimedOut => {} // quiet tick: keep waiting
            Err(_) => return None, // channel dead
        }
    }
    if h[1..] != [0u8; 3] {
        return None; // the length must be zero
    }
    Some(h[0])
}

/// Speak the wire spec section 3.3 handshake against the remote role on our own
/// pipes, then ride `actions`.  The channel is drained continuously
/// while actions are pending -- a real proxy never stops reading -- so
/// pipe buffers never wedge the session; once the channel reads EOF
/// (the remote exited), the case is done.  `dt` starts AFTER the
/// handshake round-trips, so it is the session's own time.
/// Mark every fd the session carries CLOEXEC before spawn: Rust
/// inherits the whole parent fd table across fork; without this
/// the remote keeps a copy of the driver's channel ends, and
/// neither channel-EOF path in the harness can fire.
fn cloexec(fd: &OwnedFd) {
    let raw = fd.as_raw_fd();
    unsafe {
        let fl = libc::fcntl(raw, libc::F_GETFD);
        if fl >= 0 {
            let _ = libc::fcntl(raw, libc::F_SETFD, fl | libc::FD_CLOEXEC);
        }
    }
}

/// Put the channel write end in non-blocking mode.  `chan_write`
/// polls POLLOUT and writes in slices, so a full pipe must return
/// EAGAIN (or a short count) rather than block the driver thread
/// past the case deadline: the harness keeps the channel read end
/// open in the `Command`, so no EPIPE ends a blocked write when the
/// remote exits.  The poll slices carry the deadline; this only makes
/// the write itself yield.
fn nonblock(fd: &OwnedFd) {
    let raw = fd.as_raw_fd();
    unsafe {
        let fl = libc::fcntl(raw, libc::F_GETFL);
        if fl >= 0 {
            let _ = libc::fcntl(raw, libc::F_SETFL, fl | libc::O_NONBLOCK);
        }
    }
}

pub fn drive_remote(opts: DriveOpts) -> Result<DriveRes, String> {
    use std::io::pipe;
    let (r_in, w_in) = pipe().map_err(|e| format!("pipe: {e}"))?;
    let (r_out, w_out) = pipe().map_err(|e| format!("pipe: {e}"))?;
    let (r_in, w_in) = (OwnedFd::from(r_in), OwnedFd::from(w_in));
    let (r_out, w_out) = (OwnedFd::from(r_out), OwnedFd::from(w_out));
    let argv: Vec<String> = opts
        .argv
        .clone()
        .unwrap_or_else(|| vec![binary().to_string(), "-s".to_string(), "-d".to_string()]);
    cloexec(&r_in);
    cloexec(&w_in);
    cloexec(&r_out);
    cloexec(&w_out);
    // the channel write end is non-blocking: a full pipe returns EAGAIN
    // to chan_write instead of blocking the driver thread (the read end
    // stays open in the Command, so no EPIPE ends a blocked write)
    nonblock(&w_in);
    let mut c = Command::new(&argv[0]);
    c.args(&argv[1..]);
    // the default tap unless the case named one (the audit override):
    // the remote role's dgrams stay off `/dev/log` like the master's
    let mut env: Vec<(String, String)> = opts.env.unwrap_or_default();
    if !env.iter().any(|(k, _)| k == "QRSH_LOG_SOCK") {
        env.push((
            "QRSH_LOG_SOCK".to_string(),
            default_tap().path.to_string_lossy().into_owned(),
        ));
    }
    c.envs(env.iter().map(|(k, v)| (k.as_str(), v.as_str())));
    // channel stdin:  us -> remote ;  channel stdout: remote -> us
    c.stdin(Stdio::from(r_in));
    c.stdout(Stdio::from(w_out));
    if opts.stderr_pipe {
        c.stderr(Stdio::piped());
    } else {
        c.stderr(Stdio::null());
    }
    let mut child = c.spawn().map_err(|e| format!("spawn remote: {e}"))?;
    let pid = child.id();
    if let Some(h) = opts.on_spawn {
        h(pid);
    }
    let derr = if opts.stderr_pipe {
        let err_pipe = child.stderr.take().expect("stderr pipe");
        Some(drain_into(err_pipe))
    } else {
        None
    };

    // From here the channel is only the two ends we hold: w_in (the
    // lane we write on) and r_out (the lane we read); the other ends
    // are inside the child.  Option-held so the eof/abort actions
    // can close one.
    let mut rw: Option<OwnedFd> = Some(w_in);
    let mut ro: Option<OwnedFd> = Some(r_out);

    let deadline = Instant::now() + opts.deadline;
    // the handshake (synchronous boot traffic on the channel before
    // the frame lane exists): the no-payload `Ready` frame (the
    // remote proves it is on the lane), the full `ExecRequest` frame
    // (code + 3-byte-BE block length + the promised bytes) in one
    // write, the exec reply — a no-payload `ExecAck` (accepted) or
    // `ExecNAK` (refused).
    let readiness = read_control_header(
        ro.as_ref().ok_or("drive: channel already closed")?,
        &deadline,
    )
    .ok_or("readiness: channel EOF before the header")?;
    const READINESS: u8 = 17; // the readiness frame code (wire spec §3.3 a)
    if readiness != READINESS {
        return Err(format!(
            "readiness: code {readiness} (expected {READINESS})"
        ));
    }
    let mut request = Vec::with_capacity(4 + opts.block.as_ref().map_or(0, Vec::len));
    match &opts.exec_raw {
        // the malformation path (Extended test plan §3.1): the exact
        // bytes ride the channel in place of the constructed frame
        Some(raw) => request.extend_from_slice(raw),
        None => {
            request.push(18); // the ExecRequest frame code
            let l = opts.block_len;
            request.extend_from_slice(&[(l >> 16) as u8, (l >> 8) as u8, l as u8]);
            if let Some(block) = &opts.block {
                request.extend_from_slice(block);
            }
        }
    }
    chan_write(
        rw.as_ref().ok_or("drive: channel already closed")?,
        &request,
        &deadline,
        None,
    )
    .map_err(|e| format!("exec request write: {e}"))?;
    // the premature-EOF classes: the write end closes after the
    // (partial) exec write, so the remote's next read is EOF
    if opts.exec_eof {
        rw = None;
    }
    let exec_reply = read_control_header(
        ro.as_ref().ok_or("drive: channel already closed")?,
        &deadline,
    )
    .ok_or("exec reply: channel EOF before the header")?;

    // schedule: each non-sleep action's start time derived from the
    // sleeps that precede it; executed by deadline, so ordering holds
    // without per-action rescheduling state
    let t0 = Instant::now();
    let mut sched: Vec<(Instant, usize)> = Vec::new();
    let mut off = Duration::ZERO;
    for (i, act) in opts.actions.iter().enumerate() {
        match act {
            Action::Sleep(d) => off += *d,
            _ => sched.push((t0 + off, i)),
        }
    }
    let mut si = 0usize;
    let mut eof = false;
    let mut reaped: Option<ExitStatus> = None;
    let mut aborted = false;
    let mut peer_gone = false;
    let mut acc: Vec<u8> = Vec::new();
    let mut chunk = vec![0u8; 128 * 1024];
    loop {
        // 1) drain whatever the remote already sent, POLLIN-restricted so a
        //    silent pipe yields a poll timeout, not a block
        if !aborted {
            let ro = ro.as_ref().ok_or("drive: read end already closed")?;
            match chan_read(ro, &mut chunk, &deadline) {
                Ok(0) => break, // EOF: the remote exited, case done
                Ok(n) => acc.extend_from_slice(&chunk[..n]),
                Err(_) => {} // poll timeout: fall through to the actions
            }
        }
        // 2) run every action whose start time has come
        let now = Instant::now();
        while si < sched.len() && !peer_gone && sched[si].0 <= now {
            match &opts.actions[sched[si].1] {
                Action::Io(n, payload) => {
                    let w = chan_write(
                        rw.as_ref().ok_or("drive: eof already announced")?,
                        &frame(*n, true, payload),
                        &deadline,
                        ro.as_ref(),
                    );
                    match w {
                        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {
                            peer_gone = true
                        }
                        Err(e) => return Err(format!("io frame: {e}")),
                        Ok(()) => {}
                    }
                }
                Action::Close(n) => {
                    let w = chan_write(
                        rw.as_ref().ok_or("drive: eof already announced")?,
                        &frame(*n, false, &[]),
                        &deadline,
                        ro.as_ref(),
                    );
                    match w {
                        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {
                            peer_gone = true
                        }
                        Err(e) => return Err(format!("close frame: {e}")),
                        Ok(()) => {}
                    }
                }
                Action::Raw(bytes) => {
                    let w = chan_write(
                        rw.as_ref().ok_or("drive: eof already announced")?,
                        bytes,
                        &deadline,
                        ro.as_ref(),
                    );
                    match w {
                        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {
                            peer_gone = true
                        }
                        Err(e) => return Err(format!("raw write: {e}")),
                        Ok(()) => {}
                    }
                }
                Action::Eof => eof = true,
                Action::Abort => {
                    // close the read end only after the spawn report
                    // is captured whole, so the raw capture always
                    // starts with it (the remote sends it right after
                    // the exec reply: the 4-byte no-payload header
                    // for the clean report, 4 + n for the fault
                    // report)
                    let mut small = [0u8; 8];
                    use std::io::ErrorKind as Ek;
                    while spawn_report_head(&acc).is_none() {
                        match chan_read(
                            ro.as_ref().ok_or("drive: abort with no read end")?,
                            &mut small,
                            &deadline,
                        ) {
                            Ok(0) => break,
                            Ok(n) => acc.extend_from_slice(&small[..n]),
                            Err(e) if e.kind() == Ek::TimedOut => {} // tick: keep waiting
                            Err(_) => break,
                        }
                    }
                    aborted = true;
                    ro = None;
                }
                Action::Sleep(_) => {}
            }
            si += 1;
        }
        if eof {
            rw = None; // channel EOF (the peer went away)
        } else if aborted && si >= sched.len() {
            break; // nothing left to send; wait on the child
        }
        // the channel lane can only reach EOF when the last writer
        // dies -- in this harness that IS the remote itself (its
        // session child never inherits the channel: the remote's own
        // child-stdio discipline).  Reaping the child is the honest
        // "session over" signal; a leaked end held by the driver's
        // own Child bookkeeping may keep the pipe open past it, so
        // we do not block on channel EOF -- the drain below only
        // matters while the remote is alive and can still send.
        // A peer-gone write ends the action loop, but the remote may
        // have queued its last bytes before it exited: keep looping so
        // the stdout drain reads them; EOF then ends the case and the
        // post-loop reap collects the status
        if reaped.is_none() && !peer_gone {
            if let Some(s) = child.try_wait().ok().flatten() {
                reaped = Some(s);
                break;
            }
        }
        if now >= deadline {
            let _ = child.kill();
            return Err(format!(
                "drive deadline {:?}: the session regressed to a hang",
                opts.deadline
            ));
        }
    }
    let status = match reaped {
        Some(s) => s,
        None => {
            // channel EOF led (an orphan held the lane): reap now
            if !wait_exited(&mut child, CASE_TIMEOUT) {
                return Err(format!("drive: child did not exit within {CASE_TIMEOUT:?}"));
            }
            child.wait().expect("reap child")
        }
    };
    let rc = status_code(&status);
    let err = derr
        .map(|d| d.join().ok().unwrap_or_default())
        .unwrap_or_default();
    Ok(DriveRes {
        rc,
        raw: acc,
        dt: t0.elapsed().as_secs_f64(),
        exec_reply: Some(exec_reply),
        err,
    })
}
