# Main specification of `qrsh`

Status: **normative**. This document specifies the program as it currently
behaves. Statements marked *normative* bind the implementation; statements
marked *recorded* are documented judgment calls. The source tree under
`src/` is the reference implementation this document describes; machine-
verifiable invariants are guarded by the QA check and probe suites named in
section 5.

The program is one statically linked binary carrying two roles — the
**master** (on the calling side) and the **remote** (on the called side) —
and this document specifies: what it is for (section 1), how the two roles
work together (section 2), the exact wire between them (section 3 —
specified in the companion document `Wire protocol.md`), the behavior of
each role end to end (section 4), and the shape of the implementation
(section 5).

---

## 1. Purpose and goals

### 1.1 What the program is

`qrsh` provides an *interactive* session, from one Qubes OS VM to any other
Qubes VM (including `dom0`, and — through the caller's own terminal — via
SSH to a Qubes host on another machine), using the `qubes.VMShell` Qubes
RPC service. Whatever the caller runs — normally a shell interpreter, but
any program — runs on the called VM; the caller's stdin/stdout/stderr are
wired to the remote program's, with the streams' close frames honored
in both directions (§4.3.7 P16, §4.4.6 P7/P8). Signals are an entirely
*local* event on the calling side, as with `ssh -T`: no signal crosses
the channel (§4.6).
The session's exit status is what the called program's status is, by the
shell conventions specified in `Exit codes.md` (summarized in the wire
spec's §3.7).

One binary serves both sides of a session. The master role is launched by
the user; the remote role never sees a user invocation on its own — it is
born out of the session itself, out of the artifact the master streams over
the channel (§2.2 step 3).

```
master (calling side)                            remote (called side)
─────────────────────                            ────────────────────
qrsh [-d] [--exe <path>] <vm> <cmd...>
    │
    │ fork+exec (own process group)
    ▼
qrexec-client-vm <vm> qubes.VMShell      ── channel ──   qrsh -s [-d]
    │  (its stdout = channel out,                    │  (born fileless, §2.2)
    │   its stdin = channel in)                      │  fork+exec (own session)
    ▼                                               ▼
  the master's TTY, sinks, pipes                 the user command
```

### 1.2 The CLI faces

* **Master:** `qrsh [-d] [--exe <path>] <vm> <cmd...>` — flags are
  optional and order-insensitive; the first non-flag token is the VM name;
  the rest are the remote command (at least one argument required;
  otherwise a usage line and exit 124). `--exe <path>` names an alternative
  artifact source (§4.3.2) and is a probe-only override.
* **Remote (fixed probe face):** `qrsh -s [-d]` — **no trailing tokens at
  all**. The session command rides the channel (§3.3), never the argv.
  Anything else is a usage error (one line to stderr, exit 124). This face
  is a *fixed contract*: the local test suites launch it verbatim and
  speak the command handshake on their own pipes, so no bootstrap is ever
  in the local test path.

### 1.3 Design goals

The program is built to a fixed set of goals, each enforceable by the
verification plan (section 5.5):

1. **One binary, both roles; self-delivery.** The master delivers the very
   artifact it runs — read from `/proc/self/exe` by default. No embedding,
   no second artifact, no drift between "the artifact" and "what the
   master runs": upgrading `qrsh` upgrades the delivered runtime
   necessarily (§4.3.2).
2. **No installation on the called side.** The called VM contributes only
   what a stock Qubes domU already provides: `bash` (the `qubes.VMShell`
   service executes its command line in a shell), six `coreutils`
   commands (`mktemp`, `head`, `wc`, `chmod`, `rm`, `rmdir`), and the
   kernel's ELF loader. No interpreter, no package, no toolchain, no
   pre-staged files
   (§2.2 step 3, §4.10.1).
3. **Fileless execution.** The delivered artifact is unlinked *before*
   `execve`, so no path — during or after the session — can reach the
   session binary. The remote's total on-disk footprint for the session
   is one unlinked inode owned by no path (§4.10.1).
4. **No trace after execution.** When a session ends on the remote VM,
   nothing attributable to it remains: no files or directories on any
   filesystem, no session processes; the remote-side journal carries
   exactly the program's own default-path line set (§4.8), nothing else.
   The audit matrix (§4.10.2) is the acceptance surface. Orphans left by
   the *user's* command are excluded — they are the accepted no-`killpg`
   behavior (goal 6), not session artifacts.
5. **Minimal dependency surface.** One statically linked ELF; the crate
   is `std` + `libc` and nothing else; the command codec and the syslog
   emulation are in-tree, so the remote's execution surface is one
   reviewed source tree plus one build input (§5.1, §5.4).
6. **Threadless, time-bound-free execution.** Each role's session is a
   single poll loop and nothing else: no worker threads, no async
   runtime, no joins, and no time bound anywhere — process exit is
   *waitable*, not polled (design decisions D1–D5, §2.3). Termination is
   *abandon, don't drain*: the loop's wake that ends the session is a
   single `return`/`break`, and the user command's descendants are
   orphaned, never group-killed (no `killpg`, §4.6).
7. **Testability without Qubes.** The remote role is drivable over pipe
   pairs alone (the fixed `-s` face), and the whole delivery lane —
   helper, staged artifact, handshake, session — is runnable locally
   against a fake `qrexec-client-vm` harness (§5.5, L1–L3).

### 1.4 Security properties and the trust model

* The invoked VM (through qrexec) executes the artifact streamed by the
  master.  The invoked VM knows the artifact is correct because it
  compares the length of the artifact sent by the master with the
  length of the read artifact.  This length is determined at run time
  by the master itself.
* The session command is **invisible to the called VM's process table**:
  it never rides any argv; mid-session, `/proc/<pid>/cmdline` reads
  exactly `qrsh -s [-d]`, and `/proc/<pid>/exe` reads the unlinked inode
  (§4.10.2). No multi-KB carrier, no on-disk copy under a path.
* The helper script reads **no** environment variable that could steer
  it: the workspace candidates are a hardcoded list (§3.2.2); `EUID` is
  the shell's own variable, not an injected value.
* Downstream consumers key on the program's **name** and **CLI faces**
  (§2.2 displacement: the remote's argv is the minimal `qrsh -s [-d]`);
  the process-name and syslog-id surface the program reports is a
  fixed pair, `qrsh` (`comm`, both roles) and
  `qrsh.{master,remote}` (syslog idents) (§4.2, §4.8).

### 1.5 Non-goals (boundaries the design keeps)

| Boundary | Detail |
|---|---|
| No group kill | The program contains no kill of the child at all — group or single — both are simply absent, with no placeholder (§4.6). Revisit, if ever, only in the separate deferred pty work. |
| No pty | Out of scope. The session relays byte streams; it does not allocate a pty on the remote. |
| No timeouts, ever | No waiting call in the program carries a time bound of any kind; liveness rests on the waitable-event design (D2, §2.3) and is enforced by the QA check (§5.3). |
| No threads | Single thread per process; the QA check forbids the thread/async/spawn/timeout pattern families (§5.3). |
| No environment steering | The remote boot path is environment-blind by rule (§3.2.2). |
| No content verification of the lane | The lane is length-checked, not content-checked (§3.6, recorded limit). |

---

## 2. Mechanism overview

### 2.1 Topology

Each end runs a single-threaded main loop over a fixed set of readable
fds; every outgoing edge is touched by exactly one code path per wake.

```
master                                              remote
──────────────────────────────                      ──────────────────────────
user TTY (r)                    channel stdin (r)  child stdin    (frame #0)

loop:  read:  proxy_stdout, chld_rd, TTY (while live)
      write:  proxy_stdin, sys.stdout, saved_stderr
death self-pipe (r)
child = qrexec-client-vm
                chld (r) death self-pipe

                                            child = user command (own session)
                                            err lane (spawn outcome,
                                                     CLOEXEC write end)
                                            chld (r) death self-pipe
```

The channel is the proxy's stdio pair on the master side, and plain
`0`/`1` on the remote side (the artifact is `exec`ed with the proxy's
stdio inherited). One byte-stream, three phases on it, in order:

1. **boot data** — the helper line (§3.2) plus exactly `N` artifact bytes;
2. **the command handshake** (§3.3) — the in-channel carrier of the
   session command;
3. **the session frame stream** (§3.5) — after the spawn report (§3.4).

### 2.2 The life of a session

1. **Master setup.** Parse the CLI (§4.3.1); set the process display name;
   log the start line; read the deliverable artifact — its own binary by
   default, or the `--exe` file (§4.3.2); generate the helper line with
   the artifact's length substituted in (§3.2); NUL-join the command
   arguments into the raw block (§3.3); `dup(2)` a saved stderr as the
   relayed-stderr sink; wire the SIGCHLD death pipe (§2.3 D2/D4); fork.
   The child: `setpgid(0, 0)`, wires the proxy's stdio to the two pipes,
   inherits the calling terminal as its own stderr, closes everything
   else, and `execvp`s `qrexec-client-vm <vm> qubes.VMShell`. The parent
   takes exactly one defensive non-blocking `waitpid`, then enters the
   session bootstrap.
2. **Boot delivery.** The master writes the helper line, its trailing
   newline, and exactly `N` artifact bytes into the channel — one writer,
   a partial-write loop, completely (§4.3.4). Anything that remains on the
   stream after the `N` bytes is the lane the session will use.
3. **Helper execution (called side).** The `qubes.VMShell` service runs
   the helper's command line in a shell. The staged script: creates a
   private mode-0700 workspace under a hardcoded candidate root, reads
   exactly the `N` bytes off the stream into the staged file, makes it
   mode 0700, checks the staged byte count against `N`, opens it on fd 3,
   removes the file and the directory, and `exec -a "qrsh" /proc/self/fd/3
   -s [-d]` — the remote role begins, and from this point the session
   binary is under no path (§3.2, §4.10.1).
4. **Command handshake.** The remote role writes the no-payload
   `Ready` frame (it proves itself on the lane before any command
   byte moves); the master reads it, then writes the `ExecRequest`
   frame in one write (code + 3-byte-BE block length + the
   NUL-joined block); the remote judges the frame — the 4 MiB cap
   fires at the length check, before a single payload byte moves —
   and answers with the exec reply: a no-payload `ExecAck`
   (accepted) or `ExecNAK` (refused) (§3.3). A refusal is one class:
   the `ExecNAK` reply, one line to stderr, exit 125, no spawn
   report.
5. **Child boot (remote side).** The remote role opens the err lane,
   then forks — the err lane's CLOEXEC write end makes *EOF the success
   signal*; child: own session (`setsid`), the three session pipes into
   `0/1/2`, close the rest (session-parent fds), `execvp` the user
   command — on exec failure, one classified byte on the err lane. The
   parent's err-lane phase resolves the spawn outcome from the err lane: EOF,
   byte `1`, byte `2`, or a corrupt byte (§4.4.3, §4.4.4).
6. **Spawn report.** Exec success ⇒ the remote sends the no-payload
   `SpawnConfirmation` frame (the clean report) and the parent enters
   the loop. Exec failure ⇒ the parent (the remote role's only
   spawn-report writer) sends the `SpawnFault` frame — code
   `127`/`125` with a message; its payload (the `u16` BE report code +
   message) is the §3.4 shape. The master consumes the spawn report
   all-or-nothing, with the TTY still out of the read
   list (§4.3.5): clean starts the session; fault ends it with that
   code; a missing report (EOF before the frame completes, a wrong
   code byte, a length-check refusal, a truncated payload) ends it in
   the 125 class.
7. **Session.** Both loops then run to their single exit (§2.2.7,
   §4.3.7, §4.4.6). No signal wiring exists on either side of the
   channel: signals are a master-local event (§4.6).
8. **End.** The child dies (remote) or the proxy dies (master): the
   death pipe wakes the loop, one non-blocking `waitpid` takes the
   status, the loop returns it. The channel EOF is the sibling exit.
   Every terminal status converts exactly once, at the single status
   point (§4.7), before the process exits.

### 2.3 Design decisions (normative)

Five decisions fix the shape of both loops. They are the program's own
design and are enforced by structure (single site per mechanism), by the
QA check (§5.3), and by the probe suites (§5.5):

* **D1 — Abandon, don't drain.** Termination per loop end is one: on the
  remote, the child-death return (P5) or the channel-EOF return (P6); on
  the master, the proxy-death return (P17) or the channel-EOF break (P18)
  followed by its closeout. No drain window, no drain-then-break, no
  deadline. Consequence: at session end the user command's descendants
  are *orphaned*, never killed — the loop does not wait on them and does
  not signal them (§4.6).
* **D2 — Process exit is waitable, not polled.** Each end grows a SIGCHLD
  self-pipe before its fork: the handler writes one byte to a non-blocking
  pipe; the read end is a uniform entry in the `poll` list. No poll
  timeout, no per-iteration `wait` probe — the only wake sources are
  poll-ready fds, and a child that dies at `exec` still wakes the loop
  because the handler is installed **before** the fork. (The one
  qualification: once the remote has remembered the child's death, its
  loop polls with a zero timeout — a quiet poll is the settle signal,
  not a time-based wake; the settle state may hold zero ready events.) `waitpid` is
  called in exactly the named places (§5.3): per end, the defensive
  non-blocking reap(s) named in §5.3 plus the loop's death branch.
  `signalfd(2)` is rejected (batch semantics, process-wide mask surgery,
  no simpler decode): adding kernel machinery for a self-pipe that is
  already async-signal-safe and one-byte-cost is not taken.
* **D3 — Wake order = drain order.** Remote branch order: child stdout →
  child stderr → death → keyboard flush → channel. Master branch order:
  sink flush → channel → death → keyboard. Consequences: on the wake
  that ends the session the buffered final lines — the child's output
  and the sinks' pending bytes — are delivered *before* the return; on
  that same wake no further keystroke is ever framed, and the pending
  keyboard bytes are dropped with the death (a dead stdin is a dead
  sink — P9).
* **D4 — The handler is minimal; the reaping is at the wake.** The
  handler writes exactly one byte to the non-blocking pipe and nothing
  else — no logger, no `waitpid`, no reentrancy, `SA_RESTART` so a
  half-interrupted wait resumes. All logging and all status work happens
  at the wake, in the loop.
* **D5 — The single loop is the whole program.** Each role's session is
  one poll loop, single-threaded, with no blocking point outside it. The
  bootstrap phases (the remote's err-lane phase, the master's confirmation phase)
  are separate short loops that terminate by construction — the err-lane phase by
  one of the finite err-lane outcomes (§4.4.4), the confirmation phase by a
  parseable spawn report, an EOF, or the proxy's death (§4.3.5) — and
  they too are timeout-free. The QA forbidden-pattern list is the
  machine enforcement (§5.3).

### 2.4 Per-role fd inventory

| End    | fd                      | R/W | alive while   |
|--------|-------------------------|-----|---------------|
| remote | channel stdin (`0`)     | R   | whole session |
| remote | channel stdout (`1`)    | W   | whole session |
| remote | child stdout            | R   | until EOF (→ close frame emitted) or the master's sink-death report (code `27`, master → remote — the fd is closed, no close frame back, wire spec §3.5.2) |
| remote | child stderr            | R   | until EOF (→ close frame emitted) or the master's sink-death report (code `28`, master → remote — the fd is closed, no close frame back, wire spec §3.5.2) |
| remote | child stdin             | W   | until close frame #0, the child's own stdin EOF (HUP watch → close report, code `26`, remote → master, §4.4.6), or EPIPE drop — `O_NONBLOCK` from spawn (the pending flush runs only on the sink's `POLLOUT` wake, §4.4.6; the child keeps the read end, which stays blocking) |
| remote | death pipe read end     | R   | whole session |
| master | user TTY (`0`)          | R   | until its EOF (→ close frame #0) or the child-stdin-close report (code `26`, remote → master — `close(0)`, framing stops, P16) |
| master | channel = proxy stdout  | R   | until EOF (then excluded) |
| master | proxy stdin | W | until proxy death |
| master | local stdout (`1`)      | W   | until close frame #0 or EPIPE drop — `O_NONBLOCK` for the session's duration, restored on every exit including unwind (§4.3.7) |
| master | saved stderr (`dup(2)`) | W   | until close frame #1 or EPIPE drop — `O_NONBLOCK` for the session's duration, restored on every exit including unwind (§4.3.7) |
| master | death pipe read end     | R   | whole bootstrap + session |

The write ends of the self-pipes are touched only by the installed
handlers; they never enter any poll list.

### 2.5 The event → policy table (the state machine, normative)

Every external event of the two session loops maps to exactly one row.
"Wake" = one return from `poll()`. The per-wake `channel_dead` guard is
reset at the top of every iteration (P10/P12 semantics).

| # | Event | End | Action |
|---|---|---|---|
| P1 | child stdout ready, data | remote | read up to `MAX_MUX_READ`; prepare the `StdoutData` frame (code `24`) in the sender — the channel enters the poll list as the writability entry, and the frame leaves across wakes as `write_some` chunks (wire spec §3.5.4). |
| P2 | child stdout ready, EOF | remote | `close()` the fd; drop the lane from the live set; emit the no-payload `StdoutClosed` frame (code `27`) once. If the send itself fails (channel dead) it settles by P10. |
| P3 | child stderr ready, data | remote | P1 with `StderrData` (code `25`). |
| P4 | child stderr ready, EOF | remote | P2 with `StderrClosed` (code `28`). |
| P5 | **child death** (byte in the death pipe) | remote | drain the wake byte(s); `waitpid(WNOHANG)` — the *sole* reaping site the remote holds; log and remember the status; the loop settles it on the first listed wake where the child's lanes hold no data at the poll snapshot — every line the child wrote is out (D3: wake order = drain order), with no drain window for grand-children; a channel EOF arriving after the remembered death settles the same status (the peer is simply done). Abandon, don't drain (D1): the grand-children are **not killed** (no `killpg`, §4.6): they EPIPE at their next write, or, staying quiet, linger — the accepted case. |
| P6 | channel EOF while the child is alive | remote | log; **return 124**. The child and its subtree are orphaned (no `killpg`, §4.6); after the channel's read ends die, they EPIPE at their next write. |
| P7 | `StdinClosed` (code `26`) arrives | remote | `close()` the child stdin; drop the lane. With keyboard bytes still pending the close is **deferred** until the flush has written them out (the child sees every framed byte before the EOF — §4.4.6). A repeat `StdinClosed` — or `StdinData` on the closed lane — is a protocol error (lane monotonicity, wire spec §3.5.2): error-log; settle **124** while the child lives, the remembered status after it. |
| P8 | a code outside the remote's expected set arrives | remote | the remote's channel input is `{23, 26, 27, 28}` only — anything else (the child's data codes `24/25`, and what the legacy wire carried on stream 1) fails the read as a protocol error: error-log; settle **124** while the child lives, the remembered status after it. The legacy "discarded silently" tolerance is retired (wire spec §3.5.2). |
| P9 | the child's stdin is gone — the flush write `EPIPE`s, or the HUP-only watch wakes (every reader of the child's stdin gone, nothing pending) | remote | debug-log; `close()` the sink; drop the pending keyboard bytes (when the `EPIPE` woke it); **continue** — never fatal. The `EPIPE` is not a death proof: the child may live with all its stdin readers gone — the session runs on (settling per the usual rules — the child's own exit, or the channel's EOF). With the death unremembered at the next wake, the child-stdin-close report is owed — the no-payload `StdinClosed` frame (code `26`, remote → master), emitted at most once while the outbound slot is empty (lane monotonicity, wire spec §3.5.2; §4.4.6 (3b)/(3c)); with the death remembered, the report is not emitted (the P5 status wins). (The write is the pending flush — the sink is `O_NONBLOCK`, §4.4.6 — so the `EPIPE` is the only failure the flush can see; the HUP-only entry is the same fd with the event asked changed — one entry per fd per wait.) |
| P10 | `EPIPE` sending a frame *to the channel* | remote | drop the frame without a line; set `channel_dead` — a **per-wake** flag: it skips the remaining branches of *this* wake only. The next wake re-tests: the remembered death settles via P5 (the in-flight frame leaves first, D3), channel EOF settles via P6. Never keep framing into a dead channel. |
| P11 | `StdinData` after `StdinClosed` | remote | the close is once-and-final for its lane (wire spec §3.5.2): the read fails as a protocol error — the same settlement as P8 (124 while the child lives, the remembered status after it); never a silent drop. |
| P12 | TTY data | master | read up to `MAX_MUX_READ`; prepare the `StdinData` frame (code `23`) — it leaves across wakes on the channel's writability entry; `EPIPE` ⇒ drop the frame, continue — the proxy's death wake (P17) is imminent. |
| P13 | TTY EOF (Ctrl-D / hangup) | master | emit the no-payload `StdinClosed` frame (code `26`) once; remove the TTY from the read list; the loop continues on the remaining fds. |
| P14 | local signal reaches the master | master | nothing happens — no handler is installed; the kernel's default disposition ends the master (ssh -T semantics, §4.3.6). |
| P15 | channel data | master | the incremental parser takes a chunk (≤ `MAX_MUX_READ`); each whole frame is demuxed by code: `StdoutData` → the local-stdout sink's pending buffer; `StderrData` → the saved-stderr sink's pending buffer. The sinks are `O_NONBLOCK` for the session's duration and their bytes leave on the sink's `POLLOUT` wake — the demux itself never writes (§4.3.7). A flush failure (`EPIPE`) ⇒ `close()` + drop that sink **and its pending**, debug-log, continue (per-sink demotion, never fatal) — and the sink's **close report is owed**: the no-payload `StdoutClosed`/`StderrClosed` frame (code `27`/`28`, master → remote) leaves at most once, at the consumption point after the in-flight advance, while the outbound slot is empty (§4.3.7, wire spec §3.5.2 steps 13/15) — the remote closes the child's matching read end, so the child's next write `EPIPE`s (local pipe semantics); the demotion fires once behind the sink's liveness flag, so the report can never repeat. While either sink's pending buffer is full the channel is **out of the read side** (the read-side hold — §4.3.7): the HUP tail — the close frames and the EOF — waits in the channel pipe (its own contents bound it) and is read on the wake after the pending has drained. |
| P16 | a `*Closed` frame (code `26`/`27`/`28`) arrives | master | `27`/`28`: `close()` the named sink (local stdout / saved stderr) and drop the lane; the parser's expected set shrinks. With bytes still pending the close is **deferred** until the flush has written them out (the caller sees every relayed byte before the EOF — §4.3.7). `26` (the child-stdin-close report, remote → master): `close(0)` — the local stdin — and stop framing: the TTY leaves the read list and no frame goes back on that lane (the report is the lane's only frame, wire spec §3.5.2); idempotent behind `kbd_live` — if the TTY's own EOF (P13) already fired, the arm is a no-op. A repeat — or data on the closed lane — is a protocol error (lane monotonicity, wire spec §3.5.2): error-log; the channel leaves the read side and the session settles on the proxy's status via P17/P18. |
| P17 | **proxy death** (byte in the death pipe) | master | drain the wake byte(s); `waitpid(WNOHANG)` — one reaping site; the proxy exits with the remote session's status (the `qrexec-client-vm` convention); **remember that status** — the loop returns it once the in-flight frame is out and the channel's final lines are drained (D3: wake order = drain order). The loop stops feeding the proxy stdin before any EPIPE is possible. |
| P18 | channel EOF | master | the in-flight frame (if any) is discarded (wire spec §3.5.4). The channel is out of the read side while the sinks hold pending bytes (the read-side hold, §4.3.7), so the EOF is observed only on a wake where the pending — the caller's own output — is already out; the arm settles immediately, no re-wake loop. If the death is remembered, the session settles on it — the final lines are drained (D3); otherwise break, then the closeout: `waitpid(WNOHANG)` — and if the proxy has not reaped yet (its channel teardown takes a few milliseconds after the channel goes), the program's **one permitted blocking** `waitpid`; return the status. |

In-wake branch ordering (mandatory): **remote** stdout → stderr → death →
keyboard flush → child-stdin close watch → channel (D3). **Master**: sink
flush → channel → death → keyboard.

### 2.6 Session-end status flow

* **Clean exit.** The remote child exits `rc` → remote P5 returns `rc` →
  the channel closes → `qrexec-client-vm` exits with the same code (the
  proxy convention) → master P17/P18 returns it.
* **The remote died violently** (killed, OOM): the proxy exits on the
  channel loss → master P17/P18 returns the proxy's status.
* **Signal deaths.** Where the waited process died by a signal, the status
  is normalized to the shell convention **128 + signum** (130 for SIGINT,
  137 for SIGKILL) — never the raw negative, never `256 − signum` — at the
  single conversion point (§4.7). No exit path bypasses it.
* **Domain absent / the service did not report:** no spawn report, the
  master's no-report path returns **125** (§3.4).

---

## 3. Protocol

The wire protocol — the exact byte stream on the channel between the two
roles — is specified in the companion normative document
[`Wire protocol.md`](Wire%20protocol.md) in this directory. In one
breath: the channel is one byte-stream, big-endian, with three phases in
order — the boot data (the helper line plus exactly `N` artifact bytes,
§3.2), the command handshake (the in-channel carrier of the session
command, §3.3), and — after the spawn report (§3.4) — the session
frames, on the same 4-byte header (§3.5).

That document's sections keep this specification's `§3.x` numbering:
every `§3` / `§3.x` reference in this document names the wire protocol
document or a section of it, and the source comments name it "the wire
spec". It opens with a step-by-step sequence diagram of both ends of
the protocol.

---

## 4. Detailed behavior

### 4.1 Entry, role dispatch, and the top-level catch-all

One binary, one `main`. Sequence on entry:

1. `SIGPIPE` is set to `SIG_IGN` up front, before role dispatch, for
   both roles: a write into a dead pipe must surface as `EPIPE` — the
   per-sink demotion policy of §2.5 — instead of taking the default
   disposition (status 141) mid-flight.
2. The process-start anchor is captured (the `%.3f` logging offset).
3. **Role dispatch:** the first argv token (after the program name) is
   `-s` ⇒ the **remote** role; anything else ⇒ the **master** role.
4. **The role runs.** Every terminal status of the program converges on
   the single status-conversion point (§4.7) before `exit(<code>)` —
   converted **exactly once**.
5. **The catch-all.** The role runs under `catch_unwind`. An unhandled
   panic (the panic policy is *unwind*, declared deliberately in the
   build — a catching-with-abort build would bypass the conversion
   point and hand the caller a raw signal status without the documented
   boundary) becomes:
   * one line to stderr: `qrsh: unhandled error in the main loop: <payload>`;
   * the role's syslog crash pair, unconditional — the crash is an error-class
     event, not a debug one — `unhandled exception in the main loop`
     and `traceback: <payload>` on the role's ident;
   * exit **124** through the single status point.

The role is recomputed from argv by the catch-all (the unwind happened
inside or around dispatch; the role is always knowable from argv alone).

The display helpers used by the lines above are quote-safe renderings of
argv — tokens outside the ASCII word set plus `@%+=:,./-` are
single-quoted with each inner quote escaped, and the joined tail is
ellipsized at 80 characters — **display only, never load-bearing**.

### 4.2 Process display (fixed surface)

* Each role, at its start, sets the kernel process name
  (`prctl(PR_SET_NAME)`) to **`qrsh`** — the same name on both ends.
  The fixed display is **`qrsh`** in `/proc/<pid>/comm`; the kernel's
  15-byte `comm` budget is not involved, and no truncation occurs.
* The remote's `/proc/<pid>/cmdline` is exactly `qrsh -s [-d]` —
  nothing longer, nothing rewritten: the command is invisible to the
  process table by construction (§3.3).
* The syslog idents ride the same surface:
  **`qrsh.master`** and **`qrsh.remote`**.

### 4.3 The master role

#### 4.3.1 Argument parsing

`qrsh [-d] [--exe <path>] <vm> <cmd...>`. Flags scan until the first
non-flag token; `--exe` consumes its path (a missing path is a usage
error); the rest are the VM name and the command — with **at least one
command argument** required (empty ⇒ usage line, exit 124). The VM name and
the command arguments are **raw bytes** (arbitrary argv is legal; no
UTF-8 check: overlong or awkward tokens are the kernel's to judge at
`execve()` time, not the wire's). Usage line:
`qrsh: master: usage: qrsh [-d] [--exe <path>] <vm> <cmd...>`.

#### 4.3.2 The artifact read

The deliverable is, by default, **the running binary itself**:
`open("/proc/self/exe", O_RDONLY | O_CLOEXEC | O_NOCTTY)`, drained to the
end. Under `--exe <path>` the named file is read instead (arbitrary bytes
in the path; `open(2)` is the only check) — a probe-only override that
fixes the corpus for the local bootstrap sandbox. Any miss — open
failure, read failure, or an empty file — is the "cannot execute" class:
one error line and exit **127**, before the proxy is born. The artifact's length `N` — the byte count of exactly this read,
measured at run time, with no build-time length saved for it — is the
number the helper line publishes (§3.2).

#### 4.3.3 The proxy spawn

`qrexec-client-vm <vm> qubes.VMShell`, the master's **only direct
child**:

1. `dup(2)` keeps a saved stderr — the stream-#1 output sink — with the
   original stderr untouched; its failure is `cannot dup stderr:
   <errno>`, **exit 124**.
2. The SIGCHLD death pipe is wired **before the fork** (D2/D4: the
   handler is installed before the spawn, so a child that dies at exec
   still wakes the loop).
3. Two pipes become the proxy's stdio; the fork splits:
   * **child**: `setpgid(0, 0)` — the proxy joins its own process group
     before the exec; the two pipes onto `0`/`1`; fd `2` stays the
     calling terminal (the proxy's stderr — and with it the
     script-side shell diagnostics of the boot lane — never enters the
     frame lane; it is exactly what makes row 4, §3.2.3, actionable);
     every other fd closed; `execvp(["qrexec-client-vm", <vm>,
     "qubes.VMShell"])`. Any spawn-failure tail (wiring failure, path
     miss) prints to the terminal and exits **127**.
   * **parent**: closes the child-side pipe ends; one **defensive
     non-blocking `waitpid`** right after spawn; then the session
     bootstrap (§4.3.4). A fork failure (or a pipe-construction
     failure) is the spawn-failure 127 class: `cannot launch
     qrexec-client-vm: <errno>`.

#### 4.3.4 Boot delivery and the command handshake

Boot-time traffic on the channel, all synchronous, all before the
spawn report (§3.4) — **not** part of the frame lane (§3.5):

1. **The boot data**: the helper line, its trailing newline, and exactly
   the `N` artifact bytes — one writer, the partial-write loop,
   completely. A write that fails here (the proxy died while the payload
   was being streamed) settles by the proxy-death report below. The debug
   line `Writing the helper text into the other side` fires.
2. **The handshake** (§3.3): the readiness frame read, the command
   frame write, the exec-reply read — three positions, one expected
   code at each (the frame's code byte is the demultiplexer, so no
   ack disambiguation exists):
   * at the **readiness position** the master reads the no-payload
     `Ready` (code `17`, zero length) — the remote proves itself on
     the lane before any command byte moves;
   * at the **exec-request position** the master writes the
     `ExecRequest` frame in one write (code `18`, the 3-byte-BE
     command block length, the NUL-joined block) — the length check
     and the byte-model judgment are the remote's (§3.3 step d);
   * at the **exec-reply position** the master reads the one-of-two:
     the no-payload `ExecAck` (`20`) continues into the
     confirmation phase (§4.3.5); the `ExecNAK` (`19`) is the
     handler line `remote refused the command`, exit 125.
   Each position's lane-fault class — a closed lane (EOF, a write
   failure), a wrong code byte — settles by the proxy-death report
   below (item 3) with a context naming the position and the lane
   state; only a genuine EIO settles on its own line (code 124).  The
   delivery position alone scrapes the §3.2.3 residue first (item
   3) — the one position where it is readable.
3. **The proxy-death report:** any pre-session lane failure — a
   write that fails on the dead boot channel, a frame read that hits
   a closed lane (EOF), a frame read that finds a wrong code byte —
   the run cannot continue.  The master reaps the proxy (drain the
   death pipe, non-blocking `waitpid`, §5.3) and settles on the
   proxy's status — the report for all four positions (the delivery
   write, the readiness frame read, the exec-request write, the
   exec-reply read): one line, `proxy died, status <n>:
   <context>`, and the master exits with that status.  Only when the
   status is also unreadable (the defensive post-fork reap already
   took it — or the proxy is still alive, the wrong-frame
   protocol-violation case) does the 125 silence class rule —
   `remote sent no confirmation: <context>`.  `<context>` names the
   failed position and the lane state: a closed lane (*channel
   closed while delivering the bootstrap / receiving the readiness
   frame / sending the exec request / receiving the exec reply*) or
   a wrong frame (*readiness frame read failed: … / exec reply read
   failed: …*).  A genuine EIO at either read position keeps its own
   line (code 124).  The §3.2.3 residue is scraped at exactly one
   position before this settlement — the delivery write, the only
   one where it is readable whole (the partial-delivery race parks
   it with nothing read off the lane yet): a complete residue
   there settles on its own code (the `remote: <msg>` line)
   instead.  The readiness position sees the residue as a wrong code
   byte, which the failed frame read has already consumed — the
   unframed shape is unreadable there; at the exec-request and
   exec-reply positions the residue moment is over (it lands before
   `Ready`) and nothing can be parked.

An `ExecNAK` at the exec-reply position is the master-side end of the
refusal class (§3.3): the handler line `remote refused the command`
and **exit 125** — the same status the remote settled on; no spawn
report ever follows a NAK.

#### 4.3.5 The confirmation phase

The poll list holds only `[proxy stdout, death pipe read]`, before the TTY
ever occurs in the list; no polling of the child, no timeout:

* on a poll-ready channel read: the read is the spawn report (§3.4),
  as a one-of-two — no accumulator, no seed (the exec-reply read
  consumed only the reply frame's code byte, so any report the remote
  queued behind it is on the lane for this step's first read):
  * the clean report (`21`) — the session starts (§4.3.7);
  * a fault report (`22`) — log `remote: <msg>`, **return the
    report's code**;
  * EOF on the lane before the frame is complete — log `remote sent
    no confirmation: channel closed`, **return 125**;
  * a wrong code byte, a `SpawnFault` refused at its length check
    (`MAX_SPAWN_FAULT`, §3.4), or a truncated payload — the same line
    and status as the EOF arm: **return 125**;
* on a poll-ready death pipe: drain the wake byte;
  `waitpid(WNOHANG)`:
  * a status ⇒ log `proxy died before confirmation, status <n>`,
    **return that status**;
  * no status ⇒ log `proxy died before confirmation, status unknown`,
    **return 125**.

A read fault (neither EOF nor data) on the lane is the defensive class:
log `confirmation read failed: <errno>` and **return 124**.

#### 4.3.6 Signal handling (local only)

The master installs **no signal handlers at all**. A signal the master
receives locally — a `Ctrl-C` typed at the calling terminal, a `kill`
from another process — takes the kernel's **default disposition**: the
master dies from that signal (the caller's shell reports the shell
convention, 128 + signum — 130 for SIGINT). The session then settles by
the channel closing: the proxy ends on the channel loss, the remote
role sees the channel close with the child still alive (P6), and the
child's tree is *orphaned, never killed* (§4.6).

Nothing about a signal crosses the channel: no signal self-pipe, no
handler installation (after the confirmation phase or at any other
point),
and no signal frames — the master emits only the keyboard's codes
(`23/26`) and the sink-death reports (`27/28`, wire spec §3.5.2
steps 13/15) on the channel. The remote end of the channel sits in its own
session (§4.4.3), so the TTY's signals never reach the remote child
directly either. The only signal wiring anywhere in the program is the
death pipe's `SIGCHLD` handler (§4.9).

#### 4.3.7 The session loop

```
poll list (fixed indices — per-wake shaping, wire spec §3.5.4; the
slots are ordered as the wake order below acts on them):
    + [ channel ]  writable, while the outbound slot is filled — the
                   advance is a short write on the `O_NONBLOCK`
                   proxy-stdin pipe
    + [ local stdout ]  writable, while its pending buffer is full
    + [ saved stderr ]  likewise
    [ proxy_stdout ]  readable, out of the list once the lane is
                      protocol-dead or the sinks hold pending bytes
    + [ death_pipe_rd ]
    + [ TTY ]  while kbd_live — the TTY's own EOF (P13) or the
               child-stdin-close report (P16, code `26`) has not
               cleared it — the slot is empty, and the death is
               unremembered
wake order: in-flight advance → sink close report (codes `27/28`,
    master → remote — one per wake while the slot is empty) →
    (0) sink flush → (1) channel demux → (2) proxy death →
    wake-end settle → (3) keyboard
    (D3: wake order = drain order)
```

The proxy-stdin pipe and the two local sinks (the local stdout, the
saved stderr) are `O_NONBLOCK` for the session's duration — the
POLLOUT-driven sink flushes must return (a short count, or an
`EPIPE`), never block, and the in-flight advance on the proxy-stdin
pipe is a **short write**: `EAGAIN` is impossible at the call (POLLOUT
was seen at the list build, so the pipe holds at least one byte of
room; the loop is the pipe's only writer), while a blocking advance
is what locks the bidirectional pipe-pair fill — the advance waits on
the proxy to drain the pipe, the proxy waits on the master to read its
stdout, which holds the frame the advance is sending.  The guard is
taken at the session's entry and restored on **every** exit, unwind
included: the saved stderr shares its file description with fd `2`,
and the post-session `eprintln!` (the catch-all, §4.1) would fail with
`EAGAIN` (and panic) on a non-blocking stderr.  Nothing else in the
session writes those fds (the log is dgram-only), so the flags are
safe for the whole run.

* **(0) local sink flushes (P15's write half).** One `write_some` of
  each sink's pending remainder on the sink's `POLLOUT` wake — the
  sink is `O_NONBLOCK`, so a full pipe returns a short count instead of
  blocking the loop, and the flush re-wakes with the remainder.  The
  flush runs **before** the channel demux, so the final lines leave
  before any end (D3).  A flush that completes honors the deferred
  `*Closed` (P16) — close the sink, debug `remote closed stream
  <n>`.  A flush failure is the P15 demotion: debug `local sink <n>
  dead`, `close()` the sink, drop the pending, continue — never
  fatal — and the sink's **close report is owed** (wire spec
  §3.5.2, codes `27`/`28`, master → remote): the no-payload
  `StdoutClosed`/`StderrClosed` frame leaves at the wake's report
  point — after the in-flight advance, while the outbound slot is
  empty, one report per wake, stdout first (debug `reporting local
  sink <n> dead to remote`) — and the remote closes the child's
  matching read end, so the child's next write `EPIPE`s (local pipe
  semantics).  The demotion fires once, behind the sink's liveness
  flag, so the report can never repeat.  The pending buffers are
  bounded (about two frames — see the read-side hold below); they are
  dropped by the demotion and by the settle (the in-flight frame
  discards, wire spec §3.5.4).
* **(1) channel → local sinks (P15/P16).** The incremental parser takes
  a chunk (≤ `MAX_MUX_READ`); each whole frame is demuxed by code:
  `StdoutData` → the local-stdout sink's pending buffer; `StderrData`
  → the saved-stderr sink's pending buffer — the demux itself never
  writes (the flush, (0), does).  `StdoutClosed` defers its sink's
  close to the flush (P16; immediate only when the pending is empty);
  `StderrClosed` likewise.  `StdinClosed` (code `26`, the
  child-stdin-close report, remote → master) never touches a sink: it
  closes the local stdin (fd `0`) and stops framing — the TTY leaves
  the read list, and no frame goes back on the lane (the report is
  the lane's only frame, wire spec §3.5.2); the arm is idempotent
  behind `kbd_live`, so a report arriving after the TTY's own EOF
  (P13) is a no-op.  **Honoring `StdoutClosed` ends in
  `close(1)`** — the master's own stdout is the write side of the
  caller's pipeline, so a downstream `| program` sees EOF once the
  relayed bytes (the pending, then the close) are out; the master's own
  stderr (fd `2`) is never inside the frame lane and stays available
  for the program's own error lines — the relayed stderr rides the
  separate saved-stderr sink.  **The read-side hold:** while either sink's
  pending buffer is full the channel is **out of the read side** —
  a live channel with data is indistinguishable from HUP at the
  `poll` level, so consuming it while the sinks are full would grow
  the pending buffers unbounded, and a HUP'd channel is ready on
  every `poll` (reading it then would busy-wake the loop until the
  sinks drain).  The tail — the close frames and the EOF — waits in
  the channel pipe (its own contents bound it) and is read on the
  wake after the pending has drained: the sinks' own `POLLOUT`
  entries keep the loop awake meanwhile.  `0` (EOF) → the in-flight
  frame (if any) is discarded (debug `channel EOF`); the sinks'
  pending is provably empty here (the hold), so the arm settles
  immediately — if the death is remembered the session settles on it
  (the final lines are drained, D3), otherwise **break** to the
  closeout (P18).  A read fault (neither EOF nor data) logs
  `channel read failed: <errno>` and sets the per-wake
  `channel_dead`.  A protocol error (an out-of-set code, a length
  violation) — the lane is untrusted — logs
  `channel protocol error: …`, takes the channel out of the read side,
  and the session settles on the proxy's status via (2)/P18 — once the
  slot is empty **and the sinks' pending buffers are** (the wake-end
  settle).
* **(2) proxy death (P17).** Drain the wake byte; `waitpid(WNOHANG)`:
  a status → **remembered** as the session's status (the convention:
  it exits with the remote session's status) — logged as
  `proxy exit status <n> (== remote session status)`; the loop returns
  it once the in-flight frame is out and the channel's final lines are
  drained (with the lane still in the read side, the pending drains on
  the sinks' `POLLOUT` wakes and the channel-EOF arm above then
  settles on the remembered status; with the lane protocol-dead,
  nothing is left to drain — the wake-end settle). No status (the death
  byte and the
  status must agree) → the defensive **124**.
* **(3) keyboard → `StdinData` frames (P12/P13).** The read runs
  **only on a poll-ready TTY** — and only while the outbound slot is
  empty and the death is unremembered (an unguarded read would block
  inside the loop and starve the channel-EOF and death wakes). Data →
  one `StdinData` frame prepared in the sender; it leaves across wakes
  on the channel's writability entry (a failed advance drops the frame
  without a line — the write can only fail with the proxy already
  dead, and its death wake ends the session, the closeout reporting
  the status). EOF (e.g. `</dev/null`) → the no-payload
  `StdinClosed` frame, prepared at most once (a failed advance drops
  it the same way), and the TTY leaves the poll list — the
  remote role closes the child's stdin on that frame (P7), so the
  child processes see EOF on their own standard input. A read fault
  logs `keyboard read failed: <errno>` and re-wakes (this branch is
  last; there is no flag to set).
* **The closeout (P18).** After the loop breaks on channel EOF — the
  remote's exit closed the channel, which ends the proxy — reap the proxy
  non-blockingly; if it has not reaped yet (its own teardown needs a few
  milliseconds after the channel goes), take the status with the
  program's **one permitted blocking `waitpid`**. No time-out polling
  anywhere; no signal sent at this point (a blanket signal would kill an
  ordinary proxy mid-cleanup and report that self-inflicted signal
  status as the session status). The blocking wait's premise is that
  the proxy ends with the channel (every settled session closes that
  way). The lingering-proxy contingency — a configuration in which the
  proxy never ends — leaves the master blocked in the wait
  indefinitely; the old spec's hang-kill fallback (poll, a short
  grace, `kill(2)` of our own child) is recorded, not adopted: §4.6's
  no-kill stance holds at this point too. The exit is
  `proxy exit status <n> (== remote session status)` — the master's
  single closeout line, on every settled session end.


#### 4.3.8 The master's exit paths

The table lists the four exits from the spawn onward; the
earlier-phase exits — the usage error (1, §4.3.1), the artifact
read failure (127, §4.3.2), the saved-stderr `dup(2)` failure
(1, §4.3.3) — settle before the proxy is born.

| Path | Trigger | Returned |
|---|---|---|
| A | P17 (death wake in the loop) | the proxy's status (= the remote session's status) |
| B | P18 (channel EOF, then closeout) | the proxy's status (non-blocking; blocking `wait` if not reaped) |
| C | the proxy's spawn failed | **127** |
| D | the confirmation phase | a `SpawnFault` report code, **125** (no report / domain absent), or the early-proxy-death status |

### 4.4 The remote role

The remote role is the role that *is* the session binary on the called
side: it is the one `exec`ed fileless by the helper (§3.2.1), with the
channel as plain `0`/`1`.

#### 4.4.1 The fixed probe face

Parse: `qrsh -s [-d]` — exactly one token, `-s`, or two, `-s -d`;
anything else is a usage error (one line to stderr,
`qrsh: remote: usage: qrsh -s [-d]`, exit 124 — under the real service
launch the line lands on the caller's terminal, outside the frame lane).
The process display name is set first (§4.2); debug logging is off by
default and opens under `-d`; then — **before the command handshake, so
a refused command still shows it** — the unconditional start line
`Started with arguments: <argv>`.

#### 4.4.2 The command handshake (remote side)

The only boot-phase conversation the remote role speaks; it runs
before the death pipe exists and before the child is born (§3.3,
steps a and d on the remote side):

1. Write the no-payload `Ready` frame (code `17`, zero length) — the
   remote proves it is on the lane before the master publishes the
   command frame.
   A failed write settles the refusal class at once, with its line
   (below) — no `ExecNAK` is written; the lane is gone.
2. Read the `ExecRequest` frame (blocking, in a loop — the boot
   traffic is synchronous): code `18`, the 3-byte-BE command block
   length, then exactly the promised bytes. Every read failure is a
   refusal.
3. Judge the frame, in order: the length check first — `N > 4 MiB`
   (`MAX_CMD_BLOCK`) ⇒ **refusal before any payload byte moves** —
   then the byte model (§3.3): the block must end in `0x00`; an
   empty block has no final byte at all and fails the same way;
   adjacent NULs are legal.
4. Answer with the exec reply — one no-payload frame: `ExecAck`
   (code `20`) on acceptance, `ExecNAK` (code `19`) on refusal.

Every refusal is the one class: the no-payload `ExecNAK` on the
channel, **one line to stderr** — the same line to the role's error
log — and **exit 125: no spawn report is ever sent**.  The line
names its fault: `qrsh: Ready command frame could not be written:
<io error>` (step 1), or `qrsh: master command rejected: <fault>
(steps 2–3), where `<fault>` is the read's own classification —
`unknown control frame code <n>` (a code byte outside the 17–22 set),
`wrong control frame: expected code 18, read <n>` (another control
code), `only read <n> bytes instead of 4 for the control frame
header`, `only read <n> bytes of <m> for the control frame payload`,
`I/O error <errno>`, `ExecRequest of <n> bytes exceeds the 4194304
byte cap`, or `ExecRequest is not valid: command block is not
NUL-terminated`.  The `ExecNAK` write is best-effort (its failure is
the same class: the lane is gone).  Success hands the decoded
`Vec<OsString>` — the raw bytes, never re-encoded — to the child
boot; under `-d` the debug line `Received command: <argv>` fires.

#### 4.4.3 The child boot

One fork, child-first, **parent-only-confirmed** through the err lane.
Sequence:

1. **The err lane** — opened *before* the fork: its **write end is
   CLOEXEC**, so a successful `exec` closes it automatically — the EOF
   on the read end *is* "exec succeeded". The read end is non-blocking
   from birth (the err-lane phase's death-wake branch must be able to drain it
   without blocking — a signal-death child writes nothing). Pipe
   construction or flag-plumbing failure ⇒ the boot-failure report
   class (a `SpawnFault` code `125`, message
   `cannot spawn <cmd>: <detail>`).
2. **Three session pipes** — child stdin, child stdout, child stderr.
   The child-stdin pipe's **write end is `O_NONBLOCK` from birth**
   (§4.4.6): the session's keyboard flush must never block the loop on
   a child that does not read its stdin — the child holds the read
   end (its own `0`), which stays blocking. A flag-plumbing failure is
   the boot-failure report class (message
   `cannot spawn <cmd>: composing the child failed`, process exit 124
   — as with the pipe construction and `fork` failures).
3. **`fork()`**:
   * **child side** (never returns to the loop; every tail ends in
     `_exit`): the command is non-empty (`exec` must never run on an
     empty list — the `ENOENT` class is classified before any syscall);
     `setsid()` — own session and process group (so no group-wide signal
     ever reaches the child; signals are a master-local event, §4.3.6);
     `dup2` the three pipes onto `0`/`1`/`2`, with CLOEXEC
     cleared on the kept fds so they survive `execve`; then the
     close-everything sweep over `/proc/self/fd` (listing first, closing
     the listing's own fd, then closing the rest — everything with
     number ≥ 3, **except the err-lane write end**): the user command
     inherits **no** session-parent fd — the channel's own `0`/`1`, the
     death-pipe ends, the err lane's read end, all gone; finally
     `execvp` with the handshake's decoded bytes. On exec failure with
     errno `E`, the child writes **one classified byte** on the err
     lane — `1` for `{ENOENT, EACCES, ENOEXEC}`, `2` for any other
     errno — and `_exit`s (127 for byte 1, 125 for byte 2; the byte is
     the whole report, the parent formats the message).
   * **parent side**: closes the child-side ends — and **its own copy
     of the err lane's write end** (its closing, here, and at the
     child's exec, is exactly what makes *EOF == exec succeeded*; a
     parent-held write end would keep the lane open and starve the err-lane
     of the only clean outcome); one **defensive non-blocking
     `waitpid`** right after spawn (an instant exec failure must not
     make anything wait on a quiet pipe forever); a `fork()` failure
     itself ⇒ the same boot-failure report class (process exit 124,
     §4.4.4); then the err-lane phase.

#### 4.4.4 The err-lane phase

The parent's spawn-outcome decision: `poll([err lane read, death pipe])`
— no spinning, no timeout. Whichever read is ready first, the
resolution is read off **the err lane's content**, and both branch
orders land on the same table — finite alphabet, one read settles it,
which bounds the phase by construction (D2-compliant):

| Err-lane read | Resolution |
|---|---|
| **EOF** | clean: the err lane is closed, so the exec had completed (or the child died before exec without writing a byte — indistinguishable, and settled the same way). Close the lane; **the clean report** (the no-payload `SpawnConfirmation`, §3.4); enter the session loop, which reaps the child and reports its real status if it is already dead. |
| **byte `1`** | classified "cannot execute": the report **127** — a `SpawnFault` with the code and the message `cannot execute <cmd>: no such file or directory`; **the report carries the code — the remote process exits 0**. |
| **byte `2`** | same class: the report **125**, message `cannot execute <cmd>: exec failed`; process exit 0. |
| **any other byte** | corrupt-lane-byte class: the report **125**, message `child died before exec`; process exit **124** (as with the pre-fork pipe/wiring/fork failures of §4.4.3 — the boot failures that exit nonzero). |
| EAGAIN / read fault | re-poll — the lane is momentarily empty (or the read errored); the settling event is still coming, and it may be the death wake. |

Branch order on each wake: the err-lane read is judged **first**; the
death branch runs only on a wake where the err lane is not ready, and
it starts by draining the death pipe's wake byte, then reading the err
lane against the same table (a byte the child wrote before its `_exit`
cannot be masked behind the death wake).

The parent is the **sole writer of the spawn report for the whole
remote role** — one writer per fd; the child never touches the channel `1` on
the failure path (it communicates via the err lane and then `_exit`s),
and on the successful exec the child's only fds are the three pipes.

The spawn-failure resolution, on the wire, is: the fault report (a
`SpawnFault`, code `125`/`127` + message) on the channel, an error
line in the role's log, then the remote process exits —
classified-byte rows with `0`, the corrupt-lane-byte row and the
pre-fork pipe/wiring/fork failures of §4.4.3 with `124` — and the
master reads the report and settles it (§4.3.5); the process exit,
whatever it is, is irrelevant to it.

#### 4.4.5 The spawn report

The report leaves here, at the fork decision — before the session's
`Started` line:

* **Clean resolution** — the no-payload `SpawnConfirmation` (code
  `21`) written whole, one write, on the channel stdout. A failure
  there (the master side gone) is the handler class: `the
  confirmation channel died before the session`, return **1**. On
  success: the debug line `Sent confirmation on channel 1: 0
  (clean)`, the unconditional start line `Started <cmd>`, and the session
  loop.
* **Fault resolution** — the error line in the role's log (the
  report's message, unconditional), then the `SpawnFault` (code `22`,
  payload: the `u16` code head + the message) written
  best-effort — a write failure is ignored; the report is the
  report, and the process exits with its own `process_exit`
  (§4.4.4) either way.

#### 4.4.6 The session loop

```
poll list (fixed indices — per-wake shaping, wire spec §3.5.4; the
slots are ordered as the wake order below acts on them):
    [0] channel out (fd 1) — writable, in the list only while a frame is in flight
    [1] child stdout — in the list only while the outbound slot is empty
    [2] child stderr  — likewise
    [3] death pipe
    [4] child stdin — writable while keyboard bytes are pending
        (the flush), HUP-only with nothing pending while the child
        lives (the close watch); one entry per fd — the event asked
        for changes with the pending state, never a second entry
    [5] channel in (fd 0) — in the list always; readable, or HUP-only
    while keyboard bytes are pending (one entry per fd — the event
    changes with the keyboard state, never a second entry)
wake order: in-flight advance → (1) child stdout → (2) child stderr
    → (3) child death → (3b) keyboard flush → (3c) child-stdin
    close watch → (4) channel
    (D3: wake order = drain order)
settle: once the death is remembered, the first listed wake where the
    child's lanes hold no data at the poll snapshot settles on it — a
    lane held open by a grand-child never EOFs, so this is what ends
    the session (the incident, §4.6); the poll timeout is −1 pre-death,
    0 post-death (D2)
```

The keyboard sink's pending bytes: the child-stdin write end is
`O_NONBLOCK` from spawn (§4.4.3), so a full child-stdin pipe cannot
block the loop — the framed keystrokes wait in a pending buffer and
leave on the `child_stdin_w` `POLLOUT` wake ((3b) below).  The buffer
is bounded: while it is non-empty the channel entry asks for
`POLLHUP` only (the list build — data never wakes it, while the HUP
wake still reads the channel: the EOF must be observed, and the
peer's remaining drain is bounded by the pipe's own contents) — at
most one more frame can arrive (the peer's 0-or-1 sender plus the
channel pipe's own buffer), so the buffer holds about two frames at
most.  The pending is dropped on the child's death (a dead stdin is a
dead sink — P9) and by the channel-EOF settle (the frame discards,
wire spec §3.5.4).

* **(1) child stdout, (2) child stderr (P1–P4).** At most one source
  per wake (0-or-1: a second source read of the same wake would
  overwrite the sender's slot — the stderr lane is read only when the
  stdout lane was not read on this wake).
  While a source is live and poll-ready: `read` up to `MAX_MUX_READ`.
  `0` (EOF) → close the fd, drop the lane from the live set, prepare
  the lane's close frame **once** (`StdoutClosed` / `StderrClosed`);
  data → prepare the lane's data frame (`StdoutData` / `StderrData`)
  the same way — the frame leaves on a later wake's writability
  entry. A failed advance (P10) sets the per-wake `channel_dead`
  without a line — the write can only fail with the master already
  gone, and the channel's settle reports the fate (the `channel
  closed, child still alive` line while the child lives); a read
  fault logs `child output read failed: <errno>` and sets
  `channel_dead`.
* **(3) child death (P5 — the sole reaping site the remote end
  holds):** drain the wake byte(s); `waitpid(WNOHANG)`:
  * exited with code `c` → log `child exited, status <c>`; **remember
    `c`** — the loop settles it on the first listed wake where the
    lanes hold no data at the poll snapshot;
  * signaled by `sig` → log `child exited, status -<sig>` (the
    raw sign with its minus, pre-conversion); **remember the
    signalled status** (it converts to `128 + sig` at the status point,
    §4.7);
  * no status (the death byte and the status must agree) → the
    defensive **124**.

  The pending keyboard bytes die with the child (the child's stdin is
  a dead sink — P9); a deferred close (P7) is honored with the drop.

  Abandonment: no drain, no drain-then-break, no signal to the subtree
  — the grand-children are orphaned (no `killpg`, §4.6); a lane they
  hold open never EOFs, and the settle, above, is what ends the
  session.
* **(3b) keyboard flush (the pending's write half).** One
  `write_some` of the pending remainder on the child-stdin `POLLOUT`
  wake — the sink is `O_NONBLOCK`, so a full pipe returns a short
  count instead of blocking the loop, and the flush re-wakes with the
  remainder.  A flush that completes honors the deferred close (P7) —
  close the child stdin, debug `child stdin closed by peer`.  A flush
  failure is the P9 demotion: debug `child stdin dead`, `close()` the
  sink, drop the pending, continue — never fatal — and, with the
  death unremembered, owes the child-stdin-close report ((3c)
  below).  The flush runs only while the child lives (on the death
  wake and after, the pending was already dropped by (3)).
* **(3c) child-stdin close watch (the P9 watch half).** The HUP-only
  entry on the child's stdin, with nothing pending: every reader of
  the child's stdin is gone while the child lives — the child closed
  its own stdin read end (`exec 0<&-`): debug `child closed its
  stdin`, `close()` the sink, owe the child-stdin-close report — the
  no-payload `StdinClosed` frame (code `26`, remote → master),
  prepared at the top of the next wake while the outbound slot is
  empty, emitted at most once (lane monotonicity, wire spec
  §3.5.2); the master honors it with `close(0)` and stops framing
  (§4.3.7).  The entry's own event tells it apart from the flush
  state: the writable entry (pending bytes) is (3b)'s, and a
  writable entry that wakes on the HUP resolves there as the P9
  demotion instead.  The death branch runs earlier on the same wake:
  a close coinciding with the child's exit is the death's own (the
  P5 status wins, the report is not emitted).
* **(4) channel input** — last.  Read even while a frame is in
  flight: the read lands in the keyboard buffer (or is discarded with
  the child), never in the outbound slot, so it cannot disturb the
  in-flight frame; withholding it while the slot is filled is the
  bidirectional-fill circular wait — the frame finishes only when the
  proxy receives from the channel, the proxy's pending send only when
  this read drains the ring.  The in-flight frame gets its advance
  first, at the top of the wake (D3); on the wake that ends the
  session the unfinished frame is dropped with the settle — at most
  one frame (≤ `MAX_MUX_READ`), and only in the state that would
  otherwise hang.  While keyboard bytes are pending the channel entry
  asks for `POLLHUP` only (one entry per fd — the event changes with
  the keyboard state, never a second entry): a live channel with data
  does not wake it (the queue bound — consuming it while the pending
  buffer is full would grow that buffer unbounded; a live channel
  with data is indistinguishable from HUP at the `poll` level), while
  the HUP wake still reads the channel — HUP means the peer's read
  ends are gone, the remaining drain is bounded by the channel pipe's
  own contents, and the EOF must still be observed (never reading
  would hang the session).  HUP persists once true, so the wake is
  never missed.  A keystroke is written only while the child lives —
  on the death wake and after, an inbound frame is consumed but never
  framed (the child's stdin is a dead sink; the same-wake invariant).
  The sink-death reports (codes `27/28`, master → remote — the
  master's local sinks died) close the child's matching output read
  end with no death check (wire spec §3.5.2).  The parser takes a
  chunk (≤ `MAX_MUX_READ`) and, per whole frame:
  * **`StdinClosed`** (P7): the child stdin closes **once** (debug
    `child stdin closed by peer`); with bytes pending the close is
    **deferred** to the flush (3b) — the child sees the pending bytes
    first, then the EOF.  The parser's lane monotonicity makes a
    repeat impossible — it fails the read instead (P8/P11, below);
  * **`StdinData`** (keyboard): onto the pending buffer (the flush,
    (3b), is the only writer — the write never blocks the loop); a
    frame with the sink already dropped, or the child already dead, is
    discarded, never an error;
  * **`StdoutClosed`** (code `27`, master → remote): the master's
    local stdout died — `close()` the child's stdout read end while
    the lane is open (debug `master sink 0 dead, closing stdout of
    child`); the child's next write `EPIPE`s (local pipe semantics).
    No close frame goes back on the lane — the master already knows;
    with the lane already closed (the child's stdout EOF won the
    race) the arm is a no-op.  No death check: a grand-child holding
    the pipe past the child's death `EPIPE`s at its next write too
    (the §4.6 relay-lingering case, bounded by the caller's sink);
  * **`StderrClosed`** (code `28`, master → remote): the same for
    the saved-stderr report and the child's stderr read end (debug
    `master sink 1 dead, closing stderr of child`);
  * **a code outside the set** (P8/P11 — anything but
    `23/26/27/28`: the child's data codes `24/25`, and what the
    legacy wire carried on stream 1): the read
    fails as a protocol error (lane monotonicity, wire spec
    §3.5.2) — error-log `channel protocol error: …`; **settle 124**
    while the child lives, the remembered status after it. The legacy
    "discarded silently" tolerance is retired;
  * **`0` (EOF)**: **settle** — on the remembered status if the child
    has died (the peer is simply done), on **P6's defensive 124**
    while the child lives (error-log `channel closed, child still
    alive` — the child's subtree is orphaned, never killed).  The
    pending keyboard bytes are dropped with the settle (the frame
    discards, wire spec §3.5.4).

  A channel read fault (neither EOF nor data) logs
  `channel read failed: …` and re-wakes — the branch is last, so the
  session-liveness flag has nothing left to guard; the real exits are
  the P5 death settle and the channel-EOF settle.

### 4.5 The child-boot invariants (normative)

1. The err lane is opened **before** `fork`; its write end is
   CLOEXEC — *success = its EOF* — and no explicit close dance exists
   anywhere in the child.
2. **The parent is the sole writer of the spawn report for the whole
   role.** One writer per fd (§3.5.4); the child never touches channel
   `1`; on the successful exec the child's only fds are the three
   session pipes.
3. **Error classification** mirrors the shell convention:

   | Child failure | Report code | Message | Process exit |
   |---|---|---|---|
   | `ENOENT`, `EACCES`, `ENOEXEC` from `execve` | **127** | `cannot execute <cmd>: no such file or directory` | 0 |
   | any other errno from `execve` (incl. `E2BIG`) | **125** | `cannot execute <cmd>: exec failed` | 0 |
   | a non-`{1,2}` byte at either err-lane read (corrupt lane) | **125** | `child died before exec` | **124** |

   `<cmd>` is the command list in the display form of §4.1 (quote-safe,
   ellipsized). A child that *died* without writing a byte leaves the
   lane at EOF: the err-lane phase settles clean (the session loop then reports
   the child's real status) — so the third row fires only on a genuine
   non-`{1,2}` lane byte.
4. `setsid()` runs in the child **before** `execve`: own session and
   process group; broadcast signals to the remote's own group never hit
   the child at the kernel level — and no signal crosses the channel
   any more (signals are a master-local event, §4.3.6).
5. **The close-everything sweep**: post-exec, the user command holds
   **no** fd back to the session parent — the channel's `0`/`1`, the
   death-pipe ends, the err lane's read end (assertable by counting
   `/proc/<pid>/fd` during a session, §5.5).
6. **The `SIGPIPE` reset**: the remote's own `SIGPIPE` → `SIG_IGN`
   (its per-sink demotion policy, §4.1) is inherited across the
   `fork`, and — unlike a caught handler — an *ignored* disposition
   survives the `execve`.  The child resets `SIGPIPE` to the default
   disposition **before** its `execve`, so the user command's own
   write into a gone reader (wire spec §3.5.2, codes `27`/`28` — the
   master's local sink died) ends it with the signal, exactly as a
   local pipeline ends its writer (and §4.6's orphan-EPIPE semantics
   hold for its descendants, which inherit the child's dispositions).

### 4.6 Termination semantics: orphans and signals

* **No group kill — by construction.** The program contains no
  kill of the child at all — no group kill, no single-`pid` kill:
  both candidate sites are simply absent, with no
  placeholder. P5 returns the child's status and is done; P6 returns
  124 and is done, with the child (and its subtree) orphaned in both
  cases.
  The orphans EPIPE at their next write (their stdout/stderr lose their
  read ends when the process exits) and die then, or — staying quiet —
  linger indefinitely: **the accepted case**, directly. The failure
  profile of the orphans changes once descendants hold a pty, and the
  process-group/job-control semantics a group kill would lean on are
  wanted only in that setting; when the deferred pty work returns to
  session cleanup the revisit happens in one pass (the kill
  rationale, the `setsid` discipline above, and any contingent
  cleanups together). Not a toggle.
* **In the fatal wake**: buffered final lines drain first; a
  keystroke in that same wake is never framed.
* **Ctrl-D on the master** closes the child's stdin exactly once
  (close frame `n=0`, P13/P7) and the master stops reading the TTY.
* **Signals are master-local** (ssh -T semantics, §4.3.6): no handler
  is installed on either role, no signal frame crosses the channel, and
  the remote never signals its child. A signal that reaches the
  master takes the default disposition and ends the master; the
  session settles afterward by the channel closing, and the child is
  orphaned, never killed.
* **`SIGPIPE` is ignored process-wide** (§4.1): the per-sink demotion
  policy — close and drop the sink, the loop continues — is what
  replaces it on every dead-pipe write (P9/P10/P12/P15/P16).

### 4.7 Status conversion (one point, structural)

Every terminal status of the program — the reserved codes and the
pass-through codes alike (the set `qrsh` reserves for itself is
`Exit codes.md`) — is converted **exactly once**, at the single status
point, before `exit`:

* a code decided at its call site (the reserved 125/127/124 flows above —
  126 is never a call-site code, being the proxy's own status carried
  through — P6's 124, the catch-all's 124) passes through as the code;
* a waited child status is decomposed from the POSIX wait word —
  `WIFEXITED` → the exit code itself; `WIFSIGNALED` →
  **`128 + signum`** (the shell convention; the raw value is never
  surfaced, `256 − signum` is never produced, and a conversion past
  255 folds to **1** (defensive)). The disagreement case — a death
  wake with no waitable status — settles to **124** at the loop sites
  (P5/P17), upstream of this point.

Signal deaths therefore surface as **130** (SIGINT), **137** (SIGKILL),
…. The point is structural: every loop exit, every report
settlement, every refusal, and the catch-all converge on it; there is no
exit path that bypasses it. The build deliberately declares
`panic = "unwind"` so a panic routes through the catch-all (§4.1) —
through this point — rather than past it.

### 4.8 Logging

Syslog, facility `user`, one ident per role — `qrsh.master` and
`qrsh.remote` — with the `%.3f` offset from process
start on every line. The datagram is the classic C-syslog form:
`<Priority>ident: "%.3f  <end>: <msg>"` where `<end>` is the ident's
suffix (`master`/`remote`) — journal filters key on
`SYSLOG_IDENTIFIER`.

* **Socket** — lazy, at most one per process (the socket is opened at the
  first line that needs it), a Unix dgram socket connected to
  `/dev/log` with the `journald` socket as fallback; non-blocking for
  the write, CLOEXEC so no grand-child inherits it. If it cannot be
  opened, or a send fails, the lines vanish silently — **logging never
  is a failure surface for the session**.
* **Socket override** — `QRSH_LOG_SOCK`, when set, names the one
  dgram socket the role connects to instead of the two production
  candidates: the override is exclusive (the datagrams go to that
  socket alone and never to `/dev/log`), and an override that cannot
  be reached closes logging rather than falling back. The test harness
  sets it to a private tap, so a run's syslog lines stay out of the
  machine journal (§5.5); an operator may set it to redirect a role's
  log privately. Per-process: each role reads its own environment.
* **Priority** — facility `user`; `info` (6), `debug` (7), `err` (3).
* **Emission (normative):** on **both** roles the `info` and `error`
  lines fire on the default path; the `debug` lines fire only under
  `-d`.
* **Step brackets (normative):** under `-d` each role's `Protocol`
  chain is traced — one `step <State> enter` at the top of each step,
  one `step <State> exit ok` where the chain advances, one
  `step <State> exit err` where the run settles in the step (after
  the error line that reports the failure). The terminal state's
  settle logs `step Session exit` without a suffix — the status is
  carried by `proxy exit status …` (master) / `child exited, status
  …` (remote). Each role's `Start` logs its enter **after** the
  debug flag is established (`set_debug` happens inside the step;
  without `-d` the flag is off, and the step's usage-failure exit
  predates the flag and logs no bracket). The master's
  `QrexecRunning` child branch never returns (exec or die), so its
  exit line is the parent's alone.
* **Master line inventory.** Default path: `Started with arguments …`;
  on every settled session end the single closeout line `proxy exit
  status N (== remote session status)`; the error class — the
  artifact-read failures (`cannot open the artifact …`,
  `cannot read the artifact …`, `the artifact … is empty`),
  `cannot dup stderr: …`, `cannot launch qrexec-client-vm: …`,
  the proxy-death-report lines (`proxy died,
  status …: <context>` — the closed-lane class and the wrong-frame
  class — and the 125-silence `remote sent no
  confirmation: <context>`), the readiness read-fault line (`while
  receiving the readiness frame: …`), the exec-reply read-fault
  line (`while receiving the exec reply: …`), the refusal (`remote refused the
  command`), `remote: <msg>` from a `SpawnFault`
  (or a scraped §3.2.3 residue), `proxy died before confirmation, status …`,
  `confirmation read failed: …`, `channel read failed: …`,
  `keyboard read failed: …`, and the top-level crash
  pair (§4.1). Under `-d`: the step brackets — `step <State> enter`
  and `step <State> exit ok` / `exit err` for each of `Start`,
  `ReadyForConnection`, `QrexecRunning`, `BootstrapDelivery`,
  `Handshake`, `AwaitSpawn` — plus `step Session enter` and the
  terminal `step Session exit`; `Writing the helper text into the
  other side`, `local sink N dead`, `reporting local sink N dead
  to remote`, `remote closed stream N`, `channel EOF`, `child stdin
  closed, closing local stdin`. There is no closing pair.
* **Remote line inventory.** Default path: `Started with arguments …`
  (before the handshake — a refusal still shows it); `Started <cmd>`
  after the clean report; the child-exit line — `child exited,
  status N` for an exit, `child exited, status -N` for a signal death
  (the raw sign with its minus, pre-conversion); and the error class — the
  handshake refusals, `cannot spawn <cmd>: …`,
  `cannot execute <cmd>: …`, `child died before exec`, `the
  confirmation channel died before the session`, `child output read
  failed`, `channel closed, child still alive`, `channel read
  failed`, and the top-level crash pair. Under `-d`: the step
  brackets — `step <State> enter` and `step <State> exit ok` /
  `exit err` for each of `Start`, `Parsed`, `Handshake`, `Spawn` —
  plus `step Session enter` and the terminal `step Session exit`;
  `Received command …`, `Sent confirmation…`, `child stdin closed by
  peer`, `child stdin dead`, `child closed its stdin`, `reporting
  child stdin close to master`, `master sink 0 dead, closing stdout
  of child`, `master sink 1 dead, closing stderr of child`.

Each refusal keeps its **one stderr line** to the caller's terminal
(outside the frame lane).

### 4.9 The self-pipes

There is exactly one self-pipe in the program — the SIGCHLD death
pipe, one per end (the former signal-relay pipe is gone with the
signal lane, §4.3.6). It is a pipe pair whose **write
end is non-blocking (the handler must never block) and CLOEXEC (no
grand-child inherits it)**, wired to the one-byte handler — safe to
call from a signal handler: a single `write(2)` and nothing else
(D4). The handler is installed with `SA_RESTART` (a half-interrupted
wait resumes; the `EINTR` re-loops in the wait and read primitives are
defense in depth). The write end never enters a poll list; the read
end is the uniform wake fd of the loop.

The wiring is fixed: the death pipe is **wired before the fork** on
each end (D2 — a child that dies at `exec` must still wake the loop,
and it cannot wake a handler that does not exist yet).

`signalfd(2)` stays rejected — batch semantics, mask surgery: the
language/history is no excuse to reach for the first kernel facility.

### 4.10 Trace profile

#### 4.10.1 The fileless mechanism (normative)

The remote's total on-disk footprint during the session is **one
unlinked inode**, owned by no path (§3.2.1): one private mode-0700
directory under the workspace candidate list, a staged file made 0700,
both removed **before** the session exec, with the artifact held open on
fd 3 in between. The filesystem trace is one file and one directory that
existed briefly, under no path, and no longer do, plus the ordinary
page-cache lifetime of any read file (memory level, recorded, out of
scope).

#### 4.10.2 The trace audit matrix (remote VM — the acceptance surface)

For the remote VM, by phase. "Session" = helper receipt to remote-role
process exit.

| Surface | During session | After session | Disposition |
|---|---|---|---|
| Files/dirs on any fs | one private mode-0700 directory + one file, under the §3.2.1 candidate roots — **never visible with a path after step 6** | **nothing** (inode freed at process exit) | **enforced**: §5.5 snapshot diff |
| `/proc/<pid>/comm` | `qrsh` (§4.2) | gone | enforced: §5.5 |
| `/proc/<pid>/cmdline` | `qrsh -s [-d]` — the session command is **invisible to any `ps`** (in-channel, §3.3) | gone | enforced: §5.5 |
| `/proc/<pid>/exe`, `/proc/<pid>/fd/3` | unlinked inode, `(deleted)` to any path-following viewer | gone | recorded: known per design; no exposure route |
| `/proc/<pid>/environ` | the service + template environment; the script reads nothing from it that could steer it (§3.2.2) | gone | recorded, no action |
| journal/syslog on the VM | the remote ident's line set of §4.8 — the info/error lines on the default path; the debug superset under `-d` | the same set the run produced, nothing else | **enforced**: §5.5 log-set assertion (asserted on content: the default window carries the default-path set; the `-d` window carries the superset) |
| kernel/dmesg, audit(8) | nothing notable; audit policy is a sysadmin choice | same | out of scope, recorded |
| qrexec side-records | `qubes.VMShell` service invocations on the calling side (pre-existing admin-visible class) | pre-existing | out of scope, recorded |
| User-command descendants | the orphans at session end — the documented no-`killpg` case (§4.6) | the orphaned tail / sleeper, etc. | **excluded** by design: what the *user's* command leaves behind is the user's, not the session's artifacts |
| Calling VM (master side) | ordinary installed-tool traces: its syslog, its process, its terminal | same | deliberately out of scope: the no-trace clause binds the *remote* side; the calling VM is the operator's own machine |
| Page cache | transient, bounded by the artifact size, freed by ordinary GC | decays | out of scope, recorded |

---

## 5. Implementation details

### 5.1 File layout

```
qrsh (repo root)                 the crate (Cargo.toml + Cargo.lock);
                                 the distro RPM build (qrsh.spec, cargo-rpm
                                 macros) works on this same tree
  Cargo.toml                     deps: libc (0.2 series; the committed
                                 lockfile fixes the exact version for the
                                 repo builds — 0.2.174). Nothing else.
  src/
    main.rs                      entry: SIGPIPE ignore, the process-start
                                 anchor, role dispatch, the top-level
                                 catch-all (§4.1), the single status
                                 point (§4.7 — the `Outcome` → exit-code
                                 conversion applied exactly once, before
                                 the `exit`), the display helpers
                                 (quote-safe argv, 80-char ellipsis)
    protocol.rs                  the typestate driver (§2.3 D5): the
                                 `Protocol` trait, `drive`, `Outcome`
                                 (with the §4.7 status conversion), the
                                 terminal `End` marker
    frame.rs                     the wire contract (§3): the constants
                                 (`MAX_MUX_READ`, the caps), the
                                 session frames (codes 23–28 — lay,
                                 the incremental parser, the sender
                                 and the source read, the
                                 `SessionFrame` dispatch, lane
                                 monotonicity), the control frames
                                 (codes 17–22) and the one-of-two
                                 read (`read_either`), the unframed
                                 §3.2.3 residue parse
    argv.rs                      the command codec (§3.3): NUL-joined
                                 encode (master), NUL-termination-checked
                                 decode (remote), the 4 MiB cap constant,
                                 raw Vec<OsString> pass-through
    log.rs                       the syslog emulation (§4.8): the dgram
                                 socket, the ident pair, the %.3f offset,
                                 debug lines only under `-d`
    sigpipe.rs                   the self-pipe (§4.9): the SIGCHLD
                                 death pipe — non-blocking+CLOEXEC write
                                 end, wired before the fork
    procx.rs                     the one unsafe enclosure (§5.2): every
                                 syscall and every unsafe block of the
                                 whole program
    remote.rs                    the remote role (§4.4): the fixed face,
                                 the handshake remote side, the child
                                 boot and the err-lane phase (its poll
                                 wait), the session loop
    master.rs                    the master role (§4.3): the parse, the
                                 artifact read, the helper-line
                                 generation, the proxy spawn, the
                                 confirmation phase, the session loop
  Makefile (root)                `client` (the artifact: static build,
                                 static-link check, size audit, build-
                                 log line, bin/ install), `test` (the
                                 non-Qubes suite, dual lane),
                                 `test-qubes VM=<vm>` (the Qubes matrix,
                                 dual lane), dist/rpm/srpm/install
  qrsh.spec                        the distro build recipe
  tests/                           the verification plan (§5.5)
```

One binary, both roles. The loops contain no `unsafe` — they call into
`procx` — and no allocator churn outside their bounded buffers: one
in-flight frame slot and one `64 KiB − 4` read scratch per end (the
0-or-1 increment of wire spec §3.5.4), plus the bounded pending
buffers — the remote's keyboard sink and the master's two local sinks
each hold at most about two frames, the queue bound of the
read-side hold (wire spec §3.5.4).

### 5.2 Unsafe containment

Every syscall and every `unsafe` block of the whole program lives in
`src/procx.rs` — `prctl`, `fork`, `setsid`, `setpgid`, `execvp`,
`waitpid` (both forms), `signal`, `poll`, `pipe`,
`open`/`dup`/`dup2`/`close`, `read_some`, `write_some` (the
`poll`-driven single-write primitive: the session's channel frames and
the pending sink flushes, wire spec §3.5.4), the `write_all`
partial-write loop (the boot and the log), the CLOEXEC and
`O_NONBLOCK` flag plumbing (the latter includes the session-sink
guard's restore), the two `sigaction` wiring sites, the close-everything
sweep, the syslog dgram socket, `_exit`. Each `unsafe` block carries
its invariant comment; the comments, together, are the review scope.
**Any `unsafe` block anywhere else in the crate is a review stop** —
the QA check asserts it mechanically (§5.3).

### 5.3 The QA check (code-level, machine-enforced)

The check scans `src/**/*.rs` + `Cargo.toml` only (comments **included**
for the forbidden check — the commit discipline is that a forbidden
pattern may not be *written*, even in a comment; the `tests/` directory
itself is outside the check — the harness legitimately uses the
families it forbids; the check polices the artifact, not its probe
environment). Matching is hand-rolled substring/word-boundary — no
regex crate in the repo (the forbidden check would notice).

**Forbidden — zero hits anywhere:**

```
std::thread::        spawn(           block_on          tokio
futures              async            .timeout(  |  timeout=
libc::killpg         panic = "abort"
```

(i.e. no threads, no spawns, no async runtime at all — D5; no timeout
argument form anywhere — D2; no group kill — §4.6; and the panic policy
is declared `unwind`, never `abort`.)

**Required — exactly, at the named places:**

```
poll(2)                        1 call pattern (reachable on both ends)
waitpid(WNOHANG)               7 call sites, at exactly the named places:
                               remote — defensive post-fork + the P5
                               death branch; master — defensive
                               post-fork + the proxy-death reaping +
                               confirmation early death + P17 + P18
                               closeout
                               (split: remote 2 / master 5)
blocking waitpid               1 (the master P18 closeout)
death-pipe wiring              2 (one per end)
SIGCHLD install                one per end; the wiring site singular
setsid(2)                      1 (the remote child boot)
setpgid(0, 0)                  1, in the sole wrapper — whose only
                               call site is the setpgid_self below
setpgid_self                   1 call (the master's qrexec spawn)
writev(2)                      0 — retired by the session port (the
                                session was `writev`'s only user; the
                                incremental sender is write_some-driven,
                                wire spec §3.5.4)
writev_all                     0 — retired with it (`send_frame` is
                                gone)
prctl(PR_SET_NAME)             2 calls (one per end)
unsafe blocks                  all in src/procx.rs (containment)
```

### 5.4 The build

* **Static, host-target only.** Toolchain: stable Rust; the host's
  default `gnu` target — no cross triple, no `--target` anywhere. The
  static link is forced by `RUSTFLAGS=-C target-feature=+crt-static`,
  which flips that target's dynamic-link default into a full static
  link of the host glibc; every build host (and the CI node) carries the
  `glibc-static` archives. The build verifies the artifact:
  `file` must report statically linked, and the size must be under the
  budget.
* **Size budget: 1.5 MiB** (`1_572_864` bytes per artifact) — a
  first-observed baseline is recorded per release in the build log
  (`build log: rustc <ver> | x86_64 <n> B`); approaching the budget
  means finding the cause (dependency creep, a debug-symbol leak —
  check the strip) before acceptance. Nothing the build computes is
  saved for the lane: the `N` the master publishes is the length it
  measures at run time from the artifact it reads (§4.3.2, §3.6), and
  the build-time size exists only as this budget audit.
* **Release profile:** `opt-level = 3`, `lto = "fat"`,
  `codegen-units = 1`, `strip = true`, and — declared deliberately,
  never default-inherited — `panic = "unwind"` (the §4.7 choice: a
  catch-with-abort build would bypass the single status point).
* **Dependencies:** `libc` ("0.2"; the committed lockfile fixes the repo
  builds to one exact version, 0.2.174 — the build-time supply-chain
  surface is the lockfile itself), and nothing else. The distro RPM
  build (offline by construction) re-resolves the range against the
  distro's crate registry. There is one non-production cargo target —
  the test-only fake proxy — and it is declared as a `[[bin]]` test
  artifact, outside the production `src/` tree and outside the QA
  check's production surface.
* **Install:** `make client` builds the artifact (the static-link and
  size checks above) and the build-log line; the distro install is the
  spec's `%cargo_install` with `0755` on the binary.

### 5.5 Verification

* **The fixed local remote suite** — drives the remote role over pipe
  pairs (the channel stand-in), zero Qubes: cases `t1` (both lanes,
  both close frames, code identity), `t2` (the out-of-set proof: an
  inbound frame whose code is outside the remote's expected set fails
  the read, is never delivered, and settles the defensive **124** —
  the legacy stream-1 discard is retired, wire spec §3.5.2), `t3`
  (the incident: a grand-child holds the output pipes open, yet
  the session ends `< 2 s` with the child's status — abandon-don't-
  drain), `t4` (the fatal-wake keystroke: written under the per-sink
  demotion or dropped, never fatal), `t5` (keyboard round-trip), `t6`
  (chunking over many frames, no loss), `t6b`
  (keyboard back-pressure: two one-`MAX_MUX_READ` bursts overflow a
  non-reading child's stdin — the pending flush never blocks the loop,
  and the channel EOF with the child alive settles **124**, not the
  child's status), `t7`/`t7b` (the spawn-failure
  report carries the code — process exit 0; and the `StdinClosed`
  frame — the TTY EOF analog — with the death wake beating the
  channel EOF), `t8`/`t8b`
  (the child's own stdin EOF: the report rides code `26` remote →
  master — the same code as the TTY EOF, one meaning per direction —
  owed exactly once, on the HUP-watch arm and on the pending-flush
  `EPIPE` arm alike, and the session runs on to the child's own
  exit), `t9`/`t9b` (the sink-death reports: master → remote codes
  `27`/`28` — the remote closes the child's matching read end, the
  child's next write `EPIPE`s and ends it with `SIGPIPE`, and the
  session settles on the child's status **141** (`128 + 13`)
  promptly — the relay bounded by the sink's death, no close frame
  back on the reported lane), `tsig`
  (the status convention: a signal death reports **137**, never the raw
  value), `p10` (channel-loss with a live child: bounded, no spin),
  `psn` (the display checks: mid-session `/proc/<pid>/cmdline` is exactly
  `qrsh -s -d` and `comm` is `qrsh` — the fixed runtime identity).
* **The master-side end-to-end** — the master through a fake
  `qrexec-client-vm`: the fake consumes the helper as a logical line
  (quote-state completeness re-checked at every physical-line boundary)
  and hands the proxy's remaining stdin to the command, so the whole
  delivery lane — helper, staged artifact, handshake, session — runs on
  the test machine exactly as it runs under the real service.
* **The payload-fidelity lane** — drives the raw-byte handshake directly
  against the remote role: UTF-8 fidelity (an argument with ample
  UTF-8 reaches the child byte-for-byte — the child echoes its own
  argv), the unterminated-block refusal, the empty-block refusal
  (`N = 0`), the capacity refusal (`N = 4 MiB + 1`: the `ExecNAK` at
  the frame's length check, **before any payload byte moves** — no
  spawn report follows the NAK),
  and the per-argument `E2BIG` row (announce exactly 4 MiB as one
  argument: the handshake completes, `execve` fails at the kernel
  limit — the 125 `cannot execute …` `SpawnFault` class, remote
  process exit 0).
* **The bootstrap sandbox (L1–L3)** — local end-to-end over the fake
  proxy, with the master's self-artifact as corpus by default (or `--exe`
  selecting a fixed corpus):
  * **L1** — a full session: the master's rc is the child's; the
    `StdoutData` frames carry the expected bytes; the clean report
    arrived; **post-session**, the snapshot diff under
    `/tmp`, `/var/tmp`, `/run/user/$EUID` is empty (the fileless
    unlink-before-exec, §3.2); **mid-session**, the remote's
    `/proc/<pid>/exe` reads `(deleted)`;
  * **L2** — the lane-level short-`N` tamper (the fake proxy rewrites
    the consumed line's `head -c "N"` to a smaller `N'` before handing
    it to the shell): the staged file ends short, and the length row
    fires — report **125** `bootstrap failed: length`, the master
    logs `remote: …` and exits **125**; no `execve` of a partial
    artifact. Lane-level is the *only* way this row can fire: the
    master publishes the length and the bytes from one read of its own
    artifact, so a locally short source carries the matching length and
    the row would be unreflectable — a length failure is, by
    construction, an in-stream misdelivery;
  * **L3** — the shape assertion on one frozen generated line: one
    physical line; one single-quoted region; zero inner `'`; exactly
    the substituted fields (`N` twice, plus the `-d` flag) and no
    command tail; trailing ` sh`/` sh -d`; total ≤ 4 KiB; shell-sanity
    clean; and byte-exact recomputation from the template constant.
* **The no-trace audit** — after any session: the filesystem snapshot
  diff is empty, and the log-set assertion over the run window — the
  remote ident returns **exactly** the default-path line set (content-
  checked, not absence-counted; the refusal window carries the error
  line instead), and the full superset under `-d`. The local suites
  capture the syslog datagrams through a private tap the harness
  points `QRSH_LOG_SOCK` at (§4.8), so the assertion reads the run's
  own datagrams and never the machine journal; the only process
  survivors allowed are the user-command orphans the no-`killpg` clause
  documents (§4.6). In the Qubes matrix the remote's lines come from
  the VM's journal over the session; where that journal is not
  readable from the session user, the audit reports **SKIP** — never
  fail.
* **The Qubes matrix** (requires `QUBES_TEST_VM`; without a host it
  skips, never fails) — the full master → proxy → remote → child chain
  against a real, disposable or expendable domain, rows T8–T17: the
  incident, the channel/EOF ends, the status propagation (42/137/0),
  the display checks, the bootstrap latency `< 2 s` at release artifact
  size, the no-trace audit run from inside the VM — plus T15, the
  strace no-`clone`/`vfork` threadless proof.

### 5.6 Acceptance criteria (definition of done)

* **Build check:** statically linked, lint-clean, the size within budget
  and recorded in the build log.
* **Pattern check:** the forbidden list is zero and the required counts
  hold (§5.3); `unsafe` containment verified (§5.2).
* **Probe lane:** the fixed remote suite green — all `t1`..`t9b`,
  `tsig`, `p10`, `psn` (the display checks), the master end-to-end green
  (including the child-stdin-close report's master side — the local
  stdin closed and framing stopped on the report — and the
  reader-death case: the P15 demotion plus the sink close report
  (code `27`, master → remote), the session ending promptly on the
  child's `SIGPIPE` status **141**), and the payload-fidelity lane
  green through the `E2BIG` row.
* **Bootstrap lane:** the sandbox green — L1 (the fileless
  `(deleted)` assertion and the post-session diff), L2 (the length
  negative, 125), L3 (the shape).
* **No-trace:** the audit green, both the local-sandbox post-check and
  the Qubes run, with the log-set assertions in both directions
  (default window ↔ default-path set; `-d` window ↔ superset), content-
  checked.
* **Qubes matrix:** the full matrix green — the incident and the
  channel-EOF end with the **`< 2 s`** wall criterion; the bootstrap
  latency `< 2 s` at the release-size artifact; the orphan class matches
  the no-`killpg` clause exactly (§4.6).
* **Documentation:** this specification, and its companion wire protocol
  document (`Wire protocol.md`), and the product notes (CLI, enablement,
  security rationale — the §1.4 trust model, the §4.10.2 matrix summary,
  the delivery-lane description), match the shipped behavior.
