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
work together (section 2), the exact wire between them (section 3), the
behavior of each role end to end (section 4), and the shape of the
implementation (section 5).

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
shell conventions stated in section 3.7.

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
  otherwise a usage line and exit 1). `--exe <path>` names an alternative
  artifact source (§4.3.2) and is a probe-only override.
* **Remote (pinned probe face):** `qrsh -s [-d]` — **no trailing tokens at
  all**. The session command rides the channel (§3.3), never the argv.
  Anything else is a usage error (one line to stderr, exit 1). This face
  is a *pinned contract*: the local test suites launch it verbatim and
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
   pairs alone (the pinned `-s` face), and the whole delivery lane —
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
   stream-1 output sink; wire the SIGCHLD death pipe (§2.3 D2/D4); fork.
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
4. **Command handshake.** The remote role writes the lengthless `Ready`
   frame (it proves itself on the lane before any command byte moves);
   the master reads it, then writes the `ExecRequest` frame in one
   write (code + u32-BE block length + the NUL-joined block); the
   remote judges the frame — the 4 MiB cap fires at the length check,
   before a single payload byte moves — and answers with the exec
   reply: a lengthless `ExecAck` (accepted) or `ExecNAK` (refused)
   (§3.3). A refusal is one class: the `ExecNAK` reply, one line to
   stderr, exit 125, no spawn report.
5. **Child boot (remote side).** The remote role opens the err lane,
   then forks — the err lane's CLOEXEC write end makes *EOF the success
   signal*; child: own session (`setsid`), the three session pipes into
   `0/1/2`, close the rest (session-parent fds), `execvp` the user
   command — on exec failure, one classified byte on the err lane. The
   parent's err-lane phase resolves the spawn outcome from the err lane: EOF,
   byte `1`, byte `2`, or a corrupt byte (§4.4.3, §4.4.4).
6. **Spawn report.** Exec success ⇒ the remote sends the lengthless
   `SpawnConfirmation` frame (the clean report) and the parent enters
   the loop. Exec failure ⇒ the parent (the remote role's only
   spawn-report writer) sends the `SpawnFault` frame — code
   `127`/`126` with a message; its payload (the `u16` BE report code +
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
  because the handler is installed **before** the fork. `waitpid` is
  called in exactly the named places (§5.3): per end, the defensive
  non-blocking reap(s) named in §5.3 plus the loop's death branch.
  `signalfd(2)` is rejected (batch semantics, process-wide mask surgery,
  no simpler decode): adding kernel machinery for a self-pipe that is
  already async-signal-safe and one-byte-cost is not taken.
* **D3 — Wake order = drain order.** Remote branch order: child stdout →
  child stderr → death → channel. Master branch order: channel → death →
  keyboard. Consequences: on the wake that ends the session the
  buffered final lines are delivered *before* the return; on that same
  wake no further keystroke is ever framed.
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

| End | fd | R/W | alive while |
|---|---|---|---|
| remote | channel stdin (`0`) | R | whole session |
| remote | channel stdout (`1`) | W | whole session |
| remote | child stdout | R | until EOF → close frame emitted |
| remote | child stderr | R | until EOF → close frame emitted |
| remote | child stdin | W | until close frame #0 or EPIPE drop |
| remote | death pipe read end | R | whole session |
| master | user TTY (`0`) | R | until its EOF (→ close frame #0) |
| master | channel = proxy stdout | R | until EOF (then excluded) |
| master | proxy stdin | W | until proxy death |
| master | local stdout (`1`) | W | until close frame #0 or EPIPE drop |
| master | saved stderr (`dup(2)`) | W | until close frame #1 or EPIPE drop |
| master | death pipe read end | R | whole bootstrap + session |

The write ends of the self-pipes are touched only by the installed
handlers; they never enter any poll list.

### 2.5 The event → policy table (the state machine, normative)

Every external event of the two session loops maps to exactly one row.
"Wake" = one return from `poll()`. The per-wake `channel_dead` guard is
reset at the top of every iteration (P10/P12 semantics).

| # | Event | End | Action |
|---|---|---|---|
| P1 | child stdout ready, data | remote | read up to `MAX_MUX_READ`; emit the stream-0 data frame (`send_frame` → one `writev` + partial-write loop). |
| P2 | child stdout ready, EOF | remote | `close()` the fd; drop stream 0 from the live set; emit the stream-0 close frame once. If the send itself fails (channel dead) it settles by P10. |
| P3 | child stderr ready, data | remote | P1 with stream 1. |
| P4 | child stderr ready, EOF | remote | P2 with stream 1. |
| P5 | **child death** (byte in the death pipe) | remote | drain the wake byte(s); `waitpid(WNOHANG)` — the *sole* reaping site the remote holds; log the status; **return the child's status** out of the loop. Abandon, don't drain (D1): no drain window, and the grand-children are **not killed** (no `killpg`, §4.6): they EPIPE at their next write, or, staying quiet, linger — the accepted case. |
| P6 | channel EOF while the child is alive | remote | log; **return 1**. The child and its subtree are orphaned (no `killpg`, §4.6); after the channel's read ends die, they EPIPE at their next write. |
| P7 | close frame `n=0` (peer) arrives | remote | `close()` the child stdin; drop sink 0. Later `n=0` frames (or data after close) are dropped, never errors. |
| P8 | close frame `n=1` arrives | remote | no-op — the remote holds no stream-1 sink; later `n=1` frames dropped. |
| P9 | `EPIPE` writing the child stdin | remote | debug-log; `close()` the sink; drop it; **continue**. The death wake arrives (no later than) the next `poll` and ends the session; never fatal. |
| P10 | `EPIPE` sending a frame *to the channel* | remote | error-log; set `channel_dead` — a **per-wake** flag: it skips the remaining branches of *this* wake only. The next wake re-tests: stream-EOF + child death end via P5, channel EOF ends via P6. Never keep framing into a dead channel. |
| P11 | data frame `n=1` arrives | remote | discarded silently — the stream-1 lane is retired: no signal crosses the channel any more (§4.3.6); never a signal delivery. |
| P12 | TTY data | master | stream-0 data frame to the proxy stdin; `EPIPE` ⇒ debug-log, continue — the proxy's death wake (P17) is imminent. |
| P13 | TTY EOF (Ctrl-D / hangup) | master | emit the stream-0 close frame to the proxy stdin (once); remove the TTY from the read list; the loop continues on the remaining fds. |
| P14 | local signal reaches the master | master | nothing happens — no handler is installed; the kernel's default disposition ends the master (ssh -T semantics, §4.3.6). |
| P15 | channel data | master | read into the frame accumulator; emit every whole frame: stream 0 → `write_all` to local stdout; stream 1 → `write_all` to the saved stderr. Sink write failure ⇒ `close()` + drop that sink, debug-log, continue (per-sink demotion, never fatal). |
| P16 | close frame `n=k` arrives | master | `close()` sink `k` (local stdout / saved stderr) and drop it; idempotent — a second close, and data after close, are no-ops. |
| P17 | **proxy death** (byte in the death pipe) | master | drain the wake byte(s); `waitpid(WNOHANG)` — one reaping site; the proxy exits with the remote session's status (the `qrexec-client-vm` convention); **return that status**. The loop stops feeding the proxy stdin before any EPIPE is possible. |
| P18 | channel EOF | master | emit all whole frames still accumulated (final lines first, per D3); break; then the closeout: `waitpid(WNOHANG)` — and if the proxy has not reaped yet (its channel teardown takes a few milliseconds after the channel goes), the program's **one permitted blocking** `waitpid`; return the status. |

In-wake branch ordering (mandatory): **remote** stdout → stderr → death →
channel (D3). **Master**: channel → death → keyboard.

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

The channel is one byte-stream. Everything on it is big-endian, except
where a byte is a byte. Three phases, in order: boot data (§3.2), the
command handshake (§3.3), then — after the spawn report (§3.4) — the
session frames (§3.5).

### 3.1 Normative constants

| Constant | Value | Role |
|---|---|---|
| `MAX_MUX_READ` | `128 * 1024` | one `read()` scratch bound per end; the receiver accumulates before any header decode |
| `PACKLEN` | `8` | the frame header width |
| header format | `!HbIx` | stream `u16` BE, active `i8`, payload length `u32` BE, one pad byte |
| unframed residue shape (§3.2.3) | `!H` + `!I` | retval, then message length; `6 + len(msg)` bytes total — the boot script's fault residue, scraped at the delivery position (§4.3.4 item 3) |
| `MAX_CMD_BLOCK` | `0x400_000` (4 MiB) | the `ExecRequest` frame's command block length cap (the length check, §3.3); the length passes at `≤` |
| `MAX_SPAWN_FAULT` | `0x400` (1 KiB) | the `SpawnFault` frame's payload cap (the 2-byte code head + the message); the declared length passes at `≤`, and the check fires before any payload byte is allocated (§3.4) |
| poll list bound | 8 entries | the single `poll` wait pattern's stack-array bound (asserted) |
| per-argument kernel limit | `MAX_ARG_STRLEN` (128 KiB) | the *only* per-argument limit left; it fires at `execve()` time (§3.3) |

### 3.2 The boot lane: the helper line and the delivered payload

Line 1 of the channel is **the helper** — one physical line, generated per
session — and immediately after it, with no gap, come exactly `N` bytes:
the raw bytes of the remote artifact. `N` is *published inside the
script* (it rides in two places: the `head` length and the staged-length
check). After the `N` bytes, whatever remains on the stream is the lane
the handshake and the session frames use.

#### 3.2.1 Form and the script

```
exec bash -c '<script>' sh [-d]
```

The last token of the line is `sh` (plus `-d`) — **the command is not a
helper argument**; it is delivered in-channel after the artifact (§3.3).
The script is one physical line, entirely inside the single quotes,
containing **no `'` at all and no embedded newlines** (the
`qubes.VMShell` service consumes the helper as a logical line; the absence
of any inner quote is what keeps every consumer unambiguous). In working
form, with the substitutions in angle brackets:

```
d=""; for b in /run/user/$EUID /tmp /var/tmp; do d=$(mktemp -d "$b/.bsh.XXXXXXXX" 2>/dev/null) && break; done;
[ -z "$d" ] && { printf "\000\176\000\000\000\033""bootstrap failed: workspace"; exit 126; };
head -c "<N>" >"$d/b" || { printf "\000\176\000\000\000\031""bootstrap failed: payload"; exit 126; };
chmod 700 "$d/b" || { printf "\000\176\000\000\000\033""bootstrap failed: workspace"; exit 126; };
sz=$(wc -c <"$d/b" 2>/dev/null); [ "$sz" = "<N>" ] || { printf "\000\176\000\000\000\030""bootstrap failed: length"; exit 126; };
exec 3<"$d/b";
rm -f "$d/b" || { printf "\000\176\000\000\000\033""bootstrap failed: workspace"; exit 126; };
rmdir "$d" || { printf "\000\176\000\000\000\033""bootstrap failed: workspace"; exit 126; };
exec -a "qrsh" /proc/self/fd/3 -s "$@"
```

(One physical line in the implementation, semicolon-joined; the rendering
above is display only.) The script's steps:

1. **workspace** — `mktemp -d "$b/.bsh.XXXXXXXX"` under the first
   successful candidate root, in the order `/run/user/$EUID`, `/tmp`,
   `/var/tmp`. The directory is mode 0700 by `mktemp`'s construction; the
   name is dot-prefixed (inert to `ls`) and random — the concurrent-
   session collision face is the random suffix only.
2. **stage** — `head -c "<N>" > "$d/b"` off the stream: exactly the
   `N` payload bytes; the stream continues after it.
3. **make executable** — `chmod 700 "$d/b"`. The staged file sits at
   0644 under the service's umask after the `head`; executing a normal
   file through `/proc/<pid>/fd` requires the exec bit to be set, so the
   `chmod` is normative before the exec.
4. **verify** — the staged file's byte count (`wc -c`) is checked
   against the published `N`, *before any exec* (§3.6).
5. **pin the inode** — `exec 3< "$d/b"`: the artifact open on fd 3,
   surviving the unlink.
6. **remove** — `rm -f "$d/b"; rmdir "$d"`: the path is gone, and the
   removal **precedes the session exec, full stop**. A surviving path
   violates the no-trace clause and has no business reaching the session
   binary.
7. **launch** — `exec -a "qrsh" /proc/self/fd/3 -s "$@"`: the remote role
   begins with argv exactly `qrsh -s [-d]`. From here on
   `/proc/<pid>/exe` reads the unlinked inode; no directory entry can
   reach it; at session end the process exits and the inode is freed.

The `$EUID` stays literal in the generated line: it is the shell's own
variable, expanded by the shell that runs the script on the called VM —
the master does not know (and does not need) the remote UID, and no
`id` fork is spent on it.

#### 3.2.2 Generation rules (normative)

* **One physical line.** The implementation holds the script as one
  physical-line constant; dispatch cannot split it.
* **Substitution only.** The non-literal portions are exactly two:
  `<N>` (the published length, riding in its two places) and the `-d`
  flag (the trailing ` sh -d` versus ` sh`). The script body is a
  constant; any other drift is a test failure (the machine guard is an
  in-binary runtime assertion; the test lane pins the line byte-exactly,
  L3 of §5.5). The machine guard asserts the shape: no inner `'`, no
  newline, exactly one quoted region, the trailing ` sh`/` sh -d`, total
  length ≤ 4 KiB.
* **Workspace candidates, hardcoded** — `/run/user/$EUID` (per-user tmpfs:
  private, gone with the session), then `/tmp`, then `/var/tmp`. **No
  environment override of any kind**: `TMPDIR` and friends are never
  read; the service environment is arbitrary, and a storage location
  steered by environment is an attack face with zero benefit.
* **Removal precedes execution (§3.2.1 step 6).** `rm`/`rmdir` failure
  here is a *failure* — workspace-class report 126, exit. The
  length check pins the file's presence (its count was just read off
  it), and `exec 3<` pins the inode down before it is executed.

#### 3.2.3 The script's fault protocol (normative)

All script-side failures that can still write do so as **one
unframed report** on the channel stdout — code **126** throughout
(the "other spawn failure" class, so the master surfaces it with its
`remote: <msg>` line) — and then `exit 126`.  Each report is one
`printf`: the 6-byte head with the message length in octal,
substituted in by the master at generate time, never computed by the
script, followed by the message. The message set is fixed at three
strings:

| Row | Condition | Report code | Message | Len (decimal → octal byte) |
|---|---|---|---|---|
| 1 | `mktemp`, `chmod`, `rm`, or `rmdir` failed — the workspace in any sense (creation, making executable, removal) | 126 | `bootstrap failed: workspace` | 27 → `\033` |
| 2 | `head -c "<N>"` errored (disk full, I/O). An early channel EOF instead leaves a *short* file, which row 3 catches — `head` itself exits 0 on EOF | 126 | `bootstrap failed: payload` | 25 → `\031` |
| 3 | staged length ≠ published `N` (§3.6) | 126 | `bootstrap failed: length` | 24 → `\030` |
| 4 | `exec 3<` fails to open the inode *despite* the length pre-check, or the final `exec -a` fails **after** the removals (e.g. a `noexec` mount on the workspace) | — (no lane: the shell exits on a failed redirection to `exec`; after its own failed `exec` there is no code that can run) | — | — |

Row 4 is the one un-watchable edge, *recorded* as such: the master's
delivery hits the dead lane → the proxy-death report (§4.3.4 item 3)
settles the run, *plus* the shell's stderr on the calling terminal
(actionable, because the proxy inherited the terminal). The master
never needs to distinguish rows among the 126 class for flow control:
a complete residue settles the run the same way every fault report
does (`remote: <msg>`, that code); the message is the diagnostic.

#### 3.2.4 A generated example

Artifact of `N = 1_048_576` bytes, no `-d`. The generated line is:

```
exec bash -c 'd=""; for b in /run/user/$EUID /tmp /var/tmp; do d=$(mktemp -d "$b/.bsh.XXXXXXXX" 2>/dev/null) && break; done; [ -z "$d" ] && { printf "\000\176\000\000\000\033""bootstrap failed: workspace"; exit 126; }; head -c "1048576" >"$d/b" || { printf "\000\176\000\000\000\031""bootstrap failed: payload"; exit 126; }; chmod 700 "$d/b" || { printf "\000\176\000\000\000\033""bootstrap failed: workspace"; exit 126; }; sz=$(wc -c <"$d/b" 2>/dev/null); [ "$sz" = "1048576" ] || { printf "\000\176\000\000\000\030""bootstrap failed: length"; exit 126; }; exec 3<"$d/b"; rm -f "$d/b" || { printf "\000\176\000\000\000\033""bootstrap failed: workspace"; exit 126; }; rmdir "$d" || { printf "\000\176\000\000\000\033""bootstrap failed: workspace"; exit 126; }; exec -a "qrsh" /proc/self/fd/3 -s "$@"' sh
```

The only number that varies per session is `1048576` (the length `N`, in
its two places); everything else is constant shape: one single-quoted
region, zero inner `'`, trailing ` sh` (or ` sh -d`), no command tail at
all — the session command appears on no argv anywhere.

### 3.3 The command handshake (normative)

The session command is a vector of argument bytes with **no UTF-8
check** — raw bytes end to end: the master ships exactly the bytes it was
given; the remote hands them to `execve()` unchanged. It travels on the
channel in one synchronous exchange, in the handshake's own short
control frames — before the session frame stream (§3.5) exists. The
block is the NUL-joined argv: `arg1\0arg2\0…\0argN\0` — every
argument's raw bytes plus its terminating NUL, so the block ends in NUL
by construction (`echo yes` → `echo\0yes\0`, `N = 9`). Adjacent NULs
(an empty argument) are legal.

| Step | Wire | Action |
|---|---|---|
| a | remote → 1 B | the lengthless `Ready` frame (code `17`) — the remote announces it is on the lane before any command byte moves. |
| b | master reads 1 B | `17` ⇒ continue; a read fault settles by the proxy-death report (§4.3.4 item 3) — a genuine EIO keeps its own line (code 1). |
| c | master → `5 + N` B | the `ExecRequest` frame, in one write: code `18`, `u32` big-endian `N` (the byte length of the argv block), then exactly the `N` block bytes. A failed write settles by the proxy-death report (§4.3.4 item 3). |
| d | remote → 1 B | the remote reads the frame and judges it, in order — the length check first (`N > 4 MiB`, `MAX_CMD_BLOCK`, is refused **before any payload byte is transferred**), then the byte model — and answers with the exec reply: the lengthless `ExecAck` (code `20`) on acceptance, the lengthless `ExecNAK` (code `19`) on refusal and **exit 125** (the refusal class below). |
| e | master reads 1 B | `20` ⇒ the confirmation phase (§4.3.5); `19` ⇒ the handler line `remote refused the command`, **exit 125**; a read fault settles as in step b. |

The refusals are **one class**: the lengthless `ExecNAK` reply on the
channel, one line to the caller's stderr (outside the frame lane), and
exit 125 — no spawn report is ever sent. The master's read of that NAK
is the handler line `remote refused the command` and exit 125 — the
same status the remote itself settled; a lane fault at the reply
position instead settles by the proxy-death report (§4.3.4 item 3).

The class covers every `ExecRequest` read fault:

* the block length `N > 4 MiB` (`MAX_CMD_BLOCK`) — the cap, at the
  frame's length check, before any payload byte is transferred;
* EOF before the frame is complete — the `u32` length or the promised
  `N` bytes (including `N = 0`);
* the block is **not NUL-terminated**: its final byte is not `0x00` —
  including `N = 0`, which has no final byte at all;
* a wrong code byte where `18` is expected (protocol violation).

The only per-argument limit that remains is the kernel's own
`MAX_ARG_STRLEN` at `execve()` time; an overlong argument surfaces as the
ordinary spawn-failure report (§4.4.4) — by design: the wire keeps
every byte the user typed, and the kernel is the judge.

After the handshake the channel carries only the spawn report and the
session frame stream. The remote role never parses any other preamble:
the handshake is the only boot-phase conversation it speaks — it
opens with the remote's `Ready` frame, and a remote that never
arrives simply reads as a channel EOF at that first read, settling the
master by the proxy-death report (§4.3.4 item 3).

### 3.4 The spawn report (normative)

Once the remote is the session binary (the fileless exec of §3.2.1 step 7),
its parent — the sole writer of the spawn report for the whole remote
role — reports the spawn outcome on the channel, after the exec reply
and before any session frame, as one of two control frames read as a
one-of-two:

* the lengthless `SpawnConfirmation` (code `21`) — one byte on the wire,
  no message;
* the `SpawnFault` (code `22`) — the code byte, a `u32` big-endian
  payload length, then the payload: a `u16` big-endian report code
  followed by the message (`7 + len(msg)` bytes on the wire).

The report is a full-or-error unit — one writer, written completely,
never partial. Report codes:

* `0` (the lengthless `SpawnConfirmation`) — **clean**: `exec` succeeded,
  the child is the user command; the session starts.
* `127` — the child's classified "cannot execute" byte
  (`ENOENT`/`EACCES`/`ENOEXEC`; message `cannot execute <cmd>: no such
  file or directory`).
* `126` — every other exec failure (message
  `cannot execute <cmd>: exec failed`); the remote's pre-fork spawn
  failures of §4.4.3 (message `cannot spawn <cmd>: …`); and the
  corrupt-lane-byte class (message `child died before exec`).

The `SpawnFault` payload is capped at `MAX_SPAWN_FAULT` (1 KiB): a
declared length above the cap is refused **at the length check,
before any payload byte is transferred**, and settles on the master
as the `125` no-report class (§4.3.5).  The bound is a
reader-side allocation check — the live messages are display-bounded
(the ellipsized command is 80 characters) and fit with room to
spare.

The **unframed** report — `u16 retval` (big-endian), `u32 len(msg)
(big-endian), `msg`, `6 + len(msg)` bytes — survives on the wire in
exactly one place: the boot script's §3.2.3 fault residue, which
lands on the lane before the handshake (code `126`, the row's fixed
message string) and is scraped by the master at the delivery position
(§4.3.4 item 3) — the one position where it is readable whole; a
complete residue settles on its own code through the `remote: <msg>`
line, the same settlement a `SpawnFault` receives.

Master consumption (all-or-nothing, with the TTY still out of the read
list; §4.3.5): there is no accumulator and no seed —
the read is the one-of-two:

* **clean report ⇒ the session starts**;
* **fault report ⇒ log `remote: <msg>`, terminate with the report's
  code**;
* **no report — EOF on the lane before the frame is complete, a wrong
  code byte, a `SpawnFault` refused at its length check, or a
  truncated payload ⇒ log `remote sent no confirmation: channel
  closed`, terminate with `125`** — "domain does not exist / the
  service did not report", including the row-4 non-covered edges
  (§3.2.3) where the calling terminal gets the shell's stderr detail.

### 3.5 Multiplex frames

#### 3.5.1 The header

Eight bytes, `!HbIx`: stream number `n` (`u16` big-endian), the `active`
flag (one byte, `1 = data`, `0 = "close your sink n"`), payload length
`ln` (`u32` big-endian), one pad byte (zero on the wire).

* `active = 1` ⇒ exactly `ln` payload bytes follow;
* `active = 0` ⇒ no payload — a **close frame**: the consumer closes —
  and drops — sink `n`. A close frame is sent **at most once per
  stream**, and no data frame follows it on that stream.

#### 3.5.2 Stream numbering

| Direction | Stream 0 | Stream 1 |
|---|---|---|
| master → remote | user keyboard (the TTY) | **not used** — no signal lane crosses the channel (§4.6); an inbound stream-1 frame is discarded silently |
| remote → master | child **stdout** | child **stderr** |

Unknown stream numbers are dropped silently at the demux.

#### 3.5.3 Byte-level examples

Master sending one keystroke `\n` (stream 0):

```
00 00 | 01 | 00 00 00 00 01 | 00 | 0a
  !H   !b     !I            !x   payload
```

Stream-0 close frame: `00 00 | 00 | 00 00 00 00 00 | 00`

#### 3.5.4 Framing rules (mandatory)

* **Header + payload leave in one `writev`**, with a partial-write loop.
  A close frame is an 8-byte header written whole. A failed write may
  never tear the header from its payload.
* **Reception is the frame accumulator**, never "read 8 bytes, then read
  `ln`": one `poll` wake plus one `read(MAX_MUX_READ)` may free any
  number of bytes, possibly straddling frame boundaries; a whole frame
  exists before any header decode.
* **Repeatedly-arriving close frames** (or data after a close) for the
  same stream are **no-ops, never errors**; the discipline is enforced by
  the call sites, which carry the live-set, exactly once per stream.
* **One writer per fd, enforced by construction:** every outgoing edge on
  each end (channel write, child stdin, local sinks) is touched by
  exactly one code path per wake — the loops are single-threaded by
  construction (D5).

### 3.6 Length integrity

The helper line publishes `N` — the byte count of the artifact's
payload — in decimal, in its two places (§3.2.1). The script reads
exactly `N` bytes off the stream and verifies the staged file's byte
count **before** any exec. What the check buys:

* a truncated delivery fails at the check, not at `execve` — an early
  channel EOF leaves a *short* file (`head -c N` exits 0 on EOF), and the
  file never reaches the loader half-written;
* the length is measured by the master at run time, from the artifact
  it is streaming (its own binary by default, §4.3.2) — no build-time
  length feeds the lane; the build-time size audit (§5.4) serves the
  budget only, and it is what lets an operator check the master's
  published length per release;
* nothing beyond the lane boundary re-verifies: the length check is the
  boundary the channel crosses into, and everything inside it is under
  the session's own control.

*Recorded limit:* the check is on length, not on content — a delivery of
exactly `N` bytes whose content differs from the artifact is not
distinguished from the genuine one. The check defends the lane against a
truncated (mis-counted) delivery, not against a full-length content
substitution; read with §1.4, it does not protect against the master.

### 3.7 Exit codes (status classes, normative)

Every terminal status of either role resolves to one of:

| Status | Meaning |
|---|---|
| **125** | *no report / refusal*: no spawn report — the lane's EOF before the frame is complete, a wrong code byte at the report position, a `SpawnFault` refused at its length check, a truncated report payload (domain absent, the service did not report — including the dead boot channel with no §3.2.3 residue to scrape); the command-handshake refusal class (length check, premature EOF, non-NUL-terminated block, wrong code byte) — the remote answers `ExecNAK` and exits 125, and the master's read of that NAK settles 125; the proxy-death report's not-yet-reaped arm (§4.3.4 item 3). |
| **126** | *other spawn failure*: the remote child's classified "other errno" exec failure, the remote's pre-fork spawn failures (`cannot spawn <cmd>: …`), and the remote's corrupt-lane-byte boot class; and every boot-script fault row on the called side (§3.2.3), which the master settles as its own 126 through the `remote: <msg>` line. |
| **127** | *cannot execute*: the remote child's `ENOENT`/`EACCES`/`ENOEXEC` class (message `cannot execute <cmd>: no such file or directory`); the master's own proxy-spawn failure (fork/exec/wiring); and the master's artifact read failure (its `open`/`read` of the deliverable). |
| the child's own code | a clean session: the waited child's (remote) or proxy's (master) `WIFEXITED` code, carried end to end. |
| **128 + signum** | signal death, converted once at the status point (§4.7): 130 for SIGINT, 137 for SIGKILL, … Never the raw negative, never `256 − signum`. |
| **1** | the defensive-default class: usage errors (either face); the remote's channel-EOF-with-live-child (P6); the remote's confirmation-channel death before the session (§4.4.5); the master's saved-stderr dup failure and confirmation-phase read fault (§4.3.3/§4.3.5); defensive status disagreements (death wake with no waitable status, P5/P17); and the top-level catch-all (an unhandled panic, §4.1). |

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
   * exit **1** through the single status point.

The role is recomputed from argv by the catch-all (the unwind happened
inside or around dispatch; the role is always knowable from argv alone).

The display helpers used by the lines above are quote-safe renderings of
argv — tokens outside the ASCII word set plus `@%+=:,./-` are
single-quoted with each inner quote escaped, and the joined tail is
ellipsized at 80 characters — **display only, never load-bearing**.

### 4.2 Process display (fixed surface)

* Each role, at its start, sets the kernel process name
  (`prctl(PR_SET_NAME)`) to **`qrsh`** — the same name on both ends.
  The pinned display is **`qrsh`** in `/proc/<pid>/comm`; the kernel's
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
command argument** required (empty ⇒ usage line, exit 1). The VM name and
the command arguments are **raw bytes** (arbitrary argv is legal; no
UTF-8 check: overlong or awkward tokens are the kernel's to judge at
`execve()` time, not the wire's). Usage line:
`qrsh: master: usage: qrsh [-d] [--exe <path>] <vm> <cmd...>`.

#### 4.3.2 The artifact read

The deliverable is, by default, **the running binary itself**:
`open("/proc/self/exe", O_RDONLY | O_CLOEXEC | O_NOCTTY)`, drained to the
end. Under `--exe <path>` the named file is read instead (arbitrary bytes
in the path; `open(2)` is the only check) — a probe-only override that
pins the corpus for the local bootstrap sandbox. Any miss — open
failure, read failure, or an empty file — is the "cannot execute" class:
one error line and exit **127**, before the proxy is born. The artifact's length `N` — the byte count of exactly this read,
measured at run time, with no build-time length saved for it — is the
number the helper line publishes (§3.2).

#### 4.3.3 The proxy spawn

`qrexec-client-vm <vm> qubes.VMShell`, the master's **only direct
child**:

1. `dup(2)` keeps a saved stderr — the stream-#1 output sink — with the
   original stderr untouched; its failure is `cannot dup stderr:
   <errno>`, **exit 1**.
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
   * at the **readiness position** the master reads the lengthless
     `Ready` (code `17`) — the remote proves itself on the lane
     before any command byte moves;
   * at the **exec-request position** the master writes the
     `ExecRequest` frame in one write (code `18`, the u32-BE command
     block length, the NUL-joined block) — the length check and the
     byte-model judgment are the remote's (§3.3 step d);
   * at the **exec-reply position** the master reads the one-of-two:
     the lengthless `ExecAck` (`20`) continues into the
     confirmation phase (§4.3.5); the `ExecNAK` (`19`) is the
     handler line `remote refused the command`, exit 125.
   Each position's lane-fault class — a closed lane (EOF, a write
   failure), a wrong code byte — settles by the proxy-death report
   below (item 3) with a context naming the position and the lane
   state; only a genuine EIO settles on its own line (code 1).  The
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
   line (code 1).  The §3.2.3 residue is scraped at exactly one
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
log `confirmation read failed: <errno>` and **return 1**.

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
and no signal frames — the master speaks stream 1 of its lane for no
traffic (§3.5.2). The remote end of the channel sits in its own
session (§4.4.3), so the TTY's signals never reach the remote child
directly either. The only signal wiring anywhere in the program is the
death pipe's `SIGCHLD` handler (§4.9).

#### 4.3.7 The session loop

```
poll list (reshapes per wake):
    [ proxy_stdout ]
    + [ TTY ]  while kbd_live
    + [ death_pipe_rd ]
branch order: (1) channel demux → (2) proxy death → (3) keyboard   (D3)
```

* **(1) channel → local sinks (P15/P16).** `read` up to
  `MAX_MUX_READ`; `0` (EOF) → emit every accumulated whole frame (final
  lines first) and **break** (P18); data → accumulate then emit every
  whole frame: stream 0 → `write_all` to the local stdout; stream 1 →
  `write_all` to the saved stderr; a failed data write closes and drops
  that sink (debug `local sink <n> dead`) and the loop continues; a
  close frame closes its sink once (debug `remote closed stream <n>`),
  idempotently.  **Honoring a stream-0 close frame is `close(1)`** —
  the master's own stdout is the write side of the caller's pipeline,
  so a downstream `| program` sees EOF the moment the remote child's
  stdout closes; the master's own stderr (fd `2`) is never inside the
  frame lane and stays available for the program's own error lines —
  the relayed stderr rides the separate saved-stderr sink, which a
  stream-1 close frame closes (`close(saved_stderr)`).  A read fault
  (neither EOF nor data) logs `channel read failed: <errno>` and sets
  the per-wake `channel_dead`.
* **(2) proxy death (P17).** Drain the wake byte; `waitpid(WNOHANG)`:
  a status → the session ends with **the proxy's status** (the
  convention: it exits with the remote session's status) — logged as
  `proxy exit status <n> (== remote session status)`; no status (the
  death byte and the status must agree) → the defensive **1**.
* **(3) keyboard → stream-0 frames (P12/P13).** The read runs **only on
  a poll-ready TTY** (an unguarded read would block inside the loop and
  starve the channel-EOF and death wakes). Data → one stream-0 data
  frame (a failure logs `stdin frame failed`; the proxy is dying, and
  its death wake ends the session). EOF (e.g. `</dev/null`) → the
  stream-0 close frame, sent at most once (a failure logs `stdin close
  frame failed`), and the TTY leaves the poll list — the remote role
  closes the child's stdin on that frame (P7), so the child processes
  see EOF on their own standard input. A read fault logs `keyboard read
  failed: <errno>` and re-wakes (this branch is last; there is no flag
  to set).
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

#### 4.4.1 The pinned probe face

Parse: `qrsh -s [-d]` — exactly one token, `-s`, or two, `-s -d`;
anything else is a usage error (one line to stderr,
`qrsh: remote: usage: qrsh -s [-d]`, exit 1 — under the real service
launch the line lands on the caller's terminal, outside the frame lane).
The process display name is set first (§4.2); debug logging is off by
default and opens under `-d`; then — **before the command handshake, so
a refused command still shows it** — the unconditional start line
`Started with arguments: <argv>`.

#### 4.4.2 The command handshake (remote side)

The only boot-phase conversation the remote role speaks; it runs
before the death pipe exists and before the child is born (§3.3,
steps a and d on the remote side):

1. Write the lengthless `Ready` frame (code `17`) — the remote proves
   it is on the lane before the master publishes the command frame.
   A failed write settles the refusal class at once, with its line
   (below) — no `ExecNAK` is written; the lane is gone.
2. Read the `ExecRequest` frame (blocking, in a loop — the boot
   traffic is synchronous): code `18`, the u32-BE command block
   length, then exactly the promised bytes. Every read failure is a
   refusal.
3. Judge the frame, in order: the length check first — `N > 4 MiB`
   (`MAX_CMD_BLOCK`) ⇒ **refusal before any payload byte moves** —
   then the byte model (§3.3): the block must end in `0x00`; an
   empty block has no final byte at all and fails the same way;
   adjacent NULs are legal.
4. Answer with the exec reply — one lengthless frame: `ExecAck`
   (code `20`) on acceptance, `ExecNAK` (code `19`) on refusal.

Every refusal is the one class: the lengthless `ExecNAK` on the
channel, **one line to stderr** — the same line to the role's error
log — and **exit 125: no spawn report is ever sent**.  The line
names its fault: `qrsh: Ready command frame could not be written:
<io error>` (step 1), or `qrsh: master command rejected: <fault>
(steps 2–3), where `<fault>` is the read's own classification —
`EOF before command code was read`, `unknown control frame code
<n>` (a code byte outside the 17–22 set), `wrong control frame:
expected code 18, read <n>` (another control code), `only read <n>
bytes instead of 4 for the control frame size`, `only read <n> bytes
of <m> for the control frame payload`, `I/O error <errno>`,
`ExecRequest of <n> bytes exceeds the 4194304 byte cap`, or
`ExecRequest is not valid: command block is not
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
   class (a `SpawnFault` code `126`, message
   `cannot spawn <cmd>: <detail>`).
2. **Three session pipes** — child stdin, child stdout, child stderr.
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
     errno — and `_exit`s (127 for byte 1, 126 for byte 2; the byte is
     the whole report, the parent formats the message).
   * **parent side**: closes the child-side ends — and **its own copy
     of the err lane's write end** (its closing, here, and at the
     child's exec, is exactly what makes *EOF == exec succeeded*; a
     parent-held write end would keep the lane open and starve the err-lane
     of the only clean outcome); one **defensive non-blocking
     `waitpid`** right after spawn (an instant exec failure must not
     make anything wait on a quiet pipe forever); a `fork()` failure
     itself ⇒ the same boot-failure report class (process exit 1,
     §4.4.4); then the err-lane phase.

#### 4.4.4 The err-lane phase

The parent's spawn-outcome decision: `poll([err lane read, death pipe])`
— no spinning, no timeout. Whichever read is ready first, the
resolution is read off **the err lane's content**, and both branch
orders land on the same table — finite alphabet, one read settles it,
which bounds the phase by construction (D2-compliant):

| Err-lane read | Resolution |
|---|---|
| **EOF** | clean: the err lane is closed, so the exec had completed (or the child died before exec without writing a byte — indistinguishable, and settled the same way). Close the lane; **the clean report** (the lengthless `SpawnConfirmation`, §3.4); enter the session loop, which reaps the child and reports its real status if it is already dead. |
| **byte `1`** | classified "cannot execute": the report **127** — a `SpawnFault` with the code and the message `cannot execute <cmd>: no such file or directory`; **the report carries the code — the remote process exits 0**. |
| **byte `2`** | same class: the report **126**, message `cannot execute <cmd>: exec failed`; process exit 0. |
| **any other byte** | corrupt-lane-byte class: the report **126**, message `child died before exec`; process exit **1** (as with the pre-fork pipe/wiring/fork failures of §4.4.3 — the boot failures that exit nonzero). |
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
`SpawnFault`, code `126`/`127` + message) on the channel, an error
line in the role's log, then the remote process exits —
classified-byte rows with `0`, the corrupt-lane-byte row and the
pre-fork pipe/wiring/fork failures of §4.4.3 with `1` — and the master
reads the report and settles it (§4.3.5); the process exit,
whatever it is, is irrelevant to it.

#### 4.4.5 The spawn report

The report leaves here, at the fork decision — before the session's
`Started` line:

* **Clean resolution** — the lengthless `SpawnConfirmation` (code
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
poll list (fixed indices):
    [0] channel (fd 0)
    [1] child stdout
    [2] child stderr
    [3] death pipe
branch order: (1) child stdout → (2) child stderr → (3) child death
    → (4) channel                     (D3: wake order = drain order)
```

* **(1) child stdout, (2) child stderr (P1–P4).** Per stream, while it
  is live and poll-ready: `read` up to `MAX_MUX_READ`.
  `0` (EOF) → close the fd, drop the stream from the live set, emit the
  stream's close frame **once** (a send failure logs
  `can't close stream <n> frame`, sets the per-wake `channel_dead`);
  data → `send_frame` (stream `0`/`1`, active) — a send failure (P10)
  logs `channel write failed` and sets `channel_dead`; a read fault
  logs `child output read failed` and sets `channel_dead`.
* **(3) child death (P5 — the sole reaping site the remote end
  holds):** drain the wake byte(s); `waitpid(WNOHANG)`:
  * exited with code `c` → log `child exited, status <c>`; **return
    `c`**;
  * signaled by `sig` → log `child exited, status -<sig>` (the
    raw sign with its minus, pre-conversion); **return the
    signalled status** (it converts to `128 + sig` at the status point,
    §4.7);
  * no status (the death byte and the status must agree) → the
    defensive **1**.

  Abandonment: no drain, no drain-then-break, no signal to the subtree —
  the grand-children are orphaned (no `killpg`, §4.6).
* **(4) channel input** — last: any keystroke in the fatal wake is never
  framed (the same-wake invariant, D3). `0` (EOF) → **P6**: log
  `channel closed, child still alive`; **return 1** — the child's
  subtree is orphaned, never killed. Data → feed the frame accumulator
  and, per whole frame:
  * **close frame `n=0`** (P7): close the child stdin **once**;
    repeated closes are no-ops, never errors (debug
    `child stdin closed by peer`);
  * **close frame `n=1`** (P8): no-op — the remote holds no
    stream-1 sink;
  * **data `n=0`** (keyboard): `write_all` to the child stdin under the
    EPIPE demotion contract (P9) — a failure closes and drops the sink
    and the loop continues, never fatal (debug `child stdin dead`); a
    stream-0 frame with the sink already dropped is discarded, never an
    error;
  * **data `n=1`** (P11): discarded silently — no signal lane crosses
    the channel any more (§4.3.6); never a signal delivery;
  * **other stream numbers**: discarded silently.

  A channel read fault (neither EOF nor data) logs
  `channel read failed` and re-wakes — the branch is last, so the
  session-liveness flag has nothing left to guard; the real exits are
  the P5 death wake and the P6 channel EOF.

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
   | any other errno from `execve` (incl. `E2BIG`) | **126** | `cannot execute <cmd>: exec failed` | 0 |
   | a non-`{1,2}` byte at either err-lane read (corrupt lane) | **126** | `child died before exec` | **1** |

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

### 4.6 Termination semantics: orphans and signals

* **No group kill — by construction.** The program contains no
  kill of the child at all — no group kill, no single-`pid` kill:
  both candidate sites are simply absent, with no
  placeholder. P5 returns the child's status and is done; P6 returns 1
  and is done, with the child (and its subtree) orphaned in both cases.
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

Every terminal status of the program is converted **exactly once**, at
the single status point, before `exit`:

* a code decided at its call site (the 125/126/127/1 flows above, P6's
  1, the catch-all's 1) passes through as the code;
* a waited child status is decomposed from the POSIX wait word —
  `WIFEXITED` → the exit code itself; `WIFSIGNALED` →
  **`128 + signum`** (the shell convention; the raw value is never
  surfaced, `256 − signum` is never produced, and a conversion past
  255 folds to the defensive **1**). The disagreement case — a death
  wake with no waitable status — settles to **1** at the loop sites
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
* **Priority** — facility `user`; `info` (6), `debug` (7), `err` (3).
* **Emission (normative):** on **both** roles the `info` and `error`
  lines fire on the default path; the `debug` lines fire only under
  `-d`.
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
  pair (§4.1). Under `-d`: `Writing the helper text into the other
  side`, `local sink N dead`, `remote closed stream N`, `channel EOF`,
  `stdin frame failed`, `stdin close frame failed`. There is no
  closing pair.
* **Remote line inventory.** Default path: `Started with arguments …`
  (before the handshake — a refusal still shows it); `Started <cmd>`
  after the clean report; the child-exit line — `child exited,
  status N` for an exit, `child exited, status -N` for a signal death
  (the raw sign with its minus, pre-conversion); and the error class — the
  handshake refusals, `cannot spawn <cmd>: …`,
  `cannot execute <cmd>: …`, `child died before exec`, `the
  confirmation channel died before the session`, `channel write
  failed`, `can't close stream N frame`, `child output read failed`,
  `channel closed, child still alive`, `channel read failed`, and the
  top-level crash pair. Under `-d`: `Received command …`, `Sent
  confirmation…`, `child stdin closed by peer`, `child stdin dead`.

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
both removed **before** the session exec, with the artifact pinned on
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
| journal/syslog on the VM | the remote ident's line set of §4.8 — the info/error lines on the default path; the debug superset under `-d` | the same set the run produced, nothing else | **enforced**: §5.5 journal-set diff (asserted on content: the default window carries the default-path set; the `-d` window carries the superset) |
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
                                 lockfile pins the exact version for the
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
                                 (`MAX_MUX_READ`, the caps), the session
                                 frame header lay/decode, the frame
                                 accumulator, send_frame (one writev),
                                 the control frames (codes 17–22) and
                                 the one-of-two read (`read_either`),
                                 the unframed §3.2.3 residue parse
    argv.rs                      the command codec (§3.3): NUL-joined
                                 encode (master), NUL-termination-checked
                                 decode (remote), the 4 MiB cap constant,
                                 raw Vec<OsString> pass-through
    log.rs                       the syslog emulation (§4.8): the dgram
                                 socket, the ident pair, the %.3f offset,
                                 the info/error-debug gating
    sigpipe.rs                   the self-pipe (§4.9): the SIGCHLD
                                 death pipe — non-blocking+CLOEXEC write
                                 end, wired before the fork
    procx.rs                     the one unsafe enclosure (§5.2): every
                                 syscall and every unsafe block of the
                                 whole program
    remote.rs                    the remote role (§4.4): the pinned face,
                                 the handshake remote side, the child
                                 boot and the err-lane phase (`gate`),
                                 the session loop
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
`procx` — and no allocator churn outside their bounded buffers (one
frame accumulator and one 128 KiB read scratch per end).

### 5.2 Unsafe containment

Every syscall and every `unsafe` block of the whole program lives in
`src/procx.rs` — `prctl`, `fork`, `setsid`, `setpgid`, `execvp`,
`waitpid` (both forms), `signal`, `poll`, `writev`, `pipe`,
`open`/`dup`/`dup2`/`close`, `read`/`write` partial-write loops, the
CLOEXEC flag plumbing, the two `sigaction` wiring sites, the
close-everything sweep, the syslog dgram socket, `_exit`. Each `unsafe`
block carries its invariant comment; the comments, together, are the
review scope. **Any `unsafe` block anywhere else in the crate is a
review stop** — the QA check asserts it mechanically (§5.3).
PLACEHOLDER_NO_MATCH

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
writev(2)                      1 syscall site (the send_frame path)
writev_all                     1 call (send_frame alone drives it)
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
* **Dependencies:** `libc` ("0.2"; the committed lockfile pins the repo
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

* **The pinned local remote suite** — drives the remote role over pipe
  pairs (the channel stand-in), zero Qubes: cases `t1` (both streams,
  both close frames, stream identity), `t2` (the discarded-frame proof:
  an inbound stream-1 frame is discarded, never delivered), `t3`
  (the incident: a grand-child pins the output pipes, yet
  the session ends `< 2 s` with the child's status — abandon-don't-
  drain), `t4` (the fatal-wake keystroke: written under the per-sink
  demotion or dropped, never fatal), `t5` (keyboard round-trip), `t6`
  (chunking over many frames, no loss), `t7`/`t7b` (the spawn-failure
  report carries the code — process exit 0; and the stream-0
  close frame with the death wake beating the channel EOF), `tsig`
  (the status convention: a signal death reports **137**, never the raw
  value), `p10` (channel-loss with a live child: bounded, no spin),
  `psn` (the display pins: mid-session `/proc/<pid>/cmdline` is exactly
  `qrsh -s -d` and `comm` is `qrsh` — the pinned runtime identity).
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
  limit — the 126 `cannot execute …` `SpawnFault` class, remote
  process exit 0).
* **The bootstrap sandbox (L1–L3)** — local end-to-end over the fake
  proxy, with the master's self-artifact as corpus by default (or `--exe`
  pinning a fixed corpus):
  * **L1** — a full session: the master's rc is the child's; the
    stream-0 frames carry the expected bytes; the clean report
    arrived; **post-session**, the snapshot diff under
    `/tmp`, `/var/tmp`, `/run/user/$EUID` is empty (the fileless
    unlink-before-exec, §3.2); **mid-session**, the remote's
    `/proc/<pid>/exe` reads `(deleted)`;
  * **L2** — the lane-level short-`N` tamper (the fake proxy rewrites
    the consumed line's `head -c "N"` to a smaller `N'` before handing
    it to the shell): the staged file ends short, and the length row
    fires — report **126** `bootstrap failed: length`, the master
    logs `remote: …` and exits **126**; no `execve` of a partial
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
  diff is empty, and the journal assertion over the run window — the
  remote ident returns **exactly** the default-path line set (content-
  checked, not absence-counted; the refusal window carries the error
  line instead), and the full superset under `-d`; the only process
  survivors allowed are the user-command orphans the no-`killpg` clause
  documents (§4.6). Where the journal is not readable from the test
  user, the audit reports **SKIP** — never fail.
* **The Qubes matrix** (requires `QUBES_TEST_VM`; without a host it
  skips, never fails) — the full master → proxy → remote → child chain
  against a real, disposable or expendable domain, rows T8–T17: the
  incident, the channel/EOF ends, the status propagation (42/137/0),
  the display pins, the bootstrap latency `< 2 s` at release artifact
  size, the no-trace audit run from inside the VM — plus T15, the
  strace no-`clone`/`vfork` threadless proof.

### 5.6 Acceptance criteria (definition of done)

* **Build check:** statically linked, lint-clean, the size within budget
  and recorded in the build log.
* **Pattern check:** the forbidden list is zero and the required counts
  hold (§5.3); `unsafe` containment verified (§5.2).
* **Probe lane:** the pinned remote suite green — all `t1`..`t7b`,
  `tsig`, `p10`, `psn` (the display pins), the master end-to-end green,
  and the payload-fidelity lane green through the `E2BIG` row.
* **Bootstrap lane:** the sandbox green — L1 (the fileless
  `(deleted)` assertion and the post-session diff), L2 (the length
  negative, 126), L3 (the shape).
* **No-trace:** the audit green, both the local-sandbox post-check and
  the Qubes run, with the journal-set assertions in both directions
  (default window ↔ default-path set; `-d` window ↔ superset), content-
  checked.
* **Qubes matrix:** the full matrix green — the incident and the
  channel-EOF end with the **`< 2 s`** wall criterion; the bootstrap
  latency `< 2 s` at the release-size artifact; the orphan class matches
  the no-`killpg` clause exactly (§4.6).
* **Documentation:** this specification, and the product notes
  (CLI, enablement, security rationale — the §1.4 trust model, the
  §4.10.2 matrix summary, the delivery-lane description), match the
  shipped behavior.
