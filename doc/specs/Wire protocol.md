# Wire protocol of `qrsh`

Status: **normative**. This document specifies the wire between the two
roles of `qrsh` — the exact byte stream on the channel: the boot lane,
the command handshake, the spawn report, and the session's multiplex
frames. It is the program's protocol specification, extracted from
`Main specification.md` (same directory); that document's section 3 is
a pointer to this file. The sections below keep the `§3.x` numbering
the main specification uses, so the `§3.x` references throughout the
main specification and the source comments — where this document is
named "the wire spec" — name sections of this file. References here to
sections outside the `§3.x` range name sections of the main
specification.

## The session, step by step

One session, from channel open to channel close, at both ends. The left
lifeline is the master — the calling VM's `qrsh`, whose only child is
the `qrexec-client-vm` proxy; the channel is the proxy's stdio pair.
The right lifeline begins as the called VM's `qubes.VMShell` service —
a bash running the delivered helper line — and becomes the fileless
remote role at the helper's final `exec`. Numbered arrows are wire
traffic; the notes beside the lifelines are each end's own work.
Steps 1–2 are unframed boot bytes; steps 3–6 are the control frames —
one raw code byte each, except `ExecRequest` and `SpawnFault`, which
carry a 3-byte BE length before their payload; only from step 7 on does
the channel carry the 8-byte-header multiplex frames of §3.5.

```
  MASTER (calling VM)                        REMOTE (called VM)
  │                                                           │
    fork+exec qrexec-client-vm <vm> qubes.VMShell
    channel: proxy stdout = in, proxy stdin = out
  │                                                           │
  │══════boot delivery: the helper line + N bytes (§3.2)══════│
  │──1  helper line (publishes N) + newline──────────────────►│
  │──2  exactly N artifact bytes─────────────────────────────►│
  │                                                           │
          bash (the qubes.VMShell service) runs the helper line:
                      mktemp -d → a private mode-0700 workspace
                  head -c N → stage the artifact off the stream
            chmod 700 → verify wc -c == N (else the 125 residue)
        exec 3< file → rm file → rmdir  (removal precedes exec)
                            exec -a qrsh /proc/self/fd/3 -s [-d]
                                      (the remote role begins)
  │                                                           │
  │═════════════════command handshake (§3.3)══════════════════│
  │◄─3  Ready — code 17 (no-payload, 4 bytes)─────────────────│
  │                                                           │
  │──4  ExecRequest — code 18, 3-byte-BE N, NUL-joined argv──►│
                            valid: N ≤ 4 MiB, block ends in NUL
  │                                                           │
  │◄─5  ExecAck — code 20 / ExecNAK — code 19─────────────────│
                          NAK ⇒ exit 125, no spawn report ever
  │                                                           │
  │════════════════════spawn report (§3.4)════════════════════│
                              fork; err lane (write end CLOEXEC)
          child: setsid, session pipes → 0/1/2, execvp <cmd...>
              parent: the err-lane phase — EOF ⇒ exec succeeded
  │◄─6  SpawnConfirmation (21) or SpawnFault (22) + payload───│
          fault payload: 3-byte-BE len, u16-BE code + msg (≤ 1 KiB)
  │                                                           │
  │═════════════session: multiplex frames (§3.5)══════════════│
  │──7  data frame: stream 0, active (keystrokes)────────────►│
                      → the child stdin
  │◄─8  data frame: stream 0, active (child stdout)───────────│
                      <- the master local stdout
  │◄─9  data frame: stream 1, active (child stderr)───────────│
                      <- the master saved stderr
    (one read ≤ MAX_MUX_READ per wake; chunks straddle frames)
  │                                                           │
  │──10  close frame: stream 0 (the TTY EOF)─────────────────►│
                      → close the child stdin (once)
  │◄─11  close frame: stream 0 (the child stdout EOF)─────────│
                      <- the master close(1)
  │◄─12  close frame: stream 1 (the child stderr EOF)─────────│
                      <- the master close(saved stderr)
  │                                                           │
  │════════════════════════════end════════════════════════════│
  │◄─13  channel EOF (the remote returned the child's rc)─────│
    the proxy exits rc (the qrexec convention)
    the master returns rc (its single closeout)
```

Step by step:

0. **Channel open.** The master forks+execs `qrexec-client-vm <vm>
   qubes.VMShell` — its only direct child, in its own process group —
   and the channel is that child's stdio pair: the proxy's stdout is
   the master's channel in, the proxy's stdin its channel out. The
   remote lifeline begins as the called VM's `qubes.VMShell` service,
   a bash about to run the helper line (main spec §4.3.3).
1. **The helper line.** One physical line, generated per session, with
   the artifact length `N` published inside it, in its two places (the
   `head` length and the staged-length check), and its trailing
   newline (§3.2).
2. **The payload.** Exactly `N` artifact bytes — the raw bytes of the
   delivered artifact, `N` measured at run time (§3.6). Steps 1–2 are
   one writer, one write, a partial-write loop, completely.
   Whatever remains on the stream after the `N` bytes is the lane the
   handshake and the session frames use (§3.2).

   The helper's script then runs on the called side, in the service's
   bash: `mktemp -d` a private mode-0700 workspace under the
   hardcoded candidate roots (`/run/user/$EUID`, `/tmp`, `/var/tmp` —
   no environment override of any kind); `head -c N` stage the
   artifact off the stream; `chmod 700` (normative before the exec);
   verify the staged byte count against the published `N` — a failure
   writes the unframed 125 fault residue and exits 125 (§3.2.3); pin
   the inode with `exec 3<`; remove the file and the directory,
   **preceding the session exec, full stop**; and `exec -a qrsh
   /proc/self/fd/3 -s [-d]` — the remote role begins, fileless:
   `/proc/<pid>/exe` reads the unlinked inode and no path can reach
   the session binary (§3.2.1, §3.2.2).
3. **Ready.** The remote writes the no-payload `Ready` frame — a
   4-byte header (code `17` + a zeroed length) — before any command
   byte moves: it proves itself on the lane. The master reads it; a lane fault at this position
   settles by the proxy-death report (main spec §4.3.4 item 3)
   (§3.3 steps a/b).
4. **ExecRequest.** The master writes the `ExecRequest` frame in one
   write — `4 + N` bytes: code `18`, a 3-byte big-endian block length
   `N`, then the NUL-joined argv block, `arg1\0arg2\0…\0argN\0`
   (every argument's raw bytes plus its terminating NUL, so the block
   ends in NUL by construction; raw bytes end to end, no UTF-8 check)
   (§3.3 step c).
5. **The exec reply.** The remote judges the frame in order — the
   length check first (`N > 4 MiB`, `MAX_CMD_BLOCK`, is refused
   **before any payload byte is transferred**), then the byte model
   (the block must end in NUL; `N = 0` has no final byte and fails) —
   and answers with the exec reply, read as a one-of-two: the
   no-payload `ExecAck` (code `20`) on acceptance, the no-payload
   `ExecNAK` (code `19`) on refusal. A refusal is one class: the NAK
   on the channel, one line to the caller's stderr, exit **125**, and
   **no spawn report is ever sent** (§3.3 steps d/e).
6. **The spawn report.** The remote forks: the err lane first, its
   write end CLOEXEC, so that *EOF on the read end is the success
   signal*; the child takes its own session (`setsid`), the three
   session pipes onto `0/1/2`, and `execvp`s the command — on exec
   failure it writes one classified byte on the err lane and `_exit`s.
   The parent's err-lane phase resolves the outcome (finite
   alphabet, one read settles it), and the parent — the role's sole
   report writer — sends the spawn report, after the exec reply and
   before any session frame: the no-payload `SpawnConfirmation`
   (code `21`) on clean, or the `SpawnFault` (code `22`, a 3-byte BE
   payload length, then the payload: a `u16` BE report code + the
   message; the payload capped at `MAX_SPAWN_FAULT`, 1 KiB, checked
   at the length before any payload byte is allocated). The master
   consumes the report all-or-nothing, with the TTY still out of the
   read list: clean starts the session; a fault settles on the
   report's code; a missing report — an EOF before the frame
   completes, a wrong code byte, a length-check refusal, a truncated
   payload — settles **125** (§3.4).
7. **Keystroke frames (master → remote).** Stream 0, active: the
   user's keystrokes, read from the master's TTY only on a poll-ready
   TTY, framed in the 8-byte header (`!HbIx`: stream `u16` BE,
   `active` byte, payload length `u32` BE, one pad byte) with the
   payload, header + payload leaving in one `writev`. The remote
   writes them to the child's stdin. Each read on either end is
   bounded by `MAX_MUX_READ`; reception is the frame accumulator — a
   whole frame exists before any header decode (§3.5).
8. **stdout frames (remote → master).** Stream 0, active: the
   child's stdout, to the master's local stdout (§3.5).
9. **stderr frames (remote → master).** Stream 1, active: the
   child's stderr, to the master's saved stderr. No stream-1 traffic
   ever crosses master → remote — no signal lane exists on the
   channel; an inbound stream-1 frame is discarded silently
   (§3.5.2).
10. **Stream-0 close, master → remote.** The master's TTY EOF
    (Ctrl-D / hangup) emits the stream-0 close frame (8-byte header,
    `active = 0`, no payload) at most once, and the TTY leaves the
    poll list; the remote closes the child's stdin on it — the
    child's processes see EOF on their own standard input (§3.5.1).
11. **Stream-0 close, remote → master.** The child's stdout EOF: the
    remote closes its read end, drops the stream, and emits the close
    frame once; the master honors it with `close(1)` — its own stdout
    is the write side of the caller's pipeline, so a downstream
    `| program` sees EOF the moment the remote child's stdout closes
    (§3.5.1).
12. **Stream-1 close, remote → master.** The child's stderr EOF: the
    same on the master's saved-stderr sink. A close frame is sent at
    most once per stream, and no data frame follows it; repeats (and
    data after close) are no-ops, never errors (§3.5.1, §3.5.4).
13. **End.** The child dies: the death pipe wakes the remote's loop,
    one non-blocking `waitpid` takes the status, the remote returns
    it — the channel's read ends die with the process, and the
    channel goes EOF. The proxy exits with the session status (the
    `qrexec-client-vm` convention); the master reaps the proxy (the
    death wake, or — on the channel-EOF wake — the closeout, which
    holds the program's one permitted blocking `waitpid`) and returns
    that status. Every terminal status converts exactly once, at the
    single status point (main spec §4.7); signal deaths surface as
    `128 + signum` (§3.7).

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
[ -z "$d" ] && { printf "\000\175\000\000\000\033""bootstrap failed: workspace"; exit 125; };
head -c "<N>" >"$d/b" || { printf "\000\175\000\000\000\031""bootstrap failed: payload"; exit 125; };
chmod 700 "$d/b" || { printf "\000\175\000\000\000\033""bootstrap failed: workspace"; exit 125; };
sz=$(wc -c <"$d/b" 2>/dev/null); [ "$sz" = "<N>" ] || { printf "\000\175\000\000\000\030""bootstrap failed: length"; exit 125; };
exec 3<"$d/b";
rm -f "$d/b" || { printf "\000\175\000\000\000\033""bootstrap failed: workspace"; exit 125; };
rmdir "$d" || { printf "\000\175\000\000\000\033""bootstrap failed: workspace"; exit 125; };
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
  here is a *failure* — workspace-class report 125, exit. The
  length check pins the file's presence (its count was just read off
  it), and `exec 3<` pins the inode down before it is executed.

#### 3.2.3 The script's fault protocol (normative)

All script-side failures that can still write do so as **one
unframed report** on the channel stdout — code **125** throughout
(the *no report / refusal / spawn failure* class, so the master surfaces it with its
`remote: <msg>` line) — and then `exit 125`.  Each report is one
`printf`: the 6-byte head with the message length in octal,
substituted in by the master at generate time, never computed by the
script, followed by the message. The message set is fixed at three
strings:

| Row | Condition | Report code | Message | Len (decimal → octal byte) |
|---|---|---|---|---|
| 1 | `mktemp`, `chmod`, `rm`, or `rmdir` failed — the workspace in any sense (creation, making executable, removal) | 125 | `bootstrap failed: workspace` | 27 → `\033` |
| 2 | `head -c "<N>"` errored (disk full, I/O). An early channel EOF instead leaves a *short* file, which row 3 catches — `head` itself exits 0 on EOF | 125 | `bootstrap failed: payload` | 25 → `\031` |
| 3 | staged length ≠ published `N` (§3.6) | 125 | `bootstrap failed: length` | 24 → `\030` |
| 4 | `exec 3<` fails to open the inode *despite* the length pre-check, or the final `exec -a` fails **after** the removals (e.g. a `noexec` mount on the workspace) | — (no lane: the shell exits on a failed redirection to `exec`; after its own failed `exec` there is no code that can run) | — | — |

Row 4 is the one un-watchable edge, *recorded* as such: the master's
delivery hits the dead lane → the proxy-death report (§4.3.4 item 3)
settles the run, *plus* the shell's stderr on the calling terminal
(actionable, because the proxy inherited the terminal). The master
never needs to distinguish rows among the 125 class for flow control:
a complete residue settles the run the same way every fault report
does (`remote: <msg>`, that code); the message is the diagnostic.

#### 3.2.4 A generated example

Artifact of `N = 1_048_576` bytes, no `-d`. The generated line is:

```
exec bash -c 'd=""; for b in /run/user/$EUID /tmp /var/tmp; do d=$(mktemp -d "$b/.bsh.XXXXXXXX" 2>/dev/null) && break; done; [ -z "$d" ] && { printf "\000\175\000\000\000\033""bootstrap failed: workspace"; exit 125; }; head -c "1048576" >"$d/b" || { printf "\000\175\000\000\000\031""bootstrap failed: payload"; exit 125; }; chmod 700 "$d/b" || { printf "\000\175\000\000\000\033""bootstrap failed: workspace"; exit 125; }; sz=$(wc -c <"$d/b" 2>/dev/null); [ "$sz" = "1048576" ] || { printf "\000\175\000\000\000\030""bootstrap failed: length"; exit 125; }; exec 3<"$d/b"; rm -f "$d/b" || { printf "\000\175\000\000\000\033""bootstrap failed: workspace"; exit 125; }; rmdir "$d" || { printf "\000\175\000\000\000\033""bootstrap failed: workspace"; exit 125; }; exec -a "qrsh" /proc/self/fd/3 -s "$@"' sh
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
| a | remote → 4 B | the no-payload `Ready` frame (code `17`, zero length) — the remote announces it is on the lane before any command byte moves. |
| b | master reads 4 B | `17` ⇒ continue; a read fault settles by the proxy-death report (§4.3.4 item 3) — a genuine EIO keeps its own line (code 1). |
| c | master → `4 + N` B | the `ExecRequest` frame, in one write: code `18`, a 3-byte big-endian `N` (the byte length of the argv block), then exactly the `N` block bytes. A failed write settles by the proxy-death report (§4.3.4 item 3). |
| d | remote → 4 B | the remote reads the frame and judges it, in order — the length check first (`N > 4 MiB`, `MAX_CMD_BLOCK`, is refused **before any payload byte is transferred**), then the byte model — and answers with the exec reply: the no-payload `ExecAck` (code `20`, zero length) on acceptance, the no-payload `ExecNAK` (code `19`, zero length) on refusal and **exit 125** (the refusal class below). |
| e | master reads 4 B | `20` ⇒ the confirmation phase (§4.3.5); `19` ⇒ the handler line `remote refused the command`, **exit 125**; a read fault settles as in step b. |

The refusals are **one class**: the no-payload `ExecNAK` reply on the
channel, one line to the caller's stderr (outside the frame lane), and
exit 125 — no spawn report is ever sent. The master's read of that NAK
is the handler line `remote refused the command` and exit 125 — the
same status the remote itself settled; a lane fault at the reply
position instead settles by the proxy-death report (§4.3.4 item 3).

The class covers every `ExecRequest` read fault:

* the block length `N > 4 MiB` (`MAX_CMD_BLOCK`) — the cap, at the
  frame's length check, before any payload byte is transferred;
* EOF before the frame is complete — the 3-byte length or the promised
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

* the no-payload `SpawnConfirmation` (code `21`) — a 4-byte header
  (the code + a zeroed length), no message;
* the `SpawnFault` (code `22`) — the code byte, a 3-byte big-endian
  payload length, then the payload: a `u16` big-endian report code
  followed by the message (`6 + len(msg)` bytes on the wire).

The report is a full-or-error unit — one writer, written completely,
never partial. Report codes:

* `0` (the no-payload `SpawnConfirmation`) — **clean**: `exec` succeeded,
  the child is the user command; the session starts.
* `127` — the child's classified "cannot execute" byte
  (`ENOENT`/`EACCES`/`ENOEXEC`; message `cannot execute <cmd>: no such
  file or directory`).
* `125` — every other exec failure (message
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
lands on the lane before the handshake (code `125`, the row's fixed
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

The normative specification of exit codes — the status the **master**
surfaces to its caller (the contract a caller's program may rely on),
versus the codes the other plane uses (the remote role's own exit, the
report codes, the helper's and the proxy's exits) — is **`Exit codes.md`**
(same directory); the table below is the summary of the caller's status,
and `Exit codes.md` is authoritative (its §5 is the map from the other
plane to this one).

Every terminal status of the master — the status its caller sees —
resolves to one of:

| Status | Meaning |
|---|---|
| **125** | *no report / refusal / spawn failure*: no spawn report — the lane's EOF before the frame is complete, a wrong code byte at the report position, a `SpawnFault` refused at its length check, a truncated report payload (domain absent, the service did not report — including the dead boot channel with no §3.2.3 residue to scrape); the command-handshake refusal class (length check, premature EOF, non-NUL-terminated block, wrong code byte) — the remote answers `ExecNAK` and exits 125, and the master's read of that NAK settles 125; the remote's spawn failures — the fault code the remote puts on the `SpawnFault` frame (the pre-fork class, an `execve` "other errno", the corrupt-lane-byte boot class — main spec §4.4.3/§4.4.4), which the master settles as its own 125; and every boot-script fault row on the called side (§3.2.3), which the master settles as its own 125 through the `remote: <msg>` line; the proxy-death report's not-yet-reaped arm (§4.3.4 item 3). |
| **126** | *the proxy's permission-denied status, carried through*: the `qrexec-client-vm` proxy's own exit when QubesOS denies the connection ("Request refused") — the master surfaces it by passing the proxy's waited status through (§4.3.4 item 3, §4.3.7). `qrsh` generates no 126 of its own (`Exit codes.md`). |
| **127** | *cannot execute*: the remote child's `ENOENT`/`EACCES`/`ENOEXEC` class — the fault code on the `SpawnFault` frame (message `cannot execute <cmd>: no such file or directory`); the master's own proxy-spawn failure (fork/exec/wiring); and the master's artifact read failure (its `open`/`read` of the deliverable). |
| the child's own code | a clean session: the waited child's (remote) or proxy's (master) `WIFEXITED` code, carried end to end. |
| **128 + signum** | signal death, converted once at the status point (§4.7): 130 for SIGINT, 137 for SIGKILL, … Never the raw negative, never `256 − signum`. |
| **124** | the defensive-default class: usage errors (either face); the remote's channel-EOF-with-live-child (P6) and the remote's defensive P5 disagreement (a death wake with no waitable status), both carried as the proxy's status; the master's saved-stderr dup failure and boot-phase read fault (§4.3.3/§4.3.4/§4.3.5); the master's own defensive P17 disagreement; and the top-level catch-all (an unhandled panic, §4.1). |
