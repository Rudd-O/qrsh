# Porting the Session to `TLVFrame`s — Design & Implementation Plan

Status: **design settled + implementation plan** (a plan, not a
normative spec). Companion to `Main specification.md` and
`Wire protocol.md`, in this directory. This document
records the settled design, the decisions that produced it, and their
motives; §4 carries the recorded decision log, and §5/§7/§9 specify the
code and spec changes it drives.

**Direction (settled): protocol uniformity.** The session's multiplex
frame family — the 8-byte `!HbIx` header (`stream u16 + active i8 +
length u32 + pad`) — is a **legacy remnant** from the pre-TLV codebase.
The goal is to port the `Session` states in `master.rs` and `remote.rs`
onto the `TLVFrame` family (the TLV frames — `code (1B) + length (3B BE)
+ payload`) and to **change the session's wire format** to match, so that
the *entire* channel — boot, spawn report, and session — is one
`TLVFrame` stream. Changing the session wire is the *intention* of this
work, not a side effect of it.

**Naming note.** The Rust type was renamed `ControlFrame` → `TLVFrame`
(and `ControlFrameCode` → `TLVFrameCode`, `no_payload_control_frame!` →
`no_payload_tlv_frame!`) in commit `9852e45`; this report uses the
current names. The wire spec's "control frame" term is the
wire-protocol concept and is untouched — the specs never name the Rust
types. Line citations refer to the current tree (master's tip,
post-rename).

---

## 1. Verdict

**Feasible, and it is the right direction.** The port retires the legacy
multiplex family and re-expresses the session's data/close traffic as
`TLVFrame`s on the shared 4-byte header.

**The design decision the port forces is the session's I/O model — and
it is *incremental*, in both directions.** The `TLVFrame` decode is today
*blocking* and *position-based* (`TLVFrame::decode(fd)`, `frame.rs:324`),
and the boot's `try_write`/`write_all` sends are *blocking* to
completion. The session is a `poll` loop that must never block (D5). The
session therefore cannot reuse the boot decoder or the boot's blocking
sends as-is. Instead it gets a **well-typed incremental frame** — a
parser that reads a frame across wakes (inbound) and a sender that writes
a frame across wakes (outbound) — each driven by `poll` so it never
blocks the loop. The invariant that makes this clean: **the loop carries
at most one frame in flight per direction** (§4.5).

The motive is two-fold, and the second is the load-bearing one:

- **Reception (read side):** non-blocking, position-independent, and —
  above all — *legible*. The framing is a type, so the dispatch is a
  straight `match` on named variants, not a manual header parse.
- **Transmission (write side):** the current **blocking** sends carry a
  latent **mutual-write-block** — both ends stuck writing while neither
  reads (§4.4). An incremental, `poll`-driven send removes it by
  interleaving reads and writes on each side. This is a *correctness*
  win, not a performance one.

**There is no migration risk.** Because of the self-delivery design
(main spec §1.3 goal 1, §4.3.2 — the master streams the very artifact it
runs, and the remote `exec`s that exact copy), the master and remote
**always run the same binary within a session**. The wire format is
therefore always consistent per session, and upgrading the master
necessarily upgrades the delivered remote. A session wire change is
**self-contained**; there is no persistent remote version to coordinate
(§8).

---

## 2. What is being ported

The channel today carries **two** header formats; the port collapses
them into one:

| | `TLVFrame` — **target** | Multiplex frame — **legacy remnant, to be retired** |
|---|---|---|
| Used by | the command handshake (§3.3) and the spawn report (§3.4) — pre-spawn | the session loop (§3.5) — post-spawn |
| Types | `Ready`, `ExecRequest`, `ExecNAK`, `ExecAck`, `SpawnConfirmation`, `SpawnFault` (`frame.rs:384`) | one generic `Frame { stream, active, body }` (`frame.rs:94`) |
| Header | `code (1B) + length (3B BE) + payload` | `stream (2B BE) + active (1B) + length (4B BE) + pad (1B)` — `!HbIx` (`frame.rs:39`) |
| Demux | the **code byte** (`read_expected_frame_code` `frame.rs:172`, `read_either` `frame.rs:360`) | the **stream field** in the header |
| Reception (today) | `TLVFrame::decode(fd)` — blocking, one frame, position-based (`frame.rs:324`) | `FrameAcc` — non-blocking, accumulates, `pop()` per whole frame (`frame.rs:131`) |
| Transmission (today) | `try_write` → `procx::write_all` on one buffer (`frame.rs:326`) | `send_frame` → `procx::writev_all` (header + payload in one `writev`) (`frame.rs:163`) |

The `TLVFrame` wire format is the **target**; the multiplex family is
the **legacy remnant** the port removes. After the port there is one
header format for the whole channel.

A clarification on scope, so "uniform" is not over-claimed: the
uniformity is at the **wire** level — one 4-byte header, one code
namespace, across boot + spawn + session. It is **not** "one decode
function": the boot keeps its blocking, position-based `decode(fd)` /
`read_either` (the right shape for a single-lane handshake), and the
session gets the **incremental** parser/sender of §4 (the right shape for
a multi-source `poll` loop). Same header, two reception disciplines,
chosen per their call site.

The target, in one line: **every frame on the channel — including the
session's data and close frames — is a `TLVFrame`.**

---

## 3. Current state of `impl Session`

Both sessions are one `poll` loop with a small set of branches. Each
branch is *framing* (a frame concept) or *transport* (a raw `procx`
syscall). Today the framing is the legacy multiplex machinery; the
port re-expresses the framing as incremental `TLVFrame`s and leaves the
transport in place (§6), adding one primitive (`write_some`).

### 3.1 Master `Session::finish` (`master.rs:799`)

| branch | framing (today) | transport (raw `procx`) |
|---|---|---|
| poll list build + wake | — | `poll_wait` (`master.rs:824`) |
| (1) channel demux | `FrameAcc::extend`/`pop` (`master.rs:841`/`:842`), `sink_write` (`master.rs:1008`) | `read_some(proxy_out)` (`:829`); `write_all(dst)` + `close(dst)` in `sink_write` (`:1021`/`:1023`/`:1031`) |
| (2) proxy death (P17) | — | `read_some(chld_rd)` + `waitpid_nb` (`:856`/`:857`) |
| (3) keyboard (P12/P13) | `send_frame(proxy_in, 0, …)` (`:876`/`:882`) | `read_some(0)` (`:874`) |
| closeout (P18) | — | `waitpid_nb` / `waitpid_block` (`:910`/`:912`) |

### 3.2 Remote `Session::finish` (`remote.rs:343`)

| branch | framing (today) | transport (raw `procx`) |
|---|---|---|
| poll list + wake | — | `poll_wait` (`remote.rs:360`) |
| (1) child stdout/stderr (P1–P4) | `send_frame(ch_out, stream, …)` (`:373`/`:380`) | `read_some(fd)` (`:368`); `close(fd)` on EOF (`:372`) |
| (2) child death (P5) | — | `read_some(chld_rd)` + `waitpid_nb` (`:401`/`:402`) |
| (3) channel input (P6–P11) | `FrameAcc::extend`/`pop` (`remote.rs:435`/`:436`) | `read_some(ch_in)` (`:427`); `write_all(stdin_w)` (`:454`); `close(stdin_w)` (`:444`/`:456`) |

The legacy framing to be replaced is exactly: `FrameAcc` (extend/pop),
`send_frame` (the data/close writes to the channel), and the
`Frame`-shaped dispatch in `sink_write` (master) and the remote channel
branch. The transport column stays (§6), gaining `write_some`.

---

## 4. The I/O model (the design decision)

This is the finding that shapes the implementation, and the place the
settled decisions live. The session's I/O — both directions — is
**incremental**: a frame is read (inbound) or written (outbound) across
wakes, `poll`-driven, never blocking the loop.

### 4.1 Why the boot `TLVFrame::decode` and the boot's `try_write` can't serve the session

`TLVFrame::decode(fd)` (`frame.rs:324`) is built on `read_frame_size(fd)`
(`frame.rs:208`) — a loop over `procx::read_some` until 3 length bytes
are in hand — then `read_frame_data(fd, n)` (`frame.rs:229`) — a loop
until `n` payload bytes are in hand. `read_some` (`procx.rs:102`) is a
*blocking* `read(2)`. So if the channel holds only a *partial* frame,
`decode` **blocks until the rest arrives**. The boot call sites rely on
this: the handshake and confirmation phase are synchronous exchanges
where the peer is known to have the frame (or be dead) and the expected
code is fixed by the protocol (`read_expected_frame_code`,
`read_either`). Blocking and position-based are *correct* there.

The session needs the opposite on every axis:

| | boot `TLVFrame` | session needs |
|---|---|---|
| byte source | the **fd** (drives its own `read_some`s) | a `poll`-driven read, one chunk per wake |
| drive | **blocking** to frame-completion | **wake-driven**: take what's present, defer the rest |
| position | **known**: the code byte *must* match, else error | **a fixed per-fd *set***: any member, any order, repeatedly |
| count | exactly **one** frame | **many** frames over the session's life |

And the boot's `try_write` → `write_all` (`frame.rs:326`) writes the
whole frame **to completion** — a blocking point the session loop cannot
afford (§4.4). So the session gets its own **incremental** frame: a
parser and a sender that advance across wakes.

### 4.2 The incremental model: 0-or-1 in flight per direction

The session's select loop carries at most **one inbound frame** (a parser
mid-assembly: *code read? length read? how much payload in?*) and at most
**one outbound frame** (a sender mid-write: *how many bytes out?*). That
is the entire in-flight state — **0-or-1 per direction**, neither
necessarily complete before the loop spins again.

This contrasts the legacy `FrameAcc`, which could hold *N* complete
frames plus one partial in its buffer at once. The 0-or-1 shape is what
makes the rest of the design small and safe (§4.5).

**Source exclusion (flow control).** The outbound lane excludes the
*source* of the channel frames from the poll list while a frame is in
flight. The master does **not** poll its own stdin for more
data until the packet it last read has finished writing to the remote as
a frame; the remote does **not** poll its child's stdout/stderr while a
frame in the master's direction is being written. Concretely: data read
from the source in one wake becomes exactly one frame, and the source fd
is excluded from the poll list while that frame is in flight; the
channel enters the poll list (POLLOUT) only while a frame is queued.

The point is to keep the back-pressure in the kernel, not in qrsh
memory. Without the exclusion, the master would read and buffer ever more
keystrokes locally while the remote has not finished reading the frame it
is holding; on the remote, polling the child's stdout/stderr while a
frame is in flight would pull data out of the pipes faster than the
channel drains and buffer it locally. With the exclusion, while a frame is in
flight the child blocks in `write(2)` once the pipe buffer fills (bounded,
kernel-managed) and the master's terminal accumulates in the line
discipline — so qrsh's own local buffering is bounded to the in-flight
frame's payload, at most `MAX_MUX_READ` (plus — added after the port,
for the local sinks — the bounded pending buffers: about two frames
each, the queue bound of the sinks' read-side hold; main spec
§4.3.7/§4.4.6, wire spec §3.5.4).

The exclusion bounds the read, and hence the prepared frame: any data read
after `poll` is capped at `MAX_MUX_READ` on both sides (the `read_some`
scratch — §5's length-field note), so a prepared frame never exceeds
`4 + MAX_MUX_READ` bytes.

### 4.3 Reception (inbound): the well-typed incremental parser

The inbound frame is a **type** that reads itself across wakes. On a
`poll`-ready channel (POLLIN):

1. read a chunk with `read_some` (`procx.rs:102` — the one blocking
   `read`, run only on a `poll`-ready channel, so it never stalls);
2. the parser reads the **code byte** and **selects the frame type** —
   one of the fd's *current* expected set (§5; the set shrinks as lanes
   close, below); on a code outside the set it fails the read with the
   existing `FrameReadError`;
3. it reads the 3-byte **length** (bounded by the length cap, below);
4. it reads the **payload**, *only as much as is present*, and **never
   more than the declared length** (the over-read cap: a `read` of
   `remaining` returns at most `remaining`, so it can't spill into the
   next frame);
5. when the payload is complete the frame is whole — dispatch it, clear
   the slot; the next frame begins on the next wake.

It **never blocks**: it reads what is available and defers the rest to
the next wake. On the wake that *ends* the session, final lines are
drained and the death pipe is serviced **without** getting stuck inside a
frame read (D3: wake order = drain order; D5: no blocking point in the
loop).

**Three defensive additions (recorded, §4.6):**

- **Length cap at the select step.** The length is first seen when the
  frame type is selected; reject any length above `MAX_MUX_READ` there.
  The sender is trusted (self-delivery ⇒ same binary ⇒ always-valid
  frames, §8), so this guards *channel corruption* (a byte flip in the
  qrexec transport), not a bad peer — it stops a corrupt length from
  becoming "read 16 MiB."
- **EOF-mid-frame discard.** If the channel goes EOF with a frame in
  progress (header read, payload partial), drop the half-frame and settle
  end-of-session — the P18 path (`master.rs:834–837`), expressed as
  "discard the in-progress frame" rather than "hand out the buffer's
  complete frames." Same behavior, one line of handling.
- **Lane monotonicity — a close is once-and-final.** Each lane closes at
  most once, and the close ends the lane: on the master, once
  `StdoutClosed` is received, no further `StdoutData` or `StdoutClosed`,
  and once `StderrClosed` is received, no further `StderrData` or
  `StderrClosed`, and once the child-stdin-close report (`StdinClosed`)
  is received, no further `StdinClosed`; on the remote, once
  `StdinClosed` is received, no further `StdinData` or `StdinClosed`,
  and each sink-death report (`StdoutClosed`, `StderrClosed`) is
  final on its own lane. A correct peer never violates this — the
  remote emits `StdoutClosed` and `StderrClosed` exactly once, on
  their source's EOF, and the child-stdin-close report exactly once,
  on the child's stdin EOF, and the master emits `StdinClosed`
  exactly once, on TTY EOF, and each sink-death report exactly once,
  on its sink's death — so this
  guards corruption/bug, in the same spirit as the length cap. It
  **tightens** the legacy wire-spec §3.5.4 rule that repeatedly-arriving
  closes and data-after-close are no-ops, never errors — that tolerance
  moves from the call sites into the parser, where it becomes a failure.
  It is enforced by the "expect one of" construction generalized to
  *N* codes
  and made **stateful**: each direction's expected set starts full (§5)
  and drops the closed lane's codes — the data code and the close code
  itself — when the close arrives; a frame whose code is no longer in the
  set fails the read as a **protocol error** (handling deferred, §10).

### 4.4 Transmission (outbound): the incremental sender — and why

This is the less obvious half, and the one that *justifies* going
incremental.

**The current blocking sends carry a latent mutual-write-block.**
`send_frame` → `writev_all`/`write_all` (`frame.rs:163`,
`procx.rs:120`/`:150`) are *blocking* partial-write loops: they keep
writing until the whole frame is out. Under sustained transfers in both
directions:

- the master is mid-write of a large frame to the remote (proxy_in); the
  remote's receive buffer fills because the remote isn't draining;
- the remote, meanwhile, is mid-write of its child output to the master
  (proxy_out); the master's receive buffer fills because the master
  isn't draining — it is stuck in its own write;
- now the master is blocked writing proxy_in (remote not draining)
  **and** the remote is blocked writing proxy_out (master not draining).
  **Neither is reading. Neither can make progress.**

The scenario, concretely: the remote ingests a line, its child dumps a
lot of output, the remote blocks writing that output (the master isn't
reading, because the master is stuck sending its 1 MB), and the master
blocks sending its 1 MB (the remote isn't reading, because the remote is
stuck writing). Both stuck, neither reading.

It does not fire in practice today because transfers are bounded by
`MAX_MUX_READ` and usually aren't sustained in *both* directions at once
— but it is a **correctness** risk in the blocking-write design, not a
performance one.

**The fix is an incremental sender**, symmetric with the parser. The
outbound frame is a **type** holding the frame bytes and a send
**offset**:

- a new **`procx::write_some`** — the write analog of `read_some`: a
  single `write(2)` (EINTR re-write) returning how many bytes went
  (no partial-write loop), called only after `poll` says the channel is
  **writable** (POLLOUT), so it cannot block on a full buffer;
- per wake: if the outbound slot is filled and the channel is writable,
  `write_some` the next chunk, advance the offset, clear the slot when
  the offset reaches the end;
- the frame leaves as the 4-byte header (always fits) + payload —
  concatenated into a `Vec` (one allocation per frame, simplest) or
  header-then-payload (two writes, no allocation).

Because each side **interleaves** `poll`-driven reads and writes — write a
chunk → read (drain the other direction) → write a chunk → … — neither
buffer ever fills enough to block the other. The mutual-write-block is
gone.

### 4.5 The 0-or-1 invariant (the keystone)

At most one frame in flight per direction is what makes the whole design
small and safe:

- **State space.** The loop's in-flight state is two objects (one parser,
  one sender), each with a tiny well-typed progress (a code, a length,
  an offset). There is no buffer of *N* frames to reason about.
- **Legibility / no human mistakes.** The framing is a *type* per
  direction; a frame's meaning is its type name (`StdinData`,
  `StdoutData`, `StderrData`, `StdinClosed`, `StdoutClosed`,
  `StderrClosed`) and the dispatch is a straight, unambiguous `match`.
  There is no manual header parse and no stream/active→action table to
  get wrong. Every edit is local to one direction's frame object.
- **Safety.** With 0-or-1, "what is the worst frame in flight" is always
  answerable, and the defensive additions (§4.3) have exactly one place
  to act.

### 4.6 Recorded decisions and motives

| Decision | Alternative considered | Motive |
|---|---|---|
| **Incremental I/O model, both directions** (well-typed parser + sender, `poll`-driven) | reuse the boot `TLVFrame::decode`/`try_write`; or a byte-source `decode_bytes` + re-pointed `FrameAcc::pop` | read: non-blocking + position-independent + legible; write: **avoids the mutual-write-block** (§4.4). The boot's blocking/position-based decode and blocking `try_write` are the wrong shape for a `poll` loop. |
| **0-or-1 frame in flight per direction** | `FrameAcc`-style buffer (N complete + 1 partial) | tiny, well-typed state; the framing is a *type*, not a byte fiddle; "no human mistakes" when editing (§4.5) |
| **Source exclusion: do not poll the source fd while an outbound frame is in flight; cap the source read at `MAX_MUX_READ`** | keep polling the source and buffer the read locally (the legacy shape) | bounds qrsh's local buffering to the in-flight frame; the back-pressure stays in the kernel (the child blocks on a full pipe, the master's terminal in the line discipline) instead of accumulating ever more data locally while the peer has not finished reading the frame in flight; the read cap keeps the prepared frame bounded (§4.2) |
| **6 direction-specific session codes (23–28)** | stream-in-payload (2 codes); stream-specific 4 codes (`Data0`/`Data1`/`Close0`/`Close1`) | each code has one meaning per direction and the type name matches it — the "well-typed, no confusion" goal (§4.5); codes `26`/`27`/`28` each travel both ways (one meaning per direction), and each receiver's fixed set is disjoint; a no-payload `*Closed` cannot carry a stream in a body it has (§5) |
| **Retire `writev`** | keep `writev` for header+payload atomicity | the B6 tear class is **moot** for an incremental receiver (it waits for the rest of a partial frame by construction); the session was `writev`'s only user |
| **New `procx::write_some`** | reuse `write_all` (partial-write loop) | `write_all` blocks to completion — exactly the blocking that causes the mutual-write-block; `write_some` is a single `poll`-driven write |
| **Length cap at the select step + EOF-mid-frame discard** | none (trust the sender) | the sender is trusted (self-delivery), but channel *corruption* and mid-frame *EOF* are real; both are cheap, one-place defenses (§4.3) |
| **Lane monotonicity: a close is once-and-final; the expected set shrinks on close** | fixed expected set (accept or silently drop post-close traffic) | the wire guarantees each close is emitted exactly once, and it ends its lane — a correct peer never sends data after a close or re-closes — so a post-close frame is corruption/bug, and is caught cheaply by the same "expect one of N" construction, now stateful (§4.3); a violation is a protocol error |
| **`MAX_MUX_READ` as the single session bound** | per-frame / per-read bounds | one knob that bounds the read scratch, the max frame payload, the length cap, and the source-read cap (so a prepared frame is bounded, §4.2); the *value* settled after the port at `64 * 1024 - 4` — a framed read (`4 + MAX_MUX_READ` = 65536) fits one default pipe, which is what bounds the channel frame's bounded block (the peer's drain, or `EPIPE` on a dead peer; wire spec §3.1) |
| **Type-safe send path (later)** | none | make a blocking send *unreachable* in the session loop by mistake — the same "well-typed, no human mistakes" property as the parser |
| **Rewrite wire spec §3.5.4 in full (all four bullets)** | keep the section as-is | the section *formalizes the legacy machinery*: the `writev` atomicity bullet retires with `writev` (the tear class is moot, §4.6); the accumulator bullet ("a whole frame exists before any header decode") is not an independent wire invariant (the wire is bytes — it does not care how you decode) and is replaced by the **incremental discipline** (0-or-1 in flight, `poll`-driven read/write, over-read cap, length cap, EOF-mid-frame discard, source exclusion), which preserves the safety property it guarded (never act on a partial frame); the close no-op bullet (repeatedly-arriving closes and data-after-close are no-ops, never errors) is **tightened** to **lane monotonicity** (a close is once-and-final; a violation is a protocol error) — a deliberate behavior change, recorded §4.3; the one-writer-per-fd bullet is kept unchanged (still true of the single-threaded loops, D5) |

---

## 5. The unified wire design

**Header (all channel frames):** `code (1B) + length (3B BE) + payload`.

**Boot — unchanged (codes 17–22):** `Ready 17`, `ExecRequest 18`,
`ExecNAK 19`, `ExecAck 20`, `SpawnConfirmation 21`, `SpawnFault 22`.

**Session — new (codes 23–28), direction-specific.** The frame type is
**direction-specific**: each code has exactly one meaning per
direction and the type name matches it, so the dispatch is a straight,
unambiguous `match` (§4.5).  Codes `26`, `27`, and `28` each travel
both ways, with a different meaning in each direction: the master's
`StdinClosed` is its TTY EOF, the remote's `StdinClosed` is the report
that the child closed its own stdin; the remote's `StdoutClosed` /
`StderrClosed` are the child's stdout/stderr EOF, the master's are the
reports that its local sinks died — on which the remote closes the
child's matching output read end, so the child's next write `EPIPE`s
(local pipe semantics, wire spec §3.5.2).  Each
direction is a separate byte stream (the master's
`proxy_in`/`proxy_out`, the remote's `0`/`1`), so each receiver sees a
fixed, disjoint subset of the codes — the master's channel input carries
the remote's child output, the remote's channel input carries the
master's keyboard and the sink-death reports. The demux at each end is
by code, exactly the shape
of the existing `read_expected_frame_code` / `read_either` machinery:

| Code | Frame | Direction | Payload | Replaces (legacy) |
|---|---|---|---|---|
| `23` | `StdinData` | master→remote | keystroke bytes | stream-0 data (keyboard → child stdin) |
| `24` | `StdoutData` | remote→master | child stdout bytes | stream-0 data (child stdout → local stdout) |
| `25` | `StderrData` | remote→master | child stderr bytes | stream-1 data (child stderr → saved stderr) |
| `26` | `StdinClosed` | both — one meaning per direction | none | stream-0 close: the TTY EOF (master→remote, close child stdin); the child-stdin-close report (remote→master, master `close(0)` + stop framing) |
| `27` | `StdoutClosed` | both — one meaning per direction | none | stream-0 close: the child stdout EOF (remote→master, master `close(1)`); the master's local-stdout-death report (master→remote, the remote closes the child's stdout read end) |
| `28` | `StderrClosed` | both — one meaning per direction | none | stream-1 close: the child stderr EOF (remote→master, master closes saved stderr); the master's saved-stderr-death report (master→remote, the remote closes the child's stderr read end) |

Each receiver's parser `expect`s its set (§4.3): the master's
channel input starts at `{StdoutData, StderrData, StdinClosed,
StdoutClosed, StderrClosed}` — the `StdinClosed` lane is close-only
(the child-stdin-close report, with no data code of its own); the
remote's channel input starts at `{StdinData, StdinClosed,
StdoutClosed, StderrClosed}` — the `StdoutClosed`/`StderrClosed`
lanes are close-only too (the master's local-sink-death reports, with
no data code of their own). The sets are **stateful** — each drops the
codes of a lane when that lane's close arrives (lane monotonicity,
below) — and a code outside the current set fails the read with the
existing `FrameReadError`.

**Lane monotonicity (protocol invariant).** Each close frame is emitted
at most once and is final for its lane: on the master, `StdoutClosed` is
never followed by `StdoutData` or `StdoutClosed`, `StderrClosed` is
never followed by `StderrData` or `StderrClosed`, and the
child-stdin-close report (`StdinClosed`) is never followed by another
`StdinClosed`; on the remote,
`StdinClosed` is never followed by `StdinData` or `StdinClosed`, and
each sink-death report (`StdoutClosed`, `StderrClosed`) is final on
its own lane. The lanes are independent — a close on one never
constrains the other. The
receiver enforces the invariant with the stateful expected set (§4.3); a
violation is a protocol error (handling deferred, §10).

`StdinClosed`/`StdoutClosed`/`StderrClosed` are **no-payload** frames
(the `no_payload_tlv_frame!` macro, `frame.rs:434`).
`StdinData`/`StdoutData`/`StderrData` are payload frames in the shape of
`SpawnFault` (`frame.rs:533`): `From<Self> for Vec<u8>` lays out
`code + 3-byte length + payload`, and the incremental parser reads it
back. The direction constraints carry over from the legacy wire: the
child's data codes (`24`/`25`) flow remote→master only — the master
never emits `StdoutData` or `StderrData` — and the keyboard code
(`23`) flows master→remote only: the remote never emits `StdinData`
(its only keyboard-lane traffic is the `StdinClosed` report, the
child's own stdin EOF).

**Mapping, legacy → new (per direction):**

| today (8-byte) | new (4-byte) |
|---|---|
| master sends `stream 0, active` (keyboard) | `StdinData` |
| master sends `stream 0, !active` (TTY EOF) | `StdinClosed` |
| remote sends `stream 0, active` (child stdout) | `StdoutData` |
| remote sends `stream 1, active` (child stderr) | `StderrData` |
| remote sends `stream 0, !active` (stdout EOF) | `StdoutClosed` |
| remote sends `stream 1, !active` (stderr EOF) | `StderrClosed` |
| master demuxes `stream 0, active` → local stdout | `StdoutData` → local stdout |
| master demuxes `stream 1, active` → saved stderr | `StderrData` → saved stderr |
| master honors `stream 0, !active` → `close(1)` | `StdoutClosed` → `close(1)` |
| master honors `stream 1, !active` → `close(saved)` | `StderrClosed` → `close(saved)` |
| remote demuxes `stream 0, active` → child stdin | `StdinData` → child stdin |
| remote honors `stream 0, !active` → close child stdin | `StdinClosed` → close child stdin |
| (no legacy — new) the child closes its own stdin, the remote reports it | `StdinClosed` (code `26`, remote→master) → master `close(0)`, stops framing |
| (no legacy — new) the master's local stdout sink dies, the master reports it | `StdoutClosed` (code `27`, master→remote) → the remote closes the child's stdout read end; the child's next write `EPIPE`s |
| (no legacy — new) the master's saved-stderr sink dies, the master reports it | `StderrClosed` (code `28`, master→remote) → the remote closes the child's stderr read end; the child's next write `EPIPE`s |

**Length-field note.** The legacy header used a **4-byte** payload
length (`u32`); the `TLVFrame` header uses a **3-byte** length
(`frame.rs:200`), so the field itself represents up to `0xFFFFFF`
(16 MiB). The session bounds the *payload* to `MAX_MUX_READ`
(`frame.rs:31`) — the read scratch, the max frame payload, and the
length cap all reference that single constant (§4.3/§4.6) — far under
the field's range, so no overflow. The existing boot caps
(`MAX_CMD_BLOCK`, `MAX_SPAWN_FAULT`) are untouched.

**Alternatives (not recommended).**

- **stream-in-payload (2 codes):** `Data 23` / `Close 24` with the
  stream as the first payload bytes. Fewer codes, but the stream rides in
  the payload, the 3-byte length must cover it, and it departs from the
  "code = frame type" identity the `TLVFrame` family is built on.
- **stream-specific (4 codes):** `Data0` / `Data1` / `Close0` /
  `Close1`, with `Data0` / `Close0` reused in both directions (keyboard
  and child stdout share `Data0`; the two TTY/stdout EOFs share
  `Close0`). Fewer codes, but the type name is direction-ambiguous
  (`Data0` is keyboard in one direction and child stdout in the other),
  which works against the "well-typed, no confusion" goal (§4.5).

**Recommend the direction-specific 6 codes (§5):** each code has one
meaning, the type name matches it, each receiver's fixed set is
disjoint, and the demux stays a pure code match.

---

## 6. The transport floor (stays — with one addition)

Independent of the framing port, the following remain in `impl Session`,
because they are the design substrate, not incidental framing:

- **`poll_wait`** — the single `poll(2)` call pattern (D2). QA:
  `poll_syscall_single` (`pattern_qa.rs:247`) and the two "reachable"
  checks. The session *is* the poll loop. It now conditions **both**
  directions on `poll` readiness: POLLIN for the parser, POLLOUT for the sender — and the
  source fds (the master's stdin; the remote's child stdout/stderr) enter
  the list only while the outbound slot is empty (§4.2).
- **`read_some`** — the one blocking `read(2)` primitive. Channel, child
  stdout/stderr, keyboard, and every death-pipe drain use it; it is the
  only path that moves bytes off the fds into the parser. Source reads
  (keyboard, child stdout/stderr) are capped at `MAX_MUX_READ`, so the
  frame they prepare is bounded (§4.2).
- **`write_some` (new)** — the write analog of `read_some`: a single
  `write(2)` (EINTR re-write) returning the byte count, no
  partial-write loop. The session's **channel frame** writes use it
  (on the `POLLOUT` wake, §4.4).
- **`write_all`** — the one `write(2)` partial-write loop. It remains
  only for the **boot** delivery + handshake (and the log's dgram
  write). The **local sinks** (the master's child-output →
  stdout/saved-stderr, the remote's keyboard → child stdin) moved off
  it: they are `poll`-driven non-blocking pending writes on
  `write_some` (main spec §4.3.7/§4.4.6, wire spec §3.5.4) — a full
  sink pipe must never block the loop, and the blocking wait on a full
  sink is exactly the regression the pending buffers remove.
- **`close`** — per-sink demotion (P9/P15), the close-frame sink close
  (P7/P16), and the stream-drop on EOF.
- **`waitpid_nb` / `waitpid_block`** — the reaping sites. QA:
  `waitpid_nb_seven_sites` (== 7), `waitpid_nb_split_two_five`
  (remote 2 / master 5), `waitpid_block_one_site` (== 1).

This is **not** a limitation on the port — it is the floor the
uniformity is built on. Protocol uniformity means *all channel traffic is
framed by one `TLVFrame` discipline over the same `procx` transport*;
the transport itself is what the threadless, time-bound-free design
(D2/D4/D5) and the QA invariants require. The only change is the
addition of `write_some` and the retirement of `writev`.

---

## 7. Accompanying work items (the plan's surface)

| Surface | Change | Where |
|---|---|---|
| **`procx.rs`** | Add `write_some` (single `write(2)`, EINTR re-write, returns byte count) — the write analog of `read_some` | `src/procx.rs` (next to `read_some` `:102`) |
| **`frame.rs`** | Add the 6 session `TLVFrame`s (+ 6 `TLVFrameCode` variants + the `u8`/`TryFrom<u8>` mappings); add the **incremental parser** (code → select → length → payload, 0-or-1 state) and the **incremental sender** (frame bytes + offset, `write_some`-driven); add the `SessionFrame` dispatcher; add the length cap, EOF-mid-frame discard, and the **stateful expected set** (lane monotonicity, §4.3); **retire** `Frame`, `header`, `parse_header`, `FrameAcc`, `send_frame`, and `writev_all`/`writev` | `src/frame.rs` |
| **`impl Session` (both)** | Replace `FrameAcc` + `send_frame` with the 0-or-1 incremental parser/sender; the dispatch is a `match` over `SessionFrame`; **keep the source out of the poll list while the outbound slot is filled, and cap source reads at `MAX_MUX_READ`** (§4.2); keep the branch order (D3) and the per-sink demotion (P9/P10/P15) exactly as-is; the close-driven sink close (P7/P16) is kept, but its legacy tolerance of repeated/post-close frames moves from call-site no-ops to the parser's protocol error (lane monotonicity, §4.3); the local sinks move off `write_all` to `poll`-driven non-blocking pending writes (`O_NONBLOCK` sinks, a bounded pending buffer, the `POLLOUT` flush, the deferred close, and the channel's read-side hold while the pending is non-empty — main spec §4.3.7/§4.4.6) | `src/master.rs` (`Session::finish`), `src/remote.rs` (`Session::finish`) |
| **QA invariants** | `writev_syscall_one` (`pattern_qa.rs:344`) and `writev_all_one_call` (`:351`) → **retire** (the session is the only `writev` user; post-port `writev` is unused). `poll`/`waitpid`/`setsid`/`setpgid`/`unsafe`-containment counts are **unchanged**. Optionally add a "session frames are `TLVFrame`s / the session has no `writev` and no blocking frame write" assertion | `tests/pattern_qa.rs`; `Main specification.md` §5.3 |
| **Test harness codec** | Re-implement `frame`, `demux_frames`, `split_confirmation`, `split_lenient`, `streamed`, `has_close` for the 4-byte header (the harness *encodes* session frames, so it lays `code + 3-byte length + payload`). `spawn_report_head` is **unchanged** (the spawn report is already a `TLVFrame`). The harness must byte-match the crate or the whole local suite (t1–t7b, tsig, p10, psn, L1–L3) goes red | `tests/common/mod.rs:666–802`; consumers in `remote_suite.rs`, `payload_fidelity.rs`, `master_suite.rs` |
| **Fake proxy** | **Unaffected** — it consumes the helper *line* + boot bytes; it never touches the session frames | `tests/fake_proxy/bin.rs` |
| **Specs** | `Wire protocol.md` §3.1 (constants — `PACKLEN`/`!HbIx` retire, the 4-byte header and codes 23–28), §3.5 (header, code numbering, and **§3.5.4 rewritten in full**: the `writev` atomicity bullet retires with `writev`; the accumulator bullet ("a whole frame exists before any header decode") is replaced by the **incremental discipline** (0-or-1 in flight, `poll`-driven read/write, over-read cap, length cap, EOF-mid-frame discard, source exclusion (flow control)); the close no-op bullet ("repeatedly-arriving close frames (or data after a close) … are no-ops, never errors") is **tightened** to **lane monotonicity** (a close is once-and-final; a violation is a protocol error — a deliberate behavior change); the one-writer-per-fd bullet is kept), the sequence diagram (steps 7–15, plus the intro note "only from step 7 on does the channel carry the 8-byte-header multiplex frames"). `Main specification.md` §2.1, §2.4, §2.5 (the P1–P4, P7, P8, P10–P13, P15, P16, P18 rows — the `writev` references, the accumulator wording, and the close no-op → protocol-error discipline), §5.3 (the `writev` row → retired; add the `write_some` note). `README.md` stream-honoring description. `Exit codes.md` is **untouched by the port** (no exit status changes); it enters only when the deferred protocol-error handling (§10) settles | `Main specification.md`, `Wire protocol.md`, `README.md` |

The harness is *outside* the QA scan (`tests/` is excluded,
`pattern_qa.rs:7`), so re-writing its codec is *permitted* — but it is a
must-stay-in-sync work item.

---

## 8. Compatibility / migration (no migration required)

**The self-delivery design makes the wire change self-contained per
session.** Main spec §1.3 goal 1 / §4.3.2: the master reads its own
artifact (`/proc/self/exe` by default, `master.rs:172`) and streams
exactly that to the called VM; the remote `exec`s that exact copy.
Within a session, **master and remote are always the same binary**, so
the channel's wire format is always consistent. Upgrading the master
*necessarily* upgrades the delivered remote — there is no independent
remote version.

Consequences:

- **No coordinated cutover, no version negotiation.** A new binary
  delivers a new remote; an old binary delivers an old remote; they never
  mix within a session. The port can land in one change without a
  migration story.
- **The only residual is the probe corpus.** The `--exe` override
  (§4.3.2) lets a test choose a fixed artifact. A test that pairs a new
  master with a *stale* `--exe` corpus (built before the port) would
  misframe on the first session frame. That is a **test-harness** concern
  (rebuild the corpus from the current tree, which `make client`
  already does), not a deployment one.

This corrects the earlier "compatibility is the dominant risk" finding,
which assumed an independently-versioned remote. That premise does not
hold for this protocol.

---

## 9. Implementation outline (the plan)

Ordered so the tree builds and the local suites stay green at each
stage where possible:

1. **Transport primitive (`procx.rs`).** Add `write_some` (single
   `write(2)`, EINTR re-write, returns the byte count) next to
   `read_some`.
2. **Wire + frames (`frame.rs`).**
   - Add
     `TLVFrameCode::{StdinData, StdoutData, StderrData, StdinClosed,
     StdoutClosed, StderrClosed}` (23–28) and their `u8` mappings.
   - Add the six session `TLVFrame`s: `StdinClosed`/`StdoutClosed`/
     `StderrClosed` via `no_payload_tlv_frame!`;
     `StdinData(Vec<u8>)`/`StdoutData(Vec<u8>)`/`StderrData(Vec<u8>)` as
     payload frames (clone the `SpawnFault` encode shape).
   - Add the **incremental parser** (0-or-1 state: read code → select
     type → read length → read payload, over-read cap, length cap,
     EOF-mid-frame discard) and the **incremental sender** (0-or-1 state:
     frame bytes + offset, `write_some`-driven).
   - Add the `SessionFrame` enum + `parse(code, …)` dispatcher.
   - **Retire** `Frame`, `header`, `parse_header`, `FrameAcc`,
     `send_frame`, `writev_all`/`writev` (confirm zero remaining callers
     first).
3. **Sessions (`master.rs`, `remote.rs`).**
   - Replace `FrameAcc` + `Frame` dispatch with the 0-or-1 incremental
     parser/sender; the dispatch is a `match` over `SessionFrame`.
   - Replace `send_frame` with the incremental sender; keep the local
     sinks on `write_all`.
   - Hold the source poll out of the list while the outbound slot is
     filled (the master's stdin; the remote's child stdout/stderr) and
     cap source reads at `MAX_MUX_READ` (§4.2); make the inbound
     parser's expected set stateful so it drops a lane's codes on
     close (lane
     monotonicity, §4.3) and fails a post-close frame as a protocol
     error.
   - Keep the branch order (D3), the per-sink demotion (P9/P10/P15),
     and the stream-0 close ⇒ `close(1)` behavior (main spec §4.3.7)
     intact; the close-driven sink close (P7/P16) keeps its action, with
     its legacy repeated/post-close tolerance moved into the parser as
     the protocol error (lane monotonicity, §4.3).
4. **QA (`tests/pattern_qa.rs`).** Retire `writev_syscall_one` and
   `writev_all_one_call` (or re-point to 0 with a rationale note); leave
   `poll`/`waitpid` counts untouched.
5. **Test harness (`tests/common/mod.rs`) + suites.** Re-implement the
   frame codec for the 4-byte header; run the full local matrix
   (remote suite, master suite, payload fidelity, bootstrap L1–L3) and
   confirm green.
6. **Specs + README.** Update `Wire protocol.md` (§3.1, §3.5 incl. the
   §3.5.4 rewrite, the sequence diagram), `Main specification.md`
   (§2.1, §2.4, §2.5, §5.3), and `README.md` to match the shipped bytes
   (§5.6 definition of done) — **in the same change as the code**.
7. **Build + clippy.** `make client` (static-link + size-budget check),
   `make test`, `make clippy` — clippy must be silent.

---

## 10. Open / deferred

- **`MAX_MUX_READ` value.** Settled after the port: `64 * 1024 - 4`
  (wire spec §3.1).  A framed read (`4 + MAX_MUX_READ` = 65536) fits
  one default pipe, which is what bounds the `poll`-driven channel
  frame's bounded block — the peer's drain of the pipe's pre-existing
  contents, or `EPIPE` on a dead peer.  The knob remains the single
  constant that bounds the read scratch, the max frame payload, the
  length cap, and the source-read cap (§4.6).
- **Protocol-error handling.** Both sides detect an out-of-set frame —
  a post-close data/close frame (lane monotonicity, §4.3) or an unknown
  code — and fail the read as a protocol error. *How* each side handles
  the error (log and end the session, what exit status it surfaces, what
  the remote does when its master misbehaves) is deliberately open, to be
  settled separately. The port itself changes no exit status; only this
  deferred handling carries exit-code consequences, and it lands in
  `Exit codes.md` (the third normative spec in this directory — the
  two-plane design): the master's settlement must name a caller's status
  there, where the reserved block 124–127 is qrsh's own (124 the
  defensive default, 125 no report / refusal / spawn failure, 127 cannot
  execute; 126 is never settled by qrsh) and any status outside it is
  necessarily the waited side's own — its §5 (the settlements) gains a
  row; the remote's own settlement (the internal plane, its §4.1) is
  where the remote-side behavior lands.
- **Type-safe send path.** Deferred: make a blocking send
  *unreachable* in the session loop by mistake (the sender type exposes
  only the incremental method; `write_all` is out of the session's
  scope). A code-organization refinement after the port works (§4.6).
- **Spec-vs-shipped timing.** The normative specs currently *describe*
  the 8-byte header. They are updated **in the same change as the code**
  (step 6), per §5.6, so spec and shipped bytes never diverge in the
  tree. This is why the spec edits are *recorded here* (this report) but
  are not applied to `doc/specs/*` until the port lands.
- **`--exe` probe corpus.** Any frozen corpus used by the payload-
  fidelity / bootstrap suites must be rebuilt from the post-port tree,
  else it misframes (§8 residual).
