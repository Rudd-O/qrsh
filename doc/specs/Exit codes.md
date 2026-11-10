# Exit codes of `qrsh`

Status: **normative**. This document is the **single source of truth** for
the terminal status of both planes of `qrsh`: (a) the status the **master**
surfaces to its caller — every status a calling program can end with — and
(b) the codes the rest of the machinery uses: the **remote role's own**
terminal status, the report codes the protocol travels on the channel, and
the helper script's and the proxy's exit codes. Plane (a) is the
**contract**: the useful signal programs can rely on, and the only plane
whose stability is guaranteed across releases — a caller's program may
branch on it. Plane (b) is the **machinery** that feeds (a); it is
specified only as far as the settlements (§5) need it, and its values are
pinned (by the wire spec) only where the protocol interop requires them.
It is the companion of `Main specification.md` and `Wire protocol.md`
(same directory): the wire spec's §3.7 and the main spec's §4.7 are
summaries that point here, and the source comments that name "the
exit-code spec" name this file. Where a §-number is cited, it names a
section of the main specification unless it is a `§3.x` (the wire spec).

## 1. The two planes

* **The caller's status** — the terminal exit status of the **master**
  process. It is the only status the master's caller can observe; the
  remote's own exit, the report codes, and the helper's and the proxy's
  exits are all invisible to it except insofar as §5 says they feed the
  master's settlements. The kinds of the caller's status: §2 (pass-through
  and reserved); the one code reserved but never settled by `qrsh`: §3;
  the ambiguity, and why it is acceptable: §6.
* **The internal codes** — §4:
  * the **remote role's own** terminal status — what the remote process
    itself exits with (§4.1);
  * the **report codes the protocol travels** — the frame codes, the
    unframed §3.2.3 residue's retval, the err-lane byte (§4.2);
  * the **helper script's** and the **proxy's** exit codes (§4.3).

The split is load-bearing: in several failure cases the master's
settlement is *fed* by a code the remote (or the helper) chose — and in
one case the remote's own process exit is **not** the fault code at all
(the spawn fault: the remote exits its `process_exit`, and the fault code
rides the `SpawnFault` frame — §4.1). Treating "the terminal status either
role settles" as one plane conflates what the caller sees with what the
machinery uses; §5 is the map between the two, and it is the map the
stability guarantee actually attaches to.

## 2. The caller's status

Every terminal status of the master is one of two kinds.

* **Pass-through** — the waited proxy's (and, through it, the waited
  child's) own status, carried end to end with **no remap** by the master:
  * a `WIFEXITED` code → that code, verbatim — `0`, or any of `1`, `125`,
    `126`, `127`, … if the child or the proxy itself produced one;
  * a `WIFSIGNALED` death → `128 + signum` (the shell convention:
    `130` SIGINT, `137` SIGKILL, …), converted once at the status point
    (main spec §4.7; §7 below).

  In a clean session the waited child's status arrives the long way: the
  remote's own exit is the carrier (§4.1), the helper's exec makes it the
  helper's exit, the proxy exits with the session's status, and the master
  takes the proxy's waited status (the P18 closeout, §5). In the failure
  cases the waited status is the proxy's (or the helper's) *own* status —
  e.g. the 126 of §3.

* **Reserved** — a code **settled at a named position** of `qrsh`'s own
  logic — chosen by the settling role, or copied out of the report the
  other role sent — to report a failure in `qrsh`'s own operation, where
  the failure is `qrsh`'s rather than a waited child's. The reserved set
  is exactly **{124, 125, 127}** (the table below); §3 is the code *outside*
  this set that `qrsh` may still not emit. With the 126 of §3 the
  reserved codes form the contiguous block **124–127**: any status
  outside that block (`0`, `1`, the 128+signum conversions) is
  necessarily the waited side's own, never a `qrsh` settlement.

| Code | Name | When the caller sees it |
|---|---|---|
| **124** | *defensive default* | the master's usage error; the master's saved-stderr `dup` failure and the boot-phase read faults (a genuine `EIO`, §4.3.3/§4.3.4/§4.3.5); the master's defensive status disagreement (a death wake with no waitable status, P17); the top-level catch-all (an unhandled panic, §4.1) — and the remote's own 124-class (its usage error, the channel-EOF-with-live-child P6, the defensive P5 disagreement), which reach the caller **carried** as the proxy's waited status (§5). |
| **125** | *no report / refusal / spawn failure* | the command-handshake refusal — the master's settlement on its `ExecNAK` read; a **missing** spawn report (lane EOF before the frame completes — including the remote's confirmation-channel death, §4.4.5, where the remote's own exit is 124 but the caller sees this 125 — a wrong code byte at the report position, a `SpawnFault` refused at its 1 KiB length check, a truncated report payload — "domain does not exist / the service did not report", including the dead boot channel with no §3.2.3 residue to scrape); the remote's **spawn failures** — the fault code the remote puts on the `SpawnFault` frame (the pre-fork pipe/wiring/fork class, an `execve` "other errno", and the corrupt-lane-byte boot class — main spec §4.4.3/§4.4.4/§4.5), which the master settles as its own 125; every **bootstrap-script** fault row (wire spec §3.2.3) — the residue's retval, or the helper's waited status (§5); and the master's proxy-death report's not-yet-reaped arm (§4.3.4 item 3). |
| **127** | *cannot execute* | the remote child's `ENOENT`/`EACCES`/`ENOEXEC` class — the fault code on the frame (message `cannot execute <cmd>: no such file or directory`); the master's own proxy-spawn failure (fork/exec/wiring of `qrexec-client-vm`, §4.3.3); and the master's artifact-read failure (its `open`/`read` of the deliverable, §4.3.2). |

## 3. The reserved-but-not-ours code: 126

**`126` is reserved for the `qrexec-client-vm` proxy's permission-denied
status. `qrsh` generates no 126 of its own — no role's own logic ever
settles on 126, and the remote never surfaces one at all (it has no
proxy; its failure classes are 125/127/124).**

* QubesOS's `qrexec-client-vm` exits **126** when the policy denies the
  connection to the called VM (its "Request refused"). That status is the
  proxy's, and the master surfaces it **by passing it through** — at the
  pre-session channel-fault positions (the proxy-death report, §4.3.4
  item 3, where the master settles on the proxy's waited status) and the
  session closeout (§4.3.7). A master whose terminal status is therefore
  `126` has necessarily **not** produced it.
* The reservation keeps **"the connection was refused by QubesOS" (126)**
  distinguishable from **"the command failed to run on the called side"
  (125)** and **"cannot execute" (127)**. Before this document, the
  "other spawn failure" class also used 126, which made the proxy's
  permission-denied and `qrsh`'s own spawn failure indistinguishable to
  the caller; that class is now folded into 125 (§2).

## 4. The internal codes (the other plane)

### 4.1 The remote role's own terminal status

What the remote process itself exits with. It is **not** the caller's
status — §5 says what the caller sees in each case — and in one row it
diverges from the fault code: the spawn fault.

| The remote's situation | The remote's exit | What the protocol carries instead |
|---|---|---|
| a clean session | the waited child's status — the exit code verbatim; a signal death converted to `128 + signum` at the remote's own status point | — (this status **is** the pass-through carrier: helper → proxy → master, §5) |
| a spawn fault | `process_exit`: **124** (the pre-fork and corrupt-lane classes) or **0** (the exec line — the frame carries the code) | the fault code **125** (the "other errno" and corrupt-lane classes) or **127** (the `ENOENT` class) on the `SpawnFault` frame |
| the handshake refusal (§4.4.2) | **125** | the `ExecNAK` frame |
| the confirmation-channel death before the session (§4.4.5) | **124** | — (the clean `SpawnConfirmation` had already left) |
| the channel EOF with the child alive (P6) | **124** | — |
| the defensive status disagreement (a death wake with no waitable status, P5) | **124** | — |
| the usage error; the catch-all | **124** | — |

The remote never surfaces a 126: it has no proxy; its failure classes are
125/127/124, fed by the err-lane classification of §4.2.

### 4.2 The report codes the protocol travels

Protocol values, not exit codes (wire spec §3.3/§3.4, main spec §4.4.4/§4.5): the
frame codes — `Ready`, `ExecAck`, `ExecNAK` (19), `SpawnConfirmation`
(0), `SpawnFault` (its 125/127 fault code) — the unframed §3.2.3 residue's
retval (**125** throughout), and the err-lane byte: the child's one
classified byte — `1` for `{ENOENT, EACCES, ENOEXEC}` (→ 127), `2` for any
other `execve` errno (→ 125), a byte that is neither being the
corrupt-lane class (→ 125). The byte's class is the whole report; the
parent formats the message. Where one of these values becomes the
caller's status, §5 names the settlement.

### 4.3 The helper's and the proxy's exit codes

* The **helper** (the §3.2.2 boot script, on the called side): exits
  **125** on its fault rows (wire spec §3.2.3 — the unframed residue
  written first), and otherwise execs the remote, so the remote's own
  exit (§4.1) is the helper's.
* The **proxy** (`qrexec-client-vm`, the master's only direct child): its
  own status on its own failure — **126** on the permission-denied (§3);
  and otherwise the session's status (the helper's exit — the
  qrexec-client-vm convention the master annotates in its closeout line).

## 5. The settlements (internal → caller)

Every internal code reaches the caller's status at exactly one named
master settlement position — and nowhere else:

| The caller's situation | The caller's status | The master's settlement |
|---|---|---|
| a clean session | the child's status; `128 + signum` on a signal death | the P18 closeout (and the P17 proxy-death wake): the proxy's waited status — the remote's own exit (§4.1) is the carrier |
| the proxy's own failure, pre-session | the proxy's status — e.g. **126** (§3) | the proxy-death report, its waited arm (§4.3.4 item 3) |
| the handshake was refused | **125** | the master's own settlement, on its `ExecNAK` read (§4.3.4) |
| a spawn fault | **127** (the `ENOENT` class) / **125** (the other) | the master's own settlement, on the `SpawnFault` frame's fault code — the remote's own exit (`124`/`0`) is not the caller's status (§4.3.5) |
| no spawn report — the lane died (including the remote's confirmation-channel death, §4.4.5), the wrong byte, no residue | **125** | the confirmation-phase EOF; the proxy-death report's not-yet-reaped arm (§4.3.4/§4.3.5) |
| a bootstrap fault | **125** | the delivery write's residue scrape (the `remote: <msg>` line) — or, when the delivery write had completed and the helper's §3.2.3 exit is the report, the proxy-death report's waited arm (§4.3.4) |
| the remote's own 124-class (§4.1: the usage error, P5, P6) | **124** | carried: the remote's exit is the helper's exit is the proxy's status — the proxy-death report's waited arm (usage), or the P18 closeout / the P17 death wake (P5, P6) |
| the master's own failure | **124** (usage, the `dup`, a genuine `EIO` read, P17, the catch-all) / **127** (the proxy spawn, the artifact read) | direct, at the failing position |

## 6. The ambiguity, and why it is acceptable

Because pass-through is verbatim, a user command (remote) or the proxy
(master) that exits `124`, `125`, `126`, or `127` is **indistinguishable by
code** from the reserved class of the same number. This is inherent to
carrying a child's status verbatim (the shell's own property), not a
`qrsh` defect. The disambiguator is the journal:

* a spawn-failure/refusal is preceded by the `remote: <msg>` line (the
  report's message) or the proxy-death line;
* a clean session's code is preceded by the session's `Started <cmd>`
  line and — on the remote — the `child exited, status <c>` line.

The code is the machine-readable summary; the journal is the diagnostic.

## 7. The single status point (pointer)

Every terminal status — reserved or pass-through — of either role is
converted **exactly once**, at the single status point, before `exit`
(main spec §4.7): a reserved code passes through as the code; a waited
status is decomposed from the POSIX wait word as in §2 above. The point
serves both roles: the master's conversion is the one that produces the
caller's status (§2); the remote's conversion produces the internal
status the chain carries (§4.1). A signal death is converted by the role
that waited on it — the remote, for the child; the master, for the proxy.
The point is structural: every loop exit, every report settlement, every
refusal, and the catch-all converge on it; there is no exit path that
bypasses it.

## 8. Summary (quick reference)

**The caller's status** (the contract):

| Status | Kind | Meaning |
|---|---|---|
| the child's / proxy's own code (incl. `0`) | pass-through | a clean session, carried end to end (§2) |
| **125** | reserved | no report / refusal / spawn failure (the folded class, §2) |
| **126** | **pass-through only** | the `qrexec-client-vm` proxy's permission-denied status; `qrsh` never generates it (§3) |
| **127** | reserved | cannot execute — remote child `ENOENT`/`EACCES`/`ENOEXEC`; master proxy-spawn or artifact-read failure (§2) |
| **128 + signum** | pass-through (converted) | signal death: `130` SIGINT, `137` SIGKILL, … (§2) |
| **124** | reserved | defensive default — usage, P6, status disagreement, the catch-all (§2) |

**The internal codes** (the machinery, §4): the remote's own exit
(clean = the child's status, the carrier; a spawn fault = `process_exit`
`124`/`0`, the fault code on the frame; refusal = `125`; the
124-class = `124`), the report codes the protocol travels (the frame codes, the
residue's retval `125`, the err-lane byte `1`/`2`), the helper's exit
(fault rows `125`, otherwise the remote's), and the proxy's exit (its own
— `126` on the permission-denied — otherwise the session's status). §5 is
the map between the two planes.
