# AGENTS.md — qrsh

One statically linked Rust binary, two roles: **master** (calling side, spawns
`qrexec-client-vm <vm> qubes.VMShell`) and **remote** (called side, runs
fileless from the artifact the master streams over the channel). The
normative specs are `doc/specs/Main specification.md`, the companion
`doc/specs/Wire protocol.md`, and `doc/specs/Exit codes.md` (the
exit-code behavior: the caller's status — the contract — versus the
internal codes the machinery uses, and which codes `qrsh` reserves for
itself — the wire spec's §3.7 and the main spec's §4.7 point there; the
main spec's section 3 points to the wire spec; source comments name the
wire document "the wire spec").
Comments cite
sections, and spec + README must match shipped behavior (definition of
done, main spec §5.6).

## Commands

- `make client` — release build **plus** artifact checks: static-link check
  (`file`), 1.5 MiB size-budget check, build-log line. Use this, not bare
  `cargo build --release`, when producing the artifact.
- `make test` — builds the release artifact, then `cargo test --release`.
  Plain `cargo test` (debug) works for all local suites but should not be
  used since it is slower to compile (the `--release` version is built
  most all the time).
- `make test-qubes VM=<vm>` — the real Qubes matrix; the domain must be
  disposable or expendable (tests intentionally leave orphans in it).
  Without `QUBES_TEST_VM` it skips, never fails.
- `make build-tests` — inspect issues not found by simply `make build`
  because they appear only during test compilation.
- `make clippy` — inspect issues found by clippy.  Clippy needs to be
  silent to consider the work done.
- One test suite / one case: `cargo test --test <suite> <name-filter>`.
  Suites: `pattern_qa`, `remote_suite`, `master_suite`, `payload_fidelity`,
  `bootstrap_suite`, `protocol_matrix`, `qubes_matrix`.
- `make dist` / `srpm` / `rpm` — Fedora mock build inputs (Jenkinsfile →
  `genericFedoraRPMPipeline`); the distro version is read from `qrsh.spec`,
  keep it in sync with `Cargo.toml`.

Build is host-target only (no `--target` anywhere). Static linking is forced
by `RUSTFLAGS=-C target-feature=+crt-static` in `.cargo/config.toml`, so build
hosts need the glibc-static archives.

## Source layout

- `src/main.rs` — entry: SIGPIPE ignore, role dispatch (first token `-s` ⇒
  remote), top-level catch-all, the single status point.
- `src/master.rs` / `src/remote.rs` — the two roles (spec §4.3 / §4.4); each
  is one poll loop.
- `src/frame.rs` — the wire contract (wire spec §3): frame header,
  control codes, caps. `src/argv.rs` — the command codec: NUL-joined,
  4 MiB cap, raw `Vec<OsString>`.
- `src/procx.rs` — all syscalls, the only `unsafe`. `src/log.rs` — syslog
  emulation (idents `qrsh.master` / `qrsh.remote`). `src/sigpipe.rs` — the
  SIGCHLD death pipe.
- `tests/fake_proxy/bin.rs` — `fake-qrsh-proxy`, a test-only `[[bin]]` that
  stands in for `qrexec-client-vm` (removed from the RPM at install). Env
  hooks `BSH_FAKE_CAPTURE=<path>` / `BSH_FAKE_TAMPER=short-n` drive the
  bootstrap lane (L3/L2); the scripted-peer hooks `BSH_FAKE_SCRIPT=<path>`
  (plus `_CAPTURE`, `_EXIT`, `_QUIET`, `_HOLD`, `_DONE`) speak a fixed
  script as "the remote" and capture the master's writes (the protocol
  matrix's master-side driver).

## Testing quirks

- Drivers use the `qrsh` binary cargo built for the same test run
  (`CARGO_BIN_EXE_qrsh`) — no pre-build step needed for local suites.
- Log assertions read the run's own datagrams through a private tap the
  harness points `QRSH_LOG_SOCK` at (main spec §4.8) — always readable,
  so a missing marker is a real failure. The Qubes matrix's in-VM journal
  audit reports **SKIP**, never fail, when that journal is unreadable;
  the matrix skips without a host.
- Per-case watchdog in the driver: 30 s — it guards the driver against
  hang-regressions, it is not a session-speed bound.

## Prose style guide

* Forbidden terminology: "gate", "pin".
* Code comments and documentation language must be short, eschew metaphors
  instead using literal language, and always unambiguous.

## Release process

* Be sure you are in `master` branch and not in a worktree.
* Confirm that the `origin` remote `master` branch matches the local one.
* Bump spec version if the version in spec matches the latest `v<X>.<Y>.<Z>` tag.
  * Version numbers in code are formatted `<MAJOR>.<MINOR>.<MICRO>`.
  * Version numbers in tags are formatted `v<X>.<Y>.<Z>`.
* Match the versions in other files to that version (I think the Cargo files
  have a version too).
* Stop for user review.
* Commit, then tag (with a lightweight tag).
* Push `master` to `buildserver` (`git push buildserver master`) and push
  the tags to that remote too (`git push --tags buildserver`).
* Await for user to confirm that the builds in the build server are green.
* Push to `origin` — both the `master` branch and the tags.
