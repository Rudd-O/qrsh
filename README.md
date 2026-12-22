# qrsh: execute programs across Qubes OS VMs

The computer program `qrsh` shipped in this toolkit uses the `qubes.VMShell`
Qubes RPC service to provide an *interactive* session with a shell interpreter
(or any program of your choice) from a VM to any other VM.

This program supersedes `bombshell-client` from the
[ansible-qubes](https://github.com/Rudd-O/ansible-qubes) project.  It is
more than twice as fast and it has fewer on-system dependencies than the
old program.  Like `bombshell-client`, at session start it streams a copy
of itself over the qrexec channel to the called VM.  Unlike
`bombshell-client`, this program is a single statically linked binary.
A shim `bombshell-client` ships as a Fedora subpackage in this project
(see below) which runs `qrsh` when `bombshell-client` is invoked.

`qrsh` and the other programs in this toolkit that
depend on it, can be used to run operations from one VM to another,
in the following combinations:

* Qubes VM -> Qubes VM
* Qubes VM -> Qubes `dom0` (see below for enablement instructions)
* Qubes `dom0` -> Qubes VM
* Qubes VM -> network (SSH) -> Qubes VM on another Qubes host (see below)
* normal desktop Linux -> network (SSH) -> Qubes VM on another Qubes host

What this means for you is quite simple.  With this toolkit, you can completely
script the setup and maintenance of an entire network of Qubes OS machines.

Contributions always welcome.

**Security notes:**

1. Please be *absolutely sure* you have reviewed this code before using it.
2. These programs are stdin / stdout / stderr proxies over `qubes.VMShell`
   that allow the calling VM to create interactive and batch sessions in
   another VM.  Treat the resulting output from the called programs with
   the appropriate security precautions involving parsing untrusted input.

The `qrsh` binary streams a *fixed compiled artifact over the channel* that
verifies its length against the length published in the same helper line
before the session starts. The check protects the lane from a truncated or
mis-counted delivery; it does not protect from a rogue master and does not
claim to.


## Remote shell usage

```sh
qrsh <vmname> command-to-run [arguments...]
```

The command above spawns a `command-to-run` on `vmname`, interactively.
Standard input, output, and error work as you would expect them to work --
you can type or pipe data, and said data will be fed to the remote end as
standard input, with the remote end's standard output and standard error
coming to your terminal's standard output and standard error.

Signals sent to the local `qrsh` client are entirely a local
event, like `ssh -T`: nothing is relayed to the program running
in the `vmname`.  A `Ctrl-C` at your terminal ends the session on
this side; if the remote command was still running it is orphaned
in the `vmname` (the call is idempotently safe to script — when
the session ends for any reason, the remote side detects the
channel close and leaves its processes running, it never kills
them).

The remote end's streams are honored the moment they close: when
the remote command closes its standard output (or standard error),
`qrsh` closes the same stream on your side, and your own standard
error stays available for error messages.  This composes well with
pipelines — `qrsh <vm> <cmd> | program` sees EOF on the master's
output as soon as the remote stops producing it, instead of
hanging until the remote session itself ends.  Conversely,
closing the master's standard input (e.g. `qrsh <vm> <cmd>
</dev/null`) is relayed, so the remote child processes see EOF on
their own standard input instead of blocking forever.  And the
reverse holds for your own pipeline: if the downstream reader closes
(e.g. `qrsh <vm> <cmd> | head -3`), the remote command's next write
to that stream fails with `EPIPE` — the reader is gone — so the
session ends promptly instead of relaying to a dead reader, with the
same pipe semantics as a local pipeline.

```sh
qrsh -d <vmname> command-to-run [arguments...]
```

Spawns the `command-to-run` on the `vmname`, interactively, with debug
logging of the communication channel interaction behavior: the debug
lines go to syslog on each side — the invoker's (`qrsh.master`) and
the `vmname`'s root journal (`qrsh.remote`).

Fairly simple:

```sh
qrsh vmname bash
```

starts an interactive bash shell (without a prompt, as there is no tty)
on the machine `vmname`.  Any program can be run in this way.  For
example:

```sh
qrsh vmname hostname
```

should give you the host name of the VM `vmname`.

The rsync manpage documents the use of a special form of rsh to connect
to remote hosts -- rsync's `--rsh` option can be used with `qrsh`
to run rsync against other VMs as if they were normal SSH hosts.

### Exit codes

The session exits with the remote command's own status, as `ssh`
does; `qrsh`'s own failures settle on reserved codes (**126** is
the Qubes policy refusing the call).  The full list is in
document [doc/specs/Exit codes.md](doc/specs/Exit%20codes.md).

### Enabling qrsh access to dom0

`dom0` needs its `qubes.VMShell` service activated.  As `root` in `dom0`,
create a file `/etc/qubes-rpc/qubes.VMShell` with mode `0755` and make
sure its contents say `/bin/bash`.

You will then create a file `/etc/qubes/policy.d/80-qrsh.policy`
with mode 0664, owned by `root` and group `qubes`.  Add a policy
line towards the top of the file:

```
qubes.VMShell           *           controller          *     allow
```

Where `controller` represents the name of the VM you will be executing
`qrsh` against `dom0` from.

That's it -- `qrsh` should work against `dom0` now.  Of course,
you can adjust the policy to have it not ask — do the security math
on what that implies.

## Installation

`qrsh` is a single statically linked binary.  You can compile it from
source, or build a Fedora RPM and install that.

### Compiling from source

You need a Rust toolchain (the Makefile expects the rustup stable) and
the glibc static archives: the build enforces static linking through
`.cargo/config.toml` (`-C target-feature=+crt-static`), so the host must
provide them.  On a Fedora disposable VM:

```sh
sudo dnf install glibc-static
```

If you don't have Rust yet, install it with rustup and restart your
shell afterwards:

```sh
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

Then build:

```sh
make client
```

`make client` compiles the release artifact and checks it (static
linking and the 1.5 MiB size budget); the binary lands at
`target/release/qrsh`.  The build is host-target only — there is no
`--target` anywhere.

Copy that binary into your template or standalone VM, placing it in
a directory on your `PATH` and making it executable:

```sh
qvm-copy target/release/qrsh
# choose the target VM
# now, in the target VM
mv ~/QubesIncoming/*/qrsh /usr/local/bin/ # or /usr/bin for templates
chmod +x /usr/local/bin/qrsh
```

### Building the Fedora RPM

To build an RPM you can install on Fedora:

```sh
make rpm
```

This packs a source tarball, runs `rpmbuild -ta` over it, and drops the
binary RPM and the source RPM into the current directory.  The host needs
`rpm-build` and the spec's build requirements:

```sh
sudo dnf install rpm-build
sudo dnf builddep qrsh.spec
```

Then install the `qrsh` binary RPM (the `*.src.rpm` is the source package,
for rebuilding rather than installing).  Move the built RPMs into the target
qube where you'll install it, then run:

```sh
sudo dnf install ./qrsh-<version>.x86_64.rpm
```

If you also need the `bombshell-client` shim, simply install its package:

```sh
sudo dnf install ./qrsh-bombshell-client-<version>.x86_64.rpm
```

For a build isolated from your host — the way the project's CI builds —
rebuild the source RPM with `mock`:

```sh
make srpm
mock rebuild qrsh-*.src.rpm
# You may need to point mock to the right jail with -rr /etc/mock/fedora...
```

## License

This code is available to you under the terms of the GNU General
Public License version 3 only.  The license terms are available in
the COPYING file at the root of the project, and on the FSF's Web
site.
