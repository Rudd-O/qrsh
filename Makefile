BINDIR=/usr/bin
DESTDIR=
PROGNAME=qrsh

# Rust client recipe (doc/specs/Main specification.md, section 5.1
# / section 5.4).  Toolchain: the rustup stable, host target only --
# no cross triple, no --target anywhere.
# Cargo resolution: the caller may
# set CARGO_RUST; otherwise the user's own cargo (rustup-managed) when
# present, otherwise PATH (the Fedora mock jail provides PATH's cargo
# via the rust/cargo packages).
CARGO_RUST ?= $(shell test -x $(HOME)/.cargo/bin/cargo && echo $(HOME)/.cargo/bin/cargo || command -v cargo)
RUSTC_VER  ?= $(shell $(CARGO_RUST) --version 2>/dev/null | awk '{print $$2}')
XA := target/release/qrsh
# section 5.4 size budget: 1.5 MiB per artifact
SIZE_BUDGET := 1572864
# static link for the host gnu target: +crt-static flips rustc's
# dynamic-link default into a full static link of the host glibc; the
# supply side on the build host is the glibc-static archives

.PHONY: build-tests test test-qubes client dist rpm srpm clippy

all: $(XA)

clean:
	find -name '*~' -print0 | xargs -0 rm -fv
	rm -fv *.tar.gz *.rpm
	rm -rf target

# the build QA and the install, both section 5.4; the per-release
# audit is the build log line (the size serves the 1.5 MiB budget
# only — the lane's length is measured by the master at run time,
# section 4.3.2):
#   build log: rustc <ver> | x86_64 <n> B
$(XA): src/*.rs Cargo.toml Cargo.lock .cargo/config.toml
	$(CARGO_RUST) build --release
	@file $(XA) | grep -qE "statically linked|static-pie linked" || { echo "x86_64 artifact is not statically linked"; exit 1; }
	@test $$(stat -c%s $(XA)) -lt $(SIZE_BUDGET) || { echo "x86_64 exceeds the 1.5 MiB budget"; exit 1; }
	@echo "build log: rustc $(RUSTC_VER) | x86_64 $$(stat -c%s $(XA)) B"

# documented alias for the artifact rule above (the spec cites
# `make client`); the file rule does the work
client: $(XA)

build-tests: $(XA)
	$(CARGO_RUST) build --tests --release

test: $(XA)
	$(CARGO_RUST) test --release

clippy: $(XA)
	$(CARGO_RUST) clippy --release

qa: build-tests test clippy

# Runs the spec section 5.5 Qubes matrix (T8..T17 against a real domain:
#  make test-qubes VM=<qubes-vm-name>.  The domain must be disposable
# or expendable -- the tests intentionally leave orphans behind in the
# remote qube (spec section 4.6).
test-qubes:
	@test -n '$(VM)' || { echo 'usage: make test-qubes VM=<qubes-vm-name>'; exit 2; }
	QUBES_TEST_VM=$(VM) $(CARGO_RUST) test --release --test qubes_matrix -- --nocapture

dist: clean
	excludefrom= ; test -f .gitignore && excludefrom=--exclude-from=.gitignore ; DIR=$(PROGNAME)-`awk '/^Version:/ {print $$2}' $(PROGNAME).spec` && FILENAME=$$DIR.tar.gz && tar cvzf "$$FILENAME" --exclude="$$FILENAME" --exclude=.git --exclude=.gitignore $$excludefrom --transform="s|^|$$DIR/|S" --show-transformed *

rpm: dist
	T=`mktemp -d` && rpmbuild --define "_topdir $$T" -ta $(PROGNAME)-`awk '/^Version:/ {print $$2}' $(PROGNAME).spec`.tar.gz || { rm -rf "$$T"; exit 1; } && mv "$$T"/RPMS/*/* "$$T"/SRPMS/* . || { rm -rf "$$T"; exit 1; } && rm -rf "$$T"

srpm: dist
	T=`mktemp -d` && rpmbuild --define "_topdir $$T" -ts $(PROGNAME)-`awk '/^Version:/ {print $$2}' $(PROGNAME).spec`.tar.gz || { rm -rf "$$T"; exit 1; } && mv "$$T"/SRPMS/* . || { rm -rf "$$T"; exit 1; } && rm -rf "$$T"
