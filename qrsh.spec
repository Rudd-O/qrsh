%global _base_rustflags %{build_rustflags}
%global build_rustflags %{_base_rustflags} -C target-feature=+crt-static

%define debug_package %{nil}

%define mybuildnumber %{?build_number}%{?!build_number:1}

Name:           qrsh
Version:        0.1.0
Release:        %{mybuildnumber}%{?dist}
Summary:        Inter-VM program execution for Qubes OS AppVMs and StandaloneVMs

License:        GPL-3.0-only
URL:            https://github.com/Rudd-O/qrsh
Source0:        https://github.com/Rudd-O/%{name}/archive/%{version}.tar.gz#/%{name}-%{version}.tar.gz

BuildRequires:  cargo-rpm-macros >= 24
BuildRequires:  glibc-static

%description
This package lets you execute programs between VMs as if
it was SSH.

The Rust edition is a single binary carrying both roles: the
master (on the calling VM, speaking to the domain via
qubes.VMShell) and the remote (on the called VM, executed
fileless from the artifact the master streams over the
channel — no installation on the called side).

%package bombshell-client
Summary:        bombshell-client alias for the qrsh client binary
Obsoletes:      ansible-qubes
Requires:       %{name}%{?_isa} = %{version}-%{release}

%description bombshell-client
Compatibility shim for qrsh to provide bombshell-client functionality.

%prep
%autosetup -n %{name}-%{version}
%cargo_prep

%generate_buildrequires
%cargo_generate_buildrequires

%build
%cargo_build
file target/rpm/qrsh | grep -qE 'statically linked|static-pie linked'

%install
%cargo_install
rm -f %{buildroot}%{_bindir}/fake-qrsh-proxy
ln -s qrsh %{buildroot}%{_bindir}/bombshell-client

%check
%cargo_test

%files
%license COPYING
%attr(0755, root, root) %{_bindir}/qrsh
%doc README.md

%files bombshell-client
%{_bindir}/bombshell-client

%changelog
* Tue Dec 22 2026 Manuel Amador (Rudd-O) <rudd-o@rudd-o.com> - 0.1.0-%{mybuildnumber}
- Relicense from LGPL-2.0-or-later to GPL-3.0-only; add COPYING.

* Tue Dec 22 2026 Manuel Amador (Rudd-O) <rudd-o@rudd-o.com> - 0.1.0-%{mybuildnumber}
- Add qrsh-bombshell-client subpackage providing a bombshell-client symlink
  to qrsh; obsoletes ansible-qubes.

* Sat Nov 07 2026 Manuel Amador (Rudd-O) <rudd-o@rudd-o.com> - 0.1.0-%{mybuildnumber}
- Initial release of qrsh.
