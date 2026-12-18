%global _unitdir /usr/lib/systemd/system
Name:           wg-road
Version:        1.0.0
Release:        1%{?dist}
Summary:        Userspace WireGuard implementation in Rust with C API and CLIs
License:        BSD-3-Clause
URL:            https://github.com/wg-road/wg-road
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  cmake >= 3.20
BuildRequires:  gcc
BuildRequires:  make
BuildRequires:  cargo
BuildRequires:  rust >= 1.86
BuildRequires:  libmicrohttpd-devel
Requires:       iproute
Requires:       nftables
Suggests:       wireguard-tools

%description
Userspace WireGuard implementation: wg-road Rust/C API, Rust and C CLIs,
gateway routing/NAT, UAPI socket, TCP analytics and REST/Prometheus metrics.

%prep
%setup -q

%build
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel

%install
mkdir -p %{buildroot}%{_bindir} %{buildroot}/usr/lib/wg-road %{buildroot}%{_includedir}/wg-road %{buildroot}%{_unitdir} %{buildroot}/usr/lib/sysusers.d %{buildroot}%{_sysconfdir}/wg-road
install -m 0755 build/wg-road-cli build/wg-road-srv build/wg-road %{buildroot}%{_bindir}/
install -m 0755 build/wg-road-c-cli build/wg-road-c-srv %{buildroot}%{_bindir}/
install -m 0755 build/wg-road.so %{buildroot}/usr/lib/wg-road/
install -m 0644 core-rs/include/wg_road.h %{buildroot}%{_includedir}/wg-road/
install -m 0644 harness/packaging/wg-road-client@.service harness/packaging/wg-road-server@.service %{buildroot}%{_unitdir}/
install -m 0644 harness/packaging/wg-road.sysusers.conf %{buildroot}/usr/lib/sysusers.d/wg-road.conf

%post
if command -v systemd-sysusers >/dev/null 2>&1; then
    systemd-sysusers /usr/lib/sysusers.d/wg-road.conf || :
fi

%files
%license LICENSE
%doc README.md ARCHITECTURE.md
%{_bindir}/wg-road-cli
%{_bindir}/wg-road-srv
%{_bindir}/wg-road
%{_bindir}/wg-road-c-cli
%{_bindir}/wg-road-c-srv
/usr/lib/wg-road/wg-road.so
%{_includedir}/wg-road/wg_road.h
%{_unitdir}/wg-road-client@.service
%{_unitdir}/wg-road-server@.service
/usr/lib/sysusers.d/wg-road.conf
%dir %{_sysconfdir}/wg-road

%changelog
* Wed Dec 16 2026 wg-road maintainers <wg-road@localhost> - 1.0.0-1
- Runtime namespace isolation, idle keepalive/rekey fixes, UAPI/analytics hardening
- Packaging metadata, SBOM and release automation
