%global _unitdir /usr/lib/systemd/system
Name:           wg-road
Version:        0.1.0
Release:        1%{?dist}
Summary:        Userspace WireGuard implementation in Rust with C API and CLIs
License:        BSD-3-Clause
URL:            https://example.invalid/wg-road
Source0:        %{name}-%{version}.tar.gz

%description
Userspace WireGuard implementation: core-rs Rust/C API, Rust and C CLIs,
gateway routing/NAT, UAPI socket, TCP analytics and REST/Prometheus metrics.

%prep
%setup -q

%build
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel

%install
mkdir -p %{buildroot}%{_bindir} %{buildroot}/usr/lib/wg-road %{buildroot}%{_includedir}/wg-road %{buildroot}%{_unitdir} %{buildroot}%{_sysconfdir}/wg-road
install -m 0755 build/wg-client-rust build/wg-server-rust %{buildroot}%{_bindir}/
install -m 0755 build/wg-client-c build/wg-server-c %{buildroot}%{_bindir}/
install -m 0755 build/libcore_rs.so %{buildroot}/usr/lib/wg-road/
install -m 0644 core-rs/include/wg.h %{buildroot}%{_includedir}/wg-road/
install -m 0644 harness/packaging/wg-road-client@.service harness/packaging/wg-road-server@.service %{buildroot}%{_unitdir}/

%files
%license LICENSE
%{_bindir}/wg-client-rust
%{_bindir}/wg-server-rust
%{_bindir}/wg-client-c
%{_bindir}/wg-server-c
/usr/lib/wg-road/libcore_rs.so
%{_includedir}/wg-road/wg.h
%{_unitdir}/wg-road-client@.service
%{_unitdir}/wg-road-server@.service
%dir %{_sysconfdir}/wg-road
