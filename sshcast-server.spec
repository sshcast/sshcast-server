%global debug_package %{nil}

Name:           sshcast-server
Version:        0.2.2
Release:        1%{?dist}
Summary:        Stateless Active-Active Coordinator Server for Sshcast Roaming SSH Agent
License:        MIT OR Apache-2.0
URL:            https://github.com/sshcast/sshcast-server
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  golang
BuildRequires:  systemd-rpm-macros
Requires:       systemd

%description
Sshcast Coordinator Server (sshcast-server) routes out-of-band SSH agent
identities and cryptographically signed SignRequests between remote Linux
hosts (sshcast-relay) and user workstations (sshcast-client) over HTTP/2
(h2c behind Nginx/Cloudflare or native TLS) with fast 1.5s SignAck failover.

%prep
%autosetup -n %{name}-%{version}

%build
export GOWORK=off
GO_MOD_MODE="-mod=readonly"
if [ -d vendor ]; then
    GO_MOD_MODE="-mod=vendor"
fi
go build ${GO_MOD_MODE} -trimpath -ldflags="-s -w" -o sshcast-server ./cmd/sshcast-server

%check
export GOWORK=off
GO_MOD_MODE="-mod=readonly"
if [ -d vendor ]; then
    GO_MOD_MODE="-mod=vendor"
fi
go test ${GO_MOD_MODE} ./...

%install
install -D -m 0755 sshcast-server %{buildroot}%{_bindir}/sshcast-server
install -D -m 0644 systemd/sshcast-server.service %{buildroot}%{_unitdir}/sshcast-server.service
install -D -m 0644 systemd/sshcast-server.socket %{buildroot}%{_unitdir}/sshcast-server.socket
install -D -m 0644 systemd/sshcast-server-tcp@.socket %{buildroot}%{_unitdir}/sshcast-server-tcp@.socket
install -D -m 0644 systemd/server.toml %{buildroot}%{_sysconfdir}/sshcast/server.toml

%post
%systemd_post sshcast-server.socket sshcast-server.service

%preun
%systemd_preun sshcast-server.socket sshcast-server.service

%postun
%systemd_postun_with_restart sshcast-server.socket sshcast-server.service

%files
%license LICENSE-MIT LICENSE-APACHE
%doc README.md
%{_bindir}/sshcast-server
%{_unitdir}/sshcast-server.service
%{_unitdir}/sshcast-server.socket
%{_unitdir}/sshcast-server-tcp@.socket
%dir %attr(0755,root,root) %{_sysconfdir}/sshcast
%attr(0644,root,root) %config(noreplace) %{_sysconfdir}/sshcast/server.toml

%changelog
* Wed Dec 09 2026 Paul Komkoff <i@stingr.net> - 0.2.2-1
- Add non-intrusive Browser Workstation / WASM update banner powered by X-Sshcast-Web-Version and Service Worker lifecycle detection

* Tue Dec 08 2026 Paul Komkoff <i@stingr.net> - 0.2.1-1
- Lower minimum Go version to 1.26.0 (via cloudflare/circl ML-DSA-65 in sshcast-proto v0.2.1) for Fedora Copr compatibility

* Tue Dec 08 2026 Paul Komkoff <i@stingr.net> - 0.2.0-1
- Migrate coordinator authentication and embedded Browser WASM workstation to Protocol v2 hybrid ECDSA P-384 + ML-DSA-65 / ECDH P-384 + ML-KEM-768 with Phase 2 dual-accept policy (allow_legacy_ed25519)

* Sun Nov 29 2026 Paul Komkoff <i@stingr.net> - 0.1.3-1
- Overhaul Browser WASM workstation ergonomics with installable PWA, network-first shell Service Worker, background keepalive worker, dynamic favicon/title/OS alerts, keyboard shortcuts, Document Picture-in-Picture mini-monitor, and smart collapsible sections

* Sun Nov 29 2026 Paul Komkoff <i@stingr.net> - 0.1.2-1
- Persist encrypted Browser WASM workstation state across reloads with hardened CSP/COOP/CORP headers and updated embedded WASM engine

* Sun Nov 29 2026 Paul Komkoff <i@stingr.net> - 0.1.1-1
- Add GitHub sign-in, device pairing, recovery vault, bundle minting, and ephemeral SSH keygen to browser WASM workstation, plus optional default_domain/default_operator_url discovery

* Sun Nov 08 2026 Paul Komkoff <i@stingr.net> - 0.1.0-1
- Initial Fedora RPM package for sshcast-server
