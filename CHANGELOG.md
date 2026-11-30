# Changelog

All notable changes to Keystone are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/). Keystone ships frequent patch releases, so the history before 0.5 is grouped by minor version.

## [Unreleased]

### Fixed
- Packet capture failed under the packaged service with `tcpdump: capng_change_id(): return -3`. The capturing tcpdump now runs as `nobody` with only `CAP_NET_RAW`, like the packet decoder.
- An interface rename that was not confirmed left the LAN unreachable: the rollback restored the configuration for the old name while the device kept the new one. A rollback now renames the device back, removes its `.link` file and points the configuration at the old name again, releasing a DHCP lease first as the rename does. A rename interrupted by a restart is undone the same way.
- When an apply that changed both the network and the firewall rolled back, its configuration was reverted and the services were applied again twice, once for each rollback timer, at the same moment. It now happens once.
- An unconfirmed apply whose rollback time passed while the daemon was stopped had its network files and firewall rules restored at the next start, but its edits stayed in the saved configuration, and the services that apply without a rollback timer kept running them. Startup now reverts the configuration and applies those services again, as a rollback while running does.

### Security
- Login no longer reveals which usernames exist: an unknown username gets the same answer as a wrong password, after the same password-hashing work.
- Failed logins are throttled per client (an IPv4 address or IPv6 /64) and per account on that client, instead of per username alone, so a guesser on one machine can no longer lock the administrator out everywhere.
- The web UI's session token is kept in an `HttpOnly`, `SameSite=Strict` cookie that page scripts cannot read. The page holds only a request token that must accompany the cookie. Browsers signed in with an earlier version are asked to sign in again. keystonectl is unaffected.
- The daemon's service unit no longer grants `CAP_SYS_ADMIN`, and both service units gain a system-call filter, namespace and realtime restrictions and personality locking. The web UI's unit drops every capability and hides other processes.

## [0.5.4] - 2026-11-29

### Added
- **LAN notifications** served by ntfy (new `notifications` component and Notifications page). Devices on the LAN subscribe to the router's own ntfy, so alerts arrive while the WAN is down. ntfy binds loopback only; the web service forwards its port from the LAN addresses while notifications are on.
- WAN outage announcements: three failed gateway probe rounds (about 15 seconds) announce an outage, per address family, plus a notice when the DHCP session is reset automatically.
- Automatic DHCP session reset for ISPs that stop routing IPv4 after a reboot or reconfigure (off by default; "Reset the DHCP session automatically" under a WAN's DHCPv4 options). When the IPv4 gateway is silent for 3 probes in a row while the IPv6 gateway answers (or, on a WAN without IPv6, the carrier is up and the gateway's ARP entry resolves), Keystone releases the lease and bounces the link, once. It tries again only after IPv4 has been answering for a minute.

### Changed
- Moved to zbus 6, which clears the RustSec "unmaintained" advisories for zvariant, zvariant_derive and zbus_names.

### Security
- Updated `url` to 2.5.9 (RUSTSEC-2026-0592) and allowed `libsqlite3-sys` up to 0.40 (RUSTSEC-2026-0459). Keystone links the system SQLite, so the package now requires `sqlite>=3.54.0`.

## [0.5.3] - 2026-11-04

### Added
- Allowing a domain from the DNS query log opens a dialog offering the exact name or a wildcard for it and each parent domain, down to the registrable domain (never `*.co.uk`).
- `keystonectl preview [component]` prints the generated files of every component, or of one (`keystonectl preview dnsmasq`). It replaces `keystonectl firewall preview` and `keystonectl dnsmasq preview`.

### Changed
- The separate Preview tabs under Firewall, DNS & DHCP and Web Server are removed; Config Preview replaces them. The daemon endpoints remain.

## [0.5.2] - 2026-11-02

### Changed
- The Networkd Preview page is now Config Preview. It shows every file the saved configuration would deploy, for networkd, the firewall, DNS and DHCP, the web server, DNS filtering, Wi-Fi, UPnP and traffic shaping, grouped by component. `GET /networkd-preview` is replaced by `GET /config-preview`.

### Fixed
- A DNS filtering group with a single hand-written list entry loaded nothing: Blocky read the entry as a file path.

## [0.5.1] - 2026-11-02

### Fixed
- Allowing a domain from the DNS query log failed for fully qualified names such as `sentry.io.`.

### Security
- `jsonwebtoken` uses the aws-lc-rs backend, dropping the vulnerable `crypto-bigint` (RUSTSEC-2026-0387) and the unfixed `rsa` (RUSTSEC-2023-0071), so its audit exception is gone. Updated `ctutils` to 0.4.6 (RUSTSEC-2026-0385).

## [0.5.0] - 2026-10-22

The first minor release since the 0.4 series. It adds no new router features; it makes the project ready to share: documentation, CI and dependency hygiene.

### Added
- Documentation moved to `docs/` (installation, architecture, development, Vagrant testing), a rewritten README with screenshots, and this changelog. The package now installs the docs.
- CI runs `cargo fmt --check`, Clippy (warnings are errors) and the test suite on every push and pull request, and a weekly `cargo audit` of `Cargo.lock`.
- Releases are tagged in git (`vX.Y.Z`), including the earlier 0.x releases.

### Security
- Updated `quick-xml` to 0.42, fixing RUSTSEC-2026-0194 and RUSTSEC-2026-0195 (denial of service) in the firewall connection-tracking parser.
- RUSTSEC-2023-0071 (`rsa` Marvin attack, no fix available) is acknowledged in `.cargo/audit.toml`: Keystone only uses HS256 session tokens, so no RSA operation runs.

### Fixed
- The systemd units' `Documentation=` URL pointed at a placeholder repository.

## [0.4.x] - 2026-10-15 to 2026-10-22 (latest: 0.4.29)

### Added
- **Wi-Fi access point** managed through hostapd as a new `wireless` component, with its own web UI page.
- **Bridges:** convert a LAN interface into a bridge as one staged edit, keeping the port's MAC address.
- **Diagnostics:** network tools (ping, traceroute, DNS lookup, TCP check) with streamed output, and a packet capture page backed by tcpdump with OR filter groups and DHCP/ISP debugging filters.
- **Multicast DNS:** per-interface mDNS toggle (avahi) so the router answers to `<hostname>.local`.
- **Caddy:** any DNS-challenge provider with environment-variable credentials; automatic firewall input accepts for its LAN ports; IPv6 listeners on the LAN interface's global addresses.
- **WAN:** *Reset DHCP session* action for DHCPv4 uplinks, and the lease is released before renaming a DHCPv4 interface.
- **Firewall:** IPv6 host targeting by interface-identifier suffix (with a LAN device picker), zone selection from a list, and enabling or disabling individual port forwards.
- **dnsmasq:** the router's own `resolv.conf` follows dnsmasq while it serves DNS; common DHCP options chosen from a list.
- **keystonectl:** console login banner, shell completions (bash, zsh, fish), contextual help, friendlier errors, and `apply --confirm` / session-less `confirm`.
- **Logging:** configurable daemon log level in Settings, a full-timestamps toggle in the log viewer, and an unconditional *Re-apply all* button.
- Dashboard system information and service control widgets.

### Changed
- The package is named `keystone-router` (the `extra/keystone` package uses the old name).
- Never-applied components return to the installation defaults, and rolled-back applies are undone in the database as well as on disk.
- The "Local AdGuard Home" upstream mode was removed in favour of Blocky.

### Fixed
- mDNS is applied again after a rolled-back network apply.
- The web service can bind a LAN bridge's member ports.
- Several Caddy sandbox and validation problems (access-log directory, service environment, waiting for the LAN address after a networkd apply).
- The Blocky client name falls back to the DHCP lease hostname when it would otherwise be a bare address.

## [0.3.x] - 2026-10-14

### Added
- **Configuration snapshots** recorded on every apply, with per-component coverage, pending-change reporting, discard, restore, diff, and export/import (web UI history page and `keystonectl snapshots`). Invalid snapshots are refused at import and restore.
- **Traffic shaping (SQM)** with CAKE on the WAN, with live counters.
- **UPnP IGD and NAT-PMP/PCP** port mapping via miniupnpd.
- **DNS filtering** with Blocky: ad-blocking, encrypted upstreams, client groups and a query log. The firewall can redirect LAN DNS queries aimed at outside servers to the router.
- **Firewall tooling:** packet tester, live log, connection-tracking view, named address/port groups, rule hit counters and reordering.
- **Clients page:** unified LAN device inventory with vendor lookup, plus a Ctrl-K command palette.
- Per-device traffic graphs on the Clients page, persistent custom names for physical interfaces, a paged journal viewer for managed services, and a single status bar for pending, applying and confirmation states.

## [0.2.x] - 2026-10-13

### Added
- Confirm-or-revert timer for systemd-networkd changes, matching the firewall's.
- Validation of firewall rules on save and before apply, rejection of nonsensical configuration and warnings for suspicious configuration.
- A refusal to apply public-key-only SSH when no user has authorized keys, and Caddy port validation.
- Typed API endpoints shared between the daemon, the web UI and the CLI.

## [0.1.x] - 2026-10-13

First numbered releases, packaging the work below as an Arch Linux package with systemd units, tmpfiles and sysusers definitions, a USB image builder and a Vagrant test lab.

## Before 0.1 - 2025-12-27 to 2026-01-10

Initial development: the daemon/web-ui/ctl workspace and Vagrant lab; systemd-networkd interface configuration (DHCPv4/v6, router advertisements, VLANs, bridges, MTU, live preview); the zone-based nftables firewall with apply/confirm/rollback, NAT, port forwards and hairpin NAT; dnsmasq DNS/DHCP management; Caddy configuration; a unified apply system with service management; and the first-run setup wizard.
