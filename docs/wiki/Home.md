# Bastion User & Administrator Manual

**Version:** `0.1.0-alpha.1`  
**License:** `AGPL-3.0-only`  
**Release status:** alpha; behavior and deployment guidance may change between releases.

Bastion is a self-hosted DNS filtering appliance. It answers ordinary DNS over UDP and TCP, applies local Shield and client/group policies to queries that reach it, forwards allowed queries to configured upstream resolvers, and provides an authenticated web dashboard for administration and telemetry.

This manual documents the repository at this version. The supported appliance target is Linux with CPython 3.11–3.13 and systemd; Raspberry Pi OS is included. Python availability alone does not make other operating systems supported deployment targets. See [Installation and First Run](Installation-and-First-Run.md).

Bastion is a DNS policy point, not a general firewall. It cannot force clients to send DNS to Bastion or inspect encrypted DNS carried over DoH, DoT, VPNs, or other application protocols. Read [Users, Security, and Deployment Hardening](Users-Security-and-Deployment-Hardening.md) and [Upstream DNS and Network](Upstream-DNS-and-Network.md) before relying on it for enforcement.

## Pages

| Page | What it covers |
|---|---|
| [Installation and First Run](Installation-and-First-Run.md) | Supported runtime, install steps, systemd example, DNS port conflicts, first login |
| [Dashboard and Telemetry](Dashboard-and-Telemetry.md) | Overview cards, charts (Lines, Flow and 24h), live traffic, client details, themes, operational logs |
| [Client Inspector](Client-Inspector.md) | Device identity, service controls, DNS-only client blocking, and traffic actions |
| [Filtering and Blocklists](Filtering-and-Blocklists.md) | Shield feeds, automatic checks, syncing, custom allow/block rules |
| [Policies, Clients, Groups, and Subnets](Policies-Clients-Groups-and-Subnets.md) | Per-device and group policies, CIDR posture, actual evaluation precedence |
| [Schedules, Overrides, and Emergency DNS Lock](Schedules-Overrides-and-Emergency-DNS-Lock.md) | Recurring service rules, temporary overrides, Emergency DNS Lock behavior |
| [Upstream DNS and Network](Upstream-DNS-and-Network.md) | UDP/TCP/DoT/DoH, cache and cache flush, listener scope, upstream geofence, DNSSEC behavior |
| [Threat Visibility and Integrations](Threat-Visibility-and-Integrations.md) | Tunneling heuristics, query rate limits, webhook/Syslog payloads, optional Gemini data flows and Domain Review |
| [Users, Security, and Deployment Hardening](Users-Security-and-Deployment-Hardening.md) | Roles, dashboard exposure, reverse proxy, practical DNS limits |
| [Operations, Backup, and Troubleshooting](Operations-Backup-and-Troubleshooting.md) | Data files, backup/upgrade, update checks, query history limits, uninstalling, systemd logs, common fixes |

## Important boundaries

- The DNS listener defaults to port `53` on UDP and TCP. The dashboard defaults to plain HTTP on port `8080`; in the current implementation both listeners bind to all interfaces. Restrict access with the host firewall.
- The DNS setting called **LAN Only** is a source-network policy gate; it does not change the socket bind address. Configure its allowed/private networks and the host firewall for the networks you intend to serve.
- Bastion's DNSSEC switch sets the EDNS DNSSEC OK (DO) bit. Bastion does not locally validate DNSSEC signatures; behavior depends on the selected upstream.
- Experimental Gemini classification and the follow-up domain review are off by default. They require an administrator to configure a key and explicitly enable the feature.
- Operational data, including DNS history and client addresses, is stored locally. Optional upstreams, feeds, geolocation, favicon lookups, Gemini, event-forwarding destinations, and the automatic [update check](Operations-Backup-and-Troubleshooting.md#update-checks) with GitHub involve outbound requests. See the privacy details in the linked pages and the in-app help.

## Source and support

Use the versioned source and release notes for the code that matches your installation. For vulnerability reporting, follow the repository's `SECURITY.md`; for contributions, see `CONTRIBUTING.md` and its DCO sign-off requirement.
