# Bastion Threat Model

This document describes the intended security boundary of Bastion as currently implemented. It is not a guarantee that a particular deployment is secure. Network topology, host firewall rules, proxy configuration, and administrator practices materially affect risk.

## Scope and security goals

Bastion is a self-hosted DNS policy and filtering service with a web dashboard. Its primary security goals are to apply configured policy to DNS queries that reach the resolver, protect administrative actions with authenticated roles, and keep operational state under the appliance operator's control.

Bastion is not a general network firewall, endpoint agent, VPN, or transparent DNS interception system. It does not guarantee that every device uses Bastion, nor that all network traffic is filtered.

## Assets

- DNS query names, client IP addresses, timestamps, response decisions, and associated telemetry stored in local databases.
- User accounts, password hashes, role/device assignments, policy configuration, and signed-session key.
- Optional Gemini API credentials and other integration credentials configured by the administrator.
- Blocklist, allow/deny, client/group service, schedule, and Emergency DNS Lock policy state.
- Availability and integrity of DNS resolution and dashboard access.

Treat the complete `data/` directory and its backups as sensitive. The session signing key is required to preserve existing signed sessions; databases and logs can reveal household or organizational browsing patterns.

## Trust boundaries and data flows

1. **Client network → DNS listener:** Requests arrive over UDP/TCP on the configured DNS port. The source perimeter is an application-level address check. Host firewalls and upstream network controls remain outside this boundary.
2. **Bastion → upstream resolver:** Queries that are forwarded disclose the queried names and request metadata to the configured resolver. UDP/TCP DNS is unencrypted; DoT/DoH encrypts the connection to the selected upstream, which still sees the queries.
3. **Administrator browser → dashboard:** The built-in dashboard server is HTTP. Authentication cookies are HttpOnly and SameSite=Lax; Secure is used when configured or when trusted proxy HTTPS is detected. A public or untrusted-network deployment therefore needs a correctly configured HTTPS reverse proxy and network restrictions.
4. **Appliance → external integrations:** Feed refreshes contact configured feed providers; configured webhooks send event data to their destinations; the dashboard requests Google-hosted favicons using displayed domain names; enrichment contacts its metadata sources; Experimental AI can send eligible domain evidence to Google when an administrator enables it and saves an API key. These are distinct external disclosure paths.
5. **Local process → SQLite/filesystem:** Query and policy state, accounts, and settings are stored locally. Filesystem permissions and backup handling are the operator's responsibility.

## Threats and mitigations

| Threat | Existing boundary or mitigation | Residual risk |
| --- | --- | --- |
| Publicly exposed DNS listener abused as an open resolver or for amplification | Source perimeter checks can restrict clients; guidance requires host/network firewall controls and warns against public exposure | Misconfiguration or an overly broad perimeter can still expose DNS. Do not rely on the application gate as a firewall. |
| Device bypasses filtering | Bastion documents secondary DNS, DoH/DoT, VPN, cellular, hard-coded resolvers, and cached answers; port-53 interception may help for ordinary DNS | Bastion cannot enforce against encrypted DNS, VPNs, alternate network paths, or applications that do not query it. |
| Theft or guessing of administrator credentials | Passwords are stored as PBKDF2 hashes; login attempts are rate-limited in process; role checks constrain operations | Rate-limit state is process-local. Strong unique passwords, restricted dashboard access, and timely patching remain necessary. |
| Dashboard traffic observed or modified on an untrusted network | The deployment guidance requires HTTPS reverse proxy for remote/public access and advises restricting the direct HTTP port | Direct HTTP access exposes the session to network interception. Proxy misconfiguration can also weaken cookie and client-IP behavior. |
| Database, backup, or session-key disclosure | Runtime files are ignored by Git and documentation treats the data directory as sensitive | Local compromise, broad filesystem permissions, cloud backup exposure, or accidental sharing can expose browsing history and enable session continuity. |
| Malicious or incorrect upstream/feed/integration response | Bastion uses configured upstreams and feeds; optional integrations can be disabled | Upstreams can observe or alter unencrypted DNS; feeds and external services can be unavailable or provide incorrect data. Review providers and retain local recovery access. |
| Incorrect AI or enrichment assessment | Experimental AI is optional and requires explicit enablement/key; results should be treated as advisory | External services receive evidence when enabled and classifications can be wrong. Do not make unattended high-impact decisions without operator review. |
| Emergency DNS Lock misunderstood as total network isolation | Documentation states that it affects DNS answers handled by Bastion and preserves management exceptions | It does not block IP traffic or prevent alternate DNS paths. It is not an emergency firewall or device isolation mechanism. |
| IPv6 or transport path bypasses the intended perimeter | Bastion attempts dual-stack UDP/TCP listeners and reports IPv4-only fallback; IPv6 clients can be checked with `ss` and `dig` | Platform socket behavior and network configuration vary. Operators must verify actual IPv4 and IPv6 reachability and firewall rules. |

## Operational assumptions

- The appliance host and its administrator account are trusted and patched.
- The operator configures the router, firewall, and IPv6 network deliberately.
- Only trusted users can administer Bastion or read its data directory.
- External providers receive only the data implied by configured features and normal DNS forwarding; verify provider policies independently.

## Out of scope and release checks

This threat model does not establish that every API route, migration, protocol edge case, or deployment topology is free of vulnerabilities. Before a public release, complete the planned authorization/CSRF/session review, test DNS behavior across IPv4/IPv6 and UDP/TCP, verify the private vulnerability-reporting channel, and review dependencies/assets and data flows. See [SECURITY.md](SECURITY.md), [DNS_SECURITY.md](DNS_SECURITY.md), and [PACKAGING.md](PACKAGING.md).
