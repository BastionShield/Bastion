# Policies, Clients, Groups, and Subnets

## Clients and groups

Open **Clients & Groups**. Client discovery is based on DNS activity and local network information; names, MAC addresses, PTR records, and device-type suggestions may be unavailable or stale. Use **Scan ARP / PTR** for an immediate scan. Rename a client, assign it to groups, or open its Client Inspector to review traffic and device details. See [Client Inspector](Client-Inspector.md) for a step-by-step explanation of every inspector control.

A device that uses a private or randomized Wi-Fi address can appear as more than one client, because each MAC address gets its own profile. See [Operations, Backup, and Troubleshooting](Operations-Backup-and-Troubleshooting.md) for how to recognize this.

Clients with no DNS activity for more than seven days appear in the **Dormant Devices** list below the main client grid. Their profiles and policies remain available while dormant. To remove them, choose **Purge All Dormant**, review the confirmation dialog, and select **Purge Dormant Devices**. Purging removes saved client profiles, group memberships, device labels, per-client service policies, and client-specific overrides; DNS query history is retained. If a purged device sends DNS traffic again, Bastion creates a new client profile.

The built-in **All** group applies to all devices. Administrators can create additional groups, assign clients to one or more groups, and configure service restrictions. A client can have both the built-in All membership and additional memberships; service policies are evaluated against the client-level rules and applicable group rules. Removing a client from a custom group changes which group policies it inherits; it does not disconnect the device.

Blocklist feed targeting is group-scoped as well. Under **Target Groups** in **Settings → Filtering Policies → Blocklists**, a feed may target **All** or one or more custom groups; Bastion does not assign feeds directly to individual clients. Clients in multiple groups receive the union of feeds assigned to those groups. **All** is the default and minimum selection. Feed target changes remain staged until **Sync Shield** succeeds. If you delete a group used by a feed, Bastion removes that target; if it was the last target, the feed is staged for **All** and the UI reports that fallback. See [Filtering and Blocklists](Filtering-and-Blocklists.md) for the editor and sync behavior.

## Hold new devices until approved

Off by default. Administrators turn it on under **Clients & Groups → New Devices → Hold new devices until I approve them**. While it is on, a MAC address Bastion has not approved gets no DNS answers.

- Every device Bastion already knows when you turn it on, including dormant ones, is approved and keeps working.
- A waiting device is listed on the **Dashboard**, in the same card as active policy overrides, and under **Clients & Groups → New Devices**. Choose **Approve** in either place. Only administrators see the list.
- The Bastion machine, loopback, and the default gateway are never held.
- An address Bastion has not yet matched to a MAC address is answered with `REFUSED` until it is identified, usually within seconds. This can briefly affect an approved device that starts using a new IP address. A device whose MAC cannot be learned, for example one on a routed subnet, stays on the list until you approve it by its address.
- The hold does not apply while protection is paused.

Limits to know about:

- The hold only covers DNS requests that reach Bastion. A device with a second DNS server, encrypted DNS, or a VPN can get around it, so hand out only Bastion's address.
- A device that changes to a new private or randomized MAC address counts as new. A device that copies an approved MAC address is treated as approved.
- Turning the setting off and on again approves everything Bastion has seen in the meantime.
- There is no **Unapprove** button. To cut off an approved device, use **Block All Access**. Purging a dormant device also removes its approval.

## Service policies

Device rules follow the device. Service blocks, temporary bypasses, and **Block All Access** set on one device are tied to its MAC address, so another device that later receives the same IP address does not inherit them. If Bastion does not know the MAC address when you set a bypass or block, that override stays tied to the IP address. A device that changes its MAC address is a new client and does not carry these rules over.

Open **Settings → Filtering Policies → Allow / Deny** and select a group, or open Client Inspector for a device. The **Services** catalog supports searching and category filters. A service policy blocks the catalogued DNS domains for that client or group. It is not an IP-layer firewall rule.

For an individual device, open **Clients & Groups → [device] → Blocked Services** in Client Inspector. Search or choose a category, then click a service card/switch to block or unblock that catalogued service for that device. Use the card's **Always**, **Timer**, or **Schedule** timing control before applying a new block. Timers expire; recurring schedules use selected days and local start/end times.

A group-inherited block is clearly labeled. Enabling that service from Client Inspector removes the block from the group policy and affects every member of that group; confirm the group-wide action only when intended. If the client has a separate direct block, that direct rule may continue blocking the service. Client Inspector does not offer a per-device allow exception to a group-inherited service rule. A client-wide **Temp Bypass** is broader and bypasses ordinary filtering for all DNS requests from that client.

Service rules can be permanent, one-shot timers, or recurring schedules. See [Schedules, Overrides, and Emergency DNS Lock](Schedules-Overrides-and-Emergency-DNS-Lock.md). To block all DNS for only one client, use **Client Policy Override → Block All Access** in Client Inspector; this is still DNS enforcement, not a network firewall or device disconnect. See [Client Inspector](Client-Inspector.md#block-one-devices-dns-completely).

## CIDR subnet policies

Administrators open **Settings → Filtering Policies → Subnet Policies** and use **Multi-VLAN / Subnet Aware Policy Mapping**. Add an IPv4 or IPv6 CIDR, a label, and a policy mode. Tunneling detection controls are under **Settings → Threat Detection**. The implementation supports `standard`, `bypass`, `strict_block`, and `audit_only`, plus the `Block telemetry` option. Bastion matches the source client IP against CIDR ranges; it does not read VLAN tags. Use separate IP subnets for VLANs if you want different postures.

Examples:

| Example CIDR | Label | Example posture |
|---|---|---|
| `192.168.30.0/24` | `IoT` | `strict_block` for newly observed names and selected telemetry controls |
| `192.168.40.0/24` | `Guest` | `standard` |
| `fd00:30::/64` | `IoT IPv6` | A separate IPv6 policy for clients using this prefix |

These are examples only. Choose CIDRs that match your own router's address plan. The most-specific matching IPv4 or IPv6 CIDR wins; for example, `/28` takes precedence over an overlapping `/24`.

Modes, as implemented:

- **Standard**: no subnet-specific posture; the normal policy chain applies.
- **Bypass**: matching clients' queries are forwarded after higher-priority emergency quarantine, client/group bypass/block-all, explicit custom allow, and tunneling detection checks.
- **Strict Block**: known domains are allowed through the normal checks; unknown domains are sinkholed after custom blocks, service rules, and Shield checks. IoT/device telemetry domains may be blocked earlier unless protected.
- **Audit Only**: relevant later block decisions are recorded as audit outcomes and forwarded instead of sinkholed. Higher-priority emergency quarantine, active overrides, custom allow, and tunneling guard still take precedence.
- **Block telemetry**: blocks domains recognized by the built-in IoT/device telemetry classifier unless a protected domain rule matches. It does not block every unknown domain by itself.

## Policy Evaluation Precedence

This is the order in the current request path. The emergency global lock and source perimeter gate run before the numbered domain policy chain.

| Order | Rule / gate | Result or note |
|---:|---|---|
| 0 | Inbound perimeter source check | A source outside the configured source networks is dropped before domain policy. |
| 1 | Emergency DNS Lock | Sinkholes DNS except local-management exemptions such as loopback, private reverse lookups, and configured conditional local-domain queries. |
| 2 | Protection paused | Forwards upstream; bypasses ordinary filtering. The emergency global lock still applies. |
| 3 | Per-client QPS limit | Returns DNS `REFUSED` if the configured nonzero per-client limit is exceeded. |
| 4 | Emergency auto-quarantine | Sinkholes the client. |
| 4a | New-device hold (when turned on) | An unapproved device is sinkholed, or refused while it is being identified. Bypasses and Allow rules do not release it. |
| 5 | Active temporary client/group bypass | Forwards the query. |
| 6 | Explicit custom Allow rule | Forwards; code comment states it overrides later DNS Lock, tunneling guard, and subnet policy checks. Emergency DNS Lock, protection state, rate limit, and auto-quarantine already ran. |
| 7 | DNS tunneling heuristic | A match is sinkholed; with auto-isolation enabled it also creates a 60-minute client block-all override. Built-in protected domains are not inspected. |
| 8 | Active block-all override / group DNS Lock | Sinkholes the client. |
| 9 | Most-specific subnet posture | Bypass forwards; telemetry controls may block; audit-only changes later block results to forward/audit. |
| 10 | Custom Block rules | Sinkhole unless the subnet is audit-only. |
| 11 | Per-client blocked service, then group blocked service | Client rule is checked first; group rule is checked if no client match/exemption applies. |
| 12 | Built-in protected domains | Forwards names under a fixed list of core vendor and cloud domains (`hard_whitelists` in `core/guards.py`, for example `google.com` and `apple.com`), so the later feed, Strict Block, and AI gates never block them. This is not a user Allow rule: DNS Lock, block-all, service blocks, and custom Block rules above still apply. |
| 13 | Static Shield blocklist | Sinkhole a matched domain unless subnet is audit-only. |
| 14 | Strict Block unknown-domain gate | Sinkholes a new name not known through existing verdict/protected/observed-domain checks. |
| 15 | Cached AI verdict | Active non-benign verdicts block unless audit-only; benign/disabled verdicts are allowed. |
| 16 | Otherwise | Forward to the selected upstream. |

A subnet CIDR is a client-IP match, not an 802.1Q/VLAN-tag match. Network configuration must ensure Bastion sees the intended client source IPs; NAT can collapse many devices to one address.
