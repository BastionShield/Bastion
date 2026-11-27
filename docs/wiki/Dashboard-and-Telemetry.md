# Dashboard and Telemetry

## Navigation

The sidebar contains **Home**, **Clients & Groups**, **Allow / Deny**, **Blocklists**, **Defense Center**, and **Settings**. Settings contains **Security**, **DNS Settings**, **AI Engine**, **Appearance**, and administrator-only settings tabs including **Logging**, **Filtering**, **Threat Detection**, **Event Forwarding**, and **Accounts**. Which settings controls are visible depends on role.

## Home and Overview cards

The Home dashboard contains the **Query Actions** chart, **Client Activity**, and **Live traffic** table, plus the configurable **Overview** card group. Administrators can use **Cards** to choose between one and eight cards; the current default selection is persisted with the user profile. The group can be positioned at the top, left, right, or bottom of the full dashboard, and dashboard sections/cards can be reordered. Preferences are saved per user.

Overview metrics include total queries, blocked queries and percentage, top blocked/allowed domains, top clients, Shield rules, system health (QPS, CPU temperature when supported, and 1-minute CPU load), upstream latency, and uptime. Some cards open detail views: top-domain cards show rankings and allow a domain's client list to be opened; **System Health** opens enforcement-assurance details; **Shield Rules** opens Blocklists. Card availability can depend on role and appliance support. CPU temperature is host-dependent and may display unavailable.

## Query charts

Each chart has its own **Live Stream / 24h** toggle. Live mode draws the current rolling telemetry and can show floating labels; **Hide labels** is available in live mode and disabled for 24h. 24h mode is a local-calendar-day view, from local midnight to the next local midnight, in 10-minute buckets. It is not a rolling previous-24-hours window. Empty hours remain empty; the chart does not backfill from an older day. `Query Actions` shows allowed and blocked traffic, while `Client Activity` groups activity by client. Both sections can be reordered vertically on the dashboard.

## Live traffic

The table shows recent DNS requests saved in local query history. Use the client, domain, category, and action filters, the domain search field, and row-count selector. The default is 500 rows; the selector offers 500, 1000, 1500, 2000, and All rows. **Clear Query History** deletes saved query-history rows; it does not clear rules or blocklists. Read-only accounts see only data allowed by their assigned-device scope.

## Clients and client details

**Clients & Groups** lists discovered/active devices and groups. Search by device name, IP, MAC, or hostname; use group and activity filters; **Scan ARP / PTR** asks Bastion to perform an immediate discovery scan. A device row opens Client Inspector, which shows recent DNS activity, device identity/fingerprint evidence and policy controls available to the current user. Discovery depends on the local network, gateway, and host capabilities; identification may be incomplete.

## Operational Logging

Administrators open **Settings → Logging**. Choose **All activity**, **Shield, AI & system**, or **DNS queries**, and **Static snapshot** or **Live**. Static holds the fetched rows until refresh. Live polls while the page is open and includes DNS and subsystem events such as Shield syncs, policy changes, and Experimental AI results. The interface polls every two seconds; writes are queued in a background worker so DNS resolution does not wait for SQLite event-log writes.

Operational events are bounded (up to 5,000 entries). They may contain client IPs, queried domains, rule/feed summaries and event details. Query history is stored separately in `cache.db`. See the privacy panel in the UI and [Threat Visibility and Integrations](Threat-Visibility-and-Integrations.md).
