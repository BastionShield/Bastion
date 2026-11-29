# Dashboard and Telemetry

## Navigation

The sidebar contains **Home**, **Clients & Groups**, **Allow / Deny**, **Blocklists**, **Defense Center**, and **Settings**. Settings contains **Security**, **DNS Settings**, **AI Engine**, **Appearance**, and administrator-only settings tabs including **Logging**, **Filtering**, **Threat Detection**, **Event Forwarding**, and **Accounts**. Which settings controls are visible depends on role.

## Home and Overview cards

The Home dashboard contains the **Query Actions** chart, **Client Activity**, and **Live traffic** table, plus the configurable **Overview** card group. Signed-in users can use **Cards** to choose between one and eight cards; the current default selection is saved with the user profile. Available cards include total queries, blocked queries and percentage, top blocked/allowed domains, top clients, Shield rules, System Health, upstream latency, DNS cache hit rate, and uptime. Card availability can depend on role and appliance support. CPU temperature is host-dependent and may display unavailable.

### Choose which Overview cards appear

1. In **Home**, select **Cards** in the Overview heading.
2. The **Overview cards** dialog shows the available cards with visual previews. Check a card to include it or uncheck it to remove it.
3. Select **Apply** to save. You must keep at least one card and can show no more than eight at once. **Cancel** closes the dialog without applying the selection.

The existing order of cards you keep is preserved. Newly selected cards are appended to the end of the current order. Card selection and ordering are saved to the signed-in user's profile.

### Reorder cards inside Overview

Each card has a six-dot drag handle on its left edge. Press and hold that handle, move the card up or down in the Overview group, and release when the other cards have shifted to the intended order. Dragging from the handle prevents an ordinary click on a card from being treated as a reorder. Click elsewhere on an actionable card to open its detail view.

For keyboard reordering, focus a card and press **Alt+↑** or **Alt+↓** to move it one position. The saved order belongs to the current user profile.

The group controls are separate from card reordering. On desktop, drag the dotted handle in the Overview heading to move the entire Overview group to a dashboard drop area. On mobile, that handle is hidden and the placement button opens a layout preview where you can choose **Top** or **Bottom** of the full page; left/right are unavailable. The **Cards** button only selects which metric cards are included. Group placement is saved to the user profile.

Overview metric cards include top blocked/allowed domain rankings, top clients, the union of compiled Shield rules across feed target groups, system health (QPS, CPU temperature when supported, and 1-minute CPU load), upstream latency, DNS cache hit rate, and uptime. The Shield count is not a per-client count: each client's active feed rules depend on its group memberships. Top-domain cards show rankings and can open a domain's client list; **System Health** opens enforcement-assurance details; **Shield Rules** opens Blocklists.

## Query charts

Each chart has its own **Live Stream / 24h** toggle. Live mode draws the current rolling telemetry and can show floating labels; **Hide labels** is available in live mode and disabled for 24h. 24h mode is a local-calendar-day view, from local midnight to the next local midnight, in 10-minute buckets. It is not a rolling previous-24-hours window. Empty hours remain empty; the chart does not backfill from an older day. `Query Actions` shows allowed and blocked traffic, while `Client Activity` groups activity by client. Both sections can be reordered vertically on the dashboard.

## Live traffic

The table shows recent DNS requests saved in local query history. Use the client, domain, category, and action filters, the domain search field, and row-count selector. The default is 500 rows; the selector offers 500, 1000, 1500, 2000, and All rows. **Clear Query History** deletes saved query-history rows; it does not clear rules or blocklists. Read-only accounts see only data allowed by their assigned-device scope.

## Clients and Client Inspector

**Clients & Groups** lists discovered/active devices and groups. Search by device name, IP, MAC, hostname, subnet label, or device type; use group and activity filters; **Scan ARP / PTR** asks Bastion to perform an immediate discovery scan. Click a device name to open Client Inspector. Its identity, classification, group, override, service, and traffic controls are documented in [Client Inspector](Client-Inspector.md). Discovery depends on the local network, gateway, and host capabilities; identification may be incomplete.

## Operational Logging

Administrators open **Settings → Logging**. Choose **All activity**, **Shield, AI & system**, or **DNS queries**, and **Static snapshot** or **Live**. Static holds the fetched rows until refresh. Live polls while the page is open and includes DNS and subsystem events such as Shield syncs, policy changes, and Experimental AI results. The interface polls every two seconds; writes are queued in a background worker so DNS resolution does not wait for SQLite event-log writes.

Operational events are bounded (up to 5,000 entries). They may contain client IPs, queried domains, rule/feed summaries and event details. Query history is stored separately in `cache.db`. See the privacy panel in the UI and [Threat Visibility and Integrations](Threat-Visibility-and-Integrations.md).
