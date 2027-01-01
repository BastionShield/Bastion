# Dashboard and Telemetry

## Navigation

For administrators, the sidebar contains **Dashboard**, **Clients & Groups**, **Settings**, and **Logout**, along with the **Emergency DNS Lock** button. **Settings** has these sections:

| Section | What you find there |
|---|---|
| **DNS & Network** | Upstream DNS, conditional forwarding, cache, DNSSEC, source-network perimeter, upstream geofence and encryption |
| **Filtering Policies** | Four pages: **Allow / Deny**, **Blocklists**, **Subnet Policies**, and **DNS Responses** |
| **Threat Detection** | DNS tunneling detection and its log, security event status, query rate limits |
| **Event Forwarding** | Webhook and Syslog forwarding |
| **Users & Access** | Your profile and password, and user accounts |
| **Appearance** | Themes |
| **Experimental** | Optional Gemini features |
| **Logging** | Operational logging |

**Check for updates** is below the list of sections. See [Update checks](Operations-Backup-and-Troubleshooting.md#update-checks). Regular (**User**) accounts see only **Dashboard**, **Appearance**, and **Logout** among these items.

## Dashboard and Overview cards

The Dashboard contains the **Query Actions** chart, **Client Activity**, and **Live traffic** table, plus the configurable **Overview** card group. Signed-in users can use **Cards** to choose between one and eight cards; the current default selection is saved with the user profile. Available cards include total queries, blocked queries and percentage, top blocked/allowed domains, top clients, Shield rules, System Health, upstream latency, DNS cache hit rate, and uptime. Card availability can depend on role and appliance support. CPU temperature is host-dependent and may display unavailable.

### Choose which Overview cards appear

1. On the **Dashboard**, select **Cards** in the Overview heading.
2. The **Overview cards** dialog shows the available cards with visual previews. Check a card to include it or uncheck it to remove it.
3. Select **Apply** to save. You must keep at least one card and can show no more than eight at once. **Cancel** closes the dialog without applying the selection.

The existing order of cards you keep is preserved. Newly selected cards are appended to the end of the current order. Card selection and ordering are saved to the signed-in user's profile.

### Reorder cards inside Overview

Each card has a six-dot drag handle on its left edge. Press and hold that handle, move the card up or down in the Overview group, and release when the other cards have shifted to the intended order. Dragging from the handle prevents an ordinary click on a card from being treated as a reorder. Click elsewhere on an actionable card to open its detail view.

For keyboard reordering, focus a card and press **Alt+↑** or **Alt+↓** to move it one position. The saved order belongs to the current user profile.

The group controls are separate from card reordering. On desktop, drag the dotted handle in the Overview heading to move the entire Overview group to a dashboard drop area. On mobile, that handle is hidden and the placement button opens a layout preview where you can choose **Top** or **Bottom** of the full page; left/right are unavailable. The **Cards** button only selects which metric cards are included. Group placement is saved to the user profile.

Overview metric cards include top blocked/allowed domain rankings, top clients, the union of compiled Shield rules across feed target groups, system health (QPS, CPU temperature when supported, and 1-minute CPU load), upstream latency, DNS cache hit rate, and uptime. The Shield count is not a per-client count: each client's active feed rules depend on its group memberships. Top-domain cards show rankings and can open a domain's client list; **System Health** opens enforcement-assurance details; **Shield Rules** opens the Blocklists page.

## Query charts

**Query Actions** shows allowed and blocked traffic. **Client Activity** shows traffic by client. Each chart has its own **Live Stream / 24h** toggle. By default, **Client Activity** is at the top in **Live Stream** with the **Flow** view, and **Query Actions** is below it showing the **24h** bars.

Drag a section's six-dot handle to move **Client Activity**, **Query Actions** or **Live traffic** up or down, or focus the handle and press **Alt+↑** or **Alt+↓**. The section order is saved to your user profile, so it is kept when you sign in again. The browser remembers your **Live Stream / 24h** and **Lines / Flow** choices separately for each user; they do not follow you to another browser.

- **Live Stream** shows the last 60 seconds of activity. The line charts can show floating labels; use **Hide labels** to turn them off.
- **24h** shows bar charts for the current local calendar day, from local midnight to the next local midnight, in 10-minute buckets. It is not a rolling previous-24-hours window. Empty hours remain empty; the chart does not backfill from an older day. **Hide labels** is disabled in 24h.

### Details on the 24h bars

On either 24h bar chart, point at a bar, or tap it on a touch screen, to see its 10-minute time period. On a touch screen, tap elsewhere to close the popup.

- **Query Actions** shows the allowed and blocked counts.
- **Client Activity** lists each client or group with queries in that period, with its total and blocked counts. Clients that have a device type show its icon.

A past period without queries shows **No queries**. Periods later in the day have no popup. The live charts do not have these popups.

### Lines and Flow

In **Live Stream**, use the **Lines / Flow** switch at the top right of **Client Activity**. **Flow** is the default. The browser remembers your choice. The switch is hidden in 24h, and **Query Actions** does not have a Flow view.

**Flow** shows dots moving from each client to Bastion, in the center. Allowed queries continue to the **Upstream DNS** globe, while blocked queries drop from the shield, roll into a sinkhole below it and disappear. The shield pulses while blocked dots arrive. If your device is set to reduce motion, the shield does not grow, but its red edge still flashes.

How to read Flow:

- Flow is an illustration, not a query-by-query log. The mix of allowed and blocked dots follows each client's recent traffic, and during busy periods one dot stands for several queries. Use **Live traffic** to see individual requests.
- A green dot means the query was allowed. It does not always mean the query was sent upstream: Bastion can answer some queries itself, for example from its cache, and conditional forwarding can send others to a different server.
- The allowed and blocked counters are labeled **since page opened** until a minute of data has been collected, and **last 60 s** after that.
- Clients with a device type show its icon. Blocked-service badges appear next to names when there is room; they are hidden on narrow screens.
- Administrators can select a client name to open [Client Inspector](Client-Inspector.md).

### Top active clients and Others

The **Client Activity** card is titled **Top active clients**. It lists clients by name, A to Z.

| View | Clients shown individually |
|---|---|
| **Live Stream** (Lines and Flow) | If 8 or fewer clients are active, all of them. With more, the 7 busiest (by queries in the last 15 minutes) are listed A to Z and **Others** takes the 8th row. A client only changes places when another is clearly busier, and the ranking is refreshed every few seconds. A client that has been idle for about 15 minutes is no longer active. |
| **24h** | The 6 clients with the most queries that day; the rest are combined as other clients. |

**Others** is part of the graph: its line and dots show the combined traffic of the clients it holds. Hover over it (desktop) or tap it (touch) to see those clients with their device icons and blocked-service badges. Tap again, tap outside, or press Esc to close the popup. Read-only accounts only see the devices they are allowed to see. On smaller screens, the legend under Lines or the bars may not have room for every name.

## Live traffic

The table shows recent DNS requests saved in local query history. Use the client, domain, category, and action filters, the domain search field, and row-count selector. The default is 500 rows; the selector offers 500, 1000, 1500, 2000, and "All, 2000 per page". When a filter is active, saved history loads in pages of at most 2,000 rows; use **Load more** for older matches. The history API applies the same maximum to `limit=all` and `limit=0` and returns `next_cursor` for the next page. Saved history is limited by age and by number of records, and the oldest records are removed automatically. Administrators can change the limits with **History settings**; see [Query history limits](Operations-Backup-and-Troubleshooting.md#query-history-limits). **Clear Query History** deletes all saved query-history rows; it does not clear rules or blocklists. Read-only accounts see only data allowed by their assigned-device scope.

## Devices waiting for approval

When [new-device hold](Policies-Clients-Groups-and-Subnets.md#hold-new-devices-until-approved) is on, administrators see each waiting device with an **Approve** button in the **Active Policy Overrides** card. The card appears only while a device is waiting or an override is active.

## Clients and Client Inspector

**Clients & Groups** lists discovered/active devices and groups. Search by device name, IP, MAC, hostname, subnet label, or device type; use group and activity filters; **Scan ARP / PTR** asks Bastion to perform an immediate discovery scan. Click a device name to open Client Inspector. Its identity, classification, group, override, service, and traffic controls are documented in [Client Inspector](Client-Inspector.md). Discovery depends on the local network, gateway, and host capabilities; identification may be incomplete.

## Appearance and themes

Administrators open **Settings → Appearance**; regular (**User**) accounts select **Appearance** in the sidebar. Select a theme card to apply it immediately. There is no separate save button. The choice is saved to your Bastion account and restored at your next sign-in, so each user can choose a different theme. The browser also remembers the last theme used. Changing the theme does not affect DNS filtering.

There are 13 built-in themes. **Bastion Dark** is the default for new accounts.

| Style | Themes |
|---|---|
| Dark | Bastion Dark, Pure Black, Slate Gray, Ocean Teal, Forest Green, Royal Purple, Espresso Brown |
| Light | Bastion Light, Warm Sand & Terracotta, Sage, Lavender, Rose, Crisp White |

## Operational Logging

Administrators open **Settings → Logging**. Choose **All activity**, **Shield, AI & system**, or **DNS queries**, and **Static snapshot** or **Live**. Static holds the fetched rows until refresh. Live polls while the page is open and includes DNS and subsystem events such as Shield syncs, policy changes, and Experimental AI results. The interface polls every two seconds; writes are queued in a background worker so DNS resolution does not wait for SQLite event-log writes.

Operational events are bounded (up to 5,000 entries). They may contain client IPs, queried domains, rule/feed summaries and event details. Query history is stored separately in `cache.db`. See the privacy panel in the UI and [Threat Visibility and Integrations](Threat-Visibility-and-Integrations.md).
