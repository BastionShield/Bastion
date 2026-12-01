# Threat Visibility and Integrations

## DNS tunneling heuristic

Under **Settings → Threat Detection**, administrators can configure the DNS tunneling detector, minimum subdomain length and entropy threshold, and optional auto-isolation. The **Isolation & Detection Log** and security event status are on the same page. Defaults are disabled, entropy threshold `3.8`, minimum subdomain length `45`, and auto-isolation off.

The detector examines DNS subdomain labels after separating the registrable apex. It can flag a long label at or above the configured length and Shannon entropy threshold. It also tracks high-entropy unique subdomains per client/apex in a 60-second sliding window and flags a burst at 12 unique labels. Some service-discovery, PTR, and other common DNS query types/domains are exempted by code.

When **Auto-Isolate** is on, a new qualifying detection creates a client-level Block All Access override for 60 minutes. The event is stored in the local `shield.db` detection table and appears in the **Isolation & Detection Log** under **Settings → Threat Detection**; it can also be forwarded if SIEM forwarding is configured. This is heuristic triage, not a proof of exfiltration. False positives are possible, and DNS-only isolation affects DNS requests routed through Bastion; it does not firewall the client's other traffic.

## Query rate limits

A per-client limit stops one source address from sending Bastion an unlimited number of queries. It is off by default.

1. Open **Settings → Threat Detection** and find the **Query Rate Limits** card.
2. Enter a value in **Per-Client Rate Limit (QPS, 0 = off)**. The maximum is 10,000.
3. Select **Save Query Rate Limits**.

- Bastion counts queries from each source IP address in one-second intervals. Queries over the limit get a `REFUSED` response; the client is not placed on a block list.
- The limit applies before allow and block rules, so queries for allowed domains also count and can be refused.
- Queries from `127.0.0.1` and `::1` are exempt. The limit is not applied while protection is paused, and queries blocked by Emergency DNS Lock are answered before it.
- Refused queries are **not** saved in query history, so they don't appear in **Live traffic**.
- Devices that reach Bastion through one shared address (for example, a router that forwards or NATs their DNS) share one limit.

A single device can send many queries in a short burst, such as when loading a web page. If you set a limit, start high and test normal use.

## Event Forwarding: webhook and RFC 5424 Syslog

Open **Settings → Event Forwarding**. Forwarding is off by default. Choose **JSON Webhook**, **Syslog UDP**, or **Syslog TCP**; set the destination URL or host/port; choose event types; save; then use **Send Test Event** to verify connectivity. The default Syslog port is `514`.

Selectable event types are `perimeter_drop`, `tunneling_alert`, `query_spike`, and `geo_violation`. Delivery uses a bounded asynchronous queue, so DNS request handling does not wait for collector delivery. Webhook requests have a short timeout and do not follow redirects. Use HTTPS for encrypted webhook transport. Plain HTTP webhooks and Syslog UDP/TCP do not encrypt the event in transit.

Generic JSON webhook payload shape (Discord and Slack URLs use destination-specific formats):

```json
{
  "timestamp": "2026-11-27T14:30:00.000Z",
  "source": "bastion-dns",
  "severity": "HIGH",
  "event_type": "tunneling_alert",
  "client_ip": "192.168.30.42",
  "domain": "long-label.example.net",
  "details": {
    "subdomain": "long-label",
    "apex_domain": "example.net",
    "shannon_entropy": 4.1,
    "subdomain_length": 48,
    "unique_subdomains_60s": 12,
    "auto_isolated": false,
    "reason": "..."
  }
}
```

This example illustrates the actual common envelope and a tunneling event's details; other event types have event-specific details. They can include transport/reason/count for perimeter drops, query rate/count/baseline for query spikes, or upstream IP/name/country/organization/reason for geofence violations. Event data may contain client IPs and queried domains. The RFC 5424 Syslog message includes the same standardized event JSON in its message portion.

## Optional Experimental Gemini features

Experimental AI is off by default and requires a Gemini API key saved by an administrator in **Settings → Experimental** plus explicit enablement. It does not require a key merely to run Bastion. The UI warning identifies this as experimental and results are advisory; cached non-benign verdicts may be used by DNS policy when enabled, while domain review itself does not automatically change policy.

In the **AI Blocklist** section, **Edit groups** assigns the entire stored AI verdict list to one or more client groups. The default and minimum scope is **All**; selecting All clears custom group selections, and clearing the final selection restores All. Clients in multiple selected groups receive the AI verdicts through their normal group memberships. This is a single list-wide scope, not a per-domain assignment. Saving applies immediately to DNS policy and does not require **Sync Shield**. Deleting a targeted group removes it from the scope; if it was the last target, Bastion restores **All** and reports that change. **Purge AI Blocklist** removes the stored AI domain verdicts; it does not clear query history, curated Shield feeds, or custom allow/deny rules.

When enabled, the background classifier sends batches of up to 15 unfamiliar eligible domain names and the configured aggression/sensitivity value to Google Gemini. It does not send the client IP, device name, query count, or DNS timestamp in that classification prompt. The Gemini response is stored locally as category, confidence, reason, risk, and rationale fields.

An elevated-risk follow-up can query RDAP and `crt.sh` for the domain, then send Gemini a prompt containing the domain, a name-based hint, RDAP registration evidence, and certificate-transparency evidence. This prompt does not include the local Bastion client/query counts or DNS timestamps. The RDAP/CT requests themselves disclose the looked-up domain to those public services. Google receives ordinary API connection and account metadata; usage may incur charges. The feature is asynchronous, but it uses the appliance's CPU/network and external services. Disable Experimental AI to stop those calls.

Other outbound flows exist even with Gemini disabled: Bastion forwards allowed DNS queries to the chosen resolver; enabled feed checks contact feed publishers; upstream geolocation can send an upstream resolver IP to `ipwho.is`; service favicon display requests send the displayed service domain to Google's favicon endpoint; and the [update check](Operations-Backup-and-Troubleshooting.md#update-checks) contacts GitHub. Consult the in-app privacy notes and `DNS_SECURITY.md` for details.

### When Experimental AI is off

While **Experimental AI** is off, Bastion doesn't apply saved AI verdicts to DNS decisions and doesn't send new domains to Gemini. The saved verdicts are kept and apply again if you turn the feature back on. The **Experimental** page greys out its results and shows a notice. **Domain Review** is disabled.

Custom allow and block rules are separate from AI verdicts. This includes rules you created with **Allow** or **Block** in Domain Review: they stay active when Experimental AI is off. Manage them under **Settings → Filtering Policies → Allow / Deny**.

### Domain Review

**Domain Review & Enrichment**, on the **Settings → Experimental** page, requires a saved API key with Experimental AI turned on. It lists domains seen in the last 30 days of saved query history (less if the [history limits](Operations-Backup-and-Troubleshooting.md#query-history-limits) keep a shorter period) whose latest request was allowed and that Gemini rated moderate or high risk. Each entry can show the Gemini assessment, registration details, and certificate names. Treat these as clues, not proof. Nothing here changes DNS policy until you choose an action.

| Action | What it does |
|---|---|
| **Block** | After you confirm, adds a custom block rule for the **All** group, which covers all clients. |
| **Allow** | After you confirm, adds a custom allow rule for the **All** group. Allow rules take precedence over domain blocklists. |
| **Dismiss** | Removes the entry from the review list without adding a rule. The page has no button to bring a dismissed entry back. |
