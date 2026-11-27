# Filtering and Blocklists

## Shield feeds

Open **Blocklists** from the sidebar. The page includes curated feeds grouped by category and supports adding a custom URL. Paste one URL per line or separate URLs with commas; each URL becomes a separate staged feed. Blank labels are derived from the URL. Supported input formats include:

- Adblock/AdGuard DNS domain rules such as `||example.com^` (unsupported modifiers are skipped).
- Hosts lines such as `0.0.0.0 example.com` and `127.0.0.1 example.com`.
- Plain domains and `*.example.com` domain entries.

This is a DNS-domain parser, not a full browser adblock filter engine. Cosmetic rules and unsupported modifiers are ignored. Review feed provenance and the false-positive risk before enabling a feed.

New, toggled, or changed feeds may be staged. **Sync Shield** compiles and activates the staged set; staged changes are not active until synced. The active set remains in use while a background update is prepared. Deleting or disabling a feed is also a policy change; review the staged change summary before syncing.

## Automatic blocklist checks

The **Automatic blocklist updates** control has an on/off switch and a **Check every** interval. Supported intervals are 6, 12, 24 (default), 48 hours, or 7 days. The scheduler checks enabled feeds in the background. It does not automatically apply staged feed changes: if changes are staged, the automatic check is deferred and **Sync Shield** still requires an administrator action. The page shows the last update status/time. This scheduler concerns feed checks, not recurring client service policies.

## Custom domain rules

Open **Allow / Deny**. In **Add Domain Override**, choose one or more target groups, enter a pattern, then select **Add Allow** or **Add Block**. The page supports:

- **Exact**: `example.com` matches that domain.
- **Wildcard**: `*.example.com` matches the intended domain suffix pattern.
- **Regex**: a Python regular expression, e.g. `^(.+\.)?example\.com$` for the apex and subdomains. Use regex only when needed; escape dots and test carefully.

**Auto-Regex** converts a domain into a common apex-and-subdomain expression; **Convert to Regex** converts the current input. Review the pattern type, action, and group scope in the table before saving. Use the search and filters to locate existing rules. Global **All** group rules have different scope from a rule targeted at selected groups.

In query evaluation, emergency quarantine and an active bypass are handled before domain rules. An explicit custom allow rule is checked before tunneling detection, kill-switch/block-all, subnet postures, custom block rules, service restrictions, Shield lists, and cached AI decisions. This means a custom allow can override some later policy checks; do not use it as a casual exception to an emergency quarantine.

## Safety override

The CLI option `--allow DOMAIN` adds a permanent never-block safety override and exits. The CLI prints the file path (`data/never_block.txt`) where safety overrides are stored. Use the dashboard rule UI for ordinary group-scoped allow/block rules.
