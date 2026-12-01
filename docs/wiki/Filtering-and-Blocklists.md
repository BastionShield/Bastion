# Filtering and Blocklists

## Shield feeds

Open **Settings → Filtering Policies → Blocklists**. The page includes curated feeds grouped by category and supports adding a custom URL. Paste one URL per line or separate URLs with commas; each URL becomes a separate staged feed. Blank labels are derived from the URL. Supported input formats include:

- Adblock/AdGuard DNS domain rules such as `||example.com^` (unsupported modifiers are skipped).
- Hosts lines such as `0.0.0.0 example.com` and `127.0.0.1 example.com`.
- Plain domains and `*.example.com` domain entries.

This is a DNS-domain parser, not a full browser adblock filter engine. Cosmetic rules and unsupported modifiers are ignored. Review feed provenance and the false-positive risk before enabling a feed.

### Assign a feed to groups

The **Target Groups** column controls which client groups receive each feed. New and existing feeds default to **All**. Click **Edit**, select one or more groups, then **Save**. The editor requires at least one selection; clearing the final selection immediately restores **All**. Selecting **All** clears the custom-group selections because All already includes every client.

Feeds are group-scoped only; there is no direct per-client feed assignment. To target one device, place it in a group that contains only that device. A client in several groups receives the union of the enabled feeds assigned to those groups. A feed assigned to All is considered for every client. Bastion downloads and parses a feed once even when it is assigned to several groups.

Target-group edits for enabled or currently active feeds are staged just like adding, toggling, renaming, or deleting feeds. They do not affect DNS until **Sync Shield** completes. Editing targets for a disabled and inactive feed saves the selection without requesting a sync; it will be applied when the feed is enabled and synced. The active feed/group snapshot remains in use while a replacement is prepared. If a feed fetch fails or returns no valid domains, Bastion aborts the sync and keeps the full prior snapshot active; it does not publish a partial set. Force Refresh and automatic checks use the same compilation and activation path. Automatic checks are deferred while staged changes await a manual sync.

Deleting a custom group removes it from staged feed targets. If that leaves a feed with no target groups, Bastion stages **All** for that feed and reports the fallback in the group-deletion notice and Blocklists page. Sync Shield is still required to activate that staged target change.

The **Unique rules across target groups** count is the union of domains compiled from enabled feeds. A client receives only rules from feeds assigned to All or to one of that client's groups; the union count is not a per-client rule count. Each feed row's compiled count is the number of parsed domains in that feed, not the number unique to its target group.

The Experimental AI **AI Blocklist** has a separate list-wide group scope configured with **Edit groups**. Its verdicts are applied to the selected groups immediately and do not participate in the Shield feed sync workflow. See [Threat Visibility and Integrations](Threat-Visibility-and-Integrations.md#optional-experimental-gemini-features) for details.

New, toggled, or changed feeds may be staged. **Sync Shield** compiles and activates the staged set; staged changes are not active until synced. Deleting or disabling a feed is also a policy change; review the staged change summary before syncing.

## Automatic blocklist checks

The **Automatic blocklist updates** control has an on/off switch and a **Check every** interval. Supported intervals are 6, 12, 24 (default), 48 hours, or 7 days. The scheduler checks enabled feeds in the background. It does not automatically apply staged feed changes: if changes are staged, the automatic check is deferred and **Sync Shield** still requires an administrator action. The page shows the last update status/time. This scheduler concerns feed checks, not recurring client service policies.

## Custom domain rules

Open **Settings → Filtering Policies → Allow / Deny**. In **Add Domain Override**, choose one or more target groups, enter a pattern, then select **Add Allow** or **Add Block**. The page supports:

- **Exact**: `example.com` matches that domain.
- **Wildcard**: `*.example.com` matches the intended domain suffix pattern.
- **Regex**: a Python regular expression, e.g. `^(.+\.)?example\.com$` for the apex and subdomains. Use regex only when needed; escape dots and test carefully.

**Auto-Regex** converts a domain into a common apex-and-subdomain expression; **Convert to Regex** converts the current input. Review the pattern type, action, and group scope in the table before saving. Use the search and filters to locate existing rules. Global **All** group rules have different scope from a rule targeted at selected groups.

In query evaluation, emergency quarantine and an active bypass are handled before domain rules. An explicit custom allow rule is checked before tunneling detection, DNS Lock/block-all, subnet postures, custom block rules, service restrictions, Shield lists, and cached AI decisions. This means a custom allow can override some later policy checks; do not use it as a casual exception to an emergency quarantine.

## Safety override

The CLI option `--allow DOMAIN` adds a permanent never-block safety override and exits. The CLI prints the file path (`data/never_block.txt`) where safety overrides are stored. Use the dashboard rule UI for ordinary group-scoped allow/block rules.
