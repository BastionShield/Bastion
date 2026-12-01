# DNS security boundaries and limitations

Bastion filters DNS requests that reach its DNS listener. It does not act as a general network firewall and cannot force every device to send DNS to Bastion. Configure the router or gateway to make Bastion the network's DNS server and apply network firewall rules where enforcement is required.

## What the current listener accepts

- The application starts UDP and TCP DNS listeners on `[::]:53` (or the configured port) with dual-stack enabled, so IPv4 and IPv6 clients can use the same listener. IPv4-mapped addresses are normalized before policy checks. If the operating system cannot create dual-stack sockets, Bastion logs a warning and falls back to IPv4-only DNS listeners; check startup logs to confirm IPv6 is active.
- UDP and TCP queries are checked against the source perimeter before DNS policy evaluation. `LAN Only` permits loopback and private/local ranges, including IPv6 ULA and link-local. `Custom CIDRs` permits loopback and the configured ranges. If LAN clients use globally addressed IPv6 addresses, add the LAN prefix under `Custom CIDRs`; `All Interfaces` accepts every source that can reach the listener.
- The perimeter gate is a source-address check, not a host firewall. Router rules, cloud security groups, and local firewall rules remain necessary. Do not expose port 53 to the public internet with `All Interfaces` enabled.
- The dashboard uses a plain HTTP server. For public access, keep it behind a correctly configured HTTPS reverse proxy and restrict direct access to the dashboard port.
- Unsafe browser requests are checked for same-origin and an allowed `Host`. Without additional configuration, the dashboard accepts local/private IP literals and the appliance hostname. If you access it through a DNS name or reverse-proxy hostname, set `BASTION_ALLOWED_HOSTS` to a comma-separated list of the exact hostnames (optionally with ports) users will enter, for example `bastion.example.net`. Setting it replaces the built-in defaults, so include every name and IP address you use to open the dashboard, with IPv6 addresses in brackets. Do not include untrusted hostnames. When using a reverse proxy, only set `BASTION_TRUST_PROXY=1` if direct access to Bastion's HTTP port is blocked; the proxy must overwrite forwarded headers. `BASTION_COOKIE_SECURE=1` forces Secure session cookies when TLS terminates at that proxy.

## Ways clients can bypass DNS filtering

Bastion only sees and applies policy to requests sent through its listener. A device can bypass those policies if it:

- Uses a secondary DNS server when Bastion is unavailable or not preferred.
- Uses browser or operating-system DNS-over-HTTPS (DoH) or DNS-over-TLS (DoT) directly to another resolver.
- Sends DNS through a VPN, proxy, cellular connection, or another network path that does not use Bastion.
- Uses an application with a hard-coded resolver or cached address and does not send a new query through Bastion.

Router or gateway port-53 interception can redirect ordinary UDP/TCP DNS traffic to Bastion, subject to the network's design. Bastion does not itself install firewall rules or transparently intercept DNS. Port-53 interception does not capture DoH/DoT traffic, VPN tunnels, or DNS carried through other application protocols.

## Upstream transport and DNSSEC

- Bastion can forward DNS using plaintext UDP/TCP, DoT, or DoH. Plain DNS is readable on the path between Bastion and its upstream. DoT/DoH encrypt that leg, but the selected upstream resolver can still see the queried names and client requests.
- The DNSSEC setting adds the EDNS DNSSEC OK (DO) bit to upstream queries so signed records can be returned. Bastion does not perform local DNSSEC signature-chain validation; validation behavior depends on the selected upstream resolver.
- The optional upstream country geofence is not a guarantee of where queries are processed, and it does not add encryption. If it allows a country other than the United States and rejects every configured upstream, uncached queries that need an upstream receive `SERVFAIL`. With the United States selected, Bastion instead falls back to Cloudflare `1.1.1.1` using the selected transport, even if Cloudflare is not configured. Conditional forwarding is not checked by the geofence.
- If every configured upstream fails, queries can receive `SERVFAIL` (unless an applicable cached answer is available). DNS filtering cannot guarantee resolution when the upstream or network is unavailable.

## Emergency DNS Lock

The 15-minute Emergency DNS Lock changes DNS answers for requests that reach Bastion's resolver. It does not block IP traffic, disable a device's alternate DNS path, or add firewall rules. The resolver preserves loopback queries, private/loopback reverse lookups, and the configured conditional-forwarding domain when enabled. The dashboard and its admin API use HTTP, not DNS, and remain reachable only while their network path and web server are available.

## Data and external services

DNS query names, client addresses, timestamps, and policy outcomes are handled locally for filtering and dashboard history. Saved query history is removed automatically by age and record count; see [Query history limits](docs/wiki/Operations-Backup-and-Troubleshooting.md#query-history-limits). The limits apply to query history, not to other stores such as operational events or security detections, and removing a record is not secure erasure: deleted data can remain in the database file until the space is reused. The destination upstream sees queries Bastion forwards. Other network requests depend on enabled features and configuration: blocklist updates contact configured feed hosts; webhooks send configured events to their destination; Experimental AI sends eligible domain data to Google only when explicitly enabled with a saved API key; enrichment contacts its configured/public metadata sources. Dashboard and policy views also request Google-hosted favicons using displayed domain names. These are external disclosures and should be considered when choosing settings and when evaluating Bastion for a privacy-sensitive network.

### Update checks

Bastion contacts the GitHub Releases API (`api.github.com`) to check for a newer published release of `BastionShield/Bastion`. This happens without any configuration: when a signed-in dashboard loads, and again every 24 hours while the page stays open. The result is kept in memory for up to 24 hours. Administrators can also request a check, limited to one every 60 seconds. There is currently no setting to turn the check off.

The request uses a fixed `Bastion-Update-Notifier/1.0` identifier and includes no DNS history, client information, policy data, or installed version. GitHub receives normal connection details, including the appliance's public IP address. Setting `BASTION_UPDATE_REPOSITORY` changes which repository is checked; `BASTION_UPDATE_TOKEN` adds read access for a private repository. Bastion only shows a notice and release link. It never downloads or installs an update.
