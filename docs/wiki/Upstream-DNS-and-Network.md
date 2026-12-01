# Upstream DNS and Network

## Listener behavior

Bastion listens on port `53` over UDP and TCP by default. It attempts dual-stack IPv4/IPv6 sockets and falls back to IPv4-only if IPv6 sockets are unavailable. The dashboard uses HTTP port `8080`. Both listener sockets bind to all interfaces; host firewall rules determine who can reach them.

Under **Settings → DNS & Network**, the **Perimeter & Subnet Lock** options are **LAN Only (Recommended)**, **Custom CIDRs**, and **All Interfaces**. This is an inbound source-IP/perimeter policy; it does not change the wildcard socket bind address. Configure the allowed networks and host firewall. Do not expose DNS or the plain HTTP dashboard to the public internet.

## Upstream transports

Open **Settings → DNS & Network**. The page supports provider presets, custom upstream targets, routing strategy, conditional forwarding, cache controls, and DNSSEC DO-bit behavior.

Supported custom target forms include ordinary DNS IPs or `IP:PORT`, `tls://` targets for DNS-over-TLS, and `https://` DNS-over-HTTPS URLs. The UI placeholder shows examples such as `127.0.0.1:5335`, `tls://1.1.1.1`, and `https://cloudflare-dns.com/dns-query`. Provider presets include Cloudflare, Quad9, Google Public DNS, and OpenDNS. Each provider has configured UDP, DoT, and DoH endpoints where supplied by code.

Routing strategies:

- **Failover (Primary → Secondary)**: try the configured upstream sequence according to failover behavior.
- **Parallel Fastest (Race All)**: race configured targets and use the first successful response.

Custom upstream targets are evaluated before preset targets. Review all configured targets and fallback settings to avoid forwarding loops (for example, do not point Bastion to itself without a separate upstream resolver on another port).

## Conditional forwarding

The settings include a conditional router IP, CIDR, and domain suffix (default domain suffix `lan`). When enabled, matching local queries can be sent to the configured router. Configure values for your own LAN; do not assume the example defaults match your network.

## Cache and blocking response

Defaults for new installations are: cache enabled, maximum 10,000 entries, minimum TTL 0 seconds (respect the upstream TTL), maximum TTL 86,400 seconds, and optimistic cache disabled. The blocking mode default is `zero_ip`. Existing saved DNS settings are retained; current values are shown under **Settings → DNS & Network**, except the blocking mode, which is under **Settings → Filtering Policies → DNS Responses**.

### Flush DNS Cache

To discard cached answers, open **Settings → DNS & Network**, find the **DNS Cache & Performance** card and select **Flush DNS Cache**. It takes effect immediately; you don't need to save. It removes every answer held in Bastion's in-memory cache and resets the cache hit and miss counters, so the next lookups go to your upstream (or to the conditional-forwarding router).

It does not delete query history, rules, blocklists, or AI verdicts, and it can't clear answers that devices and browsers have cached themselves.

You don't need to flush after changing block or allow rules, because Bastion checks policy before it looks in the cache. Saving a changed upstream, routing, DoT/DoH, conditional-forwarding, DNSSEC, or cache setting clears the cache automatically (changing only **Optimistic Caching** does not). The cache is also empty after a restart.

## Upstream country geofence

The geofence limits which upstream resolvers Bastion uses, based on the country associated with each resolver's address. It is off by default. It does not locate your clients or check the addresses returned in DNS answers.

> [!IMPORTANT]
> When the lock allows none of your upstreams, Bastion does not forward to a different resolver (except for the United States fallback described below). Lookups that need an upstream fail with `SERVFAIL`. All four built-in provider presets are listed as US, so to allow another country you need your own upstream there.

### Turn it on

1. Open **Settings → DNS & Network** and find the **Country / Region Upstream Geofence** card.
2. Turn on **Enforce Country / Region Upstream Lock**.
3. Choose the **Allowed Upstream Country** from the list.
4. Choose the **Unverified IP Policy**, which applies when Bastion can't determine a resolver's country. **Strict Block** (default) rejects that resolver; **Allow Unverified** uses it.
5. Select **Save & Apply Security Policy**.
6. Select **Verify Upstreams Now** and check the badges. Make sure at least one upstream that **you configured** is shown as allowed.

Add your upstream before, or in the same save as, choosing a country other than the United States. If a change would leave no allowed upstream, Bastion saves none of it and shows **Settings not saved** with the reason. This applies when you turn on the lock, or change the country, unverified policy, transport, or upstreams while it is on. Bastion tries to look up the country of a new upstream before deciding.

### What happens to upstreams

- A resolver in the allowed country is used. A resolver on a private or loopback address is always allowed.
- A rejected resolver is skipped. Rejections can be forwarded as `geo_violation` events through [Event Forwarding](Threat-Visibility-and-Integrations.md#event-forwarding-webhook-and-rfc-5424-syslog).
- If every configured resolver is rejected and the allowed country is **United States**, Bastion uses Cloudflare's `1.1.1.1` with your selected transport (plain, DoT, or DoH), even if you did not configure Cloudflare.
- If every configured resolver is rejected and the allowed country is **anything else**, Bastion stops forwarding. Uncached lookups that need an upstream get `SERVFAIL`, and Bastion records an error in **Settings → Logging**. This can happen to settings saved by an earlier build, or when a later country lookup changes the result. To recover, add an upstream in the allowed country, choose another country, or turn off the lock.
- While forwarding is stopped, cached answers can still be served, and local blocking and conditional forwarding keep working.
- Conditional forwarding is not checked by the geofence.

Bastion has built-in country entries for a number of well-known resolvers. For others, it uses a saved result or a supported local GeoIP database when available, and otherwise may send the resolver's IP address to `ipwho.is`. A country lookup is not proof of where a provider processes queries; large resolvers often answer from many locations.

## DNSSEC control

**Request DNSSEC Records (EDNS0 DO Bit)** adds the DNSSEC OK bit to upstream queries. Bastion does not validate DNSSEC signatures locally. Validation behavior depends on the selected upstream resolver. This control is not equivalent to local DNSSEC validation.

## Network enforcement limits

Bastion only evaluates queries that reach its DNS listener. Clients can bypass it using hard-coded external resolvers, secondary DNS settings, DoH/DoT, VPN tunnels, or application-specific encrypted DNS. Router interception for ordinary port-53 traffic is a network/router configuration, not something Bastion installs automatically. The repository also includes `DNS_SECURITY.md` with the same listener and bypass limits.
