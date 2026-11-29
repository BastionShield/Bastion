# Upstream DNS and Network

## Listener behavior

Bastion listens on port `53` over UDP and TCP by default. It attempts dual-stack IPv4/IPv6 sockets and falls back to IPv4-only if IPv6 sockets are unavailable. The dashboard uses HTTP port `8080`. Both listener sockets bind to all interfaces; host firewall rules determine who can reach them.

The DNS Settings **Bind Mode** options are **LAN Only**, **Custom Subnets**, and **All Interfaces**. This is an inbound source-IP/perimeter policy; it does not change the wildcard socket bind address. Configure the allowed networks and host firewall. Do not expose DNS or the plain HTTP dashboard to the public internet.

## Upstream transports

Open **Settings → DNS Settings**. The page supports provider presets, custom upstream targets, routing strategy, conditional forwarding, cache controls, and DNSSEC DO-bit behavior.

Supported custom target forms include ordinary DNS IPs or `IP:PORT`, `tls://` targets for DNS-over-TLS, and `https://` DNS-over-HTTPS URLs. The UI placeholder shows examples such as `127.0.0.1:5335`, `tls://1.1.1.1`, and `https://cloudflare-dns.com/dns-query`. Provider presets include Cloudflare, Quad9, Google Public DNS, and OpenDNS. Each provider has configured UDP, DoT, and DoH endpoints where supplied by code.

Routing strategies:

- **Failover (Primary → Secondary)**: try the configured upstream sequence according to failover behavior.
- **Parallel Fastest (Race All)**: race configured targets and use the first successful response.

Custom upstream targets are evaluated before preset targets. Review all configured targets and fallback settings to avoid forwarding loops (for example, do not point Bastion to itself without a separate upstream resolver on another port).

## Conditional forwarding

The settings include a conditional router IP, CIDR, and domain suffix (default domain suffix `lan`). When enabled, matching local queries can be sent to the configured router. Configure values for your own LAN; do not assume the example defaults match your network.

## Cache and blocking response

Defaults for new installations are: cache enabled, maximum 10,000 entries, minimum TTL 0 seconds (respect the upstream TTL), maximum TTL 86,400 seconds, and optimistic cache disabled. The blocking mode default is `zero_ip`. Existing saved DNS settings are retained; current values are shown in DNS Settings.

## DNSSEC control

**Request DNSSEC Records (EDNS0 DO Bit)** adds the DNSSEC OK bit to upstream queries. Bastion does not validate DNSSEC signatures locally. Validation behavior depends on the selected upstream resolver. This control is not equivalent to local DNSSEC validation.

## Network enforcement limits

Bastion only evaluates queries that reach its DNS listener. Clients can bypass it using hard-coded external resolvers, secondary DNS settings, DoH/DoT, VPN tunnels, or application-specific encrypted DNS. Router interception for ordinary port-53 traffic is a network/router configuration, not something Bastion installs automatically. The repository also includes `DNS_SECURITY.md` with the same listener and bypass limits.
