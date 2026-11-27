# Users, Security, and Deployment Hardening

## Accounts and roles

The first account created on an empty data directory is an administrator. An administrator can add accounts under **Settings → Users & Access**. Supported roles are **Admin** and **User** (read-only). Usernames must be at least two characters and passwords at least six; choose long unique passwords.

Admins manage settings, policy, other accounts, and all client data. Read-only users can use the dashboard and change their own appearance/profile; they cannot change DNS policy or other users. Admins may scope a read-only account to assigned devices. With no device assignment, the user can view all clients; with assignments, client views are restricted to those devices. Assigned-device scope is not a network access control list.

Users change their own password from **Settings → Users & Access → User Profile & Session** and must provide the current password. An administrator can set another user's temporary password and require it to be changed at next login. If all admins are locked out, use `tools/reset_password.py` locally while Bastion is stopped; see [Operations, Backup, and Troubleshooting](Operations-Backup-and-Troubleshooting.md).

Login throttling is in-memory: repeated failures are limited per source address and username identity. It resets when the process restarts. It is not a substitute for restricting dashboard reachability.

## Default exposure and firewall

The code binds both DNS listeners and the HTTP dashboard to wildcard addresses. The default dashboard is plain HTTP on `8080`; do not forward it directly from the internet. Limit inbound DNS port 53 to the client networks you intend to serve, and limit dashboard port 8080 to trusted administrator networks or the reverse proxy host.

The DNS **LAN Only** setting controls the resolver's source-IP perimeter gate; it does not change the socket's bind address. Inspect **Home → DNS listener status** and **Settings → DNS Settings** after installation. Apply host firewall rules for both IPv4 and IPv6.

## HTTPS reverse proxy example

For remote administration, put Caddy or Nginx in front of the dashboard, configure a valid TLS certificate, and firewall port 8080 so only the local proxy can reach it. Example Caddy site:

```caddy
bastion.example.net {
    reverse_proxy 127.0.0.1:8080
}
```

Configure the Bastion service environment for the public hostname and the trusted proxy:

```ini
Environment=BASTION_ALLOWED_HOSTS=bastion.example.net
Environment=BASTION_TRUST_PROXY=1
Environment=BASTION_COOKIE_SECURE=1
```

`BASTION_ALLOWED_HOSTS` accepts the exact hostnames the dashboard serves. `BASTION_TRUST_PROXY=1` tells Bastion to use forwarded request information; set it only if direct access is blocked and the trusted proxy overwrites forwarded headers. `BASTION_COOKIE_SECURE=1` marks the session cookie Secure. Cookies are HttpOnly and SameSite=Lax. Restart Bastion after changing service environment. Never trust forwarded headers from arbitrary clients.

A reverse proxy terminates dashboard HTTPS; it does not add TLS to DNS over UDP/TCP port 53. Do not proxy port 53 as a web service.

## DNS enforcement limits

Bastion evaluates DNS requests that reach its listener. It does not force device DNS settings, install router firewall/NAT rules, or see traffic in a VPN. Hard-coded secondary DNS servers, DoH/DoT, browser secure-DNS settings, VPNs, and apps using their own encrypted DNS can bypass DNS filtering. Router port-53 redirection can help with ordinary DNS but cannot capture encrypted DNS on other ports/protocols.

The listener currently supports dual-stack sockets when the host allows them, with IPv4 fallback when IPv6 listener creation is unavailable. Check the runtime listener status and test both UDP and TCP from an IPv4 and IPv6 client if those paths matter to your network.
