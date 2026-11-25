"""Validation helpers for administrator-configured outbound HTTP endpoints."""

import ipaddress
import socket
import urllib.parse
import urllib.request


_BLOCKED_HOSTNAMES = {
    "localhost",
    "metadata",
    "metadata.google.internal",
}


def validate_http_url(url, *, allow_private=False, resolve_host=True):
    """Validate an HTTP(S) destination and reject unsafe local/system addresses.

    Private LAN addresses are allowed only when ``allow_private`` is true, for
    deployments that intentionally send SIEM events to a local collector.
    """
    value = str(url or "").strip()
    try:
        parsed = urllib.parse.urlsplit(value)
        hostname = (parsed.hostname or "").rstrip(".").lower()
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Enter a valid HTTP or HTTPS URL.") from exc

    if parsed.scheme.lower() not in ("http", "https") or not hostname:
        raise ValueError("URL must use HTTP or HTTPS and include a hostname.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URLs containing embedded usernames or passwords are not allowed.")
    if parsed.fragment:
        raise ValueError("URL fragments are not allowed.")
    if hostname in _BLOCKED_HOSTNAMES or hostname.endswith(".localhost"):
        raise ValueError("Loopback and cloud metadata hostnames are not allowed.")
    port = port or (443 if parsed.scheme.lower() == "https" else 80)
    if not 1 <= port <= 65535:
        raise ValueError("URL port must be between 1 and 65535.")

    try:
        literal = ipaddress.ip_address(hostname.strip("[]"))
        addresses = [literal]
    except ValueError:
        addresses = []
        if resolve_host:
            try:
                records = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
            except OSError as exc:
                raise ValueError("The destination hostname could not be resolved.") from exc
            for record in records:
                try:
                    addresses.append(ipaddress.ip_address(record[4][0].split("%", 1)[0]))
                except ValueError:
                    continue
            if not addresses:
                raise ValueError("The destination hostname did not resolve to an IP address.")

    for address in addresses:
        if getattr(address, "ipv4_mapped", None) is not None:
            address = address.ipv4_mapped
        if address.is_loopback or address.is_link_local or address.is_unspecified or address.is_multicast:
            raise ValueError("Loopback, link-local, multicast, and unspecified destinations are not allowed.")
        if address.is_reserved:
            raise ValueError("Reserved IP address destinations are not allowed.")
        if not allow_private and not address.is_global:
            raise ValueError("This URL must resolve to a public internet address.")

    return parsed


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Do not allow an outbound request to silently change its destination."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def safe_urlopen(request, *, timeout, allow_private=False):
    url = request.full_url if hasattr(request, "full_url") else str(request)
    validate_http_url(url, allow_private=allow_private, resolve_host=True)
    opener = urllib.request.build_opener(NoRedirectHandler())
    return opener.open(request, timeout=timeout)
