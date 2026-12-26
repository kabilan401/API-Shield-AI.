"""Safe outbound URL validation to prevent Server-Side Request Forgery (API7).

This module performs static parsing and IP classification only.
It NEVER initiates any outbound HTTP request or network connection.
"""

import ipaddress
import socket
from typing import Tuple
from urllib.parse import urlparse

ALLOWED_SCHEMES = {"http", "https"}
BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.internal",
    "169.254.169.254",
    "100.100.100.200",
    "0.0.0.0",
    "::",
    "::1",
}
BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".arpa")


def _check_ip_literal(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> Tuple[bool, str]:
    if ip_obj.is_loopback:
        return False, f"Loopback IP address '{ip_obj}' is blocked to prevent SSRF."
    if ip_obj.is_private:
        return False, f"Private network IP address '{ip_obj}' is blocked to prevent SSRF."
    if ip_obj.is_link_local:
        return False, f"Link-local/metadata IP address '{ip_obj}' is blocked to prevent SSRF."
    if ip_obj.is_multicast:
        return False, f"Multicast IP address '{ip_obj}' is blocked to prevent SSRF."
    if ip_obj.is_reserved:
        return False, f"Reserved IP address '{ip_obj}' is blocked to prevent SSRF."
    if ip_obj.is_unspecified:
        return False, f"Unspecified IP address '{ip_obj}' is blocked to prevent SSRF."
    return True, "IP address is publicly routable."


def validate_outbound_url(raw_url: str, resolve_dns: bool = False) -> Tuple[bool, str]:
    """Validate whether an outbound URL is safe against SSRF rules.

    Returns (is_safe, reason). Defaults to resolve_dns=False to stay offline and deterministic.
    """
    url = raw_url.strip()
    if not url:
        return False, "URL cannot be empty."

    try:
        parsed = urlparse(url)
    except ValueError:
        return False, "Malformed URL could not be parsed."

    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        return (
            False,
            f"Disallowed URL scheme '{scheme or 'none'}'. Only http and https are permitted.",
        )

    if parsed.username or parsed.password:
        return False, "URLs containing embedded credentials are blocked."

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        return False, "URL is missing a valid hostname."

    if hostname in BLOCKED_HOSTNAMES or hostname.endswith(BLOCKED_SUFFIXES):
        return False, f"Internal or metadata hostname '{hostname}' is blocked to prevent SSRF."

    # Check numeric/hex/decimal/IPv4/IPv6 literal forms cleanly.
    try:
        ip_obj = ipaddress.ip_address(hostname)
        return _check_ip_literal(ip_obj)
    except ValueError:
        pass

    # Block obfuscated integer IP literals like http://2130706433/ or http://0x7f000001/.
    if hostname.isdigit() or hostname.startswith("0x"):
        return False, f"Obfuscated numeric hostname '{hostname}' is blocked to prevent SSRF."

    if resolve_dns:
        try:
            infos = socket.getaddrinfo(hostname, None)
        except OSError:
            return False, f"Hostname '{hostname}' could not be resolved."
        for info in infos:
            ip_str = info[4][0]
            try:
                ip_obj = ipaddress.ip_address(ip_str)
                safe, reason = _check_ip_literal(ip_obj)
                if not safe:
                    return False, f"Hostname '{hostname}' resolves to unsafe IP: {reason}"
            except ValueError:
                continue

    return True, "URL passed static SSRF validation checks."
