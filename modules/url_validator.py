"""URL validation, normalization, DNS resolution, and SSRF protection."""

from __future__ import annotations

import ipaddress
import logging
import re
import socket
from dataclasses import dataclass
from urllib.parse import SplitResult, urlsplit, urlunsplit

logger = logging.getLogger(__name__)

SUPPORTED_SCHEMES = frozenset({"http", "https"})

# Explicitly restricted IPv4/IPv6 ranges in addition to stdlib flags.
# Python 3.11's ipaddress flags cover most ranges, but adding CGNAT and
# documentation/benchmark blocks explicitly prevents edge-case slips.
_EXTRA_RESTRICTED_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("0.0.0.0/8"),         # "This network"
    ipaddress.ip_network("100.64.0.0/10"),     # Carrier-grade NAT (RFC 6598)
    ipaddress.ip_network("169.254.0.0/16"),    # Link-local / cloud metadata
    ipaddress.ip_network("192.0.0.0/24"),      # IETF Protocol Assignments
    ipaddress.ip_network("192.0.2.0/24"),      # TEST-NET-1
    ipaddress.ip_network("198.18.0.0/15"),     # Benchmarking (RFC 2544)
    ipaddress.ip_network("198.51.100.0/24"),   # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),    # TEST-NET-3
    ipaddress.ip_network("240.0.0.0/4"),       # Reserved for future use
    ipaddress.ip_network("255.255.255.255/32"),# Limited broadcast
    ipaddress.ip_network("::/128"),            # Unspecified IPv6
    ipaddress.ip_network("::1/128"),           # Loopback IPv6
    ipaddress.ip_network("fc00::/7"),          # Unique local IPv6
    ipaddress.ip_network("fe80::/10"),         # Link-local IPv6
    ipaddress.ip_network("ff00::/8"),          # Multicast IPv6
    ipaddress.ip_network("2001:db8::/32"),     # Documentation IPv6
)

_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata.google.internal",
        "metadata.goog",
    }
)

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_SCHEME_PREFIX_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.\-]*:")
_MAX_URL_LENGTH = 2048
_MAX_HOSTNAME_LENGTH = 253


class URLValidationError(ValueError):
    """Raised when a URL is malformed or uses an unsupported scheme."""


class UnsafeTargetError(URLValidationError):
    """Raised when a URL resolves to a restricted/private IP (SSRF protection)."""

    def __init__(self, message: str, blocked_ip: str | None = None) -> None:
        super().__init__(message)
        self.blocked_ip = blocked_ip


@dataclass(frozen=True)
class ValidatedTarget:
    """Normalized, validated target URL and its resolved IP addresses."""

    original_url: str
    normalized_url: str
    scheme: str
    hostname: str
    port: int
    path_and_query: str
    resolved_ips: tuple[str, ...]
    was_scheme_defaulted: bool = False


def is_restricted_ip(ip_str: str) -> tuple[bool, str | None]:
    """Return ``(True, reason)`` if an IP address is restricted for scanning.

    Checks private, loopback, link-local, multicast, reserved, unspecified,
    IPv4-mapped IPv6 addresses, and additional RFC special-use blocks.
    """
    try:
        ip_obj = ipaddress.ip_address(ip_str.split("%", 1)[0])
    except ValueError:
        return True, f"invalid IP address '{ip_str}'"

    # Unwrap IPv4-mapped IPv6 addresses such as ::ffff:127.0.0.1
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped

    if ip_obj.is_loopback:
        return True, f"loopback address ({ip_obj})"
    if ip_obj.is_link_local:
        return True, f"link-local address ({ip_obj})"
    if ip_obj.is_private:
        return True, f"private/internal address ({ip_obj})"
    if ip_obj.is_multicast:
        return True, f"multicast address ({ip_obj})"
    if ip_obj.is_unspecified:
        return True, f"unspecified address ({ip_obj})"
    if ip_obj.is_reserved:
        return True, f"reserved address ({ip_obj})"

    for network in _EXTRA_RESTRICTED_NETWORKS:
        if ip_obj.version == network.version and ip_obj in network:
            return True, f"restricted network {network} ({ip_obj})"

    return False, None


def _is_blocked_hostname(hostname: str) -> str | None:
    """Check hostnames that are known to target local/internal services."""
    lowered = hostname.lower().rstrip(".")
    if lowered in _BLOCKED_HOSTNAMES:
        return f"blocked internal hostname '{lowered}'"
    if lowered.endswith(".localhost") or lowered.endswith(".internal"):
        return f"blocked internal domain '{lowered}'"
    return None


def _default_port(scheme: str) -> int:
    return 443 if scheme == "https" else 80


def _normalize_split_url(parsed: SplitResult) -> tuple[str, str, int, str]:
    """Normalize scheme, host, port, and path/query components."""
    scheme = parsed.scheme.lower()
    if scheme not in SUPPORTED_SCHEMES:
        raise URLValidationError(
            f"Unsupported URL scheme '{scheme}'. Only 'http' and 'https' are allowed."
        )

    if parsed.username is not None or parsed.password is not None:
        raise URLValidationError(
            "URLs containing embedded credentials (user:pass@host) are not permitted."
        )

    hostname = parsed.hostname
    if not hostname:
        raise URLValidationError("URL must include a valid hostname.")

    # Reject whitespace or illegal host characters before DNS resolution.
    if any(ch.isspace() for ch in hostname) or "/" in hostname or "\\" in hostname:
        raise URLValidationError(f"Invalid hostname '{hostname}'.")

    if len(hostname) > _MAX_HOSTNAME_LENGTH:
        raise URLValidationError(
            f"Hostname exceeds maximum length of {_MAX_HOSTNAME_LENGTH} characters."
        )

    # Validate IP literals cleanly; normalize domain names to lowercase IDNA.
    normalized_host: str
    is_ip_literal = False
    try:
        ip_obj = ipaddress.ip_address(hostname)
        normalized_host = str(ip_obj)
        is_ip_literal = True
    except ValueError:
        try:
            normalized_host = hostname.rstrip(".").encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise URLValidationError(f"Invalid internationalized hostname: {exc}") from exc

    if not normalized_host:
        raise URLValidationError("URL must include a non-empty hostname.")

    if not is_ip_literal:
        labels = normalized_host.split(".")
        label_re = re.compile(r"^[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?$")
        for label in labels:
            if not label or not label_re.match(label):
                raise URLValidationError(
                    f"Hostname '{hostname}' contains invalid label '{label}'."
                )

    try:
        port = parsed.port if parsed.port is not None else _default_port(scheme)
    except ValueError as exc:
        raise URLValidationError(f"Invalid port in URL: {exc}") from exc

    if not (1 <= port <= 65535):
        raise URLValidationError(f"Port {port} is out of valid range (1-65535).")

    # Build canonical netloc (bracket IPv6 literals, omit default ports).
    host_display = f"[{normalized_host}]" if ":" in normalized_host else normalized_host
    if port == _default_port(scheme):
        netloc = host_display
    else:
        netloc = f"{host_display}:{port}"

    path = parsed.path if parsed.path else "/"
    query = parsed.query
    # Strip URL fragments (never sent in HTTP requests).
    normalized_url = urlunsplit((scheme, netloc, path, query, ""))
    path_and_query = f"{path}?{query}" if query else path

    return normalized_url, normalized_host, port, path_and_query


def normalize_url(raw_url: str) -> tuple[str, str, str, int, str, bool]:
    """Validate syntax and normalize a URL without performing DNS resolution.

    If no scheme is provided and the string does not start with an explicit
    ``scheme:`` prefix, ``https://`` is assumed and ``was_scheme_defaulted`` is True.
    """
    if not isinstance(raw_url, str):
        raise URLValidationError("URL must be a string.")

    cleaned = raw_url.strip()
    if not cleaned:
        raise URLValidationError("URL cannot be empty.")

    if len(cleaned) > _MAX_URL_LENGTH:
        raise URLValidationError(
            f"URL exceeds maximum allowed length of {_MAX_URL_LENGTH} characters."
        )

    if _CONTROL_CHAR_RE.search(cleaned):
        raise URLValidationError("URL contains illegal control characters.")

    if any(ch.isspace() for ch in cleaned):
        raise URLValidationError("URL must not contain whitespace.")

    was_scheme_defaulted = False
    candidate = cleaned
    if "://" not in candidate:
        if _SCHEME_PREFIX_RE.match(candidate):
            # Distinguish explicit unsupported schemes (e.g. javascript:alert(1), file:/etc/passwd)
            # from host:port inputs (e.g. example.com:8443).
            prefix, remainder = candidate.split(":", 1)
            if prefix.lower() in SUPPORTED_SCHEMES:
                raise URLValidationError(
                    f"Malformed URL '{cleaned}'. Expected '{prefix}://hostname'."
                )
            if not re.match(r"^\d+(?:[/?#]|$)", remainder):
                raise URLValidationError(
                    f"Unsupported URL scheme '{prefix}'. Only 'http' and 'https' are allowed."
                )
        candidate = f"https://{candidate}"
        was_scheme_defaulted = True

    parsed = urlsplit(candidate)
    normalized_url, hostname, port, path_and_query = _normalize_split_url(parsed)
    return (
        normalized_url,
        parsed.scheme.lower(),
        hostname,
        port,
        path_and_query,
        was_scheme_defaulted,
    )


def resolve_hostname(hostname: str, port: int) -> list[str]:
    """Resolve a hostname to unique IPv4/IPv6 addresses using the system resolver."""
    # Avoid unnecessary DNS lookup for literal IP addresses.
    try:
        ip_obj = ipaddress.ip_address(hostname)
        return [str(ip_obj)]
    except ValueError:
        pass

    try:
        addr_info = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise URLValidationError(
            f"DNS resolution failed for '{hostname}': {exc}"
        ) from exc

    ips: list[str] = []
    seen: set[str] = set()
    for entry in addr_info:
        sockaddr = entry[4]
        if not sockaddr:
            continue
        ip_str = str(sockaddr[0]).split("%", 1)[0]
        if ip_str not in seen:
            seen.add(ip_str)
            ips.append(ip_str)

    if not ips:
        raise URLValidationError(f"DNS resolution returned no addresses for '{hostname}'.")

    return ips


def validate_url(
    raw_url: str,
    *,
    allow_private: bool = False,
    resolve_dns: bool = True,
) -> ValidatedTarget:
    """Validate, normalize, resolve DNS, and enforce SSRF protections on a URL.

    Args:
        raw_url: Target URL string supplied by the user or a redirect Location header.
        allow_private: When False (the secure default), blocks private, loopback,
            link-local, multicast, reserved, and internal addresses.
        resolve_dns: Perform DNS resolution and IP validation when True.

    Raises:
        URLValidationError: On malformed URLs, unsupported schemes, or DNS failure.
        UnsafeTargetError: When the host or any resolved IP is restricted.
    """
    (
        normalized_url,
        scheme,
        hostname,
        port,
        path_and_query,
        was_scheme_defaulted,
    ) = normalize_url(raw_url)

    if not allow_private:
        blocked_reason = _is_blocked_hostname(hostname)
        if blocked_reason:
            logger.warning("SSRF guard rejected URL '%s': %s", normalized_url, blocked_reason)
            raise UnsafeTargetError(
                f"Target rejected by SSRF protection: {blocked_reason}."
            )

    resolved_ips: list[str] = []
    if resolve_dns:
        resolved_ips = resolve_hostname(hostname, port)
        logger.debug("Resolved %s:%d -> %s", hostname, port, ", ".join(resolved_ips))

        if not allow_private:
            for ip_str in resolved_ips:
                restricted, reason = is_restricted_ip(ip_str)
                if restricted:
                    logger.warning(
                        "SSRF guard blocked '%s' resolving to restricted IP %s (%s)",
                        normalized_url,
                        ip_str,
                        reason,
                    )
                    raise UnsafeTargetError(
                        f"Target '{hostname}' rejected by SSRF protection: resolves to {reason}.",
                        blocked_ip=ip_str,
                    )

    return ValidatedTarget(
        original_url=raw_url,
        normalized_url=normalized_url,
        scheme=scheme,
        hostname=hostname,
        port=port,
        path_and_query=path_and_query,
        resolved_ips=tuple(resolved_ips),
        was_scheme_defaulted=was_scheme_defaulted,
    )
