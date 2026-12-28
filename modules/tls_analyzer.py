"""TLS certificate and negotiated protocol analysis using stdlib ssl & socket."""

from __future__ import annotations

import logging
import socket
import ssl
from datetime import datetime, timezone
from typing import Any

from modules.http_analyzer import DEFAULT_TIMEOUT
from modules.models import Finding, Severity, TLSResult

logger = logging.getLogger(__name__)

# CA/Browser Forum maximum certificate lifetime (398 days).
MAX_RECOMMENDED_VALIDITY_DAYS = 398
EXPIRY_HIGH_THRESHOLD_DAYS = 14
EXPIRY_MEDIUM_THRESHOLD_DAYS = 30

_CERT_DATE_FMT = "%b %d %H:%M:%S %Y %Z"


def _flatten_rdn(rdn: Any) -> dict[str, str]:
    """Convert an ssl X.509 subject/issuer tuple-of-tuples into a flat dict."""
    fields: dict[str, str] = {}
    if not rdn:
        return fields
    for rdn_item in rdn:
        for pair in rdn_item:
            if len(pair) == 2:
                key, value = str(pair[0]), str(pair[1])
                fields[key] = value
    return fields


def _parse_cert_datetime(date_str: str | None) -> datetime | None:
    """Parse OpenSSL certificate timestamp strings into UTC datetime."""
    if not date_str:
        return None
    try:
        dt = datetime.strptime(date_str, _CERT_DATE_FMT)
        return dt.replace(tzinfo=timezone.utc)
    except ValueError:
        try:
            # Handle ISO fallback for synthetic test certificates.
            dt = datetime.fromisoformat(date_str.replace("Z", "+00:00"))
            return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            return None


def _extract_san(cert: dict[str, Any]) -> tuple[list[str], list[str]]:
    """Extract DNS and IP Subject Alternative Names from a peer certificate."""
    dns_names: list[str] = []
    ip_names: list[str] = []
    for entry_type, value in cert.get("subjectAltName", ()):
        if entry_type == "DNS":
            dns_names.append(str(value))
        elif entry_type == "IP Address":
            ip_names.append(str(value))
    return dns_names, ip_names


def evaluate_tls_certificate(
    cert: dict[str, Any],
    *,
    hostname: str,
    port: int,
    protocol_version: str | None,
    negotiated_cipher: str | None = None,
    resolved_ip: str | None = None,
    now: datetime | None = None,
) -> TLSResult:
    """Evaluate a verified peer certificate dictionary and negotiated TLS version.

    Separated from socket I/O so expiration, validity period, SAN extraction, and
    legacy protocol checks are directly unit-testable.
    """
    current_time = now or datetime.now(timezone.utc)
    subject = _flatten_rdn(cert.get("subject"))
    issuer = _flatten_rdn(cert.get("issuer"))
    san_dns, san_ip = _extract_san(cert)
    serial = str(cert["serialNumber"]) if cert.get("serialNumber") else None

    not_before_dt = _parse_cert_datetime(cert.get("notBefore"))
    not_after_dt = _parse_cert_datetime(cert.get("notAfter"))

    validity_period_days: int | None = None
    if not_before_dt and not_after_dt:
        validity_period_days = (not_after_dt - not_before_dt).days

    days_remaining: int | None = None
    if not_after_dt:
        days_remaining = int((not_after_dt - current_time).total_seconds() // 86400)

    result = TLSResult(
        applicable=True,
        hostname=hostname,
        port=port,
        resolved_ip=resolved_ip,
        connected=True,
        certificate_valid=True,
        hostname_verified=True,
        protocol_version=protocol_version,
        negotiated_cipher=negotiated_cipher,
        subject=subject,
        issuer=issuer,
        serial_number=serial,
        not_before=not_before_dt.isoformat() if not_before_dt else cert.get("notBefore"),
        not_after=not_after_dt.isoformat() if not_after_dt else cert.get("notAfter"),
        validity_period_days=validity_period_days,
        days_remaining=days_remaining,
        san_dns=san_dns,
        san_ip=ip_names_clean(san_ip),
    )

    # Check notBefore (not yet valid).
    if not_before_dt and current_time < not_before_dt:
        result.certificate_valid = False
        result.findings.append(
            Finding(
                finding_id="TLS-002",
                title="TLS Certificate Is Not Yet Valid",
                severity=Severity.CRITICAL,
                component="TLS Certificate",
                observed=f"notBefore={result.not_before}",
                implication=(
                    "Clients reject certificates whose validity window has not started, "
                    "causing trust failures and service outages."
                ),
                remediation="Install a certificate valid for the current UTC date and verify system clocks.",
                category="TLS & HTTPS Enforcement",
                dedup_key="tls_cert_validity",
            )
        )

    # Check expiration / remaining days.
    if days_remaining is not None:
        if days_remaining < 0:
            result.certificate_valid = False
            result.findings.append(
                Finding(
                    finding_id="TLS-003",
                    title="TLS Certificate Has Expired",
                    severity=Severity.CRITICAL,
                    component="TLS Certificate",
                    observed=f"Expired {abs(days_remaining)} day(s) ago (notAfter={result.not_after})",
                    implication=(
                        "Expired certificates trigger full-page browser warnings, break "
                        "API clients, and condition users to click through TLS errors."
                    ),
                    remediation="Renew and deploy a valid TLS certificate immediately; automate renewals.",
                    category="TLS & HTTPS Enforcement",
                    dedup_key="tls_cert_validity",
                )
            )
        elif days_remaining <= EXPIRY_HIGH_THRESHOLD_DAYS:
            result.findings.append(
                Finding(
                    finding_id="TLS-004",
                    title="TLS Certificate Expiring Imminently",
                    severity=Severity.HIGH,
                    component="TLS Certificate",
                    observed=f"{days_remaining} day(s) remaining (notAfter={result.not_after})",
                    implication=(
                        "The certificate is about to expire, risking imminent trust "
                        "warnings and downtime."
                    ),
                    remediation="Renew the certificate urgently and verify automated renewal jobs.",
                    category="TLS & HTTPS Enforcement",
                    dedup_key="tls_cert_expiry_soon",
                )
            )
        elif days_remaining <= EXPIRY_MEDIUM_THRESHOLD_DAYS:
            result.findings.append(
                Finding(
                    finding_id="TLS-005",
                    title="TLS Certificate Expiring Soon",
                    severity=Severity.MEDIUM,
                    component="TLS Certificate",
                    observed=f"{days_remaining} day(s) remaining (notAfter={result.not_after})",
                    implication=(
                        "The certificate expires within 30 days. Renewal failures can "
                        "quickly cause outages."
                    ),
                    remediation="Renew the TLS certificate and ensure monitoring alerts are active.",
                    category="TLS & HTTPS Enforcement",
                    dedup_key="tls_cert_expiry_soon",
                )
            )

    # Check total validity period against CA/B Forum baseline (398 days).
    if validity_period_days is not None and validity_period_days > MAX_RECOMMENDED_VALIDITY_DAYS:
        result.findings.append(
            Finding(
                finding_id="TLS-006",
                title="TLS Certificate Validity Period Exceeds 398 Days",
                severity=Severity.LOW,
                component="TLS Certificate",
                observed=f"Validity period: {validity_period_days} days",
                implication=(
                    "Modern browsers reject publicly trusted certificates with lifetimes "
                    "greater than 398 days, and long lifetimes increase key-compromise exposure."
                ),
                remediation=(
                    "Issue shorter-lived certificates (90 days recommended) using "
                    "automated renewal such as ACME."
                ),
                category="TLS & HTTPS Enforcement",
                dedup_key="tls_validity_period",
            )
        )

    # Check Subject Alternative Names presence.
    if not san_dns and not san_ip:
        result.findings.append(
            Finding(
                finding_id="TLS-007",
                title="TLS Certificate Missing Subject Alternative Names (SAN)",
                severity=Severity.MEDIUM,
                component="TLS Certificate",
                observed="No DNS or IP entries in subjectAltName",
                implication=(
                    "Modern browsers ignore the legacy Common Name (CN) field and require "
                    "SAN entries for hostname verification."
                ),
                remediation="Reissue the certificate with appropriate SAN DNS/IP entries.",
                category="TLS & HTTPS Enforcement",
                dedup_key="tls_san",
            )
        )

    # Check negotiated TLS protocol version.
    if protocol_version:
        if protocol_version in {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}:
            result.findings.append(
                Finding(
                    finding_id="TLS-008",
                    title=f"Deprecated TLS/SSL Protocol Negotiated ({protocol_version})",
                    severity=Severity.HIGH,
                    component="TLS Protocol",
                    observed=protocol_version,
                    implication=(
                        f"{protocol_version} is deprecated (RFC 8996) and vulnerable to "
                        "known protocol attacks."
                    ),
                    remediation="Disable SSLv3, TLS 1.0, and TLS 1.1; require TLS 1.2 and TLS 1.3.",
                    category="TLS & HTTPS Enforcement",
                    dedup_key="tls_protocol_version",
                )
            )
        elif protocol_version == "TLSv1.2":
            result.findings.append(
                Finding(
                    finding_id="TLS-009",
                    title="TLS 1.2 Negotiated (TLS 1.3 Recommended)",
                    severity=Severity.INFORMATIONAL,
                    component="TLS Protocol",
                    observed="TLSv1.2",
                    implication=(
                        "TLS 1.2 is still widely trusted and acceptable when configured "
                        "properly, though TLS 1.3 offers stronger cryptographic defaults "
                        "and faster handshakes."
                    ),
                    remediation="Enable TLS 1.3 alongside TLS 1.2 where supported.",
                    category="TLS & HTTPS Enforcement",
                )
            )

    return result


def ip_names_clean(ips: list[str]) -> list[str]:
    return list(ips)


def _create_verified_ssl_context() -> ssl.SSLContext:
    """Create a strict TLS client context; certificate verification is NEVER disabled."""
    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def _classify_ssl_verification_error(exc: ssl.SSLCertVerificationError) -> tuple[str, Severity, str]:
    """Map OpenSSL verification failure messages to consistent titles & severities."""
    msg = (getattr(exc, "verify_message", None) or str(exc)).lower()
    if "expired" in msg:
        return "TLS Certificate Verification Failed (Expired)", Severity.CRITICAL, "certificate_expired"
    if "self-signed" in msg or "self signed" in msg:
        return "TLS Certificate Verification Failed (Self-Signed)", Severity.HIGH, "self_signed"
    if "hostname mismatch" in msg or "doesn't match" in msg or "ip address mismatch" in msg:
        return "TLS Hostname Verification Failed", Severity.CRITICAL, "hostname_mismatch"
    if "unable to get local issuer" in msg or "unknown ca" in msg:
        return "TLS Certificate Verification Failed (Untrusted Issuer)", Severity.HIGH, "untrusted_issuer"
    return "TLS Certificate Verification Failed", Severity.CRITICAL, "verification_failed"


def analyze_tls(
    hostname: str,
    port: int,
    *,
    resolved_ip: str | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> TLSResult:
    """Inspect a server's TLS certificate and negotiated protocol version.

    Connects to ``resolved_ip`` (when provided) to prevent DNS rebinding between
    validation and handshake, while preserving ``server_hostname=hostname`` for
    SNI and strict hostname verification.
    """
    connect_host = resolved_ip or hostname
    context = _create_verified_ssl_context()
    logger.debug("Performing verified TLS handshake with %s:%d (SNI=%s)", connect_host, port, hostname)

    try:
        with socket.create_connection((connect_host, port), timeout=timeout) as raw_sock:
            with context.wrap_socket(raw_sock, server_hostname=hostname) as tls_sock:
                cert = tls_sock.getpeercert()
                protocol_version = tls_sock.version()
                cipher_info = tls_sock.cipher()
                negotiated_cipher = cipher_info[0] if cipher_info else None

                if not cert:
                    return TLSResult(
                        applicable=True,
                        hostname=hostname,
                        port=port,
                        resolved_ip=resolved_ip,
                        connected=True,
                        certificate_valid=False,
                        hostname_verified=False,
                        protocol_version=protocol_version,
                        negotiated_cipher=negotiated_cipher,
                        error="Peer did not provide certificate details.",
                        findings=[
                            Finding(
                                finding_id="TLS-001",
                                title="TLS Certificate Details Unavailable",
                                severity=Severity.HIGH,
                                component="TLS Certificate",
                                observed="No certificate dictionary returned after handshake",
                                implication="Certificate metadata could not be verified.",
                                remediation="Inspect the server TLS certificate chain.",
                                category="TLS & HTTPS Enforcement",
                                dedup_key="tls_cert_validity",
                            )
                        ],
                    )

                return evaluate_tls_certificate(
                    cert,
                    hostname=hostname,
                    port=port,
                    protocol_version=protocol_version,
                    negotiated_cipher=negotiated_cipher,
                    resolved_ip=resolved_ip,
                )

    except ssl.SSLCertVerificationError as exc:
        title, severity, code = _classify_ssl_verification_error(exc)
        detail = getattr(exc, "verify_message", None) or str(exc)
        logger.warning("TLS verification failed for %s:%d: %s", hostname, port, detail)
        return TLSResult(
            applicable=True,
            hostname=hostname,
            port=port,
            resolved_ip=resolved_ip,
            connected=True,
            certificate_valid=False,
            hostname_verified=(code != "hostname_mismatch"),
            error=detail,
            verification_error_code=code,
            findings=[
                Finding(
                    finding_id="TLS-010",
                    title=title,
                    severity=severity,
                    component="TLS Certificate",
                    observed=detail,
                    implication=(
                        "Strict TLS verification failed. Clients will reject this "
                        "connection or display severe security warnings, and connections "
                        "cannot be authenticated against man-in-the-middle attackers."
                    ),
                    remediation=(
                        "Install a valid, unexpired certificate signed by a publicly "
                        "trusted CA with SAN entries matching the target hostname, and "
                        "serve the full intermediate certificate chain."
                    ),
                    category="TLS & HTTPS Enforcement",
                    dedup_key="tls_cert_validity",
                )
            ],
        )

    except ssl.SSLError as exc:
        error_text = str(exc)
        logger.warning("TLS handshake/protocol error for %s:%d: %s", hostname, port, error_text)
        return TLSResult(
            applicable=True,
            hostname=hostname,
            port=port,
            resolved_ip=resolved_ip,
            connected=False,
            certificate_valid=False,
            hostname_verified=None,
            error=error_text,
            verification_error_code="ssl_error",
            findings=[
                Finding(
                    finding_id="TLS-011",
                    title="TLS Handshake Failed Under Secure Defaults (TLS 1.2+)",
                    severity=Severity.HIGH,
                    component="TLS Protocol",
                    observed=error_text,
                    implication=(
                        "The server could not complete a TLS 1.2+ handshake using strict "
                        "defaults. It may only support deprecated protocols (TLS 1.0/1.1) "
                        "or have a misconfigured TLS stack."
                    ),
                    remediation=(
                        "Enable TLS 1.2 and TLS 1.3 with standard trusted certificates "
                        "and disable legacy SSL/TLS protocol versions."
                    ),
                    category="TLS & HTTPS Enforcement",
                    dedup_key="tls_protocol_version",
                )
            ],
        )

    except (OSError, TimeoutError) as exc:
        logger.warning("TCP connection failed during TLS check for %s:%d: %s", hostname, port, exc)
        return TLSResult(
            applicable=True,
            hostname=hostname,
            port=port,
            resolved_ip=resolved_ip,
            connected=False,
            certificate_valid=None,
            hostname_verified=None,
            error=str(exc),
            findings=[
                Finding(
                    finding_id="TLS-012",
                    title="Unable to Establish TLS Connection",
                    severity=Severity.HIGH,
                    component="TLS Connection",
                    observed=f"{hostname}:{port} — {exc}",
                    implication=(
                        "The auditor could not open a TLS socket to inspect the certificate "
                        "and protocol configuration."
                    ),
                    remediation="Verify the HTTPS listener is reachable on the target port.",
                    category="TLS & HTTPS Enforcement",
                    dedup_key="tls_connection",
                )
            ],
        )
