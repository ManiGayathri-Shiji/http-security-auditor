"""Tests for TLS certificate evaluation and verification error handling."""

from __future__ import annotations

import ssl
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

from modules.models import Severity
from modules.tls_analyzer import analyze_tls, evaluate_tls_certificate


def _make_cert(
    not_before: datetime,
    not_after: datetime,
    *,
    san_dns: tuple[str, ...] = ("example.com", "www.example.com"),
    cn: str = "example.com",
) -> dict:
    fmt = "%b %d %H:%M:%S %Y GMT"
    return {
        "subject": ((("commonName", cn),), (("organizationName", "Example Corp"),)),
        "issuer": ((("commonName", "Trusted CA"),), (("organizationName", "Example CA"),)),
        "serialNumber": "0A1B2C3D",
        "notBefore": not_before.strftime(fmt),
        "notAfter": not_after.strftime(fmt),
        "subjectAltName": tuple(("DNS", d) for d in san_dns),
    }


def test_valid_tls13_certificate_has_no_findings() -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
    cert = _make_cert(now - timedelta(days=10), now + timedelta(days=80))
    result = evaluate_tls_certificate(
        cert,
        hostname="example.com",
        port=443,
        protocol_version="TLSv1.3",
        resolved_ip="93.184.216.34",
        now=now,
    )
    assert result.certificate_valid is True
    assert result.hostname_verified is True
    assert result.protocol_version == "TLSv1.3"
    assert result.days_remaining == 80
    assert result.validity_period_days == 90
    assert result.san_dns == ["example.com", "www.example.com"]
    assert result.findings == []


def test_expired_certificate_is_critical() -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
    cert = _make_cert(now - timedelta(days=100), now - timedelta(days=5))
    result = evaluate_tls_certificate(
        cert,
        hostname="example.com",
        port=443,
        protocol_version="TLSv1.3",
        now=now,
    )
    assert result.certificate_valid is False
    assert result.days_remaining == -5
    assert any(f.finding_id == "TLS-003" and f.severity == Severity.CRITICAL for f in result.findings)


def test_expiring_soon_and_long_validity_and_missing_san() -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
    cert = _make_cert(now - timedelta(days=450), now + timedelta(days=10), san_dns=())
    result = evaluate_tls_certificate(
        cert,
        hostname="example.com",
        port=443,
        protocol_version="TLSv1.2",
        now=now,
    )
    ids = {f.finding_id for f in result.findings}
    assert "TLS-004" in ids  # Expiring within 14 days (High)
    assert "TLS-006" in ids  # > 398 days validity (Low)
    assert "TLS-007" in ids  # Missing SAN (Medium)
    assert "TLS-009" in ids  # TLS 1.2 Informational


def test_deprecated_tls_protocol_flagged() -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
    cert = _make_cert(now - timedelta(days=5), now + timedelta(days=60))
    result = evaluate_tls_certificate(
        cert,
        hostname="legacy.example.com",
        port=443,
        protocol_version="TLSv1.1",
        now=now,
    )
    assert any(f.finding_id == "TLS-008" and f.severity == Severity.HIGH for f in result.findings)


def test_ssl_verification_failure_never_disabled_and_classified() -> None:
    err = ssl.SSLCertVerificationError(1, "self-signed certificate")
    err.verify_message = "self-signed certificate"
    with patch("modules.tls_analyzer.socket.create_connection") as mock_conn:
        mock_sock = MagicMock()
        mock_conn.return_value.__enter__.return_value = mock_sock
        with patch("modules.tls_analyzer._create_verified_ssl_context") as mock_ctx_fn:
            mock_ctx = MagicMock()
            mock_ctx.wrap_socket.side_effect = err
            mock_ctx_fn.return_value = mock_ctx
            result = analyze_tls("selfsigned.example.com", 443, resolved_ip="93.184.216.34")

    assert result.certificate_valid is False
    assert result.verification_error_code == "self_signed"
    assert any(f.finding_id == "TLS-010" and f.severity == Severity.HIGH for f in result.findings)


def test_hostname_mismatch_classified_critical() -> None:
    err = ssl.SSLCertVerificationError(1, "Hostname mismatch, certificate is not valid for 'a.example'")
    err.verify_message = "Hostname mismatch"
    with patch("modules.tls_analyzer.socket.create_connection") as mock_conn:
        mock_conn.return_value.__enter__.return_value = MagicMock()
        with patch("modules.tls_analyzer._create_verified_ssl_context") as mock_ctx_fn:
            mock_ctx = MagicMock()
            mock_ctx.wrap_socket.side_effect = err
            mock_ctx_fn.return_value = mock_ctx
            result = analyze_tls("a.example", 443, resolved_ip="93.184.216.34")

    assert result.certificate_valid is False
    assert result.hostname_verified is False
    assert result.verification_error_code == "hostname_mismatch"
    assert result.findings[0].severity == Severity.CRITICAL


def test_connection_failure_handled_gracefully() -> None:
    with patch("modules.tls_analyzer.socket.create_connection", side_effect=TimeoutError("timed out")):
        result = analyze_tls("timeout.example.com", 443, resolved_ip="93.184.216.34", timeout=1.0)
    assert result.connected is False
    assert result.certificate_valid is None
    assert any(f.finding_id == "TLS-012" for f in result.findings)
