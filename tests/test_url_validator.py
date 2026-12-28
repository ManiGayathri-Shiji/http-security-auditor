"""Tests for URL validation, normalization, DNS resolution, and SSRF protection."""

from __future__ import annotations

import socket
from unittest.mock import patch

import pytest

from modules.url_validator import (
    UnsafeTargetError,
    URLValidationError,
    is_restricted_ip,
    validate_url,
)


class TestURLNormalization:
    """Validate syntax, scheme handling, and normalization."""

    def test_valid_https_url_normalizes_host_and_path(self) -> None:
        with patch("modules.url_validator.resolve_hostname", return_value=["93.184.216.34"]):
            target = validate_url("HTTPS://EXAMPLE.COM:443#section")
        assert target.normalized_url == "https://example.com/"
        assert target.scheme == "https"
        assert target.hostname == "example.com"
        assert target.port == 443
        assert target.was_scheme_defaulted is False

    def test_valid_http_url_with_custom_port_and_query(self) -> None:
        with patch("modules.url_validator.resolve_hostname", return_value=["93.184.216.34"]):
            target = validate_url("http://Example.com:8080/login?next=/home")
        assert target.normalized_url == "http://example.com:8080/login?next=/home"
        assert target.port == 8080

    def test_missing_scheme_defaults_to_https(self) -> None:
        with patch("modules.url_validator.resolve_hostname", return_value=["93.184.216.34"]):
            target = validate_url("example.com")
        assert target.normalized_url == "https://example.com/"
        assert target.was_scheme_defaulted is True

    @pytest.mark.parametrize(
        "bad_url",
        [
            "",
            "   ",
            "ftp://example.com/file",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "gopher://example.com/",
            "data:text/html,<h1>x</h1>",
            "https://user:pass@example.com/",
            "https://example.com:99999/",
            "https://example.com:0/",
            "https://bad host.com/",
            "https://example.com/\r\ninjected",
            "http:/missing-slash",
            "https://",
        ],
    )
    def test_invalid_or_unsupported_urls_rejected(self, bad_url: str) -> None:
        with pytest.raises(URLValidationError):
            validate_url(bad_url, resolve_dns=False)

    def test_dns_failure_raises_validation_error(self) -> None:
        with patch(
            "modules.url_validator.socket.getaddrinfo",
            side_effect=socket.gaierror("Name or service not known"),
        ):
            with pytest.raises(URLValidationError, match="DNS resolution failed"):
                validate_url("https://nonexistent.invalid/")


class TestSSRFProtection:
    """Ensure private, loopback, link-local, and metadata IPs are blocked."""

    @pytest.mark.parametrize(
        "ip_addr",
        [
            "127.0.0.1",
            "127.0.0.2",
            "10.0.0.1",
            "172.16.5.10",
            "192.168.1.1",
            "169.254.169.254",  # Cloud metadata
            "100.64.0.1",       # CGNAT
            "0.0.0.0",
            "224.0.0.1",        # Multicast
            "::1",
            "fe80::1",
            "fc00::1",
            "::ffff:127.0.0.1",  # IPv4-mapped IPv6 loopback
            "::ffff:169.254.169.254",
            "203.0.113.5",      # TEST-NET-3
        ],
    )
    def test_restricted_ips_detected(self, ip_addr: str) -> None:
        restricted, reason = is_restricted_ip(ip_addr)
        assert restricted is True
        assert reason is not None

    @pytest.mark.parametrize("ip_addr", ["93.184.216.34", "1.1.1.1", "8.8.8.8", "2606:2800:220:1:248:1893:25c8:1946"])
    def test_public_ips_allowed(self, ip_addr: str) -> None:
        restricted, reason = is_restricted_ip(ip_addr)
        assert restricted is False
        assert reason is None

    @pytest.mark.parametrize(
        "url",
        [
            "http://127.0.0.1/",
            "http://localhost/",
            "http://sub.localhost/",
            "http://169.254.169.254/latest/meta-data/",
            "http://metadata.google.internal/",
            "http://[::1]/",
        ],
    )
    def test_ssrf_targets_blocked_by_default(self, url: str) -> None:
        with pytest.raises(UnsafeTargetError):
            validate_url(url, allow_private=False)

    def test_mixed_public_and_private_dns_answer_is_blocked(self) -> None:
        with patch(
            "modules.url_validator.resolve_hostname",
            return_value=["93.184.216.34", "10.10.10.5"],
        ):
            with pytest.raises(UnsafeTargetError) as exc_info:
                validate_url("https://dual.example.com/")
        assert exc_info.value.blocked_ip == "10.10.10.5"

    def test_allow_private_permits_loopback_for_local_lab(self) -> None:
        target = validate_url("http://127.0.0.1:8080/", allow_private=True)
        assert target.normalized_url == "http://127.0.0.1:8080/"
        assert "127.0.0.1" in target.resolved_ips
