"""Tests for redirect chain inspection, loop detection, and SSRF hop blocking."""

from __future__ import annotations

from unittest.mock import patch

from modules.http_analyzer import HTTPResponseData
from modules.models import Severity
from modules.redirect_analyzer import follow_redirects
from modules.url_validator import ValidatedTarget


def _target(url: str, scheme: str = "http", host: str = "example.com", port: int = 80) -> ValidatedTarget:
    return ValidatedTarget(
        original_url=url,
        normalized_url=url,
        scheme=scheme,
        hostname=host,
        port=port,
        path_and_query="/",
        resolved_ips=("93.184.216.34",),
    )


def _mock_validate(url: str, *, allow_private: bool = False, resolve_dns: bool = True):
    from modules.url_validator import validate_url

    if "127.0.0.1" in url or "169.254.169.254" in url or "internal.local" in url:
        with patch("modules.url_validator.resolve_hostname", return_value=["169.254.169.254"]):
            return validate_url(url, allow_private=allow_private, resolve_dns=resolve_dns)
    if url.startswith("file://") or url.startswith("javascript:"):
        return validate_url(url, allow_private=allow_private, resolve_dns=resolve_dns)
    with patch("modules.url_validator.resolve_hostname", return_value=["93.184.216.34"]):
        return validate_url(url, allow_private=allow_private, resolve_dns=resolve_dns)


def test_http_to_https_permanent_redirect() -> None:
    responses = {
        "http://example.com/": HTTPResponseData(
            url="http://example.com/",
            status_code=301,
            reason="Moved Permanently",
            headers={"Location": "https://example.com/"},
        ),
        "https://example.com/": HTTPResponseData(
            url="https://example.com/",
            status_code=200,
            reason="OK",
            headers={},
        ),
    }
    with patch("modules.redirect_analyzer.validate_url", side_effect=_mock_validate):
        result, final_resp = follow_redirects(
            _target("http://example.com/"),
            fetcher=lambda u: responses[u],
        )
    assert result.final_url == "https://example.com/"
    assert result.redirect_count == 1
    assert result.http_to_https_enforced is True
    assert result.findings == []
    assert final_resp is not None and final_resp.status_code == 200


def test_temporary_http_to_https_redirect_flagged_low() -> None:
    responses = {
        "http://example.com/": HTTPResponseData(
            url="http://example.com/",
            status_code=302,
            reason="Found",
            headers={"Location": "https://example.com/"},
        ),
        "https://example.com/": HTTPResponseData(
            url="https://example.com/",
            status_code=200,
            reason="OK",
            headers={},
        ),
    }
    with patch("modules.redirect_analyzer.validate_url", side_effect=_mock_validate):
        result, _ = follow_redirects(
            _target("http://example.com/"),
            fetcher=lambda u: responses[u],
        )
    assert result.http_to_https_enforced is True
    assert any(f.finding_id == "RED-007" and f.severity == Severity.LOW for f in result.findings)


def test_redirect_loop_detected() -> None:
    responses = {
        "https://example.com/": HTTPResponseData(
            url="https://example.com/",
            status_code=302,
            reason="Found",
            headers={"Location": "https://example.com/a"},
        ),
        "https://example.com/a": HTTPResponseData(
            url="https://example.com/a",
            status_code=302,
            reason="Found",
            headers={"Location": "https://example.com/"},
        ),
    }
    with patch("modules.redirect_analyzer.validate_url", side_effect=_mock_validate):
        result, _ = follow_redirects(
            _target("https://example.com/", scheme="https", port=443),
            check_http_upgrade=False,
            fetcher=lambda u: responses[u],
        )
    assert result.loop_detected is True
    assert any(f.finding_id == "RED-004" for f in result.findings)


def test_redirect_to_private_or_metadata_ip_is_blocked() -> None:
    called_urls: list[str] = []

    def fake_fetch(url: str) -> HTTPResponseData:
        called_urls.append(url)
        return HTTPResponseData(
            url=url,
            status_code=302,
            reason="Found",
            headers={"Location": "http://169.254.169.254/latest/meta-data/"},
        )

    with patch("modules.redirect_analyzer.validate_url", side_effect=_mock_validate):
        result, final_resp = follow_redirects(
            _target("https://example.com/", scheme="https", port=443),
            check_http_upgrade=False,
            fetcher=fake_fetch,
        )
    assert result.blocked_redirect is True
    assert final_resp is None
    # Crucial: the restricted target was NEVER fetched.
    assert called_urls == ["https://example.com/"]
    assert any(f.finding_id == "RED-001" and f.severity == Severity.HIGH for f in result.findings)


def test_redirect_to_unsupported_scheme_blocked() -> None:
    with patch("modules.redirect_analyzer.validate_url", side_effect=_mock_validate):
        result, final_resp = follow_redirects(
            _target("https://example.com/", scheme="https", port=443),
            check_http_upgrade=False,
            fetcher=lambda u: HTTPResponseData(
                url=u,
                status_code=302,
                reason="Found",
                headers={"Location": "file:///etc/passwd"},
            ),
        )
    assert result.blocked_redirect is True
    assert final_resp is None
    assert any(f.finding_id == "RED-002" and f.severity == Severity.HIGH for f in result.findings)


def test_https_to_http_downgrade_detected() -> None:
    responses = {
        "https://example.com/": HTTPResponseData(
            url="https://example.com/",
            status_code=301,
            reason="Moved Permanently",
            headers={"Location": "http://example.com/plain"},
        ),
        "http://example.com/plain": HTTPResponseData(
            url="http://example.com/plain",
            status_code=200,
            reason="OK",
            headers={},
        ),
    }
    with patch("modules.redirect_analyzer.validate_url", side_effect=_mock_validate):
        result, _ = follow_redirects(
            _target("https://example.com/", scheme="https", port=443),
            check_http_upgrade=False,
            fetcher=lambda u: responses[u],
        )
    assert result.downgrade_detected is True
    assert any(f.finding_id == "RED-005" and f.severity == Severity.HIGH for f in result.findings)
