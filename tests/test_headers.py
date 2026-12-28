"""Tests for HTTP security header analysis and context-aware severities."""

from __future__ import annotations

from modules.headers import TRACKED_HEADERS, analyze_headers
from modules.models import CheckStatus, Severity


def _strong_headers() -> dict[str, str]:
    return {
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
        "Content-Security-Policy": (
            "default-src 'self'; script-src 'self'; object-src 'none'; "
            "base-uri 'self'; frame-ancestors 'none'"
        ),
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Resource-Policy": "same-origin",
        "Cross-Origin-Embedder-Policy": "require-corp",
    }


def _by_name(results):
    return {r.name: r for r in results}


def test_all_nine_headers_evaluated_and_pass_when_strong() -> None:
    results, findings = analyze_headers(
        _strong_headers(),
        is_https=True,
        content_type="text/html; charset=utf-8",
    )
    assert tuple(r.name for r in results) == TRACKED_HEADERS
    assert all(r.status == CheckStatus.PASS for r in results)
    assert [f for f in findings if f.severity != Severity.INFORMATIONAL] == []


def test_missing_headers_on_html_have_contextual_severities() -> None:
    results, findings = analyze_headers({}, is_https=True, content_type="text/html")
    mapped = _by_name(results)

    assert mapped["Strict-Transport-Security"].status == CheckStatus.MISSING
    assert mapped["Strict-Transport-Security"].severity == Severity.MEDIUM
    assert mapped["Content-Security-Policy"].severity == Severity.MEDIUM
    assert mapped["X-Frame-Options"].severity == Severity.MEDIUM
    assert mapped["X-Content-Type-Options"].severity == Severity.MEDIUM
    assert mapped["Referrer-Policy"].severity == Severity.LOW
    assert mapped["Permissions-Policy"].severity == Severity.LOW
    # Optional cross-origin isolation headers must not be over-escalated.
    assert mapped["Cross-Origin-Opener-Policy"].severity == Severity.INFORMATIONAL
    assert mapped["Cross-Origin-Resource-Policy"].severity == Severity.INFORMATIONAL
    assert mapped["Cross-Origin-Embedder-Policy"].severity == Severity.INFORMATIONAL
    assert all(f.severity != Severity.CRITICAL for f in findings)


def test_missing_headers_on_json_api_lower_html_specific_severities() -> None:
    results, _ = analyze_headers({}, is_https=True, content_type="application/json")
    mapped = _by_name(results)
    assert mapped["Content-Security-Policy"].severity == Severity.INFORMATIONAL
    assert mapped["X-Frame-Options"].severity == Severity.INFORMATIONAL
    assert mapped["Permissions-Policy"].severity == Severity.INFORMATIONAL
    assert mapped["X-Content-Type-Options"].severity == Severity.LOW


def test_csp_frame_ancestors_mitigates_missing_x_frame_options() -> None:
    headers = {
        "Content-Security-Policy": "default-src 'self'; object-src 'none'; frame-ancestors 'none'",
    }
    results, _ = analyze_headers(headers, is_https=True, content_type="text/html")
    mapped = _by_name(results)
    assert mapped["X-Frame-Options"].status == CheckStatus.INFO
    assert mapped["X-Frame-Options"].severity == Severity.INFORMATIONAL


def test_weak_csp_configurations_flagged() -> None:
    headers = {
        "Content-Security-Policy": "default-src *; script-src 'unsafe-inline' 'unsafe-eval' data:",
    }
    results, findings = analyze_headers(headers, is_https=True, content_type="text/html")
    mapped = _by_name(results)
    assert mapped["Content-Security-Policy"].status == CheckStatus.WEAK
    ids = {f.finding_id for f in findings}
    assert "HDR-CSP-003" in ids  # default-src *
    assert "HDR-CSP-006" in ids  # unsafe-inline without nonce/hash
    assert "HDR-CSP-007" in ids  # unsafe-eval
    assert "HDR-CSP-008" in ids  # data:


def test_csp_unsafe_inline_with_nonce_is_informational() -> None:
    headers = {
        "Content-Security-Policy": (
            "default-src 'self'; script-src 'nonce-abc123' 'unsafe-inline'; "
            "object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
        ),
    }
    results, findings = analyze_headers(headers, is_https=True, content_type="text/html")
    mapped = _by_name(results)
    assert mapped["Content-Security-Policy"].status == CheckStatus.PASS
    assert any(
        f.finding_id == "HDR-CSP-005" and f.severity == Severity.INFORMATIONAL
        for f in findings
    )


def test_hsts_weak_cases_and_http_context() -> None:
    res_http, _ = analyze_headers({}, is_https=False, content_type="text/html")
    assert _by_name(res_http)["Strict-Transport-Security"].status == CheckStatus.NOT_APPLICABLE

    res_http_sent, _ = analyze_headers(
        {"Strict-Transport-Security": "max-age=31536000"},
        is_https=False,
    )
    assert _by_name(res_http_sent)["Strict-Transport-Security"].severity == Severity.INFORMATIONAL

    res_zero, _ = analyze_headers(
        {"Strict-Transport-Security": "max-age=0"},
        is_https=True,
    )
    assert _by_name(res_zero)["Strict-Transport-Security"].status == CheckStatus.WEAK
    assert _by_name(res_zero)["Strict-Transport-Security"].severity == Severity.MEDIUM

    res_short, _ = analyze_headers(
        {"Strict-Transport-Security": "max-age=3600; preload"},
        is_https=True,
    )
    ids = {f.finding_id for f in _by_name(res_short)["Strict-Transport-Security"].findings}
    assert "HDR-HSTS-006" in ids
    assert "HDR-HSTS-009" in ids


def test_weak_headers_referrer_permissions_xfo_xcto_coep_coop_corp() -> None:
    headers = {
        "X-Frame-Options": "ALLOW-FROM https://evil.example",
        "X-Content-Type-Options": "sniff",
        "Referrer-Policy": "no-referrer, unsafe-url",  # last valid token wins
        "Permissions-Policy": "camera=*, microphone=()",
        "Cross-Origin-Opener-Policy": "invalid-coop",
        "Cross-Origin-Resource-Policy": "invalid-corp",
        "Cross-Origin-Embedder-Policy": "invalid-coep",
        "Content-Security-Policy-Report-Only": "default-src 'self'",
        "Feature-Policy": "geolocation 'none'",
    }
    results, findings = analyze_headers(headers, is_https=True, content_type="text/html")
    mapped = _by_name(results)
    assert mapped["X-Frame-Options"].status == CheckStatus.WEAK
    assert mapped["X-Content-Type-Options"].status == CheckStatus.WEAK
    assert mapped["Referrer-Policy"].status == CheckStatus.WEAK
    assert mapped["Referrer-Policy"].severity == Severity.MEDIUM
    assert mapped["Permissions-Policy"].status == CheckStatus.WEAK
    assert mapped["Cross-Origin-Opener-Policy"].status == CheckStatus.WEAK
    assert mapped["Cross-Origin-Resource-Policy"].status == CheckStatus.WEAK
    assert mapped["Cross-Origin-Embedder-Policy"].status == CheckStatus.WEAK
    ids = {f.finding_id for f in findings}
    assert "HDR-CSP-RO" in ids
    assert "HDR-PERM-002" in ids
