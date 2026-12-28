"""Tests for JSON, HTML, and terminal report generation and XSS safety."""

from __future__ import annotations

import json
from pathlib import Path

from modules.cookies import analyze_cookies
from modules.headers import analyze_headers
from modules.models import AuditReport, RedirectHop, RedirectResult, TLSResult
from modules.report_generator import (
    render_html_report,
    render_json_report,
    render_terminal_report,
    write_html_report,
    write_json_report,
)
from modules.scoring import calculate_score


def _sample_report(xss_header_value: str | None = None) -> AuditReport:
    raw_headers = {
        "Content-Security-Policy": xss_header_value or "default-src 'self'",
        "X-Content-Type-Options": "nosniff",
    }
    header_results, h_findings = analyze_headers(
        raw_headers, is_https=True, content_type="text/html"
    )
    cookie_results, c_findings = analyze_cookies(
        ["sessionid=ULTRA_SECRET_VALUE_XYZ; HttpOnly; SameSite=Lax"],
        is_https=True,
        target_host="example.com",
    )
    findings = h_findings + c_findings
    score = calculate_score(findings)
    return AuditReport(
        tool_name="HTTP Security Header & TLS Configuration Auditor",
        tool_version="1.0.0",
        schema_version="1.0",
        target_input="https://example.com",
        normalized_url="https://example.com/",
        final_url="https://example.com/",
        scan_timestamp="2026-12-28T02:00:00+00:00",
        duration_seconds=0.42,
        https_enabled=True,
        http_status_code=200,
        http_reason="OK",
        content_type="text/html; charset=utf-8",
        server_header="nginx",
        resolved_ips=["93.184.216.34"],
        allow_private_enabled=False,
        warnings=[],
        redirect_result=RedirectResult(
            initial_url="https://example.com/",
            final_url="https://example.com/",
            hops=[RedirectHop(step=1, url="https://example.com/", status_code=200)],
            http_to_https_checked=True,
            http_to_https_enforced=True,
            http_to_https_status="Enforced via permanent redirect (301)",
        ),
        header_results=header_results,
        cookie_results=cookie_results,
        tls_result=TLSResult(
            applicable=True,
            hostname="example.com",
            port=443,
            resolved_ip="93.184.216.34",
            connected=True,
            certificate_valid=True,
            hostname_verified=True,
            protocol_version="TLSv1.3",
            subject={"commonName": "example.com"},
            issuer={"commonName": "Example CA"},
            not_before="2026-01-01T00:00:00+00:00",
            not_after="2027-01-01T00:00:00+00:00",
            validity_period_days=365,
            days_remaining=120,
            san_dns=["example.com"],
        ),
        findings=findings,
        score_result=score,
    )


def test_json_report_schema_and_redaction(tmp_path: Path) -> None:
    report = _sample_report()
    out = write_json_report(report, tmp_path / "scan_report.json")
    assert out.exists()
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["schema_version"] == "1.0"
    assert data["score"]["score"] == report.score_result.score
    assert "ULTRA_SECRET_VALUE_XYZ" not in json.dumps(data)
    assert data["cookies"][0]["value"] == "[REDACTED]"


def test_html_report_escapes_untrusted_values_and_redacts_cookies(tmp_path: Path) -> None:
    payload = "<script>alert('xss')</script>"
    report = _sample_report(xss_header_value=payload)
    out = write_html_report(report, tmp_path / "scan_report.html")
    content = out.read_text(encoding="utf-8")
    assert "<script>alert('xss')</script>" not in content
    assert "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;" in content
    assert "ULTRA_SECRET_VALUE_XYZ" not in content
    assert "[REDACTED]" in content
    assert "Executive Summary" in content


def test_terminal_report_strips_ansi_control_sequences() -> None:
    report = _sample_report(xss_header_value="ok\x1b[31mINJECTED\x1b[0m")
    rendered = render_terminal_report(report, no_color=True)
    assert "SECURITY SCORE" in rendered
    assert "\x1b[31m" not in rendered
    assert "ULTRA_SECRET_VALUE_XYZ" not in rendered
    assert "TLSv1.3" in rendered
