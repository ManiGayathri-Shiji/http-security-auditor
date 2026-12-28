"""Terminal, JSON, and self-contained HTML report generation."""

from __future__ import annotations

import html
import json
import re
import sys
from pathlib import Path
from typing import TextIO

from modules.models import (
    AuditReport,
    CheckStatus,
    Finding,
    SEVERITY_ORDER,
    Severity,
)

# Strip ASCII control chars & ANSI escape sequences from untrusted server values
# before rendering them in a terminal.
_CONTROL_AND_ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

_ANSI_RESET = "\033[0m"
_ANSI_BOLD = "\033[1m"
_ANSI_DIM = "\033[2m"
_ANSI_RED = "\033[91m"
_ANSI_YELLOW = "\033[93m"
_ANSI_GREEN = "\033[92m"
_ANSI_CYAN = "\033[96m"
_ANSI_MAGENTA = "\033[95m"
_ANSI_BLUE = "\033[94m"

_SEVERITY_COLOR: dict[Severity, str] = {
    Severity.CRITICAL: _ANSI_MAGENTA,
    Severity.HIGH: _ANSI_RED,
    Severity.MEDIUM: _ANSI_YELLOW,
    Severity.LOW: _ANSI_BLUE,
    Severity.INFORMATIONAL: _ANSI_CYAN,
}

_SEVERITY_HEX: dict[Severity, str] = {
    Severity.CRITICAL: "#9333ea",
    Severity.HIGH: "#dc2626",
    Severity.MEDIUM: "#d97706",
    Severity.LOW: "#2563eb",
    Severity.INFORMATIONAL: "#0284c7",
}

_STATUS_HEX: dict[CheckStatus, str] = {
    CheckStatus.PASS: "#15803d",
    CheckStatus.WEAK: "#b45309",
    CheckStatus.MISSING: "#b91c1c",
    CheckStatus.ERROR: "#991b1b",
    CheckStatus.NOT_APPLICABLE: "#475569",
    CheckStatus.INFO: "#0369a1",
}


def _safe_term(value: str | None, max_len: int = 120) -> str:
    """Sanitize untrusted header/certificate strings for safe terminal display."""
    if value is None:
        return "-"
    cleaned = _CONTROL_AND_ANSI_RE.sub("", str(value)).replace("\r", " ").replace("\n", " ")
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


def _esc(value: object) -> str:
    """HTML-escape any value safely."""
    if value is None:
        return ""
    return html.escape(str(value), quote=True)


def _score_color_hex(score: int) -> str:
    if score >= 90:
        return "#16a34a"
    if score >= 75:
        return "#65a30d"
    if score >= 60:
        return "#d97706"
    if score >= 40:
        return "#ea580c"
    return "#dc2626"


def _score_ansi_color(score: int) -> str:
    if score >= 75:
        return _ANSI_GREEN
    if score >= 60:
        return _ANSI_YELLOW
    return _ANSI_RED


def _supports_color(stream: TextIO, disable_color: bool) -> bool:
    if disable_color:
        return False
    return bool(getattr(stream, "isatty", lambda: False)())


def _style(text: str, code: str, use_color: bool) -> str:
    return f"{code}{text}{_ANSI_RESET}" if use_color else text


def render_terminal_report(
    report: AuditReport,
    *,
    stream: TextIO | None = None,
    no_color: bool = False,
) -> str:
    """Format an audit report for readable terminal output."""
    out_stream = stream or sys.stdout
    use_color = _supports_color(out_stream, no_color)
    sep = "=" * 78
    sub_sep = "-" * 78
    lines: list[str] = []

    lines.append(sep)
    lines.append(_style(f"  {report.tool_name} (v{report.tool_version})", _ANSI_BOLD, use_color))
    lines.append(sep)

    lines.append(f"  Target URL      : {_safe_term(report.normalized_url, 200)}")
    if report.final_url != report.normalized_url:
        lines.append(f"  Final URL       : {_safe_term(report.final_url, 200)}")
    lines.append(f"  Scan Timestamp  : {report.scan_timestamp}")
    lines.append(f"  Duration        : {report.duration_seconds:.2f}s")
    if report.resolved_ips:
        lines.append(f"  Resolved IP(s)  : {', '.join(report.resolved_ips)}")
    status_display = (
        f"{report.http_status_code} {_safe_term(report.http_reason or '', 40)}".strip()
        if report.http_status_code is not None
        else "N/A"
    )
    lines.append(f"  HTTP Status     : {status_display}")
    https_label = "Enabled (HTTPS)" if report.https_enabled else "Not Enabled (Plaintext HTTP)"
    lines.append(
        f"  HTTPS Status    : {_style(https_label, _ANSI_GREEN if report.https_enabled else _ANSI_RED, use_color)}"
    )
    if report.content_type:
        lines.append(f"  Content-Type    : {_safe_term(report.content_type, 80)}")
    if report.allow_private_enabled:
        lines.append(
            _style("  WARNING         : --allow-private enabled (local lab mode)", _ANSI_YELLOW, use_color)
        )
    if report.error:
        lines.append(_style(f"  Scan Error      : {_safe_term(report.error, 200)}", _ANSI_RED, use_color))

    # Security Score Summary
    score = report.score_result
    lines.append("")
    lines.append(sub_sep)
    score_str = f"{score.score}/{score.max_score} ({score.rating})"
    lines.append(
        f"  SECURITY SCORE  : {_style(score_str, _ANSI_BOLD + _score_ansi_color(score.score), use_color)}"
    )
    summary = report.severity_summary()
    sev_parts = []
    for sev in SEVERITY_ORDER:
        count = summary.get(sev.value, 0)
        sev_parts.append(_style(f"{sev.value}: {count}", _SEVERITY_COLOR[sev], use_color))
    lines.append("  Severity Summary: " + " | ".join(sev_parts))
    lines.append(
        _style(
            "  Category Penalty: "
            + ", ".join(
                f"{cat}={pen}/{score.category_caps.get(cat, 0)}"
                for cat, pen in score.category_penalties.items()
            ),
            _ANSI_DIM,
            use_color,
        )
    )

    # Redirect Analysis
    if report.redirect_result:
        rr = report.redirect_result
        lines.append("")
        lines.append(_style("[ Redirect & HTTPS Enforcement ]", _ANSI_BOLD, use_color))
        lines.append(sub_sep)
        lines.append(f"  Redirect Count  : {rr.redirect_count}")
        lines.append(f"  HTTP -> HTTPS   : {_safe_term(rr.http_to_https_status, 120)}")
        if rr.loop_detected:
            lines.append(_style("  Loop Detected   : YES", _ANSI_RED, use_color))
        if rr.blocked_redirect:
            lines.append(
                _style(
                    f"  Blocked Redirect: YES ({_safe_term(rr.block_reason, 120)})",
                    _ANSI_RED,
                    use_color,
                )
            )
        for hop in rr.hops:
            code_txt = str(hop.status_code) if hop.status_code is not None else "BLOCKED"
            extra = f" -> {_safe_term(hop.location, 70)}" if hop.location else ""
            if hop.blocked and hop.block_reason:
                extra = f" [{_safe_term(hop.block_reason, 60)}]"
            lines.append(f"    {hop.step}. [{code_txt}] {_safe_term(hop.url, 80)}{extra}")

    # Security Headers
    if report.header_results:
        lines.append("")
        lines.append(_style("[ HTTP Security Headers ]", _ANSI_BOLD, use_color))
        lines.append(sub_sep)
        lines.append(f"  {'Header':<30} {'Status':<15} {'Severity':<14} Summary")
        lines.append(f"  {'-' * 30} {'-' * 15} {'-' * 14} {'-' * 15}")
        for hdr in report.header_results:
            sev_txt = hdr.severity.value if hdr.severity else "-"
            status_color = (
                _ANSI_GREEN
                if hdr.status == CheckStatus.PASS
                else _ANSI_RED
                if hdr.status in {CheckStatus.MISSING, CheckStatus.ERROR}
                else _ANSI_YELLOW
                if hdr.status == CheckStatus.WEAK
                else _ANSI_CYAN
            )
            status_pad = f"{hdr.status.value:<15}"
            lines.append(
                f"  {hdr.name:<30} {_style(status_pad, status_color, use_color)} "
                f"{sev_txt:<14} {_safe_term(hdr.summary, 60)}"
            )

    # Cookies
    lines.append("")
    lines.append(_style("[ Cookie Security Assessment ]", _ANSI_BOLD, use_color))
    lines.append(sub_sep)
    if not report.cookie_results:
        lines.append("  No Set-Cookie headers returned by the target.")
    else:
        lines.append(
            f"  {'Cookie Name':<24} {'Secure':<7} {'HttpOnly':<9} {'SameSite':<10} {'Status':<10} Issues"
        )
        lines.append(f"  {'-' * 24} {'-' * 7} {'-' * 9} {'-' * 10} {'-' * 10} {'-' * 14}")
        for ck in report.cookie_results:
            ss = _safe_term(ck.same_site or "(unset)", 10)
            issues_txt = "; ".join(ck.issues) if ck.issues else "None"
            lines.append(
                f"  {_safe_term(ck.name, 24):<24} "
                f"{('Yes' if ck.secure else 'No'):<7} "
                f"{('Yes' if ck.http_only else 'No'):<9} "
                f"{ss:<10} "
                f"{ck.status.value:<10} "
                f"{_safe_term(issues_txt, 48)}"
            )
        lines.append(_style("  Note: All cookie values are strictly redacted ([REDACTED]).", _ANSI_DIM, use_color))

    # TLS Certificate
    lines.append("")
    lines.append(_style("[ TLS Certificate Assessment ]", _ANSI_BOLD, use_color))
    lines.append(sub_sep)
    tls = report.tls_result
    if tls is None or not tls.applicable:
        lines.append("  Not applicable (target did not use HTTPS).")
    else:
        valid_txt = (
            "Valid"
            if tls.certificate_valid is True
            else "Invalid"
            if tls.certificate_valid is False
            else "Unknown"
        )
        valid_color = _ANSI_GREEN if tls.certificate_valid is True else _ANSI_RED
        lines.append(f"  Endpoint        : {tls.hostname}:{tls.port}")
        lines.append(f"  Cert Validity   : {_style(valid_txt, valid_color, use_color)}")
        if tls.hostname_verified is not None:
            lines.append(f"  Hostname Check  : {'Verified' if tls.hostname_verified else 'Failed'}")
        if tls.protocol_version:
            lines.append(f"  TLS Protocol    : {tls.protocol_version}")
        if tls.subject:
            cn = tls.subject.get("commonName", "-")
            org = tls.subject.get("organizationName")
            subj_str = f"CN={cn}" + (f", O={org}" if org else "")
            lines.append(f"  Subject         : {_safe_term(subj_str, 100)}")
        if tls.issuer:
            icn = tls.issuer.get("commonName", "-")
            iorg = tls.issuer.get("organizationName")
            iss_str = f"CN={icn}" + (f", O={iorg}" if iorg else "")
            lines.append(f"  Issuer          : {_safe_term(iss_str, 100)}")
        if tls.not_after:
            rem = f" ({tls.days_remaining} days remaining)" if tls.days_remaining is not None else ""
            lines.append(f"  Expires         : {tls.not_after}{rem}")
        if tls.validity_period_days is not None:
            lines.append(f"  Validity Period : {tls.validity_period_days} days")
        if tls.san_dns or tls.san_ip:
            all_sans = tls.san_dns + tls.san_ip
            preview = ", ".join(all_sans[:6])
            if len(all_sans) > 6:
                preview += f" (+{len(all_sans) - 6} more)"
            lines.append(f"  SANs            : {_safe_term(preview, 100)}")
        if tls.error:
            lines.append(_style(f"  TLS Error       : {_safe_term(tls.error, 140)}", _ANSI_RED, use_color))
        lines.append(_style(f"  Scope Note      : {tls.assessment_note}", _ANSI_DIM, use_color))

    # Top Remediation Recommendations
    actionable = sorted(
        [f for f in report.findings if f.severity != Severity.INFORMATIONAL],
        key=lambda f: (-f.severity.rank, f.finding_id),
    )
    lines.append("")
    lines.append(_style("[ Key Remediation Recommendations ]", _ANSI_BOLD, use_color))
    lines.append(sub_sep)
    if not actionable:
        lines.append("  No Critical, High, Medium, or Low issues identified by passive checks.")
    else:
        for finding in actionable[:10]:
            sev_badge = _style(f"[{finding.severity.value}]", _SEVERITY_COLOR[finding.severity], use_color)
            lines.append(f"  {sev_badge} {finding.finding_id} — {_safe_term(finding.title, 90)}")
            lines.append(f"      Fix: {_safe_term(finding.remediation, 140)}")
        if len(actionable) > 10:
            lines.append(f"  ... and {len(actionable) - 10} more actionable finding(s). Use --format json or html for full details.")

    lines.append("")
    lines.append(sep)
    lines.append(_style(f"  Disclaimer: {report.score_result.limitations_note}", _ANSI_DIM, use_color))
    lines.append(sep)
    return "\n".join(lines)


def render_json_report(report: AuditReport) -> str:
    """Serialize an audit report to formatted JSON."""
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)


def write_json_report(report: AuditReport, output_path: Path) -> Path:
    """Write JSON report safely to disk as UTF-8."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_json_report(report) + "\n", encoding="utf-8")
    return output_path


def _render_findings_html(findings: list[Finding]) -> str:
    if not findings:
        return '<p class="muted">No findings were generated for this scan.</p>'

    groups: list[str] = []
    for sev in SEVERITY_ORDER:
        sev_findings = [f for f in findings if f.severity == sev]
        if not sev_findings:
            continue
        color = _SEVERITY_HEX[sev]
        cards = []
        for f in sev_findings:
            context_badge = (
                f'<span class="pill pill-muted">{_esc(f.context)}</span>' if f.context else ""
            )
            cards.append(
                f"""
                <details class="finding-card" {"open" if sev in {Severity.CRITICAL, Severity.HIGH} else ""}>
                  <summary>
                    <span class="badge" style="background:{color}">{_esc(sev.value)}</span>
                    <span class="finding-id">{_esc(f.finding_id)}</span>
                    <span class="finding-title">{_esc(f.title)}</span>
                    <span class="finding-comp">{_esc(f.component)}</span>
                  </summary>
                  <div class="finding-body">
                    <div class="finding-grid">
                      <div><strong>Category:</strong> {_esc(f.category)} {context_badge}</div>
                      <div><strong>Observed:</strong> <code>{_esc(f.observed)}</code></div>
                    </div>
                    <p><strong>Security Implication:</strong> {_esc(f.implication)}</p>
                    <p class="remediation"><strong>Recommended Remediation:</strong> {_esc(f.remediation)}</p>
                  </div>
                </details>"""
            )
        groups.append(
            f'<div class="sev-group"><h3 style="border-left:4px solid {color};padding-left:10px;">'
            f'{_esc(sev.value)} ({len(sev_findings)})</h3>{"".join(cards)}</div>'
        )
    return "\n".join(groups)


def render_html_report(report: AuditReport) -> str:
    """Render a responsive, self-contained HTML+CSS audit report with full XSS escaping."""
    score = report.score_result
    score_color = _score_color_hex(score.score)
    circumference = 2 * 3.14159 * 54
    dash_offset = circumference * (1 - score.score / max(score.max_score, 1))
    summary = report.severity_summary()
    total_findings = max(sum(summary.values()), 1)

    # Severity bars
    sev_bars_html = []
    for sev in SEVERITY_ORDER:
        count = summary.get(sev.value, 0)
        pct = (count / total_findings) * 100
        color = _SEVERITY_HEX[sev]
        sev_bars_html.append(
            f"""
            <div class="bar-row">
              <span class="bar-label">{_esc(sev.value)}</span>
              <div class="bar-track"><div class="bar-fill" style="width:{pct:.1f}%;background:{color}"></div></div>
              <span class="bar-count">{count}</span>
            </div>"""
        )

    # Category penalty rows
    cat_rows = []
    for cat, penalty in score.category_penalties.items():
        cap = score.category_caps.get(cat, 0)
        cat_rows.append(
            f"<tr><td>{_esc(cat)}</td><td>-{penalty}</td><td>{cap}</td></tr>"
        )

    # Header rows
    header_rows = []
    for hdr in report.header_results:
        badge_bg = _STATUS_HEX.get(hdr.status, "#475569")
        sev_cell = (
            f'<span class="badge" style="background:{_SEVERITY_HEX[hdr.severity]}">{_esc(hdr.severity.value)}</span>'
            if hdr.severity
            else '<span class="muted">—</span>'
        )
        val_html = f"<code>{_esc(hdr.value)}</code>" if hdr.value else '<span class="muted">Not present</span>'
        header_rows.append(
            f"""
            <tr>
              <td><strong>{_esc(hdr.name)}</strong></td>
              <td><span class="badge" style="background:{badge_bg}">{_esc(hdr.status.value)}</span></td>
              <td>{sev_cell}</td>
              <td class="wrap-cell">{val_html}</td>
              <td>{_esc(hdr.summary)}</td>
            </tr>"""
        )

    # Cookie rows
    if report.cookie_results:
        cookie_rows_list = []
        for ck in report.cookie_results:
            badge_bg = _STATUS_HEX.get(ck.status, "#475569")
            issues_html = _esc("; ".join(ck.issues)) if ck.issues else '<span class="muted">None</span>'
            cookie_rows_list.append(
                f"""
                <tr>
                  <td><strong>{_esc(ck.name)}</strong>{' <span class="pill">sensitive</span>' if ck.is_sensitive_name else ''}</td>
                  <td><code>{_esc(ck.redacted_value)}</code></td>
                  <td>{'Yes' if ck.secure else '<strong class="text-bad">No</strong>'}</td>
                  <td>{'Yes' if ck.http_only else 'No'}</td>
                  <td>{_esc(ck.same_site or '(unset)')}</td>
                  <td>{_esc(ck.domain or 'host-only')} / {_esc(ck.path or '(default)')}</td>
                  <td><span class="badge" style="background:{badge_bg}">{_esc(ck.status.value)}</span></td>
                  <td>{issues_html}</td>
                </tr>"""
            )
        cookie_section_html = f"""
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Cookie Name</th><th>Value</th><th>Secure</th><th>HttpOnly</th>
                <th>SameSite</th><th>Domain / Path</th><th>Status</th><th>Notes / Issues</th>
              </tr>
            </thead>
            <tbody>{"".join(cookie_rows_list)}</tbody>
          </table>
        </div>
        <p class="muted small">All cookie values are discarded during parsing and shown as <code>[REDACTED]</code>.</p>"""
    else:
        cookie_section_html = '<p class="muted">No <code>Set-Cookie</code> headers were returned by the target.</p>'

    # TLS section
    tls = report.tls_result
    if tls and tls.applicable:
        valid_badge = (
            '<span class="badge" style="background:#15803d">Valid</span>'
            if tls.certificate_valid is True
            else '<span class="badge" style="background:#dc2626">Invalid</span>'
            if tls.certificate_valid is False
            else '<span class="badge" style="background:#475569">Unknown</span>'
        )
        subj = ", ".join(f"{k}={v}" for k, v in tls.subject.items()) or "—"
        iss = ", ".join(f"{k}={v}" for k, v in tls.issuer.items()) or "—"
        sans = ", ".join(tls.san_dns + tls.san_ip) or "—"
        error_row = (
            f'<tr><th>Error Detail</th><td class="text-bad">{_esc(tls.error)}</td></tr>'
            if tls.error
            else ""
        )
        tls_html = f"""
        <div class="table-wrap">
          <table class="kv-table">
            <tbody>
              <tr><th>Endpoint</th><td>{_esc(tls.hostname)}:{tls.port} ({_esc(tls.resolved_ip or 'unresolved')})</td></tr>
              <tr><th>Certificate Validity</th><td>{valid_badge}</td></tr>
              <tr><th>Hostname Verification</th><td>{'Verified' if tls.hostname_verified else 'Failed' if tls.hostname_verified is False else 'Unknown'}</td></tr>
              <tr><th>Negotiated TLS Protocol</th><td><code>{_esc(tls.protocol_version or '—')}</code></td></tr>
              <tr><th>Subject</th><td class="wrap-cell">{_esc(subj)}</td></tr>
              <tr><th>Issuer</th><td class="wrap-cell">{_esc(iss)}</td></tr>
              <tr><th>Valid From (notBefore)</th><td>{_esc(tls.not_before or '—')}</td></tr>
              <tr><th>Valid Until (notAfter)</th><td>{_esc(tls.not_after or '—')} ({_esc(tls.days_remaining if tls.days_remaining is not None else '—')} days remaining)</td></tr>
              <tr><th>Validity Period</th><td>{_esc(tls.validity_period_days if tls.validity_period_days is not None else '—')} days</td></tr>
              <tr><th>Subject Alternative Names</th><td class="wrap-cell">{_esc(sans)}</td></tr>
              {error_row}
            </tbody>
          </table>
        </div>
        <p class="muted small"><strong>Scope Note:</strong> {_esc(tls.assessment_note)}</p>"""
    else:
        tls_html = '<p class="muted">TLS inspection is not applicable because the target did not use HTTPS.</p>'

    # Redirect section
    rr = report.redirect_result
    if rr:
        hop_rows = []
        for hop in rr.hops:
            status_cell = (
                f'<span class="badge" style="background:#dc2626">BLOCKED</span>'
                if hop.blocked
                else f'<code>{_esc(hop.status_code)}</code>'
            )
            hop_rows.append(
                f"<tr><td>{hop.step}</td><td>{status_cell}</td>"
                f'<td class="wrap-cell">{_esc(hop.url)}</td>'
                f'<td class="wrap-cell">{_esc(hop.location or hop.block_reason or "—")}</td></tr>'
            )
        redirect_html = f"""
        <div class="meta-grid">
          <div class="meta-item"><span class="label">Redirect Count</span><span>{rr.redirect_count}</span></div>
          <div class="meta-item"><span class="label">HTTP → HTTPS</span><span>{_esc(rr.http_to_https_status)}</span></div>
          <div class="meta-item"><span class="label">Loop Detected</span><span>{'Yes' if rr.loop_detected else 'No'}</span></div>
          <div class="meta-item"><span class="label">SSRF / Unsafe Blocked</span><span>{'Yes' if rr.blocked_redirect else 'No'}</span></div>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Step</th><th>Status</th><th>URL</th><th>Location / Note</th></tr></thead>
            <tbody>{"".join(hop_rows)}</tbody>
          </table>
        </div>"""
    else:
        redirect_html = '<p class="muted">Redirect analysis data is unavailable.</p>'

    deduction_rows = []
    for d in score.deductions:
        dedup_note = " (deduplicated)" if d.deduplicated else ""
        deduction_rows.append(
            f"<tr><td><code>{_esc(d.finding_id)}</code></td><td>{_esc(d.title)}</td>"
            f"<td>{_esc(d.severity)}</td><td>{_esc(d.category)}</td>"
            f"<td>-{d.applied_points}{_esc(dedup_note)}</td><td>{_esc(d.reason)}</td></tr>"
        )

    warnings_html = ""
    if report.warnings:
        items = "".join(f"<li>{_esc(w)}</li>" for w in report.warnings)
        warnings_html = f'<div class="callout-warn"><strong>Warnings:</strong><ul>{items}</ul></div>'

    error_html = ""
    if report.error:
        error_html = f'<div class="callout-error"><strong>Scan Error:</strong> {_esc(report.error)}</div>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;">
  <title>Security Audit Report — {_esc(report.normalized_url)}</title>
  <style>
    :root {{
      --bg: #f1f5f9;
      --surface: #ffffff;
      --text: #0f172a;
      --muted: #64748b;
      --border: #e2e8f0;
      --accent: #1e293b;
      --code-bg: #f8fafc;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, Arial, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }}
    .container {{ max-width: 1180px; margin: 0 auto; padding: 28px 20px 48px; }}
    header {{
      background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%);
      color: #f8fafc;
      padding: 28px 32px;
      border-radius: 14px;
      margin-bottom: 22px;
      box-shadow: 0 10px 25px rgba(15, 23, 42, 0.14);
    }}
    header h1 {{ margin: 0 0 6px; font-size: 1.6rem; letter-spacing: -0.02em; }}
    header .subtitle {{ color: #cbd5e1; font-size: 0.95rem; word-break: break-all; }}
    .card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 22px 24px;
      margin-bottom: 20px;
      box-shadow: 0 1px 3px rgba(15, 23, 42, 0.04);
    }}
    .card h2 {{
      margin: 0 0 14px;
      font-size: 1.15rem;
      border-bottom: 1px solid var(--border);
      padding-bottom: 8px;
    }}
    .exec-grid {{
      display: grid;
      grid-template-columns: 200px 1fr 1fr;
      gap: 24px;
      align-items: center;
    }}
    .gauge-wrap {{ text-align: center; }}
    .gauge-label {{ font-weight: 700; font-size: 1.05rem; margin-top: 6px; color: {score_color}; }}
    .bar-row {{
      display: grid;
      grid-template-columns: 105px 1fr 32px;
      gap: 10px;
      align-items: center;
      margin-bottom: 8px;
      font-size: 0.88rem;
    }}
    .bar-track {{ height: 10px; background: #e2e8f0; border-radius: 999px; overflow: hidden; }}
    .bar-fill {{ height: 100%; border-radius: 999px; }}
    .bar-count {{ font-weight: 600; text-align: right; }}
    .meta-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 12px;
      margin-bottom: 14px;
    }}
    .meta-item {{
      background: var(--code-bg);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px 12px;
      display: flex;
      flex-direction: column;
      font-size: 0.9rem;
      word-break: break-word;
    }}
    .meta-item .label {{ font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }}
    .table-wrap {{ overflow-x: auto; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.88rem; }}
    th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }}
    th {{ background: #f8fafc; font-weight: 600; color: #334155; }}
    .kv-table th {{ width: 240px; }}
    .wrap-cell {{ max-width: 340px; word-break: break-word; }}
    code {{
      background: #f1f5f9;
      padding: 1px 5px;
      border-radius: 4px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.84em;
    }}
    .badge {{
      display: inline-block;
      color: #fff;
      font-size: 0.74rem;
      font-weight: 700;
      padding: 2px 8px;
      border-radius: 999px;
      white-space: nowrap;
    }}
    .pill {{
      display: inline-block;
      background: #fee2e2;
      color: #991b1b;
      font-size: 0.72rem;
      padding: 1px 6px;
      border-radius: 4px;
      font-weight: 600;
    }}
    .pill-muted {{ background: #e2e8f0; color: #334155; }}
    .sev-group {{ margin-bottom: 16px; }}
    .sev-group h3 {{ margin: 14px 0 8px; font-size: 1rem; }}
    .finding-card {{
      border: 1px solid var(--border);
      border-radius: 8px;
      margin-bottom: 8px;
      background: #fff;
    }}
    .finding-card summary {{
      list-style: none;
      cursor: pointer;
      padding: 11px 14px;
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      align-items: center;
      font-size: 0.92rem;
    }}
    .finding-card summary::-webkit-details-marker {{ display: none; }}
    .finding-id {{ font-family: monospace; color: var(--muted); font-size: 0.84rem; }}
    .finding-title {{ font-weight: 600; flex: 1; min-width: 200px; }}
    .finding-comp {{ color: var(--muted); font-size: 0.82rem; }}
    .finding-body {{ padding: 0 14px 14px; border-top: 1px solid var(--border); font-size: 0.89rem; }}
    .finding-grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin: 10px 0; }}
    .remediation {{
      background: #f0fdf4;
      border-left: 3px solid #16a34a;
      padding: 8px 12px;
      border-radius: 4px;
    }}
    .callout-warn {{
      background: #fffbeb;
      border: 1px solid #fde68a;
      color: #92400e;
      padding: 12px 16px;
      border-radius: 8px;
      margin-bottom: 16px;
    }}
    .callout-error {{
      background: #fef2f2;
      border: 1px solid #fecaca;
      color: #991b1b;
      padding: 12px 16px;
      border-radius: 8px;
      margin-bottom: 16px;
    }}
    .muted {{ color: var(--muted); }}
    .small {{ font-size: 0.83rem; }}
    .text-bad {{ color: #dc2626; }}
    footer {{ text-align: center; color: var(--muted); font-size: 0.82rem; margin-top: 24px; }}
    @media (max-width: 820px) {{
      .exec-grid {{ grid-template-columns: 1fr; }}
      .finding-grid {{ grid-template-columns: 1fr; }}
    }}
    @media print {{
      body {{ background: #fff; }}
      .card {{ box-shadow: none; break-inside: avoid; }}
    }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <h1>{_esc(report.tool_name)}</h1>
      <div class="subtitle">Target: {_esc(report.normalized_url)} &bull; Scanned: {_esc(report.scan_timestamp)} &bull; v{_esc(report.tool_version)}</div>
    </header>

    {warnings_html}
    {error_html}

    <section class="card">
      <h2>Executive Summary</h2>
      <div class="exec-grid">
        <div class="gauge-wrap">
          <svg width="140" height="140" viewBox="0 0 140 140" aria-label="Security score gauge">
            <circle cx="70" cy="70" r="54" fill="none" stroke="#e2e8f0" stroke-width="12"></circle>
            <circle cx="70" cy="70" r="54" fill="none" stroke="{score_color}" stroke-width="12"
              stroke-linecap="round"
              stroke-dasharray="{circumference:.2f}"
              stroke-dashoffset="{dash_offset:.2f}"
              transform="rotate(-90 70 70)"></circle>
            <text x="70" y="68" text-anchor="middle" font-size="30" font-weight="700" fill="#0f172a">{score.score}</text>
            <text x="70" y="88" text-anchor="middle" font-size="12" fill="#64748b">of {score.max_score}</text>
          </svg>
          <div class="gauge-label">{_esc(score.rating)}</div>
        </div>
        <div>
          <h3 style="margin-top:0;font-size:0.95rem;">Findings by Severity</h3>
          {"".join(sev_bars_html)}
        </div>
        <div class="table-wrap">
          <h3 style="margin-top:0;font-size:0.95rem;">Category Penalties</h3>
          <table>
            <thead><tr><th>Category</th><th>Penalty</th><th>Cap</th></tr></thead>
            <tbody>{"".join(cat_rows)}</tbody>
          </table>
        </div>
      </div>
      <p class="muted small" style="margin-top:14px;"><strong>Disclaimer:</strong> {_esc(score.limitations_note)}</p>
    </section>

    <section class="card">
      <h2>Scan Metadata</h2>
      <div class="meta-grid">
        <div class="meta-item"><span class="label">Normalized URL</span><span>{_esc(report.normalized_url)}</span></div>
        <div class="meta-item"><span class="label">Final URL</span><span>{_esc(report.final_url)}</span></div>
        <div class="meta-item"><span class="label">HTTP Status</span><span>{_esc(report.http_status_code if report.http_status_code is not None else 'N/A')} {_esc(report.http_reason or '')}</span></div>
        <div class="meta-item"><span class="label">HTTPS Enabled</span><span>{'Yes' if report.https_enabled else 'No (Plaintext HTTP)'}</span></div>
        <div class="meta-item"><span class="label">Content-Type</span><span>{_esc(report.content_type or '—')}</span></div>
        <div class="meta-item"><span class="label">Resolved IP(s)</span><span>{_esc(', '.join(report.resolved_ips) or '—')}</span></div>
        <div class="meta-item"><span class="label">Duration</span><span>{report.duration_seconds:.2f}s</span></div>
        <div class="meta-item"><span class="label">Timestamp (UTC)</span><span>{_esc(report.scan_timestamp)}</span></div>
      </div>
    </section>

    <section class="card">
      <h2>HTTP Security Header Assessment</h2>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Header</th><th>Status</th><th>Severity</th><th>Observed Value</th><th>Evaluation</th></tr></thead>
          <tbody>{"".join(header_rows)}</tbody>
        </table>
      </div>
    </section>

    <section class="card">
      <h2>Cookie Security Assessment</h2>
      {cookie_section_html}
    </section>

    <section class="card">
      <h2>TLS Certificate Assessment</h2>
      {tls_html}
    </section>

    <section class="card">
      <h2>Redirect &amp; HTTPS Enforcement</h2>
      {redirect_html}
    </section>

    <section class="card">
      <h2>Detailed Findings &amp; Remediation Guidance</h2>
      {_render_findings_html(report.findings)}
    </section>

    <section class="card">
      <h2>Score Calculation Breakdown</h2>
      <p class="muted small">{_esc(score.methodology)}</p>
      <div class="table-wrap">
        <table>
          <thead><tr><th>ID</th><th>Finding</th><th>Severity</th><th>Category</th><th>Applied</th><th>Notes</th></tr></thead>
          <tbody>{"".join(deduction_rows) or '<tr><td colspan="6" class="muted">No deductions.</td></tr>'}</tbody>
        </table>
      </div>
    </section>

    <footer>
      Generated by {_esc(report.tool_name)} v{_esc(report.tool_version)} &bull;
      Passive security configuration assessment only &bull; Not a guarantee of security.
    </footer>
  </div>
</body>
</html>
"""


def write_html_report(report: AuditReport, output_path: Path) -> Path:
    """Write standalone HTML report safely to disk as UTF-8."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_html_report(report), encoding="utf-8")
    return output_path
