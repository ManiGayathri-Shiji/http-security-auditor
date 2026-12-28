#!/usr/bin/env python3
"""Command-line interface for the HTTP Security Header & TLS Configuration Auditor."""

from __future__ import annotations

import argparse
import logging
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from modules.cookies import analyze_cookies
from modules.headers import analyze_headers
from modules.http_analyzer import DEFAULT_TIMEOUT, HTTPFetchError, create_session
from modules.models import AuditReport, Finding, RedirectResult, Severity, TLSResult
from modules.redirect_analyzer import DEFAULT_MAX_REDIRECTS, follow_redirects
from modules.report_generator import (
    render_terminal_report,
    write_html_report,
    write_json_report,
)
from modules.scoring import calculate_score
from modules.tls_analyzer import analyze_tls
from modules.url_validator import UnsafeTargetError, URLValidationError, validate_url

TOOL_NAME = "HTTP Security Header & TLS Configuration Auditor"
TOOL_VERSION = "1.0.0"
SCHEMA_VERSION = "1.0"

logger = logging.getLogger("auditor")


def configure_logging(verbose: bool) -> None:
    """Configure diagnostic logging for CLI execution."""
    level = logging.DEBUG if verbose else logging.WARNING
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="auditor.py",
        description=(
            f"{TOOL_NAME} — passive security assessment tool for HTTP headers, "
            "cookies, redirects, HTTPS enforcement, and TLS certificates."
        ),
        epilog=(
            "Examples:\n"
            "  python auditor.py https://example.com\n"
            "  python auditor.py https://example.com --format json\n"
            "  python auditor.py https://example.com --format html --output reports/\n"
            "  python auditor.py https://example.com --timeout 15 --verbose\n\n"
            "Authorized use only: scan systems you own or have explicit permission to audit."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "url",
        help="Target website URL to audit (e.g., https://example.com).",
    )
    parser.add_argument(
        "--format",
        dest="output_format",
        choices=("terminal", "json", "html", "all"),
        default="terminal",
        help="Report output format (default: terminal).",
    )
    parser.add_argument(
        "--output",
        dest="output_dir",
        default="reports",
        help="Output directory for JSON/HTML reports (default: reports/).",
    )
    parser.add_argument(
        "--filename",
        default="scan_report",
        help="Base filename (without extension) for saved reports (default: scan_report).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"Per-request network timeout in seconds (default: {DEFAULT_TIMEOUT:g}).",
    )
    parser.add_argument(
        "--max-redirects",
        type=int,
        default=DEFAULT_MAX_REDIRECTS,
        help=f"Maximum redirects to follow (default: {DEFAULT_MAX_REDIRECTS}).",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable verbose debug logging.",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color codes in terminal output.",
    )
    parser.add_argument(
        "--allow-private",
        action="store_true",
        help=(
            "Allow scanning private/loopback/internal IP addresses (OFF by default; "
            "use ONLY for authorized local lab testing)."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"{TOOL_NAME} v{TOOL_VERSION}",
    )
    return parser


def _sanitize_filename(name: str) -> str:
    """Restrict report base filename to safe path-free characters."""
    cleaned = Path(name).name.strip()
    safe = "".join(ch for ch in cleaned if ch.isalnum() or ch in {"-", "_", "."})
    return safe or "scan_report"


def run_audit(
    target_url: str,
    *,
    timeout: float = DEFAULT_TIMEOUT,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    allow_private: bool = False,
    check_http_upgrade: bool = True,
) -> AuditReport:
    """Execute a complete passive audit against ``target_url``."""
    start = time.monotonic()
    timestamp = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    warnings: list[str] = []

    if allow_private:
        warnings.append(
            "SSRF private/loopback IP restrictions were disabled via --allow-private "
            "(authorized local testing mode)."
        )

    # Phase 1: Validate & normalize target URL (and resolve DNS + SSRF check).
    target = validate_url(target_url, allow_private=allow_private, resolve_dns=True)
    if target.was_scheme_defaulted:
        warnings.append(
            f"No scheme provided; normalized target to {target.normalized_url}."
        )

    findings: list[Finding] = []
    redirect_result: RedirectResult | None = None
    header_results = []
    cookie_results = []
    tls_result: TLSResult | None = None
    final_url = target.normalized_url
    final_target = target
    status_code: int | None = None
    reason: str | None = None
    content_type: str | None = None
    server_header: str | None = None
    error_message: str | None = None

    session = create_session()
    try:
        # Phase 2: Follow redirects manually with SSRF hop checks and loop detection.
        try:
            redirect_result, final_response = follow_redirects(
                target,
                session=session,
                timeout=timeout,
                max_redirects=max_redirects,
                allow_private=allow_private,
                check_http_upgrade=check_http_upgrade,
            )
            final_url = redirect_result.final_url
            findings.extend(redirect_result.findings)
        except HTTPFetchError as exc:
            error_message = str(exc)
            final_response = None
            logger.error("HTTP audit failed for %s: %s", target.normalized_url, exc)

        # Re-resolve final target metadata for TLS check if redirected.
        if final_url != target.normalized_url:
            try:
                final_target = validate_url(final_url, allow_private=allow_private, resolve_dns=True)
            except (URLValidationError, UnsafeTargetError) as exc:
                logger.warning("Skipping final target re-validation: %s", exc)
                final_target = target

        https_enabled = final_url.lower().startswith("https://")

        # Phase 3 & 4: Header and Cookie analysis on the final response.
        if final_response is not None:
            status_code = final_response.status_code
            reason = final_response.reason
            content_type = final_response.get_header("Content-Type")
            server_header = final_response.get_header("Server")

            header_results, header_findings = analyze_headers(
                final_response.headers,
                is_https=https_enabled,
                content_type=content_type,
                raw_headers=final_response.raw_headers,
            )
            findings.extend(header_findings)

            raw_cookies = final_response.get_all_headers("Set-Cookie")
            cookie_results, cookie_findings = analyze_cookies(
                raw_cookies,
                is_https=https_enabled,
                target_host=final_target.hostname,
            )
            findings.extend(cookie_findings)

        # Phase 5: TLS certificate inspection (strict verification, never disabled).
        if final_target.scheme == "https" and (
            redirect_result is None or not redirect_result.blocked_redirect
        ):
            resolved_ip = final_target.resolved_ips[0] if final_target.resolved_ips else None
            tls_result = analyze_tls(
                final_target.hostname,
                final_target.port,
                resolved_ip=resolved_ip,
                timeout=timeout,
            )
            findings.extend(tls_result.findings)
        else:
            tls_result = TLSResult(
                applicable=False,
                hostname=final_target.hostname,
                port=final_target.port,
                assessment_note="Not applicable because target did not resolve to HTTPS.",
            )
            if error_message is None and not https_enabled:
                # Only emit if redirect analyzer did not already record https_enforcement.
                if not any(f.dedup_key == "https_enforcement" for f in findings):
                    findings.append(
                        Finding(
                            finding_id="TLS-000",
                            title="Target Is Not Served Over HTTPS",
                            severity=Severity.HIGH,
                            component="Transport Security",
                            observed=final_url,
                            implication=(
                                "Unencrypted HTTP traffic exposes requests, headers, "
                                "and cookies to interception and tampering."
                            ),
                            remediation="Enable HTTPS with a valid TLS certificate and redirect HTTP to HTTPS.",
                            category="TLS & HTTPS Enforcement",
                            dedup_key="https_enforcement",
                        )
                    )
    finally:
        session.close()

    # Phase 6: Scoring Engine.
    score_result = calculate_score(findings)
    duration = time.monotonic() - start

    # Keep all resolved IPs visible for transparency.
    all_ips = list(target.resolved_ips)
    for ip_addr in final_target.resolved_ips:
        if ip_addr not in all_ips:
            all_ips.append(ip_addr)

    return AuditReport(
        tool_name=TOOL_NAME,
        tool_version=TOOL_VERSION,
        schema_version=SCHEMA_VERSION,
        target_input=target_url,
        normalized_url=target.normalized_url,
        final_url=final_url,
        scan_timestamp=timestamp,
        duration_seconds=duration,
        https_enabled=final_url.lower().startswith("https://"),
        http_status_code=status_code,
        http_reason=reason,
        content_type=content_type,
        server_header=server_header,
        resolved_ips=all_ips,
        allow_private_enabled=allow_private,
        warnings=warnings,
        redirect_result=redirect_result,
        header_results=header_results,
        cookie_results=cookie_results,
        tls_result=tls_result,
        findings=findings,
        score_result=score_result,
        error=error_message,
    )


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning POSIX-style exit codes."""
    parser = build_parser()
    args = parser.parse_args(argv)
    configure_logging(args.verbose)

    if args.timeout <= 0 or args.timeout > 120:
        print("Error: --timeout must be between 0 and 120 seconds.", file=sys.stderr)
        return 2

    if args.max_redirects < 0 or args.max_redirects > 30:
        print("Error: --max-redirects must be between 0 and 30.", file=sys.stderr)
        return 2

    try:
        report = run_audit(
            args.url,
            timeout=args.timeout,
            max_redirects=args.max_redirects,
            allow_private=args.allow_private,
        )
    except UnsafeTargetError as exc:
        print(f"Blocked: {exc}", file=sys.stderr)
        return 2
    except URLValidationError as exc:
        print(f"Invalid URL: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nScan cancelled by user.", file=sys.stderr)
        return 130

    out_dir = Path(args.output_dir)
    base_name = _sanitize_filename(args.filename)

    if args.output_format in {"terminal", "all"}:
        print(render_terminal_report(report, no_color=args.no_color))

    if args.output_format in {"json", "all"}:
        json_path = write_json_report(report, out_dir / f"{base_name}.json")
        if args.output_format == "json":
            print(render_terminal_report(report, no_color=args.no_color))
        print(f"\nJSON report saved to: {json_path}")

    if args.output_format in {"html", "all"}:
        html_path = write_html_report(report, out_dir / f"{base_name}.html")
        if args.output_format == "html":
            print(render_terminal_report(report, no_color=args.no_color))
        print(f"\nHTML report saved to: {html_path}")

    return 1 if report.error else 0


if __name__ == "__main__":
    sys.exit(main())
