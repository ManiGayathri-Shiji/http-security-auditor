"""Context-aware evaluation of the 9 core HTTP security headers."""

from __future__ import annotations

import re
from typing import Mapping

from modules.models import CheckStatus, Finding, HeaderResult, Severity

ONE_YEAR_SECONDS = 31_536_000
SIX_MONTHS_SECONDS = 15_768_000

TRACKED_HEADERS: tuple[str, ...] = (
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
    "Cross-Origin-Opener-Policy",
    "Cross-Origin-Resource-Policy",
    "Cross-Origin-Embedder-Policy",
)

_STRONG_REFERRER_POLICIES = frozenset(
    {
        "no-referrer",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
    }
)
_WEAK_REFERRER_POLICIES = frozenset(
    {
        "unsafe-url",
        "no-referrer-when-downgrade",
        "origin",
        "origin-when-cross-origin",
    }
)
_VALID_REFERRER_POLICIES = _STRONG_REFERRER_POLICIES | _WEAK_REFERRER_POLICIES

_SENSITIVE_PERMISSIONS_FEATURES = frozenset(
    {
        "camera",
        "microphone",
        "geolocation",
        "payment",
        "usb",
        "hid",
        "serial",
        "bluetooth",
        "display-capture",
        "screen-wake-lock",
    }
)

_NONCE_OR_HASH_RE = re.compile(r"^'(nonce-[^']+|sha(?:256|384|512)-[^']+)'$", re.IGNORECASE)
_MAX_AGE_RE = re.compile(r"(?:^|;)\s*max-age\s*=\s*\"?(-?\d+)\"?", re.IGNORECASE)


def _is_html_context(content_type: str | None) -> bool:
    """Determine if a response represents an HTML/XHTML browser document."""
    if not content_type:
        # Assume HTML when Content-Type is omitted for conservative evaluation.
        return True
    lowered = content_type.lower()
    return "text/html" in lowered or "application/xhtml+xml" in lowered


def _normalize_header_lookup(
    headers: Mapping[str, str],
    raw_headers: list[tuple[str, str]] | None = None,
) -> dict[str, list[str]]:
    """Build a lowercase header-name -> list-of-values mapping."""
    lookup: dict[str, list[str]] = {}
    if raw_headers:
        for name, value in raw_headers:
            lookup.setdefault(name.lower(), []).append(value)
    else:
        for name, value in headers.items():
            lookup.setdefault(name.lower(), []).append(value)
    return lookup


def _parse_csp(policy: str) -> dict[str, list[str]]:
    """Parse a CSP header string into lowercase directive -> source tokens."""
    directives: dict[str, list[str]] = {}
    for raw_part in policy.split(";"):
        part = raw_part.strip()
        if not part:
            continue
        tokens = part.split()
        name = tokens[0].lower()
        # Per CSP spec, duplicate directive names inside one policy are ignored after the first.
        if name not in directives:
            directives[name] = tokens[1:]
    return directives


def _evaluate_hsts(values: list[str], *, is_https: bool) -> HeaderResult:
    name = "Strict-Transport-Security"
    if not values:
        if not is_https:
            return HeaderResult(
                name=name,
                present=False,
                value=None,
                status=CheckStatus.NOT_APPLICABLE,
                severity=Severity.INFORMATIONAL,
                summary="Not applicable over plaintext HTTP (browsers ignore HSTS on HTTP).",
                implication=(
                    "HSTS is only honored by browsers when delivered over a trusted HTTPS "
                    "connection. Migrate the endpoint to HTTPS before deploying HSTS."
                ),
                remediation=(
                    "Enable HTTPS first, then send "
                    "'Strict-Transport-Security: max-age=31536000; includeSubDomains'."
                ),
            )
        finding = Finding(
            finding_id="HDR-HSTS-001",
            title="Missing Strict-Transport-Security (HSTS) Header",
            severity=Severity.MEDIUM,
            component=name,
            observed="Header not present",
            implication=(
                "Without HSTS, browsers may initially connect over HTTP when a user types "
                "a bare domain, creating a window for SSL-stripping and downgrade attacks."
            ),
            remediation=(
                "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' "
                "once HTTPS is reliably deployed (consider 'preload' after verifying subdomains)."
            ),
            category="HTTP Security Headers",
            dedup_key="hsts",
        )
        return HeaderResult(
            name=name,
            present=False,
            value=None,
            status=CheckStatus.MISSING,
            severity=finding.severity,
            summary="Missing on HTTPS response.",
            implication=finding.implication,
            remediation=finding.remediation,
            findings=[finding],
        )

    value = values[0].strip()
    if not is_https:
        finding = Finding(
            finding_id="HDR-HSTS-002",
            title="HSTS Header Sent Over Plaintext HTTP",
            severity=Severity.INFORMATIONAL,
            component=name,
            observed=value,
            implication=(
                "RFC 6797 requires browsers to ignore HSTS headers received over "
                "unencrypted HTTP connections, so this header provides no protection."
            ),
            remediation="Send HSTS exclusively on HTTPS responses.",
            category="HTTP Security Headers",
            dedup_key="hsts",
        )
        return HeaderResult(
            name=name,
            present=True,
            value=value,
            status=CheckStatus.WEAK,
            severity=finding.severity,
            summary="Present, but ignored by browsers over plaintext HTTP.",
            implication=finding.implication,
            remediation=finding.remediation,
            findings=[finding],
        )

    findings: list[Finding] = []
    if len(values) > 1:
        findings.append(
            Finding(
                finding_id="HDR-HSTS-003",
                title="Multiple HSTS Headers Returned",
                severity=Severity.LOW,
                component=name,
                observed="; ".join(values),
                implication=(
                    "Browsers only evaluate the first valid HSTS header; duplicate headers "
                    "indicate conflicting proxy/application configuration."
                ),
                remediation="Emit a single canonical Strict-Transport-Security header.",
                category="HTTP Security Headers",
                dedup_key="hsts_duplicate",
            )
        )

    max_age_match = _MAX_AGE_RE.search(value)
    if not max_age_match:
        finding = Finding(
            finding_id="HDR-HSTS-004",
            title="Invalid HSTS Header (Missing or Malformed max-age)",
            severity=Severity.MEDIUM,
            component=name,
            observed=value,
            implication=(
                "Without a valid numeric max-age directive, browsers ignore the HSTS "
                "policy completely."
            ),
            remediation=(
                "Set a valid max-age of at least 1 year: "
                "'Strict-Transport-Security: max-age=31536000; includeSubDomains'."
            ),
            category="HTTP Security Headers",
            dedup_key="hsts",
        )
        findings.append(finding)
        return HeaderResult(
            name=name,
            present=True,
            value=value,
            status=CheckStatus.WEAK,
            severity=finding.severity,
            summary="Malformed: missing valid max-age directive.",
            implication=finding.implication,
            remediation=finding.remediation,
            findings=findings,
        )

    max_age = int(max_age_match.group(1))
    lowered = value.lower()
    has_subdomains = bool(re.search(r"(?:^|;)\s*includesubdomains\b", lowered))
    has_preload = bool(re.search(r"(?:^|;)\s*preload\b", lowered))

    if max_age <= 0:
        finding = Finding(
            finding_id="HDR-HSTS-005",
            title="HSTS Effectively Disabled (max-age=0)",
            severity=Severity.MEDIUM,
            component=name,
            observed=value,
            implication=(
                "A max-age of 0 instructs browsers to immediately clear any cached HSTS "
                "policy, re-enabling downgrade risks."
            ),
            remediation=(
                "Increase max-age to at least 31536000 (1 year) unless intentionally "
                "rolling back a broken HTTPS deployment."
            ),
            category="HTTP Security Headers",
            dedup_key="hsts",
        )
        findings.append(finding)
    elif max_age < SIX_MONTHS_SECONDS:
        findings.append(
            Finding(
                finding_id="HDR-HSTS-006",
                title="HSTS max-age Is Too Short",
                severity=Severity.LOW,
                component=name,
                observed=value,
                implication=(
                    f"max-age={max_age} seconds (< 6 months) provides brief protection "
                    "between visits and does not meet common HSTS best practices."
                ),
                remediation=(
                    "Increase max-age to at least 31536000 seconds (1 year) once HTTPS "
                    "stability is confirmed."
                ),
                category="HTTP Security Headers",
                dedup_key="hsts",
            )
        )
    elif max_age < ONE_YEAR_SECONDS:
        findings.append(
            Finding(
                finding_id="HDR-HSTS-007",
                title="HSTS max-age Below Recommended 1 Year",
                severity=Severity.INFORMATIONAL,
                component=name,
                observed=value,
                implication=(
                    f"max-age={max_age} seconds is reasonable but below the 1-year "
                    "(31536000s) threshold required for HSTS preloading."
                ),
                remediation="Consider increasing max-age to 31536000 seconds.",
                category="HTTP Security Headers",
                dedup_key="hsts",
            )
        )

    if not has_subdomains and max_age > 0:
        findings.append(
            Finding(
                finding_id="HDR-HSTS-008",
                title="HSTS Missing includeSubDomains Directive",
                severity=Severity.INFORMATIONAL,
                component=name,
                observed=value,
                implication=(
                    "Subdomains remain unprotected by this HSTS policy, which may allow "
                    "cookie injection or downgrade attacks via insecure sibling subdomains."
                ),
                remediation=(
                    "Verify all subdomains support HTTPS, then add 'includeSubDomains'."
                ),
                category="HTTP Security Headers",
                dedup_key="hsts_subdomains",
            )
        )

    if has_preload and (not has_subdomains or max_age < ONE_YEAR_SECONDS):
        findings.append(
            Finding(
                finding_id="HDR-HSTS-009",
                title="HSTS Preload Directive Requirements Not Met",
                severity=Severity.LOW,
                component=name,
                observed=value,
                implication=(
                    "The 'preload' token is ineffective unless max-age >= 31536000 and "
                    "'includeSubDomains' is also specified."
                ),
                remediation=(
                    "Ensure max-age=31536000, includeSubDomains, and preload are all set "
                    "only after confirming every subdomain works over HTTPS."
                ),
                category="HTTP Security Headers",
                dedup_key="hsts_preload",
            )
        )

    actionable = [f for f in findings if f.severity != Severity.INFORMATIONAL]
    if actionable:
        worst = max(actionable, key=lambda f: f.severity.rank)
        return HeaderResult(
            name=name,
            present=True,
            value=value,
            status=CheckStatus.WEAK,
            severity=worst.severity,
            summary=f"Weak HSTS configuration: {worst.title}.",
            implication=worst.implication,
            remediation=worst.remediation,
            findings=findings,
        )

    summary = f"Strong HSTS policy (max-age={max_age}s"
    if has_subdomains:
        summary += ", includeSubDomains"
    if has_preload:
        summary += ", preload"
    summary += ")."
    return HeaderResult(
        name=name,
        present=True,
        value=value,
        status=CheckStatus.PASS,
        severity=None,
        summary=summary,
        findings=findings,
    )


def _evaluate_csp(
    values: list[str],
    report_only_values: list[str],
    *,
    is_html: bool,
) -> tuple[HeaderResult, bool]:
    """Evaluate Content-Security-Policy and return ``(HeaderResult, has_frame_ancestors)``."""
    name = "Content-Security-Policy"
    findings: list[Finding] = []

    if not values:
        if report_only_values:
            findings.append(
                Finding(
                    finding_id="HDR-CSP-RO",
                    title="CSP Configured in Report-Only Mode",
                    severity=Severity.INFORMATIONAL,
                    component="Content-Security-Policy-Report-Only",
                    observed=report_only_values[0][:200],
                    implication=(
                        "Report-Only policies log violations without blocking script "
                        "execution or injection attacks."
                    ),
                    remediation=(
                        "Monitor violation reports, tune directives, and promote the "
                        "policy to the enforcing 'Content-Security-Policy' header."
                    ),
                    category="HTTP Security Headers",
                )
            )
        severity = Severity.MEDIUM if is_html else Severity.INFORMATIONAL
        finding = Finding(
            finding_id="HDR-CSP-001",
            title="Missing Content-Security-Policy (CSP) Header",
            severity=severity,
            component=name,
            observed="Header not present",
            implication=(
                "Without CSP, browsers have no allowlist restricting script, object, "
                "or frame sources, increasing the impact of Cross-Site Scripting (XSS) "
                "and data-injection vulnerabilities."
                if is_html
                else "CSP has limited effect on non-HTML API responses, though a minimal "
                "restrictive policy (e.g. default-src 'none'; frame-ancestors 'none') "
                "provides defense-in-depth if content is ever rendered."
            ),
            remediation=(
                "Deploy a restrictive Content-Security-Policy starting in Report-Only "
                "mode (e.g. default-src 'self'; script-src 'self'; object-src 'none'; "
                "base-uri 'self'; frame-ancestors 'none'), then enforce it."
                if is_html
                else "Consider adding 'Content-Security-Policy: default-src 'none'; "
                "frame-ancestors 'none'' for API endpoints."
            ),
            category="HTTP Security Headers",
            dedup_key="csp",
            context="HTML document" if is_html else "Non-HTML response",
        )
        findings.append(finding)
        return (
            HeaderResult(
                name=name,
                present=False,
                value=None,
                status=CheckStatus.MISSING if is_html else CheckStatus.INFO,
                severity=severity,
                summary=(
                    "Missing enforcing CSP header."
                    if is_html
                    else "Missing (lower impact on non-HTML response)."
                ),
                implication=finding.implication,
                remediation=finding.remediation,
                findings=findings,
            ),
            False,
        )

    combined_display = " | ".join(values)
    # Multiple CSP headers are ALL enforced independently (intersection).
    # Parse each and check whether any header declares frame-ancestors.
    parsed_policies = [_parse_csp(v) for v in values]
    has_frame_ancestors = any("frame-ancestors" in p for p in parsed_policies)

    if len(values) > 1:
        findings.append(
            Finding(
                finding_id="HDR-CSP-002",
                title="Multiple Content-Security-Policy Headers Present",
                severity=Severity.INFORMATIONAL,
                component=name,
                observed=f"{len(values)} separate CSP headers returned",
                implication=(
                    "Browsers enforce the intersection of all CSP headers; while valid, "
                    "multiple headers can cause unintended blocking or confusion."
                ),
                remediation="Consolidate CSP directives into a single header where practical.",
                category="HTTP Security Headers",
            )
        )

    # Evaluate the first policy (or union of strictest effective checks).
    for policy in parsed_policies:
        default_src = policy.get("default-src", [])
        script_src = policy.get("script-src", default_src)
        object_src = policy.get("object-src", default_src)
        base_uri = policy.get("base-uri")
        lowered_scripts = [s.lower() for s in script_src]
        has_nonce_or_hash = any(_NONCE_OR_HASH_RE.match(s) for s in script_src)
        has_strict_dynamic = "'strict-dynamic'" in lowered_scripts

        if "*" in [s.lower() for s in default_src]:
            findings.append(
                Finding(
                    finding_id="HDR-CSP-003",
                    title="Overly Permissive CSP default-src Wildcard",
                    severity=Severity.MEDIUM,
                    component=name,
                    observed="default-src *",
                    implication=(
                        "Allowing '*' in default-src permits resources from any origin, "
                        "largely negating CSP protection against injection attacks."
                    ),
                    remediation="Replace '*' with explicit trusted origins or 'self'.",
                    category="HTTP Security Headers",
                    dedup_key="csp_wildcard",
                )
            )
        elif "*" in lowered_scripts:
            findings.append(
                Finding(
                    finding_id="HDR-CSP-004",
                    title="Overly Permissive CSP script-src Wildcard",
                    severity=Severity.MEDIUM,
                    component=name,
                    observed="script-src includes '*'",
                    implication=(
                        "Allowing scripts from any origin enables attackers to load "
                        "external payloads if an injection point exists."
                    ),
                    remediation="Restrict script-src to explicit trusted hosts, nonces, or hashes.",
                    category="HTTP Security Headers",
                    dedup_key="csp_wildcard",
                )
            )

        if "'unsafe-inline'" in lowered_scripts:
            if has_nonce_or_hash or has_strict_dynamic:
                # Per CSP2/CSP3, modern browsers ignore 'unsafe-inline' when a nonce/hash
                # or 'strict-dynamic' is present (retained only for legacy browsers).
                findings.append(
                    Finding(
                        finding_id="HDR-CSP-005",
                        title="CSP Uses 'unsafe-inline' Alongside Nonce/Hash/strict-dynamic",
                        severity=Severity.INFORMATIONAL,
                        component=name,
                        observed=f"script-src {' '.join(script_src)}",
                        implication=(
                            "Modern browsers ignore 'unsafe-inline' when a nonce, hash, or "
                            "'strict-dynamic' is present, so XSS protection remains strong "
                            "in current browsers. Very old browsers may still allow inline scripts."
                        ),
                        remediation="Remove 'unsafe-inline' if legacy browser support is no longer required.",
                        category="HTTP Security Headers",
                    )
                )
            else:
                findings.append(
                    Finding(
                        finding_id="HDR-CSP-006",
                        title="CSP Allows 'unsafe-inline' Scripts Without Nonce or Hash",
                        severity=Severity.MEDIUM,
                        component=name,
                        observed=f"script-src {' '.join(script_src)}",
                        implication=(
                            "Permitting arbitrary inline scripts significantly weakens CSP's "
                            "ability to stop Cross-Site Scripting (XSS) attacks."
                        ),
                        remediation=(
                            "Remove 'unsafe-inline' and move inline scripts to external files "
                            "or protect them with cryptographic nonces/hashes."
                        ),
                        category="HTTP Security Headers",
                        dedup_key="csp_unsafe_inline",
                    )
                )

        if "'unsafe-eval'" in lowered_scripts:
            findings.append(
                Finding(
                    finding_id="HDR-CSP-007",
                    title="CSP Allows 'unsafe-eval'",
                    severity=Severity.MEDIUM,
                    component=name,
                    observed=f"script-src {' '.join(script_src)}",
                    implication=(
                        "Allowing 'unsafe-eval' permits eval(), Function(), and string-based "
                        "timers, increasing the risk of DOM-based XSS."
                    ),
                    remediation=(
                        "Refactor code/dependencies to avoid dynamic code evaluation and "
                        "remove 'unsafe-eval' from script-src."
                    ),
                    category="HTTP Security Headers",
                    dedup_key="csp_unsafe_eval",
                )
            )

        if "data:" in lowered_scripts or "http:" in lowered_scripts:
            findings.append(
                Finding(
                    finding_id="HDR-CSP-008",
                    title="CSP Permits Risky Script Schemes (data:/http:)",
                    severity=Severity.MEDIUM,
                    component=name,
                    observed=f"script-src {' '.join(script_src)}",
                    implication=(
                        "Allowing data: URIs or plaintext http: in script-src allows "
                        "arbitrary inline script bypasses or active network tampering."
                    ),
                    remediation="Remove 'data:' and 'http:' from script-src.",
                    category="HTTP Security Headers",
                    dedup_key="csp_risky_schemes",
                )
            )

        if is_html and not policy.get("object-src"):
            findings.append(
                Finding(
                    finding_id="HDR-CSP-009",
                    title="CSP Missing object-src Directive",
                    severity=Severity.LOW,
                    component=name,
                    observed="No object-src or default-src fallback",
                    implication=(
                        "Without object-src 'none', legacy plugin/object elements are "
                        "not explicitly restricted."
                    ),
                    remediation="Add \"object-src 'none'\" to the CSP policy.",
                    category="HTTP Security Headers",
                    dedup_key="csp_object_src",
                )
            )
        elif is_html and any(s.lower() in {"*", "http:", "data:"} for s in object_src):
            findings.append(
                Finding(
                    finding_id="HDR-CSP-009",
                    title="CSP Has Permissive object-src Directive",
                    severity=Severity.LOW,
                    component=name,
                    observed=f"object-src {' '.join(object_src)}",
                    implication="Permissive object-src can enable plugin-based content injection.",
                    remediation="Set \"object-src 'none'\" unless plugin objects are explicitly needed.",
                    category="HTTP Security Headers",
                    dedup_key="csp_object_src",
                )
            )

        if is_html and base_uri is None:
            findings.append(
                Finding(
                    finding_id="HDR-CSP-010",
                    title="CSP Missing base-uri Directive",
                    severity=Severity.INFORMATIONAL,
                    component=name,
                    observed="base-uri directive absent",
                    implication=(
                        "Without base-uri restriction, HTML injection may allow a <base> "
                        "tag to hijack relative script/link URLs."
                    ),
                    remediation="Add \"base-uri 'self'\" or \"base-uri 'none'\" to CSP.",
                    category="HTTP Security Headers",
                )
            )

        # Only inspect first header with frame-ancestors semantics to avoid duplicate findings.
        if is_html and not has_frame_ancestors:
            findings.append(
                Finding(
                    finding_id="HDR-CSP-011",
                    title="CSP Missing frame-ancestors Directive",
                    severity=Severity.INFORMATIONAL,
                    component=name,
                    observed="frame-ancestors directive absent",
                    implication=(
                        "frame-ancestors is the modern replacement for X-Frame-Options "
                        "to defend against clickjacking attacks."
                    ),
                    remediation="Add \"frame-ancestors 'none'\" or \"frame-ancestors 'self'\".",
                    category="HTTP Security Headers",
                )
            )
        break

    actionable = [f for f in findings if f.severity != Severity.INFORMATIONAL]
    if actionable:
        worst = max(actionable, key=lambda f: f.severity.rank)
        return (
            HeaderResult(
                name=name,
                present=True,
                value=combined_display,
                status=CheckStatus.WEAK,
                severity=worst.severity,
                summary=f"Present with weaknesses: {worst.title}.",
                implication=worst.implication,
                remediation=worst.remediation,
                findings=findings,
            ),
            has_frame_ancestors,
        )

    return (
        HeaderResult(
            name=name,
            present=True,
            value=combined_display,
            status=CheckStatus.PASS,
            severity=None,
            summary="Strong enforcing Content-Security-Policy configured.",
            findings=findings,
        ),
        has_frame_ancestors,
    )


def _evaluate_x_frame_options(
    values: list[str],
    *,
    is_html: bool,
    has_csp_frame_ancestors: bool,
) -> HeaderResult:
    name = "X-Frame-Options"
    if not values:
        if has_csp_frame_ancestors:
            finding = Finding(
                finding_id="HDR-XFO-001",
                title="X-Frame-Options Missing (Covered by CSP frame-ancestors)",
                severity=Severity.INFORMATIONAL,
                component=name,
                observed="Header not present; CSP frame-ancestors is set",
                implication=(
                    "Modern browsers enforce CSP frame-ancestors for clickjacking "
                    "protection. Only legacy browsers (e.g. IE11) still require X-Frame-Options."
                ),
                remediation=(
                    "Optionally add 'X-Frame-Options: DENY' or 'SAMEORIGIN' for legacy "
                    "browser compatibility."
                ),
                category="HTTP Security Headers",
            )
            return HeaderResult(
                name=name,
                present=False,
                value=None,
                status=CheckStatus.INFO,
                severity=Severity.INFORMATIONAL,
                summary="Not set, but clickjacking protection is provided by CSP frame-ancestors.",
                implication=finding.implication,
                remediation=finding.remediation,
                findings=[finding],
            )
        severity = Severity.MEDIUM if is_html else Severity.INFORMATIONAL
        finding = Finding(
            finding_id="HDR-XFO-002",
            title="Missing Clickjacking Protection (X-Frame-Options)",
            severity=severity,
            component=name,
            observed="Header not present and no CSP frame-ancestors directive",
            implication=(
                "Without X-Frame-Options or CSP frame-ancestors, attackers may embed "
                "pages inside invisible iframes to trick users into unintended actions "
                "(clickjacking)."
                if is_html
                else "Non-HTML responses are generally not framed interactively, so risk is low."
            ),
            remediation=(
                "Send 'X-Frame-Options: DENY' (or 'SAMEORIGIN') and CSP "
                "\"frame-ancestors 'none'\" (or 'self')."
            ),
            category="HTTP Security Headers",
            dedup_key="clickjacking_protection",
        )
        return HeaderResult(
            name=name,
            present=False,
            value=None,
            status=CheckStatus.MISSING if is_html else CheckStatus.INFO,
            severity=severity,
            summary=(
                "Missing (and no CSP frame-ancestors directive)."
                if is_html
                else "Missing (low impact on non-HTML response)."
            ),
            implication=finding.implication,
            remediation=finding.remediation,
            findings=[finding],
        )

    value = values[0].strip()
    upper = value.upper()
    if upper in {"DENY", "SAMEORIGIN"}:
        return HeaderResult(
            name=name,
            present=True,
            value=value,
            status=CheckStatus.PASS,
            severity=None,
            summary=f"Properly configured ({upper}).",
        )

    if upper.startswith("ALLOW-FROM"):
        finding = Finding(
            finding_id="HDR-XFO-003",
            title="Deprecated X-Frame-Options ALLOW-FROM Directive",
            severity=Severity.LOW if has_csp_frame_ancestors else Severity.MEDIUM,
            component=name,
            observed=value,
            implication=(
                "ALLOW-FROM is obsolete and ignored by modern Chromium, Firefox, and "
                "Safari browsers, leaving framing unrestricted unless CSP frame-ancestors "
                "is set."
            ),
            remediation=(
                "Replace ALLOW-FROM with CSP \"frame-ancestors <trusted-origins>\"."
            ),
            category="HTTP Security Headers",
            dedup_key="clickjacking_protection",
        )
        return HeaderResult(
            name=name,
            present=True,
            value=value,
            status=CheckStatus.WEAK,
            severity=finding.severity,
            summary="Uses deprecated ALLOW-FROM value unsupported by modern browsers.",
            implication=finding.implication,
            remediation=finding.remediation,
            findings=[finding],
        )

    finding = Finding(
        finding_id="HDR-XFO-004",
        title="Invalid X-Frame-Options Value",
        severity=Severity.LOW if has_csp_frame_ancestors else Severity.MEDIUM,
        component=name,
        observed=value,
        implication=(
            "Unrecognized X-Frame-Options values are ignored by browsers, offering no "
            "clickjacking protection."
        ),
        remediation="Set X-Frame-Options to 'DENY' or 'SAMEORIGIN'.",
        category="HTTP Security Headers",
        dedup_key="clickjacking_protection",
    )
    return HeaderResult(
        name=name,
        present=True,
        value=value,
        status=CheckStatus.WEAK,
        severity=finding.severity,
        summary=f"Invalid value '{value}'.",
        implication=finding.implication,
        remediation=finding.remediation,
        findings=[finding],
    )


def _evaluate_x_content_type_options(values: list[str], *, is_html: bool) -> HeaderResult:
    name = "X-Content-Type-Options"
    if not values:
        severity = Severity.MEDIUM if is_html else Severity.LOW
        finding = Finding(
            finding_id="HDR-XCTO-001",
            title="Missing X-Content-Type-Options Header",
            severity=severity,
            component=name,
            observed="Header not present",
            implication=(
                "Without 'nosniff', browsers may MIME-sniff responses away from the "
                "declared Content-Type, potentially executing uploaded or JSON/text "
                "content as HTML or JavaScript."
            ),
            remediation="Add 'X-Content-Type-Options: nosniff' to all responses.",
            category="HTTP Security Headers",
            dedup_key="x_content_type_options",
        )
        return HeaderResult(
            name=name,
            present=False,
            value=None,
            status=CheckStatus.MISSING,
            severity=severity,
            summary="Missing 'nosniff' protection against MIME-type sniffing.",
            implication=finding.implication,
            remediation=finding.remediation,
            findings=[finding],
        )

    value = values[0].strip()
    if value.lower() == "nosniff":
        return HeaderResult(
            name=name,
            present=True,
            value=value,
            status=CheckStatus.PASS,
            severity=None,
            summary="Properly configured (nosniff).",
        )

    finding = Finding(
        finding_id="HDR-XCTO-002",
        title="Invalid X-Content-Type-Options Value",
        severity=Severity.LOW,
        component=name,
        observed=value,
        implication=(
            "The only valid directive is 'nosniff'; unexpected values are ignored by "
            "browsers."
        ),
        remediation="Set 'X-Content-Type-Options: nosniff'.",
        category="HTTP Security Headers",
        dedup_key="x_content_type_options",
    )
    return HeaderResult(
        name=name,
        present=True,
        value=value,
        status=CheckStatus.WEAK,
        severity=finding.severity,
        summary=f"Invalid value '{value}' (expected 'nosniff').",
        implication=finding.implication,
        remediation=finding.remediation,
        findings=[finding],
    )


def _evaluate_referrer_policy(values: list[str]) -> HeaderResult:
    name = "Referrer-Policy"
    if not values:
        finding = Finding(
            finding_id="HDR-REF-001",
            title="Missing Referrer-Policy Header",
            severity=Severity.LOW,
            component=name,
            observed="Header not present",
            implication=(
                "Modern browsers default to 'strict-origin-when-cross-origin', so acute "
                "risk is low. However, explicitly setting Referrer-Policy ensures "
                "consistent privacy protection across all clients and embeds."
            ),
            remediation=(
                "Add 'Referrer-Policy: strict-origin-when-cross-origin' (or 'no-referrer' "
                "for sensitive routes containing tokens in URLs)."
            ),
            category="HTTP Security Headers",
            dedup_key="referrer_policy",
        )
        return HeaderResult(
            name=name,
            present=False,
            value=None,
            status=CheckStatus.MISSING,
            severity=finding.severity,
            summary="Missing (modern browsers default to strict-origin-when-cross-origin).",
            implication=finding.implication,
            remediation=finding.remediation,
            findings=[finding],
        )

    raw_value = values[-1].strip()
    # Per spec, comma-separated fallback lists are evaluated right-to-left:
    # the last recognized valid policy takes effect.
    tokens = [t.strip().lower() for t in raw_value.split(",") if t.strip()]
    effective: str | None = None
    for token in reversed(tokens):
        if token in _VALID_REFERRER_POLICIES:
            effective = token
            break

    if effective is None:
        finding = Finding(
            finding_id="HDR-REF-002",
            title="Invalid Referrer-Policy Value",
            severity=Severity.LOW,
            component=name,
            observed=raw_value,
            implication="Unrecognized tokens are ignored and fall back to browser defaults.",
            remediation="Use 'strict-origin-when-cross-origin', 'same-origin', or 'no-referrer'.",
            category="HTTP Security Headers",
            dedup_key="referrer_policy",
        )
        return HeaderResult(
            name=name,
            present=True,
            value=raw_value,
            status=CheckStatus.WEAK,
            severity=finding.severity,
            summary=f"Invalid value '{raw_value}'.",
            implication=finding.implication,
            remediation=finding.remediation,
            findings=[finding],
        )

    if effective in _WEAK_REFERRER_POLICIES:
        severity = Severity.MEDIUM if effective == "unsafe-url" else Severity.LOW
        finding = Finding(
            finding_id="HDR-REF-003",
            title=f"Weak Referrer-Policy ({effective})",
            severity=severity,
            component=name,
            observed=raw_value,
            implication=(
                f"Effective policy '{effective}' can leak full URL paths, query parameters, "
                "or origin details to third-party sites (and for 'unsafe-url', even over "
                "HTTPS-to-HTTP navigations)."
            ),
            remediation=(
                "Change Referrer-Policy to 'strict-origin-when-cross-origin', "
                "'same-origin', or 'no-referrer'."
            ),
            category="HTTP Security Headers",
            dedup_key="referrer_policy",
        )
        return HeaderResult(
            name=name,
            present=True,
            value=raw_value,
            status=CheckStatus.WEAK,
            severity=severity,
            summary=f"Weak effective policy '{effective}' may leak referrer data.",
            implication=finding.implication,
            remediation=finding.remediation,
            findings=[finding],
        )

    return HeaderResult(
        name=name,
        present=True,
        value=raw_value,
        status=CheckStatus.PASS,
        severity=None,
        summary=f"Properly configured (effective policy: {effective}).",
    )


def _evaluate_permissions_policy(
    values: list[str],
    legacy_values: list[str],
    *,
    is_html: bool,
) -> HeaderResult:
    name = "Permissions-Policy"
    findings: list[Finding] = []
    if legacy_values:
        findings.append(
            Finding(
                finding_id="HDR-PERM-002",
                title="Deprecated Feature-Policy Header Detected",
                severity=Severity.INFORMATIONAL,
                component="Feature-Policy",
                observed=legacy_values[0][:200],
                implication=(
                    "Feature-Policy has been replaced by Permissions-Policy and is "
                    "deprecated in modern browsers."
                ),
                remediation="Migrate directives to the Permissions-Policy header.",
                category="HTTP Security Headers",
            )
        )

    if not values:
        severity = Severity.LOW if is_html else Severity.INFORMATIONAL
        finding = Finding(
            finding_id="HDR-PERM-001",
            title="Missing Permissions-Policy Header",
            severity=severity,
            component=name,
            observed="Header not present",
            implication=(
                "Without Permissions-Policy, embedded third-party frames may request "
                "sensitive browser APIs (camera, microphone, geolocation, payment) unless "
                "otherwise restricted."
            ),
            remediation=(
                "Add a minimal Permissions-Policy disabling unused APIs, e.g. "
                "'Permissions-Policy: camera=(), microphone=(), geolocation=()'."
            ),
            category="HTTP Security Headers",
            dedup_key="permissions_policy",
        )
        findings.append(finding)
        return HeaderResult(
            name=name,
            present=False,
            value=None,
            status=CheckStatus.MISSING if is_html else CheckStatus.INFO,
            severity=severity,
            summary=(
                "Missing; sensitive browser features are not explicitly restricted."
                if is_html
                else "Missing (lower impact on non-HTML response)."
            ),
            implication=finding.implication,
            remediation=finding.remediation,
            findings=findings,
        )

    value = ", ".join(values).strip()
    wildcard_sensitive: list[str] = []
    for entry in value.split(","):
        if "=" not in entry:
            continue
        feature, allowlist = entry.split("=", 1)
        feature_name = feature.strip().lower()
        allowlist_clean = allowlist.strip()
        if feature_name in _SENSITIVE_PERMISSIONS_FEATURES and allowlist_clean == "*":
            wildcard_sensitive.append(feature_name)

    if wildcard_sensitive:
        finding = Finding(
            finding_id="HDR-PERM-003",
            title="Overly Permissive Permissions-Policy Wildcard",
            severity=Severity.LOW,
            component=name,
            observed=value,
            implication=(
                f"Wildcard '*' grants all origins/iframes access to sensitive browser "
                f"features: {', '.join(wildcard_sensitive)}."
            ),
            remediation=(
                "Restrict sensitive features to '()' (disabled) or '(self)' unless "
                "specific third-party origins require access."
            ),
            category="HTTP Security Headers",
            dedup_key="permissions_policy",
        )
        findings.append(finding)
        return HeaderResult(
            name=name,
            present=True,
            value=value,
            status=CheckStatus.WEAK,
            severity=finding.severity,
            summary=f"Wildcard '*' enabled for sensitive feature(s): {', '.join(wildcard_sensitive)}.",
            implication=finding.implication,
            remediation=finding.remediation,
            findings=findings,
        )

    return HeaderResult(
        name=name,
        present=True,
        value=value,
        status=CheckStatus.PASS,
        severity=None,
        summary="Permissions-Policy configured.",
        findings=findings,
    )


def _evaluate_coop(values: list[str], *, is_html: bool) -> HeaderResult:
    name = "Cross-Origin-Opener-Policy"
    valid = {"same-origin", "same-origin-allow-popups", "noopener-allow-popups", "unsafe-none"}
    if not values:
        return HeaderResult(
            name=name,
            present=False,
            value=None,
            status=CheckStatus.INFO,
            severity=Severity.INFORMATIONAL,
            summary=(
                "Not set (optional hardening; verify OAuth/popup flows before enabling)."
            ),
            implication=(
                "Without COOP, cross-origin windows opened by this site may share a "
                "browsing context group. Note that enabling 'same-origin' can break "
                "OAuth popups and cross-window integrations."
            ),
            remediation=(
                "Where compatible with application flows, set "
                "'Cross-Origin-Opener-Policy: same-origin' or 'same-origin-allow-popups'."
            ),
            findings=[
                Finding(
                    finding_id="HDR-COOP-001",
                    title="Cross-Origin-Opener-Policy (COOP) Not Set",
                    severity=Severity.INFORMATIONAL,
                    component=name,
                    observed="Header not present",
                    implication=(
                        "COOP isolates top-level browsing contexts against cross-window "
                        "side-channel attacks (e.g. Spectre). It is recommended for "
                        "high-security HTML apps, though not mandatory for all sites."
                        if is_html
                        else "COOP primarily applies to HTML top-level documents."
                    ),
                    remediation=(
                        "Consider 'Cross-Origin-Opener-Policy: same-origin' or "
                        "'same-origin-allow-popups' after testing popup/OAuth workflows."
                    ),
                    category="HTTP Security Headers",
                )
            ],
        )

    value = values[0].strip()
    lowered = value.split(";", 1)[0].strip().lower()
    if lowered not in valid:
        finding = Finding(
            finding_id="HDR-COOP-002",
            title="Invalid Cross-Origin-Opener-Policy Value",
            severity=Severity.LOW,
            component=name,
            observed=value,
            implication="Unrecognized COOP values are ignored by browsers.",
            remediation="Use 'same-origin', 'same-origin-allow-popups', or 'unsafe-none'.",
            category="HTTP Security Headers",
            dedup_key="coop",
        )
        return HeaderResult(
            name=name,
            present=True,
            value=value,
            status=CheckStatus.WEAK,
            severity=Severity.LOW,
            summary=f"Invalid COOP value '{value}'.",
            implication=finding.implication,
            remediation=finding.remediation,
            findings=[finding],
        )
    if lowered == "unsafe-none":
        return HeaderResult(
            name=name,
            present=True,
            value=value,
            status=CheckStatus.INFO,
            severity=Severity.INFORMATIONAL,
            summary="Set to 'unsafe-none' (default browser behavior; no process isolation).",
            implication="Explicitly allows cross-origin window sharing.",
            remediation="Consider 'same-origin-allow-popups' or 'same-origin' if feasible.",
        )
    return HeaderResult(
        name=name,
        present=True,
        value=value,
        status=CheckStatus.PASS,
        severity=None,
        summary=f"Configured ({lowered}).",
    )


def _evaluate_corp(values: list[str]) -> HeaderResult:
    name = "Cross-Origin-Resource-Policy"
    valid = {"same-origin", "same-site", "cross-origin"}
    if not values:
        return HeaderResult(
            name=name,
            present=False,
            value=None,
            status=CheckStatus.INFO,
            severity=Severity.INFORMATIONAL,
            summary="Not set (optional defense-in-depth against cross-origin reads).",
            implication=(
                "Without CORP, resources rely on CORS and browser heuristics to limit "
                "cross-origin embedding. Public CDNs and embeddable assets intentionally "
                "allow cross-origin loads."
            ),
            remediation=(
                "For private resources, consider 'Cross-Origin-Resource-Policy: "
                "same-origin' or 'same-site'."
            ),
            findings=[
                Finding(
                    finding_id="HDR-CORP-001",
                    title="Cross-Origin-Resource-Policy (CORP) Not Set",
                    severity=Severity.INFORMATIONAL,
                    component=name,
                    observed="Header not present",
                    implication=(
                        "CORP helps mitigate speculative side-channel leaks by preventing "
                        "other origins from loading resources as subresources."
                    ),
                    remediation=(
                        "Apply 'same-origin' or 'same-site' on sensitive endpoints; use "
                        "'cross-origin' only on resources meant for public embedding."
                    ),
                    category="HTTP Security Headers",
                )
            ],
        )

    value = values[0].strip()
    lowered = value.lower()
    if lowered not in valid:
        finding = Finding(
            finding_id="HDR-CORP-002",
            title="Invalid Cross-Origin-Resource-Policy Value",
            severity=Severity.LOW,
            component=name,
            observed=value,
            implication="Unrecognized CORP values are ignored by browsers.",
            remediation="Set CORP to 'same-origin', 'same-site', or 'cross-origin'.",
            category="HTTP Security Headers",
            dedup_key="corp",
        )
        return HeaderResult(
            name=name,
            present=True,
            value=value,
            status=CheckStatus.WEAK,
            severity=Severity.LOW,
            summary=f"Invalid CORP value '{value}'.",
            implication=finding.implication,
            remediation=finding.remediation,
            findings=[finding],
        )
    if lowered == "cross-origin":
        return HeaderResult(
            name=name,
            present=True,
            value=value,
            status=CheckStatus.INFO,
            severity=Severity.INFORMATIONAL,
            summary="Configured as 'cross-origin' (verify intentional for public resources).",
        )
    return HeaderResult(
        name=name,
        present=True,
        value=value,
        status=CheckStatus.PASS,
        severity=None,
        summary=f"Configured ({lowered}).",
    )


def _evaluate_coep(values: list[str]) -> HeaderResult:
    name = "Cross-Origin-Embedder-Policy"
    valid = {"require-corp", "credentialless", "unsafe-none"}
    if not values:
        return HeaderResult(
            name=name,
            present=False,
            value=None,
            status=CheckStatus.INFO,
            severity=Severity.INFORMATIONAL,
            summary=(
                "Not set (optional; only required for cross-origin isolation such as "
                "SharedArrayBuffer)."
            ),
            implication=(
                "COEP blocks third-party embeds/resources that lack explicit CORP/CORS "
                "headers. Leaving it unset is normal unless cross-origin isolation is needed."
            ),
            remediation=(
                "If cross-origin isolation is required, test and deploy "
                "'Cross-Origin-Embedder-Policy: require-corp' or 'credentialless' "
                "alongside COOP."
            ),
            findings=[
                Finding(
                    finding_id="HDR-COEP-001",
                    title="Cross-Origin-Embedder-Policy (COEP) Not Set",
                    severity=Severity.INFORMATIONAL,
                    component=name,
                    observed="Header not present",
                    implication=(
                        "Missing COEP prevents full cross-origin isolation; however, "
                        "enabling it without verifying third-party resources breaks embeds."
                    ),
                    remediation=(
                        "Deploy COEP ('require-corp' or 'credentialless') only after "
                        "confirming all external resources opt in with CORS or CORP."
                    ),
                    category="HTTP Security Headers",
                )
            ],
        )

    value = values[0].strip()
    lowered = value.split(";", 1)[0].strip().lower()
    if lowered not in valid:
        finding = Finding(
            finding_id="HDR-COEP-002",
            title="Invalid Cross-Origin-Embedder-Policy Value",
            severity=Severity.LOW,
            component=name,
            observed=value,
            implication="Unrecognized COEP values are ignored by browsers.",
            remediation="Use 'require-corp', 'credentialless', or 'unsafe-none'.",
            category="HTTP Security Headers",
            dedup_key="coep",
        )
        return HeaderResult(
            name=name,
            present=True,
            value=value,
            status=CheckStatus.WEAK,
            severity=Severity.LOW,
            summary=f"Invalid COEP value '{value}'.",
            implication=finding.implication,
            remediation=finding.remediation,
            findings=[finding],
        )
    if lowered == "unsafe-none":
        return HeaderResult(
            name=name,
            present=True,
            value=value,
            status=CheckStatus.INFO,
            severity=Severity.INFORMATIONAL,
            summary="Set to 'unsafe-none' (no cross-origin embedder isolation).",
        )
    return HeaderResult(
        name=name,
        present=True,
        value=value,
        status=CheckStatus.PASS,
        severity=None,
        summary=f"Configured ({lowered}).",
    )


def analyze_headers(
    headers: Mapping[str, str],
    *,
    is_https: bool,
    content_type: str | None = None,
    raw_headers: list[tuple[str, str]] | None = None,
) -> tuple[list[HeaderResult], list[Finding]]:
    """Evaluate all 9 HTTP security headers with application-context awareness.

    Returns ``(header_results, findings)``.
    """
    lookup = _normalize_header_lookup(headers, raw_headers)
    is_html = _is_html_context(content_type)

    hsts_res = _evaluate_hsts(lookup.get("strict-transport-security", []), is_https=is_https)
    csp_res, has_frame_ancestors = _evaluate_csp(
        lookup.get("content-security-policy", []),
        lookup.get("content-security-policy-report-only", []),
        is_html=is_html,
    )
    xfo_res = _evaluate_x_frame_options(
        lookup.get("x-frame-options", []),
        is_html=is_html,
        has_csp_frame_ancestors=has_frame_ancestors,
    )
    xcto_res = _evaluate_x_content_type_options(
        lookup.get("x-content-type-options", []),
        is_html=is_html,
    )
    ref_res = _evaluate_referrer_policy(lookup.get("referrer-policy", []))
    perm_res = _evaluate_permissions_policy(
        lookup.get("permissions-policy", []),
        lookup.get("feature-policy", []),
        is_html=is_html,
    )
    coop_res = _evaluate_coop(
        lookup.get("cross-origin-opener-policy", []),
        is_html=is_html,
    )
    corp_res = _evaluate_corp(lookup.get("cross-origin-resource-policy", []))
    coep_res = _evaluate_coep(lookup.get("cross-origin-embedder-policy", []))

    results = [
        hsts_res,
        csp_res,
        xfo_res,
        xcto_res,
        ref_res,
        perm_res,
        coop_res,
        corp_res,
        coep_res,
    ]
    findings = [finding for res in results for finding in res.findings]
    return results, findings
