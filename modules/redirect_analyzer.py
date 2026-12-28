"""Redirect chain inspection, SSRF hop validation, and HTTP-to-HTTPS checks."""

from __future__ import annotations

import logging
from typing import Callable
from urllib.parse import urljoin, urlunsplit

import requests

from modules.http_analyzer import DEFAULT_TIMEOUT, HTTPFetchError, HTTPResponseData, fetch_single
from modules.models import Finding, RedirectHop, RedirectResult, Severity
from modules.url_validator import (
    UnsafeTargetError,
    URLValidationError,
    ValidatedTarget,
    validate_url,
)

logger = logging.getLogger(__name__)

REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})
PERMANENT_REDIRECT_CODES = frozenset({301, 308})
DEFAULT_MAX_REDIRECTS = 10
EXCESSIVE_REDIRECT_THRESHOLD = 3

FetcherFunc = Callable[[str], HTTPResponseData]


def follow_redirects(
    initial_target: ValidatedTarget,
    session: requests.Session | None = None,
    *,
    timeout: float = DEFAULT_TIMEOUT,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    allow_private: bool = False,
    check_http_upgrade: bool = True,
    fetcher: FetcherFunc | None = None,
) -> tuple[RedirectResult, HTTPResponseData | None]:
    """Follow HTTP redirects manually with per-hop SSRF validation and loop detection.

    Returns ``(RedirectResult, final_http_response)``. If the initial request fails,
    ``final_http_response`` is ``None`` and ``HTTPFetchError`` is re-raised unless
    blocked during a redirect hop (in which case the redirect result records the block).
    """
    if fetcher is None:
        if session is None:
            raise ValueError("Either 'session' or 'fetcher' must be provided.")

        def _default_fetcher(url: str) -> HTTPResponseData:
            return fetch_single(session, url, timeout=timeout)

        fetch_fn = _default_fetcher
    else:
        fetch_fn = fetcher

    result = RedirectResult(
        initial_url=initial_target.normalized_url,
        final_url=initial_target.normalized_url,
    )

    current_target = initial_target
    seen_urls: set[str] = {initial_target.normalized_url}
    last_response: HTTPResponseData | None = None
    previous_scheme = initial_target.scheme

    for step in range(1, max_redirects + 2):
        response = fetch_fn(current_target.normalized_url)
        last_response = response
        result.final_url = current_target.normalized_url

        location = response.get_header("Location")
        resolved_ip = current_target.resolved_ips[0] if current_target.resolved_ips else None

        if response.status_code not in REDIRECT_STATUS_CODES or not location:
            result.hops.append(
                RedirectHop(
                    step=step,
                    url=current_target.normalized_url,
                    status_code=response.status_code,
                    location=location,
                    resolved_ip=resolved_ip,
                )
            )
            break

        # Handle redirect hop.
        result.hops.append(
            RedirectHop(
                step=step,
                url=current_target.normalized_url,
                status_code=response.status_code,
                location=location,
                resolved_ip=resolved_ip,
            )
        )

        if step > max_redirects:
            result.max_redirects_exceeded = True
            result.findings.append(
                Finding(
                    finding_id="RED-003",
                    title="Maximum Redirect Limit Exceeded",
                    severity=Severity.MEDIUM,
                    component="Redirect Chain",
                    observed=f"Exceeded {max_redirects} consecutive redirects (last Location: {location})",
                    implication=(
                        "Excessive redirects degrade availability, complicate client security "
                        "checks, and may indicate a misconfigured routing rule or redirect loop."
                    ),
                    remediation=(
                        "Simplify routing rules so clients reach the final destination "
                        "in 1-2 redirects."
                    ),
                    category="Redirects & Transport",
                    dedup_key="redirect_chain_health",
                )
            )
            break

        next_raw_url = urljoin(current_target.normalized_url, location.strip())

        # Validate redirect destination BEFORE sending any request (SSRF protection).
        try:
            next_target = validate_url(next_raw_url, allow_private=allow_private)
        except UnsafeTargetError as exc:
            logger.warning(
                "Blocked unsafe redirect %s -> %s: %s",
                current_target.normalized_url,
                next_raw_url,
                exc,
            )
            result.blocked_redirect = True
            result.block_reason = str(exc)
            result.hops.append(
                RedirectHop(
                    step=step + 1,
                    url=next_raw_url,
                    status_code=None,
                    resolved_ip=exc.blocked_ip,
                    blocked=True,
                    block_reason=str(exc),
                )
            )
            result.findings.append(
                Finding(
                    finding_id="RED-001",
                    title="Redirect Points to Restricted or Private Address",
                    severity=Severity.HIGH,
                    component="Redirect Chain",
                    observed=f"{current_target.normalized_url} -> {next_raw_url} ({exc})",
                    implication=(
                        "Redirects pointing to internal, loopback, link-local, or cloud "
                        "metadata addresses pose Server-Side Request Forgery (SSRF) risks "
                        "and leak internal topology if exposed to external users."
                    ),
                    remediation=(
                        "Ensure public endpoints only redirect to validated, publicly "
                        "routable HTTPS destinations and validate redirect targets "
                        "against an allowlist."
                    ),
                    category="Redirects & Transport",
                    dedup_key="unsafe_redirect",
                )
            )
            last_response = None
            break
        except URLValidationError as exc:
            logger.warning(
                "Blocked invalid redirect %s -> %s: %s",
                current_target.normalized_url,
                next_raw_url,
                exc,
            )
            result.blocked_redirect = True
            result.block_reason = str(exc)
            result.hops.append(
                RedirectHop(
                    step=step + 1,
                    url=next_raw_url,
                    status_code=None,
                    blocked=True,
                    block_reason=str(exc),
                )
            )
            result.findings.append(
                Finding(
                    finding_id="RED-002",
                    title="Redirect Uses Invalid URL or Unsupported Scheme",
                    severity=Severity.HIGH,
                    component="Redirect Chain",
                    observed=f"{current_target.normalized_url} -> {next_raw_url} ({exc})",
                    implication=(
                        "Redirects to non-HTTP(S) schemes or malformed URLs can facilitate "
                        "open-redirect abuse, protocol handler attacks, or client errors."
                    ),
                    remediation=(
                        "Restrict redirect Location headers strictly to valid http:// or "
                        "https:// URLs on expected hosts."
                    ),
                    category="Redirects & Transport",
                    dedup_key="unsafe_redirect",
                )
            )
            last_response = None
            break

        # Detect redirect loop.
        if next_target.normalized_url in seen_urls:
            result.loop_detected = True
            result.final_url = next_target.normalized_url
            result.hops.append(
                RedirectHop(
                    step=step + 1,
                    url=next_target.normalized_url,
                    status_code=None,
                    resolved_ip=next_target.resolved_ips[0] if next_target.resolved_ips else None,
                    blocked=True,
                    block_reason="Redirect loop detected",
                )
            )
            result.findings.append(
                Finding(
                    finding_id="RED-004",
                    title="Redirect Loop Detected",
                    severity=Severity.MEDIUM,
                    component="Redirect Chain",
                    observed=(
                        f"{current_target.normalized_url} redirected back to "
                        f"{next_target.normalized_url}"
                    ),
                    implication=(
                        "A redirect loop prevents legitimate users and security controls "
                        "from reaching the application, causing denial of service."
                    ),
                    remediation=(
                        "Review web server, reverse proxy, and CDN redirect rules "
                        "(especially HTTPS enforcement and trailing-slash normalization) "
                        "to remove circular redirects."
                    ),
                    category="Redirects & Transport",
                    dedup_key="redirect_chain_health",
                )
            )
            break

        # Detect HTTPS -> HTTP downgrade.
        if previous_scheme == "https" and next_target.scheme == "http":
            result.downgrade_detected = True
            result.findings.append(
                Finding(
                    finding_id="RED-005",
                    title="HTTPS-to-HTTP Redirect Downgrade",
                    severity=Severity.HIGH,
                    component="Redirect Chain",
                    observed=f"{current_target.normalized_url} -> {next_target.normalized_url}",
                    implication=(
                        "Redirecting from an encrypted HTTPS URL to plaintext HTTP strips "
                        "transport encryption, enabling eavesdropping, session hijacking, "
                        "and active man-in-the-middle tampering."
                    ),
                    remediation=(
                        "Configure all redirect targets to remain on HTTPS and deploy "
                        "Strict-Transport-Security (HSTS) once HTTPS works across all hosts."
                    ),
                    category="TLS & HTTPS Enforcement",
                    dedup_key="https_enforcement",
                )
            )

        seen_urls.add(next_target.normalized_url)
        result.redirect_count += 1
        previous_scheme = next_target.scheme
        current_target = next_target

    # Flag overly long (non-looping) chains.
    if (
        not result.loop_detected
        and not result.max_redirects_exceeded
        and result.redirect_count > EXCESSIVE_REDIRECT_THRESHOLD
    ):
        result.findings.append(
            Finding(
                finding_id="RED-006",
                title="Long Redirect Chain",
                severity=Severity.LOW,
                component="Redirect Chain",
                observed=f"{result.redirect_count} redirects before reaching final URL",
                implication=(
                    "Multiple intermediate redirects increase latency and broaden the "
                    "attack surface if any intermediate hop lacks HTTPS or HSTS."
                ),
                remediation=(
                    "Collapse redundant redirect hops so clients transition directly "
                    "to the canonical HTTPS URL."
                ),
                category="Redirects & Transport",
                dedup_key="redirect_chain_health",
            )
        )

    # Evaluate HTTP-to-HTTPS enforcement.
    _evaluate_http_to_https(
        initial_target=initial_target,
        result=result,
        fetch_fn=fetch_fn,
        allow_private=allow_private,
        check_http_upgrade=check_http_upgrade,
    )

    return result, last_response


def _evaluate_http_to_https(
    initial_target: ValidatedTarget,
    result: RedirectResult,
    *,
    fetch_fn: FetcherFunc,
    allow_private: bool,
    check_http_upgrade: bool,
) -> None:
    """Assess whether HTTP traffic is cleanly upgraded to HTTPS."""
    if initial_target.scheme == "http":
        result.http_to_https_checked = True
        if result.final_url.startswith("https://") and not result.blocked_redirect:
            result.http_to_https_enforced = True
            first_hop = result.hops[0] if result.hops else None
            if first_hop and first_hop.status_code in PERMANENT_REDIRECT_CODES:
                result.http_to_https_status = (
                    f"Enforced via permanent redirect ({first_hop.status_code})"
                )
            else:
                code = first_hop.status_code if first_hop else "unknown"
                result.http_to_https_status = (
                    f"Enforced via temporary redirect ({code})"
                )
                result.findings.append(
                    Finding(
                        finding_id="RED-007",
                        title="Temporary Redirect Used for HTTP-to-HTTPS Upgrade",
                        severity=Severity.LOW,
                        component="HTTP-to-HTTPS Redirect",
                        observed=f"HTTP redirect returned status {code} instead of 301/308",
                        implication=(
                            "Temporary redirects (302/303/307) are not cached permanently by "
                            "browsers, increasing exposure to SSL-stripping on repeat visits."
                        ),
                        remediation=(
                            "Use a permanent redirect (301 or 308) from HTTP to HTTPS and "
                            "configure HSTS."
                        ),
                        category="Redirects & Transport",
                        dedup_key="http_redirect_permanence",
                    )
                )
        elif not result.blocked_redirect and not result.loop_detected:
            result.http_to_https_enforced = False
            result.http_to_https_status = "Not enforced (remained on plaintext HTTP)"
            result.findings.append(
                Finding(
                    finding_id="RED-008",
                    title="HTTPS Not Enforced on HTTP Endpoint",
                    severity=Severity.HIGH,
                    component="HTTP-to-HTTPS Redirect",
                    observed=f"Final URL remained plaintext HTTP: {result.final_url}",
                    implication=(
                        "Traffic served over unencrypted HTTP can be intercepted, modified, "
                        "or downgraded by network attackers, exposing credentials, cookies, "
                        "and sensitive content."
                    ),
                    remediation=(
                        "Serve the site exclusively over HTTPS with a valid TLS certificate "
                        "and configure port 80 to respond with a 301/308 redirect to HTTPS."
                    ),
                    category="TLS & HTTPS Enforcement",
                    dedup_key="https_enforcement",
                )
            )
        else:
            result.http_to_https_enforced = None
            result.http_to_https_status = "Inconclusive (redirect blocked or looped)"
        return

    # If the user supplied https:// on the default port 443, passively probe http:// port 80
    # to confirm HTTP-to-HTTPS redirection (skip non-standard ports).
    if not check_http_upgrade or initial_target.port != 443:
        result.http_to_https_checked = False
        result.http_to_https_status = (
            "Skipped (non-standard HTTPS port)" if initial_target.port != 443 else "Skipped"
        )
        return

    host_display = (
        f"[{initial_target.hostname}]"
        if ":" in initial_target.hostname
        else initial_target.hostname
    )
    http_probe_url = urlunsplit(("http", host_display, initial_target.path_and_query.split("?", 1)[0], "", ""))
    try:
        http_target = validate_url(http_probe_url, allow_private=allow_private)
    except (URLValidationError, UnsafeTargetError) as exc:
        result.http_to_https_checked = False
        result.http_to_https_status = f"Skipped (validation failed: {exc})"
        return

    result.http_to_https_checked = True
    try:
        probe_resp = fetch_fn(http_target.normalized_url)
    except HTTPFetchError as exc:
        logger.debug("HTTP-to-HTTPS probe failed for %s: %s", http_probe_url, exc)
        result.http_to_https_enforced = None
        result.http_to_https_status = "HTTP port 80 unreachable or timed out (HTTPS-only or filtered)"
        result.findings.append(
            Finding(
                finding_id="RED-009",
                title="HTTP Port 80 Did Not Respond During Redirect Check",
                severity=Severity.INFORMATIONAL,
                component="HTTP-to-HTTPS Redirect",
                observed=f"Probe to {http_probe_url} failed: {exc}",
                implication=(
                    "Port 80 may be intentionally closed (HTTPS-only), which is acceptable, "
                    "though users typing bare domains without 'https://' rely on HSTS or "
                    "browser HTTPS-First modes."
                ),
                remediation=(
                    "If HTTP convenience redirects are desired, redirect port 80 with 301 "
                    "to HTTPS and ensure HSTS is enabled."
                ),
                category="Redirects & Transport",
            )
        )
        return

    location = probe_resp.get_header("Location")
    if probe_resp.status_code in REDIRECT_STATUS_CODES and location:
        dest = urljoin(http_probe_url, location.strip())
        if dest.lower().startswith("https://"):
            result.http_to_https_enforced = True
            if probe_resp.status_code in PERMANENT_REDIRECT_CODES:
                result.http_to_https_status = (
                    f"Enforced via permanent redirect ({probe_resp.status_code} -> {dest})"
                )
            else:
                result.http_to_https_status = (
                    f"Enforced via temporary redirect ({probe_resp.status_code} -> {dest})"
                )
                result.findings.append(
                    Finding(
                        finding_id="RED-007",
                        title="Temporary Redirect Used for HTTP-to-HTTPS Upgrade",
                        severity=Severity.LOW,
                        component="HTTP-to-HTTPS Redirect",
                        observed=f"{http_probe_url} returned {probe_resp.status_code} -> {dest}",
                        implication=(
                            "Temporary redirects (302/303/307) are not permanently cached "
                            "by browsers, leaving a window for SSL-stripping attacks."
                        ),
                        remediation=(
                            "Switch the HTTP-to-HTTPS redirect to a permanent 301 or 308 "
                            "status code."
                        ),
                        category="Redirects & Transport",
                        dedup_key="http_redirect_permanence",
                    )
                )
        else:
            result.http_to_https_enforced = False
            result.http_to_https_status = (
                f"Redirects to non-HTTPS destination ({probe_resp.status_code} -> {dest})"
            )
            result.findings.append(
                Finding(
                    finding_id="RED-010",
                    title="HTTP Endpoint Does Not Redirect Directly to HTTPS",
                    severity=Severity.MEDIUM,
                    component="HTTP-to-HTTPS Redirect",
                    observed=f"{http_probe_url} returned {probe_resp.status_code} -> {dest}",
                    implication=(
                        "Redirecting HTTP traffic to another HTTP URL exposes users to "
                        "network interception on the extra unencrypted hop."
                    ),
                    remediation=(
                        "Redirect HTTP requests directly to the canonical HTTPS URL with "
                        "status 301 or 308."
                    ),
                    category="TLS & HTTPS Enforcement",
                    dedup_key="http_direct_https_redirect",
                )
            )
    elif 200 <= probe_resp.status_code < 300:
        result.http_to_https_enforced = False
        result.http_to_https_status = (
            f"Not enforced (port 80 returned {probe_resp.status_code} without redirecting)"
        )
        result.findings.append(
            Finding(
                finding_id="RED-008",
                title="HTTP Endpoint Serves Content Without Redirecting to HTTPS",
                severity=Severity.HIGH,
                component="HTTP-to-HTTPS Redirect",
                observed=f"{http_probe_url} returned HTTP {probe_resp.status_code} without HTTPS redirect",
                implication=(
                    "Users connecting over HTTP receive plaintext responses without being "
                    "upgraded to HTTPS, exposing traffic to eavesdropping and tampering."
                ),
                remediation=(
                    "Configure port 80 to issue a 301/308 redirect to the equivalent HTTPS "
                    "URL and enable HSTS."
                ),
                category="TLS & HTTPS Enforcement",
                dedup_key="https_enforcement",
            )
        )
    else:
        result.http_to_https_enforced = None
        result.http_to_https_status = (
            f"Unclear (port 80 returned HTTP {probe_resp.status_code})"
        )
