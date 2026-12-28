"""Cookie security attribute evaluation with strict value redaction."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

from modules.models import CheckStatus, CookieResult, Finding, Severity

REDACTED_VALUE = "[REDACTED]"

_SENSITIVE_NAME_RE = re.compile(
    r"(?:^|[_\-\.])(?:sess(?:ion)?|sid|phpsessid|jsessionid|aspsessionid|"
    r"asp\.net_sessionid|connect\.sid|auth|token|jwt|id_token|access_token|"
    r"refresh_token|remember|login|user_token|bearer|api[_\-]?key)(?:$|[_\-\.])|"
    r"sessionid|phpsessid|jsessionid|auth_token|__host-|__secure-",
    re.IGNORECASE,
)

_CSRF_NAME_RE = re.compile(r"csrf|xsrf", re.IGNORECASE)

_LONG_LIFETIME_DAYS = 30
_EXCESSIVE_LIFETIME_DAYS = 365


def _parse_set_cookie(raw_header: str) -> tuple[str, dict[str, str | bool]] | None:
    """Parse a raw ``Set-Cookie`` header while immediately discarding its value."""
    if not raw_header or "=" not in raw_header:
        return None

    parts = raw_header.split(";")
    name_value = parts[0].strip()
    if "=" not in name_value:
        return None

    name, _discarded_value = name_value.split("=", 1)
    name = name.strip()
    # Explicitly drop raw value so it never enters logs, models, or reports.
    del _discarded_value

    if not name:
        return None

    attrs: dict[str, str | bool] = {}
    for attr in parts[1:]:
        token = attr.strip()
        if not token:
            continue
        if "=" in token:
            key, val = token.split("=", 1)
            attrs[key.strip().lower()] = val.strip()
        else:
            attrs[token.lower()] = True

    return name, attrs


def _parse_expires(expires_raw: str | None) -> datetime | None:
    if not expires_raw:
        return None
    try:
        dt = parsedate_to_datetime(expires_raw)
    except (TypeError, ValueError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _is_deletion_cookie(
    max_age: int | None,
    expires_dt: datetime | None,
    now: datetime,
) -> bool:
    if max_age is not None and max_age <= 0:
        return True
    if expires_dt is not None and expires_dt <= now:
        return True
    return False


def analyze_cookies(
    set_cookie_headers: list[str],
    *,
    is_https: bool,
    target_host: str | None = None,
    now: datetime | None = None,
) -> tuple[list[CookieResult], list[Finding]]:
    """Analyze raw ``Set-Cookie`` headers without storing or exposing cookie values.

    Returns ``(cookie_results, findings)``.
    """
    current_time = now or datetime.now(timezone.utc)
    results: list[CookieResult] = []
    findings: list[Finding] = []

    for raw_header in set_cookie_headers:
        parsed = _parse_set_cookie(raw_header)
        if parsed is None:
            continue
        name, attrs = parsed

        secure = bool(attrs.get("secure", False))
        http_only = bool(attrs.get("httponly", False))
        partitioned = bool(attrs.get("partitioned", False))
        same_site_raw = attrs.get("samesite")
        same_site = str(same_site_raw).strip() if isinstance(same_site_raw, str) else None
        domain_raw = attrs.get("domain")
        domain = str(domain_raw).strip() if isinstance(domain_raw, str) else None
        path_raw = attrs.get("path")
        path = str(path_raw).strip() if isinstance(path_raw, str) else None
        expires_raw = attrs.get("expires")
        expires = str(expires_raw).strip() if isinstance(expires_raw, str) else None

        max_age: int | None = None
        max_age_raw = attrs.get("max-age")
        if isinstance(max_age_raw, str):
            try:
                max_age = int(max_age_raw.strip())
            except ValueError:
                max_age = None

        expires_dt = _parse_expires(expires)
        is_deletion = _is_deletion_cookie(max_age, expires_dt, current_time)
        is_csrf = bool(_CSRF_NAME_RE.search(name))
        is_sensitive = bool(_SENSITIVE_NAME_RE.search(name)) and not is_csrf

        cookie_findings: list[Finding] = []
        issues: list[str] = []

        # Skip harsh penalties for cookies explicitly being deleted by the server.
        if is_deletion:
            results.append(
                CookieResult(
                    name=name,
                    redacted_value=REDACTED_VALUE,
                    secure=secure,
                    http_only=http_only,
                    same_site=same_site,
                    domain=domain,
                    path=path,
                    expires=expires,
                    max_age=max_age,
                    partitioned=partitioned,
                    is_sensitive_name=is_sensitive,
                    status=CheckStatus.INFO,
                    issues=["Cookie is expired/deleted (Max-Age<=0 or past Expires)."],
                )
            )
            continue

        # 1. Cookie prefix validation (__Host-, __Secure-)
        lower_name = name.lower()
        if lower_name.startswith("__host-"):
            if not secure or path != "/" or domain is not None:
                issues.append("__Host- cookie prefix requirements violated")
                cookie_findings.append(
                    Finding(
                        finding_id="CK-PFX-001",
                        title=f"Invalid __Host- Prefix Attributes on Cookie '{name}'",
                        severity=Severity.MEDIUM,
                        component=f"Cookie: {name}",
                        observed=f"Secure={secure}, Path={path or '(unset)'}, Domain={domain or '(unset)'}",
                        implication=(
                            "Browsers reject __Host- cookies unless Secure is set, "
                            "Path is '/', and Domain is omitted."
                        ),
                        remediation="Set Secure, Path=/, and omit Domain for __Host- cookies.",
                        category="Cookie Security",
                        dedup_key="cookie_prefix",
                    )
                )
        elif lower_name.startswith("__secure-") and not secure:
            issues.append("__Secure- cookie missing Secure attribute")
            cookie_findings.append(
                Finding(
                    finding_id="CK-PFX-002",
                    title=f"Invalid __Secure- Prefix Attributes on Cookie '{name}'",
                    severity=Severity.MEDIUM,
                    component=f"Cookie: {name}",
                    observed="Secure=False",
                    implication="Browsers reject __Secure- cookies without the Secure flag.",
                    remediation="Add the Secure attribute to __Secure- cookies.",
                    category="Cookie Security",
                    dedup_key="cookie_prefix",
                )
            )

        # 2. Secure attribute check
        if not secure:
            if not is_https and is_sensitive:
                sev = Severity.HIGH
            elif is_sensitive:
                sev = Severity.HIGH
            else:
                sev = Severity.MEDIUM
            issues.append("Missing Secure flag")
            cookie_findings.append(
                Finding(
                    finding_id="CK-SEC-001",
                    title=f"Cookie '{name}' Missing Secure Attribute",
                    severity=sev,
                    component=f"Cookie: {name}",
                    observed=f"value={REDACTED_VALUE}; Secure=False (HTTPS={is_https})",
                    implication=(
                        "Without the Secure flag, browsers may transmit this cookie over "
                        "unencrypted HTTP connections, enabling session hijacking or "
                        "credential exposure via network interception."
                    ),
                    remediation="Add the 'Secure' attribute and serve the site over HTTPS.",
                    category="Cookie Security",
                    dedup_key="cookie_secure_sensitive" if is_sensitive else "cookie_secure_general",
                )
            )

        # 3. HttpOnly attribute check (contextual for CSRF tokens)
        if not http_only:
            if is_csrf:
                issues.append("Missing HttpOnly (often intentional for CSRF double-submit cookies)")
                cookie_findings.append(
                    Finding(
                        finding_id="CK-HTTP-002",
                        title=f"CSRF Cookie '{name}' Accessible to JavaScript",
                        severity=Severity.INFORMATIONAL,
                        component=f"Cookie: {name}",
                        observed=f"value={REDACTED_VALUE}; HttpOnly=False",
                        implication=(
                            "Double-submit CSRF cookies must be readable by frontend "
                            "JavaScript. Confirm this cookie holds only a CSRF token and "
                            "not a session identifier."
                        ),
                        remediation="No change required if using the double-submit cookie pattern.",
                        category="Cookie Security",
                    )
                )
            else:
                sev = Severity.MEDIUM if is_sensitive else Severity.LOW
                issues.append("Missing HttpOnly flag")
                cookie_findings.append(
                    Finding(
                        finding_id="CK-HTTP-001",
                        title=f"Cookie '{name}' Missing HttpOnly Attribute",
                        severity=sev,
                        component=f"Cookie: {name}",
                        observed=f"value={REDACTED_VALUE}; HttpOnly=False",
                        implication=(
                            "Without HttpOnly, client-side JavaScript can read this cookie "
                            "via document.cookie, increasing session-theft impact if an "
                            "XSS vulnerability occurs."
                        ),
                        remediation=(
                            "Add the 'HttpOnly' attribute unless client-side scripts "
                            "legitimately need to read this cookie."
                        ),
                        category="Cookie Security",
                        dedup_key=(
                            "cookie_httponly_sensitive" if is_sensitive else "cookie_httponly_general"
                        ),
                    )
                )

        # 4. SameSite attribute check
        if same_site is None:
            sev = Severity.MEDIUM if is_sensitive else Severity.LOW
            issues.append("Missing SameSite attribute")
            cookie_findings.append(
                Finding(
                    finding_id="CK-SS-001",
                    title=f"Cookie '{name}' Missing SameSite Attribute",
                    severity=sev,
                    component=f"Cookie: {name}",
                    observed=f"value={REDACTED_VALUE}; SameSite=(unset)",
                    implication=(
                        "Modern browsers default unset SameSite cookies to 'Lax', "
                        "which mitigates many CSRF vectors. However, older browsers "
                        "default to unrestricted cross-site transmission."
                    ),
                    remediation="Explicitly set 'SameSite=Lax' or 'SameSite=Strict'.",
                    category="Cookie Security",
                    dedup_key="cookie_samesite_sensitive" if is_sensitive else "cookie_samesite_general",
                )
            )
        else:
            ss_lower = same_site.lower()
            if ss_lower == "none":
                if not secure:
                    issues.append("SameSite=None without Secure flag")
                    cookie_findings.append(
                        Finding(
                            finding_id="CK-SS-002",
                            title=f"Cookie '{name}' Uses SameSite=None Without Secure",
                            severity=Severity.HIGH,
                            component=f"Cookie: {name}",
                            observed=f"value={REDACTED_VALUE}; SameSite=None; Secure=False",
                            implication=(
                                "Modern browsers reject SameSite=None cookies unless the "
                                "Secure flag is also set, and older clients transmit them "
                                "insecurely across sites."
                            ),
                            remediation="Add 'Secure' or change SameSite to 'Lax'/'Strict'.",
                            category="Cookie Security",
                            dedup_key="cookie_samesite_none_insecure",
                        )
                    )
                else:
                    issues.append("SameSite=None (cross-site cookie; verify CSRF defenses)")
                    cookie_findings.append(
                        Finding(
                            finding_id="CK-SS-003",
                            title=f"Cookie '{name}' Uses SameSite=None",
                            severity=Severity.INFORMATIONAL,
                            component=f"Cookie: {name}",
                            observed=f"value={REDACTED_VALUE}; SameSite=None; Secure=True",
                            implication=(
                                "Cross-site requests may include this cookie, so CSRF "
                                "protection must be enforced by tokens or origin checks."
                            ),
                            remediation=(
                                "Use 'Lax' or 'Strict' unless cross-site embedding is "
                                "explicitly required."
                            ),
                            category="Cookie Security",
                        )
                    )
            elif ss_lower not in {"lax", "strict"}:
                issues.append(f"Invalid SameSite value '{same_site}'")
                cookie_findings.append(
                    Finding(
                        finding_id="CK-SS-004",
                        title=f"Cookie '{name}' Has Invalid SameSite Value",
                        severity=Severity.LOW,
                        component=f"Cookie: {name}",
                        observed=f"value={REDACTED_VALUE}; SameSite={same_site}",
                        implication="Unrecognized SameSite directives are ignored by browsers.",
                        remediation="Set SameSite to 'Strict', 'Lax', or 'None; Secure'.",
                        category="Cookie Security",
                        dedup_key="cookie_samesite_invalid",
                    )
                )

        # 5. Expiration / Lifetime analysis
        lifetime_seconds: float | None = None
        if max_age is not None:
            lifetime_seconds = float(max_age)
        elif expires_dt is not None:
            lifetime_seconds = (expires_dt - current_time).total_seconds()

        if is_sensitive and lifetime_seconds is not None:
            lifetime_days = lifetime_seconds / 86400.0
            if lifetime_days > _EXCESSIVE_LIFETIME_DAYS:
                issues.append(f"Excessively long lifetime ({int(lifetime_days)} days)")
                cookie_findings.append(
                    Finding(
                        finding_id="CK-EXP-001",
                        title=f"Sensitive Cookie '{name}' Has Excessive Lifetime",
                        severity=Severity.MEDIUM,
                        component=f"Cookie: {name}",
                        observed=f"Lifetime ~{int(lifetime_days)} days",
                        implication=(
                            "Long-lived authentication or session cookies expand the window "
                            "of opportunity for replay or theft if compromised."
                        ),
                        remediation=(
                            "Use shorter lifetimes (session cookies or bounded Max-Age) "
                            "and implement token rotation."
                        ),
                        category="Cookie Security",
                        dedup_key="cookie_lifetime",
                    )
                )
            elif lifetime_days > _LONG_LIFETIME_DAYS:
                issues.append(f"Long persistent lifetime ({int(lifetime_days)} days)")
                cookie_findings.append(
                    Finding(
                        finding_id="CK-EXP-002",
                        title=f"Sensitive Cookie '{name}' Persists Beyond 30 Days",
                        severity=Severity.LOW,
                        component=f"Cookie: {name}",
                        observed=f"Lifetime ~{int(lifetime_days)} days",
                        implication=(
                            "Extended persistence increases exposure if a device or "
                            "cookie store is compromised."
                        ),
                        remediation="Shorten session cookie lifetimes where user experience allows.",
                        category="Cookie Security",
                        dedup_key="cookie_lifetime",
                    )
                )

        # 6. Domain & Path scope analysis
        if domain:
            cleaned_domain = domain.lstrip(".").lower()
            is_broad = domain.startswith(".") or (
                target_host is not None
                and cleaned_domain != target_host.lower()
                and target_host.lower().endswith(f".{cleaned_domain}")
            )
            if is_broad:
                issues.append(f"Broad Domain scope '{domain}' (shared with subdomains)")
                cookie_findings.append(
                    Finding(
                        finding_id="CK-SCP-001",
                        title=f"Cookie '{name}' Uses Broad Domain Scope",
                        severity=Severity.LOW if is_sensitive else Severity.INFORMATIONAL,
                        component=f"Cookie: {name}",
                        observed=f"Domain={domain}",
                        implication=(
                            "Explicitly setting Domain shares this cookie across subdomains, "
                            "allowing a compromised sibling subdomain to read or overwrite it."
                        ),
                        remediation=(
                            "Omit the Domain attribute to create a host-only cookie "
                            "unless cross-subdomain sharing is required."
                        ),
                        category="Cookie Security",
                        dedup_key="cookie_domain_scope",
                    )
                )

        if path == "/" and is_sensitive:
            cookie_findings.append(
                Finding(
                    finding_id="CK-SCP-002",
                    title=f"Sensitive Cookie '{name}' Scoped to Root Path '/'",
                    severity=Severity.INFORMATIONAL,
                    component=f"Cookie: {name}",
                    observed="Path=/",
                    implication=(
                        "Root-path scoping sends the cookie to every endpoint on the host. "
                        "This is often normal for site-wide sessions, though narrower paths "
                        "reduce exposure when multiple apps share a domain."
                    ),
                    remediation="Restrict Path to the specific application prefix if feasible.",
                    category="Cookie Security",
                )
            )
        elif not path:
            issues.append("Path attribute not explicitly set (defaults to request path)")

        actionable = [f for f in cookie_findings if f.severity != Severity.INFORMATIONAL]
        status = CheckStatus.WEAK if actionable else CheckStatus.PASS

        results.append(
            CookieResult(
                name=name,
                redacted_value=REDACTED_VALUE,
                secure=secure,
                http_only=http_only,
                same_site=same_site,
                domain=domain,
                path=path,
                expires=expires,
                max_age=max_age,
                partitioned=partitioned,
                is_sensitive_name=is_sensitive,
                status=status,
                issues=issues,
                findings=cookie_findings,
            )
        )
        findings.extend(cookie_findings)

    return results, findings
