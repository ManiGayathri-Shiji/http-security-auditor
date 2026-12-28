"""Shared data models and enumerations for the security auditor."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Consistent severity classification across all audit checks."""

    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFORMATIONAL = "Informational"

    @property
    def rank(self) -> int:
        """Numeric rank where higher means more severe."""
        return _SEVERITY_RANK[self]


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFORMATIONAL: 0,
}

SEVERITY_ORDER: list[Severity] = [
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFORMATIONAL,
]


class CheckStatus(str, Enum):
    """Evaluation status for an individual security header or check."""

    PASS = "Pass"
    WEAK = "Weak"
    MISSING = "Missing"
    ERROR = "Error"
    NOT_APPLICABLE = "Not Applicable"
    INFO = "Informational"


@dataclass
class Finding:
    """Structured security finding produced by an analyzer."""

    finding_id: str
    title: str
    severity: Severity
    component: str
    observed: str
    implication: str
    remediation: str
    category: str = "HTTP Security Headers"
    dedup_key: str | None = None
    context: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding into a JSON-compatible dictionary."""
        return {
            "finding_id": self.finding_id,
            "title": self.title,
            "severity": self.severity.value,
            "component": self.component,
            "observed": self.observed,
            "implication": self.implication,
            "remediation": self.remediation,
            "category": self.category,
            "dedup_key": self.dedup_key,
            "context": self.context,
        }


@dataclass
class HeaderResult:
    """Evaluation result for a single HTTP security header."""

    name: str
    present: bool
    value: str | None
    status: CheckStatus
    severity: Severity | None
    summary: str
    implication: str | None = None
    remediation: str | None = None
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize header evaluation into a JSON-compatible dictionary."""
        return {
            "name": self.name,
            "present": self.present,
            "value": self.value,
            "status": self.status.value,
            "severity": self.severity.value if self.severity else None,
            "summary": self.summary,
            "implication": self.implication,
            "remediation": self.remediation,
        }


@dataclass
class CookieResult:
    """Evaluation result for a single Set-Cookie header (value always redacted)."""

    name: str
    redacted_value: str
    secure: bool
    http_only: bool
    same_site: str | None
    domain: str | None
    path: str | None
    expires: str | None
    max_age: int | None
    partitioned: bool
    is_sensitive_name: bool
    status: CheckStatus
    issues: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize cookie evaluation without ever exposing raw cookie values."""
        return {
            "name": self.name,
            "value": self.redacted_value,
            "secure": self.secure,
            "http_only": self.http_only,
            "same_site": self.same_site,
            "domain": self.domain,
            "path": self.path,
            "expires": self.expires,
            "max_age": self.max_age,
            "partitioned": self.partitioned,
            "is_sensitive_name": self.is_sensitive_name,
            "status": self.status.value,
            "issues": list(self.issues),
        }


@dataclass
class RedirectHop:
    """Represents a single hop inside an HTTP redirect chain."""

    step: int
    url: str
    status_code: int | None
    location: str | None = None
    resolved_ip: str | None = None
    blocked: bool = False
    block_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize redirect hop."""
        return asdict(self)


@dataclass
class RedirectResult:
    """Outcome of redirect chain inspection and HTTP-to-HTTPS verification."""

    initial_url: str
    final_url: str
    hops: list[RedirectHop] = field(default_factory=list)
    redirect_count: int = 0
    loop_detected: bool = False
    blocked_redirect: bool = False
    block_reason: str | None = None
    downgrade_detected: bool = False
    max_redirects_exceeded: bool = False
    http_to_https_checked: bool = False
    http_to_https_enforced: bool | None = None
    http_to_https_status: str = "Not checked"
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize redirect analysis."""
        return {
            "initial_url": self.initial_url,
            "final_url": self.final_url,
            "redirect_count": self.redirect_count,
            "hops": [h.to_dict() for h in self.hops],
            "loop_detected": self.loop_detected,
            "blocked_redirect": self.blocked_redirect,
            "block_reason": self.block_reason,
            "downgrade_detected": self.downgrade_detected,
            "max_redirects_exceeded": self.max_redirects_exceeded,
            "http_to_https_checked": self.http_to_https_checked,
            "http_to_https_enforced": self.http_to_https_enforced,
            "http_to_https_status": self.http_to_https_status,
        }


@dataclass
class TLSResult:
    """Result of TLS certificate and negotiated protocol inspection."""

    applicable: bool
    hostname: str
    port: int
    resolved_ip: str | None = None
    connected: bool = False
    certificate_valid: bool | None = None
    hostname_verified: bool | None = None
    protocol_version: str | None = None
    negotiated_cipher: str | None = None
    subject: dict[str, str] = field(default_factory=dict)
    issuer: dict[str, str] = field(default_factory=dict)
    serial_number: str | None = None
    not_before: str | None = None
    not_after: str | None = None
    validity_period_days: int | None = None
    days_remaining: int | None = None
    san_dns: list[str] = field(default_factory=list)
    san_ip: list[str] = field(default_factory=list)
    error: str | None = None
    verification_error_code: str | None = None
    assessment_note: str = (
        "Certificate verification and negotiated TLS protocol version were checked. "
        "Full server cipher-suite enumeration and strength grading are not performed."
    )
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize TLS inspection result."""
        return {
            "applicable": self.applicable,
            "hostname": self.hostname,
            "port": self.port,
            "resolved_ip": self.resolved_ip,
            "connected": self.connected,
            "certificate_valid": self.certificate_valid,
            "hostname_verified": self.hostname_verified,
            "protocol_version": self.protocol_version,
            "negotiated_cipher": self.negotiated_cipher,
            "subject": dict(self.subject),
            "issuer": dict(self.issuer),
            "serial_number": self.serial_number,
            "not_before": self.not_before,
            "not_after": self.not_after,
            "validity_period_days": self.validity_period_days,
            "days_remaining": self.days_remaining,
            "san_dns": list(self.san_dns),
            "san_ip": list(self.san_ip),
            "error": self.error,
            "verification_error_code": self.verification_error_code,
            "assessment_note": self.assessment_note,
        }


@dataclass
class DeductionDetail:
    """Single line item explaining how a finding affected the score."""

    finding_id: str
    title: str
    severity: str
    category: str
    raw_points: int
    applied_points: int
    reason: str
    deduplicated: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize score deduction detail."""
        return asdict(self)


@dataclass
class ScoreResult:
    """Overall weighted security score and full calculation breakdown."""

    score: int
    max_score: int
    rating: str
    category_penalties: dict[str, int]
    category_caps: dict[str, int]
    total_raw_deduction: int
    total_applied_deduction: int
    deductions: list[DeductionDetail] = field(default_factory=list)
    methodology: str = ""
    limitations_note: str = (
        "This score reflects passive HTTP header, cookie, redirect, and TLS certificate "
        "configuration checks only. It does not guarantee that the website is secure."
    )

    def to_dict(self) -> dict[str, Any]:
        """Serialize score result."""
        return {
            "score": self.score,
            "max_score": self.max_score,
            "rating": self.rating,
            "category_penalties": dict(self.category_penalties),
            "category_caps": dict(self.category_caps),
            "total_raw_deduction": self.total_raw_deduction,
            "total_applied_deduction": self.total_applied_deduction,
            "deductions": [d.to_dict() for d in self.deductions],
            "methodology": self.methodology,
            "limitations_note": self.limitations_note,
        }


@dataclass
class AuditReport:
    """Complete aggregated report for a single target audit."""

    tool_name: str
    tool_version: str
    schema_version: str
    target_input: str
    normalized_url: str
    final_url: str
    scan_timestamp: str
    duration_seconds: float
    https_enabled: bool
    http_status_code: int | None
    http_reason: str | None
    content_type: str | None
    server_header: str | None
    resolved_ips: list[str]
    allow_private_enabled: bool
    warnings: list[str]
    redirect_result: RedirectResult | None
    header_results: list[HeaderResult]
    cookie_results: list[CookieResult]
    tls_result: TLSResult | None
    findings: list[Finding]
    score_result: ScoreResult
    error: str | None = None

    def severity_summary(self) -> dict[str, int]:
        """Count findings by severity level."""
        counts = {sev.value: 0 for sev in SEVERITY_ORDER}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        """Serialize full report into a JSON-compatible dictionary."""
        return {
            "schema_version": self.schema_version,
            "tool": {
                "name": self.tool_name,
                "version": self.tool_version,
            },
            "disclaimer": (
                "Passive configuration assessment only. Perform audits only on systems "
                "you own or have explicit written authorization to test. A high score "
                "is not a guarantee of overall application security."
            ),
            "scan_metadata": {
                "target_input": self.target_input,
                "normalized_url": self.normalized_url,
                "final_url": self.final_url,
                "scan_timestamp": self.scan_timestamp,
                "duration_seconds": round(self.duration_seconds, 3),
                "resolved_ips": list(self.resolved_ips),
                "allow_private_enabled": self.allow_private_enabled,
                "warnings": list(self.warnings),
                "error": self.error,
            },
            "http_status": {
                "https_enabled": self.https_enabled,
                "status_code": self.http_status_code,
                "reason": self.http_reason,
                "content_type": self.content_type,
                "server_header": self.server_header,
            },
            "score": self.score_result.to_dict(),
            "severity_summary": self.severity_summary(),
            "redirect_analysis": (
                self.redirect_result.to_dict() if self.redirect_result else None
            ),
            "headers": [h.to_dict() for h in self.header_results],
            "cookies": [c.to_dict() for c in self.cookie_results],
            "tls": self.tls_result.to_dict() if self.tls_result else None,
            "findings": [f.to_dict() for f in self.findings],
        }
