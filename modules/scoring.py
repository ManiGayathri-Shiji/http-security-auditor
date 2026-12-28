"""Configurable weighted security scoring engine with deduplication."""

from __future__ import annotations

from dataclasses import dataclass, field

from modules.models import DeductionDetail, Finding, ScoreResult, Severity

DEFAULT_SEVERITY_DEDUCTIONS: dict[Severity, int] = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 15,
    Severity.MEDIUM: 8,
    Severity.LOW: 3,
    Severity.INFORMATIONAL: 0,
}

# Category caps sum to 100 so scores are transparent, intuitive, and bounded.
DEFAULT_CATEGORY_CAPS: dict[str, int] = {
    "TLS & HTTPS Enforcement": 35,
    "HTTP Security Headers": 35,
    "Cookie Security": 20,
    "Redirects & Transport": 10,
}


@dataclass(frozen=True)
class ScoringConfig:
    """Configurable weights and penalties for the scoring engine."""

    max_score: int = 100
    severity_deductions: dict[Severity, int] = field(
        default_factory=lambda: dict(DEFAULT_SEVERITY_DEDUCTIONS)
    )
    category_caps: dict[str, int] = field(
        default_factory=lambda: dict(DEFAULT_CATEGORY_CAPS)
    )
    # Fallback cap for any custom category name not listed explicitly.
    default_category_cap: int = 10


def classify_score(score: int) -> str:
    """Map a 0-100 score to its assessment category."""
    if score >= 90:
        return "Excellent"
    if score >= 75:
        return "Good"
    if score >= 60:
        return "Moderate"
    if score >= 40:
        return "Needs Improvement"
    return "Poor"


def calculate_score(
    findings: list[Finding],
    config: ScoringConfig | None = None,
) -> ScoreResult:
    """Calculate a 0-100 security score from findings without double-counting.

    Related findings sharing the same ``dedup_key`` are deduplicated so only the
    single highest-severity finding in that group incurs a penalty. Each category's
    total penalty is capped at its configured weight budget.
    """
    cfg = config or ScoringConfig()

    # Track the single highest-severity finding for each dedup_key.
    best_by_key: dict[str, Finding] = {}
    for finding in findings:
        if not finding.dedup_key:
            continue
        existing = best_by_key.get(finding.dedup_key)
        if existing is None or finding.severity.rank > existing.severity.rank:
            best_by_key[finding.dedup_key] = finding

    # Sort deterministically: highest severity first, then finding_id.
    ordered_findings = sorted(
        findings,
        key=lambda f: (-f.severity.rank, f.category, f.finding_id),
    )

    category_raw: dict[str, int] = {cat: 0 for cat in cfg.category_caps}
    deductions: list[DeductionDetail] = []
    consumed_keys: set[str] = set()

    for finding in ordered_findings:
        raw_pts = cfg.severity_deductions.get(finding.severity, 0)
        cat = finding.category
        if cat not in category_raw:
            category_raw[cat] = 0

        if raw_pts == 0:
            deductions.append(
                DeductionDetail(
                    finding_id=finding.finding_id,
                    title=finding.title,
                    severity=finding.severity.value,
                    category=cat,
                    raw_points=0,
                    applied_points=0,
                    reason="Informational findings do not deduct points.",
                )
            )
            continue

        deduplicated = False
        applied_pts = raw_pts
        reason = f"-{raw_pts} pts ({finding.severity.value})"

        if finding.dedup_key:
            winner = best_by_key[finding.dedup_key]
            if finding.dedup_key in consumed_keys or finding is not winner:
                deduplicated = True
                applied_pts = 0
                reason = (
                    f"Deduplicated under group '{finding.dedup_key}' "
                    f"(counted via {winner.finding_id})."
                )
            else:
                consumed_keys.add(finding.dedup_key)

        if not deduplicated:
            cap = cfg.category_caps.get(cat, cfg.default_category_cap)
            remaining = max(0, cap - category_raw[cat])
            if applied_pts > remaining:
                applied_pts = remaining
                reason = (
                    f"-{raw_pts} raw pts capped to -{applied_pts} pts "
                    f"(category '{cat}' cap={cap})."
                )
            category_raw[cat] += applied_pts

        deductions.append(
            DeductionDetail(
                finding_id=finding.finding_id,
                title=finding.title,
                severity=finding.severity.value,
                category=cat,
                raw_points=raw_pts,
                applied_points=applied_pts,
                reason=reason,
                deduplicated=deduplicated,
            )
        )

    total_raw = sum(d.raw_points for d in deductions if not d.deduplicated)
    total_applied = sum(category_raw.values())
    final_score = max(0, min(cfg.max_score, cfg.max_score - total_applied))
    rating = classify_score(final_score)

    methodology = (
        f"Starts at {cfg.max_score} points. Deductions per severity: "
        + ", ".join(f"{s.value}={p}" for s, p in cfg.severity_deductions.items())
        + ". Related findings sharing a dedup_key are counted only once at the highest severity. "
        + "Category penalty caps: "
        + ", ".join(f"{c}={cap}" for c, cap in cfg.category_caps.items())
        + "."
    )

    return ScoreResult(
        score=final_score,
        max_score=cfg.max_score,
        rating=rating,
        category_penalties=category_raw,
        category_caps=dict(cfg.category_caps),
        total_raw_deduction=total_raw,
        total_applied_deduction=total_applied,
        deductions=deductions,
        methodology=methodology,
    )
