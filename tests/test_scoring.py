"""Tests for the weighted, deduplicating security scoring engine."""

from __future__ import annotations

from modules.models import Finding, Severity
from modules.scoring import ScoringConfig, calculate_score, classify_score


def _finding(
    fid: str,
    severity: Severity,
    category: str = "HTTP Security Headers",
    dedup_key: str | None = None,
) -> Finding:
    return Finding(
        finding_id=fid,
        title=f"Test {fid}",
        severity=severity,
        component="Test",
        observed="x",
        implication="y",
        remediation="z",
        category=category,
        dedup_key=dedup_key,
    )


def test_perfect_score_with_no_or_informational_findings() -> None:
    result = calculate_score([_finding("INF-1", Severity.INFORMATIONAL)])
    assert result.score == 100
    assert result.rating == "Excellent"
    assert result.total_applied_deduction == 0


def test_deduplication_keeps_only_highest_severity_finding() -> None:
    findings = [
        _finding("F-LOW", Severity.LOW, dedup_key="https_enforcement", category="TLS & HTTPS Enforcement"),
        _finding("F-HIGH", Severity.HIGH, dedup_key="https_enforcement", category="TLS & HTTPS Enforcement"),
    ]
    result = calculate_score(findings)
    assert result.total_applied_deduction == 15
    assert result.score == 85
    assert result.rating == "Good"
    dedup_map = {d.finding_id: d for d in result.deductions}
    assert dedup_map["F-HIGH"].applied_points == 15
    assert dedup_map["F-LOW"].deduplicated is True
    assert dedup_map["F-LOW"].applied_points == 0


def test_category_caps_prevent_single_area_from_draining_entire_score() -> None:
    # Ten High cookie findings = 150 raw points, capped at 20 for Cookie Security.
    findings = [
        _finding(f"CK-{i}", Severity.HIGH, category="Cookie Security")
        for i in range(10)
    ]
    result = calculate_score(findings)
    assert result.category_penalties["Cookie Security"] == 20
    assert result.score == 80


def test_custom_scoring_config_supported() -> None:
    cfg = ScoringConfig(
        severity_deductions={
            Severity.CRITICAL: 40,
            Severity.HIGH: 20,
            Severity.MEDIUM: 10,
            Severity.LOW: 5,
            Severity.INFORMATIONAL: 0,
        },
        category_caps={"HTTP Security Headers": 50},
    )
    result = calculate_score([_finding("H-1", Severity.HIGH)], config=cfg)
    assert result.score == 80


def test_score_categories() -> None:
    assert classify_score(95) == "Excellent"
    assert classify_score(90) == "Excellent"
    assert classify_score(89) == "Good"
    assert classify_score(75) == "Good"
    assert classify_score(74) == "Moderate"
    assert classify_score(60) == "Moderate"
    assert classify_score(59) == "Needs Improvement"
    assert classify_score(40) == "Needs Improvement"
    assert classify_score(39) == "Poor"
    assert classify_score(0) == "Poor"
