"""Tests for cookie attribute inspection and strict value redaction."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from modules.cookies import REDACTED_VALUE, analyze_cookies
from modules.models import CheckStatus, Severity


def test_secure_session_cookie_passes_and_redacts_value() -> None:
    secret = "SUPER_SECRET_SESSION_TOKEN_987654321"
    raw = [
        f"sessionid={secret}; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=3600"
    ]
    results, findings = analyze_cookies(raw, is_https=True, target_host="app.example.com")
    assert len(results) == 1
    ck = results[0]
    assert ck.name == "sessionid"
    assert ck.redacted_value == REDACTED_VALUE
    assert ck.secure is True
    assert ck.http_only is True
    assert ck.same_site == "Lax"
    assert ck.status == CheckStatus.PASS
    assert [f for f in findings if f.severity != Severity.INFORMATIONAL] == []

    # Verify secret never appears anywhere in serialized outputs.
    serialized = json.dumps([ck.to_dict(), [f.to_dict() for f in findings]])
    assert secret not in serialized


def test_insecure_sensitive_cookie_flags_detected_and_value_redacted() -> None:
    secret = "TOP_SECRET_AUTH_JWT_VALUE"
    raw = [
        f"auth_token={secret}; Domain=.example.com; Path=/; Max-Age=40000000"
    ]
    results, findings = analyze_cookies(raw, is_https=True, target_host="app.example.com")
    ck = results[0]
    assert ck.status == CheckStatus.WEAK
    assert ck.redacted_value == REDACTED_VALUE
    ids = {f.finding_id for f in findings}
    assert "CK-SEC-001" in ids   # Missing Secure
    assert "CK-HTTP-001" in ids  # Missing HttpOnly
    assert "CK-SS-001" in ids    # Missing SameSite
    assert "CK-EXP-001" in ids   # Lifetime > 365 days
    assert "CK-SCP-001" in ids   # Broad Domain scope

    serialized = json.dumps([ck.to_dict(), [f.to_dict() for f in findings]])
    assert secret not in serialized


def test_samesite_none_without_secure_is_high_severity() -> None:
    raw = ["prefs=dark_mode_secret; SameSite=None"]
    _, findings = analyze_cookies(raw, is_https=True)
    assert any(f.finding_id == "CK-SS-002" and f.severity == Severity.HIGH for f in findings)
    assert "dark_mode_secret" not in json.dumps([f.to_dict() for f in findings])


def test_csrf_cookie_without_httponly_is_informational() -> None:
    raw = ["csrftoken=csrf_secret_abc; Secure; SameSite=Lax; Path=/"]
    results, findings = analyze_cookies(raw, is_https=True)
    assert results[0].status == CheckStatus.PASS
    assert any(
        f.finding_id == "CK-HTTP-002" and f.severity == Severity.INFORMATIONAL
        for f in findings
    )
    assert "csrf_secret_abc" not in json.dumps([results[0].to_dict()])


def test_cookie_prefix_violations_detected() -> None:
    raw = [
        "__Host-sid=val1; Secure; Path=/app; Domain=example.com; HttpOnly; SameSite=Strict",
        "__Secure-id=val2; HttpOnly; SameSite=Lax",
    ]
    _, findings = analyze_cookies(raw, is_https=True)
    ids = {f.finding_id for f in findings}
    assert "CK-PFX-001" in ids
    assert "CK-PFX-002" in ids


def test_deletion_cookie_not_penalized() -> None:
    now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
    raw = [
        "session=; Max-Age=0; Path=/",
        "old_session=; Expires=Wed, 01 Jan 2020 00:00:00 GMT; Path=/",
    ]
    results, findings = analyze_cookies(raw, is_https=True, now=now)
    assert len(results) == 2
    assert all(r.status == CheckStatus.INFO for r in results)
    assert findings == []
