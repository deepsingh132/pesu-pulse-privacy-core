from __future__ import annotations

from datetime import datetime, timedelta, timezone

from pesu_pulse_privacy_core import retention_cutoff, safe_export_payload


def test_retention_cutoff_disabled_for_non_positive_windows():
    now = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)
    assert retention_cutoff(0, now=now) is None
    assert retention_cutoff(-5, now=now) is None


def test_retention_cutoff_respects_timezone_and_sqlite_mode():
    now = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)
    cutoff = retention_cutoff(90, now=now)
    assert cutoff == datetime(2026, 9, 18, 12, 0, tzinfo=timezone.utc)
    naive = retention_cutoff(14, now=now, naive=True)
    assert naive == (now - timedelta(days=14)).replace(tzinfo=None)
    assert naive.tzinfo is None


def test_safe_export_redacts_credentials_selected_by_mistake():
    payload = {
        "srn": "PES1UG22CS001",
        "srn_enc": "ppc1:2026-12:abc",
        "password_enc": "ppc1:2026-12:def",
        "totp_secret": "JBSWY3DPEHPK3PXP",
        "settings": {"target_pct": 75},
        "note": "Authorization: Bearer abcdefgh12345678",
    }
    cleaned = safe_export_payload(payload)
    assert cleaned["srn"] == "PES1UG22CS001"
    assert cleaned["settings"]["target_pct"] == 75
    assert cleaned["srn_enc"] == "[REDACTED]"
    assert cleaned["password_enc"] == "[REDACTED]"
    assert cleaned["totp_secret"] == "[REDACTED]"
    assert "abcdefgh12345678" not in cleaned["note"]
