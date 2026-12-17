"""Retention and safe-export helpers shared by privacy-sensitive jobs."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from .redaction import SecretRedactor


def retention_cutoff(
    days: int,
    *,
    now: datetime | None = None,
    naive: bool = False,
) -> datetime | None:
    """Return the UTC cutoff for a retention window, or ``None`` if disabled.

    A zero or negative window disables the purge, matching PESU Pulse's
    operational convention. ``naive=True`` returns a timezone-free UTC value
    for SQLite comparisons; Postgres uses the aware value.
    """
    if days <= 0:
        return None
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    cutoff = current.astimezone(timezone.utc) - timedelta(days=days)
    return cutoff.replace(tzinfo=None) if naive else cutoff


def safe_export_payload(
    value: Any,
    *,
    redactor: SecretRedactor | None = None,
) -> Any:
    """Return a copy safe to include in a user-facing export.

    Sensitive field names (passwords, tokens, keys, encrypted columns) and
    secret-shaped strings are redacted recursively. Callers should still avoid
    selecting credential columns in the first place; this is a safety net.
    """
    return (redactor or SecretRedactor()).redact_value(value)
