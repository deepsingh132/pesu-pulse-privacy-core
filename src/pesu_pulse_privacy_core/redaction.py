"""Best-effort redaction of secrets in logs, errors and exportable payloads.

Redaction is a defence-in-depth layer, not permission to log secrets. It has two
parts:

* exact-value matching for secrets known to the running process (configured API
  keys, signing secret, encryption keyring entries, etc.);
* pattern matching for common shapes such as ``Authorization: Bearer ...``,
  ``password=...``, JSON secret fields, database URLs with passwords, and PEM
  private keys.
"""

from __future__ import annotations

import logging
import re
import traceback
from collections.abc import Iterable, Sequence
from typing import Any

REDACTED = "[REDACTED]"

_SENSITIVE_KEY = (
    r"(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|authorization|"
    r"cookie|credential|private[_-]?key|signing[_-]?key)"
)
# Optional key prefix (e.g. j_password, access_token), but the sensitive word
# must end at a non-alphanumeric boundary so metric names like
# "tokens_encrypted" or "token_count" are not redacted.
_SENSITIVE_NAME = rf"[A-Za-z0-9_-]*?{_SENSITIVE_KEY}(?![A-Za-z0-9])"

DEFAULT_PATTERNS: tuple[tuple[re.Pattern[str], Any], ...] = (
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?"
            r"-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.DOTALL,
        ),
        REDACTED + " PRIVATE KEY",
    ),
    (
        re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{8,}"),
        lambda match: match.group(1) + REDACTED,
    ),
    (
        re.compile(
            r"(?i)(\b(?:postgres(?:ql)?|redis|rediss|mysql|https?)://"
            r"[^/\s:@]+:)([^@\s/]+)(@)"
        ),
        lambda match: match.group(1) + REDACTED + match.group(3),
    ),
    (
        re.compile(
            rf'(?i)(["\']{_SENSITIVE_NAME}["\']\s*:\s*["\'])([^"\']*)(["\'])'
        ),
        lambda match: match.group(1) + REDACTED + match.group(3),
    ),
    (
        re.compile(
            rf"(?i)(?<![A-Za-z0-9_-])({_SENSITIVE_NAME}\s*[=:]\s*)"
            r'(?:"[^"]*"|\'[^\']*\'|[^\s&,;}\]]+)'
        ),
        lambda match: match.group(1) + REDACTED,
    ),
)

_SENSITIVE_FIELD_RE = re.compile(
    rf"(?i)^(?:{_SENSITIVE_NAME}|[A-Za-z0-9_-]*_enc)$"
)


class SecretRedactor:
    """Redact exact known secrets and pattern-matched secret shapes."""

    def __init__(
        self,
        known_secrets: Iterable[str] = (),
        *,
        patterns: Sequence[tuple[re.Pattern[str], Any]] | None = None,
        min_secret_length: int = 6,
    ) -> None:
        values: list[str] = []
        seen: set[str] = set()
        for value in known_secrets:
            if not isinstance(value, str):
                continue
            cleaned = value.strip()
            if len(cleaned) < min_secret_length or cleaned in seen:
                continue
            seen.add(cleaned)
            values.append(cleaned)
        values.sort(key=len, reverse=True)
        self._known_secrets = tuple(values)
        self._known_pattern = (
            re.compile("|".join(re.escape(value) for value in values))
            if values
            else None
        )
        self._patterns = tuple(DEFAULT_PATTERNS if patterns is None else patterns)

    @property
    def known_secret_count(self) -> int:
        return len(self._known_secrets)

    def redact_text(self, text: str) -> str:
        if not isinstance(text, str):
            text = str(text)
        if self._known_pattern is not None:
            text = self._known_pattern.sub(REDACTED, text)
        for pattern, replacement in self._patterns:
            text = pattern.sub(replacement, text)  # type: ignore[arg-type]
        return text

    def redact_value(self, value: Any) -> Any:
        """Recursively copy ``value`` with sensitive fields/strings redacted."""
        if isinstance(value, dict):
            result: dict[Any, Any] = {}
            for key, item in value.items():
                if isinstance(key, str) and _SENSITIVE_FIELD_RE.fullmatch(key):
                    result[key] = REDACTED if item not in (None, "") else item
                else:
                    result[key] = self.redact_value(item)
            return result
        if isinstance(value, list):
            return [self.redact_value(item) for item in value]
        if isinstance(value, tuple):
            return tuple(self.redact_value(item) for item in value)
        if isinstance(value, str):
            return self.redact_text(value)
        return value


class RedactingFilter(logging.Filter):
    """Logging filter that redacts message text, args and tracebacks."""

    def __init__(self, redactor: SecretRedactor) -> None:
        super().__init__()
        self.redactor = redactor
        self._pulse_redaction_filter = True

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            if record.name == "uvicorn.access" and isinstance(record.args, tuple):
                # Uvicorn's AccessFormatter unpacks record.args positionally.
                # Keep the tuple shape and redact string pieces in place.
                record.args = tuple(
                    self.redactor.redact_text(value)
                    if isinstance(value, str)
                    else value
                    for value in record.args
                )
                if isinstance(record.msg, str):
                    record.msg = self.redactor.redact_text(record.msg)
                return True
            record.msg = self.redactor.redact_text(record.getMessage())
            record.args = ()
            if record.exc_info:
                formatted = "".join(traceback.format_exception(*record.exc_info))
                record.exc_text = self.redactor.redact_text(formatted)
                record.exc_info = None
            elif record.exc_text:
                record.exc_text = self.redactor.redact_text(record.exc_text)
            if record.stack_info:
                record.stack_info = self.redactor.redact_text(record.stack_info)
        except Exception:  # noqa: BLE001 - never leak via a broken redactor
            record.msg = "[log message withheld: redaction failed]"
            record.args = ()
            record.exc_info = None
            record.exc_text = None
        return True


DEFAULT_LOGGERS = (
    "",
    "uvicorn",
    "uvicorn.error",
    "uvicorn.access",
    "app",
    "pesu_pulse",
)


def _attach_filter(target: logging.Logger | logging.Handler, filter_: RedactingFilter) -> None:
    target.filters = [
        existing
        for existing in target.filters
        if not getattr(existing, "_pulse_redaction_filter", False)
    ]
    target.addFilter(filter_)


def install_log_redaction(
    known_secrets: Iterable[str] = (),
    *,
    logger_names: Sequence[str] = DEFAULT_LOGGERS,
) -> SecretRedactor:
    """Install/replace the redaction filter on app, root and server loggers."""
    redactor = SecretRedactor(known_secrets)
    filter_ = RedactingFilter(redactor)
    root = logging.getLogger()
    _attach_filter(root, filter_)
    for handler in root.handlers:
        _attach_filter(handler, filter_)
    for name in logger_names:
        target = logging.getLogger(name)
        _attach_filter(target, filter_)
        for handler in target.handlers:
            _attach_filter(handler, filter_)
    return redactor
