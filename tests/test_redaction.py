from __future__ import annotations

import logging

from pesu_pulse_privacy_core import RedactingFilter, SecretRedactor, install_log_redaction


def test_known_secrets_are_redacted_from_text_and_payloads():
    redactor = SecretRedactor(["super-secret-session-key", "AIza-secret-key-123456"])
    text = "using super-secret-session-key and AIza-secret-key-123456"
    redacted = redactor.redact_text(text)
    assert "super-secret-session-key" not in redacted
    assert "AIza-secret-key-123456" not in redacted
    assert redacted.count("[REDACTED]") == 2

    payload = {
        "email": "student@example.com",
        "password": "hunter2",
        "nested": {
            "password_enc": "ppc1:k1:abc",
            "token": "tok_123",
            "note": "leaked super-secret-session-key",
            "safe": "attendance percentage",
        },
        "list": [{"api_key": "AIza-secret-key-123456", "count": 3}],
        "token_count": 4,
    }
    cleaned = redactor.redact_value(payload)
    assert cleaned["email"] == "student@example.com"
    assert cleaned["password"] == "[REDACTED]"
    assert cleaned["nested"]["password_enc"] == "[REDACTED]"
    assert cleaned["nested"]["token"] == "[REDACTED]"
    assert cleaned["nested"]["safe"] == "attendance percentage"
    assert "super-secret-session-key" not in cleaned["nested"]["note"]
    assert cleaned["list"][0]["api_key"] == "[REDACTED]"
    assert cleaned["list"][0]["count"] == 3


def test_patterns_redact_common_secret_shapes():
    redactor = SecretRedactor()
    text = (
        "Authorization: Bearer abcdefgh12345678\n"
        "Cookie: session=abc123; other=value\n"
        'json={"password":"hunter2","access_token":"tok_abc","safe":"ok"}\n'
        "https://api.example/x?token=url-token-value&ok=1\n"
        "postgresql://pulse:db-password@10.0.0.1:5432/pesu_pulse\n"
        "j_password=portal-pass\n"
        "-----BEGIN PRIVATE KEY-----\nMIIE-secret-material\n-----END PRIVATE KEY-----"
    )
    redacted = redactor.redact_text(text)
    for secret in (
        "abcdefgh12345678",
        "session=abc123",
        "hunter2",
        "tok_abc",
        "url-token-value",
        "db-password",
        "portal-pass",
        "MIIE-secret-material",
    ):
        assert secret not in redacted
    assert "safe" in redacted and "ok" in redacted
    assert "10.0.0.1" in redacted


def test_metric_names_are_not_mistaken_for_secret_keys():
    redactor = SecretRedactor(["known-secret-value"])
    line = (
        "rewrapped=44 tokens_encrypted=0 clear_count=0 failures=2 "
        "token_count=4 passwordless=true"
    )
    assert redactor.redact_text(line) == line


def test_uvicorn_access_args_keep_their_shape_but_redact_query_secrets():
    record = logging.LogRecord(
        "uvicorn.access",
        logging.INFO,
        __file__,
        1,
        '%s - "%s %s HTTP/%s" %d',
        (
            "203.0.113.10:5555",
            "GET",
            "/api/reset?token=secret-reset-token",
            "1.1",
            200,
        ),
        None,
    )
    assert RedactingFilter(SecretRedactor()).filter(record) is True
    assert isinstance(record.args, tuple) and len(record.args) == 5
    assert "secret-reset-token" not in record.args[2]
    assert record.args[2].startswith("/api/reset?token=[REDACTED]")
    assert record.args[4] == 200
    assert record.getMessage().endswith('200')


def test_logging_filter_redacts_message_args_and_exception():
    redactor = SecretRedactor(["known-secret-value"])
    filter_ = RedactingFilter(redactor)
    records: list[logging.LogRecord] = []

    class Capture(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            records.append(record)

    logger = logging.getLogger("pesu_pulse_privacy_core_test")
    logger.handlers = [Capture()]
    logger.filters = []
    logger.propagate = False
    logger.addFilter(filter_)
    logger.setLevel(logging.INFO)

    logger.info("password=%s key=%s", "hunter2", "known-secret-value")
    try:
        raise RuntimeError("upstream rejected token=abc123secret for known-secret-value")
    except RuntimeError:
        logger.exception("request failed with Bearer abcdefgh12345678")

    formatted = logging.Formatter("%(message)s").format(records[0])
    assert "hunter2" not in formatted
    assert "known-secret-value" not in formatted
    assert "[REDACTED]" in formatted

    exc_formatted = logging.Formatter("%(message)s").format(records[1])
    assert "abc123secret" not in exc_formatted
    assert "known-secret-value" not in exc_formatted
    assert "abcdefgh12345678" not in exc_formatted
    assert "RuntimeError" in exc_formatted


def test_install_log_redaction_replaces_previous_filter():
    logger = logging.getLogger("pulse-install-test")
    logger.handlers = []
    redactor = install_log_redaction(
        ["first-known-secret"],
        logger_names=("pulse-install-test",),
    )
    assert redactor.known_secret_count >= 1
    redactor = install_log_redaction(
        ["second-known-secret"],
        logger_names=("pulse-install-test",),
    )
    filters = [f for f in logger.filters if getattr(f, "_pulse_redaction_filter", False)]
    assert len(filters) == 1
    assert filters[0].redactor.redact_text("second-known-secret") == "[REDACTED]"
