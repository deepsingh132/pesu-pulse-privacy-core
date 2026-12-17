"""Privacy primitives used by PESU Pulse.

This package deliberately contains only narrow, reusable privacy controls.
It does not contain API routes, authentication/session code, PESU Academy
integration code, product logic, or deployment configuration.
"""

from .lifecycle import retention_cutoff, safe_export_payload
from .policy import (
    EGRESS_RULES,
    EgressViolation,
    allowed_destinations,
    assert_egress_allowed,
    is_egress_allowed,
)
from .redaction import RedactingFilter, SecretRedactor, install_log_redaction
from .vault import (
    CIPHERTEXT_PREFIX,
    PurposeMismatchError,
    SecretVault,
    VaultConfigError,
    VaultError,
    parse_keyring,
)

__version__ = "0.1.1"

__all__ = [
    "CIPHERTEXT_PREFIX",
    "EGRESS_RULES",
    "EgressViolation",
    "PurposeMismatchError",
    "RedactingFilter",
    "SecretRedactor",
    "SecretVault",
    "VaultConfigError",
    "VaultError",
    "__version__",
    "allowed_destinations",
    "assert_egress_allowed",
    "install_log_redaction",
    "is_egress_allowed",
    "parse_keyring",
    "retention_cutoff",
    "safe_export_payload",
]
