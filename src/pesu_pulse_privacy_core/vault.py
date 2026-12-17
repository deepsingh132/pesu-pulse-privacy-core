"""Versioned, purpose-bound authenticated encryption for application secrets.

Ciphertexts written by this package look like::

    ppc1:<key_id>:<fernet token>

The Fernet token encrypts a small JSON envelope ``{"p": purpose, "v": value}``.
The purpose is checked on decrypt, so a ciphertext copied from one field (for
example a PESU session token) cannot be substituted for another (for example
the PESU password) even though both use the same keyring.

The keyring is configured separately from session signing secrets. New
encryptions always require an explicitly configured keyring and an explicit
purpose.
"""

from __future__ import annotations

import json
import re

from cryptography.fernet import Fernet, InvalidToken

CIPHERTEXT_PREFIX = "ppc1"

_KEY_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$")
_PURPOSE_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")


class VaultError(RuntimeError):
    """Base error for encryption-at-rest failures (never includes secrets)."""


class VaultConfigError(VaultError):
    """The keyring configuration is missing or invalid."""


class PurposeMismatchError(VaultError):
    """A ciphertext was not bound to the purpose requested by the caller."""


def parse_keyring(
    raw_keys: str,
    active_key_id: str | None = None,
) -> tuple[dict[str, Fernet], str | None]:
    """Parse comma-separated ``key_id:fernet_key`` pairs.

    Returns ``(keys, active_key_id)``. Empty configuration returns
    ``({}, None)``. Invalid configuration raises :class:`VaultConfigError`
    without echoing key material.
    """
    raw = (raw_keys or "").strip()
    if not raw:
        return {}, None

    fernets: dict[str, Fernet] = {}
    for entry in raw.split(","):
        item = entry.strip()
        if not item:
            continue
        key_id, separator, key = item.partition(":")
        key_id = key_id.strip()
        key = key.strip()
        if not separator or not _KEY_ID_RE.fullmatch(key_id):
            raise VaultConfigError(
                "CREDENTIAL_ENCRYPTION_KEYS must be comma-separated "
                "key_id:fernet_key pairs."
            )
        if key_id in fernets:
            raise VaultConfigError(
                f"CREDENTIAL_ENCRYPTION_KEYS repeats key id {key_id!r}."
            )
        try:
            fernets[key_id] = Fernet(key.encode("ascii"))
        except Exception as exc:  # noqa: BLE001 - never echo key material
            raise VaultConfigError(
                f"CREDENTIAL_ENCRYPTION_KEYS has an invalid Fernet key for {key_id!r}."
            ) from exc

    if not fernets:
        return {}, None

    active = (active_key_id or "").strip()
    if not active:
        if len(fernets) == 1:
            active = next(iter(fernets))
        else:
            raise VaultConfigError(
                "CREDENTIAL_ENCRYPTION_ACTIVE_KEY_ID is required when "
                "CREDENTIAL_ENCRYPTION_KEYS contains multiple keys."
            )
    if active not in fernets:
        raise VaultConfigError(
            "CREDENTIAL_ENCRYPTION_ACTIVE_KEY_ID does not match any key in "
            "CREDENTIAL_ENCRYPTION_KEYS."
        )
    return fernets, active


def _validate_purpose(purpose: str) -> None:
    if not isinstance(purpose, str) or not _PURPOSE_RE.fullmatch(purpose):
        raise ValueError(
            "purpose must be a lowercase identifier such as 'pesu.password'"
        )


class SecretVault:
    """Versioned keyring with purpose-bound encryption and rotation support."""

    def __init__(
        self,
        *,
        keys: str = "",
        active_key_id: str | None = None,
        require_keyring: bool = False,
    ) -> None:
        self._fernets, self.active_key_id = parse_keyring(keys, active_key_id)
        if not self._fernets and require_keyring:
            raise VaultConfigError(
                "CREDENTIAL_ENCRYPTION_KEYS and CREDENTIAL_ENCRYPTION_ACTIVE_KEY_ID "
                "must be configured."
            )

    @property
    def key_ids(self) -> tuple[str, ...]:
        return tuple(self._fernets)

    def _fernet_for(self, key_id: str) -> Fernet:
        fernet = self._fernets.get(key_id)
        if fernet is None:
            raise VaultConfigError(
                f"Stored secret uses unknown encryption key id {key_id!r}."
            )
        return fernet

    def _active_fernet(self) -> Fernet:
        if not self._fernets or self.active_key_id is None:
            raise VaultConfigError("Credential encryption keyring is not configured.")
        return self._fernets[self.active_key_id]

    def encrypt(self, value: str, *, purpose: str) -> str:
        """Encrypt ``value`` under the active key, bound to ``purpose``."""
        _validate_purpose(purpose)
        if not isinstance(value, str):
            raise TypeError("value must be a string")
        envelope = json.dumps(
            {"p": purpose, "v": value},
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        token = self._active_fernet().encrypt(envelope).decode("ascii")
        return f"{CIPHERTEXT_PREFIX}:{self.active_key_id}:{token}"

    def decrypt(self, value: str, *, purpose: str) -> str:
        """Decrypt a purpose-bound value, failing if the purpose differs."""
        _validate_purpose(purpose)
        if not isinstance(value, str) or not value:
            raise VaultError("Stored secret has an invalid encrypted format.")
        if not value.startswith(f"{CIPHERTEXT_PREFIX}:"):
            raise VaultError("Stored secret has an invalid encrypted format.")
        parts = value.split(":", 2)
        if len(parts) != 3 or not parts[1] or not parts[2]:
            raise VaultError("Stored secret has an invalid encrypted format.")
        key_id = parts[1]
        try:
            token = parts[2].encode("ascii", "strict")
        except UnicodeEncodeError as exc:
            raise VaultError("Stored secret has an invalid encrypted format.") from exc
        try:
            raw = self._fernet_for(key_id).decrypt(token)
        except InvalidToken as exc:
            raise VaultError(
                f"Stored secret cannot be decrypted with encryption key {key_id!r}."
            ) from exc
        try:
            envelope = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise VaultError("Stored secret envelope is invalid.") from exc
        if (
            not isinstance(envelope, dict)
            or set(envelope) != {"p", "v"}
            or not isinstance(envelope["p"], str)
            or not isinstance(envelope["v"], str)
        ):
            raise VaultError("Stored secret envelope is invalid.")
        try:
            _validate_purpose(envelope["p"])
        except ValueError as exc:
            raise VaultError("Stored secret envelope is invalid.") from exc
        if envelope["p"] != purpose:
            raise PurposeMismatchError(
                "Stored secret was encrypted for a different purpose."
            )
        return envelope["v"]

    def rewrap(self, value: str, *, purpose: str) -> tuple[str, bool]:
        """Return ``(ciphertext, changed)`` under the active key for rotation.

        Already-current values are returned unchanged so repeated runs are
        idempotent.
        """
        _validate_purpose(purpose)
        plaintext = self.decrypt(value, purpose=purpose)
        if (
            self.active_key_id is not None
            and value.startswith(f"{CIPHERTEXT_PREFIX}:{self.active_key_id}:")
        ):
            return value, False
        return self.encrypt(plaintext, purpose=purpose), True
