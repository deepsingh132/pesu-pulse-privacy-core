from __future__ import annotations

import pytest
from cryptography.fernet import Fernet

from pesu_pulse_privacy_core import (
    CIPHERTEXT_PREFIX,
    PurposeMismatchError,
    SecretVault,
    VaultConfigError,
    VaultError,
    parse_keyring,
)


def test_current_ciphertext_is_purpose_bound_and_authenticated():
    key = Fernet.generate_key().decode()
    vault = SecretVault(keys=f"k1:{key}", active_key_id="k1")

    ciphertext = vault.encrypt("portal-password", purpose="pesu.password")
    assert ciphertext.startswith(f"{CIPHERTEXT_PREFIX}:k1:")
    assert "portal-password" not in ciphertext
    assert vault.decrypt(ciphertext, purpose="pesu.password") == "portal-password"

    with pytest.raises(PurposeMismatchError):
        vault.decrypt(ciphertext, purpose="pesu.token")

    token = ciphertext.split(":", 2)[2]
    tampered_token = token[:-2] + ("AA" if token[-2:] != "AA" else "BB")
    with pytest.raises(VaultError):
        vault.decrypt(f"{CIPHERTEXT_PREFIX}:k1:{tampered_token}", purpose="pesu.password")


def test_rotation_supports_old_keys_and_rewraps_idempotently():
    old_key = Fernet.generate_key().decode()
    new_key = Fernet.generate_key().decode()
    old_vault = SecretVault(keys=f"k1:{old_key}", active_key_id="k1")
    old_ciphertext = old_vault.encrypt("secret-value", purpose="pesu.password")

    rotated = SecretVault(
        keys=f"k1:{old_key},k2:{new_key}",
        active_key_id="k2",
    )
    assert rotated.decrypt(old_ciphertext, purpose="pesu.password") == "secret-value"

    rewrapped, changed = rotated.rewrap(old_ciphertext, purpose="pesu.password")
    assert changed is True
    assert rewrapped.startswith("ppc1:k2:")
    assert rotated.decrypt(rewrapped, purpose="pesu.password") == "secret-value"

    same, changed_again = rotated.rewrap(rewrapped, purpose="pesu.password")
    assert changed_again is False
    assert same == rewrapped

    with pytest.raises(VaultError, match="unknown encryption key"):
        SecretVault(keys=f"k2:{new_key}", active_key_id="k2").decrypt(
            old_ciphertext, purpose="pesu.password"
        )


def test_malformed_or_foreign_ciphertext_is_rejected():
    key = Fernet.generate_key().decode()
    vault = SecretVault(keys=f"k1:{key}", active_key_id="k1")
    for value in ("", "plain-text", "ppc1:", "ppc1:k1:", "ppc1:k1:not-base64!"):
        with pytest.raises(VaultError, match="invalid encrypted format|cannot be decrypted"):
            vault.decrypt(value, purpose="pesu.password")


def test_encryption_requires_an_explicit_keyring():
    with pytest.raises(VaultConfigError):
        SecretVault(keys="", active_key_id=None, require_keyring=True)
    vault = SecretVault(keys="", active_key_id=None)
    with pytest.raises(VaultConfigError, match="not configured"):
        vault.encrypt("value", purpose="pesu.password")


def test_keyring_validation_never_echoes_key_material():
    good = Fernet.generate_key().decode()
    with pytest.raises(VaultConfigError) as exc:
        SecretVault(keys=f"k1:{good},k2:not-a-valid-key", active_key_id="k1")
    assert "not-a-valid-key" not in str(exc.value)

    with pytest.raises(VaultConfigError, match="ACTIVE_KEY_ID"):
        parse_keyring(f"k1:{good},k2:{good}", "")
    with pytest.raises(VaultConfigError, match="does not match"):
        parse_keyring(f"k1:{good}", "missing")
    with pytest.raises(VaultConfigError, match="repeats"):
        parse_keyring(f"k1:{good},k1:{good}", "k1")

    keys, active = parse_keyring(f"k1:{good}", "")
    assert active == "k1" and list(keys) == ["k1"]


def test_purpose_and_value_validation():
    key = Fernet.generate_key().decode()
    vault = SecretVault(keys=f"k1:{key}", active_key_id="k1")
    with pytest.raises(ValueError):
        vault.encrypt("value", purpose="Not Valid Purpose")
    with pytest.raises(TypeError):
        vault.encrypt(b"bytes", purpose="pesu.password")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        vault.decrypt("x", purpose="")
