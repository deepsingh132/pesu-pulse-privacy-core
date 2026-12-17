from __future__ import annotations

import pytest

from pesu_pulse_privacy_core import (
    EGRESS_RULES,
    EgressViolation,
    allowed_destinations,
    assert_egress_allowed,
    is_egress_allowed,
)


def test_pesu_credentials_can_only_go_to_pesu_academy():
    assert allowed_destinations("pesu_credentials") == frozenset({"pesu_academy"})
    assert is_egress_allowed("pesu_credentials", "pesu_academy") is True
    for destination in (
        "database",
        "ai_provider",
        "email_provider",
        "push_provider",
        "gif_provider",
        "user_device",
    ):
        assert is_egress_allowed("pesu_credentials", destination) is False
        with pytest.raises(EgressViolation):
            assert_egress_allowed("pesu_credentials", destination)


def test_ai_never_receives_academic_or_delivery_data():
    assert is_egress_allowed("user_ai_content", "ai_provider") is True
    for data_class in (
        "pesu_credentials",
        "pesu_academic_data",
        "email_delivery",
        "push_delivery",
        "account_and_study_data",
    ):
        assert is_egress_allowed(data_class, "ai_provider") is False


def test_egress_destinations_are_narrow():
    assert allowed_destinations("email_delivery") == frozenset({"email_provider"})
    assert allowed_destinations("push_delivery") == frozenset({"push_provider"})
    assert allowed_destinations("gif_search_query") == frozenset({"gif_provider"})
    assert "ai_provider" not in allowed_destinations("gif_search_query")
    with pytest.raises(EgressViolation):
        allowed_destinations("unknown")


def test_policy_is_exposed_read_only():
    with pytest.raises(TypeError):
        EGRESS_RULES["new_class"] = None  # type: ignore[index]
