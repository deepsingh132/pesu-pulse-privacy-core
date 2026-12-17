"""Declared data-class egress rules and their enforcement helper.

The rules are intentionally small and conservative. They document which kinds
of data may be sent to which kind of destination from the PESU Pulse backend.
Tests in this repository assert the security-critical prohibitions, especially
that PESU credentials can only go to PESU Academy.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType


class EgressViolation(RuntimeError):
    """Raised when code attempts a destination not allowed for a data class."""


@dataclass(frozen=True)
class EgressRule:
    data_class: str
    description: str
    allowed_destinations: frozenset[str]


_RULES = (
    EgressRule(
        "pesu_credentials",
        "PESU Academy login ID, password and PESU session token.",
        frozenset({"pesu_academy"}),
    ),
    EgressRule(
        "pesu_academic_data",
        "Attendance, timetable, calendar, marks, results, seating and assignment data fetched from PESU Academy.",
        frozenset({"database", "user_device"}),
    ),
    EgressRule(
        "user_ai_content",
        "A student's explicit question, selected PDF/deck excerpts and generated flashcard drafts for opted-in AI features.",
        frozenset({"database", "ai_provider", "user_device"}),
    ),
    EgressRule(
        "email_delivery",
        "Recipient address and the minimum email content needed for an account, digest or alert email.",
        frozenset({"email_provider"}),
    ),
    EgressRule(
        "push_delivery",
        "Device push token and the minimum notification payload needed for delivery.",
        frozenset({"push_provider"}),
    ),
    EgressRule(
        "gif_search_query",
        "A chat GIF search term only; GIF media bytes are loaded by the browser from the provider CDN.",
        frozenset({"gif_provider"}),
    ),
    EgressRule(
        "account_and_study_data",
        "Profile, settings, flashcards, study progress, chat and E-Club content stored for the signed-in student.",
        frozenset({"database", "user_device"}),
    ),
)

EGRESS_RULES = MappingProxyType({rule.data_class: rule for rule in _RULES})


def allowed_destinations(data_class: str) -> frozenset[str]:
    try:
        return EGRESS_RULES[data_class].allowed_destinations
    except KeyError as exc:
        raise EgressViolation(f"Unknown data class: {data_class!r}") from exc


def is_egress_allowed(data_class: str, destination: str) -> bool:
    return destination in allowed_destinations(data_class)


def assert_egress_allowed(data_class: str, destination: str) -> None:
    if not is_egress_allowed(data_class, destination):
        raise EgressViolation(
            f"Egress blocked: {data_class!r} may not be sent to {destination!r}."
        )
