"""Evidence freshness: is this artifact still a fair picture of how the system runs today?

CMMC and SP 800-171A don't set a fixed age for evidence; an assessor judges whether it reflects the
current state. These windows are defaults a team can override per artifact (max_age_days at upload)
or per deployment (AEGIS_EVIDENCE_MAX_AGE_<KIND>=days). They are deliberately conservative for
exports that drift quickly (logs, scans, access reviews) and longer for documents.
"""
from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

DEFAULT_MAX_AGE_DAYS: dict[str, int] = {
    # operating evidence: shows a control is working; drifts quickly
    "configuration": 90,
    "log_export": 30,
    "vulnerability_report": 30,
    "access_review": 90,
    "training_record": 365,
    "network_diagram": 365,
    # documents: show a control is defined; reviewed at least yearly
    "policy": 365,
    "procedure": 365,
    "ssp": 365,
    "incident_response_plan": 365,
    "technical_specification": 365,
}
FALLBACK_DAYS = 180
EXPIRING_SOON_DAYS = 14
STATES = ("CURRENT", "EXPIRING_SOON", "STALE")


def max_age_days(kind: str) -> int:
    env = os.getenv(f"AEGIS_EVIDENCE_MAX_AGE_{kind.upper()}")
    if env and env.isdigit() and int(env) > 0:
        return int(env)
    return DEFAULT_MAX_AGE_DAYS.get(kind, FALLBACK_DAYS)


def _aware(d: datetime) -> datetime:
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def default_expiry(kind: str, collected_at: datetime) -> datetime:
    return _aware(collected_at) + timedelta(days=max_age_days(kind))


def assess(kind: str, collected_at: datetime, expires_at: datetime | None, as_of: datetime | None = None) -> dict:
    """Freshness of one artifact at `as_of` (default: now). Pure function; no database access."""
    now = _aware(as_of or datetime.now(timezone.utc))
    collected = _aware(collected_at)
    explicit = expires_at is not None
    expiry = _aware(expires_at) if explicit else default_expiry(kind, collected)
    days_left = (expiry - now).days
    if now >= expiry:
        state = "STALE"
    elif days_left <= EXPIRING_SOON_DAYS:
        state = "EXPIRING_SOON"
    else:
        state = "CURRENT"
    return {"state": state, "collected_at": collected.isoformat(), "expires_at": expiry.isoformat(),
            "age_days": max(0, (now - collected).days), "days_left": days_left,
            "window": "explicit" if explicit else f"default {max_age_days(kind)} days for {kind}"}
