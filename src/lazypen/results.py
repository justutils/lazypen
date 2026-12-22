"""Modelli salvati: problema, esito del controllo."""

import hashlib
import json
import unicodedata
from datetime import UTC, datetime
from typing import Literal

from pydantic import field_validator

from lazypen.models import Model

Severity = Literal["info", "low", "medium", "high", "critical", "unknown"]


class Finding(Model):
    fingerprint: str
    check_id: str
    revision: str
    rule: str
    subject: str
    location: str
    severity: Severity
    confidence: Literal["confirmed", "probable"]
    title: str
    explanation: str
    recommendation: str
    evidence: dict[str, str] = {}
    references: list[str] = []
    final_url: str | None = None
    status_code: int | None = None


class Gap(Model):
    location: str  # "*" = intero controllo
    reason: str


class CheckResult(Model):
    check_id: str
    revision: str
    target_id: str
    subject: str
    status: Literal["completed", "failed", "cancelled", "skipped"]
    outcome: Literal["finding", "no_finding", "inconclusive", "not_applicable"]
    reason: str | None = None
    findings: list[Finding] = []
    verified: list[str] = []
    gaps: list[Gap] = []
    notes: list[str] = []
    final_url: str | None = None
    status_code: int | None = None


class OpenProblem(Model):
    finding: Finding
    found_in: str
    reason: str


class ProblemChange(Model):
    state: Literal[
        "still_present", "not_detected", "unverifiable", "new", "not_previously_verified"
    ]
    fingerprint: str
    title: str
    severity: Severity
    subject: str
    location: str
    reason: str | None = None


class RunResults(Model):
    schema_version: Literal["1.0"] = "1.0"
    run_id: str
    checks: list[CheckResult] = []
    carried: list[OpenProblem] = []
    changes: list[ProblemChange] = []


class RunManifest(Model):
    schema_version: Literal["1.0"] = "1.0"
    run_id: str
    status: Literal["queued", "running", "completed", "failed", "cancelled", "interrupted"]
    parent_run_id: str | None = None
    started_at: datetime
    ended_at: datetime | None = None
    lazypen_version: str
    python_version: str
    environment: dict
    environment_path: str | None
    registered: bool
    resolved: dict[str, list[str]] = {}
    unverified_origins: list[str] = []
    requests_sent: int = 0

    @field_validator("started_at", "ended_at")
    @classmethod
    def _utc(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Data senza fuso orario")
        return value.astimezone(UTC)


def fingerprint(check_id: str, rule: str, subject: str, location: str) -> str:
    data = json.dumps([check_id, rule, subject, location], separators=(",", ":"))
    return hashlib.sha256(data.encode()).hexdigest()[:32]


def clean_text(value: str, limit: int = 200) -> str:
    text = "".join(c for c in value if not unicodedata.category(c).startswith("C"))
    return text if len(text) <= limit else text[:limit] + "…"
