"""Modelli salvati: problema, esito del controllo."""

import hashlib
import json
import unicodedata
from typing import Literal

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


def fingerprint(check_id: str, rule: str, subject: str, location: str) -> str:
    data = json.dumps([check_id, rule, subject, location], separators=(",", ":"))
    return hashlib.sha256(data.encode()).hexdigest()[:32]


def clean_text(value: str, limit: int = 200) -> str:
    text = "".join(c for c in value if not unicodedata.category(c).startswith("C"))
    return text if len(text) <= limit else text[:limit] + "…"
