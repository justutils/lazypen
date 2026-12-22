"""Confronto dei problemi fra due esecuzioni (funzioni pure, senza rete).

Regola di sicurezza: un problema non è mai "non rilevato" se il controllo non è
stato completato, non è confrontabile e non ha verificato quella posizione.
"""

from typing import Literal

from lazypen.results import (
    CheckResult,
    Finding,
    Gap,
    OpenProblem,
    ProblemChange,
    RunResults,
)

PAGE_CHECKS = frozenset({"http.headers", "http.cookies", "http.cors"})


def open_problems(results: RunResults) -> list[OpenProblem]:
    problems: list[OpenProblem] = []
    seen: set[str] = set()
    for check in results.checks:
        for finding in check.findings:
            if finding.fingerprint not in seen:
                seen.add(finding.fingerprint)
                problems.append(
                    OpenProblem(finding=finding, found_in=results.run_id, reason="detected")
                )
    for carried in results.carried:
        if carried.finding.fingerprint not in seen:
            seen.add(carried.finding.fingerprint)
            problems.append(carried)
    return problems


def _covers(pattern: str, location: str) -> bool:
    if pattern.endswith("*"):
        return location.startswith(pattern[:-1])
    return pattern == location


def _matching_gap(check: CheckResult, location: str) -> Gap | None:
    exact = [g for g in check.gaps if g.location == location]
    matching = exact or [g for g in check.gaps if _covers(g.location, location)]
    return matching[0] if matching else None


def _is_verified(check: CheckResult, location: str) -> bool:
    # Una lacuna che copre la posizione prevale su `verified`.
    if _matching_gap(check, location) is not None:
        return False
    return any(_covers(entry, location) for entry in check.verified)


def _gap_reason(check: CheckResult, location: str) -> str:
    gap = _matching_gap(check, location)
    return gap.reason if gap else "position_not_verified"


def _first(checks: list[CheckResult], check_id: str, subject: str) -> CheckResult | None:
    for check in checks:
        if check.check_id == check_id and check.subject == subject:
            return check
    return None


def _same_response(finding: Finding, check: CheckResult) -> bool:
    return finding.final_url == check.final_url and finding.status_code == check.status_code


def _unverifiable_reason(finding: Finding, checks: list[CheckResult]) -> str | None:
    """Motivo per cui il problema non è verificabile, o None se è risolto."""
    check = _first(checks, finding.check_id, finding.subject)
    if check is None:
        if any(c.check_id == finding.check_id for c in checks):
            return "not_comparable"
        return "not_executed"
    if check.revision != finding.revision:
        return "not_comparable"
    if check.status != "completed":
        return check.reason or "check_" + check.status
    if not _is_verified(check, finding.location):
        return _gap_reason(check, finding.location)
    if finding.check_id in PAGE_CHECKS and not _same_response(finding, check):
        return "response_changed"
    return None


State = Literal["still_present", "not_detected", "unverifiable", "new", "not_previously_verified"]


def _change(state: State, finding: Finding, reason: str | None = None) -> ProblemChange:
    return ProblemChange(
        state=state,
        fingerprint=finding.fingerprint,
        title=finding.title,
        severity=finding.severity,
        subject=finding.subject,
        location=finding.location,
        reason=reason,
    )


def _was_verified(previous: RunResults, check: CheckResult, finding: Finding) -> bool:
    # Qui si confronta anche target_id (il bersaglio deve essere lo stesso per dire "nuovo"),
    # mentre la risoluzione usa solo (check_id, subject).
    old = _first(previous.checks, check.check_id, check.subject)
    return (
        old is not None
        and old.revision == check.revision
        and old.target_id == check.target_id
        and old.status == "completed"
        and _is_verified(old, finding.location)
        and (
            check.check_id not in PAGE_CHECKS
            or (old.final_url, old.status_code) == (check.final_url, check.status_code)
        )
    )


def compare(
    previous: RunResults,
    checks: list[CheckResult],
    excluded: set[tuple[str, str]],
) -> tuple[list[ProblemChange], list[OpenProblem]]:
    new_fingerprints = {f.fingerprint for check in checks for f in check.findings}
    changes: list[ProblemChange] = []
    carried: list[OpenProblem] = []
    previous_problems = open_problems(previous)

    for problem in previous_problems:
        finding = problem.finding
        if finding.fingerprint in new_fingerprints:
            changes.append(_change("still_present", finding))
            continue
        if (finding.check_id, finding.subject) in excluded:
            reason: str | None = "check_excluded"
        else:
            reason = _unverifiable_reason(finding, checks)
        if reason is None:
            changes.append(_change("not_detected", finding))
            continue
        changes.append(_change("unverifiable", finding, reason))
        if reason == "not_executed" and finding.severity == "info":
            continue
        carried.append(problem.model_copy(update={"reason": reason}))

    previous_fingerprints = {p.finding.fingerprint for p in previous_problems}
    seen: set[str] = set()
    for check in checks:
        for finding in check.findings:
            if finding.fingerprint in previous_fingerprints or finding.fingerprint in seen:
                continue
            seen.add(finding.fingerprint)
            state = "new" if _was_verified(previous, check, finding) else "not_previously_verified"
            changes.append(_change(state, finding))
    return changes, carried
