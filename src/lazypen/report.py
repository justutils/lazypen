"""Report Markdown e testo per terminale, più il codice di uscita.

Ogni testo che può provenire dal bersaglio o da file salvati passa da `_md` o `_term`:
senza caratteri di controllo e, nel Markdown, senza sintassi attiva.
"""

import re
from pathlib import Path

from lazypen.results import (
    CheckResult,
    Finding,
    OpenProblem,
    ProblemChange,
    RunManifest,
    RunResults,
    clean_text,
)

_LIMIT = 300
_SEVERITY_ORDER = ["critical", "high", "medium", "low", "unknown"]
_SEVERITY_LABEL = {
    "critical": "CRITICO",
    "high": "ALTO",
    "medium": "MEDIO",
    "low": "BASSO",
    "unknown": "SCONOSCIUTO",
    "info": "INFO",
}
_STATUS_LABEL = {
    "completed": "completato",
    "failed": "fallito",
    "cancelled": "annullato",
    "skipped": "non eseguito",
}
_RUN_STATUS = {
    "queued": "in coda",
    "running": "in corso",
    "completed": "conclusa",
    "failed": "fallita",
    "cancelled": "annullata",
    "interrupted": "interrotta",
}
_STATE_LABEL = {
    "still_present": "ancora presente",
    "not_detected": "non più rilevato",
    "unverifiable": "non verificabile",
    "new": "nuovo",
    "not_previously_verified": "non verificato in precedenza",
}
REASON_TEXT = {
    "timeout": "tempo scaduto",
    "dns_error": "nome non risolvibile",
    "forbidden_address": "indirizzo non consentito",
    "out_of_scope": "destinazione fuori ambito",
    "out_of_scope_redirect": "redirect verso una destinazione fuori ambito: valuta di dichiararla",
    "too_many_redirects": "troppi redirect",
    "budget_exhausted": "budget di richieste esaurito",
    "protocol_error": "risposta HTTP non valida",
    "connection_error": "connessione non riuscita",
    "tls_error": "errore TLS",
    "internal_error": "errore interno",
    "cancelled": "esecuzione annullata",
    "unhealthy_response": "risposta 5xx o 429 del server",
    "encoded_response": "risposta compressa nonostante la richiesta di identity",
    "position_not_verified": "posizione non verificata",
    "check_excluded": "controllo escluso",
    "check_failed": "controllo fallito",
    "check_skipped": "controllo non eseguito",
    "check_cancelled": "controllo annullato",
    "not_executed": "controllo non eseguito",
    "not_comparable": "risultato non confrontabile",
    "response_changed": "risposta diversa dalla precedente",
    "detected": "rilevato",
    "not_implemented": "controllo non ancora implementato",
    "incompatible_target": "tipo di bersaglio non compatibile",
    "destructive_disabled": "test invasivi disabilitati nell'ambiente",
    "permission_denied": "permesso specifico mancante",
    "unknown_effect": "effetto sconosciuto o non dichiarato",
    "temporary_target": "bersaglio temporaneo: effetto non consentito",
}

_LABEL_WIDTH = max(len(v) for v in _SEVERITY_LABEL.values()) + 1
_MD_SPECIAL = re.compile(r"([\\|<>\[\]()`*_#&!~@])")


def _reason(code: str | None) -> str:
    if code is None:
        return "motivo non indicato"
    return REASON_TEXT.get(code) or f"motivo: {clean_text(code, 80)}"


def _gap_summary(check: CheckResult) -> str:
    """Motivo e numero di posizioni, es. «tempo scaduto su 2 percorsi»."""
    reasons = list(dict.fromkeys(g.reason for g in check.gaps))
    text = " / ".join(_reason(r) for r in reasons[:2]) + (" / …" if len(reasons) > 2 else "")
    if any(g.location == "*" for g in check.gaps):
        return f"{text} sull'intero controllo"
    count = len(check.gaps)
    return f"{text} su {_plural(count, 'percorso', 'percorsi')}"


def _md(text: str, limit: int = _LIMIT) -> str:
    """Testo neutralizzato: nessun link, tabella, HTML, titolo o enfasi."""
    escaped = _MD_SPECIAL.sub(r"\\\1", clean_text(text, limit))
    return escaped.replace("://", ":\\/\\/").replace("www.", "www\\.")


def _term(text: str, limit: int = _LIMIT) -> str:
    return clean_text(text, limit)


def _all_findings(results: RunResults) -> list[Finding]:
    seen: set[str] = set()
    found: list[Finding] = []
    for check in results.checks:
        for finding in check.findings:
            if finding.fingerprint not in seen:
                seen.add(finding.fingerprint)
                found.append(finding)
    return found


def _by_severity(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: _SEVERITY_ORDER.index(f.severity))


def _problems(results: RunResults) -> list[Finding]:
    return _by_severity([f for f in _all_findings(results) if f.severity != "info"])


def _infos(results: RunResults) -> list[Finding]:
    return [f for f in _all_findings(results) if f.severity == "info"]


def _finding_md(finding: Finding) -> list[str]:
    lines = [
        f"### {_SEVERITY_LABEL[finding.severity]} — {_md(finding.title)}",
        "",
        f"- Controllo: {_md(finding.check_id)} (regola {_md(finding.rule)})",
        f"- Posizione: {_md(finding.location)}",
        f"- Confidenza: {'confermata' if finding.confidence == 'confirmed' else 'probabile'}",
    ]
    if finding.final_url:
        status = f" (HTTP {finding.status_code})" if finding.status_code is not None else ""
        lines.append(f"- URL finale: {_md(finding.final_url)}{status}")
    lines.append(f"- Spiegazione: {_md(finding.explanation, 600)}")
    lines.append(f"- Raccomandazione: {_md(finding.recommendation, 600)}")
    for key, value in sorted(finding.evidence.items()):
        lines.append(f"- Evidenza {_md(key, 80)}: {_md(value)}")
    for ref in finding.references:
        lines.append(f"- Riferimento: {_md(ref, 120)}")
    lines.append("")
    return lines


def _change_md(change: ProblemChange) -> str:
    text = f"- {_STATE_LABEL[change.state]}: {_md(change.title)} ({_md(change.location)})"
    if change.reason:
        text += f" — {_md(_reason(change.reason))}"
    return text


def _open_md(problem: OpenProblem) -> str:
    finding = problem.finding
    return (
        f"- {_SEVERITY_LABEL[finding.severity]} — {_md(finding.title)} ({_md(finding.location)}); "
        f"rilevato in {_md(problem.found_in, 40)}; {_md(_reason(problem.reason))}"
    )


def _is_open_check(check: CheckResult) -> bool:
    if check.status == "skipped":
        return False
    return check.status != "completed" or check.outcome == "inconclusive" or bool(check.gaps)


def _check_md(check: CheckResult) -> list[str]:
    head = f"- {_md(check.check_id)} su {_md(check.subject)}: {_STATUS_LABEL[check.status]}"
    if check.reason:
        head += f" — {_md(_reason(check.reason))}"
    if not check.reason and check.gaps:
        head += f" — {_md(_gap_summary(check))}"
    lines = [head]
    for gap in check.gaps:
        where = "intero controllo" if gap.location == "*" else gap.location
        lines.append(f"  - {_md(where)}: {_md(_reason(gap.reason))}")
    return lines


def render_summary(manifest: RunManifest, results: RunResults) -> str:
    env_id = manifest.environment.get("id", "")
    lines = [
        f"# Esecuzione {_md(manifest.run_id, 60)}",
        "",
        f"- Ambiente: {_md(str(env_id))}",
        f"- Stato: {_RUN_STATUS[manifest.status]}",
        f"- Inizio: {manifest.started_at.isoformat()}",
    ]
    if manifest.ended_at is not None:
        lines.append(f"- Fine: {manifest.ended_at.isoformat()}")
    lines.append(f"- Richieste inviate: {manifest.requests_sent}")
    lines.append("")

    lines += ["## Problemi", ""]
    problems = _problems(results)
    if problems:
        for finding in problems:
            lines += _finding_md(finding)
    else:
        lines += ["Nessun problema rilevato.", ""]

    if infos := _infos(results):
        lines += ["## Informazioni", ""]
        for finding in infos:
            lines += _finding_md(finding)

    if manifest.parent_run_id is not None:
        lines += [f"## Confronto con {_md(manifest.parent_run_id, 60)}", ""]
        if results.changes:
            lines += [_change_md(change) for change in results.changes]
        else:
            lines.append("Nessuna differenza rispetto all'esecuzione precedente.")
        lines.append("")

    if results.carried:
        lines += ["## Problemi ancora aperti", ""]
        lines += [_open_md(problem) for problem in results.carried]
        lines.append("")

    unfinished = [c for c in results.checks if _is_open_check(c)]
    if unfinished:
        lines += ["## Controlli falliti o inconclusivi", ""]
        for check in unfinished:
            lines += _check_md(check)
        lines.append("")

    skipped = [c for c in results.checks if c.status == "skipped"]
    if skipped:
        lines += ["## Controlli non eseguiti", ""]
        for check in skipped:
            lines.append(
                f"- {_md(check.check_id)} su {_md(check.subject)} — {_md(_reason(check.reason))}"
            )
        lines.append("")

    notes = [(c, n) for c in results.checks for n in c.notes]
    if notes:
        lines += ["## Note", ""]
        lines += [f"- {_md(c.check_id)}: {_md(n)}" for c, n in notes]
        lines.append("")

    if manifest.unverified_origins:
        lines += ["## Certificati non verificati", ""]
        lines.append(
            "I controlli HTTP sono proseguiti senza verificare il certificato di queste origini; "
            "la validità del certificato non è oggetto di questa esecuzione."
        )
        lines += [f"- {_md(origin)}" for origin in manifest.unverified_origins]
        lines.append("")

    return "\n".join(lines).rstrip("\n") + "\n"


def _plural(count: int, one: str, many: str) -> str:
    return f"{count} {one if count == 1 else many}"


def _check_line(check: CheckResult, label: str) -> str:
    problems = [f for f in check.findings if f.severity != "info"]
    infos = [f for f in check.findings if f.severity == "info"]
    if check.status == "completed" and check.outcome == "inconclusive":
        status = "inconclusivo"
    elif check.status == "completed" and check.outcome == "not_applicable":
        status = "non applicabile"
    else:
        status = _STATUS_LABEL[check.status]
    parts = []
    if problems:
        parts.append(_plural(len(problems), "problema", "problemi"))
    if infos:
        parts.append(_plural(len(infos), "informazione", "informazioni"))
    if check.status == "completed" and check.outcome == "no_finding":
        parts.append("nessun problema rilevato")
    if check.reason:
        parts.append(_reason(check.reason))
    elif check.gaps:
        parts.append(_gap_summary(check))
    return f"{_term(label):<28} {status:<13} {_term('; '.join(parts))}".rstrip()


def render_terminal(manifest: RunManifest, results: RunResults, path: Path) -> str:
    env_id = str(manifest.environment.get("id", ""))
    lines = [
        f"Esecuzione {_term(manifest.run_id, 60)}  ambiente: {_term(env_id)}  "
        f"stato: {_RUN_STATUS[manifest.status]}"
    ]
    multiple = len({c.target_id for c in results.checks}) > 1
    for check in results.checks:
        label = f"{check.check_id} ({check.target_id})" if multiple else check.check_id
        lines.append(_check_line(check, label))
    shown = _problems(results) + _infos(results)
    if shown:
        lines.append("")
        for finding in shown:
            lines.append(
                f"{_SEVERITY_LABEL[finding.severity]:<{_LABEL_WIDTH}}{_term(finding.title)}  "
                f"{_term(finding.final_url or finding.location)}"
            )
    if results.changes:
        lines.append("")
        for change in results.changes:
            line = f"{_STATE_LABEL[change.state]}: {_term(change.title)}"
            if change.reason:
                line += f" — {_term(_reason(change.reason))}"
            lines.append(line)
    if results.carried:
        lines.append("")
        lines.append(f"Problemi ancora aperti: {len(results.carried)}")
    lines += ["", f"Report: {_term(str(path / 'summary.md'), 1000)}"]
    return "\n".join(lines)


def exit_code(manifest: RunManifest, results: RunResults) -> int:
    """130 se annullata; 3 se un controllo è fallito, saltato o inconclusivo; altrimenti 0."""
    if manifest.status == "cancelled":
        return 130
    if manifest.status in ("failed", "interrupted", "queued", "running"):
        return 3
    for check in results.checks:
        if check.status in ("failed", "skipped", "cancelled") or check.outcome == "inconclusive":
            return 3
        if check.gaps:
            return 3
    return 0
