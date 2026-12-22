"""File e pannelli esposti."""

import asyncio
import json
import re
import secrets
from collections.abc import Callable
from urllib.parse import urlsplit

from lazypen.checks.common import Builder, Rule, gap_reason, is_html
from lazypen.checks.context import CheckContext
from lazypen.net import Exchange, RequestFailure, Response
from lazypen.results import CheckResult, Gap, clean_text

SMALL_BODY = 4096
LARGE_BODY = 1_048_576

RULES: dict[str, Rule] = {
    "env_exposed": Rule(
        "critical",
        "File .env raggiungibile",
        "Il file di ambiente è scaricabile dall'esterno e può contenere password e chiavi.",
        "Impedire l'accesso al file dal web e cambiare tutte le credenziali che contiene.",
        ("CWE-538",),
    ),
    "git_exposed": Rule(
        "high",
        "Repository Git raggiungibile",
        "La cartella .git è pubblica: chiunque può ricostruire il codice sorgente.",
        "Bloccare l'accesso alla cartella .git dal web server.",
        ("CWE-527",),
    ),
    "telescope_exposed": Rule(
        "high",
        "Pannello Telescope raggiungibile",
        "Il pannello di debug Telescope è accessibile dall'esterno e mostra richieste, "
        "query ed eccezioni dell'applicazione.",
        "Limitare Telescope agli utenti autorizzati o disattivarlo in produzione.",
        ("CWE-200",),
    ),
    "horizon_exposed": Rule(
        "high",
        "Pannello Horizon raggiungibile",
        "Il pannello Horizon delle code è accessibile dall'esterno.",
        "Limitare Horizon agli utenti autorizzati tramite il gate dedicato.",
        ("CWE-200",),
    ),
    "swagger_exposed": Rule(
        "info",
        "Documentazione API raggiungibile",
        "La documentazione dell'API è pubblica e descrive gli endpoint disponibili.",
        "Verificare che la documentazione sia destinata al pubblico.",
    ),
}

_ENV_LINE = re.compile(r"^(export )?[A-Z][A-Z0-9_]*=", re.M)
_GIT_HEAD = re.compile(r"ref: refs/.*|[0-9a-f]{40}|[0-9a-f]{64}", re.S)


def _text(response: Response) -> str:
    return response.body.decode("utf-8", "replace")


def _is_env(response: Response) -> bool:
    return not is_html(response) and len(_ENV_LINE.findall(_text(response))) >= 2


def _is_git(response: Response) -> bool:
    lines = _text(response).strip().splitlines()
    return not is_html(response) and bool(lines) and bool(_GIT_HEAD.fullmatch(lines[0].strip()))


def _panel(name: str) -> Callable[[Response], bool]:
    title = re.compile(rf"<title>{name}(?:<| - )")
    marker = f'id="{name.lower()}"'

    def matches(response: Response) -> bool:
        text = _text(response)
        return bool(title.search(text)) or marker in text

    return matches


def _is_swagger(response: Response) -> bool:
    if 'id="swagger-ui"' in _text(response):
        return True
    try:
        data = json.loads(response.body)
    except (ValueError, RecursionError):
        # Un JSON annidato oltre il limite dell'interprete è solo "non riconosciuto".
        return False
    return isinstance(data, dict) and ("openapi" in data or "swagger" in data)


SIGNATURES: dict[str, Callable[[Response], bool]] = {
    "env_exposed": _is_env,
    "git_exposed": _is_git,
    "telescope_exposed": _panel("Telescope"),
    "horizon_exposed": _panel("Horizon"),
    "swagger_exposed": _is_swagger,
}
INITIAL = [
    ("/.env", "env_exposed", SMALL_BODY),
    ("/.git/HEAD", "git_exposed", SMALL_BODY),
    ("/telescope", "telescope_exposed", LARGE_BODY),
    ("/horizon", "horizon_exposed", LARGE_BODY),
    ("/api/swagger", "swagger_exposed", LARGE_BODY),
]
KIND_RULES = {
    "telescope": "telescope_exposed",
    "horizon": "horizon_exposed",
    "swagger": "swagger_exposed",
}


def _same_path(a: str, b: str) -> bool:
    return (a.rstrip("/") or "/") == (b.rstrip("/") or "/")


def _encoded(response: Response) -> bool:
    values = [v.strip().lower() for v in response.values("content-encoding")]
    return any(v not in ("", "identity") for v in values)


async def _probe(ctx: CheckContext, path: str, max_body: int) -> Exchange | RequestFailure:
    try:
        return await ctx.client.fetch(ctx.subject + path, max_body=max_body)
    except RequestFailure as failure:
        return failure


async def check_exposures(ctx: CheckContext) -> CheckResult:
    paths = [(p, rule, size) for p, rule, size in INITIAL]
    known = {p.rstrip("/") or "/" for p, _, _ in paths}
    for extra in ctx.exposures.extra_paths:
        key = extra.path.rstrip("/") or "/"
        if key not in known:
            known.add(key)
            paths.append((extra.path, KIND_RULES[extra.kind], LARGE_BODY))

    canary_path = f"/lazypen-{secrets.token_hex(8)}"
    canary = await _probe(ctx, canary_path, LARGE_BODY)
    canary_response: Response | None = None
    if (
        isinstance(canary, Exchange)
        and gap_reason(canary) is None
        and not _encoded(canary.final)
    ):
        canary_response = canary.final
    # Con la richiesta di confronto inconclusa i problemi sono solo probabili.
    confidence = "confirmed" if canary_response is not None else "probable"

    outcomes = await asyncio.gather(*(_probe(ctx, p, size) for p, _, size in paths))

    out = Builder(ctx, None, RULES)
    notes: list[str] = []
    budget = False
    for (path, rule, _), outcome in zip(paths, outcomes, strict=True):
        location = f"path:{path}"
        if isinstance(outcome, RequestFailure):
            out.gaps.append(Gap(location=location, reason=outcome.reason))
            budget = budget or outcome.reason == "budget_exhausted"
            continue
        final = outcome.final
        if outcome.blocked_redirect is not None:
            blocked_path = urlsplit(outcome.blocked_redirect).path
            if _same_path(blocked_path, path):
                out.gaps.append(Gap(location=location, reason="out_of_scope_redirect"))
                continue
            out.verify(location)
            continue
        if reason := gap_reason(outcome):
            out.gaps.append(Gap(location=location, reason=reason))
            continue
        if final.status == 200 and _encoded(final):
            out.gaps.append(Gap(location=location, reason="encoded_response"))
            continue
        out.verify(location)
        if final.status != 200:
            continue
        signature = SIGNATURES[rule]
        if not signature(final) or (
            canary_response is not None
            and canary_response.status == 200
            and signature(canary_response)
        ):
            notes.append(f"{path}: risposta 200 con contenuto non riconosciuto")
            continue
        evidence = {"path": path}
        detail = ""
        destination = urlsplit(final.url).path or "/"
        if len(outcome.hops) > 1 and not _same_path(destination, path):
            # La posizione resta quella richiesta; l'evidenza mostra dove porta il redirect.
            destination = clean_text(destination)
            evidence["redirected_to"] = destination
            detail = f" La richiesta a {path} è stata reindirizzata a {destination}."
        out.add(rule, location, evidence, response=final, confidence=confidence, detail=detail)

    if budget:
        return out.result("failed", "budget_exhausted", notes)
    if not out.verified:
        return out.result("failed", out.gaps[0].reason, notes)
    return out.result(notes=notes)
