"""Header di sicurezza, attributi dei cookie e CORS."""

import ipaddress
import re
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime

from lazypen.checks.common import Builder, Rule, gap_reason, is_html
from lazypen.checks.context import CheckContext
from lazypen.results import CheckResult, Gap, clean_text
from lazypen.urls import parse_url

CORS_ORIGIN = "https://lazypen.invalid"
HSTS_MIN = 15552000


RULES: dict[str, Rule] = {
    "hsts_missing": Rule(
        "medium",
        "HSTS assente o non valido",
        "Il sito HTTPS non invia un header Strict-Transport-Security valido: i browser "
        "possono ancora essere indotti a usare HTTP.",
        "Inviare Strict-Transport-Security con max-age di almeno 15552000 secondi.",
    ),
    "hsts_short": Rule(
        "low",
        "HSTS con durata troppo breve",
        "Il valore max-age di Strict-Transport-Security è inferiore a sei mesi.",
        "Portare max-age ad almeno 15552000 secondi.",
    ),
    "csp_missing": Rule(
        "medium",
        "Content-Security-Policy assente",
        "La pagina HTML non invia una Content-Security-Policy (Report-Only non conta).",
        "Definire una Content-Security-Policy restrittiva.",
    ),
    "framing_missing": Rule(
        "medium",
        "Protezione dal framing assente",
        "La pagina HTML non vieta di essere incorporata in frame di altri siti.",
        "Inviare X-Frame-Options (DENY o SAMEORIGIN) oppure frame-ancestors nella CSP.",
        ("CWE-1021",),
    ),
    "referrer_policy_missing": Rule(
        "low",
        "Referrer-Policy assente",
        "La pagina HTML non limita le informazioni inviate nell'header Referer.",
        "Inviare Referrer-Policy, ad esempio strict-origin-when-cross-origin.",
    ),
    "nosniff_missing": Rule(
        "low",
        "X-Content-Type-Options assente",
        "La risposta non chiede ai browser di rispettare il Content-Type dichiarato.",
        "Inviare X-Content-Type-Options: nosniff.",
    ),
    "header_disclosure": Rule(
        "info",
        "Header che espone informazioni: {name}",
        "L'header {name} rivela dettagli interni del server o dell'applicazione.",
        "Rimuovere l'header dalle risposte pubbliche.",
        ("CWE-200",),
    ),
    "cookie_secure_missing": Rule(
        "medium",
        "Cookie senza Secure: {name}",
        "Il cookie {name} è stato ricevuto via HTTPS senza l'attributo Secure.",
        "Aggiungere l'attributo Secure al cookie.",
        ("CWE-614",),
    ),
    "cookie_httponly_missing": Rule(
        "low",
        "Cookie senza HttpOnly: {name}",
        "Il cookie {name} è leggibile da JavaScript.",
        "Aggiungere l'attributo HttpOnly se il cookie non serve agli script.",
        ("CWE-1004",),
    ),
    "cookie_samesite_missing": Rule(
        "low",
        "Cookie senza SameSite: {name}",
        "Il cookie {name} non ha un attributo SameSite valido.",
        "Impostare SameSite=Lax o Strict (o None con Secure se necessario).",
        ("CWE-1275",),
    ),
    "cors_reflected_credentials": Rule(
        "high",
        "CORS riflette l'origine con credenziali",
        "Il server riflette qualsiasi Origin e ammette le credenziali: un sito terzo "
        "può leggere risposte autenticate.",
        "Ammettere solo un elenco fisso di origini fidate.",
        ("CWE-942",),
    ),
    "cors_reflected": Rule(
        "low",
        "CORS riflette l'origine",
        "Il server riflette qualsiasi Origin nell'header Access-Control-Allow-Origin.",
        "Ammettere solo un elenco fisso di origini fidate.",
        ("CWE-942",),
    ),
    "cors_wildcard": Rule(
        "info",
        "CORS aperto a tutte le origini",
        "Il server risponde con Access-Control-Allow-Origin: *.",
        "Verificare che la risorsa sia davvero pubblica.",
        ("CWE-942",),
    ),
}


def _max_age(value: str) -> int | None:
    for directive in value.split(";"):
        name, _, raw = directive.partition("=")
        if name.strip().lower() == "max-age":
            raw = raw.strip().strip('"')
            return int(raw) if raw.isascii() and raw.isdigit() else None
    return None


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


# Sorgenti che ammettono qualsiasi origine: `*`, solo schema (`https:`) o `schema://*`.
# Anche con porta o percorso (`https://*:443`, `*:*`, `http://*/x`) l'host `*` vale ogni origine.
_ANY_ORIGIN = re.compile(
    r"[a-z][a-z0-9+.-]*:|(?:[a-z][a-z0-9+.-]*://)?\*(?::(?:[0-9]+|\*))?(?:/.*)?", re.I
)


def _frame_ancestors_protects(policy: str) -> bool:
    """Vero se la policy ha frame-ancestors senza sorgenti che consentono ogni origine."""
    for directive in policy.split(";"):
        tokens = directive.split()
        if tokens and tokens[0].lower() == "frame-ancestors":
            return not any(_ANY_ORIGIN.fullmatch(token) for token in tokens[1:])
    return False


async def check_headers(ctx: CheckContext) -> CheckResult:
    exchange = await ctx.pages.get(ctx.client, ctx.subject)
    final = exchange.final
    out = Builder(ctx, final, RULES)
    if reason := gap_reason(exchange):
        out.gaps.append(Gap(location="*", reason=reason))
        return out.result()
    html = is_html(final)
    scheme, host, _, _ = parse_url(final.url)

    if scheme == "https" and not _is_ip(host):
        location = "header:strict-transport-security"
        values = final.values("strict-transport-security")
        age = _max_age(values[0]) if values else None
        shown = {"header": "strict-transport-security"}
        if values:
            shown["value"] = clean_text(values[0])
        if not age:
            out.add("hsts_missing", location, shown)
        elif age < HSTS_MIN:
            out.add("hsts_short", location, shown)
        out.verify(location)

    if html:
        csp = [v for v in final.values("content-security-policy") if v.strip()]
        if not csp:
            out.add(
                "csp_missing",
                "header:content-security-policy",
                {"header": "content-security-policy"},
            )
        out.verify("header:content-security-policy")

        frame = final.values("x-frame-options")
        protected = any(v.strip().upper() in ("DENY", "SAMEORIGIN") for v in frame) or any(
            _frame_ancestors_protects(v) for v in csp
        )
        if not protected:
            evidence = {"header": "x-frame-options"}
            if frame:
                evidence["value"] = clean_text(frame[0])
            out.add("framing_missing", "header:x-frame-options", evidence)
        out.verify("header:x-frame-options")

        if not final.values("referrer-policy"):
            out.add(
                "referrer_policy_missing", "header:referrer-policy", {"header": "referrer-policy"}
            )
        out.verify("header:referrer-policy")

    sniff = final.values("x-content-type-options")
    tokens = {t.strip().lower() for v in sniff for t in v.split(",")}
    if "nosniff" not in tokens:
        evidence = {"header": "x-content-type-options"}
        if sniff:
            evidence["value"] = clean_text(sniff[0])
        out.add("nosniff_missing", "header:x-content-type-options", evidence)
    out.verify("header:x-content-type-options")

    names = list(dict.fromkeys(name for name, _ in final.headers))
    for name in names:
        if name == "x-powered-by":
            value = clean_text(final.values(name)[0])
            out.add("header_disclosure", f"header:{name}", {"header": name, "value": value}, name)
        elif name == "x-cache-key" or name.startswith("x-debug-"):
            shown = clean_text(name)
            out.add("header_disclosure", f"header:{shown}", {"header": shown}, shown)
    out.verify("header:x-powered-by", "header:x-cache-key", "header:x-debug-*")
    return out.result()


def _parse_set_cookie(raw: str) -> tuple[str, dict[str, str]] | None:
    first, *attributes = raw.split(";")
    name, sep, _ = first.partition("=")
    name = name.strip()
    if not sep or not name:
        return None
    parsed: dict[str, str] = {}
    for attribute in attributes:
        key, _, value = attribute.partition("=")
        parsed[key.strip().lower()] = value.strip()
    return name, parsed


def _expired(value: str) -> bool:
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError, OverflowError):
        return False
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return when <= datetime.now(UTC)


_MAX_AGE = re.compile(r"-?[0-9]+")


def _deleted(attributes: dict[str, str]) -> bool:
    # Max-Age valido prevale su Expires; uno non valido si ignora (RFC 6265 §5.2.2).
    # Una data non valida non è una cancellazione.
    max_age = attributes.get("max-age", "")
    if max_age.isascii() and _MAX_AGE.fullmatch(max_age):
        return int(max_age) <= 0
    return "expires" in attributes and _expired(attributes["expires"])


async def check_cookies(ctx: CheckContext) -> CheckResult:
    exchange = await ctx.pages.get(ctx.client, ctx.subject)
    out = Builder(ctx, exchange.final, RULES)
    reason = gap_reason(exchange)
    hops = exchange.hops[:-1] if reason == "unhealthy_response" else exchange.hops
    for hop in hops:
        https = parse_url(hop.url)[0] == "https"
        for raw in hop.values("set-cookie"):
            cookie = _parse_set_cookie(raw)
            if cookie is None or _deleted(cookie[1]):
                continue
            name, attributes = cookie
            shown = clean_text(name)
            location = f"cookie:{shown}"
            evidence = {"cookie": shown}
            if https and "secure" not in attributes:
                out.add("cookie_secure_missing", location, evidence, shown)
            if "httponly" not in attributes and name != "XSRF-TOKEN":
                out.add("cookie_httponly_missing", location, evidence, shown)
            samesite = attributes.get("samesite", "").lower()
            if samesite not in ("strict", "lax", "none") or (
                samesite == "none" and "secure" not in attributes
            ):
                out.add("cookie_samesite_missing", location, evidence, shown)
    if reason:
        out.gaps.append(Gap(location="*", reason=reason))
    else:
        out.verified.append("cookie:*")
    return out.result()


async def check_cors(ctx: CheckContext) -> CheckResult:
    exchange = await ctx.client.fetch(ctx.subject, headers={"Origin": CORS_ORIGIN})
    final = exchange.final
    out = Builder(ctx, final, RULES)
    if reason := gap_reason(exchange):
        out.gaps.append(Gap(location="*", reason=reason))
        return out.result()
    allow = [v.strip() for v in final.values("access-control-allow-origin")]
    credentials = any(
        v.strip().lower() == "true" for v in final.values("access-control-allow-credentials")
    )
    evidence = {"origin_sent": CORS_ORIGIN}
    if allow:
        evidence["access-control-allow-origin"] = clean_text(allow[0])
    if credentials:
        evidence["access-control-allow-credentials"] = "true"
    if allow and allow[0] == CORS_ORIGIN:
        out.add("cors_reflected_credentials" if credentials else "cors_reflected", "cors", evidence)
    elif allow and allow[0] == "*":
        out.add("cors_wildcard", "cors", evidence)
    out.verify("cors")
    return out.result()
