# Fase 2, consegna 1 — Flusso HTTP dalla CLI — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Eseguire quattro controlli HTTP reali con `lazypen run`, salvarne i risultati e verificarne la correzione con `lazypen retest`.

**Architecture:** Un client HTTP asincrono è l'unico punto che apre connessioni e applica ambito, DNS e limiti. I controlli sono funzioni che ricevono il client e restituiscono un risultato tipizzato; il motore li esegue, il confronto è una funzione pura e l'archivio scrive i file. La CLI collega le parti.

**Tech Stack:** Python >=3.12, Pydantic 2, Typer, asyncio, `httpcore[asyncio]>=1,<2`; per i test pytest e `trustme>=1.2,<2`.

**Spec:** `docs/superpowers/specs/2026-12-18-phase-2-cli-flow-design.md` (approvata), solo consegna 1. TLS, dipendenze, `source.stack`, SQLite, `history` e `compare` hanno un piano successivo.

## Global Constraints

- Messaggi all'utente in italiano; ID, chiavi JSON e motivi in inglese.
- Solo GET, senza credenziali, `User-Agent: lazypen/<versione>`; «nessun cookie ricevuto viene rispedito».
- Massimo 5 redirect; corpo fino a 1 MiB; «nessun nuovo tentativo automatico»; variabili proxy ignorate.
- `concurrency`, `requests_per_second`, `max_requests` valgono per l'intera esecuzione; `timeout_seconds` è il tempo totale per richiesta.
- Mai salvare o stampare corpi, valori dei cookie, query o fragment dei redirect.
- Cartelle 0700, file 0600, scritture atomiche.
- Codici di uscita: 0 concluso, 1 errore operativo, 2 configurazione o nulla da eseguire, 3 controllo fallito o inconclusivo, 130 annullato.
- Un errore, un timeout o una risposta 5xx/429 non indica mai un problema come risolto.
- Nessun test esce da loopback. Nessuna prova su Naxos fa parte di questo piano.
- Commit senza `Co-Authored-By` né altre attribuzioni.

## Review Focus

1. Server che risponde compresso nonostante `Accept-Encoding: identity`: esposizione inconclusiva, non «non esposto» (task 5).
2. Server che invia la risposta un byte alla volta: la richiesta termina entro `timeout_seconds` (task 3).
3. File ambiente spostato o modificato fra `run` e `retest`: errore chiaro, oppure bersaglio non confrontabile; mai «risolto» (task 10).
4. ID malformato come `../../x`, oppure JSON salvato corrotto: errore leggibile, nessuna lettura fuori dall'archivio (task 6).
5. Header ripetuti, con maiuscole diverse, e più `Set-Cookie` nella stessa risposta: valutati tutti (task 4).

---

## Struttura

| File | Responsabilità |
|---|---|
| `src/lazypen/urls.py` | Forma canonica, origine, rimozione query |
| `src/lazypen/net.py` | `ScopedClient`: unico accesso alla rete |
| `src/lazypen/results.py` | Modelli salvati: problema, esito, manifest |
| `src/lazypen/checks/__init__.py` | Contesto comune e registro dei controlli |
| `src/lazypen/checks/page.py` | Header, cookie, CORS |
| `src/lazypen/checks/exposures.py` | File e pannelli esposti |
| `src/lazypen/store.py` | Cartelle delle esecuzioni, blocco, scrittura atomica |
| `src/lazypen/compare.py` | Stato dei problemi fra due esecuzioni |
| `src/lazypen/engine.py` | Esecuzione, annullamento, salvataggio progressivo |
| `src/lazypen/report.py` | Markdown e testo per terminale |
| `tests/conftest.py`, `tests/lab.py` | Blocco della rete esterna e server di prova |

Da modificare: `models.py`, `policy.py`, `planner.py`, `catalog.py`, `config.py`, `render.py`, `cli.py`, documentazione.

---

### Task 1: Residui della fase 1

**Files:** Modify `pyproject.toml`, `src/lazypen/config.py`, `tests/test_config.py`, `README.md`; Create `uv.lock`

**Interfaces:** Produces: `uv run pytest` e `uv run ruff check` come comandi di verifica; `load_environment` solleva solo `ConfigurationError` e sottoclassi.

- [ ] **Step 1: Test** in `tests/test_config.py`

```python
def test_malformed_date_is_configuration_error(tmp_path):
    path = tmp_path / "env.yaml"
    path.write_text("name: 2026-99-99\n")
    with pytest.raises(ConfigurationError) as error:
        load_environment(path)
    assert str(error.value) == "Documento YAML non valido"
    assert error.value.__suppress_context__
```

- [ ] **Step 2:** `uv sync && uv run pytest -q`. Atteso: solo il nuovo test fallisce, con `ValueError`.
- [ ] **Step 3:** In `load_environment` rilanciare prima `ConfigurationError` invariato, poi convertire ogni altro `ValueError` nel messaggio «Documento YAML non valido». L'ordine conta: `ConfigurationError` è un `ValueError`.
- [ ] **Step 4:** In `pyproject.toml` aggiungere `httpcore[asyncio]>=1,<2` alle dipendenze, `trustme>=1.2,<2` al gruppo `dev` e `line-length = 100` a Ruff. Eseguire `uv lock`, `uv run ruff check --fix` e correggere a mano il resto, senza cambiare comportamento.
- [ ] **Step 5:** Verificare:
  - `uv sync --locked && uv run pytest -q`: 106 passati;
  - `uv run ruff check`: nessun errore;
  - `uv run --isolated --python 3.12 pytest -q`: 106 passati;
  - `uv build`: wheel e sdist creati.
- [ ] **Step 6:** Togliere dal README la nota sulla verifica iniziale e il riferimento a `.venv-local`.
- [ ] **Step 7:** Commit `chore: lock dependencies and close phase 1 leftovers`.

### Task 2: Contratti di configurazione e piano

**Files:** Create `src/lazypen/urls.py`, `tests/test_urls.py`; Modify `models.py`, `policy.py`, `planner.py`, `catalog.py`, `config.py`, `render.py`, `tests/test_{config,policy,planner,cli}.py`

**Interfaces — Produces:**

```python
# urls.py
def canonical_url(url: str) -> str   # host normalizzato, porta predefinita rimossa, percorso vuoto -> "/", senza query/fragment
def origin_of(url: str) -> str       # "https://host" oppure "https://host:8443"; IPv6 fra parentesi
# models.py
PanelKind = Literal["telescope", "horizon", "swagger"]
class ExtraPath(Model): path: str; kind: PanelKind
class Exposures(Model): extra_paths: list[ExtraPath] = []      # massimo 20, percorsi unici
# Environment.exposures: Exposures
# TestDefinition.per: Literal["target", "origin"] = "target"
# policy.py
def validate_url_scope(url: str, scope: Scope) -> Decision     # accetta anche URL con query
```

- [ ] **Step 1: Test**

```python
@pytest.mark.parametrize("url,expected", [
    ("HTTP://App.Test:80", "http://app.test/"),
    ("https://app.test:443/a?x=1#y", "https://app.test/a"),
    ("http://[::1]:8000/", "http://[::1]:8000/"),
])
def test_canonical_url(url, expected):
    assert canonical_url(url) == expected

@pytest.mark.parametrize("url,allowed", [
    ("http://app.test:8000/x?token=1", True),
    ("http://app.test:8001/", False),
    ("http://other.test:8000/", False),
    ("ftp://app.test:8000/", False),
    ("http://user:pw@app.test:8000/", False),
    ("http://app.test:99999/", False),
])
def test_url_scope(url, allowed):
    scope = Scope(allowed_hosts=["app.test"], allowed_ports=[8000])
    assert validate_url_scope(url, scope).allowed is allowed

@pytest.mark.parametrize("path", ["x", "//evil.test", "/a?b", "/a#b", "/a/../b", "/a\\b", "/a b", "/" + "a" * 200])
def test_invalid_extra_paths(path):
    with pytest.raises(ValidationError):
        ExtraPath(path=path, kind="telescope")
```

In `test_planner.py`, con un catalogo sintetico `implemented=True, per="origin"` e i bersagli `http://127.0.0.1:8000` e `http://127.0.0.1:8000/api`: il primo elemento è `eligible`, il secondo `excluded` con motivo `duplicate_origin`. Con `per="target"` sono entrambi `eligible`.

- [ ] **Step 2:** `uv run pytest -q`. Atteso: falliscono i nuovi test per nomi mancanti.
- [ ] **Step 3:** Implementare. `validate_target_scope` e `validate_url_scope` condividono la stessa verifica di host, CIDR e porta. La deduplica avviene solo fra elementi già idonei. Aggiungere a `REASONS`: `duplicate_origin` → «Già verificato per la stessa origine». Aggiungere i nuovi nomi di campo all'elenco sicuro di `validation_message`.
- [ ] **Step 4:** Aggiungere al catalogo, ancora con `implemented=False`, gruppo `http`, effetto `low_impact`: `http.cookies`, `http.cors` e `http.exposures` (`per="origin"`). `http.headers` resta com'è. Adeguare i test che contano i controlli.
- [ ] **Step 5:** `uv run pytest -q && uv run ruff check`: tutto passa.
- [ ] **Step 6:** Commit `feat: add origin checks and exposure settings to plans`.

### Task 3: Client HTTP con limiti

**Files:** Create `src/lazypen/net.py`, `tests/conftest.py`, `tests/lab.py`, `tests/test_net.py`

**Interfaces — Produces:**

```python
Resolver = Callable[[str, int], Awaitable[list[str]]]

class RequestFailure(Exception):
    reason: str
    # timeout, dns_error, connection_error, tls_error, protocol_error,
    # out_of_scope, forbidden_address, too_many_redirects, budget_exhausted

@dataclass(frozen=True)
class Response:
    url: str                              # senza query né fragment
    status: int
    headers: tuple[tuple[str, str], ...]  # nomi minuscoli, duplicati conservati
    body: bytes
    truncated: bool
    def values(self, name: str) -> list[str]: ...

@dataclass(frozen=True)
class Exchange:
    hops: tuple[Response, ...]            # in ordine, almeno una
    blocked_redirect: str | None          # destinazione fuori ambito, senza query
    @property
    def final(self) -> Response: ...      # ultima risposta ricevuta

class ScopedClient:
    def __init__(self, scope: Scope, limits: Limits, resolver: Resolver | None = None): ...
    async def fetch(self, url: str, *, headers: Mapping[str, str] = {}, max_body: int = 1_048_576) -> Exchange: ...
    async def aclose(self) -> None: ...
    resolved: dict[str, list[str]]        # host -> indirizzi ammessi
    unverified_origins: set[str]
    requests_sent: int

# tests/lab.py
class Lab:  # server HTTP su 127.0.0.1, context manager, porta casuale
    def __init__(self, routes: dict[str, Reply | Callable[[Request], Reply]], default: Reply = Reply(404), tls: ssl.SSLContext | None = None): ...
    url: str; port: int; requests: list[Request]    # Request: path (con query), headers
@dataclass
class Reply: status: int = 200; headers: list[tuple[str, str]] = []; body: bytes = b""; delay: float = 0; drip: float = 0
```

`drip` è la pausa in secondi fra un byte e l'altro, anche negli header. `conftest.py` contiene una fixture `autouse` che fa fallire ogni `socket.connect` verso indirizzi diversi da `127.0.0.1` e `::1` e ogni `getaddrinfo` su nomi non numerici.

- [ ] **Step 1: Test.** I nomi `*.test` usano un `resolver` fittizio. Ciascun test verifica le asserzioni indicate:

| Test | Asserzioni |
|---|---|
| `test_pins_address_and_keeps_host` | `app.test` → `127.0.0.1`; header `Host` è `app.test:<porta>`; due `fetch` chiamano il resolver una volta |
| `test_forbidden_addresses` | `169.254.169.254`, `224.0.0.1`, `0.0.0.0`, `fe80::1`, `::ffff:169.254.169.254` → `forbidden_address`, zero richieste; `169.254.169.254` è ammesso se in `allowed_cidrs` (controllo sulla funzione di filtro, senza connessione) |
| `test_redirect_in_scope` | due passaggi in `hops`, `final.status == 200` |
| `test_redirect_out_of_scope_is_not_contacted` | secondo `Lab` su altra porta: `requests == []`, `blocked_redirect` valorizzato e privo di query |
| `test_redirect_limit` | ciclo: `too_many_redirects` dopo 6 richieste |
| `test_cookies_are_not_sent_back` | dopo `Set-Cookie` e redirect, la seconda richiesta non ha `Cookie` |
| `test_total_timeout` | con `delay` e con `drip=0.05`, `timeout_seconds=0.3`: `timeout` in meno di 1 s |
| `test_budget` | `max_requests=2`: la terza richiesta dà `budget_exhausted` e non arriva al server |
| `test_rate_and_concurrency` | a 10 richieste/s, 4 richieste contemporanee impiegano almeno 0,3 s; con `concurrency=1` il server non ne vede mai 2 insieme |
| `test_body_limit` | corpo di 100 byte, `max_body=10`: 10 byte, `truncated` |
| `test_untrusted_certificate` | con `trustme`: risposta 200, origine in `unverified_origins`, `requests_sent == 2` |
| `test_proxy_variables_ignored` | `HTTP_PROXY` verso una porta chiusa: 200 |
| `test_closed_port` | `connection_error` |

- [ ] **Step 2:** `uv run pytest tests/test_net.py -q`. Atteso: errore di import.
- [ ] **Step 3:** Implementare con queste decisioni:
  - `httpcore.AsyncConnectionPool` con un `AsyncNetworkBackend` proprio, che delega a `httpcore.AnyIOBackend` sostituendo il nome con l'indirizzo già risolto. Host e SNI restano quelli dell'URL.
  - Gli indirizzi ammessi di un nome si provano in ordine nello stesso timeout. Il filtro vale anche per gli IP scritti nell'URL e legge gli IPv4 incapsulati in IPv6.
  - `asyncio.timeout(timeout_seconds)` racchiude DNS, connessione, richiesta e lettura. L'attesa per frequenza e concorrenza resta fuori.
  - Ogni tentativo consuma budget prima di partire.
  - Il primo collegamento a un'origine HTTPS verifica il certificato. Se fallisce con `ssl.SSLCertVerificationError` (in `__cause__` di `httpcore.ConnectError`), l'origine entra in `unverified_origins` e si ricollega senza verifica. Nessuna richiesta HTTP era partita, quindi non è un nuovo tentativo; consuma comunque un'unità di budget. Altri errori TLS: `tls_error`.
  - Header inviati: `User-Agent`, `Accept: */*`, `Accept-Encoding: identity`, più quelli del chiamante.
  - Redirect seguiti per 301, 302, 303, 307 e 308 con `Location`, risolto rispetto all'URL corrente; `Location` non interpretabile: `protocol_error`.
- [ ] **Step 4:** `uv run pytest -q && uv run ruff check`: tutto passa.
- [ ] **Step 5:** Commit `feat: add scoped HTTP client`.

### Task 4: Header, cookie e CORS

**Files:** Create `src/lazypen/results.py`, `src/lazypen/checks/__init__.py`, `src/lazypen/checks/page.py`, `tests/test_checks_page.py`

**Interfaces — Consumes:** `ScopedClient.fetch`, `Exchange`, `RequestFailure`. **Produces:**

```python
# results.py (tutti derivano da models.Model)
Severity = Literal["info", "low", "medium", "high", "critical", "unknown"]
class Finding(Model):
    fingerprint: str; check_id: str; revision: str; rule: str; subject: str; location: str
    severity: Severity; confidence: Literal["confirmed", "probable"]
    title: str; explanation: str; recommendation: str
    evidence: dict[str, str] = {}; references: list[str] = []
    final_url: str | None = None; status_code: int | None = None
class Gap(Model): location: str; reason: str            # location "*" = intero controllo
class CheckResult(Model):
    check_id: str; revision: str; target_id: str; subject: str
    status: Literal["completed", "failed", "cancelled", "skipped"]
    outcome: Literal["finding", "no_finding", "inconclusive", "not_applicable"]
    reason: str | None = None
    findings: list[Finding] = []; verified: list[str] = []; gaps: list[Gap] = []; notes: list[str] = []
    final_url: str | None = None; status_code: int | None = None
def fingerprint(check_id: str, rule: str, subject: str, location: str) -> str
    # sha256 del JSON compatto della lista dei quattro valori, primi 32 caratteri esadecimali
def clean_text(value: str, limit: int = 200) -> str     # toglie i caratteri Unicode di categoria C, tronca con "…"

# checks/__init__.py
@dataclass
class CheckContext:
    client: ScopedClient; target_id: str; subject: str; definition: TestDefinition; exposures: Exposures
    pages: PageCache                                    # condivisa nell'esecuzione
class PageCache:
    async def get(self, client: ScopedClient, url: str) -> Exchange   # una sola richiesta per URL; ricorda anche RequestFailure
Check = Callable[[CheckContext], Awaitable[CheckResult]]
CHECKS: dict[str, Check]
# checks/page.py: check_headers, check_cookies, check_cors
```

`subject` è `canonical_url` del bersaglio, oppure `origin_of` per i controlli per origine. `outcome` è `finding` se c'è almeno un elemento, informazioni comprese; altrimenti `inconclusive` se `gaps` non è vuoto. `RequestFailure` esce dalla funzione: la gestisce il motore.

**Regole** (`location` fra parentesi):

| Regola | Condizione | Gravità |
|---|---|---|
| `hsts_missing` (`header:strict-transport-security`) | HTTPS, host non IP, assente o `max-age` 0 o non valido | medium |
| `hsts_short` (stessa) | `max-age` sotto 15552000 | low |
| `csp_missing` (`header:content-security-policy`) | risposta HTML senza CSP; `Report-Only` non conta | medium |
| `framing_missing` (`header:x-frame-options`) | HTML senza `DENY`/`SAMEORIGIN` né `frame-ancestors` | medium |
| `referrer_policy_missing` (`header:referrer-policy`) | HTML senza header | low |
| `nosniff_missing` (`header:x-content-type-options`) | valore diverso da `nosniff` | low |
| `header_disclosure` (`header:<nome>`) | `X-Powered-By`, `X-Cache-Key`, `X-Debug-*` | info |
| `cookie_secure_missing` (`cookie:<nome>`) | ricevuto via HTTPS senza `Secure` | medium |
| `cookie_httponly_missing` (idem) | senza `HttpOnly`, tranne `XSRF-TOKEN` | low |
| `cookie_samesite_missing` (idem) | senza `SameSite` valido | low |
| `cors_reflected_credentials` (`cors`) | origine riflessa e credenziali `true` | high |
| `cors_reflected` (`cors`) | origine riflessa | low |
| `cors_wildcard` (`cors`) | `*` | info |

Le regole HTML si applicano solo con `Content-Type` `text/html` o `application/xhtml+xml`. `verified` contiene solo le posizioni a cui la regola si applicava, più `header:x-powered-by`, `header:x-cache-key` e `header:x-debug-*`; per i cookie contiene `cookie:*`. L'evidenza riporta il valore solo per gli header di sicurezza, CORS e `X-Powered-By`; per `X-Cache-Key` e `X-Debug-*` solo il nome. I cookie cancellati (`Max-Age` ≤ 0) si ignorano.

- [ ] **Step 1: Test** con `Lab`:

| Test | Asserzioni |
|---|---|
| `test_headers_html_http` | pagina HTML nuda su HTTP: regole `{csp_missing, framing_missing, referrer_policy_missing, nosniff_missing}`; nessuna `hsts_*` né `header:strict-transport-security` in `verified` |
| `test_headers_https` | HTTPS su `app.test`: `hsts_missing`; con `max-age=60`, `hsts_short` |
| `test_headers_json_api` | JSON: solo `nosniff_missing` |
| `test_headers_hardened` | tutti gli header corretti, nomi in maiuscolo e CSP ripetuto con `frame-ancestors` nel secondo valore: nessun problema |
| `test_disclosure_hides_value` | `X-Debug-Token: s3cret`: informazione presente, `s3cret` assente da `model_dump_json()` |
| `test_multiple_cookies` | tre `Set-Cookie`, uno corretto, uno nudo, `XSRF-TOKEN` senza `HttpOnly`: problemi solo sul secondo; valori assenti dal JSON |
| `test_cookie_on_redirect` | cookie nudo su un 302: problema presente una volta |
| `test_cors` (parametrico) | quattro casi della specifica; la richiesta contiene `Origin: https://lazypen.invalid` |
| `test_unhealthy_status` (500, 502, 503, 429) | `completed`, `inconclusive`, `Gap("*", "unhealthy_response")`, per i tre controlli |
| `test_auth_status` (401, 403, 404, 405) | risposta valutata |
| `test_blocked_redirect` | header e CORS: `Gap("*", "out_of_scope_redirect")`, nessun problema; cookie del 302: problema conservato e stessa lacuna |
| `test_page_is_requested_once` | header e cookie con la stessa `PageCache`, anche in parallelo: una richiesta |
| `test_clean_text` | `"a\x1b[31mb\n\u202ec"` → nessun carattere di categoria C; 300 caratteri → 200 più `…` |

- [ ] **Step 2:** `uv run pytest tests/test_checks_page.py -q`. Atteso: errore di import.
- [ ] **Step 3:** Implementare. Analizzare `Set-Cookie` a mano (`nome=valore; attributi`), perché `http.cookies` scarta i cookie non conformi. Titoli, spiegazioni e raccomandazioni in italiano in una tabella per regola; riferimenti CWE: 614 per `Secure`, 1004 per `HttpOnly`, 1275 per `SameSite`, 1021 per il framing, 942 per CORS, 200 per le informazioni esposte.
- [ ] **Step 4:** `uv run pytest -q && uv run ruff check`: tutto passa.
- [ ] **Step 5:** Commit `feat: add header, cookie and CORS checks`.

### Task 5: File e pannelli esposti

**Files:** Create `src/lazypen/checks/exposures.py`, `tests/test_checks_exposures.py`; Modify `checks/__init__.py`

**Interfaces:** Produces `check_exposures(ctx: CheckContext) -> CheckResult`, registrato come `http.exposures`. Posizioni: `path:<percorso>`.

| Percorso | Regola | Riconoscimento (stato 200) | Gravità |
|---|---|---|---|
| `/.env` | `env_exposed` | non HTML, almeno 2 righe `^(export )?[A-Z][A-Z0-9_]*=` | critical |
| `/.git/HEAD` | `git_exposed` | `ref: refs/…` oppure hash di 40 o 64 cifre esadecimali | high |
| `/telescope` | `telescope_exposed` | `<title>Telescope` seguito da `<` o ` - `, oppure `id="telescope"` | high |
| `/horizon` | `horizon_exposed` | come sopra con `Horizon` / `id="horizon"` | high |
| `/api/swagger` | `swagger_exposed` | `id="swagger-ui"`, oppure oggetto JSON con chiave `openapi` o `swagger` | info |

Il titolo serve davvero: Telescope e Horizon inseriscono nella pagina CSS e JavaScript molto grandi prima di `id="telescope"`, che può cadere oltre il limite di lettura. Le firme sono ricavate dai template installati in Naxos.

- [ ] **Step 1: Test**

| Test | Asserzioni |
|---|---|
| `test_detects_each_exposure` | cinque risposte valide: cinque regole con le gravità in tabella |
| `test_env_content_never_kept` | `.env` con `DB_PASSWORD=hunter2`: `critical`; né `hunter2` né `DB_PASSWORD` nel JSON del risultato |
| `test_panel_title_before_large_assets` | titolo Telescope seguito da 2 MiB di script: riconosciuto |
| `test_catch_all_application` | ogni percorso risponde 200 con la stessa pagina HTML: nessun problema, una nota per percorso |
| `test_catch_all_matching_signature` | ogni percorso, anche quello casuale, risponde con la pagina Swagger: nessun problema |
| `test_not_exposed` (401, 403, 404, 405, redirect a `/login`) | tutti i percorsi in `verified`, nessun problema |
| `test_unhealthy_path` | 502 su `/horizon` e `.env` esposto: problema conservato, `Gap("path:/horizon", "unhealthy_response")`, stato `completed` |
| `test_compressed_response` | `Content-Encoding: gzip`: `Gap(…, "encoded_response")` |
| `test_blocked_redirect` | verso lo stesso percorso fuori ambito: lacuna `out_of_scope_redirect`; verso percorso diverso: verificato |
| `test_extra_path` | `/app/telescope`: riconosciuto; se uguale a un percorso iniziale, una sola richiesta |
| `test_budget_exhausted` | stato `failed`, motivo `budget_exhausted`, problemi già trovati conservati |
| `test_unreachable` | porta chiusa: `failed`, `connection_error` |

- [ ] **Step 2:** `uv run pytest tests/test_checks_exposures.py -q`. Atteso: errore di import.
- [ ] **Step 3:** Implementare. Prima richiesta: `/lazypen-<16 cifre esadecimali casuali>`; se anche quella risposta soddisfa la stessa firma, il percorso non è un problema. Se quella richiesta fallisce o è inconclusiva, i problemi hanno confidenza `probable`. Lettura: 4096 byte per `.env` e `.git`, 1 MiB per i pannelli. Confronto dei percorsi ignorando la barra finale. Gli errori di un percorso diventano lacune; se nessun percorso è verificato il controllo è `failed` con il primo motivo.
- [ ] **Step 4:** `uv run pytest -q && uv run ruff check`: tutto passa.
- [ ] **Step 5:** Commit `feat: detect exposed files and panels`.

### Task 6: Archivio delle esecuzioni

**Files:** Create `src/lazypen/store.py`, `tests/test_store.py`; Modify `src/lazypen/results.py`

**Interfaces — Produces:**

```python
# results.py
class OpenProblem(Model): finding: Finding; found_in: str; reason: str
class ProblemChange(Model):
    state: Literal["still_present", "not_detected", "unverifiable", "new", "not_previously_verified"]
    fingerprint: str; title: str; severity: Severity; subject: str; location: str; reason: str | None = None
class RunResults(Model):
    schema_version: Literal["1.0"] = "1.0"; run_id: str
    checks: list[CheckResult] = []; carried: list[OpenProblem] = []; changes: list[ProblemChange] = []
class RunManifest(Model):
    schema_version: Literal["1.0"] = "1.0"; run_id: str
    status: Literal["queued", "running", "completed", "failed", "cancelled", "interrupted"]
    parent_run_id: str | None = None
    started_at: datetime; ended_at: datetime | None = None     # UTC
    lazypen_version: str; python_version: str
    environment: dict; environment_path: str | None; registered: bool
    resolved: dict[str, list[str]] = {}; unverified_origins: list[str] = []; requests_sent: int = 0

# store.py
class StoreError(Exception): ...                               # messaggio italiano già sicuro
def default_root() -> Path
class RunWriter:
    run_id: str; path: Path
    def save_manifest(self, manifest: RunManifest) -> None
    def save_plan(self, plan: Plan) -> None
    def save_results(self, results: RunResults) -> None
    def save_summary(self, markdown: str) -> None
    def event(self, kind: str, **fields: str | int) -> None
    def close(self) -> None
class RunStore:
    def __init__(self, root: Path | None = None): ...
    def create(self) -> RunWriter
    def load(self, run_id: str) -> tuple[RunManifest, RunResults]
    def path_of(self, run_id: str) -> Path
    def recover(self, summarize: Callable[[RunManifest, RunResults], str] | None = None) -> list[str]  # ID segnati interrupted
```

`environment` è il risultato di `Environment.model_dump(mode="json")` e non viene rivalidato al caricamento: così `show` funziona anche se una cartella sorgente è stata rimossa.

- [ ] **Step 1: Test**

| Test | Asserzioni |
|---|---|
| `test_private_files` | con `umask 0`: `runs` e cartella 0700, ogni file 0600 |
| `test_run_id` | formato `^\d{8}T\d{6}Z-[0-9a-f]{4}$`; due `create` nello stesso secondo danno cartelle diverse |
| `test_round_trip` | `load` restituisce oggetti uguali a quelli salvati |
| `test_invalid_or_missing_id` (`../../x`, `""`, ID valido assente) | `StoreError`; nessuna apertura fuori dalla radice |
| `test_corrupt_json` | `results.json` troncato o con campi ignoti: `StoreError`, messaggio senza contenuto del file |
| `test_atomic_write` | `os.replace` che fallisce: il file precedente resta intatto e non rimangono file temporanei |
| `test_recover` | manifest `running` senza blocco: diventa `interrupted`, con `ended_at` e il `summary.md` prodotto da `summarize`; con blocco attivo in un altro processo resta `running` |
| `test_finished_run_is_immutable` | dopo `close`, ogni `save_*` solleva `StoreError` |
| `test_xdg` | `XDG_DATA_HOME` assoluto usato; relativo ignorato a favore di `~/.local/share` |

- [ ] **Step 2:** `uv run pytest tests/test_store.py -q`. Atteso: errore di import.
- [ ] **Step 3:** Implementare. Blocco con `fcntl.flock` sul file `lock`, acquisito prima di scrivere il manifest; `recover` ignora le cartelle senza manifest. File temporaneo nella stessa cartella, `fsync`, `os.replace`. `recover` scrive `summary.md` solo se riceve `summarize`: l'archivio non dipende dal report.
- [ ] **Step 4:** `uv run pytest -q && uv run ruff check`: tutto passa.
- [ ] **Step 5:** Commit `feat: persist runs on disk`.

### Task 7: Confronto dei problemi

**Files:** Create `src/lazypen/compare.py`, `tests/test_compare.py`

**Interfaces — Consumes:** modelli del task 6. **Produces:**

```python
def open_problems(results: RunResults) -> list[OpenProblem]
    # problemi dell'esecuzione (found_in = run_id, reason = "detected") più quelli riportati
def compare(previous: RunResults, checks: list[CheckResult], excluded: set[tuple[str, str]]) -> tuple[list[ProblemChange], list[OpenProblem]]
    # excluded: coppie (check_id, subject) escluse dal piano; il secondo valore è `carried`
```

Per ogni problema aperto precedente, la prima condizione vera decide:

1. stessa impronta nei nuovi risultati → `still_present`;
2. coppia esclusa → `unverifiable`, `check_excluded`;
3. controllo non eseguito: `not_comparable` se lo stesso controllo esiste solo per altri bersagli, altrimenti `not_executed`;
4. revisione diversa → `not_comparable`;
5. stato diverso da `completed` → motivo del controllo;
6. posizione non in `verified` → motivo della lacuna corrispondente (o di `*`), altrimenti `position_not_verified`;
7. per `http.headers`, `http.cookies`, `http.cors`: `final_url` o `status_code` diversi da quelli del problema → `response_changed`;
8. altrimenti → `not_detected`.

Una voce di `verified` che termina con `*` copre le posizioni con quel prefisso.

I problemi `unverifiable` finiscono in `carried`, conservando `found_in`. Fanno eccezione le informazioni di controlli non eseguiti (punto 3, `not_executed`): si omettono, perché `retest` non le ripete.

Un problema nuovo è `new` se nell'esecuzione precedente lo stesso controllo, revisione e bersaglio era `completed`, copriva la posizione e, per i tre controlli di pagina, aveva stessi URL finale e stato; altrimenti `not_previously_verified`.

- [ ] **Step 1: Test** senza rete, con costruttori brevi per `Finding` e `CheckResult`: un caso per ciascuno degli otto punti e per le due varianti di «nuovo», poi:

```python
def test_unverifiable_survives_two_retests():
    changes, carried = compare(run("A", [check(findings=[problem])]), [check(status="failed", reason="timeout")], set())
    assert [(c.state, c.reason) for c in changes] == [("unverifiable", "timeout")]
    second = run("B", [check(status="failed", reason="timeout")], carried=carried)
    assert [(p.found_in, p.finding.fingerprint) for p in open_problems(second)] == [("A", problem.fingerprint)]
    changes, carried = compare(second, [check(verified=[problem.location])], set())
    assert changes[0].state == "not_detected" and carried == []

def test_exposure_fixed_by_404():
    # problema con status_code=200; nuovo controllo con path:/.env in verified
    assert states(...) == ["not_detected"]

def test_missing_cookie_with_same_response_is_not_detected(): ...   # verified=["cookie:*"], stessi URL e stato
```

Nel secondo test `states` confronta un problema `http.exposures`; nel terzo un problema `cookie:foo` con `final_url` e `status_code` invariati, atteso `["not_detected"]`.

- [ ] **Step 2:** `uv run pytest tests/test_compare.py -q`. Atteso: errore di import.
- [ ] **Step 3:** Implementare come funzioni pure.
- [ ] **Step 4:** `uv run pytest -q && uv run ruff check`: tutto passa.
- [ ] **Step 5:** Commit `feat: compare problems between runs`.

### Task 8: Motore

**Files:** Create `src/lazypen/engine.py`, `tests/test_engine.py`

**Interfaces — Produces:**

```python
class NothingToRun(Exception): ...
@dataclass(frozen=True)
class RunOutcome: manifest: RunManifest; results: RunResults; path: Path
async def execute(
    context: PlanningContext, plan: Plan, catalog: tuple[TestDefinition, ...], store: RunStore, *,
    environment_path: Path | None = None, previous: RunResults | None = None,
    checks: Mapping[str, Check] = CHECKS, resolver: Resolver | None = None,
    progress: Callable[[str], None] = lambda message: None,
    summarize: Callable[[RunManifest, RunResults], str],
) -> RunOutcome
```

- [ ] **Step 1: Test** con controlli fittizi, salvo l'ultimo:

| Test | Asserzioni |
|---|---|
| `test_nothing_to_run` | nessun elemento idoneo: `NothingToRun`, nessuna cartella creata |
| `test_failure_does_not_stop_others` | un controllo solleva `RequestFailure("timeout")`, uno `RuntimeError("segreto")`, uno riesce: `failed/timeout`, `failed/internal_error`, `completed`; manifest `completed`; `segreto` assente da tutti i file |
| `test_revalidates_before_each_check` | piano idoneo ma ambito o permessi dell'ambiente ora insufficienti: `skipped` con il motivo della policy, controllo mai chiamato |
| `test_cancel` | annullando l'attività: `execute` ritorna, manifest `cancelled`, risultati finiti conservati, gli altri `cancelled`, riepilogo scritto |
| `test_saved_before_execution` | mentre il primo controllo è in corso, `results.json` riporta già i problemi precedenti in `carried` |
| `test_disk_error` | `save_results` che fallisce: `StoreError` propagato, blocco rilasciato, client chiuso |
| `test_real_checks` | `Lab` mal configurato: quattro controlli completati, pagina richiesta una volta per header e cookie |

- [ ] **Step 2:** `uv run pytest tests/test_engine.py -q`. Atteso: errore di import.
- [ ] **Step 3:** Implementare:
  - i controlli partono insieme: la concorrenza la limita il client;
  - a ogni controllo concluso ricalcolare il confronto e salvare `results.json`;
  - il controllo eseguito per origine riceve `origin_of(target.value)` come `subject`;
  - su `asyncio.CancelledError` annullare le attività, attenderle, salvare e ritornare: `asyncio.run` trasforma Ctrl+C in quell'eccezione;
  - `excluded` per `compare` contiene le coppie non idonee del piano, tranne quelle idonee per un altro bersaglio della stessa origine (`duplicate_origin`) e quelle con motivo `not_selected_for_retest`;
  - `changes` resta vuoto senza `previous`; ordine dei risultati uguale a quello del piano.
- [ ] **Step 4:** `uv run pytest -q && uv run ruff check`: tutto passa.
- [ ] **Step 5:** Commit `feat: execute planned checks`.

### Task 9: Report e comandi `run` e `show`

**Files:** Create `src/lazypen/report.py`, `tests/test_report.py`, `tests/test_cli_run.py`; Modify `cli.py`, `catalog.py`, `render.py`, `tests/test_cli.py`, `tests/test_planner.py`

**Interfaces — Produces:**

```python
# report.py
def render_summary(manifest: RunManifest, results: RunResults) -> str               # Markdown
def render_terminal(manifest: RunManifest, results: RunResults, path: Path) -> str
def exit_code(manifest: RunManifest, results: RunResults) -> int
# cli.py
def _context_from_options(env, url, source, network) -> tuple[PlanningContext, Path | None]   # condivisa con plan
```

`--json` di `run`, `show` e `retest` stampa `{"manifest": …, "results": …, "path": "…"}` e nient'altro su stdout.

- [ ] **Step 1: Test**
  - `test_summary_sections`: il Markdown contiene nell'ordine problemi per gravità decrescente, informazioni, confronto (solo con esecuzione precedente), problemi ancora aperti, controlli falliti o inconclusivi con motivo in italiano, controlli non eseguiti, note, certificati non verificati.
  - `test_hostile_text`: nome cookie `a|<script>[x](http://evil)\x1b[2J`: nel Markdown i caratteri speciali sono neutralizzati, nel terminale non c'è `\x1b`.
  - `test_exit_code` (parametrico): concluso con problemi 0; una lacuna 3; un controllo `failed` o `skipped` 3; annullato 130, anche con controlli falliti.
  - `test_run_creates_report`: `run --url <lab>` esce con 0; ID e percorso in output; `summary.md`, `results.json`, `manifest.json`, `plan.json`, `events.jsonl` presenti.
  - `test_run_json_is_clean`: `json.loads(result.stdout)` riesce e l'avanzamento è in `result.stderr`.
  - `test_run_nothing`: `run --network 127.0.0.1` esce con 2 e stampa «Nessun controllo eseguibile».
  - `test_show`: stesso contenuto di `run`; ID non valido o mancante esce con 1 senza ripetere l'ID non valido.
  - `test_catalog_status`: i quattro `http.*` sono «Disponibile», gli altri «Non ancora implementato».

  Tutti impostano `XDG_DATA_HOME` su `tmp_path`.
- [ ] **Step 2:** `uv run pytest tests/test_report.py tests/test_cli_run.py -q`. Atteso: errore di import.
- [ ] **Step 3:** Implementare. `run` usa `asyncio.run(execute(...))`; `run`, `show` e `retest` chiamano prima `store.recover(render_summary)`. Il formato del terminale è quello d'esempio nella specifica. Portare a `implemented=True` i quattro controlli `http.*` e aggiornare descrizione, aiuto e test che dichiaravano assenti le scansioni.
- [ ] **Step 4:** `uv run pytest -q && uv run ruff check`: tutto passa.
- [ ] **Step 5:** Commit `feat: add run and show commands`.

### Task 10: `retest`, prova completa e documentazione

**Files:** Create `tests/test_retest.py`, `examples/webapp.yaml`; Modify `cli.py`, `planner.py`, `README.md`, `docs/configuration.md`, `docs/development-plan.md`

**Interfaces — Consumes:** `open_problems`, `execute(previous=…)`. **Produces:**

```python
# planner.py
def restrict_plan(plan: Plan, wanted: set[tuple[str, str]], context: PlanningContext, catalog: tuple[TestDefinition, ...]) -> Plan
    # gli elementi idonei fuori da wanted (check_id, subject) diventano excluded con motivo "not_selected_for_retest"
```

Comando: `lazypen retest ID [--env FILE] [--all] [--json]`.

- [ ] **Step 1: Test**

| Test | Asserzioni |
|---|---|
| `test_fix_cycle` | `Lab` con tutti i difetti: `run` trova almeno un problema per controllo. Dopo la correzione, `retest` esce con 0 e ogni problema è `not_detected`; `parent_run_id` corretto |
| `test_never_resolved_on_error` (502, `delay` oltre il timeout, server spento, `max_requests: 1`) | nessun `not_detected` non verificato; uscita 3; un secondo `retest` sul server corretto li dà `not_detected` |
| `test_cancelled_retest_keeps_problems` | annullamento durante `retest`: i problemi non ricontrollati sono in `carried` |
| `test_only_checks_with_problems` | solo i cookie hanno problemi: `retest` esegue solo `http.cookies`; `--all` tutti |
| `test_only_info` | esecuzione con sole informazioni: nessuna nuova cartella, suggerisce `--all`, uscita 0 |
| `test_current_permissions_win` | ambito ristretto nel file dopo `run`: uscita 2, nessuna richiesta |
| `test_environment_file_missing` | uscita 1, messaggio che propone `--env` |
| `test_environment_target_changed` | porta diversa nel file: problemi `not_comparable`, nessuno `not_detected` |
| `test_other_environment_rejected` | `--env` con `id` diverso: uscita 2 |
| `test_retest_running` | esecuzione ancora attiva: uscita 1 |
| `test_temporary_target` | esecuzione con `--url`: `retest` senza file ambiente |
| `test_no_secret_on_disk_or_output` | `.env`, cookie, `X-Debug-Token` e query di redirect con segreti noti: assenti da tutti i file e da stdout/stderr di `run`, `show`, `retest` |

Se per un controllo nessuna coppia di `wanted` corrisponde a un elemento del piano, il bersaglio è cambiato: in quel caso `restrict_plan` mantiene idonei i controlli con lo stesso `check_id`, così il confronto può dichiararli `not_comparable`.

- [ ] **Step 2:** `uv run pytest tests/test_retest.py -q`. Atteso: fallimento, comando assente.
- [ ] **Step 3:** Implementare. Con `--all` si ripetono le coppie presenti in `checks` dell'esecuzione precedente. Gli ID non più nel catalogo si ignorano e i relativi problemi restano riportati. Le esclusioni del file ambiente restano valide. Per un bersaglio al volo ricostruire il contesto con `_temporary_context` dal bersaglio nel manifest.
- [ ] **Step 4:** Documentare comandi, sezione `exposures`, codici di uscita, cartella dei dati e limiti attuali. `examples/webapp.yaml` ha due bersagli (`/` e `/api`) su `127.0.0.1:8000` e `/app/telescope` fra i percorsi aggiuntivi. Un test lo carica con `load_environment`. Segnare la consegna 1 nel piano di sviluppo.
- [ ] **Step 5:** Verifica finale:
  - `uv run pytest -q && uv run ruff check`: tutto passa;
  - `uv run --isolated --python 3.12 pytest -q`: tutto passa;
  - `uv build`, poi installazione della wheel in un ambiente temporaneo e `lazypen catalog`: quattro controlli disponibili.
- [ ] **Step 6:** Commit `feat: add retest command and document the HTTP flow`.

---

Dopo il task 10 la prova su Naxos locale la avvia l'utente, con un proprio file ambiente.
