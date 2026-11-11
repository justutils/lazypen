# Lazypen Foundations Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Installare `lazypen` e generare piani di controlli spiegabili da ambienti YAML o bersagli temporanei, senza eseguire scansioni.

**Architecture:** Modelli validati, catalogo statico e funzioni pure per policy e selezione. CLI sottile sopra lo stesso servizio riutilizzabile dalle future TUI e MCP. Nessun runner in questa fase.

**Tech Stack:** Python >=3.12, uv, setuptools, Pydantic 2, PyYAML 6, Typer >=0.12,<1, pytest e Ruff. Fissare versioni risolte in `uv.lock` durante l'implementazione e verificare sull'interprete disponibile; non aggiungere ancora Textual, scanner o SDK MCP.

**Spec:** `docs/superpowers/specs/2026-11-11-lazypen-design.md` (approvata). Questa fase implementa ambienti, catalogo e policy; le sezioni runtime/report/storico/TUI/MCP restano nelle fasi successive di `docs/development-plan.md`.

## Global Constraints

- «Comando Linux per trovare vulnerabilità in applicazioni in sviluppo e reti autorizzate.»
- «Target temporanei e ambienti senza flag usano solo controlli classificati a basso impatto.»
- «Categorie non implementate restano indisponibili anche se abilitate.»
- «Un ID sconosciuto è errore di configurazione; un prerequisito mancante comporta esclusione motivata.»
- «Nessun traffico verso target reali durante test automatici o installazione.»
- «Non mostrare un controllo pianificato come implementato se manca l'adattatore.»
- «Percorsi relativi risolti rispetto al file ambiente.»
- Tutti i messaggi rivolti all'utente sono in italiano; ID e chiavi JSON in inglese. Decisione implementativa di questa fase.

## Review Focus

1. YAML con chiavi duplicate, campi ignoti o booleani stringa: rifiuto esplicito, non autorizzazioni accidentali (task 1).
2. URL con credenziali/query/token e host ambigui: niente esposizione nei piani; in questa fase tali URL sono rifiutati, incluse forme non canoniche di IP (task 1).
3. Un target temporaneo con flag permissivi non può diventare autorizzato e un piano non vale come permesso di esecuzione (task 2).
4. Gruppo/test sconosciuto, esclusione in conflitto e funzionalità sconosciuta: errore o motivo esplicito; sconosciuto non significa assente (task 3).
5. Nessun comando di pianificazione avvia processi/scanner, risolve DNS o fa richieste, nemmeno quando uno strumento è installato (task 4).

---

## Struttura e contratti

Creare `src/lazypen/{__init__,__main__,cli,models,config,catalog,policy,planner,render}.py`, `tests/test_{config,policy,planner,cli}.py`, `examples/development.yaml`, `docs/configuration.md` e `pyproject.toml`. Ruoli rispettivamente: versione, entrypoint, interfaccia, tipi, parsing, definizioni, autorizzazioni, selezione, presentazione. Modificare README e roadmap per stato/installazione; non creare ancora moduli vuoti per funzionalità future.

Modelli Pydantic con `extra='forbid'`, booleani StrictBool, numeri finiti e limiti positivi. Tipi JSON con nomi seguenti:

- `Target`: `id`, `kind` (`url|source|network`), `value`, `component_id` opzionale. ID univoci, host senza wildcard, URL HTTP/HTTPS assoluti senza userinfo/query/fragment; rete host/IP/CIDR, rifiutando opzioni che iniziano con `-`. Sorgente directory esistente. Supportare IPv4 e IPv6 canonici, IDNA e normalizzazione hostname; niente DNS.
- `Scope`: `allowed_hosts`, `allowed_cidrs`, `allowed_ports`. Almeno una regola host/rete per target remoto; un URL richiede porta effettiva consentita. Host e IP sono vincoli distinti: hostname autorizzato non è autorizzazione per qualsiasi hostname con lo stesso IP. Una rete CIDR deve essere interamente contenuta in un CIDR ammesso, non solo il primo indirizzo. Runtime DNS/redirect rinviato al runner.
- `Components`: `languages`, `frameworks`, `features: dict[str, bool]`; omesso significa sconosciuto, non falso. Nessuna inferenza automatica in questa fase.
- `Permissions`: sei booleani false di default: `create_test_data`, `modify_test_data`, `extract_data`, `execute_commands`, `delete_existing_data`, `disrupt_services`.
- `Limits`: `concurrency=2` (max 16), `requests_per_second=2.0` (max 20), `timeout_seconds=10` (max 120), `max_requests=50` (max 1000), `max_extracted_records=10` (max 100). Sono default conservativi proposti per la prima fase, non una promessa di innocuità.
- `TestSelection`: `profile` (`auto|application|network|source`), `include_groups`, `include_tests`, `exclude_tests`. Liste senza duplicati.
- `Environment`: `schema_version='1.0'`, `id`, `name`, `targets`, `scope`, `components`, `tests`, `destructive_enabled=false`, `permissions`, `limits`. Non accettare campi password/token né risolvere segreti nella fase 1.
- `PlanningContext`: `environment: Environment`, `registered: bool`. La CLI assegna true solo a un ambiente caricato da file; false ai target al volo. Non leggere `registered` da YAML. Nelle fasi successive l'esposizione MCP resta senza scrittura di configurazioni; i file locali sono la fonte di autorizzazione, non una sandbox contro il proprietario del filesystem.
- `TestDefinition`: `id`, `revision='1'`, `group`, `description`, `target_kinds`, `effects`, `required_features`, `required_tools`, `estimated_seconds`, `implemented=false`.
- `Decision`: `allowed: bool`, `reason: str`. `PlanItem`: `target_id`, `test_id`, `revision`, `status` (`eligible|excluded|unavailable`), `reason`, `effects`.
- `Plan`: `schema_version='1.0'`, `environment_id`, `registered`, `items`. Nessuna credenziale, contenuto sorgente o risultato di scansione; serializzazione tramite `model_dump(mode='json')`.
- Eccezione pubblica `ConfigurationError(ValueError)` in `config.py`, senza riportare il valore grezzo di campi sensibili.

### Task 1: Pacchetto installabile e configurazione validata

**Files:** creare `pyproject.toml`, `src/lazypen/__init__.py`, `src/lazypen/models.py`, `src/lazypen/config.py`, `tests/test_config.py`, `examples/development.yaml`; generare `uv.lock`.

**Interfaces:** produce i modelli sopra e `load_environment(path: Path) -> Environment`. YAML UTF-8, max 1 MiB, safe loader con rifiuto delle chiavi duplicate e degli alias. Errori con percorso del campo, senza eco del documento. Percorsi sorgente relativi risolti sulla directory del file; errori di lettura trasformati in ConfigurationError.

- [x] Scrivere `test_load_relative_source`: file in `tmp_path/config/env.yaml` con sorgente `../app` deve produrre il percorso assoluto della directory creata. Scrivere test parametrizzati per YAML non mapping, duplicati, alias, campi ignoti, `"false"` come flag, schema ignoto, target ID duplicati, valori numerici nulli/negativi/non finiti, URL con userinfo/query/fragment, IP ambiguo, file troppo grande e directory sorgente assente: tutti devono sollevare ConfigurationError senza esporre `sentinel-secret` inserito nei casi sensibili. Scrivere il caso URL IPv6 e subnet IPv6 validi.
- [ ] Creare il minimo packaging per eseguire i test: progetto `lazypen` versione `0.1.0`, layout src, dipendenze sopra e dev group pytest/Ruff; `uv sync`. Verificare `uv run pytest tests/test_config.py -q`: fallisce per API non ancora definita.
- [x] Implementare modelli e `load_environment` secondo i contratti. L'esempio contiene `http://127.0.0.1:8000`, ambito host `127.0.0.1`, porta 8000, nessun permesso invasivo e nessun percorso sorgente obbligatorio.
- [x] Eseguire `uv run pytest tests/test_config.py -q`: PASS. Verificare `uv build`: wheel e sdist creati senza esecuzione di codice del progetto target.
- [ ] Commit dei file del task: `feat: add validated environment configuration`. Se identità Git assente, non inventarla e non cambiare configurazione globale: documentare che il commit è bloccato e continuare il lavoro autorizzato.

### Task 2: Policy e limiti dell'ambito riutilizzabili

**Files:** creare `src/lazypen/policy.py`, `tests/test_policy.py`.

**Interfaces:** consuma modelli del task 1. Produce `evaluate_effects(context: PlanningContext, test: TestDefinition) -> Decision` e `validate_target_scope(target: Target, scope: Scope) -> Decision`. Non compie I/O. Effetto `observe` o `low_impact` consentito; categorie invasive richiedono registered, flag e permesso; effetto sconosciuto sempre negato. La decisione non rende implementato un test.

- [x] Scrivere test parametrizzati: `observe` consentito con default; `create_test_data` negato senza flag o senza permesso; negato con entrambi se registered=false; consentito con tutti e tre; `unknown` negato anche con tutti i permessi. Per ogni categoria invasiva verificare che i permessi delle altre categorie non la autorizzino.
- [x] Scrivere casi ambito: host esatto e porta corretta consentiti; sottodominio non dichiarato, porta diversa e target `10.0.0.0/8` con ambito `10.1.0.0/16` negati. Una sorgente locale validata non necessita di regole rete. Testare IPv6, confini CIDR e confronto host normalizzato. Nessun DNS.
- [x] Eseguire `uv run pytest tests/test_policy.py -q`: FAIL per funzioni assenti.
- [x] Implementare le due funzioni con motivi stabili (`allowed`, `temporary_target`, `destructive_disabled`, `permission_denied`, `unknown_effect`, `out_of_scope`); ogni effetto deve essere autorizzato, non solo uno della lista. Lista effetti vuota va negata come `unknown_effect`.
- [x] Eseguire `uv run pytest tests/test_config.py tests/test_policy.py -q`: PASS.
- [ ] Commit dei file del task: `feat: enforce planning impact and target policies`.

### Task 3: Catalogo iniziale e pianificatore spiegabile

**Files:** creare `src/lazypen/catalog.py`, `src/lazypen/planner.py`, `tests/test_planner.py`.

**Interfaces:** consuma task 1/2. Produce `get_catalog() -> tuple[TestDefinition, ...]`, `build_plan(context: PlanningContext, catalog: tuple[TestDefinition, ...], selection: TestSelection | None = None) -> Plan`. Selection non nulla sostituisce integralmente quella dell'ambiente; CLI costruisce override conservando esclusioni configurate. Nessuna interrogazione dello stato del computer.

Catalogo della fase: `http.headers` (gruppo `http`, target url, low_impact), `tls.configuration` (`tls`, url HTTPS, low_impact, tool testssl), `network.services` (`network`, network, low_impact, tool nmap), `source.stack` (`source`, source, observe). Tutti `implemented=false` finché non esiste runner reale. HTTPS è un prerequisito esplicito valutato dal planner. No regole di exploit fittizie nel catalogo; usare definizioni sintetiche solo nei test unitari.

Profilo auto comprende i gruppi compatibili con ogni target; application comprende http/tls/source, network comprende network, source comprende source. Le inclusioni estendono il profilo, non autorizzano azioni. Esclusioni prevalgono sempre. Se non applicabile: excluded; se policy negata: excluded; se non implementato: unavailable. Ogni coppia target/test del catalogo compare una sola volta, in ordine target e poi ID test, con motivo esplicito. Feature richiesta esplicitamente false esclude; assente mantiene compatibilità con motivo che segnala il prerequisito non verificato. Il futuro runner dovrà verificarlo prima dell'esecuzione.

- [x] Scrivere test per selezione profilo/gruppo/singolo test, esclusione prevalente, ID/gruppo sconosciuto (ConfigurationError), URL HTTP senza TLS, feature false vs omessa, policy negata e scanner non implementato. Definizioni sintetiche implemented=true permettono di verificare eligible senza simulare scansioni. Catalogo builtin deve produrre solo unavailable o excluded.
- [x] Scrivere `test_out_of_scope_target_rejected`: un target fuori ambito causa ConfigurationError prima del piano, anche se tutti i test sarebbero esclusi. Scrivere test ordine deterministico e una riga per coppia.
- [x] Eseguire `uv run pytest tests/test_planner.py -q`: FAIL per API assenti.
- [x] Implementare catalogo e planner. Prerequisiti, esclusioni e policy producono reason machine-readable con spiegazione separata nella presentazione; motivi minimi `profile_excluded`, `explicitly_excluded`, `incompatible_target`, `missing_feature`, `https_required`, `not_implemented` oltre a quelli del task 2. Non copiare nel piano valori arbitrari dei campi invalidi.
- [x] Eseguire `uv run pytest -q`: PASS.
- [ ] Commit dei file del task: `feat: add explainable test planning`.

### Task 4: CLI e consegna della prima fase

**Files:** creare `src/lazypen/{cli,__main__,render}.py`, `tests/test_cli.py`, `docs/configuration.md`; modificare `pyproject.toml`, `README.md`, `docs/development-plan.md`.

**Interfaces:** entrypoint `lazypen = lazypen.cli:app`; `render_plan(plan: Plan, json_output: bool) -> str`; comandi Typer `catalog [--json]` e `plan`.

`plan` accetta una sola origine: `--env PATH`, `--url URL`, `--source PATH`, `--network HOST_OR_CIDR`. Target al volo con ID `adhoc`, permessi false e ambito derivato esattamente dal target, senza DNS. URL+sorgente combinati supportati mediante YAML, non come due origini CLI in questa fase. Opzioni ripetibili `--test`, `--group` selezionano solo gli elementi richiesti usando la stessa validazione; conservano le esclusioni YAML. Se presenti, sostituiscono il profilo attivo con un insieme iniziale vuoto prima delle inclusioni, senza aggiungere un nuovo valore al modello di profilo: parametro interno del planner `explicit_only: bool = False` da aggiungere alla firma del task 3 e coprire nei test. `--json` produce solo JSON su stdout. `--output PATH` scrive lo stesso contenuto in file nuovo con permessi 0600, rifiuta file esistenti e non scrive su stdout; percorso richiesto esplicitamente e parent esistente.

Exit code 0 piano/catalogo generato (anche se test unavailable), 2 configurazione/uso invalido, 1 errore operativo. Errori su stderr senza traceback né segreti. Invocazione senza argomenti mostra help con nota che la TUI arriverà nella fase 4; non mostra una finta TUI. Nessun comando `run`, `mcp` o scan fino alla relativa implementazione.

- [x] Scrivere test CliRunner: `--help` exit 0; nessun argomento help/nota exit 0; `plan --env examples/development.yaml --json` JSON parseabile con schema 1.0 e stati unavailable/excluded; origine multipla o assente exit 2; `--test` sconosciuto exit 2; selezione singola non include altri test; esclusioni YAML conservate; `--output` crea file 0600 e rifiuta overwrite; errori file exit 1. Test fuori ambito e input con sentinel-secret non devono stampare il segreto.
- [x] Impedire DNS e connessioni nei test CLI tramite monkeypatch `socket.getaddrinfo` e `socket.socket.connect` che sollevano AssertionError; impedire subprocess.Popen. Tutti i comandi validi sopra devono continuare a funzionare. Aggiungere anche test planner per `explicit_only`.
- [x] Eseguire `uv run pytest tests/test_cli.py tests/test_planner.py -q`: FAIL prima dell'implementazione.
- [x] Implementare CLI/rendering/entrypoint e override definiti sopra; righe leggibili con target, test, stato ed esclusione motivata. Il JSON non contiene testo di presentazione accessorio. Nessun output di esempio dichiarato come finding reale.
- [x] Scrivere guida con schema YAML completo, profili, categorie/limiti, differenza tra permesso e test implementato e comandi di esempio. Aggiornare README con `uv sync`, `uv run lazypen --help` e limitazioni della fase. Aggiornare lo stato della roadmap solo dopo verifica.
- [ ] Eseguire `uv run pytest -q`, `uv run ruff check .`, `uv run ruff format --check .`, `uv build`, `uv run lazypen plan --env examples/development.yaml --json`: tutti exit 0. Se Ruff richiede modifiche, applicarle e ripetere i controlli interessati.
- [ ] Commit dei file del task: `feat: expose safe planning CLI and usage documentation`.

## Verifica e passaggio alla fase seguente

La fase è conclusa con un comando installabile che produce un piano leggibile/JSON da YAML e target temporanei, motiva esclusioni e indisponibilità, applica policy e non avvia scansioni. Non è ancora l'MVP completo.

Autore Git non configurato al momento della stesura: i commit richiedono identità dell'utente; non è un blocco per implementare/verificare file locali. Non eseguire push. Prima dell'implementazione seguire la skill worktrees, tenendo conto che il repository non ha ancora un commit iniziale.

Self-review del piano: copertura limitata esplicitamente alla fase 1; contratti e dipendenze sequenziali task 1→2→3→4; cinque classi Review Focus coperte nei task indicati. Firma finale del planner include `explicit_only: bool = False` come richiesto dal task 4. Report/finding, discovery reale, persistenza delle run, scanner, TUI e MCP hanno piani futuri, non file stub in questa fase.

Stato: piano approvato e implementato su master per istruzione dell'utente.
Suite locale finale 105/105; review indipendente con due finding importanti
corretti tramite regressioni. uv sync/lockfile e Ruff ancora non verificati
per assenza rete/cache; commit bloccati dall'identità Git assente.
Evidenze e deviazioni in `docs/phase-1-delivery.md`.
