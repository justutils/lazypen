# Consegna fase 1 — 2026-11-11

## Stato

Implementazione utilizzabile su `master`, nella cartella richiesta, senza worktree. Non è l'MVP completo e non esegue scansioni. Restano da completare la risoluzione standard delle dipendenze/lockfile e i controlli Ruff quando PyPI sarà raggiungibile.

Disponibili: pacchetto e entrypoint `lazypen`, YAML validato, catalogo, policy per effetti/ambito, pianificazione, selezione test/gruppi, presentazione testuale/JSON, esportazione privata senza overwrite. Tutti i controlli builtin sono dichiarati non implementati.

## Evidenze

- 105 test automatici passati con `.venv-local/bin/python -m pytest -q`.
- Dipendenze usate per la verifica locale: Python 3.14.10, Pydantic 2.14.2, PyYAML 6.0.3, Typer 0.12.5, Click 8.1.8, pytest 9.2.0.
- Build wheel e sdist passata con `uv build --offline --no-build-isolation --python .venv-local/bin/python`.
- Installazione locale sia da wheel generata da pip sia editable verificata con pip senza dipendenze e senza build isolation; entrypoint funzionante.
- Import editable verificato da `src/lazypen`; controllo sintattico compileall e Git whitespace passati.
- Test CLI con DNS, socket connect e subprocess disabilitati: i comandi di pianificazione funzionano senza questi effetti.
- Revisione indipendente: due problemi importanti individuati (normalizzazione IDNA e messaggi del parser con credenziali), riprodotti con sette regressioni fallenti e corretti; suite finale 105/105. Nessuna seconda revisione indipendente delle correzioni, verificate tramite regressioni e suite.

`uv sync` non ha potuto scaricare dipendenze per mancata risoluzione DNS di PyPI. Cache offline incompleta. Ruff non presente nella cache. Non includere un lockfile inventato né dichiarare verificata l'installazione standard su una macchina pulita. L'ambiente `.venv-local` è privato di questa macchina e non viene versionato.

## Uso immediato in questa cartella

```bash
.venv-local/bin/lazypen
.venv-local/bin/lazypen catalog
.venv-local/bin/lazypen plan --env examples/development.yaml
.venv-local/bin/lazypen plan --url https://example.org --test http.headers --json
```

I piani non sono autorizzazioni permanenti: il futuro runner dovrà rivalidare ambito, effetti, prerequisiti, disponibilità strumenti e limiti prima dell'esecuzione.

## Decisioni prese durante l'esecuzione

1. Nessuna identità Git inventata: commit rinviati finché l'utente non fornisce nome/email. Conseguenza: i file sono salvati, ma manca la cronologia Git di recupero.
2. Verifica alternativa in ambiente locale isolato con pacchetti già presenti/cached, senza cambiare il Python globale. Conseguenza: lockfile, installazione da zero e Ruff restano da verificare.
3. Aggiunto `warnings` a PlanItem per conservare prerequisiti sconosciuti anche con test indisponibili. Conseguenza: campo additivo nello schema 1.0 prima della prima release.
4. Revisione circoscritta alla fase 1: runtime DNS/redirect, scanner, report delle run, storico, TUI e MCP restano alle fasi successive. Nessuna garanzia sulle funzionalità non ancora implementate.
5. Definizioni sintetiche `implemented=true` solo nei test non verificano installazione degli scanner; builtin sempre indisponibili. Il runner futuro dovrà effettuare tale verifica.
6. Errori del parser CLI sanitizzati prima della stampa, con messaggio generico in italiano e codice 2; Click dichiarato come dipendenza diretta. Conseguenza: gli errori di sintassi non riportano l'argomento errato, per evitare di esporre credenziali.

## Problema minore rinviato

Una data YAML malformata, come `name: 2026-99-99`, può far sollevare a `load_environment` un `ValueError` di PyYAML anziché `ConfigurationError`. La CLI intercetta già ValueError e presenta un errore generico senza dettagli. Normalizzare il contratto d'eccezione prima di esporre il caricamento ad altre interfacce.

## Passo successivo

Chiudere le verifiche infrastrutturali rimaste, poi preparare il piano della fase 2: primo flusso CLI con controlli reali su fixture locali, artefatti, storico e confronto dopo correzione. Non avviare bersagli reali come parte dei test di sviluppo.
