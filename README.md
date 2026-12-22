# lazypen

Tool Linux per analisi di sicurezza di reti e applicazioni, con interfaccia terminale, CLI e server MCP.

Stato: fase 1 implementata e verificata localmente. Sono disponibili configurazione,
catalogo, policy e pianificazione; il motore di scansione, la TUI e MCP arriveranno
nelle fasi successive.

## Uso dalla cartella del repository

Richiede Python >=3.12 e uv:

```bash
uv sync
uv run lazypen
uv run lazypen catalog
uv run lazypen plan --env examples/development.yaml
uv run lazypen plan --url https://example.org --test http.headers --json
```

`catalog` e `plan` non inviano richieste. `run` esegue i quattro controlli
`http.*` (header, cookie, CORS, esposizioni) solo da remoto e senza credenziali,
salva il report in `$XDG_DATA_HOME/lazypen/runs/<id>/` e `show ID` lo rilegge:

```bash
uv run lazypen run --url http://127.0.0.1:8000
uv run lazypen show <ID> --json
```

Codici di uscita di `run` (e, più avanti, `retest`): 0 concluso, 1 errore
operativo, 2 configurazione o nulla da eseguire, 3 controllo fallito, saltato o
inconclusivo, 130 annullato. `show` restituisce 0 se legge l'esecuzione e 1 se non
può leggerla. Gli altri
controlli del catalogo restano non ancora implementati.

Installazione come comando utente: `uv tool install .`, poi
`uv tool update-shell` se necessario. Nessun sudo richiesto.

Sviluppo: `uv sync`, poi `uv run pytest` e `uv run ruff check`.

## Direzione tecnica

- Python, Textual per la TUI, Typer per la CLI e Pydantic per i modelli.
- SQLite per lo storico; file JSON versionati, Markdown e prove per ogni esecuzione.
- Ambienti YAML; segreti tramite riferimenti esterni.
- Adattatori per scanner, con versioni e regole registrate.
- MCP locale via stdio; lettura risultati e riesecuzione selettiva con le stesse policy della CLI.

## Documentazione

- [Design consolidato Superpowers](docs/superpowers/specs/2026-11-11-lazypen-design.md): approvato.
- [Piano fase 1](docs/superpowers/plans/2026-11-11-foundations.md): attività e verifiche della prima consegna.
- [Configurazione e uso](docs/configuration.md): schema YAML, comandi e limiti attuali.
- [Consegna fase 1](docs/phase-1-delivery.md): verifiche effettuate, decisioni e limiti rimasti.
- [Specifica MVP](docs/mvp.md): requisiti e comportamento concordato.
- [Piano di sviluppo](docs/development-plan.md): fasi, criteri di completamento, verifiche e decisioni aperte.
