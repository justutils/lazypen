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

Nessuno di questi comandi esegue scansioni. I controlli builtin risultano
non disponibili finché gli adattatori non saranno implementati.

Installazione come comando utente: `uv tool install .`, poi
`uv tool update-shell` se necessario. Nessun sudo richiesto.

Nota sulla verifica iniziale: PyPI non era raggiungibile dall'ambiente di sviluppo.
I test e la build sono stati eseguiti con dipendenze locali in `.venv-local`;
`uv sync`, generazione di `uv.lock` e controlli Ruff devono ancora essere verificati
con accesso alle dipendenze. Non è incluso un lockfile non verificato.

Nella cartella già preparata, l'avvio locale verificato è:

```bash
.venv-local/bin/lazypen --help
```

Questo ambiente locale non fa parte del repository e non va copiato su altri computer.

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
