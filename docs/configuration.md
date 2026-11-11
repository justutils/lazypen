# Configurazione e pianificazione — fase 1

Questa versione genera piani. Non rileva ancora lo stack, non esegue test, non apre la TUI e non avvia MCP. I quattro controlli del catalogo risultano non disponibili perché gli adattatori non sono ancora implementati. Installare Nmap da solo non cambia questa condizione.

## Avvio

Con Python >=3.12 e uv, dalla cartella del repository:

```bash
uv sync
uv run lazypen
uv run lazypen catalog
uv run lazypen plan --env examples/development.yaml
uv run lazypen plan --url https://example.org --test http.headers --json
uv run lazypen plan --network 192.168.50.0/24 --json
uv run lazypen plan --source /percorso/progetto
uv run lazypen plan --url https://example.org --json --output piano.json
```

`plan` non contatta il bersaglio e non esegue codice sorgente. `--output` crea solo file nuovi con permessi 0600, non sovrascrive file o symlink e richiede una directory di destinazione già esistente. JSON e testo sono piani, non report di vulnerabilità.

Per installare il comando utente da questa cartella, senza sudo:

```bash
uv tool install .
uv tool update-shell
```

Riaprire il terminale se richiesto per il PATH. L'installazione copia il pacchetto: dopo modifiche al repository reinstallarlo con `uv tool install --reinstall .`. Durante lo sviluppo usare `uv run lazypen` per usare direttamente i sorgenti.

## Schema ambiente

Esempio completo con URL e sorgente appartenenti allo stesso componente (la cartella deve esistere):

```yaml
schema_version: "1.0"
id: gestionale-dev
name: Gestionale in sviluppo
targets:
  - id: api
    component_id: backend
    kind: url
    value: https://dev.example.org
  - id: code
    component_id: backend
    kind: source
    value: ../gestionale
scope:
  allowed_hosts: [dev.example.org]
  allowed_cidrs: []
  allowed_ports: [443]
components:
  languages: [python]
  frameworks: [fastapi]
  features:
    authentication: true
    file_upload: false
tests:
  profile: application
  include_groups: []
  include_tests: []
  exclude_tests: [tls.configuration]
destructive_enabled: false
permissions:
  create_test_data: false
  modify_test_data: false
  extract_data: false
  execute_commands: false
  delete_existing_data: false
  disrupt_services: false
limits:
  concurrency: 2
  requests_per_second: 2
  timeout_seconds: 10
  max_requests: 50
  max_extracted_records: 10
```

Il file minimo è [development.yaml](../examples/development.yaml). I default coprono componenti, selezione, limiti e permessi omessi. I booleani devono essere YAML `true`/`false`, non stringhe. Campi ignoti, ID duplicati, alias YAML e chiavi duplicate sono rifiutati; dimensione massima 1 MiB. Errori mostrano i campi coinvolti, non i valori grezzi.

Tipi target: `url`, `source`, `network`. URL HTTP/HTTPS senza credenziali, query o fragment; host con IP canonici o nomi normalizzati IDNA. Supportati IPv4 e IPv6. CIDR con indirizzo di rete canonico. Percorsi sorgente relativi alla directory del file YAML; la cartella viene verificata ma non analizzata o eseguita.

L'ambito deve autorizzare ogni target remoto. Host esatti, senza wildcard né sottodomini impliciti; CIDR interamente contenuti nelle reti consentite; gli URL richiedono anche la porta effettiva (80/443 se omessa). Non vengono effettuate risoluzioni DNS: la verifica degli IP effettivi e dei redirect sarà responsabilità del runner futuro.

## Selezione dei controlli

Profili: `auto` (tutto il catalogo con compatibilità verificata per target), `application` (http/tls/source), `network`, `source`. Le inclusioni estendono il profilo; le esclusioni prevalgono. Test e gruppi sconosciuti sono errori.

Le opzioni CLI ripetibili `--test` e `--group` selezionano solo quanto richiesto e conservano le esclusioni YAML. Ogni coppia target/test resta nel piano, con stato e motivazione: `eligible`, `excluded` o `unavailable`. Nessun controllo builtin è `eligible` in questa fase.

Le funzionalità configurate a false escludono controlli che le richiedono. Una funzionalità omessa è sconosciuta; produce un avviso se richiesta, non una dichiarazione di assenza. L'attuale catalogo non ha prerequisiti di funzionalità e non inferisce nulla da languages/frameworks: questi campi sono già accettati per le fasi successive.

## Permessi ed effetti

Un bersaglio al volo resta temporaneo: permessi invasivi disattivati e nessun flag CLI per attivarli. Un YAML caricato è un ambiente censito ai fini della pianificazione. Il flag `destructive_enabled` e il permesso specifico sono entrambi necessari per un effetto invasivo. Permessi diversi non si sostituiscono a vicenda; effetti ignoti sono negati.

L'autorizzazione non rende disponibile un test non implementato. Gli exploit con scritture/estrazione dati, comandi remoti, cancellazioni e interruzioni non sono implementati nell'MVP iniziale. Niente password/token in questa configurazione: i riferimenti ai segreti saranno introdotti quando serviranno test autenticati. I file locali sono la fonte dei permessi, non una protezione contro chi può modificarli.

Limiti massimi validati: 16 processi concorrenti, 20 richieste/s, timeout 120 s, 1000 richieste e 100 record estratti. Sono tetti di configurazione, non raccomandazioni di esecuzione: in fase 1 non vengono effettuate richieste né estrazioni. Basso impatto non significa rischio nullo nelle future scansioni.

## Codici di uscita

- `0`: piano o catalogo generato, anche se i test sono indisponibili.
- `2`: utilizzo, configurazione, selezione o bersaglio invalido/fuori ambito.
- `1`: errore operativo di lettura o scrittura.

Gli errori vanno su stderr, il JSON su stdout oppure nel file esplicito. Nessuna run o cronologia persistente viene creata nella fase 1.
