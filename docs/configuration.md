# Configurazione e uso — fase 2, consegna 1

Questa versione genera piani ed esegue quattro controlli HTTP esterni (`http.headers`, `http.cookies`, `http.cors`, `http.exposures`), salva i risultati su file e li ricontrolla dopo una correzione con `retest`. Non rileva ancora lo stack, non esegue TLS, Nmap o testssl.sh, non apre la TUI e non avvia MCP: `tls.configuration`, `network.services` e `source.stack` restano non implementati. Installare Nmap da solo non cambia questa condizione.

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
uv run lazypen run --env examples/webapp.yaml
uv run lazypen run --url http://127.0.0.1:8000 --test http.headers
uv run lazypen show <ID> --json
uv run lazypen retest <ID>
uv run lazypen retest <ID> --all --env /nuovo/percorso/webapp.yaml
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

Il file minimo è [development.yaml](../examples/development.yaml); [webapp.yaml](../examples/webapp.yaml) dichiara due bersagli sulla stessa origine (`/` e `/api`) e un percorso aggiuntivo per le esposizioni. I default coprono componenti, selezione, limiti e permessi omessi. I booleani devono essere YAML `true`/`false`, non stringhe. Campi ignoti, ID duplicati, alias YAML e chiavi duplicate sono rifiutati; dimensione massima 1 MiB. Errori mostrano i campi coinvolti, non i valori grezzi.

Tipi target: `url`, `source`, `network`. URL HTTP/HTTPS senza credenziali, query o fragment; host con IP canonici o nomi normalizzati IDNA. Supportati IPv4 e IPv6. CIDR con indirizzo di rete canonico. Percorsi sorgente relativi alla directory del file YAML; la cartella viene verificata ma non analizzata o eseguita.

L'ambito deve autorizzare ogni target remoto. Host esatti, senza wildcard né sottodomini impliciti; CIDR interamente contenuti nelle reti consentite; gli URL richiedono anche la porta effettiva (80/443 se omessa). `plan` non risolve nomi. Durante `run` e `retest` ogni nome viene risolto una sola volta e la connessione usa l'indirizzo ottenuto; indirizzi link-local, multicast e non specificati sono rifiutati, salvo che rientrino in `allowed_cidrs`. Anche ogni redirect deve restare nell'ambito.

### Sezione `exposures`

`http.exposures` prova sempre `/.env`, `/.git/HEAD`, `/telescope`, `/horizon` e `/api/swagger`. Altri percorsi si aggiungono solo per un tipo di pannello già noto (`telescope`, `horizon` o `swagger`), al massimo 20, senza duplicati, query, fragment o `..`:

```yaml
exposures:
  extra_paths:
    - path: /app/telescope
      kind: telescope
```

Un problema richiede il riconoscimento del contenuto; una richiesta a un percorso casuale evita falsi positivi sulle applicazioni che rispondono 200 a tutto. Del `.env` si leggono al massimo 4 KiB e nel report compare solo il fatto che è leggibile.

## Selezione dei controlli

Profili: `auto` (tutto il catalogo con compatibilità verificata per target), `application` (http/tls/source), `network`, `source`. Le inclusioni estendono il profilo; le esclusioni prevalgono. Test e gruppi sconosciuti sono errori.

Le opzioni CLI ripetibili `--test` e `--group` selezionano solo quanto richiesto e conservano le esclusioni YAML. Ogni coppia target/test resta nel piano, con stato e motivazione: `eligible`, `excluded` o `unavailable`. I controlli `http.*` sono `eligible` sui bersagli URL. `http.exposures` vale per origine: con più bersagli sulla stessa origine viene eseguito una volta e per gli altri risulta escluso con motivo `duplicate_origin`. Due bersagli con lo stesso URL (anche scritto in modo diverso) si controllano una sola volta: i risultati sono attribuiti al primo, il secondo risulta escluso con motivo `duplicate_target`.

Le funzionalità configurate a false escludono controlli che le richiedono. Una funzionalità omessa è sconosciuta; produce un avviso se richiesta, non una dichiarazione di assenza. L'attuale catalogo non ha prerequisiti di funzionalità e non inferisce nulla da languages/frameworks: questi campi sono già accettati per le fasi successive.

## Permessi ed effetti

Un bersaglio al volo resta temporaneo: permessi invasivi disattivati e nessun flag CLI per attivarli. Un YAML caricato è un ambiente censito ai fini della pianificazione. Il flag `destructive_enabled` e il permesso specifico sono entrambi necessari per un effetto invasivo. Permessi diversi non si sostituiscono a vicenda; effetti ignoti sono negati.

L'autorizzazione non rende disponibile un test non implementato. Gli exploit con scritture/estrazione dati, comandi remoti, cancellazioni e interruzioni non sono implementati nell'MVP iniziale. Niente password/token in questa configurazione: i riferimenti ai segreti saranno introdotti quando serviranno test autenticati. I file locali sono la fonte dei permessi, non una protezione contro chi può modificarli.

Limiti massimi validati: 16 richieste concorrenti, 20 richieste/s, timeout 120 s, 1000 richieste e 100 record estratti. Sono tetti di configurazione, non raccomandazioni. `concurrency`, `requests_per_second` e `max_requests` valgono per l'intera esecuzione; `timeout_seconds` è il tempo totale di ogni richiesta. Basso impatto non significa rischio nullo.

## Esecuzione

`run` accetta le stesse opzioni di origine e selezione di `plan`, rivalida il piano ed esegue i controlli `eligible` senza domande interattive. Solo richieste GET senza credenziali, con `User-Agent: lazypen/<versione>` e `Accept-Encoding: identity`; nessun cookie ricevuto viene rispedito, le variabili proxy sono ignorate, al massimo 5 redirect e 1 MiB di corpo, nessun nuovo tentativo automatico. Avanzamento ed errori vanno su stderr; con `--json` stdout contiene solo `manifest`, `results` e `path`. Ctrl+C annulla l'esecuzione e salva quanto concluso.

Una risposta 5xx o 429, un timeout o un errore di rete rendono inconclusivo il controllo o il percorso: non equivalgono mai a «nessun problema». Con HTTPS e certificato non valido i controlli proseguono e il report elenca l'origine fra i certificati non verificati.

`show ID` rilegge un'esecuzione salvata, anche interrotta o annullata.

## Nuovo test

`retest ID` ripete solo i controlli, per bersaglio, che nell'esecuzione indicata avevano problemi aperti (compresi quelli riportati da esecuzioni precedenti); `--all` ripete tutti i controlli eseguiti. Le sole informazioni non bastano: se non ci sono problemi aperti il comando lo dice, suggerisce `--all`, esce con `0` e non crea alcuna esecuzione.

- I permessi vengono sempre dal file ambiente attuale: quello registrato nell'esecuzione o quello indicato con `--env`, che deve avere lo stesso `id` (altrimenti uscita `2`). Un bersaglio non più nell'ambito o un'esclusione aggiunta valgono subito.
- Se il file è stato spostato, `retest` esce con `1` e chiede di indicarlo con `--env`.
- Profilo e inclusioni del file attuale non restringono un `retest`: valgono solo esclusioni, ambito ed effetti consentiti.
- Se i bersagli di un controllo sono cambiati, il controllo viene ripetuto su tutti i suoi bersagli attuali.
- Se ogni controllo da ripetere è uscito dal catalogo o è ora escluso, `retest` esce con `2` («Nessun controllo eseguibile») e l'esecuzione precedente conserva i suoi problemi.
- Per un bersaglio al volo (`--url`, `--source`, `--network`) si riusa il bersaglio salvato, senza file ambiente; `--env` è rifiutato con `2`.
- Con `--json` e nessun problema aperto, stdout resta vuoto e il messaggio va su stderr (uscita `0`).
- Un'esecuzione ancora in corso non si può ricontrollare.

Esito di ogni problema precedente: **ancora presente**; **non più rilevato**, solo se il controllo è stato completato, è confrontabile e ha verificato quella posizione (per header, cookie e CORS con lo stesso URL finale e codice di stato); **non verificabile**, con il motivo. Se il bersaglio nel file ambiente è cambiato, i problemi risultano non confrontabili. I problemi non verificabili restano aperti nella nuova esecuzione, con il riferimento a quella in cui erano stati rilevati, e un `retest` successivo li ripete. I problemi comparsi ora sono **nuovi** se la posizione era già stata verificata, altrimenti **non verificati in precedenza**.

## Dati salvati

Ogni esecuzione ha una cartella `$XDG_DATA_HOME/lazypen/runs/<ID>/` (in mancanza `~/.local/share/lazypen/runs/<ID>/`), con permessi 0700 e file 0600 scritti in modo atomico:

- `manifest.json`: ID, stato, esecuzione precedente, versioni, orari UTC, ambiente e suo percorso, indirizzi risolti, richieste inviate;
- `plan.json`: piano effettivo, compresi i controlli esclusi;
- `results.json`: esiti, problemi, evidenze, problemi riportati e confronto;
- `events.jsonl`: avanzamento;
- `summary.md`: report leggibile.

Gli ID hanno la forma `20261218T101502Z-7f3a`. Un blocco sul file distingue un'esecuzione attiva da una interrotta: questa viene segnata `interrupted` al comando successivo e resta consultabile. Non si salvano corpi delle risposte, valori dei cookie, query o fragment dei redirect; dei valori degli header si conservano solo quelli esaminati.

## Codici di uscita

- `0`: piano o catalogo generato; esecuzione conclusa con un esito per ogni controllo, anche con problemi; `retest` senza problemi da ricontrollare; `show` riuscito.
- `1`: errore operativo di lettura o scrittura, esecuzione non trovata o non leggibile, file ambiente non più leggibile, esecuzione ancora in corso.
- `2`: utilizzo, configurazione, selezione o bersaglio invalido/fuori ambito; file `--env` di un altro ambiente; nessun controllo eseguibile.
- `3`: almeno un controllo fallito, saltato o inconclusivo.
- `130`: esecuzione annullata.

Gli errori vanno su stderr, il JSON su stdout oppure nel file esplicito di `plan --output`.

## Limiti attuali

- Solo i quattro controlli HTTP; TLS di base, dipendenze, rilevamento dello stack, indice SQLite, `history` e `compare` arrivano con la consegna 2.
- Nessuna autenticazione: le pagine dietro login non vengono esaminate.
- I controlli per URL esaminano esattamente l'URL dichiarato: per un'API con CORS solo sotto `/api` serve un secondo bersaglio.
- Nessun test automatico esce da loopback; la prova su un'applicazione reale va avviata dall'utente con un proprio file ambiente.
