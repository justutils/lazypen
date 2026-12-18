# lazypen — Design fase 2: primo flusso completo dalla CLI

Stato: in attesa di approvazione dell'utente. Precisa la fase 2 del [design MVP](2026-11-11-lazypen-design.md), che resta valido dove questo documento non dice altro. Le voci marcate *(scelta mia)* sono decisioni tecniche dell'assistente, non richieste dall'utente.

## Intento

Trovare problemi di sicurezza in un'applicazione in sviluppo, correggerli e verificare la correzione con un nuovo test, senza copia e incolla. Il primo banco di prova è il CMS Naxos: Laravel dietro nginx, installato in locale e su alcuni server di test. Le pagine interne richiedono login e 2FA.

La fase 2 deve soprattutto dimostrare che il ciclo **scansione → correzione → nuovo test** funziona. La quantità di controlli viene dopo.

## Obiettivi

- Eseguire dalla CLI controlli reali a basso impatto, solo dall'esterno, su URL; leggere i lockfile di una cartella sorgente.
- Salvare ogni esecuzione su file, con report JSON e Markdown.
- Ripetere i controlli di un'esecuzione e dire quali problemi restano, quali non sono più rilevati e quali non sono verificabili.
- Consultare lo storico e confrontare due esecuzioni.

## Esclusioni

- Nessun accesso autenticato, nemmeno con cookie di sessione: è un passo successivo.
- Nessun tentativo di login, neppure per verificare il limite ai tentativi.
- Nessuno scanner esterno (Nmap, testssl.sh, ZAP): fase 3. Nessuna TUI o MCP.
- Nessun crawling: si richiedono solo gli URL dichiarati e un elenco fisso di percorsi.

Sarebbe un fallimento, anche con il codice funzionante: presentare un errore o un timeout come controllo superato; salvare segreti nei report; contattare una destinazione fuori ambito; inviare a terzi dati non autorizzati.

## Approcci considerati

1. **Controlli scritti in lazypen**, con OSV per le vulnerabilità note delle dipendenze. Ambito, redirect, budget e annullamento restano sotto controllo diretto; nulla da installare. Copre solo i controlli scritti da noi.
2. **Scanner esterni da subito** (Nuclei, testssl.sh, OSV-Scanner). Più copertura, ma ogni strumento va installato, limitato e interpretato prima di avere un motore collaudato.
3. **Misto**: HTTP e TLS interni, OSV-Scanner per le dipendenze. Riconosce più formati e può lavorare offline, ma aggiunge un programma esterno per due soli formati necessari.

L'utente ha scelto il primo.

## Due consegne

Ciascuna ha il proprio piano ed è utilizzabile da sola.

**Consegna 1:** motore, controlli HTTP, artefatti, report, nuovo test.
**Consegna 2:** TLS di base, dipendenze, rilevamento dello stack, indice SQLite, storico e confronto tra esecuzioni qualsiasi.

Prima della consegna 1 si chiudono i residui della fase 1: `uv sync`, `uv.lock`, Ruff, e il `ValueError` di PyYAML sulle date malformate, che deve diventare `ConfigurationError`.

## Comandi

Le opzioni di origine e selezione sono le stesse di `plan` (`--env`, `--url`, `--source`, `--network`, `--test`, `--group`).

| Comando | Consegna | Comportamento |
|---|---|---|
| `lazypen run …` | 1 | Costruisce il piano, lo rivalida ed esegue i controlli `eligible`. Nessuna domanda interattiva. Stampa il riepilogo, l'ID e il percorso del report. |
| `lazypen show ID` | 1 | Mostra un'esecuzione salvata. |
| `lazypen retest ID` | 1 | Ripete i controlli che avevano prodotto problemi; `--all` ripete tutti quelli eseguiti. |
| `lazypen history` | 2 | Elenco per giorno (fuso locale), con filtri per ambiente, bersaglio, test e problema. |
| `lazypen compare A B` | 2 | Confronta due esecuzioni. |

`run`, `show`, `retest`, `history` e `compare` accettano `--json`. Avanzamento ed errori vanno su stderr.

Codici di uscita *(scelta mia)*:

- `0`: tutti i controlli eseguibili sono terminati con un esito, anche se hanno trovato problemi.
- `1`: errore operativo.
- `2`: configurazione o parametri non validi, oppure nessun controllo eseguibile.
- `3`: almeno un controllo fallito o inconclusivo.
- `130`: annullato con Ctrl+C.

Esempio di output:

```text
Esecuzione 20261218T101502Z-7f3a  ambiente: naxos-locale
http.headers     completato    2 problemi
http.cookies     completato    nessun problema rilevato
http.cors        completato    1 informazione
http.exposures   inconclusivo  timeout su 1 percorso

MEDIO  Content-Security-Policy assente  http://naxos.test/
BASSO  X-Content-Type-Options assente   http://naxos.test/

Report: ~/.local/share/lazypen/runs/20261218T101502Z-7f3a/summary.md
```

## Catalogo della fase 2

| ID | Consegna | Si applica a | Cosa verifica |
|---|---|---|---|
| `http.headers` | 1 | URL | HSTS (solo HTTPS), CSP, `X-Content-Type-Options`, protezione dal framing (`X-Frame-Options` o `frame-ancestors`), `Referrer-Policy`; header che rivelano dettagli (`X-Powered-By`, `X-Cache-Key`, `X-Debug-*`) |
| `http.cookies` | 1 | URL | `Secure` (solo HTTPS), `HttpOnly`, `SameSite` sui cookie ricevuti. Il cookie `XSRF-TOKEN` di Laravel è leggibile da JavaScript per progetto: l'assenza di `HttpOnly` non è un problema |
| `http.cors` | 1 | URL | Risposta a un'origine estranea di prova |
| `http.exposures` | 1 | origine | File e pannelli raggiungibili senza login |
| `tls.basic` | 2 | origine HTTPS | Versioni di protocollo accettate, validità, scadenza, catena e nome del certificato |
| `deps.advisories` | 2 | sorgente | Vulnerabilità note dei pacchetti in `composer.lock` e `package-lock.json` |
| `source.stack` | 2 | sorgente | Linguaggi e framework dichiarati nei manifest |

`tls.configuration` e `network.services` restano nel catalogo come non implementati: arrivano in fase 3 con testssl.sh e Nmap.

I controlli per URL esaminano esattamente l'URL dichiarato. Per Naxos conviene dichiarare due bersagli, la pagina di login e un endpoint API, perché il CORS è configurato solo sotto `/api`. I controlli per origine (schema, host e porta) vengono eseguiti una volta sola: per gli altri bersagli con la stessa origine risultano esclusi con motivo `duplicate_origin`.

### Regole dei controlli HTTP

Solo richieste GET senza credenziali, con User-Agent `lazypen/<versione>`. Nessun cookie ricevuto viene rispedito.

**Redirect.** I redirect nell'ambito vengono seguiti *(scelta mia)*. Header e CORS sono valutati sulla risposta finale, i cookie su tutte le risposte del percorso. L'impronta usa sempre il bersaglio dichiarato; URL finale e codice di stato sono registrati nell'evidenza. Se un redirect porta fuori ambito, il controllo è inconclusivo e il report suggerisce di dichiarare quella destinazione; i problemi già visti sui cookie restano validi.

**Codici di stato.** Le risposte 5xx e 429 sono inconclusive: spesso arrivano da un server guasto o da una pagina di manutenzione. Le altre risposte finali, compresi 401, 403, 404 e 405, vengono valutate, perché un'API può rispondere così senza login *(scelta mia)*.

**CORS.** Origine di prova `https://lazypen.invalid`:

- origine riflessa con credenziali ammesse: alto;
- origine riflessa senza credenziali: basso;
- `*` senza credenziali: informazione, perché può essere voluto per un'API pubblica;
- nessuna autorizzazione: nessun problema.

**Esposizioni.** Percorsi iniziali: `/.env`, `/.git/HEAD`, `/telescope`, `/horizon`, `/api/swagger`. L'ambiente può aggiungere altri percorsi, ma solo per un tipo di pannello già noto; per Naxos, `/app/telescope`.

- Un problema richiede il riconoscimento del contenuto, non basta una risposta 200. Una richiesta a un percorso casuale serve a riconoscere le applicazioni che rispondono 200 a tutto.
- 401, 403, 404 e 405 significano non esposto. 5xx, 429 e timeout rendono inconclusivo quel percorso.
- I redirect nell'ambito vengono seguiti e conta il contenuto finale: una pagina di login non corrisponde ad alcun pannello. Un redirect fuori ambito verso lo stesso percorso (per esempio da HTTP a HTTPS) è inconclusivo; verso un percorso diverso significa non esposto.
- Contenuto 200 non riconosciuto: nessun problema, ma il percorso viene annotato nel report.
- `.env` e `.git`: critico e alto. Telescope e Horizon: alto. Swagger: informazione.
- Di `.env` si legge al massimo 4 KiB per riconoscere il formato. Nel report va solo il fatto che è leggibile: né valori né nomi delle chiavi.

**HTTPS con certificato non valido.** I controlli HTTP proseguono senza verificare il certificato, perché non inviano segreti e negli ambienti di sviluppo è un caso normale. Il report lo segnala; il problema in sé è compito di `tls.basic`.

### TLS di base

Libreria standard `ssl`, più `cryptography` per leggere i certificati non validi *(scelta mia)*.

- TLS 1.0 o 1.1 accettato: medio. Se l'OpenSSL locale non può proporre una versione, quella parte è inconclusiva, mai superata.
- Certificato scaduto o per un altro nome: alto. Scadenza entro 30 giorni: basso. Catena non attendibile: medio, oppure informazione se il bersaglio ha un indirizzo privato o loopback.

Cifrari, vulnerabilità specifiche e SSLv3 restano a testssl.sh.

### Dipendenze

Si leggono i lockfile nella radice del sorgente dichiarato, senza eseguire Composer o npm e senza installare nulla. Dimensione massima 20 MiB per file. Sono inclusi i pacchetti di sviluppo, indicati come tali.

OSV è **disattivato di default** e si abilita solo in un ambiente censito:

```yaml
advisories:
  provider: osv              # predefinito: none
  private_packages: ["willbit/*"]
```

A OSV si inviano solo ecosistema, nome e versione. Non vengono mai inviati:

- i pacchetti che corrispondono a `private_packages`;
- i pacchetti Composer senza l'indicazione di provenienza da Packagist nel lockfile;
- i pacchetti npm non scaricati dal registro pubblico npm;
- le versioni di sviluppo come `dev-master`, che OSV non può confrontare.

Il report elenca i pacchetti non verificati con il motivo. Se OSV non risponde o risponde in parte, il controllo è fallito o inconclusivo. Le vulnerabilità con più identificativi sono unite tramite gli alias. La gravità è quella dichiarata da OSV; se manca è `sconosciuta`.

Nel modello delle policy questo invio è un nuovo effetto, `external_disclosure`: consentito solo con ambiente censito e `provider: osv`. Non dipende da `destructive_enabled` e non vale per i bersagli al volo.

### Rilevamento dello stack

`source.stack` legge `composer.json` e `package.json` e registra valore, fonte e confidenza. Dalle risposte HTTP già ottenute si ricavano solo indizi (per esempio `Server` o il nome del cookie di sessione), senza richieste aggiuntive. Il rilevamento non modifica il piano.

Del sorgente si registrano commit, letto dai file di Git senza eseguire `git`, e hash dei lockfile. Lo stato modificato della cartella è riportato come non verificato: accertarlo in sicurezza richiederebbe di eseguire Git su una configurazione non fidata *(scelta mia, riduce quanto previsto dal design MVP)*.

## Motore

`run` ricostruisce sempre il piano dall'ambiente corrente e ricontrolla ambito ed effetti subito prima di ogni controllo. Un piano esportato con `plan --output` non è eseguibile e non è un'autorizzazione.

I controlli non aprono connessioni da soli: usano un client comune che applica i limiti.

- **Ambito.** Ogni richiesta e ogni redirect sono verificati per schema, host e porta. Un redirect fuori ambito non viene seguito e viene annotato. Massimo 5 redirect.
- **DNS.** Ogni nome autorizzato viene risolto una volta per esecuzione; la connessione usa l'indirizzo risolto, mantenendo nome host e SNI originali. Gli indirizzi sono registrati. Link-local, multicast e indirizzi non specificati sono rifiutati, salvo presenza esplicita in `allowed_cidrs`. Gli indirizzi privati e loopback sono ammessi.
- **Proxy.** Le variabili d'ambiente per i proxy sono ignorate.
- **Limiti.** `concurrency`, `requests_per_second` e `max_requests` valgono per l'intera esecuzione; `timeout_seconds` è il tempo totale per richiesta. Redirect e connessioni TLS contano nel budget. Corpo letto fino a 1 MiB. Nessun nuovo tentativo automatico.
- **Budget esaurito.** I controlli non conclusi sono falliti con motivo `budget_exhausted`.
- **OSV.** Destinazione fissa, solo HTTPS con certificato verificato, stesso timeout, budget separato di 500 richieste. Gli avvisi oltre il limite rendono il controllo inconclusivo.
- **Annullamento.** Ctrl+C ferma le nuove richieste, chiude quelle attive, salva i risultati già ottenuti e segna l'esecuzione come annullata.

Ogni controllo ha uno stato (`completed`, `failed`, `cancelled`, `skipped`) separato dall'esito (`finding`, `no_finding`, `inconclusive`, `not_applicable`). Un controllo che fallisce non ferma gli altri. Un controllo può avere problemi e insieme parti inconclusive: conserva i problemi e segnala le parti mancanti.

## Problemi e identità

Ogni problema ha regola, gravità (`info`, `low`, `medium`, `high`, `critical`, `unknown`), confidenza, spiegazione, evidenza, raccomandazione e riferimenti CWE/CVE quando esistono. Le informazioni (`info`) sono salvate e confrontate come i problemi, ma mostrate e contate a parte, e da sole non fanno ripetere un controllo con `retest`.

L'impronta che identifica un problema nel tempo deriva da: controllo, regola, bersaglio normalizzato, posizione. Non include valori variabili:

- header e cookie: nome, non valore;
- esposizioni: percorso;
- dipendenze: lockfile, ecosistema, pacchetto e vulnerabilità, non la versione. Aggiornare a una versione ancora vulnerabile lascia quindi aperto lo stesso problema.

## Nuovo test e confronto

`retest` collega la nuova esecuzione a quella precedente. Rilegge il file dell'ambiente originale, o quello indicato con `--env`: i permessi vengono sempre dalla configurazione attuale. Per un bersaglio al volo usa l'URL o la cartella salvati. Se l'esecuzione di partenza non aveva problemi aperti, lo dice, suggerisce `--all` ed esce con `0`.

I problemi non verificabili restano aperti: vengono riportati nella nuova esecuzione, con il riferimento a quella in cui erano stati rilevati, e un `retest` successivo li ripete. Così si può sempre ripartire dall'ultima esecuzione senza perdere problemi *(scelta mia)*.

Esito di ogni problema precedente:

- **ancora presente**;
- **non più rilevato**, solo se il controllo è completato, confrontabile e ha verificato quella posizione;
- **non verificabile**, con motivo: errore, timeout, controllo escluso o non confrontabile.

Per header, cookie e CORS la posizione è verificata solo se URL finale e codice di stato sono gli stessi dell'esecuzione in cui il problema era stato rilevato. A queste condizioni, un cookie non più inviato conta come non più rilevato. Per le esposizioni basta una risposta conclusiva: passare da 200 a 404 è proprio la correzione attesa.

I problemi comparsi solo nella nuova esecuzione sono **nuovi** se la precedente aveva verificato quella posizione; altrimenti sono **non verificati in precedenza**.

Due risultati sono confrontabili se coincidono controllo, revisione e bersaglio normalizzato. Se il bersaglio dell'ambiente è cambiato, il risultato è non confrontabile. Per le dipendenze il report ricorda che una differenza può dipendere anche da un aggiornamento del database OSV.

`compare` applica le stesse regole a due esecuzioni qualsiasi.

## Dati salvati

Una cartella per esecuzione in `$XDG_DATA_HOME/lazypen/runs/<id>/`, con permessi 0700 e file 0600:

- `manifest.json`: ID, stato, esecuzione precedente, versioni, orari UTC, ambiente e suo percorso, indirizzi risolti;
- `plan.json`: piano effettivo, compresi i controlli esclusi;
- `results.json`: esiti, problemi ed evidenze;
- `events.jsonl`: avanzamento ed errori;
- `summary.md`: report leggibile, generato da `results.json`.

I JSON hanno `schema_version`. I file sono scritti in modo atomico e non cambiano dopo la fine. Un blocco sul file distingue un'esecuzione attiva da una interrotta: la seconda viene segnata `interrupted` al comando successivo e resta consultabile.

**I file sono la fonte di verità.** L'indice SQLite della consegna 2 è ricostruibile dai file *(scelta mia)*: un indice mancante o corrotto non fa perdere risultati. Le esecuzioni della consegna 1 compaiono così nello storico.

Per ridurre il rischio di salvare segreti si raccoglie il minimo:

- mai corpi delle risposte, né output grezzi: la cartella `raw` del design MVP arriverà con gli scanner;
- valori solo per gli header esaminati; degli altri, il nome;
- mai valori dei cookie;
- nei redirect, query e fragment rimossi;
- testo proveniente dal bersaglio limitato in lunghezza, senza caratteri di controllo e neutralizzato nel Markdown e nel terminale.

## Modifiche al codice esistente

- Catalogo: nuovi controlli, disponibilità reale, indicazione per URL o per origine.
- Modelli: sezioni opzionali `advisories` e `exposures`; effetto `external_disclosure`. Lo schema ambiente resta `1.0`, perché le aggiunte sono opzionali e non c'è ancora una versione pubblicata.
- Planner: motivi `duplicate_origin` e `advisories_disabled`.
- CLI: nuovi comandi e testi; oggi l'aiuto dichiara che non vengono eseguite scansioni.
- Documentazione ed esempi, compreso un ambiente con URL e sorgente.

```yaml
exposures:
  extra_paths:
    - path: /app/telescope
      kind: telescope        # telescope, horizon o swagger
```

## Verifica

Nessun test automatico esce da loopback: il DNS esterno è bloccato e OSV è sostituito da un servizio locale con risposte di prova, mai presentate come risultati reali.

**Consegna 1 completata quando:**

- un servizio locale con configurazione errata produce i problemi attesi per tutti i controlli HTTP; corretto il servizio, `retest` li indica come non più rilevati;
- la stessa prova con timeout, risposta 502, errore, budget esaurito e interruzione non li indica mai come risolti, e un secondo `retest` li ripete;
- un redirect fuori ambito e un nome risolto verso un indirizzo vietato non generano connessioni;
- un `.env` di prova con segreti noti viene segnalato e nessun segreto compare in alcun file salvato o nell'output;
- un'applicazione che risponde 200 a tutto non genera esposizioni false.

**Consegna 2 completata quando:**

- certificati scaduti, per altro nome e non attendibili sono distinti; una versione TLS non verificabile risulta inconclusiva;
- lockfile di prova producono vulnerabilità unite per alias e i pacchetti privati non compaiono in alcuna richiesta a OSV;
- con `provider: none` non parte alcuna richiesta esterna;
- l'indice eliminato viene ricostruito e `history` e `compare` danno gli stessi risultati.

Dopo ciascuna consegna, prova su Naxos locale avviata dall'utente. I server di test vengono dopo, con un ambiente separato per ciascuno. Nessuna scansione di Naxos fa parte dei test automatici.

## Lasciato a chi sviluppa

Nomi dei moduli, libreria HTTP e modello di concorrenza, schema SQLite, formato esatto dell'ID e dell'impronta, testi dei messaggi, firme di riconoscimento dei pannelli, gravità dei singoli header (al massimo media). Restano vincolanti i comportamenti descritti sopra.
