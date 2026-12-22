# Piano di sviluppo

Stato aggiornato: design approvato, fase 1 implementata (dettagli e limiti in
[phase-1-delivery.md](phase-1-delivery.md)) e consegna 1 della fase 2 implementata
e verificata con test locali su loopback: `run`, `show` e `retest` con i quattro
controlli HTTP, report su file e confronto fra esecuzioni. La prova su Naxos locale
va avviata dall'utente con un proprio file ambiente. La consegna 2 della fase 2 e
le fasi successive non sono ancora implementate.

## Metodo

Procedere per incrementi utilizzabili e verificabili, mantenendo il motore indipendente da CLI, TUI e MCP. Ogni incremento aggiorna documentazione e stato, include istruzioni riproducibili e viene verificato con fixture locali. Non usare bersagli esterni reali come test di sviluppo.

La specifica di prodotto è `mvp.md`. Questo documento definisce ordine, risultati attesi e criteri di accettazione. Scelte tecniche rilevanti o modifiche di requisito devono essere documentate, distinguendo decisioni consolidate e proposte. Non serve approvazione per ogni dettaglio implementativo ordinario.

## Fase 1 — Fondamenta e pianificazione

- Pacchetto Python installabile come `lazypen`, ambiente di sviluppo riproducibile e controlli automatici.
- Modelli versionati per ambiente, bersaglio, test, piano, esecuzione e finding.
- YAML validato e un esempio documentato per URL, sorgente e rete.
- Catalogo con prerequisiti, effetti, gruppi e disponibilità degli strumenti.
- Pianificazione senza esecuzione, con spiegazione dei controlli inclusi/esclusi.
- Policy centralizzata: target temporanei a basso impatto, flag e permessi granulari per ambienti censiti, ambito e limiti.

Completata quando: un ambiente valido genera un piano leggibile e JSON; configurazioni invalide e combinazioni di permessi vietate vengono rifiutate; selezione di singoli test e gruppi funziona. I test verificano che nessuna interfaccia possa ampliare le autorizzazioni.

## Fase 2 — Primo flusso completo dalla CLI

- Rilevamento statico iniziale da manifest del sorgente, senza eseguirlo, e rilevamento HTTP limitato.
- Primi controlli HTTP e TLS con timeout, budget di richieste, annullamento e gestione redirect nell'ambito.
- Manifest, risultati JSON, riepilogo Markdown, evidenze oscurate e indice SQLite.
- Storico per giorno/test/bersaglio, riesecuzione e confronto.

Divisa in due consegne ([spec](superpowers/specs/2026-12-18-phase-2-cli-flow-design.md)):

- **Consegna 1 — implementata.** Motore, controlli `http.headers`, `http.cookies`, `http.cors` e `http.exposures`, file dell'esecuzione, report Markdown e terminale, `run`, `show`, `retest`. Prova su Naxos locale da avviare a cura dell'utente.
- **Consegna 2 — da fare.** TLS di base, dipendenze, rilevamento dello stack, indice SQLite, `history` e `compare`.

Completata quando: su un servizio locale controllato il tool rileva una configurazione errata, scrive risultati persistenti, poi dopo la correzione produce una nuova esecuzione confrontabile. Timeout, errore e verifica saltata non risultano come controlli superati. Le fixture verificano anche l'assenza di credenziali nei file esportati.

## Fase 3 — Scanner e modalità rete

- Adattatore Nmap con selezione revisionata di opzioni e controlli, output strutturato e disponibilità esplicita.
- Adattatore testssl.sh e integrazione ZAP iniziale con piano limitato; scansioni attive generiche non abilitate automaticamente.
- Versioni strumenti/regole e normalizzazione dei risultati; scanner assenti segnalati senza simulare esiti.
- Processi con limiti, annullamento e pulizia. Non dichiarare supporto di una categoria di impatto senza applicarlo anche nell'adattatore.

Completata quando: ogni adattatore disponibile supera una prova su servizi locali di laboratorio, il confronto conserva l'identità dei problemi e opzioni non autorizzate non raggiungono lo scanner. Parsing verificato anche con output parziali e processi falliti.

## Fase 4 — Interfaccia terminale

- Navigazione ambienti, catalogo, piano, esecuzioni e risultati.
- Lancio singolo/per gruppo/batteria dell'ambiente e interruzione.
- Staging, salvataggio totale/selettivo, scarto con conferma, annullamento uscita e recupero dopo crash.
- Promozione bersaglio temporaneo ad ambiente con permessi invasivi disattivati.

Completata quando: un flusso interamente da tastiera consente pianificazione, esecuzione, consultazione e scelta di conservazione. Scartare la sessione non cancella risultati precedentemente salvati; job attivi non scrivono in directory già eliminate.

## Fase 5 — MCP e ciclo di verifica

- Server stdio con elenco ambienti/test, discovery, proposta piano, avvio job, stato/annullamento, risultati paginati, retest e confronto.
- Stesso motore e stesse policy, senza modifica permessi o shell arbitraria.
- Job lunghi restituiscono subito un identificativo; errori strutturati e conservazione non interattiva.
- Esempio di configurazione per il client IA effettivamente scelto.

Completata quando: un client MCP legge un risultato, richiede il retest dopo una modifica alla fixture e confronta gli esiti senza copia e incolla. Le prove includono richieste fuori ambito e tentativi di eseguire test non consentiti.

## Fase 6 — Consegna MVP

- Guida installazione Linux, guida rapida, riferimento ambienti/test e guida MCP.
- Esempi riproducibili URL, sorgente, URL+sorgente e rete di laboratorio.
- Procedura di aggiornamento schema e gestione errori delle dipendenze opzionali.
- Verifica finale del flusso CLI, TUI e MCP, con limiti noti pubblicati.

L'MVP è concluso solo quando entrambe le modalità funzionano, i report sono su file, lo storico è consultabile, la conservazione funziona e un retest via MCP è stato verificato.

## Dopo l'MVP

Analisi del codice e dipendenze più approfondita, autenticazione complessa, ulteriori scanner e verifiche controllate che creano dati di prova. Queste ultime richiedono oggetti identificabili, registro degli effetti, pulizia verificabile e policy dedicate. Interfaccia web e accesso MCP remoto restano evoluzioni successive.

## Decisioni ancora aperte

- Client IA per la verifica MCP; stdio resta il trasporto iniziale.
- Primo progetto reale per validare stack e modalità di autenticazione: lo sviluppo iniziale usa fixture locali senza credenziali.
- Matrice esatta dei test iniziali, da pubblicare insieme al catalogo della fase 1.
- Versioni delle dipendenze e degli scanner, da verificare e fissare durante l'implementazione.

La disponibilità del comando Docker è stata rilevata; accesso al daemon e funzionamento dei container non sono ancora verificati.
