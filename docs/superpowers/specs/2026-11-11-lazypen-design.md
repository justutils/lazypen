# lazypen — Design MVP

Stato: approvato dall'utente il 2026-11-11, inclusa la delimitazione dell'MVP. Questo documento raccoglie la conversazione e precisa le proposte tecniche; non attesta funzionalità già implementate.

## Intento

Comando Linux per trovare vulnerabilità in applicazioni in sviluppo e reti autorizzate. Ridurre selezione manuale di scanner e copia/incolla verso un'IA: rilevare il bersaglio, proporre controlli pertinenti, eseguirli entro limiti dichiarati, conservare evidenze e consentire retest via MCP dopo correzioni.

Il codice sorgente può essere locale mentre l'applicazione gira in locale o su un server remoto. È valido anche avere solo codice o solo un bersaglio raggiungibile.

## Obiettivi e limiti

- Modalità applicazione e rete, rilevamento motivato dello stack e test singoli, per gruppo o per batteria dell'ambiente.
- TUI stile lazygit, CLI utilizzabile senza interazione e MCP locale.
- Report semplici in Markdown e JSON versionato, storico raggruppabile per giorno o test, filtri per ambiente e bersaglio, confronto e retest.
- Configurazioni persistenti degli ambienti e bersagli temporanei promuovibili ad ambiente.
- Autorizzazioni esplicite sugli effetti delle verifiche. Evitare modifiche involontarie e non scambiare errori per verifiche riuscite.

Non promettere copertura completa, assenza assoluta di impatto o riconoscimento certo di stack e OS da remoto. Non includere nell'MVP DoS, persistenza, comandi remoti, cancellazione di dati preesistenti, una web UI dedicata, accesso MCP remoto o auto-correzione integrata. L'IA esterna corregge tramite i propri strumenti.

## Approcci considerati

1. Web UI iniziale: facilita collaborazione e confronti ampi, ma richiede gestione del servizio e degli accessi.
2. TUI con motore condiviso da CLI e MCP: si adatta al comando Linux richiesto e all'uso locale/SSH; una web UI potrà essere aggiunta dopo.

La direzione concordata è la seconda. Per lo sviluppo l'utente ha scelto una specifica complessiva e piani dettagliati per fase, anziché un unico piano esecutivo di tutto l'MVP.

## Architettura proposta

Python con modelli Pydantic, configurazioni YAML, Typer per CLI e Textual per TUI. SQLite per indice/storico e filesystem per artefatti. SDK MCP Python per stdio. Dipendenze e versioni saranno verificate e fissate nell'implementazione.

Motore indipendente dalle interfacce: caricamento ambiente → discovery → catalogo/pianificazione → controllo policy → esecuzione → normalizzazione → persistenza → confronto. Gli adattatori ricevono solo azioni già validate; non espongono opzioni arbitrarie degli scanner. CLI, TUI e MCP richiamano gli stessi servizi.

Queste librerie e la separazione interna sono scelte tecniche proposte dall'assistente, non requisiti immutabili dell'utente. Il codice resta in `/home/swolley/Scaricati/marco/lazypen`; è stato inizializzato un repository Git locale. Nessun push o pubblicazione implicita.

## Ambienti e bersagli

Un ambiente ha identificativo stabile, nome, bersagli tipizzati (URL HTTP/HTTPS, percorso sorgente, host/IP o CIDR), ambito, stack dichiarato, funzionalità, selezione test, permessi, limiti e riferimenti ai segreti. URL e sorgente possono appartenere allo stesso componente. Percorsi relativi risolti rispetto al file ambiente. Registrare commit e stato modificato del sorgente senza assumere corrispondenza col deployment.

Il rilevamento registra valore, fonte, evidenza e confidenza; dati esplicitamente configurati guidano la selezione. Contraddizioni producono suggerimenti, non espansioni automatiche del piano. La lettura sorgenti non esegue codice o installa dipendenze; esclude per default directory generate e dipendenze vendorizzate.

Bersagli inseriti al volo non richiedono configurazione persistente: piano a basso impatto con limiti predefiniti. La promozione ad ambiente conserva il collegamento alle esecuzioni salvate ma nasce con permessi invasivi disattivati.

## Catalogo e pianificazione

Ogni test ha ID stabile, revisione, gruppo, descrizione comprensibile, prerequisiti, tipi di target, effetti, strumenti richiesti e durata indicativa. Gruppi iniziali: discovery, HTTP/configurazione, TLS, rete/servizi e rilevamento sorgenti. Non mostrare un controllo pianificato come implementato se manca l'adattatore.

Ordine di selezione: profilo e inclusioni → compatibilità/prerequisiti → esclusioni esplicite → policy → disponibilità strumento. I motivi rimangono consultabili. Un ID sconosciuto è errore di configurazione; un prerequisito mancante comporta esclusione motivata. Nessun indizio debole basta a dichiarare assente una componente.

Prima del lancio mostrare piano ed effetti; per CLI/MCP non interattivi è possibile avviare direttamente entro policy senza domande. Il motore rivalida il piano al lancio e conserva lo snapshot effettivo. Nessuna autorizzazione è ricavata da un vecchio report.

## Sicurezza degli effetti

Target temporanei e ambienti senza flag usano solo controlli classificati a basso impatto. Non autorizzano creazione/modifica dati o estrazione mirata di dati applicativi; le risposte HTTP ordinarie necessarie ai controlli restano consentite entro budget.

`destructive_enabled: true` in un ambiente censito è necessario ma non sufficiente: servono categorie esplicite per creazione dati di prova, modifica dei soli dati di prova, estrazione limitata, comandi, cancellazione dati preesistenti e interruzione servizi. Categorie non implementate restano indisponibili anche se abilitate. Impatto sconosciuto: esecuzione automatica vietata.

L'MVP applica e verifica il modello dei permessi ma non include ancora verifiche di exploit che scrivano dati o estraggano dati applicativi. Queste sono un incremento successivo, con registro degli oggetti creati e pulizia verificabile. È una proposta di delimitazione dell'MVP: la configurazione da sola non fornisce una capacità di test.

Ambito verificato su host, IP/CIDR, porte e URL/redirect quando applicabile. Risoluzioni DNS e destinazioni effettive devono rispettare l'ambito; i redirect esterni non ampliano i target. Timeout, budget, concorrenza, frequenza e cancellazione valgono anche per gli scanner. Se non è possibile rispettare un limite, l'adattatore rifiuta la configurazione. La matrice esatta di test/opzioni revisionate va definita nella fase scanner.

Nessun MCP per modificare permessi, scrivere ambienti autorizzanti o eseguire shell. Risultati del bersaglio trattati come dati non attendibili, non istruzioni. Nessun traffico verso target reali durante test automatici o installazione.

## Esecuzioni e report

Ogni run ha ID, target, parent/retest opzionale, piano, snapshot configurazione senza segreti, versioni strumenti/regole, orari UTC e stato. Stati previsti: queued, running, completed, failed, cancelled, interrupted. Ogni test separa stato tecnico ed esito: finding, nessun finding, inconclusivo o non applicabile. Uscita positiva di uno scanner non implica assenza di problemi.

Finding con ID, fingerprint stabile per regola/bersaglio/posizione normalizzata, severità, confidenza, spiegazione, evidenze, raccomandazione, eventuali riferimenti CWE/CVE e test di retest. La posizione può essere endpoint, servizio o file/riga. Oscurare segreti e limitare payload prima della scrittura degli artefatti, compresi raw e log. L'MVP non conserva prove integrali non oscurate. Le euristiche di oscuramento non garantiscono riconoscimento di ogni dato sensibile: minimizzare anche la raccolta.

Schema JSON versionato condiviso con MCP, riepilogo Markdown derivato dagli stessi dati; elencare anche test esclusi e falliti. Confronto solo di risultati compatibili per target, test/revisione e ambito; altrimenti indicare non confrontabile. Un finding assente diventa non più rilevato solo se il controllo pertinente è completato e confrontabile, mai per timeout o esclusione.

## Persistenza e uscita

Percorsi XDG Linux configurabili: config in `$XDG_CONFIG_HOME/lazypen` o `~/.config/lazypen`; dati in `$XDG_DATA_HOME/lazypen` o `~/.local/share/lazypen`. Ambiente YAML senza segreti in chiaro; riferimenti risolti da keyring o variabili del processo, mai riportati come valori nei report.

Artefatti immutabili per run: manifest, discovery, results, summary, events, raw ed evidence. SQLite indicizza run/test/finding e riferimenti ai file. Scritture atomiche e recovery per interruzioni tra artefatti e indice. Directory private e file non leggibili da altri utenti per default. Conservazione manuale iniziale, nessuna scadenza automatica.

TUI: staging privato su disco, prompt finale salva tutti/scegli/scarta/annulla. Scarto confermato solo per run non salvati della sessione. Prima di scartare o chiudere, interrompere e attendere i processi attivi; cleanup e residui devono essere comunicati. Dopo crash rilevare run incompleti e offrire recupero o scarto, senza riavvio automatico dei test. Risultati già salvati non cancellati dal prompt.

CLI non interattiva e MCP salvano automaticamente per default; l'MVP non offre staging remoto condiviso tra sessioni MCP. Le viste per giorno convertono UTC al fuso locale. Storico filtrabile per test, giorno, ambiente, bersaglio e problema.

## Interfacce

`lazypen` apre la TUI; sottocomandi previsti per `app`, `network`, `plan`, `history`, `env` e `mcp`. Sintassi esatta e codici di uscita definiti nei piani di fase. TUI con ambienti/target, gruppi e test, esecuzioni, dettaglio evidenze e risultati; layout e scorciatoie da definire nella fase TUI.

MCP stdio: lista ambienti e test, discovery, proposta piano, avvio, stato, annullamento, lettura risultati paginati, retest e confronto. Job lunghi restituiscono ID subito. Risultati ed errori strutturati. La sessione mantiene il runner; arresto del server interrompe i job e li rende recuperabili come interrotti. Niente daemon o coda distribuita nell'MVP. Client IA ancora da scegliere: protocollo testato prima con un client locale di riferimento.

## Consegna incrementale e verifica

1. Fondamenta: pacchetto, modelli, YAML, catalogo e pianificazione senza scansioni.
2. Flusso CLI: sorgenti, HTTP/TLS, artefatti, storico, confronto e retest.
3. Scanner: Nmap, testssl.sh e ZAP con disponibilità rilevata e opzioni limitate.
4. TUI e gestione conservazione.
5. MCP e verifica del ciclo test/correzione/retest.
6. Documentazione installazione, esempi e verifica completa delle due modalità.

Per ciascuna fase un piano separato con interfacce, file, test e criteri d'accettazione. Fixture locali controllate per rilevare un problema, correggerlo e verificarne il nuovo esito. Test mirati su autorizzazioni, confini target, timeout, cancellazione, oscuramento, recovery e confronto. Niente simulazioni presentate come risultati di scanner reali.

L'MVP è completo con CLI/TUI/MCP verificati, modalità rete e applicazione funzionanti, report su file, storico e conservazione funzionanti. Docker presente come comando; daemon non ancora verificato. Adattatori opzionali mancanti non bloccano l'installazione del core e producono motivi espliciti di indisponibilità.

## Decisioni lasciate all'implementazione

Versioni compatibili, nomi dei moduli, schema SQL e migrazioni, librerie HTTP/TLS, dettagli del runner e algoritmo di fingerprint vanno fissati nei rispettivi piani. Autenticazione complessa, analisi statica profonda e test invasivi controllati sono incrementi successivi. L'assenza di credenziali limita la copertura e va dichiarata nei report.

## Revisione di pianificabilità

Revisione indipendente effettuata il 2026-11-11 con la procedura builder-check di Superpowers: nessuna domanda sostanziale rimasta per poter pianificare. Non è una verifica del codice né approvazione del design da parte dell'utente.
