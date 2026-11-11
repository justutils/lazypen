# Specifica MVP

## Ingressi e rilevamento

Due modalità: applicazione e rete. Un'applicazione può avere un URL locale/remoto, una cartella sorgente locale o entrambi. La cartella non autorizza l'esecuzione di codice, script o installazioni. Registrare il commit locale quando disponibile senza presumere che coincida con il deployment.

Rilevare linguaggi, framework, servizi e sistema operativo quando possibile. Ogni deduzione conserva evidenze e confidenza; gli elementi sconosciuti restano tali.

## Ambienti e piani

Consentire test al volo senza ambiente. Un bersaglio temporaneo usa sempre il profilo a basso impatto. Dopo l'esecuzione può diventare un ambiente censito, inizialmente senza permessi invasivi.

Ogni ambiente dichiara bersagli e ambito, componenti, funzionalità, profilo, gruppi inclusi e singoli test esclusi. Il rilevamento può suggerire aggiornamenti senza ampliare automaticamente il piano. Selezione di test singoli, gruppi o intera batteria applicabile.

## Policy di impatto

Un ambiente censito può abilitare `destructive_enabled`, ma solo le categorie autorizzate esplicitamente diventano disponibili. Flag generale e permesso specifico sono entrambi necessari. Il nome del flag non implica autorizzazione indiscriminata.

Categorie: creazione dati di prova, modifica dei soli dati di prova, estrazione limitata, esecuzione comandi, cancellazione dati preesistenti, interruzione servizi. Le ultime tre sono disabilitate nel profilo iniziale. Il primo MVP non implementa test che interrompano servizi o eseguano comandi remoti.

Catalogo di controlli revisionati con prerequisiti ed effetti dichiarati; nessuna shell arbitraria esposta via MCP. Impatto sconosciuto: niente esecuzione automatica. Applicare ambito anche a redirect e destinazioni derivate, limiti di richieste, concorrenza, durata ed estrazione. Basso impatto non significa rischio nullo.

MCP applica le medesime policy e non espone operazioni per ampliare permessi. I dati raccolti sono contenuti non attendibili, mai istruzioni. Credenziali e token vanno oscurati prima di scrivere report destinati all'IA.

Registrare effetti e pulizia dei dati di prova, compresi eventuali residui.

## Esecuzioni e risultati

Esecuzioni immutabili con ID, piano effettivo, policy senza segreti, versioni scanner/regole, timestamp UTC e riferimenti alle evidenze. Separare stato di esecuzione ed esito: errore, timeout o controllo saltato non equivalgono ad assenza di vulnerabilità.

Report Markdown comprensibile e JSON con schema versionato. Finding con ID, fingerprint, severità, confidenza, spiegazione, evidenze, suggerimento e test da ripetere. Distinguere problemi confermati, sospetti e verifiche non effettuate.

Storico raggruppabile per giorno (fuso locale), test, ambiente e bersaglio. Confronto esecuzioni e riesecuzione selettiva. Una precedente falla diventa non più rilevata solo se il controllo pertinente termina con evidenza sufficiente.

## Persistenza

Configurazione sotto XDG_CONFIG_HOME/lazypen, dati sotto XDG_DATA_HOME/lazypen, con percorsi predefiniti Linux e override configurabile. SQLite per indice e storico, directory per esecuzione per manifest, discovery, risultati, riepilogo, eventi, output originali e prove.

Nella TUI scrivere su disco in staging privato durante la sessione. All'uscita: salva tutti, scegli cosa salvare, scarta con conferma, annulla uscita. Non eliminare risultati già salvati. Recupero staging al riavvio dopo crash. Politica alternativa di salvataggio automatico.

CLI non interattiva e MCP: politica esplicita, default salvataggio automatico, senza prompt bloccanti. I job attivi devono essere gestiti esplicitamente prima di uscire o scartare risultati.

## Ordine di implementazione

Fasi e criteri di completamento sono definiti in [development-plan.md](development-plan.md): fondamenta e pianificazione, primo flusso CLI, scanner e rete, TUI, MCP e consegna MVP.

Non dichiarare un'integrazione supportata prima di averla verificata. Nessuna scansione viene avviata durante l'installazione.
