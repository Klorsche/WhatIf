# Documentazione Funzionale & d'Uso — What If Triage Copilot

> **Benvenuto nella guida operativa di What If Triage Copilot**, pensata per **Security PM e figure di controllo (2LoD)** che conducono i tavoli di condivisione tecnica con **Pentester, Ingegneria di Sistema e Sviluppatori**.
> Non serve conoscere codice o formule matematiche: qui trovi risposte rapide e passi concreti per usare lo strumento durante le riunioni reali.

---

## Dove vuoi andare?

| Documento | A cosa ti serve |
|---|---|
| **[Guida Operativa per Security PM](./GUIDA_SECURITY_PM.md)** | Spiegazione passo-passo dei 4 Tab, come leggere punteggi e colori, differenza tra contromisure *Preventive* e *Detective*, **2 esempi pratici completi** (Web e Cloud) e glossario semplice. |
| **[Registro Funzionale delle Novità](./CHANGELOG_FUNZIONALE.md)** | Elenco chiaro di tutto ciò che è stato già costruito e validato nel tool (Baseline, Fondamenta, `IDEA-07`, `IDEA-08`, `IDEA-10`, `IDEA-13` + `CTRL-IP-ALLOWLIST`, `IDEA-15`, `IDEA-16` e `IDEA-18`), con indicazioni su come provarlo subito. |

---

## Checklist Pre-Call in 60 Secondi (per il Security PM)

Prima di avviare la riunione di condivisione con Pentester, Ingegneria o Sviluppatori:
1. **Apri il finding nel Tab 1** cercando il titolo dal report o incollandolo direttamente da ServiceNow.
2. **Verifica subito il perimetro reale (`AV`)**: la risorsa è davvero esposta su Internet (`Network`), oppure è raggiungibile solo da VPN/rete interna/cloud privato (`Adjacent`)?
3. **Scorri le domande del Tab 2** prima della call per avere già pronte le 2–3 domande chiave da porre al team (e capire quali dettagli ascoltare nella risposta).
4. **Ricordati di copiare le note a fine call**: clicca **`Copia Note AVIT`** per aggiornare subito l'AVIT su ServiceNow (oppure apri **`Dettaglio Tecnico & Audit CVSS`** in **`4. Sintesi & Verbale`** e usa **`Copia Verbale Tecnico completo`** per Jira/Confluence) prima di ricaricare o chiudere la pagina.

---

## Indice Rapido: *"Ho questa situazione → Dove clicco / Cosa faccio"*

| Situazione reale durante la riunione | Dove andare | Cosa fare subito |
|---|---|---|
| **Ho un titolo copiato da Excel / ServiceNow con caratteri strani** (es. `â€“`, apostrofi curvi o virgolette strane) | **Tab `1. Profilazione & CVSS`** | Incolla il titolo direttamente nella barra di ricerca: il tool riconosce automaticamente anche i titoli "sporchi" di ServiceNow e ti mostra la voce pulita corrispondente. |
| **Ho solo il codice CWE dal report (es. `CWE-89`) e non il titolo esatto** | **Tab `1. Profilazione & CVSS`** | Digita `CWE-89`, `CWE-79` oppure solo il numero `89` nella barra di ricerca: vedrai subito le vulnerabilità associate con il badge **`CWE-...`** accanto al titolo nel menu a tendina. |
| **Devo valutare una vulnerabilità Cloud** (es. un bucket `S3 Bucket` o storage cloud) | **Tab `1. Profilazione & CVSS`** | Cerca `S3 Bucket` (o il nome della configurazione Cloud). Se il cloud è **interno / non esposto su Internet**, nella scheda **`AV` (Vettore d'Attacco)** passa dalla branca **`Network`** alla branca **`Adjacent`** e scegli la sotto-opzione più aderente alla realtà. |
| **Ho modificato il contesto in `1. Profilazione & CVSS` (es. da Internet a rete interna) e voglio dimostrare in Jira/Audit il perché della variazione** | **Tab `4. Sintesi & Verbale`** | Espandi il pannello **`Dettaglio Tecnico & Audit CVSS`** (chiuso di default): trovi il **`Vettore Base di Catalogo`**, il **`Vettore Base Profilato (1. Profilazione & CVSS)`**, i delta scomposti e i chip delle metriche cambiate con la label Fastweb scelta. Cliccando **`Copia Verbale Tecnico completo`** ottieni il riepilogo Markdown completo per Jira, Confluence o audit interno. |
| **Il pentester dice *Critical* (es. Account Takeover), ma il team dice che ci sono `HttpOnly`, WAF o rete interna — oppure emerge un'aggravante** | **Tab `2. Domande Triage Ingegneria`** e **`3. Contromisure Pertinenti`** | Nel **Tab 2** usa le domande guidate (*"Cosa Chiedere in Riunione"*) e registra la risposta come **`Mitigante`**, **`Neutro`** o **`Aggravante`**: **il punteggio in alto si aggiorna subito in tempo reale** (un *Mitigante* può auto-attivare la contromisura collegata nel Tab 3 con badge **`Attivata da Tab 2`**; un'*Aggravante* può alzare lo score con Delta **`+`** rosso). Poi verifica nel **Tab 3** solo le difese realmente confermate. |
| **Ho selezionato per sbaglio una risposta nel Tab 2 (o nessuno al tavolo ha confermato quel punto)** | **Tab `2. Domande Triage Ingegneria`** | **Riclicca la stessa risposta** per deselezionarla, oppure premi **`Azzera risposta`** su quella domanda (o **`Azzera tutte le risposte`** in alto a destra nel Tab 2). Tutti gli effetti (aggravanti e contromisure auto-attivate) rientrano immediatamente, **senza toccare** eventuali controlli che avevi acceso a mano nel Tab 3. |
| **Ho una vulnerabilità con punteggio `0.0`** (finding informativo / best practice) | **Tab `4. Sintesi & Verbale`** | Il tool non la tratta come un errore: assegna la priorità **`P4 - Informational / None`** e mostra nella **`Guida Operativa Ingegneria`** un'indicazione onesta (*nessuna remediation urgente richiesta; valutare miglioramenti di hardening a backlog*). |
| **Voglio attivare una contromisura che NON compare tra quelle suggerite (o annotare una domanda fuori contesto)** | **Tab `2. Domande Triage Ingegneria`** / **Tab `3. Contromisure Pertinenti`** | Clicca **`Mostra anche domande fuori contesto (N)`** in Tab 2 o **`Mostra anche non pertinenti (N)`** in Tab 3: puoi annotarle liberamente per il Verbale con badge neutro **`Fuori contesto · 0.0 impatto`** / **`Presente sull'asset · Non mitigante (0.0)`**, con impatto garantito **`0.0`** su score/Priority e **zero falsi alert di incoerenza**. |
| **Voglio capire perché un controllo SIEM o EDR non abbassa il punteggio numerico** | **Tab `3. Contromisure Pertinenti`** | È un comportamento voluto: i controlli **`Detective`** (SIEM, EDR) migliorano la rapidità di scoperta dell'attacco (**MTTD**), ma non impediscono lo sfruttamento iniziale. Per questo non abbassano artificialmente il punteggio CVSS, pur comparendo nel verbale finale. |
| **Non c'è il pentester al tavolo (es. Responsible Disclosure / Bug Bounty) e devo capire se la label letta su ServiceNow è corretta** | **Tab `1. Profilazione & CVSS`** | Sotto ogni metrica scegli la label ufficiale CVSS Fastweb e apri il cassetto **`Esempi operativi di riferimento`** (sola consultazione): trovi in alto gli esempi specifici 1:1 per la label selezionata e sotto ***"Altri esempi della stessa fascia CVSS"***. Presta attenzione agli avvisi ambra `⚠️` e alla nota informativa blu per **`VPN`**. |
| **Devo classificare un asset dietro VPN Corporate Fastweb** | **Tab `1. Profilazione & CVSS`** | Nella scheda **`AV`** seleziona **`Adjacent` → `VPN`**: compare la **nota informativa blu** che conferma la policy Fastweb (`AV:A` per la VPN Corporate protetta da MFA obbligatorio e strumenti aziendali gestiti). Verifica comunque eventuali controlli applicativi o di microsegmentazione aggiuntivi in **`2. Domande Triage Ingegneria`** e **`3. Contromisure Pertinenti`**. |
| **Vedo badge azzurri o ambra in `2. Domande Triage Ingegneria` e `3. Contromisure Pertinenti`** | **Tab `2. Domande Triage Ingegneria`** e **`3. Contromisure Pertinenti`** | Sono **spunti informativi non bloccanti** collegati alle label scelte in **`1. Profilazione & CVSS`**: **azzurro** = verifica consigliata con Ingegneria; **ambra** = mitigazione o aggravante già considerata in **`1. Profilazione & CVSS`** (così non la conti due volte). |
| **Devo chiudere la riunione e aggiornare le note dell'AVIT su ServiceNow (oppure archiviare il verbale tecnico su Jira / Confluence)** | **Barra in alto** o **Tab `4. Sintesi & Verbale`** | Per **ServiceNow (AVIT)** clicca il pulsante verde **`Copia Note AVIT`** (testo pulito senza punteggio di audit né sigle tecniche). Per **Jira / Confluence / Audit** apri **`Dettaglio Tecnico & Audit CVSS`** in **`4. Sintesi & Verbale`** e clicca **`Copia Verbale Tecnico completo`**. |

---

## FAQ Veloci (Domande Frequenti)

**1. Se attivo più contromisure, il punteggio può scendere a zero per sbaglio?**
No. Il motore di calcolo applica solo riduzioni **conservative** previste dallo standard CVSS e solo per controlli **`Preventive`** realmente confermati. Se un controllo non riduce il rischio di quel caso specifico, il punteggio non peggiora mai e non viene azzerato artificialmente.

**2. Un controllo di sicurezza può far *salire* il punteggio?**
Mai. È una regola fissa del tool: una contromisura difensiva può mantenere invariato o ridurre il punteggio, **mai aumentarlo** rispetto al punteggio base selezionato nel Tab 1.

**3. Le risposte che seleziono nel Tab 2 modificano già il numero in alto?**
**Sì, in tempo reale!**
- Se selezioni un **`Mitigante`** nel Tab 2, il tool può **attivare automaticamente la contromisura collegata nel Tab 3** (badge **`Attivata da Tab 2`**) oppure applicare una mitigazione diretta prudente, abbassando subito il punteggio.
- Se selezioni un'**`Aggravante`** nel Tab 2 (es. *LocalStorage senza HttpOnly*, *DBA/Root*, *IMDSv1*, *Nessun MFA*), il tool aggiorna subito il punteggio **verso l'alto** mostrando un Delta positivo in rosso (**`+`**).
- Se hai cliccato una risposta per sbaglio (o nessuno al tavolo ha confermato quel punto), puoi **ricliccare la stessa risposta** per deselezionarla oppure usare **`Azzera risposta`** / **`Azzera tutte le risposte`**: tutti gli effetti (aggravanti e contromisure auto-attivate) rientrano immediatamente, **senza toccare** eventuali controlli che avevi acceso a mano nel Tab 3.

**4. Posso passare da un Tab all'altro liberamente durante la chiamata?**
Sì. I 4 Tab non bloccano la navigazione: puoi tornare in qualsiasi momento al Tab 1 per cambiare l'esposizione di rete o al Tab 3 per accendere/spegnere una contromisura e vedere subito l'effetto nella barra in alto.

**5. Se chiudo o ricarico la pagina del browser perdo il lavoro fatto?**
Sì, nella versione attuale lo strumento non salva ancora uno storico delle valutazioni: prima di ricaricare la pagina, passare a una nuova vulnerabilità o chiudere la scheda, clicca sempre **`Copia Note AVIT`** (per ServiceNow) o **`Copia Verbale Tecnico completo`** (per Jira, Confluence o audit interno) e incolla il risultato nei tuoi appunti di lavoro.

**6. Cosa devo copiare nelle note dell'AVIT su ServiceNow?**
Usa il pulsante verde **`Copia Note AVIT`** (disponibile sia nella barra in alto sia in **`4. Sintesi & Verbale`**). Copia un testo semplice pronto all'incolla con **`Priorità Risultante`**, guida operativa, **`Base CVSS Fastweb (riferimento ServiceNow)`**, tutte e 8 le label Fastweb, i riscontri di **`2. Domande Triage Ingegneria`** e le contromisure di **`3. Contromisure Pertinenti`**, **escludendo** il punteggio *Contextualized* e le sigle tecniche che potrebbero confondere i campi Base Score di ServiceNow.

**7. Dove sono finiti il punteggio contestualizzato e i vettori tecnici?**
Per non confondere la priorità operativa con il Base Score ufficiale di ServiceNow, ora sono in secondo piano come dati di audit interno: trovi la pillola discreta **`Indice Contestuale (Audit)`** nella barra in alto e il pannello collassabile **`Dettaglio Tecnico & Audit CVSS`** (chiuso di default) in fondo a **`4. Sintesi & Verbale`**, insieme al pulsante **`Copia Verbale Tecnico completo`**.

**8. Come classificare un asset dietro VPN Corporate Fastweb?**
In **`1. Profilazione & CVSS`**, nella scheda **`AV`**, seleziona **`Adjacent` → `VPN`**. Compare una **nota informativa blu** che conferma la policy aziendale Fastweb: la VPN Corporate è classificata come **`AV:A`** in quanto protetta da MFA obbligatorio e strumenti aziendali gestiti. Verifica comunque in **`2. Domande Triage Ingegneria`** e **`3. Contromisure Pertinenti`** eventuali controlli applicativi o di microsegmentazione aggiuntivi.

**9. Cosa sono le label CVSS Fastweb e a cosa serve il cassetto `Esempi operativi di riferimento`?**
In **`1. Profilazione & CVSS`** trovi le **42 label ufficiali CVSS Fastweb** usate su ServiceNow (es. `Internet`, `Office`, `DataCenter`, `VPN`, `Subnet`, `Minimal –Guest`, `Social Engineering`, `Special PII`, `Significant/Dirupted`), ciascuna mappata 1:1 al relativo punteggio standard CVSS v3.1. Sotto ogni metrica puoi aprire il cassetto espandibile **`Esempi operativi di riferimento`**: è di **sola lettura** (non altera mai il calcolo), mostra in evidenza gli **esempi associati 1:1 alla specifica label scelta** (e gli altri subito sotto in ***"Altri esempi della stessa fascia CVSS"***) e serve soprattutto nei **triage senza pentester al tavolo** (es. *Responsible Disclosure / Bug Bounty*) per capire se la label arrivata da ServiceNow descrive davvero il caso reale o va ricalibrata.

**10. Cosa significano i badge azzurro e ambra che compaiono in `2. Domande Triage Ingegneria` e `3. Contromisure Pertinenti`?**
Sono **avvisi guida generati dalle label scelte in `1. Profilazione & CVSS`**, sempre informativi e mai bloccanti (non attivano né spengono controlli di nascosto):
- **Badge azzurro (`Verifica consigliata da 1. Profilazione & CVSS`)**: evidenzia subito quali domande o difese conviene approfondire con Ingegneria.
- **Badge ambra (`Mitigazione o aggravante già considerata in 1. Profilazione & CVSS`)**: segnala che un fattore è già espresso nel punteggio Base Fastweb per evitare di conteggiarlo due volte. Se al tavolo emerge una protezione aggiuntiva reale, resti comunque libero di registrarla.

**11. Come funziona la nuova Priority a 6 livelli (Req. 20) e perché non vedo più la scala `P1`–`P4`?**
La scala a 6 livelli (`P1 - Emergency` 7 gg, `P2 - Urgent` 15 gg, `P3 - Critical` 30 gg, `P4 - High` 3 mesi, `P5 - Medium` 6 mesi, `P6 - Low` 12 mesi) è attiva sia nella **barra superiore fissa** (con SLA) sia in **`4. Sintesi & Verbale`**, nelle **Note AVIT** e nel **Verbale completo**. Misura il **rischio tecnico effettivo** (impatto su C/I/A, esposizione, autenticazione): i controlli compensativi L7 (WAF, API Gateway, Reverse Proxy) portano una vulnerabilità critica al massimo a **`P3 - Critical` (30 gg)**, l'MFA non mitiga endpoint senza autenticazione e la nota **Attack Chain** resta solo informativa senza alterare la Priority. In caso di dubbio tra asset **Corporate** e **Prodotto/Servizio Clienti**, scegli sempre **Corporate**.

**12. Cosa succede se attivo la spunta Notifica ACN (Legge n. 90/2024)?**
La notifica ACN impone un floor minimo **`P2 - Urgent` (15 gg)** (`P1 - Emergency` vince se applicabile) e blocca l'esposizione su *Pubblica* con l'avviso *"ACN segnala solo tematiche su asset esposti"*. Anche deselezionando *Sfruttabile nel contesto attuale* il floor resta attivo; un eventuale downgrade sotto `P2 - Urgent` richiede di spuntare **Deroga formale ACN approvata** (sempre tracciata nel Verbale).

**13. Quando posso attivare la nuova contromisura `IP Allowlist (Restrizione Accesso per IP Sorgente)`?**
Attivala nel Tab **`3. Contromisure Pertinenti`** (catalogo aggiornato a **17** controlli via **`Mostra tutte (17)`**) **solo** se il filtro opera a livello di rete (Firewall, Load Balancer, Security Group, IP-set WAF) sull'IP sorgente reale (mai header HTTP falsificabili) e su range ristretti. Se l'allowlist o la VPN coprono un'ampia superficie interna (es. NAT egress di tutti i dipendenti), seleziona ***Ampia superficie interna*** in **`4. Sintesi & Verbale`** (`P3 - Critical`, 30 gg).

**14. Cosa sono le funzionalità future di cui sento parlare (Selettore scenario, Import Excel ServiceNow)?**
Sono evoluzioni pianificate nella roadmap del progetto, **non ancora attive** nell'interfaccia attuale. Questa documentazione descrive esclusivamente ciò che puoi usare già oggi.
