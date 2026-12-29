# Guida Operativa per Security PM — Passo-Passo

Questa guida spiega come usare **What If Triage Copilot** durante una riunione di condivisione tecnica senza dover essere uno specialista di codice.

> Cerchi una risposta lampo per una situazione specifica? Torna all'[Indice Interrogabile & FAQ](./README.md).

---

## 1. Cos'è What If e a cosa serve in riunione

Nei tavoli di triage capita spesso che:
- Il report del pentester assegni un punteggio teorico alto (es. *Critical*), senza tenere conto delle difese già presenti in azienda.
- Il team di Ingegneria o gli Sviluppatori facciano fatica a tradurre un punteggio astratto in una priorità concreta.

**What If** ti accompagna durante la chiamata in **4 passaggi fluidi** per:
1. Contestualizzare la vulnerabilità in base a come è esposta davvero.
2. Fare le domande giuste al team senza imbarazzi o giri di parole.
3. Registrare solo le contromisure reali e pertinenti.
4. Concordare un punteggio difendibile e copiare il **verbale pronto per Jira o Confluence**.

### La Barra in Alto (sempre visibile)
Appena selezioni una vulnerabilità, nella barra superiore vedi in tempo reale una vista **Priority-First** pensata per non confondere la priorità operativa con il punteggio Base di ServiceNow:
- **`Priorità Risultante`** (`P1`–`P6` con **Risk SLA**, es. `P1 - Emergency · 7 gg`, `P3 - Critical · 30 gg`) e stato sintetico del contesto:
  - **`Mitigata dal contesto`** (verde)
  - **`Aggravata dal contesto`** (rosso)
  - **`Allineata al Base CVSS`** (grigio)
- **`Base CVSS (ServiceNow)`**: il punteggio teorico di partenza della vulnerabilità (con eventuale valore di catalogo barrato se hai ricalibrato almeno una metrica in **`1. Profilazione & CVSS`**) e relativa fascia di gravità.
- **`Indice Contestuale (Audit)`** *(pillola discreta sulla destra)*: mostra l'indice numerico interno di reattività al contesto e il relativo **`Δ`**. È un dato di solo supporto/audit e **non va copiato nel campo Base Score di ServiceNow**.

Sulla destra della barra dei Tab trovi anche il pulsante rapido **`Copia Note AVIT`**, sempre disponibile per copiare la giustificazione pulita pronta per ServiceNow.

---

## 2. Walkthrough dei 4 Tab a schermo

### Tab `1. Profilazione & CVSS` — *"Di cosa stiamo parlando e dove si trova?"*

1. **Cerca la vulnerabilità**: usa il campo di ricerca in alto per trovare il titolo nel catalogo (oggi contiene **275 vulnerabilità**, inclusi i casi Cloud come `S3 Bucket`).
   - La **ricerca intelligente** funziona anche se incolli titoli copiati male da Excel/ServiceNow con caratteri strani (ad esempio `â€“`, apostrofi o virgolette tipografiche): il tool li normalizza automaticamente e ti mostra il titolo pulito e leggibile.
   - Puoi cercare anche direttamente per **codice `CWE-xxx`** copiato da un report di pentest o da ServiceNow (es. `CWE-89`, `CWE-79` oppure solo il numero `89`): nel menu a tendina vedrai subito il badge **`CWE-...`** accanto ai risultati.
2. **Leggi il riquadro di sintesi**: sotto la barra di ricerca trovi nome, descrizione ripulita (senza tag HTML o codici sporchi) ed eventuale codice **`CWE`** (se non presente, leggi **`CWE: Non mappato`**).
3. **Declina i parametri operativi (`Declinazione Operativa CVSS Fastweb`)**:
   Per ciascuno degli 8 parametri (`AV`, `AC`, `PR`, `UI`, `S`, `C`, `I`, `A`):
   - Clicca prima la **macro-branca** CVSS 3.1 (es. per `AV`: `Network`, `Adjacent`, `Local` o `Physical`).
   - Poi clicca una delle **42 label ufficiali CVSS Fastweb** usate su ServiceNow (es. `Internet`, `Internet - Fastweb`, `Office`, `DataCenter`, `VPN`, `Subnet`, `Minimal –Guest`, `Social Engineering`, `Special PII`, `Significant/Dirupted`). Ogni label è mappata 1:1 al relativo valore standard CVSS v3.1.
   - **Avvisi di attenzione (`⚠️`) e note informative (`ℹ️`)**:
     - Per alcune label delicate (es. `Internet - Fastweb`, `Office`, `DataCenter`, `Credential of other system`, `Minimal –Guest`), compare subito sotto un riquadro **ambra** di cautela che ti ricorda cosa verificare col team prima di confermarla.
     - Per **`AV` → `Adjacent` → `VPN`**, compare invece una **nota informativa blu** che conferma la **policy Fastweb**: la VPN Corporate è classificata come **`AV:A`** in quanto protetta da MFA obbligatorio e strumenti aziendali gestiti (ricordandoti comunque di verificare eventuali controlli applicativi o di microsegmentazione aggiuntivi).
   - **Cassetto `Esempi operativi di riferimento` (associati 1:1 alla label scelta)**: sotto ogni metrica puoi aprire un cassetto espandibile di **sola consultazione** (non altera mai il calcolo). Gli esempi sono partizionati sulla specifica label Fastweb selezionata:
     - In alto trovi **`Esempi per «...»`** (con il contatore `specifici / totali` sul pulsante).
     - Subito sotto trovi **`Altri esempi della stessa fascia CVSS`**, così puoi comunque confrontare i casi delle altre label della stessa branca.
     - È particolarmente utile nei **triage senza pentester al tavolo** (es. *Responsible Disclosure / Bug Bounty*) per verificare se la label arrivata da ServiceNow rispecchia davvero il caso reale o va ricalibrata.
   - *Esempio pratico Cloud interno*: se stai valutando una risorsa Cloud (come un `S3 Bucket` o un servizio accessibile solo da rete interna/VPC), puoi spostare `AV` da **`Network`** (`Internet`) ad **`Adjacent`** e selezionare la label Fastweb più aderente (es. `VPN` o `Subnet`).
4. In fondo vedi il **`Vettore CVSS Calcolato`** e il pulsante **`Vai alle Domande di Triage →`**.

---

### Tab `2. Domande Triage Ingegneria` — *"Cosa devo chiedere al tavolo?"*

In base alla vulnerabilità scelta, il tool mostra automaticamente le domande della **Categoria** più pertinente (es. *Cross-Site Scripting (XSS)*, *SQL / NoSQL Injection*, *Server-Side Request Forgery (SSRF)*, oppure *Generale*).

Se in **`1. Profilazione & CVSS`** hai selezionato label Fastweb con indicazioni collegate alle domande presenti, in alto compare il box compatto **`Spunti da 1. Profilazione & CVSS`** (solo informativo, non blocca né seleziona nulla al posto tuo) e sulle singole domande o opzioni trovi due badge:
- **Badge azzurro `Verifica consigliata da 1. Profilazione & CVSS`**: ti evidenzia subito i punti chiave da chiedere a Ingegneria sulla base della label scelta.
- **Badge ambra `Mitigazione o aggravante già considerata in 1. Profilazione & CVSS`**: ti avvisa che quel fattore è già espresso nel punteggio Base Fastweb, così eviti di conteggiarlo due volte (puoi comunque registrare la risposta se in riunione emerge una condizione aggiuntiva reale).

Per ogni **`Punto di Confronto`**:
- **`Cosa Chiedere in Riunione`**: leggi o parafrasa questa domanda al team.
- **`Cosa deve ascoltare l'analista`** (riquadro ambra): un suggerimento pratico per capire se la risposta ridimensiona davvero il rischio dichiarato dal pentester.
- **`Risposta / Riscontro Tecnico del Team`**: clicca l'opzione emersa dal tavolo. Ogni risposta mostra un badge colorato:
  - Verde **`Mitigante`**: riduce l'esposizione o l'impatto pratico (può auto-attivare una contromisura in **`3. Contromisure Pertinenti`** o mitigare subito lo score).
  - Grigio **`Neutro`**: situazione intermedia o standard (nessuna variazione numerica).
  - Rosso **`Aggravante`**: conferma una condizione che facilita o peggiora l'attacco (alza subito il punteggio in tempo reale con Delta positivo **`+`**).
- **Self-Registration Pubblica**: nella domanda ***Provisioning degli Account Autenticati*** puoi segnalare se gli account sono liberamente registrabili su Internet; in quel caso il tool li tratta come **assenza di autenticazione** ai fini della Priority Req. 20.
- **Badge e frasi in linguaggio parlante sulle opzioni**: sotto la descrizione di alcune risposte trovi indicazioni chiare senza sigle tecniche criptiche:
  - **Frase parlante dell'effetto** (verde per `Mitigante`, rosso per `Aggravante`, grigio per `Neutro`): spiega subito il verso (*Mitiga* / *Aggrava il contesto*) e su quali voci del Base Score incide quella risposta.
  - Chip verde **`Attiva: ...`**: indica quale contromisura di **`3. Contromisure Pertinenti`** verrà accesa automaticamente scegliendo quella risposta (es. `Attiva: Web Application Firewall (WAF)`). Se un controllo non è compatibile con la vulnerabilità selezionata, compare una breve nota che spiega perché non viene auto-attivato.
- **Correggere o togliere una risposta**: se hai cliccato un'opzione per sbaglio (o il team non conferma quel dettaglio), puoi **ricliccare la stessa risposta** per deselezionarla, oppure cliccare **`Azzera risposta`** su quella singola domanda. Per ripartire da zero in **`2. Domande Triage Ingegneria`** c'è il pulsante **`Azzera tutte le risposte`** in alto a destra. In entrambi i casi rientrano subito aggravanti e contromisure auto-attivate, **senza spegnere** i controlli che avevi attivato manualmente in **`3. Contromisure Pertinenti`**.

Le scelte fatte qui accendono un pallino verde su **`2. Domande Triage Ingegneria`**, aggiornano subito il punteggio in alto e vengono riportate con effetto e motivazione in **`4. Sintesi & Verbale`** e nel **Verbale** finale.

---

### Tab `3. Contromisure Pertinenti` — *"Quali difese sono davvero attive?"*

Qui vedi inizialmente **solo le contromisure pertinenti** alla vulnerabilità selezionata, così non perdi tempo tra controlli irrilevanti.

#### Differenza semplice tra `Preventive` e `Detective`

| Tipo | Colore badge | Cosa fa nella realtà | Effetto sul punteggio CVSS |
|---|---|---|---|
| **`Preventive`** *(15 nel catalogo)* | Verde | Blocca o rende molto più difficile l'attacco **prima** che vada a segno (es. WAF, MFA, IP Allowlist, Cifratura, Segmentazione, CSP, Prepared Statements, Hardening, Anti-DDoS, API Gateway, PAM, Rate Limiting, Firma Digitale/JWT, RASP). | **Abbassa il punteggio in modo prudente e conservativo**, senza mai peggiorarlo né azzerarlo artificialmente. |
| **`Detective`** *(2 nel catalogo)* | Viola | Non impedisce l'attacco, ma **lo scopre e lo segnala in fretta** riducendo i tempi di reazione (**MTTD**): `Centralized Logging & SIEM Integration` ed `Endpoint Detection and Response (EDR/XDR)`. | **Nessuna modifica numerica (`0.0`)** per non falsare la gravità intrinseca del problema. Viene comunque tracciata nel verbale come difesa di monitoraggio. |

#### Come riconoscere l'origine di una contromisura e gli spunti da `1. Profilazione & CVSS`
Quando scorri o attivi una contromisura in **`3. Contromisure Pertinenti`**, in alto puoi vedere il box compatto **`Spunti da 1. Profilazione & CVSS`** (solo informativo, mai bloccante: gli switch restano sempre modificabili a mano). Sulle singole schede compaiono badge colorati che ti aiutano a capire subito origine e contesto:
- **Badge blu/indaco `Attivata da 2. Domande Triage Ingegneria`**: indica un controllo acceso automaticamente perché hai scelto una risposta **`Mitigante`** in **`2. Domande Triage Ingegneria`**. Resti comunque libero di **spegnerlo a mano** con lo switch se in riunione emerge che nella pratica quel controllo non è attivo su quel sistema.
- **Badge ambra `Aggiunta manualmente`**: compare quando attivi un controllo **fuori profilo** (cioè scelto dal catalogo completo dopo aver cliccato **`Mostra tutte (17)`**, ma non suggerito automaticamente per quella vulnerabilità). Sotto il titolo vedrai anche il promemoria *"Controllo fuori profilo — verificare applicabilità reale"*.
- **Badge azzurro `Verifica consigliata da 1. Profilazione & CVSS`**: ti suggerisce che, data la label Fastweb scelta in **`1. Profilazione & CVSS`**, conviene chiedere conferma a Ingegneria se questa difesa è realmente presente.
- **Badge ambra `Mitigazione o aggravante già considerata in 1. Profilazione & CVSS`**: segnala che il fattore coperto da quel controllo è già incluso nella label Fastweb scelta nel punteggio Base, così valuti con trasparenza se attivarlo davvero come protezione aggiuntiva o lasciarlo spento.

#### Quando usare `IP Allowlist (Restrizione Accesso per IP Sorgente)`
Attivala **solo** se il filtro opera a livello di rete (Firewall, Load Balancer, Security Group, IP-set WAF) sull'IP sorgente reale (mai header HTTP falsificabili) e su range ristretti. Se la allowlist copre un'ampia superficie interna (es. NAT egress di tutti i dipendenti), segnalalo nel Tab `4. Sintesi & Verbale` (*Ampia superficie interna* → `P3 - Critical`, 30 gg).

#### Se manca una contromisura tra quelle suggerite: **`Mostra tutte (17)`**
- In alto a destra clicca **`Mostra tutte (17)`** (diventa **`Catalogo completo (17)`**) per vedere tutte le contromisure aziendali disponibili.
- Attiva lo switch della difesa confermata dal team.
- Accanto al controllo comparirà il badge ambra **`Aggiunta manualmente`** con l'avviso *"Controllo fuori profilo — verificare applicabilità reale"*, così resterà trasparente in riunione e nel verbale che è stata scelta oltre al suggerimento automatico.
- Puoi sempre filtrare tra **`Tutte`**, **`Preventive`** e **`Detective`**.

- **Frase parlante dell'effetto sulla scheda**: sotto la descrizione di ciascuna contromisura trovi una frase leggibile (senza sigle tecniche Environmental) che indica subito se il controllo *Mitiga* il contesto e su quali voci incide, oppure se è un controllo `Detective` dedicato al monitoraggio.

> Consiglio operativo: attiva **solo** le contromisure confermate dal team (meglio se con una breve evidenza o conferma di Ingegneria). Se un controllo è "previsto tra 3 mesi", non va acceso come mitigazione già attiva.

---

### Tab `4. Sintesi & Verbale` — *"Qual è la decisione finale da verbalizzare?"*

È la schermata conclusiva da proiettare o leggere prima di chiudere la riunione, organizzata in logica **Priority-First**:

- **Riquadro principale in alto (Priority-First)**:
  - **`Priorità Risultante`** (`P1`–`P6` con **Risk SLA**) in grande evidenza con stato sintetico del contesto (*Mitigata dal contesto*, *Aggravata dal contesto* o *Allineata al Base CVSS*).
  - **`Base CVSS Fastweb (riferimento ServiceNow)`** ben distinto (mostra **`Confermato invariato`** oppure **`Ricalibrato da catalogo ...`** se hai modificato metriche in **`1. Profilazione & CVSS`**).
  - **`Guida Operativa Ingegneria`**: indicazione concreta coerente con la priorità e le mitigazioni attive (incluso il caso **`0.0`**, trattato come finding informativo **`P4 - Informational / None`** senza urgenze fittizie).
  - Anteprima **`Note Giustificative per AVIT (ServiceNow)`** e pulsante primario **`Copia Note AVIT`**: copia un testo semplice pronto da incollare direttamente nel campo Note dell'AVIT su ServiceNow, **senza** punteggi di audit né vettori interni che potrebbero confondere i campi Base Score.
- **Schede centrali in linguaggio parlante**:
  - **`Profilazione CVSS Fastweb (1. Profilazione & CVSS)`**: riepiloga tutte e 8 le label ufficiali Fastweb selezionate (evidenziando in ambra quelle ricalibrate rispetto al catalogo).
  - **`Contromisure di 3. Contromisure Pertinenti`**: elenca ogni controllo attivo con badge `Preventive`/`Detective` (e **`Attivata da 2. Domande Triage Ingegneria`** se acceso dal Tab 2), frase parlante dell'effetto e motivazione.
  - **`Riscontri di 2. Domande Triage Ingegneria`**: riepiloga ogni risposta registrata con domanda, opzione scelta, badge (`Mitigante`/`Neutro`/`Aggravante`), frase parlante dell'effetto e motivazione sintetica.
- **Pannello collassabile `Dettaglio Tecnico & Audit CVSS`** *(chiuso di default)*:
  - Cliccalo quando ti serve consultare i dati tecnici di audit interno: **`Contextualized Score (Audit)`**, i 3 delta scomposti (**`Delta 1. Profilazione & CVSS`**, **`Delta Aggravanti Triage`**, **`Delta Contromisure`**), i vettori tecnici (**`Vettore Base di Catalogo`**, eventuale **`Vettore Base Profilato (1. Profilazione & CVSS)`**, eventuale **`Vettore con Aggravanti (2. Domande Triage Ingegneria)`**, **`Vettore Tecnico Contestualizzato (Audit)`**) e il **`Dettaglio Effetti Tecnici Raw (Audit)`**.
  - All'interno trovi il pulsante secondario **`Copia Verbale Tecnico completo`**.

#### Quando usare `Copia Note AVIT` vs `Copia Verbale Tecnico completo`

| Pulsante | Dove lo trovi | Cosa contiene | Quando usarlo |
|---|---|---|---|
| **`Copia Note AVIT`** *(primario)* | Barra dei Tab e in alto in **`4. Sintesi & Verbale`** | Testo semplice pulito con priorità risultante, guida operativa, **`Base CVSS Fastweb (riferimento ServiceNow)`**, tutte e 8 le label Fastweb, riscontri di **`2. Domande Triage Ingegneria`** e contromisure di **`3. Contromisure Pertinenti`**. **Nessun** punteggio *Contextualized*, delta o sigla tecnica di audit. | Quando devi incollare la giustificazione direttamente nel campo **Note dell'AVIT su ServiceNow** senza rischiare di confondere il Base Score ufficiale. |
| **`Copia Verbale Tecnico completo`** *(secondario)* | Dentro il pannello espandibile **`Dettaglio Tecnico & Audit CVSS`** in **`4. Sintesi & Verbale`** | Verbale completo in Markdown con priorità, profilazione Fastweb, riscontri, contromisure **e** la sezione finale di audit con vettori tecnici, **`Indice Contestuale (Audit)`**, delta scomposti e dettagli raw. | Quando vuoi archiviare l'evidenza tecnica completa su **Jira**, **Confluence** o per revisioni **Audit / 2LoD**. |

#### Come leggere le Priorità a 6 livelli e il Risk SLA (`P1`–`P6`, Req. 20)
La priority è **tecnica** (non include rischio business, ITW o attack chain: restano solo note informative). Si calcola dall'**impatto tecnico effettivo** su C/I/A (dopo aggravanti e contromisure) e da esposizione e autenticazione.

| Priority | Risk SLA | Quando |
|---|---|---|
| **`P1 - Emergency`** | 7 giorni | Impatto critico, asset **Corporate** pubblico, **senza autenticazione**. Impatto critico = almeno 2 pilastri C/I/A `High`, oppure 1 `High` con severità critica, oppure anche un solo `C:H`/`I:H`/`A:H` su asset pubblico senza auth. Una contromisura fa scendere sotto Critico solo se porta C/I/A sotto `High`. |
| **`P2 - Urgent`** | 15 giorni | Come Emergency ma su **Prodotto/Servizio Clienti**; oppure floor per **notifica ACN (Legge n. 90/2024)**. |
| **`P3 - Critical`** | 30 giorni | Impatto critico con un fattore mitigante: non pubblico, *Ampia superficie interna* (VPN/allowlist estesa a molti utenti o NAT egress dipendenti), auth debole (`PR:L`), oppure controlli compensativi L7 (WAF, API Gateway, Reverse Proxy) su vulnerabilità critica (mai `P4 - High`). |
| **`P4 - High`** | 3 mesi (90 gg) | Impatto severo (`High` sotto soglia critica), oppure critico ma non immediatamente sfruttabile: autenticazione forte (`PR:H`), complessità intrinseca alta (`AC:H`), interazione utente richiesta (`UI:R`), asset non esposto, accesso locale/fisico (`AV:L`/`P`), oppure accesso interno ristretto (VPN o IP Allowlist limitata a bastion/subnet dedicate). |
| **`P5 - Medium`** | 6 mesi (180 gg) | Impatto moderato (solo componenti `Low`). |
| **`P6 - Low`** | 12 mesi (365 gg) | Impatto marginale (tutti `None`) oppure software vulnerabile **non exploitabile** (salvo notifica ACN). |

Regole operative chiave in **`4. Sintesi & Verbale`**:
- **Asset ibrido**: in caso di dubbio tra **Corporate** e **Prodotto/Servizio Clienti**, scegli sempre **Corporate** (criterio conservativo).
- **Controlli compensativi L7 e MFA**: WAF, API Gateway e Reverse Proxy su una vulnerabilità critica mitigano al massimo fino a **`P3 - Critical` (30 gg)**, mai `P4 - High`; l'MFA non mitiga endpoint senza autenticazione.
- **Asset dietro VPN o IP Allowlist**: se l'accesso è ristretto a bastion/subnet dedicate → **`P4 - High` (90 gg)**; se copre un'ampia superficie interna (es. NAT egress di tutti i dipendenti) seleziona ***Ampia superficie interna*** → **`P3 - Critical` (30 gg)**.
- **Notifica ACN (Legge n. 90/2024)**: impone il floor **`P2 - Urgent` (15 gg; `P1 - Emergency` vince se applicabile)** e blocca l'esposizione su *Pubblica* con l'avviso *"ACN segnala solo tematiche su asset esposti"*. Un eventuale downgrade sotto `P2 - Urgent` richiede la spunta **Deroga formale ACN approvata** (tracciata nel Verbale).
- **Exploitabile e note informative**: deselezionando *Sfruttabile nel contesto attuale* la Priority diventa **`P6 - Low`** (salvo notifica ACN). **ITW** e **Attack Chain** sono spuntabili solo come contesto nel Verbale e non alterano la Priority tecnica (niente double counting).
- **Override 2LoD**: puoi impostare qualsiasi livello con motivazione obbligatoria (min. 20 caratteri), tracciata sia nel Verbale sia nelle Note AVIT.

In **`4. Sintesi & Verbale`** imposti **Tipo asset**, **Esposizione** (default derivata da `AV`), ***Ampia superficie interna***, **Exploitabile**, **Notifica ACN**, eventuali note **ITW / Attack Chain** e, per la 2LoD, l'**Override** con motivazione obbligatoria. Il Verbale e le Note AVIT riportano Priority Proposta, Finale 2LoD, Risk SLA e fattori applicati.

---

## 3. Due esempi pratici end-to-end

### Esempio A — Caso Web: *Reflected Cross-Site Scripting (XSS)*
**Scenario in riunione**: il report del pentester segnala un XSS e lo descrive come rischio di *Account Takeover*.

1. **Tab `1. Profilazione & CVSS`**: cerca `Reflected Cross-Site Scripting` (o incolla il titolo copiato da ServiceNow) e verifica che `AV` sia coerente con l'esposizione reale dell'app (es. `Network` se pubblica).
2. **Tab `2. Domande Triage Ingegneria`**: il tool carica automaticamente la categoria **`Cross-Site Scripting (XSS)`**.
   - Chiedi al team: *i cookie di sessione hanno il flag `HttpOnly` e `Secure`?*
   - Se confermano **`HttpOnly e Secure Attivi`**, selezionalo (`Mitigante`): il furto di sessione via script è bloccato.
   - Chiedi anche se l'endpoint è pubblico o riservato a operatori interni e se passa in `GET` o `POST`.
3. **Tab `3. Contromisure Pertinenti`**:
   - Attiva solo ciò che è confermato in produzione, ad esempio **`Web Application Firewall (WAF)`** (`Preventive`) o **`Content Security Policy (CSP)`** (`Preventive`).
   - Se presente, attiva **`Centralized Logging & SIEM Integration`** (`Detective`): vedrai che resterà tracciata nel verbale senza modificare lo score numerico.
4. **Tab `4. Sintesi & Verbale`**: verifica la **`Priorità Risultante`** e clicca **`Copia Note AVIT`** per ServiceNow (oppure apri **`Dettaglio Tecnico & Audit CVSS`** e usa **`Copia Verbale Tecnico completo`** per Jira/Confluence).

---

### Esempio B — Caso Cloud: *Publicly Accessible S3 Bucket*
**Scenario in riunione**: emerge un bucket S3 con configurazione troppo aperta, ma il team precisa che contiene solo asset interni di un ambiente cloud isolato e cifrato.

1. **Tab `1. Profilazione & CVSS`**: cerca `S3 Bucket` nella barra di ricerca e seleziona la voce pertinente dal catalogo Cloud.
   - Se il team conferma che la risorsa è raggiungibile **solo dalla rete interna/VPC** (e non da Internet pubblico), vai nella scheda **`AV` (Vettore d'Attacco)**, clicca **`Adjacent`** e scegli la sotto-opzione descrittiva adeguata.
2. **Tab `2. Domande Triage Ingegneria`**: consulta i punti di confronto proposti per chiarire il perimetro e la sensibilità dei dati realmente contenuti.
3. **Tab `3. Contromisure Pertinenti`**:
   - Verifica se sono attive **`Cifratura at Rest`** (`Preventive`) e **`Network Segmentation & Microsegmentation`** (`Preventive`).
   - Se serve indicare una difesa aggiuntiva confermata ma non suggerita automaticamente, usa **`Mostra tutte (17)`** e attivala (comparirà il badge **`Aggiunta manualmente`**).
4. **Tab `4. Sintesi & Verbale`**: verifica la **`Priorità Risultante`** accanto al **`Base CVSS Fastweb (riferimento ServiceNow)`** e usa **`Copia Note AVIT`** per ServiceNow (o **`Copia Verbale Tecnico completo`** dal pannello **`Dettaglio Tecnico & Audit CVSS`** per condividere l'evidenza completa su Jira/Confluence).

---

## 4. Glossario Non Tecnico

| Termine | Significato semplice |
|---|---|
| **CVSS Base** | Punteggio teorico standard (da `0.0` a `10.0`) della vulnerabilità presa da sola, senza considerare le difese della tua azienda. |
| **CVSS Ambientale (`Contextualized`)** | Punteggio adattato al contesto reale, tenendo conto delle difese **`Preventive`** confermate al tavolo. |
| **CWE** | Un codice identificativo internazionale (es. `CWE-79` per XSS) che raggruppa lo stesso tipo di debolezza software. Se il catalogo non ha un codice standard associato, il tool mostra **`CWE: Non mappato`**. |
| **Preventive** | Difesa che **blocca o ostacola l'attacco prima che avvenga** (es. WAF, MFA, Cifratura, CSP). Può ridurre il punteggio CVSS ambientale. |
| **Detective** | Difesa che **osserva, registra e allerta** (es. SIEM, EDR). Non blocca l'attacco ma aiuta a scoprirlo prima; non modifica il punteggio CVSS. |
| **MTTD** *(Mean Time To Detect)* | Tempo medio che intercorre tra l'inizio di un attacco e il momento in cui il team di sicurezza (SOC) se ne accorge. I controlli `Detective` lo riducono. |
| **Scope (`S`)** | Indica se un attacco resta confinato nel componente colpito (**`Unchanged`**) oppure può "saltare" e compromettere altri sistemi/componenti (**`Changed`**). |
| **Vector / Vettore CVSS** | La stringa compatta (es. `CVSS:3.1/AV:N/...`) che riassume tutte le scelte sui parametri tecnici e serve per la tracciabilità con altri tool o report. |

---

## 5. Evoluzioni future in roadmap *(non ancora attive)*

Nel backlog del progetto sono previste alcune evoluzioni che verranno documentate in questa guida man mano che saranno rilasciate e validate sul campo:
- **Selettore dello scenario operativo** (segnalazione esterna vs Penetration Test strutturato).
- **Import multi-issue da Excel ServiceNow** e schede di contesto *System Mapping* / *Data Mapping*.
- Espansione delle famiglie di domande nel Tab 2.
