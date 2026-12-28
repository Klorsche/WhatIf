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
Appena selezioni una vulnerabilità, nella barra superiore vedi in tempo reale **4 indicatori**:
- **`Base CVSS`** *(diventa **`Catalogo → 1. Profilazione & CVSS`** se modifichi almeno una metrica in **`1. Profilazione & CVSS`**)*: il punteggio teorico di partenza della vulnerabilità, e l'eventuale punteggio ricalcolato dopo la profilazione operativa.
- **`Contextualized`**: il punteggio finale dopo la profilazione in **`1. Profilazione & CVSS`**, eventuali aggravanti/mitigazioni emerse in **`2. Domande Triage Ingegneria`** e contromisure attive in **`3. Contromisure Pertinenti`**.
  - Rosso (`9.0 – 10.0`): Critical
  - Arancione (`7.0 – 8.9`): High
  - Giallo (`4.0 – 6.9`): Medium
  - Verde (`0.0 – 3.9`): Low / Informational
- **`Delta`**: la variazione complessiva rispetto al punteggio di catalogo, con il segno corretto (**`-`** verde se il rischio scende, **`+`** rosso se sale, **`0.0`** grigio se invariato).
- **`Priorità`**: la fascia di intervento attuale da **`P1`** a **`P4`**.

Sulla destra della barra dei Tab trovi anche il pulsante rapido **`Copia Verbale`**, sempre disponibile.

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
   - **Avvisi di attenzione (`⚠️`)**: per alcune label particolari (es. `DataCenter`, `VPN`, `Office`, `Credential of other system`, `Minimal –Guest`), compare subito sotto un breve riquadro ambra che ti ricorda cosa verificare col team prima di confermarla.
   - **Cassetto `Esempi operativi di riferimento`**: sotto ogni metrica puoi aprire un cassetto espandibile di **sola consultazione** (non altera mai il calcolo). È pensato soprattutto per i **triage senza pentester al tavolo** (es. *Responsible Disclosure / Bug Bounty*), per verificare rapidamente se la valorizzazione arrivata da ServiceNow rispecchia davvero il caso reale o va ricalibrata.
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
- **Chip informativi sulle opzioni**: sotto la descrizione di alcune risposte trovi dei piccoli chip che anticipano subito l'effetto pratico:
  - Chip verde **`Attiva: ...`**: indica quale contromisura di **`3. Contromisure Pertinenti`** verrà accesa automaticamente scegliendo quella risposta (es. `Attiva: CM-02`). Se un controllo non è compatibile con la vulnerabilità selezionata, compare una breve nota che spiega perché non viene auto-attivato.
  - Chip colorati sulle metriche (verde per `Mitigante`, rosso per `Aggravante`): anticipano in modo sintetico il parametro CVSS interessato dalla scelta.
- **Correggere o togliere una risposta**: se hai cliccato un'opzione per sbaglio (o il team non conferma quel dettaglio), puoi **ricliccare la stessa risposta** per deselezionarla, oppure cliccare **`Azzera risposta`** su quella singola domanda. Per ripartire da zero in **`2. Domande Triage Ingegneria`** c'è il pulsante **`Azzera tutte le risposte`** in alto a destra. In entrambi i casi rientrano subito aggravanti e contromisure auto-attivate, **senza spegnere** i controlli che avevi attivato manualmente in **`3. Contromisure Pertinenti`**.

Le scelte fatte qui accendono un pallino verde su **`2. Domande Triage Ingegneria`**, aggiornano subito il punteggio in alto e vengono riportate con effetto e motivazione in **`4. Sintesi & Verbale`** e nel **Verbale** finale.

---

### Tab `3. Contromisure Pertinenti` — *"Quali difese sono davvero attive?"*

Qui vedi inizialmente **solo le contromisure pertinenti** alla vulnerabilità selezionata, così non perdi tempo tra controlli irrilevanti.

#### Differenza semplice tra `Preventive` e `Detective`

| Tipo | Colore badge | Cosa fa nella realtà | Effetto sul punteggio CVSS |
|---|---|---|---|
| **`Preventive`** *(14 nel catalogo)* | Verde | Blocca o rende molto più difficile l'attacco **prima** che vada a segno (es. WAF, MFA, Cifratura, Segmentazione, CSP, Prepared Statements, Hardening, Anti-DDoS, API Gateway, PAM, Rate Limiting, Firma Digitale/JWT, RASP). | **Abbassa il punteggio in modo prudente e conservativo**, senza mai peggiorarlo né azzerarlo artificialmente. |
| **`Detective`** *(2 nel catalogo)* | Viola | Non impedisce l'attacco, ma **lo scopre e lo segnala in fretta** riducendo i tempi di reazione (**MTTD**): `Centralized Logging & SIEM Integration` ed `Endpoint Detection and Response (EDR/XDR)`. | **Nessuna modifica numerica (`0.0`)** per non falsare la gravità intrinseca del problema. Viene comunque tracciata nel verbale come difesa di monitoraggio. |

#### Come riconoscere l'origine di una contromisura e gli spunti da `1. Profilazione & CVSS`
Quando scorri o attivi una contromisura in **`3. Contromisure Pertinenti`**, in alto puoi vedere il box compatto **`Spunti da 1. Profilazione & CVSS`** (solo informativo, mai bloccante: gli switch restano sempre modificabili a mano). Sulle singole schede compaiono badge colorati che ti aiutano a capire subito origine e contesto:
- **Badge blu/indaco `Attivata da 2. Domande Triage Ingegneria`**: indica un controllo acceso automaticamente perché hai scelto una risposta **`Mitigante`** in **`2. Domande Triage Ingegneria`**. Resti comunque libero di **spegnerlo a mano** con lo switch se in riunione emerge che nella pratica quel controllo non è attivo su quel sistema.
- **Badge ambra `Aggiunta manualmente`**: compare quando attivi un controllo **fuori profilo** (cioè scelto dal catalogo completo dopo aver cliccato **`Mostra tutte (16)`**, ma non suggerito automaticamente per quella vulnerabilità). Sotto il titolo vedrai anche il promemoria *"Controllo fuori profilo — verificare applicabilità reale"*.
- **Badge azzurro `Verifica consigliata da 1. Profilazione & CVSS`**: ti suggerisce che, data la label Fastweb scelta in **`1. Profilazione & CVSS`**, conviene chiedere conferma a Ingegneria se questa difesa è realmente presente.
- **Badge ambra `Mitigazione o aggravante già considerata in 1. Profilazione & CVSS`**: segnala che il fattore coperto da quel controllo è già incluso nella label Fastweb scelta nel punteggio Base, così valuti con trasparenza se attivarlo davvero come protezione aggiuntiva o lasciarlo spento.

#### Se manca una contromisura tra quelle suggerite: **`Mostra tutte (16)`**
- In alto a destra clicca **`Mostra tutte (16)`** (diventa **`Catalogo completo (16)`**) per vedere tutte le contromisure aziendali disponibili.
- Attiva lo switch della difesa confermata dal team.
- Accanto al controllo comparirà il badge ambra **`Aggiunta manualmente`** con l'avviso *"Controllo fuori profilo — verificare applicabilità reale"*, così resterà trasparente in riunione e nel verbale che è stata scelta oltre al suggerimento automatico.
- Puoi sempre filtrare tra **`Tutte`**, **`Preventive`** e **`Detective`**.

> Consiglio operativo: attiva **solo** le contromisure confermate dal team (meglio se con una breve evidenza o conferma di Ingegneria). Se un controllo è "previsto tra 3 mesi", non va acceso come mitigazione già attiva.

---

### Tab `4. Sintesi & Verbale` — *"Qual è la decisione finale da verbalizzare?"*

È la schermata conclusiva da proiettare o leggere prima di chiudere la riunione:
- **Cerchio del `Contextualized Severity Score`**: punteggio finale e fascia (`Critical`, `High`, `Medium`, `Low`, `None`).
- **3 riquadri di confronto**:
  - **`Base CVSS (Catalogo)`** *(oppure **`Base CVSS (Catalogo → 1. Profilazione & CVSS)`** con **`Delta 1. Profilazione & CVSS`** se hai modificato metriche in **`1. Profilazione & CVSS`**; altrimenti vedi *"Confermato in 1. Profilazione & CVSS"*).*
  - **`Delta Contromisure`** *(diventa **`Delta Complessivo`** se hai modificato **`1. Profilazione & CVSS`** oppure hai selezionato un'aggravante in **`2. Domande Triage Ingegneria`**, con la scomposizione chiara tra **`1. Profilazione & CVSS`**, **`Aggravanti 2. Domande Triage Ingegneria`** e **`Mitigazioni`**).* Il segno mostra **`-`** se il rischio scende, **`+`** se sale, **`0.0`** se invariato.
  - **`Priorità Concordata`** (`P1`–`P4`).
- **`Guida Operativa Ingegneria`**: indicazione concreta coerente con il punteggio e le mitigazioni attive (incluso il caso **`0.0`**, trattato come finding informativo **`P4 - Informational / None`** senza urgenze fittizie).
- **`Tracciabilità Tecnica dei Vettori CVSS`**:
  - Mostra sempre il **`Vettore Base di Catalogo`**: se non hai toccato le metriche in **`1. Profilazione & CVSS`**, compare il badge verde **`Confermato invariato in 1. Profilazione & CVSS`**.
  - Se in **`1. Profilazione & CVSS`** hai modificato almeno una metrica (es. `AV` da `Network` ad `Adjacent`), compare il riquadro ambra **`Vettore Base Profilato (1. Profilazione & CVSS)`** con il punteggio ricalcolato, il **`Delta 1. Profilazione & CVSS`** e i **chip riassuntivi** delle metriche cambiate insieme alla label Fastweb scelta (es. `AV: N → A — VPN`).
  - Se in **`2. Domande Triage Ingegneria`** hai selezionato almeno una risposta **`Aggravante`** che peggiora il contesto, compare il riquadro rosso **`Vettore con Aggravanti (2. Domande Triage Ingegneria)`** con il punteggio aggiornato verso l'alto e il badge **`Delta 2. Domande Triage Ingegneria: +...`**.
  - Sotto trovi il riepilogo **`Profilazione CVSS Fastweb (1. Profilazione & CVSS)`** con tutte e 8 le label ufficiali selezionate.
  - Mostra il **`Vettore Ambientale Modificato`** e l'elenco **`Effetti delle Contromisure Attive`** (dove i controlli accesi da **`2. Domande Triage Ingegneria`** mostrano anche il badge **`Attivata da 2. Domande Triage Ingegneria`**).
- **`Riscontri Tecnici della Condivisione`**: riepiloga ogni risposta registrata in **`2. Domande Triage Ingegneria`** con domanda, opzione scelta, badge (`Mitigante`/`Neutro`/`Aggravante`), effetto sul punteggio e motivazione sintetica.
- Pulsante **`Copia Verbale per Ingegneria`**: copia il riassunto completo in formato Markdown ordinato, pronto da incollare in **Jira**, **Confluence** o per evidenza **Audit**. Oltre al confronto **Catalogo → 1. Profilazione & CVSS → Aggravanti (2. Domande Triage Ingegneria) → Ambientale** e al **`Delta Complessivo vs Catalogo`** scomposto (`1. Profilazione & CVSS`, `Aggravanti 2. Domande Triage Ingegneria`, `Mitigazioni`), il verbale usa ovunque i veri titoli dei Tab, include la sezione **`Profilazione Operativa CVSS Fastweb (1. Profilazione & CVSS)`** con tutte e 8 le metriche e la relativa label ufficiale Fastweb scelta (anche quando la lettera CVSS è rimasta invariata), e riporta i dettagli completi di ogni riscontro del tavolo insieme al tag `(Attivata da 2. Domande Triage Ingegneria)` sulle contromisure auto-attivate.

#### Come leggere le Priorità attuali (`P1`–`P4`)
- **`P1 - Critical Priority`** (score `9.0 – 10.0`): intervento immediato / hotfix o contenimento perimetrale prioritario.
- **`P2 - High Priority`** (score `7.0 – 8.9`): remediation strutturale nel ciclo di sprint corrente.
- **`P3 - Medium Priority`** (score `4.0 – 6.9`): gestione / remediation ordinaria a backlog.
- **`P4`** (score `0.0 – 3.9`):
  - **`P4 - Low / Mitigated`** o **`P4 - Low Priority`**: rischio basso o ben contenuto dalle difese attive.
  - **`P4 - Fully Contained`**: rischio portato a zero dalle contromisure attive.
  - **`P4 - Informational / None`** (se il Base CVSS è già `0.0`): nessuna remediation urgente; valutare hardening a backlog.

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
4. **Tab `4. Sintesi & Verbale`**: controlla il `Contextualized` score ridotto, la `Priorità Concordata` e clicca **`Copia Verbale per Ingegneria`** per incollare la decisione nel ticket Jira.

---

### Esempio B — Caso Cloud: *Publicly Accessible S3 Bucket*
**Scenario in riunione**: emerge un bucket S3 con configurazione troppo aperta, ma il team precisa che contiene solo asset interni di un ambiente cloud isolato e cifrato.

1. **Tab `1. Profilazione & CVSS`**: cerca `S3 Bucket` nella barra di ricerca e seleziona la voce pertinente dal catalogo Cloud.
   - Se il team conferma che la risorsa è raggiungibile **solo dalla rete interna/VPC** (e non da Internet pubblico), vai nella scheda **`AV` (Vettore d'Attacco)**, clicca **`Adjacent`** e scegli la sotto-opzione descrittiva adeguata.
2. **Tab `2. Domande Triage Ingegneria`**: consulta i punti di confronto proposti per chiarire il perimetro e la sensibilità dei dati realmente contenuti.
3. **Tab `3. Contromisure Pertinenti`**:
   - Verifica se sono attive **`Cifratura at Rest`** (`Preventive`) e **`Network Segmentation & Microsegmentation`** (`Preventive`).
   - Se serve indicare una difesa aggiuntiva confermata ma non suggerita automaticamente, usa **`Mostra tutte (16)`** e attivala (comparirà il badge **`Aggiunta manualmente`**).
4. **Tab `4. Sintesi & Verbale`**: confronta `Base CVSS` vs `Contextualized`, verifica la guida operativa e clicca **`Copia Verbale per Ingegneria`** per condividere il razionale con Cloud Engineering e sicurezza.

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
- Nuova **Priority a 6 livelli e Risk SLA Matrix** (allineata a *Req. 20* e notifiche ACN L. 90/2024).
- **Selettore dello scenario operativo** (segnalazione esterna vs Penetration Test strutturato).
- **Import multi-issue da Excel ServiceNow** e schede di contesto *System Mapping* / *Data Mapping*.
- Espansione delle famiglie di domande nel Tab 2.
