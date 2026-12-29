# What If Triage Copilot — Repository delle Idee & Roadmap

> **Documento vivente di Product Backlog** — Raccoglie, razionalizza e prioritizza tutte le idee di evoluzione del tool prima di trasformarle in codice.
> Affianca la test list vivente [`docs/QA_TEST_LIST.md`](./QA_TEST_LIST.md).

---

## Regole di Lavoro (Ordine, Verifica sul Campo & Rollback Sicuro)

1. **Nessuna idea va persa**: ogni spunto viene registrato qui con un ID stabile (`IDEA-XX`), stato, dipendenze e domande aperte.
2. **Un micro-blocco alla volta**: si promuove in sviluppo **una sola idea** (o un micro-blocco atomico) alla volta, sempre seguendo il ciclo:
   `Analista Funzionale Cybersecurity` → `Sviluppatore` → `QA (aggiornamento QA_TEST_LIST.md + test Docker)` → **`Verifica sul Campo`**.
3. **Isolamento & Rollback in 1 comando**:
   - Ogni idea sviluppata viene chiusa con un **commit atomico dedicato** (o su branch `evo/idea-XX-...` prima del merge).
   - Se durante la verifica sul campo la funzionalità non convince, rallenta la riunione o produce valutazioni sbagliate, si esegue `git revert <commit>` (o si scarta il branch) tornando esattamente allo stato stabile precedente senza impattare le altre feature.
4. **Ciclo di vita degli stati**:
   - `Inbox` — Idea raccolta, ancora da razionalizzare.
   - `Analisi` — In corso di definizione funzionale (domande aperte / schema dati / formula).
   - `Pronta` — Requisiti chiari e dipendenze soddisfatte, pronta per lo sviluppo.
   - `In Corso` — In implementazione / validazione QA.
   - `In Verifica sul Campo` — Rilasciata e testata in QA; in prova su casi reali di triage/pentest.
   - `Validata` — Confermata sul campo e consolidata.
   - `Scartata / Rollback` — Rimossa o accantonata (con motivazione storica).

---

## Mappa Sintetica delle Idee (Prioritizzate & Razionalizzate)

### Blocco A — Evoluzione del Modello di Rischio Multi-Sorgente (5 Fonti & Req. 20)

| ID | Titolo | Priorità | Dipende da | Stato | Sforzo stimato |
|---|---|---|---|---|---|
| `IDEA-15` | **Tab 2 Attivo ↔ Tab 3**: auto-attivazione contromisure da Mitiganti, Aggravanti real-time su score/delta & Reset risposte | `P1` | `IDEA-08` | `Validata` | Medio |
| `IDEA-16` | **CVSS Fastweb (Label Custom Aziendali)**: mappatura 1:1 su CVSS 3.1, allineamento ServiceNow & link a mitiganti/aggravanti | `P1` | `IDEA-15` | `Validata` | Medio |
| `IDEA-18` | **UI Priority-First, Linguaggio Parlante PM & Note AVIT**: rimozione sigle Environmental in primo piano, associazione 1:1 Esempi→Label Fastweb, allineamento VPN Corporate (`AV:A`) | `P1` | `IDEA-16` | `Validata` | Basso-Medio |
| `IDEA-17` | **Revisione Tassonomia CVSS verso Rischio Tecnico**: disaccoppiamento dal rischio business (es. Confidenzialità) | `P2` | `IDEA-16` | `Inbox` | Basso-Medio |
| `IDEA-13` | **Modello di Priority a 6 Livelli & Risk SLA Matrix (Req. 20 — 2LoD & Legge 90/2024 ACN)** | `P1` | — | `Analisi` | Medio |
| `IDEA-14` | **Selettore Scenario Operativo** (Segnalazione Esterna/Destrutturata vs Penetration Test Strutturato) | `P1` | `IDEA-13` | `Analisi` | Basso-Medio |
| `IDEA-01` | **Nuovi Output di Rischio**: Impatto Tecnico, Indice di Probabilità e Priority Raffinata (su 6 livelli) | `P1` | `IDEA-13` | `Analisi` | Medio |
| `IDEA-02` | **Schede di Contesto Asset**: System Mapping (Security Posture) & Data Mapping (Master/Privacy) | `P1` | `IDEA-01` | `Inbox` | Medio |
| `IDEA-03` | **Import Multi-Issue da ServiceNow (Excel/CSV)** & Gestione Assessment su DB | `P1` | `IDEA-02` | `Inbox` | Medio-Alto |
| `IDEA-04` | **Modalità Pentest — Condivisione Risultati Live per Ruolo** (Pentester / Ingegneria / Dev opzionali) | `P2` | `IDEA-01`, `IDEA-14` | `Inbox` | Basso-Medio |
| `IDEA-05` | **Modalità Pentest — Parser Minuta di Kick-off** (opzionale, solo se disponibile nel Pentest) | `P2` | `IDEA-02`, `IDEA-14` | `Inbox` | Medio |
| `IDEA-06` | **Attack Chain Analyzer** (correlazione multi-issue sullo stesso asset — Fattore V di Req. 20) | `P3` | `IDEA-03`, `IDEA-13` | `Inbox` | Alto |

### Blocco B — Miglioramenti Rapidi & Debito Tecnico (Quick Wins dal Pregresso)

| ID | Titolo | Priorità | Dipende da | Stato | Sforzo stimato |
|---|---|---|---|---|---|
| `IDEA-07` | **Bonifica Catalogo Vulnerabilità**: recupero record Cloud e vettori senza prefisso `CVSS:3.0/` + Round-Trip ServiceNow | `P1` | — | `Validata` | Basso |
| `IDEA-08` | **Tracciabilità Completa nel Verbale**: vettore catalogo originario + sotto-label CVSS scelte in Tab 1 | `P2` | — | `Validata` | Basso |
| `IDEA-09` | **Espansione Famiglie Domande Triage (Tab 2)**: CSRF/Cookie, IDOR/Access Control, RCE, TLS/Crypto, Secrets | `P2` | — | `Inbox` | Basso-Medio |
| `IDEA-10` | **Ricerca CWE-xxx in Tab 1 & Debounce/Consolidamento Chiamate `/api/calculate/`** | `P2` | — | `Validata` | Basso |
| `IDEA-11` | **Refactor Modulare di `App.vue`** (componenti separati per Tab prima di aggiungere nuove schermate) | `P2` | — | `Pronta` | Medio |
| `IDEA-12` | **Hardening Pre-Produzione `settings.py`** (`DEBUG`, `SECRET_KEY`, `ALLOWED_HOSTS`, `CORS` da env var) | `P3` | — | `Pronta` | Basso |

---

## Schede di Dettaglio delle Idee

### `IDEA-15` — Tab 2 Attivo ↔ Tab 3: Auto-Attivazione Contromisure, Aggravanti Real-Time & Reset Risposte
- **Origine**: Feedback sul campo del Product Owner (25/12/2026) durante il test live di `IDEA-08`.
- **Obiettivo**: Rendere le risposte del **Tab 2 (`Domande Triage Ingegneria`)** pienamente operative e bidirezionali sul calcolo del rischio in tempo reale:
  1. **Reset / Deselezione singola risposta (Tab 2)**: cliccando nuovamente sull'opzione già selezionata (toggle) o su un pulsante *"Azzera risposta"*, l'utente può rimuovere una risposta selezionata per errore (ripristinando immediatamente lo stato precedente di contromisure e punteggio).
  2. **Auto-attivazione / auto-disattivazione contromisure (Mitiganti Tab 2 → Tab 3)**: ogni opzione `Mitigante` in `backend/data/technical_triage_questions.json` può dichiarare in modo data-driven le contromisure collegate (es. `linked_countermeasures: ["CTRL-MFA"]`). Quando selezionata, abilita automaticamente la contromisura in Tab 3 (con chiara tracciabilità `"Attivata da Tab 2"`); quando deselezionata o sostituita, la disattiva automaticamente **senza** interferire con contromisure accese manualmente in Tab 3.
  3. **Impatto real-time delle Aggravanti (Tab 2 → Score & Delta)**: le opzioni `Aggravante` possono dichiarare in modo data-driven modificatori aggravanti (validati da `01-cyber-functional-analyst` e stress-testati da `08-security-architect`) che aggiornano in tempo reale il punteggio contestualizzato e il Delta (con segno `+` e colore rosso quando aggravano il rischio), preservando la regola aurea che le *contromisure difensive* non peggiorino mai lo score.
- **Criterio di verifica sul campo**:
  - Su `No Method to Change Password`, selezionare in Tab 2 *"MFA Obbligatorio su tutti gli utenti"* → `CTRL-MFA` si accende automaticamente in Tab 3 e lo score scende subito `5.3 → 3.7` (Delta `-1.6`); deselezionando la risposta in Tab 2, `CTRL-MFA` si spegne e lo score torna a `5.3` (`Delta 0.0`).
  - Selezionando un'opzione `Aggravante` in Tab 2 (es. *Sessione in LocalStorage senza HttpOnly* o *IMDSv1 Abilitato*), lo score contestualizzato e il Delta si aggiornano immediatamente verso l'alto riflettendo il rischio reale.

---

### `IDEA-16` — CVSS Fastweb (Tassonomia Custom Aziendale mappata su CVSS 3.1 & ServiceNow)
- **Origine**: Richiesta Product Owner (25/12/2026) — allineare la declinazione operativa del CVSS alle **label di contesto customizzate Fastweb** realmente usate su ServiceNow da pentester e analisti (CVSS Base v3.1 arricchito con label "quasi-environmental").
- **Tassonomia Ufficiale CVSS Fastweb (ServiceNow → CVSS v3.1 Base)**:
  - **Attack Vector (`AV`)**: `Internet` (`N`), `Internet - Fastweb` (`N`), `Office` (`N`), `DataCenter` (`A`), `VPN` (`A`), `Subnet` (`A`), `Local` (`L`), `Physical` (`P`)
  - **Attack Complexity (`AC`)**: `Minimal` (`L`), `Very Low` (`L`), `Low` (`L`), `High` (`H`), `Very High` (`H`)
  - **Privileges Required (`PR`)**: `None` (`N`), `Minimal –Guest` (`L`), `Standard User` (`L`), `Elevated` (`H`), `System` (`H`)
  - **User Interaction (`UI`)**: `None` (`N`), `Social Engineering` (`R`), `Active` (`R`)
  - **Scope (`S`)**: `Unchanged` (`U`), `Credential of other system` (`U`), `Application to Infrastructure` (`C`), `Other` (`C`)
  - **Vuln Confidentiality (`C`)**: `None` (`N`), `Public` (`N`), `Internal` (`L`), `Confidential/ Personal/Standard PII` (`H`), `Special PII` (`H`), `Critical/Highly Sensitive` (`H`)
  - **Vuln Integrity (`I`)**: `None` (`N`), `Minor/Cosmetic` (`L`), `Operational/Configuration` (`H`), `Data Corruption` (`H`), `Manipulation` (`H`), `Systemic/Critical` (`H`)
  - **Vuln Availability (`A`)**: `None` (`N`), `Minimal/Transient` (`L`), `Minor/Degraded` (`L`), `Significant/Dirupted` (`H`), `Critical/Catastrophic` (`H`)
- **Obiettivo**:
  1. Sostituire in modo 100% data-driven (`backend/data/cvss_submetrics.json`) le sotto-label generiche attuali con i **parametri customizzati Fastweb** per ciascuno degli 8 elementi del vettore CVSS 3.1 (`AV, AC, PR, UI, S, C, I, A`), mantenendo la mappatura rigorosa 1:1 verso i valori standard FIRST CVSS v3.1.
  2. Garantire l'allineamento diretto e lossless con le label/valori esportati da **ServiceNow** (inclusi eventuali alias/typo reali come `Minimal –Guest` o `Significant/Dirupted`, sfruttando il principio di Round-Trip di `IDEA-07` in vista dell'import Excel `IDEA-03`).
  3. **Collegamento ai fattori mitiganti/aggravanti**: dove tecnicamente pertinente, associare le label di contesto Fastweb ai fattori mitiganti/aggravanti e/o alle contromisure del tool (riutilizzando il motore data-driven introdotto da `IDEA-15` senza double-counting).
- **Decisioni confermate dal Product Owner (28/12/2026)**:
  1. `AV`: confermata la label esatta ServiceNow **`Internet - Fastweb`** → `Network` (`N`).
  2. **Tassonomia primaria + Esempi operativi conservati**: il **CVSS Fastweb** diventa la tassonomia primaria selezionabile in Tab 1 (allineata 1:1 a ServiceNow/Excel con alias esatti inclusi `Minimal –Guest` e `Significant/Dirupted`); le **vecchie sotto-label descrittive** (38 esempi concreti ereditati) restano consultabili a video come **esempi operativi di riferimento** (utilissimi soprattutto nel triage senza pentester al tavolo, es. Responsible Disclosure / Bug Bounty, per verificare se ricalibrare la valorizzazione sul tool e su ServiceNow).
  3. **Opzione A (Suggerimenti senza automatismi nascosti)**: le label Fastweb in `1. Profilazione & CVSS` generano **spunti di verifica e badge** nei tab successivi usando sempre i **veri titoli dei Tab** (`1. Profilazione & CVSS`, `2. Domande Triage Ingegneria`, `3. Contromisure Pertinenti`) e la dicitura pulita **`Mitigazione o aggravante già considerata in 1. Profilazione & CVSS`** (mai "doppi sconti").
- **Criterio di verifica sul campo**: Inserire/profilare 3 vulnerabilità reali da ServiceNow usando le label Fastweb e verificare che vettore CVSS 3.1, mitiganti/aggravanti collegati e Verbale coincidano esattamente con il linguaggio usato su ServiceNow.

---

### `IDEA-18` — UI Priority-First, Linguaggio Parlante PM & Note AVIT (Rimozione Sigle Environmental in Primo Piano)
- **Origine**: Feedback sul campo del Product Owner (28/12/2026) durante la verifica live di `IDEA-16`.
- **Obiettivo**:
  1. **Gerarchia Priority-First & Note pronte per AVIT ServiceNow**: mettere in primo piano la **Priorità risultante** e le **giustificazioni parlanti** (pronte per essere copiate nelle note dell'**AVIT** di riferimento su ServiceNow), evitando che un PM non tecnico provi a ricopiare il numero/vettore *Contextualized* su ServiceNow (che invece usa il Base Score).
  2. **Dettaglio Audit in secondo piano**: mantenere il calcolo matematico CVSS v3.1 sotto il cofano e lasciare **CVSS Contextualized, delta e vettore tecnico** in un'area secondaria/discreta (per audit e per mostrare la reattività del tool ai mitiganti/aggravanti).
  3. **Effetto parlante sul contesto (senza sigle Environmental criptiche)**: **non** nascondere l'effetto dei mitiganti/aggravanti, ma sostituire le sigle tecniche `MAV`, `MAC`, `MPR`, `MC`, `MI`, `MA`, `MS`, `CR` e *"Vettore Ambientale"* con **label parlanti** che mostrino chiaramente **verso (mitiga / aggrava il contesto)** e **su quali voci del Base Score si riflette indirettamente** quel fattore (es. *"Mitiga il contesto → incide su: Attack Complexity (AC)"*, *"Aggrava il contesto → incide su: Scope (S) e Confidentiality (C)"*, *"Aggrava il contesto → incide su: Confidentiality (C) e criticità dei dati"*).
  4. **Associazione 1:1 degli Esempi Operativi alle singole label Fastweb**: collegare ciascuno dei 39 esempi storici direttamente alla label Fastweb più pertinente (invece che raggruppati solo per valore CVSS), così al click su una label Fastweb l'analista vede subito gli esempi concreti di quella specifica voce.
  5. **Allineamento policy VPN Corporate (`AV:A`)**: rimuovere/aggiornare la `domain_note` di `VPN` riflettendo la decisione aziendale Fastweb secondo cui la **VPN Corporate** è classificata `AV:A` in quanto protetta da MFA e tool aziendali.

---

### `IDEA-17` — Revisione Tassonomia CVSS verso Rischio Tecnico (Disaccoppiamento dal Rischio Business)
- **Origine**: Indicazione Product Owner (28/12/2026) durante la definizione di `IDEA-16`.
- **Obiettivo**: Evolvere la tassonomia CVSS Fastweb (a partire in particolare dalla metrica **Confidenzialità**, che oggi usa classi di dato/business come *Public*, *Internal*, *Standard PII*, *Special PII*, *Critical/Highly Sensitive*) verso un modello più **puramente tecnico** e disaccoppiato dalla valutazione di business (lasciando la componente business/privacy al **Data Mapping** di `IDEA-02` e alla matrice di Priority 2LoD di `IDEA-13`).
- **Impatto architetturale**: Essendo `cvss_submetrics.json` 100% data-driven, la futura revisione potrà essere introdotta senza toccare la logica del motore, mantenendo gli alias storici ServiceNow per la retrocompatibilità degli import.

---

### `IDEA-13` — Modello di Priority a 6 Livelli & Risk SLA Matrix (Req. 20 — 2LoD)
- **Origine**: Requisito di processo aziendale **`Req. 20 — Prioritization Criteria and Risk SLA Matrix`** (validazione Second Line of Defence — 2LoD).
- **Obiettivo**: Sostituire l'attuale scala generica a 4 fasce (`P1`–`P4`) con la **matrice ufficiale a 6 livelli e relativi Risk SLA**, guidata dai 6 fattori obbligatori di Req. 20 e dal supporto esplicito al **2LoD Professional Judgment** (conferma o override motivato dall'analista).

#### I 6 Fattori di Valutazione Obbligatori (`Req. 20`)
| # | Fattore | Mappatura nel Tool |
|---|---|---|
| **I** | **Exposure level** | Perimetro asset: Corporate pubblico, Prodotto/Servizio clienti pubblico, Rete interna/ampia superficie interna, Non esposto (`AV`/`MAV` + `System Mapping`). |
| **II** | **Required authentication** | Nessuna autenticazione vs autenticazione debole (single-factor, self-registration, account facilmente ottenibili) vs autenticazione forte/MFA/privilegi elevati (`PR`/`MPR` + `CTRL-MFA`). |
| **III** | **Potential impact on CIA triad** | Impatto su Confidenzialità, Integrità e Disponibilità (`C/I/A`, `MC/MI/MA`, `Scope` + `Data Mapping`). |
| **IV** | **External knowledge & Threat Intel** | Sfruttamento attivo *in the wild* (feed Threat Intelligence / KEV), PoC pubblici, e **Caso Speciale Notifica ACN (Legge n. 90/2024)**. |
| **V** | **Exploitable attack chain** | Presenza di 1+ security issue concatenabili in una chain (`IDEA-06`). |
| **VI** | **Analyst's professional judgment (2LoD)** | Validazione finale o override della Priority da parte della 2LoD con **motivazione obbligatoria tracciata nel Verbale**. |

#### Risk SLA Matrix Ufficiale (6 Livelli)
| Priority Level | Risk SLA | Criteri Operativi (Req. 20) |
|---|---|---|
| **Emergency** | **7 giorni** (`168 ore`) | Vulnerabilità applicative/infrastrutturali confermate su **asset corporate esposto pubblicamente**, **attivamente sfruttate in the wild**, **senza autenticazione richiesta** e con **impatto critico sulla triade CIA** (es. compromissione completa del sistema, esfiltrazione massiva di dati sensibili, interruzione prolungata di servizi chiave). |
| **Urgent** | **15 giorni** (`360 ore`) | • Vulnerabilità confermate **attivamente sfruttate in the wild** secondo feed Threat Intelligence.<br>• Vulnerabilità di tipo *Emergency* su asset esposti pubblicamente che **non impattano direttamente sistemi corporate**, ma impattano **Prodotti e Servizi offerti alla Customer base**.<br>• **Caso Speciale (Legge n. 90/2024)**: tutte le **notifiche di sicurezza emesse da ACN** (Agenzia per la Cybersicurezza Nazionale) con vulnerabilità confermata devono rispettare questo SLA di 15 giorni. |
| **Critical** | **30 giorni** (`720 ore`) | Vulnerabilità con lo stesso **impatto critico sulla triade CIA** del livello *Emergency*, ma con **almeno un fattore mitigante** che riduce probabilità o facilità di sfruttamento. Casi tipici:<br>• *Non esposta pubblicamente* (senza auth ma sfruttabile solo da rete corporate o utente interno);<br>• *Ampia superficie interna* (sfruttabile subito da un ampio gruppo di utenti, es. tutti i dipendenti);<br>• *Esposta pubblicamente ma autenticata* con protezione debole (es. single-factor, self-registration, account facilmente ottenibili). |
| **High** | **3 mesi** (`90 giorni`) | Vulnerabilità sfruttabili solo da attaccante interno o autenticato (locale o di rete), oppure non immediatamente sfruttabili ma con **impatto severo sulla triade CIA**. Include anche vulnerabilità che richiedono **interazione utente** (es. phishing riuscito) con compromissione significativa. |
| **Medium** | **6 mesi** (`180 giorni`) | Vulnerabilità sfruttabili solo in **condizioni specifiche e complesse**, oppure debolmente sfruttabili con **alti privilegi/autenticazione**, o che degradano solo leggermente la security posture (spesso misconfiguration non esposte). |
| **Low** | **12 mesi** (`365 giorni`) | Vulnerabilità con impatto **marginale o informativo** (es. hardening o vulnerabilità non sfruttabili nel contesto operativo attuale). |

- **Impatto architetturale nel tool**:
  - Definire la matrice 6 livelli + SLA in un file data-driven (es. `backend/data/priority_sla_matrix.json`), mai hardcoded.
  - Gestire in input/UI i segnali chiave di Req. 20: *Tipo Asset* (`Corporate` vs `Customer Product/Service`), *Esposizione*, *Forza Autenticazione*, *Confirmed Vulnerability*, *Actively Exploited in the Wild*, *Notifica ACN (L. 90/2024)*, *Chain presente*, e *2LoD Override + Motivazione*.
  - Riportare nel Verbale Markdown: **Priority Proposta**, **Priority Finale 2LoD**, **Risk SLA (giorni/ore)**, **Fattori Req. 20 applicati** (incluso eventuale flag ACN L. 90/2024) e motivazione dell'analista.
- **Domande aperte prima dello sviluppo**:
  - Nel passaggio da 4 livelli (`P1`–`P4`) a 6 livelli (`Emergency` → `Low`), confermiamo di sostituire del tutto `P1`–`P4` in UI/API/Verbale (mantenendo eventualmente retrocompatibilità nei campi API solo se serve)?
  - Se una notifica ACN (L. 90/2024) riguarda un asset Corporate pubblico non autenticato con impatto CIA critico e *exploited in the wild*, vince naturalmente **Emergency (7 giorni)** (SLA più restrittivo), mentre in tutti gli altri casi confermati ACN impone un floor minimo di **Urgent (15 giorni)** — corretto?
- **Criterio di verifica sul campo**: Testare almeno 1 caso reale per ciascuno dei 6 livelli + 1 caso speciale ACN (L. 90/2024) + 1 caso di override 2LoD, verificando che la Priority e lo SLA proposti coincidano con la decisione reale della 2LoD.

---

### `IDEA-14` — Selettore di Scenario Operativo di Ingresso (Esterno/Destrutturato vs Pentest Strutturato)
- **Origine**: Richiesta Product Owner — differenziare fin dall'ingresso il contesto operativo reale del triage, adattando sia il modello di rischio (`Req. 20` Fattore IV) sia le domande e gli strumenti mostrati all'analista.
- **Obiettivo**: Consentire all'utente di scegliere esplicitamente lo **scenario operativo** in cui sta lavorando (su una o più security issue):

| Scenario | Caratteristiche del Processo | Impatto su `Req. 20` & Modello di Rischio | Impatto su Flusso UI & Domande |
|---|---|---|---|
| **1. Fonte Esterna / Destrutturata**<br>*(es. Bug Bounty, Responsible Disclosure, segnalazione terze parti / ACN)* | Segnalazione esterna non guidata da processo interno; **nessuna minuta di kick-off**; **nessun pentester** disponibile al tavolo per chiarimenti sui test svolti. | **Fattore IV (*External knowledge*) automaticamente attivato/aggravato**: la vulnerabilità è già nota esternamente all'azienda (con flag dedicato per eventuale **Notifica ACN L. 90/2024** o *exploited in the wild*). | • Nasconde le sezioni esclusive del Pentest (Kick-off e domande *Pentester Challenge*).<br>• Mostra domande orientate a **conferma/riproduzione tecnica**, perimetro e mitigazioni rivolte a **Ingegneria di Sistema** e (se presenti) **Sviluppatori**. |
| **2. Penetration Test Strutturato** | Processo interno strutturato con fase di **Kick-off** (minuta/note sul sistema target, *disponibili o meno*) e **Condivisione Risultati** al tavolo. | **Fattore IV (*External knowledge*)** parte da *non noto esternamente* (salvo CVE pubblica / KEV / exploit in the wild dichiarati dall'analista). | • Abilita l'area opzionale **Minuta di Kick-off** (`IDEA-05`, con stato *Disponibile / Non disponibile*).<br>• Abilita la **Condivisione Risultati multi-ruolo** (`IDEA-04`) con selezione dei partecipanti presenti al tavolo: **Pentester** (domande puntuali su PoC/test eseguiti), **Ingegneria di Sistema** (architettura/controlli), **Sviluppatori** *(flag opzionale: se presenti sblocca domande di dettaglio codice; se assenti marca le verifiche codice come action item da demandare al team dev)*. |

- **Estendibilità data-driven**: definire gli scenari operativi e i relativi default/regole di visibilità in un JSON (es. `backend/data/triage_scenarios.json`), così in futuro si potranno aggiungere altri scenari (es. *VA / Scanner Interno / SAST*) senza toccare la logica applicativa.
- **Domande aperte prima dello sviluppo**:
  - Nel caso di **Fonte Esterna / Destrutturata**, vuoi prevedere anche un flag rapido di stato *"Segnalazione da confermare / Confermata"* (dato che i criteri `Req. 20` di Emergency/Urgent/ACN parlano esplicitamente di *"confirmed vulnerabilities"*)?
  - Quando gli **Sviluppatori non sono presenti** al tavolo, ti è utile che le domande di livello codice possano essere marcate come *"Da verificare con Dev (Action Item)"* e finite automaticamente in una sezione dedicata del Verbale?
- **Criterio di verifica sul campo**: Eseguire 1 triage simulato di *Responsible Disclosure / Bug Bounty* e 1 triage di *Pentest* (con e senza Sviluppatori presenti), verificando che il tool mostri solo le domande pertinenti agli interlocutori realmente al tavolo e imposti correttamente il Fattore IV (*External knowledge*) nel calcolo e nel Verbale.

---

### `IDEA-01` — Nuovi Output di Rischio: Impatto Tecnico, Indice di Probabilità e Priority Raffinata
- **Origine**: Richiesta Product Owner (evoluzione modello di rischio, allineata a `IDEA-13` / Req. 20).
- **Obiettivo**: Affiancare al CVSS Environmental Score tre output chiari e spiegabili al tavolo con Ingegneria:
  1. **Livello di Impatto Tecnico** (derivato da CIA impact + Scope + fattori aggravanti/mitiganti tecnici);
  2. **Indice di Probabilità (Likelihood)** (derivato da Exploitability CVSS `AV/AC/PR/UI` + esposizione + minaccia/EPSS/in-the-wild + controlli preventivi);
  3. **Priority Raffinata sui 6 livelli di Req. 20** (`Emergency`, `Urgent`, `Critical`, `High`, `Medium`, `Low` con relativo Risk SLA) che integra tutti i fattori aggravanti e mitiganti in modo trasparente e difendibile.
- **Domande aperte prima dello sviluppo**:
  - Come vuoi espressi *Impatto Tecnico* e *Indice di Probabilità* (es. etichette 4 livelli `Low / Medium / High / Critical` + punteggio numerico trasparente `0–10` o `1–4`)?
  - Il punteggio CVSS Environmental deve restare visibile accanto ai nuovi indici? (Consigliato: sì, per retrocompatibilità e tracciabilità con ServiceNow).
- **Criterio di verifica sul campo**: Provare 6 vulnerability reali (una per livello di Req. 20, es. SQLi pubblica, XSS con HttpOnly, SSRF dietro egress filter, TLS debole, IDOR, hardening informativo) e verificare che Impatto, Probabilità e Priority/SLA siano percepiti come sensati e difendibili sia dalla 2LoD sia da Ingegneria.

---

### `IDEA-02` — Schede di Contesto Asset: System Mapping & Data Mapping
- **Origine**: Richiesta Product Owner (fonti #2 e #3 da ServiceNow).
- **Obiettivo**: Integrare nel modello di rischio (e in UI) le due schede strutturate dell'asset target:
  - **System Mapping (Security Posture)**: perimetro/esposizione (inclusa distinzione **Cloud Pubblico vs Cloud Interno / VPC privata** per eventuale attenuazione `AV` quando l'asset non è esposto su Internet), architettura, criticità di business/Tier, controlli di piattaforma già attivi (es. WAF, MFA, segmentazione, hardening, SIEM), ereditabili da ServiceNow quando la scheda è compilata.
  - **Data Mapping (Dati & Privacy)**: tipologie di dati trattati, distinzione tra **dati di cui il sistema è Master** vs **dati semplicemente contenuti/replicati**, rischio privacy (GDPR/PII/PCI/segreti) → traduzione diretta sui Security Requirements CVSS 3.1 (`CR`, `IR`, `AR`) e sull'impatto dati.
  - Gestione esplicita dello stato *"Scheda compilata / parziale / assente"* (senza penalizzare o falsare il calcolo quando manca).
  - Valorizzazione/assorbimento del questionario già esistente `backend/data/context_questions.json`.
- **Domande aperte prima dello sviluppo**:
  - Quali campi reali contengono le estrazioni ServiceNow di *System Mapping* e *Data Mapping*? (Anche uno schema/header anonimizzato o un export di esempio basta per allinearli al 100%).
  - In che modo la distinzione *Sistema Master vs Contenitore/Replica* deve pesare su `CR` / `IR` / `AR`? (Es. *Master* amplifica soprattutto Integrità `IR` e Disponibilità `AR`, mentre *Contenitore* di dati sensibili mantiene alto `CR`).
- **Criterio di verifica sul campo**: Compilare o importare System Mapping + Data Mapping di un sistema reale e verificare che la differenza tra sistema *Master di PII su Internet* vs *Replica interna non critica* produca una variazione chiara e spiegabile di Impatto/Probabilità/Priority.

---

### `IDEA-03` — Import Multi-Issue da ServiceNow (Excel/CSV) & Persistenza Assessment su DB
- **Origine**: Richiesta Product Owner (fonte #1: Security Issues da Excel ServiceNow) + necessità di non perdere il lavoro durante la riunione live.
- **Obiettivo**:
  - Importare un file **Excel (`.xlsx`) / CSV** esportato da ServiceNow contenente tutte le Security Issues di un asset/assessment (con mappatura colonne configurabile per tollerare cambi di export).
  - Permettere l'importazione (o compilazione) delle schede System Mapping e Data Mapping legate allo stesso Assessment.
  - Salvare l'Assessment e lo stato di triage di ogni singola issue su **SQLite/DB Django** (storico, ripresa del lavoro, confronto prima/dopo, export cumulativo di tutto l'assessment).
- **Domande aperte prima dello sviluppo**:
  - Quali colonne contiene l'Excel delle Security Issues esportato da ServiceNow (es. numero issue, titolo, descrizione tecnica, CVSS vector/score, asset/CI, sorgente `Pentest` vs `VA/SAST/DAST`, stato)?
  - Serve anche l'export di ritorno in Excel/CSV per aggiornare ServiceNow dopo la condivisione?
- **Criterio di verifica sul campo**: Caricare un export Excel reale di un assessment (anche anonimizzato), lavorare 3–5 issue, ricaricare il browser verificando zero perdita di dati ed esportare il riepilogo completo.

---

### `IDEA-04` — Modalità Pentest: Condivisione Risultati Live per Ruolo
- **Origine**: Richiesta Product Owner (fonte #5, attiva **solo se** la sorgente delle Security Issues è un Pentest).
- **Obiettivo**:
  - Flag esplicito sulla sorgente dell'assessment (`Pentest` vs `Altra fonte`, es. Vulnerability Scan / SAST / Audit).
  - Quando `Sorgente == Pentest`, attivare la vista/modalità di **Condivisione Risultati Live** che tagga e raggruppa le domande di triage per interlocutore presente al tavolo:
    - **Pentester** (verifica PoC, prerequisiti reali, evidenze di sfruttamento, catena d'attacco provata);
    - **Ingegneria Logica di Sistema** (architettura, perimetro, controlli di rete/IAM, flussi dati, compensazioni);
    - **Sviluppatori** *(opzionali)* (dettagli di codice: ORM/Prepared Statements, flag cookie, CSP, sanitizzazione).
  - Consentire di far incidere esplicitamente le risposte confermate al tavolo (fattori aggravanti/mitiganti) sul fine-tuning di Probabilità, Impatto e Priority, con tracciabilità completa nel Verbale.
- **Domande aperte prima dello sviluppo**:
  - Le risposte confermate in Condivisione Risultati devono modificare solo Probabilità/Impatto (fattori aggravanti/mitiganti) o anche proporre automaticamente l'aggiustamento delle metriche CVSS base/ambientali (es. `HttpOnly` attivo → abbassa `MC`)?
- **Criterio di verifica sul campo**: Usare il tool dal vivo (o in simulazione) su una call di condivisione pentest e misurare se le domande taggate per ruolo aiutano davvero a guidare la discussione senza attrito.

---

### `IDEA-05` — Modalità Pentest: Parser della Minuta di Kick-off (Testo Non Strutturato)
- **Origine**: Richiesta Product Owner (fonte #4, attiva **solo se** Pentest).
- **Obiettivo**:
  - Incollare o caricare il testo (spesso non strutturato) della **Minuta di Kick-off** del pentest.
  - Estrarre automaticamente:
    - segnali di contesto applicativo/architetturale (es. *dietro WAF Akamai*, *autenticazione MFA/SSO*, *accessibile solo via VPN*, *IMDSv2 attivo*, *dati PII/carte*, *ambiente esposto su Internet*);
    - **proposte di pre-compilazione** per contesto e misure di mitigazione — sempre con **evidenza della frase estratta** e **conferma esplicita dell'analista** (mai applicazione cieca!).
- **Domande aperte prima dello sviluppo**:
  - Approccio **deterministico/offline** (regole + dizionario cybersecurity, zero dati esterni, 100% compatibile Zscaler) oppure **LLM aziendale/configurabile** con fallback offline?
  - Formato tipico delle minute di kick-off (testo copiato da Confluence/email/Teams, `.docx`, `.pdf`)?
- **Criterio di verifica sul campo**: Incollare 2–3 minute di kick-off reali (o anonimizzate) e misurare precisione/rumore delle mitigazioni suggerite: l'analista deve risparmiare tempo senza dover scartare troppi suggerimenti errati.

---

### `IDEA-06` — Attack Chain Analyzer (Obiettivo Secondario)
- **Origine**: Richiesta Product Owner (obiettivo secondario).
- **Obiettivo**:
  - Analizzare congiuntamente tutte le Security Issues rilevate sullo stesso asset/assessment per individuare **catene d'attacco multi-step** il cui impatto combinato supera quello delle singole vulnerabilità isolate.
  - Esempi data-driven (catalogo JSON di pattern `attack_chains.json`):
    - *User Enumeration / Info Disclosure* + *Weak Auth / No Rate Limit* → **Account Takeover**
    - *Reflected/Stored XSS* + *Missing HttpOnly / Session Fixation* → **Session Hijacking / ATO**
    - *SSRF* + *Insecure AWS IMDS / Excessive IAM Privileges* → **Cloud Control-Plane Takeover**
    - *Arbitrary File Upload* + *Path Traversal / LFI* → **Remote Code Execution (RCE)**
    - *CORS Misconfiguration* + *IDOR / Sensitive API Exposure* → **Cross-Origin Data Exfiltration**
  - Calcolare un **Chain Uplift** (severità/priority della catena vs singole issue) e riportare le catene evidenziate nel Verbale di Condivisione per discuterle con Pentester e Ingegneria.
- **Domande aperte prima dello sviluppo**:
  - La presenza di una catena deve alzare automaticamente la priority delle singole issue coinvolte (es. *"Elevata a P1 per partecipazione a Chain #1"*) oppure mostrarla come scheda/rischio composto separato accanto alle singole issue?
- **Criterio di verifica sul campo**: Caricare un set reale di finding di un pentest con almeno 1–2 catene note e verificare che il motore le individui senza generare catene teoriche improbabili.

---

### Blocco B — Quick Wins & Debito Tecnico (Dettaglio Sintetico)

- **`IDEA-07` — Bonifica Catalogo Vulnerabilità**: recuperare i record con `domain: "Cloud"` (oggi senza `cvss_vector`) e i record con vettore valido privo del solo prefisso `CVSS:3.0/`, oltre a correggere il mojibake UTF-8 (`Host Header Injection â€“ ...`) e aggiornare il placeholder di Tab 1.
- **`IDEA-08` — Tracciabilità Sotto-Label nel Verbale**: includere nel Markdown copiato sia il vettore originale di catalogo sia le eventuali modifiche alle metriche base fatte in Tab 1 con le relative sotto-label operative scelte.
- **`IDEA-09` — Espansione Famiglie Tab 2**: aggiungere famiglie dedicate in `technical_triage_questions.json` per *CSRF / Session Cookies*, *IDOR / Broken Access Control*, *Command Injection / RCE*, *TLS & Cryptography* e *Secrets / Data Storage*.
- **`IDEA-10` — Ricerca CWE & Debounce API**: estendere `searchVuln` in Tab 1 alla ricerca per codice `CWE-xxx` e consolidare i 4 watcher di `App.vue` in un unico watcher con debounce (eliminando le chiamate POST ridondanti a `/api/calculate/`).
- **`IDEA-11` — Refactor Modulare `App.vue`**: spezzare il componente monolitico (~1.050 righe) in componenti per Tab + composable condiviso prima di introdurre nuove schermate (System/Data Mapping, Import Excel, Kick-off, Attack Chains).
- **`IDEA-12` — Hardening Pre-Produzione `settings.py`**: leggere `DEBUG`, `SECRET_KEY`, `ALLOWED_HOSTS` e `CORS_ALLOWED_ORIGINS` da variabili d'ambiente con default sicuri per sviluppo locale.

---

## Proposta di Sequenza Ordinata (Step-by-Step con Verifica sul Campo)

1. **Step 0 (Opzionale, basso rischio — Quick Win)**: `IDEA-11` (modularizzare `App.vue`) + `IDEA-10` (debounce API), così le feature successive si innestano su un frontend pulito e facilmente reversibile.
2. **Step 1 (Governance & Cuore del modello)**: `IDEA-13` (Priority a 6 livelli & Risk SLA Matrix da Req. 20 + 2LoD Override + Caso Speciale ACN L. 90/2024) + `IDEA-14` (Selettore Scenario Operativo Esterno/Destrutturato vs Pentest Strutturato) + `IDEA-01` (Impatto Tecnico + Indice di Probabilità) → verifica sul campo su casi reali (incluso 1 Bug Bounty/Responsible Disclosure e 1 Pentest).
3. **Step 2 (Contesto Asset)**: `IDEA-02` (System Mapping + Data Mapping, inclusa distinzione *Corporate* vs *Customer Product/Service* e *Master* vs *Contenitore*) → verifica sul campo confrontando 2 sistemi diversi.
4. **Step 3 (Flusso Multi-Issue reale)**: `IDEA-03` (Import Excel ServiceNow + persistenza DB) → verifica sul campo con un export reale.
5. **Step 4 (Modalità Pentest)**: `IDEA-04` (Condivisione Live per Ruolo) e poi `IDEA-05` (Parser Minuta di Kick-off) → verifica sul campo in una sessione pentest reale.
6. **Step 5 (Correlazione avanzata)**: `IDEA-06` (Attack Chain Analyzer) → verifica sul campo su un assessment multi-issue completo.
