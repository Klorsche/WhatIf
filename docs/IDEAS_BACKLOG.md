# What If Triage Copilot — Repository delle Idee & Roadmap

> **Documento vivente di Product Backlog (Solo Idee Attive)** — Raccoglie, razionalizza e prioritizza le idee non ancora validate.
> Le idee già `Validata` sono archiviate in [`docs/archive/IDEAS_DONE.md`](./archive/IDEAS_DONE.md) per risparmiare token.
> Affianca [`docs/PROJECT_MAP.md`](./PROJECT_MAP.md) e [`docs/QA_TEST_LIST.md`](./QA_TEST_LIST.md).

---

## Regole di Lavoro (Ordine, Verifica sul Campo & Rollback Sicuro)

1. **Nessuna idea va persa**: ogni spunto viene registrato qui con ID stabile (`IDEA-XX`), stato, **Corsia stimata (`S`/`M`/`L`)**, **File probabili** (compilati dall'agente così le chat future sono subito chirurgiche), dipendenze e domande aperte.
2. **Un micro-blocco alla volta**: si promuove in sviluppo **una sola idea** (o micro-blocco atomico) alla volta, scegliendo la corsia adeguata (`S`, `M` o `L`, v. `AGENTS.md`). Quando un'idea passa a `Validata`, la sua scheda viene spostata in `docs/archive/IDEAS_DONE.md`.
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

| ID | Titolo | Priorità | Corsia | Dipende da | Stato | File probabili |
|---|---|---|---|---|---|---|
| `IDEA-17` | **Revisione Tassonomia CVSS verso Rischio Tecnico** | `P2` | `M` | `IDEA-16` | `Inbox` | `cvss_submetrics.json`, `App.vue` |
| `IDEA-13` | **Modello di Priority a 6 Livelli & Risk SLA Matrix (Req. 20 — 2LoD & L. 90/2024 ACN)** | `P1` | `L` | — | `In Verifica sul Campo` | `engine.py`, `views.py`, `backend/data/priority_sla_matrix.json`, `App.vue` |
| `IDEA-14` | **Selettore Scenario Operativo** (Esterno/Destrutturato vs Pentest Strutturato) | `P1` | `M` | `IDEA-13` | `Analisi` | `backend/data/triage_scenarios.json`, `engine.py`, `App.vue` |
| `IDEA-01` | **Nuovi Output di Rischio**: Impatto Tecnico, Indice di Probabilità e Priority Raffinata | `P1` | `L` | `IDEA-13` | `Analisi` | `engine.py`, `views.py`, `App.vue` |
| `IDEA-02` | **Schede di Contesto Asset**: System Mapping & Data Mapping | `P1` | `L` | `IDEA-01` | `Inbox` | `context_questions.json`, `engine.py`, `App.vue` |
| `IDEA-03` | **Import Multi-Issue da ServiceNow (Excel/CSV)** & Persistenza su DB | `P1` | `L` | `IDEA-02` | `Inbox` | `backend/api/models.py`, `views.py`, `App.vue` |
| `IDEA-04` | **Modalità Pentest — Condivisione Risultati Live per Ruolo** | `P2` | `M` | `IDEA-01`, `IDEA-14` | `Inbox` | `technical_triage_questions.json`, `App.vue` |
| `IDEA-05` | **Modalità Pentest — Parser Minuta di Kick-off** | `P2` | `L` | `IDEA-02`, `IDEA-14` | `Inbox` | `engine.py`, `views.py`, `App.vue` |
| `IDEA-06` | **Attack Chain Analyzer** (correlazione multi-issue — Fattore V Req. 20) | `P3` | `L` | `IDEA-03`, `IDEA-13` | `Inbox` | `backend/data/attack_chains.json`, `engine.py`, `App.vue` |

### Blocco B — Miglioramenti Rapidi & Debito Tecnico (Attivi)

| ID | Titolo | Priorità | Corsia | Dipende da | Stato | File probabili |
|---|---|---|---|---|---|---|
| `IDEA-09` | **Espansione Famiglie Domande Triage (Tab 2)**: CSRF, IDOR, RCE, TLS, Secrets | `P2` | `S` | — | `Inbox` | `backend/data/technical_triage_questions.json`, `tests.py` |
| `IDEA-11` | **Refactor Modulare di `App.vue`** (componenti separati per Tab) | `P2` | `M` | — | `Pronta` | `frontend/src/App.vue`, `frontend/src/components/*` |
| `IDEA-12` | **Hardening Pre-Produzione `settings.py`** (env var per `DEBUG`, `SECRET_KEY`, `CORS`) | `P3` | `S` | — | `In Verifica sul Campo` | `backend/config/settings.py`, `docker-compose.yml` |

*(Idee già `Validata`: `IDEA-07`, `IDEA-08`, `IDEA-10`, `IDEA-15`, `IDEA-16`, `IDEA-18` → archiviate in [`docs/archive/IDEAS_DONE.md`](./archive/IDEAS_DONE.md).)*

---

## Schede di Dettaglio delle Idee Attive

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
- **Decisioni PO (29/12/2026)**: P1–P4 sostituiti ovunque (nessun campo legacy); priority = rischio **tecnico** (ITW e Chain solo note informative nel Verbale, nessun double counting); impatto critico = almeno un C/I/A effettivo `H` e (`aggravated_score >= 9.0` oppure esposizione pubblica senza autenticazione, anche con singolo `C:H`/`I:H`/`A:H`); una mitigazione scende sotto Critico solo se porta C/I/A sotto `H`; non immediatamente sfruttabile (`P4 - High`) = `PR:H`, accesso interno ristretto/non esposto con auth, `AC:H`, `UI:R` o `AV:A/L/P`; autenticazione derivata solo da `PR` (self-registration pubblica gestita come aggravante Tab 2 `gen_account_provisioning` → `MPR:N`); software vulnerabile non exploitabile → `P6 - Low`; floor ACN = `P2 - Urgent` (confermato, vale anche su Customer service e con issue non exploitabile; spuntando ACN la UI imposta esposizione Pubblica bloccata e mostra `"ACN segnala solo tematiche su asset esposti"`); asset ibrido/dubbio → `Corporate`; contromisura `CTRL-IP-ALLOWLIST` (`MAV:A`, L3/L4) aggiunta al catalogo (17 contromisure); override 2LoD su qualsiasi livello con motivazione ≥ 20 caratteri.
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

### Blocco B — Quick Wins & Debito Tecnico Attivi (Dettaglio Sintetico)

- **`IDEA-09` — Espansione Famiglie Tab 2**: aggiungere famiglie dedicate in `technical_triage_questions.json` per *CSRF / Session Cookies*, *IDOR / Broken Access Control*, *Command Injection / RCE*, *TLS & Cryptography* e *Secrets / Data Storage*.
- **`IDEA-11` — Refactor Modulare `App.vue`**: spezzare il componente monolitico in componenti per Tab + composable condiviso prima di introdurre nuove schermate (System/Data Mapping, Import Excel, Kick-off, Attack Chains).
- **`IDEA-12` — Hardening Pre-Produzione `settings.py`**: leggere `DEBUG`, `SECRET_KEY`, `ALLOWED_HOSTS` e `CORS_ALLOWED_ORIGINS` da variabili d'ambiente con default sicuri per sviluppo locale.

---

## Proposta di Sequenza Ordinata (Step-by-Step con Verifica sul Campo)

1. **Step 0 (Opzionale, basso rischio — Quick Win)**: `IDEA-11` (modularizzare `App.vue`) + `IDEA-10` (debounce API), così le feature successive si innestano su un frontend pulito e facilmente reversibile.
2. **Step 1 (Governance & Cuore del modello)**: `IDEA-13` (Priority a 6 livelli & Risk SLA Matrix da Req. 20 + 2LoD Override + Caso Speciale ACN L. 90/2024) + `IDEA-14` (Selettore Scenario Operativo Esterno/Destrutturato vs Pentest Strutturato) + `IDEA-01` (Impatto Tecnico + Indice di Probabilità) → verifica sul campo su casi reali (incluso 1 Bug Bounty/Responsible Disclosure e 1 Pentest).
3. **Step 2 (Contesto Asset)**: `IDEA-02` (System Mapping + Data Mapping, inclusa distinzione *Corporate* vs *Customer Product/Service* e *Master* vs *Contenitore*) → verifica sul campo confrontando 2 sistemi diversi.
4. **Step 3 (Flusso Multi-Issue reale)**: `IDEA-03` (Import Excel ServiceNow + persistenza DB) → verifica sul campo con un export reale.
5. **Step 4 (Modalità Pentest)**: `IDEA-04` (Condivisione Live per Ruolo) e poi `IDEA-05` (Parser Minuta di Kick-off) → verifica sul campo in una sessione pentest reale.
6. **Step 5 (Correlazione avanzata)**: `IDEA-06` (Attack Chain Analyzer) → verifica sul campo su un assessment multi-issue completo.
