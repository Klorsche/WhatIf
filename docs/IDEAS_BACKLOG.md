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
| `IDEA-23` | **Ricalibrazione `UI:R` nella Matrice Priority Req. 20 (Ordinaria `"Active"` vs `"Social Engineering"`)** | `P1` | `L` | `IDEA-13` ✅, `IDEA-16` ✅ | `Pronta` | `backend/api/engine.py`, `backend/data/priority_sla_matrix.json`, `backend/data/cvss_submetrics.json`, `backend/data/coherence_rules.json`, `backend/api/views.py`, `frontend/src/composables/useTriageState.js`, `backend/api/tests.py` |
| `IDEA-22` | **Separazione Contesti di Triage Cloud-Based vs On-Premise** (Domande & Opzioni Tab 2) | `P2` | `M` | `IDEA-20` ✅, `IDEA-09` ✅ | `Inbox` | `backend/data/technical_triage_questions.json`, `engine.py`, `views.py`, `TriageHeader.vue`, `Tab2TriageQuestions.vue`, `useTriageState.js`, `tests.py` |
| `IDEA-14` | **Selettore Scenario Operativo** (Esterno/Destrutturato vs Pentest Strutturato) | `P1` | `M` | `IDEA-13` ✅ | `Analisi` | `backend/data/triage_scenarios.json`, `engine.py`, `TriageHeader.vue`, `Tab2TriageQuestions.vue`, `useTriageState.js` |
| `IDEA-01` | **Nuovi Output di Rischio**: Impatto Tecnico, Indice di Probabilità e Priority Raffinata | `P1` | `L` | `IDEA-13` ✅, `IDEA-23` | `Analisi` | `engine.py`, `views.py`, `TriageHeader.vue`, `Tab4SummaryReport.vue`, `useTriageState.js` |
| `IDEA-02` | **Schede di Contesto Asset**: System Mapping & Data Mapping | `P1` | `L` | `IDEA-01` | `Inbox` | `context_questions.json`, `engine.py`, `App.vue`, `useTriageState.js` |
| `IDEA-17` | **Revisione Tassonomia CVSS verso Rischio Tecnico** | `P2` | `M` | `IDEA-16` ✅, `IDEA-02` | `Inbox` | `cvss_submetrics.json`, `Tab1CvssProfile.vue`, `triageFormatters.js` |
| `IDEA-03` | **Import Multi-Issue da ServiceNow (Excel/CSV)** & Persistenza su DB | `P1` | `L` | `IDEA-02` | `Inbox` | `backend/api/models.py`, `views.py`, `TriageHeader.vue`, `useTriageState.js`, `useTriageApi.js` |
| `IDEA-04` | **Modalità Pentest — Condivisione Risultati Live per Ruolo** | `P2` | `M` | `IDEA-01`, `IDEA-14` | `Inbox` | `technical_triage_questions.json`, `Tab2TriageQuestions.vue`, `useReportGenerator.js` |
| `IDEA-05` | **Modalità Pentest — Parser Minuta di Kick-off** | `P2` | `L` | `IDEA-02`, `IDEA-14` | `Inbox` | `engine.py`, `views.py`, `useTriageState.js`, `useTriageApi.js` |
| `IDEA-06` | **Attack Chain Analyzer** (correlazione multi-issue — Fattore V Req. 20) | `P3` | `L` | `IDEA-03`, `IDEA-13` ✅ | `Inbox` | `backend/data/attack_chains.json`, `engine.py`, `Tab4SummaryReport.vue`, `useReportGenerator.js` |

### Blocco B — Miglioramenti Rapidi & Debito Tecnico (Attivi)

*(Nessuna idea attiva in Blocco B al momento; idee già `Validata`: `IDEA-07`, `IDEA-08`, `IDEA-09`, `IDEA-10`, `IDEA-11`, `IDEA-12`, `IDEA-13`, `IDEA-15`, `IDEA-16`, `IDEA-18`, `IDEA-19`, `IDEA-20`, `IDEA-21` → archiviate in [`docs/archive/IDEAS_DONE.md`](./archive/IDEAS_DONE.md).)*

---

## Schede di Dettaglio delle Idee Attive

### `IDEA-17` — Revisione Tassonomia CVSS verso Rischio Tecnico (Disaccoppiamento dal Rischio Business)
- **Origine**: Indicazione Product Owner (28/12/2026) durante la definizione di `IDEA-16`.
- **Obiettivo**: Evolvere la tassonomia CVSS Fastweb (a partire in particolare dalla metrica **Confidenzialità**, che oggi usa classi di dato/business come *Public*, *Internal*, *Standard PII*, *Special PII*, *Critical/Highly Sensitive*) verso un modello più **puramente tecnico** e disaccoppiato dalla valutazione di business (lasciando la componente business/privacy al **Data Mapping** di `IDEA-02` e alla matrice di Priority 2LoD di `IDEA-13`).
- **Impatto architetturale**: Essendo `cvss_submetrics.json` 100% data-driven, la futura revisione potrà essere introdotta senza toccare la logica del motore, mantenendo gli alias storici ServiceNow per la retrocompatibilità degli import.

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

### `IDEA-22` — Separazione Contesti di Triage Cloud-Based vs On-Premise (Domande & Opzioni Tab 2)
- **Origine**: Indicazione Product Owner (31/12/2026) al termine dello sviluppo di `IDEA-09`.
- **Obiettivo**: Separare in modo pulito e data-driven le domande e le opzioni di risposta in **`2. Domande Triage Ingegneria`** in base al contesto infrastrutturale dell'asset (**Cloud-Based** vs **On-Premise**, più eventuale modalità *Ibrido / Non specificato*):
  - **Visibilità e pertinenza a livello di domanda**: nascondere o marcare fuori contesto domande esclusivamente Cloud su asset On-Premise (es. `ssrf_imds_access`, `cloud_public_block`, `cloud_encryption`) e, viceversa, mostrare domande mirate On-Premise dove rilevante.
  - **Separazione a livello di singole opzioni di risposta**: evitare opzioni "ibride" o ridondanti nella stessa domanda (es. in `rce_post_exploitation_reach`, `rce_runtime_confinement`, `ssrf_network_egress`, `secrets_exposure_point` separare esplicitamente varianti *Cloud: ruoli IAM / IMDS / container / bucket / KMS* vs *On-Premise: credenziali di sistema / Active Directory / LAN / host fisico o VM*).
  - **Estendibilità data-driven & integrazione con `IDEA-02`**: introdurre un attributo dichiarativo (es. `deployment_contexts: ["cloud", "on_premise"]`) in `technical_triage_questions.json` (su domande e/o singole opzioni) valutato dal motore di pertinenza (`IDEA-20`) e alimentabile in futuro direttamente dal **System Mapping** di `IDEA-02`.
- **Domande aperte prima dello sviluppo**:
  - Oltre a **Cloud-Based** e **On-Premise**, serve anche un valore esplicito **Ibrido / Non specificato** (default che mostra tutto per non nascondere nulla quando il contesto non è ancora noto)?
  - Il filtro di contesto infrastrutturale deve applicarsi solo alle domande/opzioni di Tab 2 oppure filtrare anche eventuali contromisure di Tab 3 specifiche per ambiente?
  - In caso di opzione filtrata perché appartenente all'altro contesto, preferisci nasconderla completamente dalla tendina o mostrarla in fondo disabilitata/etichettata?
- **Criterio di verifica sul campo**: Eseguire il triage di 1 *SSRF* e 1 *OS Command Injection (RCE)* prima in contesto **Cloud-Based** e poi **On-Premise**, verificando che su On-Premise spariscano i riferimenti a IMDS/IAM/KMS sostituiti da opzioni coerenti con reti/host tradizionali, senza impattare score o regole di coerenza esistenti.

---

### `IDEA-23` — Ricalibrazione `UI:R` nella Matrice Priority Req. 20 (Interazione Passiva vs Attiva)
- **Origine**: Indicazione Product Owner (31/12/2026) durante la verifica sul campo di `IDEA-09` (Opzione B scelta sul trattamento di `UI:R` in `compute_priority()`).
- **Obiettivo**: Superare il blocco indistinto di `UI:R` → `P4 - High` (90 giorni) in `compute_priority()`, distinguendo la natura dell'interazione utente richiesta tramite le **submetriche Fastweb di `UI:R`** già presenti in **`1. Profilazione & CVSS`** (`cvss_submetrics.json`):
  - **Interazione Passiva / Ordinaria** (es. aprire una pagina di lavoro, un ticket o una dashboard che contiene uno *Stored XSS*, senza necessità di phishing): non blocca la vulnerabilità a `P4 - High`, consentendo di mantenere `P1 - Emergency` / `P2 - Urgent` (o `P3 - Critical` secondo la policy concordata) quando l'impatto è critico e l'asset è esposto pubblicamente senza autenticazione.
  - **Interazione Attiva / Ingegneria Sociale** (es. cliccare un link malevolo per *Reflected XSS* o subire un *CSRF*): mantiene l'attenuazione verso `P3 - Critical` (30 gg) o `P4 - High` (90 gg) in base al livello di complessità dell'ingegneria sociale.
  - **Trasparenza nel motore e nel Verbale**: il payload API e `priority_sla_matrix.json` ricevono in modo data-driven la classificazione della submetrica `UI:R` scelta in Tab 1 (con comportamento deterministico e sicuro in assenza di submetrica esplicita) e motivano la scelta nel `rationale` della Priority.
- **Decisioni confermate dal Product Owner (31/12/2026 — validazione congiunta `01-cyber-functional-analyst` + `08-security-architect`)**:
  1. **Mappatura Tassonomia ServiceNow Fastweb (`cvss_submetrics.json`)**: mantenimento delle 2 sole label ufficiali ServiceNow di `UI:R` (`"Active"` = interazione ordinaria nell'applicazione senza inganno esterno, es. *Stored XSS*; `"Social Engineering"` = phishing 1-click, link malevolo, sito trappola cross-origin o download/esecuzione file ingannevole, riassegnandovi `UI_R_FILE_DOWNLOAD_EXEC`), con attributo dichiarativo `priority_ui_mode` (zero ID `FW_*` hardcoded in Python/Vue).
  2. **`UI:R` Navigazione Ordinaria (`"Active"`)**: scende di 1 gradino rispetto allo 0-click (`UI:N`) sul ramo pubblico `PR:N` → **`P2 - Urgent` (15 gg)** su asset **Corporate** e **`P3 - Critical` (30 gg)** su **Prodotto/Servizio Clienti** (salvo floor ACN L. 90/2024 → `P2` 15 gg); non entra in `not_immediately_exploitable`, portando a **`P3 - Critical` (30 gg)** i casi *Stored XSS post-auth (`PR:L` critici)*, Intranet `wide_internal` e Corporate mitigati con `CTRL-CSP` / `CTRL-WAF` (`P2 → P3`).
  3. **`UI:R` Phishing / Lure esterno (`"Social Engineering"`)**: mantenuta in `not_immediately_exploitable` → **`P4 - High` (90 gg)** (salvo floor ACN `P2` 15 gg o Override 2LoD).
  4. **Default Catalogo, Fallback API & Paracadute Coerenza**: `is_default_for_cvss_value: true` spostato su `FW_UI_R_SOCIAL_ENGINEERING` (e fallback API `P4 - High` quando la submetrica `UI` è omessa, preservando retrocompatibilità su `TC-PRI-*` e `TC-ARCH-21`), affiancato da regola di coerenza non bloccante (`COH-R22` in `coherence_rules.json`) sui finding *Stored / Persistent* quando `UI:R` resta sul default `"Social Engineering"`.
- **Criterio di verifica sul campo**: Confrontare uno *Stored XSS* su portale corporate esposto (`UI:R` passiva) con un *Reflected XSS* / *Clickjacking* (`UI:R` attiva) e verificare che le Priority/SLA risultanti siano coerenti con la percezione 2LoD, con **Gate indipendente `08-security-architect`** verde su tutti i casi borderline (incluso *DOM XSS* e floor ACN L. 90/2024).

---

## Proposta di Sequenza Ordinata (Roadmap in 5 Onde con Verifica sul Campo)

1. **Onda 0 — Completata ✅** (`IDEA-09`, `IDEA-11`, `IDEA-21` validate e archiviate).
2. **Onda 1A — Taratura Chirurgica Priority Req. 20 (`P1`, ROI immediato sul campo)**:
   - `IDEA-23` (Corsia `L` snella — Ricalibrazione `UI:R` Passiva vs Attiva nella matrice Priority Req. 20 con Gate `08 Security Architect`), propedeutica a `IDEA-01` per ereditare subito la semantica `UI:R` corretta.
3. **Onda 1B — Contestualizzazione Rapida al Tavolo Live (`P1` / `P2` promossa)**:
   - `IDEA-22` (Corsia `M` — Separazione contesti *Cloud-Based* vs *On-Premise* per domande e opzioni di Tab 2, predisponendo il campo `deployment_context` per `IDEA-02`);
   - `IDEA-14` (Corsia `M` — Selettore Scenario Operativo *Fonte Esterna/Destrutturata* vs *Pentest Strutturato*, con aggancio automatico al Fattore IV Req. 20).
4. **Onda 2 — Spiegabilità del Rischio & Contesto Asset Strutturato (`P1` / `P2`)**:
   - `IDEA-01` (Corsia `L` — Impatto Tecnico, Indice di Probabilità e Priority Raffinata Req. 20, con Gate `08 Security Architect`);
   - `IDEA-02` (Corsia `L` — System Mapping + Data Mapping, inclusa distinzione *Cloud Pubblico vs VPC interna* e *Sistema Master vs Contenitore/Replica*, auto-alimentando `IDEA-22`);
   - `IDEA-17` (Corsia `M` — Revisione Tassonomia CVSS verso Rischio Tecnico, spostando le classi privacy/business dalla Confidenzialità CVSS al Data Mapping di `IDEA-02`).
5. **Onda 3 — Scalabilità Assessment & Esperienza Pentest Live (`P1` / `P2`)**:
   - `IDEA-03` (Corsia `L` — Import Excel/CSV ServiceNow multi-issue + persistenza DB Django su modello single-issue ormai stabilizzato);
   - `IDEA-04` (Corsia `M` — Condivisione Risultati Live per Ruolo: Pentester / Ingegneria / Sviluppatori) e `IDEA-05` (Corsia `L` — Parser Minuta di Kick-off).
6. **Onda 4 — Correlazione Avanzata (`P3`)**:
   - `IDEA-06` (Corsia `L` — Attack Chain Analyzer, Fattore V Req. 20) → verifica sul campo su un assessment multi-issue completo.
