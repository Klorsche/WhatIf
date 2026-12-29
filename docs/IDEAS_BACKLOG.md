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
| `IDEA-20` | **Pertinenza Autorevole Tab 2 & Tab 3 vs Security Issue: Vere Incoerenze vs Fuori Contesto** | `P1` | `L` | `IDEA-13`, `IDEA-15`, `IDEA-19` | `In Verifica sul Campo` | `backend/data/countermeasures.json`, `backend/data/technical_triage_questions.json`, `backend/data/coherence_rules.json`, `backend/api/engine.py`, `backend/api/views.py`, `backend/api/tests.py`, `frontend/src/App.vue` |
| `IDEA-17` | **Revisione Tassonomia CVSS verso Rischio Tecnico** | `P2` | `M` | `IDEA-16` | `Inbox` | `cvss_submetrics.json`, `App.vue` |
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

*(Idee già `Validata`: `IDEA-07`, `IDEA-08`, `IDEA-10`, `IDEA-12`, `IDEA-13`, `IDEA-15`, `IDEA-16`, `IDEA-18`, `IDEA-19` → archiviate in [`docs/archive/IDEAS_DONE.md`](./archive/IDEAS_DONE.md).)*

---

## Schede di Dettaglio delle Idee Attive

### `IDEA-20` — Pertinenza Autorevole Tab 2 & Tab 3 rispetto alla Security Issue: Separazione "Vere Incoerenze" vs "Fuori Contesto"
- **Origine**: Richiesta Product Owner (29/12/2026) con estensione simmetrica a Tab 2 ↔ Tab 3 — chiudere il gap architetturale attuale in cui la pertinenza è solo un filtro visivo nel Frontend mentre il Backend applica ciecamente qualsiasi risposta di Tab 2 o contromisura di Tab 3, mescolando vere incoerenze di triage con controlli/risposte semplicemente fuori contesto.
- **Valutazione Preventiva Team**:
  - **`01-cyber-functional-analyst`**: **Fortemente Approvata** (Core Governance 2LoD — **Corsia `L`**, 17 requisiti funzionali `FA-01..FA-17` su Tab 3, Tab 2 e Motore di Coerenza Unificato).
  - **`08-security-architect`**: **Approvata con Condizioni Vincolanti** (11 *Must-Have Security Guardrails* `G1..G11` da integrare nello sviluppo Backend).
- **Principio Unificato (Tab 1 ↔ Tab 2 ↔ Tab 3)**:
  1. Il Backend valuta in modo **autorevole, deterministico e data-driven** (`engine.py` + `countermeasures.json` + `technical_triage_questions.json`, Single Source of Truth consumata anche dalla UI) la pertinenza rispetto alla specifica security issue (`sys_id` risolto server-side dal catalogo) di:
     - ogni **contromisura di Tab 3** (17 controlli);
     - la **famiglia e ogni singola domanda di Tab 2** (16 domande: 13 di famiglia + 3 `generic`).
  2. **Se PERTINENTE (`pertinent`)**:
     - incide sul calcolo del rischio (Tab 2 Aggravanti in Fase 1 / Mitiganti in Fase 2; Tab 3 Preventive in Fase 2; `compensative_ac_h_eligible` e Priority Req. 20; `Detective` resta `0.0`);
     - partecipa al Motore di Coerenza Cross-Tab (`IDEA-19`): quando **tutti i lati coinvolti sono pertinenti** e si contraddicono, scatta una **VERA INCOERENZA** (`COH-R01A..R21`) che va corretta o esplicitamente giustificata.
  3. **Se FUORI CONTESTO / NON PERTINENTE (`not_pertinent_excluded` | `not_pertinent_out_of_scope`)**:
     - **può coesistere liberamente nella struttura** (l'analista può comunque selezionarla/annotarla al tavolo live per documentare quanto dichiarato da Ingegneria sull'asset);
     - **impatto `0.0` garantito** su Fase 1 Aggravanti, Fase 2 Mitiganti, `compensative_ac_h_eligible`, Priority Req. 20 e auto-attivazioni `IDEA-15`;
     - **zero alert di incoerenza** (se almeno un lato di una regola `COH-*` è fuori contesto, gli elementi coesistono senza falsi allarmi né `anti_elusion_warning`);
     - tracciata con evidenza neutra e separata in UI (Tab 2, Tab 3, Tab 4), Verbale Markdown e Note AVIT come **"Presente sull'asset — Non mitigante per questa security issue"** (Tab 3) o **"Fuori contesto — 0.0 impatto su questa issue"** (Tab 2).
- **Modello Data-Driven di Pertinenza**:
  - **Tab 3 (`countermeasures.json` — `applicability_scope`)**:
    - `universal`: solo `CTRL-SIEM` (`Detective`, `0.0` CVSS, `COH-R16` sempre attivo).
    - `network_exposure`: solo `CTRL-IP-ALLOWLIST` (`MAV:A`), con guardie obbligatorie anti-over-mitigation (`G1`).
    - `vuln_specific`: tutte le restanti Preventive (incluse `CTRL-NET-SEG` e `CTRL-PAM`) + `CTRL-EDR` (`Detective` solo host/OS).
  - **Tab 2 (`technical_triage_questions.json` — per singola domanda)**:
    - Le 4 domande con `linked_countermeasures` (`auth_mfa_enforced`, `auth_lockout_rate_limit`, `cloud_encryption`, `gen_logging_alerting`) usano **`"pertinence_follows_countermeasure": "<CTRL-ID>"`** → simmetria 1:1 garantita per costruzione (zero duplicazione JSON, `COH-R13..R16` sempre coerenti).
    - Regole chirurgiche sulle altre domande: `gen_reachability` (`required_av: ["N", "A"]` + esclusioni DOM XSS/TLS/client-side/at-rest/non-HTTP/DNS), `gen_account_provisioning` (`required_pr: ["L", "H"]` + `required_av: ["N", "A"]`), `cloud_public_block` (`required_av: ["N", "A"]` esclusi solo outbound/egress/IAM/KMS/logging/MFA), `sqli_stacked_queries` (esclusa `CWE-943` NoSQL), `xss_reflection_method` (esclusi Stored/Persistent e DOM XSS). Le restanti domande di famiglia (`sqli_privileges`, `sqli_data_exposure`, `xss_endpoint_exposure`, `xss_cookie_flags`, `xss_domain_isolation`, `ssrf_*`) restano sempre pertinenti nella propria famiglia.
  - **4 Stati Operativi Distinti**: (A) *Pertinente efficace*, (B) *Pertinente già coperta / no-op* (mantiene alert `COH-R10..R12`), (C) *Pertinente Detective*, (D) *Fuori contesto / Non Pertinente* (`not_pertinent_excluded` vs `not_pertinent_out_of_scope`).
- **Corner Case & Must-Have Security Guardrails (`G1..G11` da `08-security-architect`)**:
  - **`G1` (Guardie `CTRL-IP-ALLOWLIST`)**: mai mitigante su vettori client-side/confused-deputy (`exclude_catalog_metrics: {"UI": ["R"]}`, CSRF `CWE-352`, Clickjacking `CWE-1021`, XSS `CWE-79`, CORS `CWE-942`, Open Redirect `CWE-601`), TLS/cleartext (`CWE-319/295/300/326/327/614`), at-rest/logging o DNS/SPF/DKIM/DMARC/egress (evita collassi SLA `P1 7g → P4 90g` o `P1 → P2 ACN`).
  - **`G2` (`required_av` su tutti i controlli rete/HTTP & NO positive matching su `threat`)**: `required_av: ["N", "A"]` (valutato con `catalog_AV ∈ required_av OR current_tab1_AV ∈ required_av`) applicato a **tutti** i controlli perimetrali/HTTP/rete (`CTRL-IP-ALLOWLIST`, `CTRL-WAF`, `CTRL-API-GW`, `CTRL-DDOS`, `CTRL-NET-SEG`, `CTRL-ENC-TRANSIT`, `CTRL-CSP`, `CTRL-RATE-LIMIT`). Positive matching `vuln_specific` **solo** su exact `CWE-xxx` bonificato + word-boundary regex (`re.escape`) sul **solo titolo canonico** (`id`, più eventuale `name` — nel catalogo ServiceNow `name` è vuoto, il titolo è `id` e la chiave primaria è `sys_id`), **mai** sul campo narrativo `threat`.
  - **`G3` (Bonifica Catalogo `countermeasures.json`)**: rimozione CWE ombrello impropri (`CWE-16`, `CWE-284`, `CWE-285`, `CWE-74`, `CWE-116`, `CWE-287`, `CWE-306`, `CWE-326`, `CWE-798` dai controlli non pertinenti), esclusione `DOM XSS` e protocolli non-HTTP da `CTRL-WAF`, esclusione SQLi/Path Traversal/LFI/XXE/web `.bak`/in-transit (`CWE-89/943/22/98/611/530/319/295/300`) da `CTRL-ENC-REST`, rimozione `"csrf"` da `CTRL-DIG-SIGN`, aggiunta `CWE-776`/`CWE-611` su `CTRL-WAF`/`CTRL-API-GW`/`CTRL-RASP`, pulizia keyword ambigue (`"impersonation"`, `"abuse"`, `"integrity"`, `"tampering"`, `"ssh"`, `"nosql"`, `"backup"`).
  - **`G4` (Assioma Unificato Coerenza `FA-15` + `pertinence_follows_countermeasure` + `COH-R21`)**: un alert `COH-R01A..R21` scatta **iff tutti i lati coinvolti sono `pertinent`**; se almeno un lato è fuori contesto, coesistono con effetto `0.0` sul lato fuori contesto e zero alert. Le 4 domande `IDEA-15` usano `pertinence_follows_countermeasure` garantendo la simmetria 1:1 su `COH-R13..R16`. Aggiungere `COH-R21` (`AV ∈ {L, P}` ↔ `gen_reachability: Dietro Reverse Proxy`) per intercettare downgrade manuali `AV:N→L` in Tab 1.
  - **`G5` (Partizionamento & Allineamento `IDEA-15`)**: partizionare sia `resolved_triage` sia `resolved_cms` in pertinenti vs non pertinenti **prima** di Fase 1, Fase 2 e `compute_priority`; aggiornare `_build_applied_triage_factors` per segnalare `linked_countermeasures` non pertinenti senza messaggi fuorvianti, adottando **Opzione A** (nessuna auto-attivazione mitigante in Tab 3 su controllo fuori contesto).
  - **`G6` (Hardening AppSec & Performance `POST /api/calculate/`)**: lookup primario per `sys_id` con cache `mtime_ns` (`_VULN_INDEX_CACHE`) e regex pre-compilate; quando `vulnerability_id` è fornito, risolvere `catalog_vector` **autoritativamente server-side**; `vulnerability_id` sconosciuto/malformato → **HTTP 400** (fail-closed); non esporre `vulnerability_context` libero sull'API HTTP in MVP (solo parametro Python interno fino a `IDEA-03`); legacy mode retrocompatibile con flag espliciti `pertinence_evaluated: false`, `pertinence_source: "legacy_unverified"`.
  - **`G7` (Backend Single Source of Truth per UI Tab 3)**: `POST /api/calculate/` restituisce `countermeasure_pertinence` (per tutte le 17 contromisure) e `non_pertinent_countermeasures` separato da `applied_mitigations`; `App.vue` consuma il responso backend eliminando il matching duplicato in JS.
  - **`G8` (Zero Hardcoding & No Override Manuale Pertinenza in MVP)**: zero ID contromisure o domande hardcoded in `engine.py`; nessun pulsante *"Forza Pertinente"* nell'MVP (resta l'Override 2LoD governato in Tab 4).
  - **`G9` (Anti-Under-Aggravation & Chiusura Side-Door Tab 2)**: `gen_account_provisioning` con `required_pr: ["L", "H"]` (`catalog_PR OR current_tab1_PR`) + `required_av: ["N", "A"]`; `cloud_public_block` esclude solo outbound/egress/IAM/KMS/logging/MFA (**mai** il generico `"security group"`, preservando gli Inbound SG); aggiunta `CWE-521` (+ keyword weak password) a `CTRL-MFA` e `CTRL-RATE-LIMIT` + esclusione *Missing MFA* da `CTRL-MFA` (chiude sia falso negativo Weak Password sia double-counting Missing MFA); esclusioni estese su `gen_reachability` (non-HTTP, TLS/in-transit, client-side/browser policy `CWE-352/1021/942/1004/1275`, logging, session policy, DNS/mail).
  - **`G10` (Risoluzione Autoritativa Server-Side `triage_family` & Response Simmetrica Tab 2)**: `engine.py` risolve `resolved_triage_family` server-side (esposto in `GET /api/data/` e `POST /api/calculate/`), rigettando con **HTTP 400** mismatch cross-family quando `vulnerability_id` è presente (chiude cross-family spoofing). Espone `triage_question_pertinence` e `non_pertinent_triage_factors` separato da `applied_triage_factors`, segregati in sezione dedicata nel Verbale Markdown e nelle Note AVIT.
  - **`G11` (Audit Offline Deterministico Completo)**: in fase Backend eseguire script di verifica su tutti i record scorable del catalogo (`record × (resolved_triage_family + 16 domande + 17 contromisure)`) prima del gate QA `07`, verificando esplicitamente `CWE-521`, `CWE-306`, *Missing MFA*, Inbound vs Outbound SG, Stored/DOM XSS, NoSQL `CWE-943`, Weak TLS `CWE-326`, Local `AV:L`.
- **Perimetro**:
  - *IN SCOPE (MVP)*: motore server-side unificato di pertinenza Tab 2 + Tab 3 (`G1..G11`), bonifica data-driven `countermeasures.json` + `technical_triage_questions.json`, aggiornamento `coherence_rules.json` (`FA-15` + `COH-R21`), separazione UI Tab 2/Tab 3/Tab 4/Verbale/Note AVIT, suite test backend su tutti i corner case + audit offline completo + build Vite.
  - *OUT OF SCOPE (Follow-up)*: override manuale di pertinenza 2LoD, nuove contromisure oltre le 17 esistenti, `vulnerability_context` HTTP per issue custom (`IDEA-03`), pertinenza parziale/percentuale.
- **Decisioni Confermate dal Product Owner (29/12/2026 — Pronta per Sviluppo Corsia `L`)**:
  1. **Tab 2 UX fuori contesto**: confermato **collasso di default dietro toggle espandibile** *"Mostra anche domande fuori contesto (N)"* (simmetrico al 100% a Tab 3, badge neutro `Fuori contesto · 0.0 impatto`).
  2. **Tab 2 → Tab 3 (`IDEA-15`)**: confermata **Opzione A** — nessuna auto-attivazione in Tab 3 su coppia fuori contesto, con nota inline esplicita in Tab 2 e facoltà manuale di tracciare il controllo in Tab 3 come *"Presente sull'asset — Non mitigante"*.
  3. **API `vulnerability_context`**: confermato **non esposto** via HTTP su `POST /api/calculate/` nell'MVP (solo parametro interno Python finché `IDEA-03` non introduce la persistenza DB server-side).
  4. **Impostazione conservativa 2LoD**: confermati `CTRL-NET-SEG` come `vuln_specific`, esclusione totale di `CTRL-IP-ALLOWLIST` su tutti gli XSS (`CWE-79` incluso Stored) / `UI:R` / CSRF / Clickjacking / CORS / TLS / DNS, e **nessun override manuale di pertinenza** nell'MVP.
- **Stato Implementazione (29/12/2026 — `In Verifica sul Campo`, branch `evo/idea-20-pertinence`)**:
  - Motore autorevole server-side (`G1..G11`), bonifica data-driven JSON (`countermeasures.json`, `technical_triage_questions.json`, `coherence_rules.json` con `COH-R21` e `COH-R08` estesa agli 8 controlli perimetrali), audit offline deterministico su 284/284 record scorable, **Gate indipendente `08 Security Architect` promosso a `VALIDATO`** (incluse ricalibrazioni `D1..D4` e hardening `O1..O5`), integrazione UI Tab 2/Tab 3/Tab 4/Verbale/Note AVIT, 96 test Django verdi (`TC-PERT-01..10`, `TC-UI-13`) e build Vite OK.
- **Criterio di verifica sul campo**:
  - Testare almeno 10 casi reali del catalogo: `SQL Injection` (`CWE-89`) + `CTRL-ENC-REST` (non mitigante, `0.0`) e + `CTRL-IP-ALLOWLIST` (pertinente, `MAV:A`); `SQLi` + `gen_reachability = Accesso Diretto` + `CTRL-WAF` (entrambi pertinenti → scatta `COH-R17`); `IDOR` (`CWE-639`) + `gen_reachability = Accesso Diretto` + `CTRL-WAF` (Tab 3 fuori contesto → `0.0`, zero `COH-R17`, tracciato nel Verbale/AVIT); `DOM Based XSS` (`CWE-79`) + `CTRL-WAF` e `xss_reflection_method` (entrambi fuori contesto, `0.0`); `NoSQL Injection` (`CWE-943`) + `sqli_stacked_queries` (fuori contesto, `0.0`); `CSRF` (`CWE-352`) e `Clickjacking` (`CWE-1021`) + `CTRL-IP-ALLOWLIST` (non mitigante, `0.0`); `Local Privilege Escalation` (`AV:L`) + `CTRL-WAF`/`gen_reachability` (entrambi fuori contesto, `0.0`, zero `COH-R08`); `SQLi` (`catalog_AV: N`) portata manualmente in Tab 1 a `AV:L` + `CTRL-WAF`/`gen_reachability` (pertinenti → scattano `COH-R08`/`COH-R21`); `Weak Password Policy` (`CWE-521`) + `auth_mfa_enforced`/`CTRL-MFA` (entrambi pertinenti → scatta `COH-R13` su contraddizione); `MFA Brute-Forcing` + `auth_mfa_enforced`/`CTRL-MFA` (entrambi fuori contesto → `0.0`, zero `COH-R13`, zero double-counting).

---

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
- **Stato Implementazione (29/12/2026 — `In Verifica sul Campo`, branch `evo/idea-20-pertinence`)**:
  - Motore autorevole server-side (`G1..G11`), bonifica data-driven JSON (`countermeasures.json`, `technical_triage_questions.json`, `coherence_rules.json` con `COH-R21` e `COH-R08` estesa agli 8 controlli perimetrali), audit offline deterministico su 284/284 record scorable, **Gate indipendente `08 Security Architect` promosso a `VALIDATO`** (incluse ricalibrazioni `D1..D4` e hardening `O1..O5`), integrazione UI Tab 2/Tab 3/Tab 4/Verbale/Note AVIT, 96 test Django verdi (`TC-PERT-01..10`, `TC-UI-13`) e build Vite OK.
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
- **Stato Implementazione (29/12/2026 — `In Verifica sul Campo`, branch `evo/idea-20-pertinence`)**:
  - Motore autorevole server-side (`G1..G11`), bonifica data-driven JSON (`countermeasures.json`, `technical_triage_questions.json`, `coherence_rules.json` con `COH-R21` e `COH-R08` estesa agli 8 controlli perimetrali), audit offline deterministico su 284/284 record scorable, **Gate indipendente `08 Security Architect` promosso a `VALIDATO`** (incluse ricalibrazioni `D1..D4` e hardening `O1..O5`), integrazione UI Tab 2/Tab 3/Tab 4/Verbale/Note AVIT, 96 test Django verdi (`TC-PERT-01..10`, `TC-UI-13`) e build Vite OK.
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
- **Stato Implementazione (29/12/2026 — `In Verifica sul Campo`, branch `evo/idea-20-pertinence`)**:
  - Motore autorevole server-side (`G1..G11`), bonifica data-driven JSON (`countermeasures.json`, `technical_triage_questions.json`, `coherence_rules.json` con `COH-R21` e `COH-R08` estesa agli 8 controlli perimetrali), audit offline deterministico su 284/284 record scorable, **Gate indipendente `08 Security Architect` promosso a `VALIDATO`** (incluse ricalibrazioni `D1..D4` e hardening `O1..O5`), integrazione UI Tab 2/Tab 3/Tab 4/Verbale/Note AVIT, 96 test Django verdi (`TC-PERT-01..10`, `TC-UI-13`) e build Vite OK.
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
- **Stato Implementazione (29/12/2026 — `In Verifica sul Campo`, branch `evo/idea-20-pertinence`)**:
  - Motore autorevole server-side (`G1..G11`), bonifica data-driven JSON (`countermeasures.json`, `technical_triage_questions.json`, `coherence_rules.json` con `COH-R21` e `COH-R08` estesa agli 8 controlli perimetrali), audit offline deterministico su 284/284 record scorable, **Gate indipendente `08 Security Architect` promosso a `VALIDATO`** (incluse ricalibrazioni `D1..D4` e hardening `O1..O5`), integrazione UI Tab 2/Tab 3/Tab 4/Verbale/Note AVIT, 96 test Django verdi (`TC-PERT-01..10`, `TC-UI-13`) e build Vite OK.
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
- **Stato Implementazione (29/12/2026 — `In Verifica sul Campo`, branch `evo/idea-20-pertinence`)**:
  - Motore autorevole server-side (`G1..G11`), bonifica data-driven JSON (`countermeasures.json`, `technical_triage_questions.json`, `coherence_rules.json` con `COH-R21` e `COH-R08` estesa agli 8 controlli perimetrali), audit offline deterministico su 284/284 record scorable, **Gate indipendente `08 Security Architect` promosso a `VALIDATO`** (incluse ricalibrazioni `D1..D4` e hardening `O1..O5`), integrazione UI Tab 2/Tab 3/Tab 4/Verbale/Note AVIT, 96 test Django verdi (`TC-PERT-01..10`, `TC-UI-13`) e build Vite OK.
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
- **Stato Implementazione (29/12/2026 — `In Verifica sul Campo`, branch `evo/idea-20-pertinence`)**:
  - Motore autorevole server-side (`G1..G11`), bonifica data-driven JSON (`countermeasures.json`, `technical_triage_questions.json`, `coherence_rules.json` con `COH-R21` e `COH-R08` estesa agli 8 controlli perimetrali), audit offline deterministico su 284/284 record scorable, **Gate indipendente `08 Security Architect` promosso a `VALIDATO`** (incluse ricalibrazioni `D1..D4` e hardening `O1..O5`), integrazione UI Tab 2/Tab 3/Tab 4/Verbale/Note AVIT, 96 test Django verdi (`TC-PERT-01..10`, `TC-UI-13`) e build Vite OK.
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
- **Stato Implementazione (29/12/2026 — `In Verifica sul Campo`, branch `evo/idea-20-pertinence`)**:
  - Motore autorevole server-side (`G1..G11`), bonifica data-driven JSON (`countermeasures.json`, `technical_triage_questions.json`, `coherence_rules.json` con `COH-R21` e `COH-R08` estesa agli 8 controlli perimetrali), audit offline deterministico su 284/284 record scorable, **Gate indipendente `08 Security Architect` promosso a `VALIDATO`** (incluse ricalibrazioni `D1..D4` e hardening `O1..O5`), integrazione UI Tab 2/Tab 3/Tab 4/Verbale/Note AVIT, 96 test Django verdi (`TC-PERT-01..10`, `TC-UI-13`) e build Vite OK.
- **Criterio di verifica sul campo**: Caricare un set reale di finding di un pentest con almeno 1–2 catene note e verificare che il motore le individui senza generare catene teoriche improbabili.

---

### Blocco B — Quick Wins & Debito Tecnico Attivi (Dettaglio Sintetico)

- **`IDEA-09` — Espansione Famiglie Tab 2**: aggiungere famiglie dedicate in `technical_triage_questions.json` per *CSRF / Session Cookies*, *IDOR / Broken Access Control*, *Command Injection / RCE*, *TLS & Cryptography* e *Secrets / Data Storage*.
- **`IDEA-11` — Refactor Modulare `App.vue`**: spezzare il componente monolitico in componenti per Tab + composable condiviso prima di introdurre nuove schermate (System/Data Mapping, Import Excel, Kick-off, Attack Chains).

---

## Proposta di Sequenza Ordinata (Step-by-Step con Verifica sul Campo)

1. **Step 0 (Opzionale, basso rischio — Quick Win)**: `IDEA-11` (modularizzare `App.vue`) + `IDEA-10` (debounce API), così le feature successive si innestano su un frontend pulito e facilmente reversibile.
2. **Step 1 (Governance & Cuore del modello)**: `IDEA-13` (Priority a 6 livelli & Risk SLA Matrix da Req. 20 + 2LoD Override + Caso Speciale ACN L. 90/2024) + `IDEA-14` (Selettore Scenario Operativo Esterno/Destrutturato vs Pentest Strutturato) + `IDEA-01` (Impatto Tecnico + Indice di Probabilità) → verifica sul campo su casi reali (incluso 1 Bug Bounty/Responsible Disclosure e 1 Pentest).
3. **Step 2 (Contesto Asset)**: `IDEA-02` (System Mapping + Data Mapping, inclusa distinzione *Corporate* vs *Customer Product/Service* e *Master* vs *Contenitore*) → verifica sul campo confrontando 2 sistemi diversi.
4. **Step 3 (Flusso Multi-Issue reale)**: `IDEA-03` (Import Excel ServiceNow + persistenza DB) → verifica sul campo con un export reale.
5. **Step 4 (Modalità Pentest)**: `IDEA-04` (Condivisione Live per Ruolo) e poi `IDEA-05` (Parser Minuta di Kick-off) → verifica sul campo in una sessione pentest reale.
6. **Step 5 (Correlazione avanzata)**: `IDEA-06` (Attack Chain Analyzer) → verifica sul campo su un assessment multi-issue completo.
