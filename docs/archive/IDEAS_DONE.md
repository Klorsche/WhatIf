# What If Triage Copilot — Archivio Idee Validate

> Questo file conserva lo storico completo delle `IDEA-XX` in stato **`Validata`** spostate da [`docs/IDEAS_BACKLOG.md`](../IDEAS_BACKLOG.md) per mantenere snello il backlog attivo (risparmio token in lettura).
> **Non leggere questo file** durante il normale sviluppo, salvo necessità storiche esplicite.

---

## Indice Idee Validate

| ID | Titolo | Priorità | Stato |
|---|---|---|---|
| `IDEA-07` | **Bonifica Catalogo Vulnerabilità**: recupero record Cloud e vettori senza prefisso `CVSS:3.0/` + Round-Trip ServiceNow | `P1` | `Validata` |
| `IDEA-08` | **Tracciabilità Completa nel Verbale**: vettore catalogo originario + sotto-label CVSS scelte in Tab 1 | `P2` | `Validata` |
| `IDEA-10` | **Ricerca CWE-xxx in Tab 1 & Debounce/Consolidamento Chiamate `/api/calculate/`** | `P2` | `Validata` |
| `IDEA-12` | **Hardening Pre-Produzione `settings.py`** (env var per `DEBUG`, `SECRET_KEY`, `ALLOWED_HOSTS`, `CORS`) | `P3` | `Validata` |
| `IDEA-13` | **Modello di Priority a 6 Livelli & Risk SLA Matrix (Req. 20 — 2LoD & L. 90/2024 ACN)** + `CTRL-IP-ALLOWLIST` | `P1` | `Validata` |
| `IDEA-15` | **Tab 2 Attivo ↔ Tab 3**: auto-attivazione contromisure da Mitiganti, Aggravanti real-time su score/delta & Reset risposte | `P1` | `Validata` |
| `IDEA-16` | **CVSS Fastweb (Label Custom Aziendali)**: mappatura 1:1 su CVSS 3.1, allineamento ServiceNow & link a mitiganti/aggravanti | `P1` | `Validata` |
| `IDEA-18` | **UI Priority-First, Linguaggio Parlante PM & Note AVIT**: rimozione sigle Environmental in primo piano, associazione 1:1 Esempi→Label Fastweb, allineamento VPN Corporate (`AV:A`) | `P1` | `Validata` |
| `IDEA-19` | **Controllo di Coerenza Cross-Tab (Tab 1 ↔ Tab 2 ↔ Tab 3) & Giustificazione Analista**: alert non bloccanti, salto rapido al Tab, 6 motivazioni (+ Action Item / Altro), tracciamento Verbale & Note AVIT | `P1` | `Validata` |
| `IDEA-20` | **Pertinenza Autorevole Tab 2 & Tab 3 vs Security Issue**: separazione "Vere Incoerenze" vs "Fuori Contesto" (`G1..G11`) + 21 regole *Contraddizione col Finding* (`COH-F01..F14`) | `P1` | `Validata` |
| `IDEA-11` | **Refactor Modulare di `App.vue`**: shell snella (~100 righe), componenti dedicati per Header e Tab 1..4, composables (`useTriageState`, `useTriageApi`, `useCoherence`, `useReportGenerator`) e helper puri | `P2` | `Validata` |
| `IDEA-21` | **Ricalibrazione Modello di Rischio, Coerenza Cross-Tab & Catalogo** (Audit Security Architect: `COH-R03C/D`, `COH-R01C/D`, `COH-F02E`, split cookie `HttpOnly` vs `Secure/SameSite`, `intrinsic_ac`, `UI:R` su 4 record) | `P1` | `Validata` |
| `IDEA-09` | **Espansione Famiglie Domande Triage Tab 2 (100% Data-Driven)**: 5 nuove famiglie (`csrf`, `idor`, `rce`, `tls_crypto`, `secrets_storage`), 10 domande, 13 regole `COH-R*/F*` e suite `TC-IDEA09-01..05` | `P2` | `Validata` |

---

## Schede Storiche Complete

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
- **Decisioni confermate dal Product Owner (28/12/2026)**:
  1. `AV`: confermata la label esatta ServiceNow **`Internet - Fastweb`** → `Network` (`N`).
  2. **Tassonomia primaria + Esempi operativi conservati**: il **CVSS Fastweb** diventa la tassonomia primaria selezionabile in Tab 1 (allineata 1:1 a ServiceNow/Excel con alias esatti inclusi `Minimal –Guest` e `Significant/Dirupted`); le vecchie sotto-label descrittive restano consultabili a video come **esempi operativi di riferimento**.
  3. **Opzione A (Suggerimenti senza automatismi nascosti)**: le label Fastweb in `1. Profilazione & CVSS` generano **spunti di verifica e badge** nei tab successivi usando sempre i **veri titoli dei Tab** e la dicitura pulita **`Mitigazione o aggravante già considerata in 1. Profilazione & CVSS`**.

---

### `IDEA-18` — UI Priority-First, Linguaggio Parlante PM & Note AVIT (Rimozione Sigle Environmental in Primo Piano)
- **Origine**: Feedback sul campo del Product Owner (28/12/2026) durante la verifica live di `IDEA-16`.
- **Obiettivo**:
  1. **Gerarchia Priority-First & Note pronte per AVIT ServiceNow**: mettere in primo piano la Priorità risultante e le giustificazioni parlanti pronte per le note AVIT su ServiceNow.
  2. **Dettaglio Audit in secondo piano**: mantenere CVSS Contextualized, delta e vettore tecnico in area secondaria/discreta.
  3. **Effetto parlante sul contesto**: sostituire le sigle criptiche `MAV/MAC/MPR/MC/MI/MA/MS/CR` con label parlanti (verso mitigante/aggravante e voci del Base Score impattate).

---

### `IDEA-19` — Controllo di Coerenza Cross-Tab (Tab 1 ↔ Tab 2 ↔ Tab 3) & Giustificazione Analista
- **Origine**: Feedback sul campo del Product Owner (29/12/2026) su un caso di *NoSQL Injection* profilato senza dati personali in Tab 1 ma con PII confermate nel DB in Tab 2.
- **Obiettivo & Realizzazione**:
  1. **Catalogo 100% data-driven** (`backend/data/coherence_rules.json` — 24 regole su Tab 1↔2, Tab 1↔3 e Tab 2↔3) valutato in `backend/api/engine.py` (`evaluate_coherence_warnings`, zero ID hardcoded, zero impatto su formule CVSS/Req. 20, guardie `phase1_effective` su R09/R10/R11/R12, `require_profile_modified` su R02 ed esclusione `auth_session` su R09B).
  2. **Segnalazione non bloccante & controllo manuale** (`frontend/src/components/CoherenceWarningBox.vue`, `frontend/src/App.vue`): badge `⚠ N` nella Tab Bar, box contestuali nei Tab 1/2/3/4, salto rapido con evidenziazione della metrica in Tab 1 e pulsante *"Disattiva contromisura"* in Tab 3/4.
  3. **Giustificazione analista & Governance 2LoD**: 6 motivazioni predefinite (con filtraggio `exclude_when_reduces_risk` sui casi in cui una CM Preventiva sta abbassando lo score/Priority, stato distinto ambra `⏳ Action Item aperto`, fallback *"Altro"* sanitizzato `sanitizeSingleLine` min. 20 / max 1000 caratteri, avvertenza anti-elusione 2LoD, firma deterministica anti-piggybacking).
  4. **Verbale Tecnico & Note AVIT**: tracciamento *plain-text* (zero codici raw) nelle Note AVIT + sezione parlante e blocco Audit nel Verbale Tecnico completo.
- **Validazione**: Audit preventivo e post-implementazione `01-cyber-functional-analyst`, suite `07-qa-tester` (`TC-COH-01`..`TC-COH-14`, 85/85 test backend + build Vite), stress-test & hardening `08-security-architect`.
  4. **Associazione 1:1 degli Esempi Operativi alle singole label Fastweb**: collegare ciascuno dei 39 esempi storici alla label Fastweb più pertinente.
  5. **Allineamento policy VPN Corporate (`AV:A`)**: allineata `domain_note` di `VPN` alla policy aziendale Fastweb.

---

### Quick Wins Validati (`IDEA-07`, `IDEA-08`, `IDEA-10`, `IDEA-12`)
- **`IDEA-07` — Bonifica Catalogo Vulnerabilità**: recupero record con `domain: "Cloud"` e vettori privi del prefisso `CVSS:3.0/`, fix mojibake UTF-8 e Round-Trip ServiceNow.
- **`IDEA-08` — Tracciabilità Sotto-Label nel Verbale**: inclusione nel Markdown copiato del vettore originale di catalogo e delle modifiche alle metriche base con sotto-label operative.
- **`IDEA-10` — Ricerca CWE & Debounce API**: ricerca per `CWE-xxx` in Tab 1 e consolidamento watcher `App.vue` con debounce su `/api/calculate/`.
- **`IDEA-12` — Hardening Pre-Produzione `settings.py`** *(commit `2bc79ec`, 29/12/2026)*: `DEBUG`, `SECRET_KEY`, `ALLOWED_HOSTS` e `CORS_ALLOWED_ORIGINS` spostati su variabili d'ambiente in `backend/config/settings.py` e `docker-compose.yml` con default sicuri (`DEBUG=False`, nessun wildcard `*`, test `TC-SEC-03`).

---

### `IDEA-13` — Modello di Priority a 6 Livelli & Risk SLA Matrix (Req. 20 — 2LoD & L. 90/2024 ACN) + `CTRL-IP-ALLOWLIST`
- **Commit / Verifica**: `261eec5` (29/12/2026) — Gate indipendente `08-security-architect` superato (`VALIDATO CON OSSERVAZIONI`), 70/70 test (`TC-PRI-01`..`TC-PRI-26`), build Vite verde e smoke test E2E nel browser superato.
- **Cosa è stato realizzato**:
  1. **Matrice data-driven a 6 livelli & Risk SLA** (`backend/data/priority_sla_matrix.json`, nessun livello/SLA hardcoded): `P1 - Emergency` (7 gg), `P2 - Urgent` (15 gg), `P3 - Critical` (30 gg), `P4 - High` (3 mesi), `P5 - Medium` (6 mesi), `P6 - Low` (12 mesi), in sostituzione totale di `P1`–`P4` su API, UI, Note AVIT e Verbale.
  2. **Rischio puramente tecnico**: ITW e Attack Chain sono tracciati solo come note informative nel Verbale senza alterare la Priority (nessun double counting).
  3. **Regole calibrate con Security Architect & PO**:
     - Impatto Critico = ≥2 pilastri C/I/A `H`, oppure ≥1 `H` con severità pre-mitigazione ≥ 9.0, oppure ≥1 `H` su asset pubblico senza autenticazione; le mitigazioni scendono sotto Critico solo se portano C/I/A sotto `H`.
     - Controlli compensativi L7 (`MAC:H`, es. WAF/API-GW/Reverse Proxy) mitigano al massimo fino a `P3 - Critical` (30 gg), mai `P4 - High`; `CTRL-MFA` (`priority_requires_authenticated_base: true`) non abbassa mai endpoint `PR:N`.
     - Non immediatamente sfruttabile (`P4 - High`) = `PR:H`, `AC:H` intrinseco, `UI:R`, `not_exposed`, `AV:L/P`, o `restricted_internal` con auth/`AV:A`. Su `wide_internal` con `AV:A` e `PR:N` resta `P3 - Critical`.
     - Autenticazione derivata da `PR`; **Self-Registration Pubblica** gestita come aggravante in Tab 2 (`gen_account_provisioning` → `MPR:N`).
     - Asset ibrido/dubbio → `Corporate` (helper data-driven in UI); software vulnerabile non exploitabile → `P6 - Low`.
  4. **Compliance ACN (L. 90/2024) & Override 2LoD**: floor `P2 - Urgent` (Emergency vince se applicabile), lock server-side e UI su esposizione `Pubblica` con avviso `"ACN segnala solo tematiche su asset esposti"`, downgrade sotto `P2` bloccato salvo spunta esplicita **Deroga formale ACN approvata** (`[DEROGA FLOOR NORMATIVO ACN L. 90/2024]` nel Verbale); Override 2LoD su qualsiasi livello con motivazione obbligatoria ≥ 20 caratteri sanitizzata.
  5. **Nuova Contromisura `CTRL-IP-ALLOWLIST`** (`MAV:A`, L3/L4 su IP sorgente reale, catalogo a **17 contromisure**): ortogonale a VPN (`AV:A`) e controlli L7, conservativa (`9.8 → 8.8`).

---

### `IDEA-20` — Pertinenza Autorevole Tab 2 & Tab 3 rispetto alla Security Issue: "Vere Incoerenze" vs "Fuori Contesto" & Contraddizioni col Finding
- **Origine**: Richiesta Product Owner (29/12/2026) — chiudere il gap architetturale in cui la pertinenza era solo un filtro visivo nel Frontend, portando una valutazione autorevole, deterministica e data-driven nel Backend (Tab 2 + Tab 3) con separazione netta tra vere incoerenze di triage, voci fuori contesto (`0.0` impatto, zero falsi allarmi) e contraddizioni esplicite col finding stesso.
- **Cosa è stato realizzato**:
  1. **Bonifica Data-Driven Cataloghi (`G1..G3`, `G8`, `G9`)**: `applicability_scope` (`universal` su `CTRL-SIEM`, `network_exposure` su `CTRL-IP-ALLOWLIST`, `vuln_specific` sui restanti 15), `required_av: ["N", "A"]` sugli 8 controlli perimetrali/rete, guardie `G1` anti-over-mitigation su `CTRL-IP-ALLOWLIST`, simmetria 1:1 `pertinence_follows_countermeasure` sulle 4 domande `IDEA-15`, regole chirurgiche Tab 2 (`gen_reachability`, `gen_account_provisioning`, `cloud_public_block`, `sqli_stacked_queries`, `xss_reflection_method`, `xss_cookie_flags`), `allow_threat_fallback: false` su `xss`/`sqli`/`ssrf`.
  2. **Motore Autorevole Server-Side & Hardening HTTP (`G4..G7`, `G10`)**: indice catalogo O(1) con cache `mtime_ns` (`load_vulnerability_catalog_index` / `resolve_vulnerability_by_id`), risoluzione autorevole `resolved_triage_family` (esposta su `GET /api/data/` e `POST /api/calculate/`), fail-closed HTTP 400 su `vulnerability_id` ignoto/malformato, `vulnerability_context` rifiutato su HTTP (PO #3), override autoritativo `catalog_vector`, blocco cross-family spoofing, partizionamento pre-Fase 1/Fase 2/Priority/Coerenza (Assioma Unificato `FA-15`).
  3. **Coerenza Estesa & Contraddizioni col Finding**: aggiunta `COH-R21` (`AV:L/P` ↔ `Reverse Proxy`), estesa `COH-R08` a tutti gli 8 controlli `required_av`, introdotte **21 regole data-driven `finding_contradiction` (`COH-F01..F14`)** su **69 Security Issue distinte** (HttpOnly / Token-Based Refresh Token, Missing MFA / Admin MFA / MFA Brute-Forcing inversa, No Logging / Local Log / SIEM, Account Lockout / Rate Limit, WAF Bypass / Reverse Proxy, CSP / Security Headers, NACL / Firewall / Egress / Segregation, Hardening, TLS / PFS / mTLS / OCSP / HSTS, Unencrypted Storage, JWT / Signature / SRI / Firmware / DNSSEC, Insecure AWS IMDS, Self-Registration, PAM vs Root / Default / Hardcoded Secrets).
  4. **Frontend UI, Verbale Markdown & Note AVIT (`PO #1..#4`)**: consumo Single Source of Truth dal Backend (`vulnerability_id` sempre inviato), collasso domande fuori contesto dietro toggle espandibile (`Mostra anche domande fuori contesto (N)`), Opzione A su `IDEA-15` (nessuna auto-attivazione su coppie fuori contesto), badge neutri (`Fuori contesto · 0.0 impatto` / `Presente sull'asset · Non mitigante (0.0)`), sezioni neutre segregate in Tab 4 / Verbale / Note AVIT e scope dedicato `Contraddizione col Finding`.
- **Validazione**: Audit offline deterministico completo su **284/284 record scorable (`G11`)**, **Gate indipendente `08-security-architect` `VALIDATO`** (con ricalibrazioni `D1..D4` e hardening `O1..O5`), **97/97 test backend Django VERDI** (`TC-PERT-01..11`, `TC-UI-13`), build Vite verde (`298 modules`) e **10/10 casi E2E superati nel browser integrato** (30/12/2026).

---

### `IDEA-11` — Refactor Modulare di `App.vue` (Componenti per Tab, Composables & Helper Puri)
- **Commit / Verifica**: `fb5f057` (31/12/2026) — Refactor 100% behavior-preserving validato su build Vite produzione, suite Django e flussi UI Tab 1..4.
- **Cosa è stato realizzato**:
  1. **Shell `App.vue` ridotta a ~100 righe**: puro layout e orchestrazione dei tab, eliminando il monolite da 120 KB.
  2. **Componenti UI isolati** (`frontend/src/components/`): `TriageHeader.vue`, `Tab1CvssProfile.vue`, `Tab2TriageQuestions.vue`, `Tab3Countermeasures.vue`, `Tab4SummaryReport.vue` (affiancati a `CoherenceWarningBox.vue`).
  3. **Composables & Utilities** (`frontend/src/composables/`, `frontend/src/utils/`): `useTriageState.js`, `useTriageApi.js` (debounce `120 ms`), `useCoherence.js`, `useReportGenerator.js` (Verbale Markdown e Note AVIT) e `triageFormatters.js`.

---

### `IDEA-21` — Ricalibrazione Modello di Rischio, Coerenza Cross-Tab & Catalogo (Audit Security Architect)
- **Commit / Verifica**: `fb5f057` (31/12/2026) — Suite test Django estesa e verde, build Vite OK e chiarimento etichette Priority/SLA in UI.
- **Cosa è stato realizzato**:
  1. **Coerenza Cross-Tab (`coherence_rules.json`)**: aggiunte `COH-R03C` (`PR:N ↔ Area Riservata`, `reduces_risk_warning: true`), `COH-R03D` (`PR:N ↔ Richiede Autenticazione Standard`), `COH-R01C` (`C:N/L ↔ xss_cookie_flags LocalStorage/senza HttpOnly`), `COH-R01D` (`C:N/L ↔ cloud_encryption Nessuna Cifratura`), `COH-F02E` (double counting `Missing MFA / CWE-308 ↔ Nessun MFA`); estesa `COH-R09A` con `CTRL-HARDENING`; allineata `COH-F01` alla nuova label `"HttpOnly Attivo (Sessione protetta da lettura JS)"`.
  2. **Domande Triage & Tassonomia (`technical_triage_questions.json`, `cvss_submetrics.json`)**: `xss_cookie_flags` focalizzata su `HttpOnly / LocalStorage` (nuova opzione neutra `0.0`, `"html injection"` escluso, guidance `fetch()`/`XHR`); nuova domanda separata `auth_cookie_transport_samesite` in `auth_session` per `Secure` e `SameSite` (esclusa su XSS/SQLi/SSRF); `cloud_encryption[Nessuna Cifratura]` cambiata da `MC:H` a `CR:H` (inerte su `C:N`, aggiornate le 3 voci `C:H` in `cvss_submetrics.json`).
  3. **Motore, Catalogo ServiceNow & UI (`engine.py`, `sn_vul_app_vul_entry_cleaned.json`)**: `intrinsic_ac = base_metrics["AC"]` in `compute_priority()`; correzione `UI:N → UI:R` (e `cvss_base_score` ricalcolato con `CVSS3`) sui 4 record `DOM Based Cross-Site Scripting`, `CORS Configuration`, `Insecure Cross-Domain Policy`, `Overly Permissive Flash Cross-domain Policy`; banner informativo non bloccante per vettori `0.0` non profilati in `Tab1CvssProfile.vue` e `Tab4SummaryReport.vue`.

---

### `IDEA-09` — Espansione Famiglie Domande Triage Tab 2: CSRF, IDOR, RCE, TLS, Secrets
- **Origine**: Roadmap Onda 0 (31/12/2026) — valorizzare il motore di pertinenza `IDEA-20` con 5 nuove famiglie dedicate 100% data-driven (zero modifiche a `engine.py`, Vue e `cvss_submetrics.json`).
- **Cosa è stato realizzato**:
  1. **5 nuove famiglie in `backend/data/technical_triage_questions.json`** (`allow_threat_fallback: false`, posizionate prima di `generic`; catalogo portato a **11 famiglie / 27 domande / 73 opzioni**): `csrf` (4 record), `idor` (6 record, con esclusioni `idor_object_id_entropy` sui 4 finding BAC senza object ID), `rce` (5 record), `tls_crypto` (11 record, con esclusioni `tls_weak_channel_scope` sui 5 finding offline/browser), `secrets_storage` (12 record, preservando fix `D1` su `Hardcoded Secrets`). Zero cannibalizzazione sulle famiglie preesistenti (`auth_session=60`, `cloud_misconfig=8`, `xss=11`, `sqli=2`, `ssrf=2`; `generic` da 201 a 163).
  2. **13 nuove regole in `backend/data/coherence_rules.json`** (totale **64 regole**): `COH-R01E/F`, `COH-R02B/C`, `COH-R03E/E-LOW/F`, `COH-R05C/D`, `COH-R07C` e 3 nuove contraddizioni dirette col finding (`COH-F15` CSRF, `COH-F16` cross-customer IDOR, `COH-F17` Reused Secrets / Production Data Leakage).
  3. **Gate `08-security-architect` & Test (`backend/api/tests.py`)**: recepita ricalibrazione bloccante su `rce_runtime_confinement` (rimosso `MS:U` così da preservare `MS:C` in combo con `rce_post_exploitation_reach`, `9.0 Critical` / `P3`) e osservazione B2 (`tls_channel_data_sensitivity` in `COH-R01E/F`); suite `TC-IDEA09-01..05` verde (`103/103` test Django + build Vite OK).
