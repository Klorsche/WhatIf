# What If Triage Copilot — QA Test List Vivente

> **Documento vivente di Quality Assurance** — Catalogo strutturato e persistente dei test di regressione e accettazione.
> Ogni nuova feature deve **estendere** questo elenco con nuovi ID stabili `TC-*` e corrispondenti test automatici in [`backend/api/tests.py`](../backend/api/tests.py). **Non eliminare mai test di regressione passati senza motivazione esplicita.**

## Legenda
- **Automazione**:
  - `Auto`: coperto da test eseguibile in `backend/api/tests.py` (`python manage.py test api -v 2`).
  - `Statico`: verificato tramite analisi statica / audit codice / script PowerShell sul repository.
  - `Manuale`: verifica interattiva E2E in browser (o build Vite `npm run build`).
- **Stato**:
  - `PASS`: verificato conforme (suite Docker / audit codice e dati / build Vite).
  - `PASS (pre-Docker)`: verifica statica su codice/dati conforme; in attesa di conferma finale nella run Docker del PM (suite Django + build Vite).
  - `IN VERIFICA`: test case nuovo o aggiornato per il ciclo corrente (`IDEA-08`), in attesa di copertura automatica (`07-qa-tester`) ed esecuzione nella run Docker finale del PM.
  - `FAIL`: difetto o violazione requisito rilevata.
  - `WARN`: conforme per sviluppo locale, con nota di hardening per pre-produzione.

---

## Ultima Esecuzione di Verifica (Docker + Audit Statico)
- **Baseline chiusa (Blocco Fondamenta + `FA-01`..`FA-05`)**:
  - **Backend Django (`docker exec whatif-backend-1 python manage.py test api -v 2`)**: **25/25 PASS (`OK` in 0.296s)** + `+1` test automatico `TC-SEC-03` (totale baseline: **26 test**).
  - **Frontend Vite (`docker exec whatif-frontend-1 npm run build`)**: **PASS** (`✓ 297 modules transformed`, build completata in `1.45s`).
- **Ciclo chiuso (`IDEA-07` — Bonifica Catalogo Vulnerabilità & Round-Trip ServiceNow, `FA-07-01..05`) — VERDETTO `PASS`**:
  - **Backend Django (`docker exec whatif-backend-1 python manage.py test api -v 2`)**: **29/29 eseguiti PASS + 1 skip container (`TC-UI-07` già verificato staticamente su host) su 30 test totali (`OK` in 0.354s)**.
  - **Frontend Vite (`docker exec whatif-frontend-1 npm run build`)**: **PASS** (`✓ 297 modules transformed`, build completata in `1.60s`).
  - **Smoke Test Live API (`GET /api/data/`)**: **275** vulnerabilità valide servite live (inclusi i 6 record `Cloud` `po_approved_baseline` con `threat` popolato e metadati round-trip ServiceNow `source_id_raw`/`source_aliases`/`cvss_vector_raw`).
- **Ciclo chiuso (`IDEA-08` — Tracciabilità Completa nel Verbale & Tab 4, `FA-08-01..05`) — VERDETTO `PASS`**:
  - **Backend Django (`docker exec whatif-backend-1 python manage.py test api -v 2`)**: **31/31 eseguiti PASS + 2 skip container (`TC-UI-07`, `TC-UI-08` già verificati staticamente su host) su 33 test totali (`OK` in 0.447s)**.
  - **Frontend Vite (`docker exec whatif-frontend-1 npm run build`)**: **PASS** (`✓ 297 modules transformed`, build completata in `1.45s`).
  - **Smoke Test Live API (`POST /api/calculate/`)**: verificato `catalog_score=9.1 → original_score=8.1 → real_risk_score=7.1`, `profile_delta=-1.0`, `countermeasure_delta=-1.0`, `total_delta=-2.0`, `base_metric_changes=[{'metric': 'AV', 'from': 'N', 'to': 'A'}]`.

---

## 1. Integrità Dati & Single Source of Truth (`TC-DATA-*`)

| ID | Requisito / Origine | Descrizione & Precondizioni / Input | Risultato Atteso | Automazione | Stato |
|---|---|---|---|---|---|
| `TC-DATA-01` | Fondamenta (SSoT) | Verifica posizionamento esclusivo dei 5 JSON (`sn_vul_app_vul_entry_cleaned.json`, `countermeasures.json`, `cvss_submetrics.json`, `context_questions.json`, `technical_triage_questions.json`) in `backend/data/`. | Tutti e 5 i JSON esistono in `backend/data/`; **zero duplicati** in root repository, `backend/` o `frontend/src/assets/`. | `Auto` + `Statico` | `PASS` |
| `TC-DATA-02` | Fondamenta (Schema) | Validazione sintassi UTF-8 JSON e integrità strutturale di tutti e 5 i file in `backend/data/`. | JSON valido per tutti i file; `countermeasures.json` contiene 16 controlli con ID univoci, `type` in `{Preventive, Detective}`, `modified_metrics` validi (vuoti per Detective, nessun azzeramento a `N` per Preventive) e `match_keywords` non vuoti; `technical_triage_questions.json` contiene 6 famiglie (inclusa `generic`), 15 domande con ID univoci e `posture` in `{Mitigante, Aggravante, Neutro}`; `cvss_submetrics.json` copre tutte le 8 metriche base (`AV..A`). | `Auto` + `Statico` | `PASS` |
| `TC-DATA-03` | Fondamenta (CVSS) + `IDEA-07` | Validazione rigorosa vettori CVSS 3.0/3.1 tramite `is_valid_cvss3_vector()` su input validi, incompleti, malformati (`CVSS:3.0////////`), narrativi, vuoti o `None`. | Accetta solo vettori `CVSS:3.0/` o `CVSS:3.1/` con tutte le 8 metriche base parsabili da `CVSS3`. Sul dataset bonificato (284 record totali), filtra esattamente **275 record validi** (`185` `servicenow_native`, `82` `servicenow_normalized`, `2` `servicenow_truncated_reconstructed`, `6` `po_approved_baseline`) scartando esattamente **9** record `servicenow_unscorable`. | `Auto` | `PASS` |
| `TC-DATA-04` | Fondamenta (CWE) | Normalizzazione campo `cwe_id` tramite `normalize_cwe_id()` su formati `cwe-79`, `CWE-89`, sys_id esadecimale 32-char ServiceNow e stringa vuota. | `cwe-79` → `('CWE-79', None)`; sys_id hex 32-char → `('', '<sys_id>')` spostato in `cwe_sys_id`; nessun hex 32-char esposto in `cwe_id` sui record validi (baseline: 89 normalizzati, 96 vuoti su 185). | `Auto` | `PASS` |
| `TC-DATA-05` | Fondamenta (Sanitizzazione) + `IDEA-07` | Sanitizzazione testi tramite `sanitize_text_field()` e `clean_vulnerability_record()` su HTML inline (`<p>`, `<br/>`, `<ul>`, `<li>`, `<div>`) e entità (`&#39;`, `&quot;`, `&amp;`, `&nbsp;`, `&lt;`, `&gt;`), verificando anche la preservazione di delimitatori non-HTML (es. `<\|im_start\|>`). | Zero tag HTML residui e zero entità HTML residue (`&#39;`, `&quot;`, ecc.) nei campi `id`, `threat`, `mitigation_description` di tutti i **275 record validi**; preservato `<\|im_start\|>` in `ChatML Role Injection`. | `Auto` | `PASS` |
| `TC-DATA-06` | `IDEA-07` (`FA-07-01`, `FA-07-02`) | Quadratura catalogo bonificato `sn_vul_app_vul_entry_cleaned.json`: conteggi per `cvss_vector_source`, coerenza score dei 6 record `Cloud` (`po_approved_baseline`) e dei 2 record Cat. D (`servicenow_truncated_reconstructed`), assenza mojibake UTF-8 nei campi bonificati. | Esattamente **284** record totali: **275** validi per `CVSS3` (`185` `servicenow_native`, `82` `servicenow_normalized`, `2` `servicenow_truncated_reconstructed`, `6` `po_approved_baseline`) e **9** `servicenow_unscorable` scartati; tutti e 6 i record `Cloud` hanno `threat` non vuoto e `CVSS3(cvss_vector).base_score == float(cvss_base_score)`; i 2 record Cat. D hanno base score `7.5` e `9.1`; **0 mojibake UTF-8** (`â€`, `Ã`, `Â`, `\uFFFD`) nei campi bonificati (`id`, `threat`, `mitigation_description`). | `Auto` + `Statico` | `PASS` |
| `TC-DATA-07` | `IDEA-07` (`FA-07-05`) | Round-Trip lossless ServiceNow: metadati di provenienza (`source_id_raw`, `source_aliases`, `cvss_vector_raw`, `cvss_vector_source`, `cvss_vector_note`, `cwe_sys_id`), helper `canonicalize_lookup_key()`, `resolve_vulnerability_record()` e `get_servicenow_roundtrip_keys()`. | `canonicalize_lookup_key()` idempotente; `resolve_vulnerability_record()` esegue 4 passate prioritarie (`sys_id`, `source_id_raw`, `id`, `source_aliases`/canonico) con guardia su `sys_id == ""` (query vuota non matcha mai i 6 record `Cloud`); `get_servicenow_roundtrip_keys()` preserva `cvss_vector_raw == ""` sui 6 record `Cloud` e le stringhe mojibake originali sui 2 record `Usersâ€™...` e `Host Header Injection â€“ ...`. | `Auto` | `PASS` |

---

## 2. Motore CVSS Data-Driven (`TC-ENG-*`)

| ID | Requisito / Origine | Descrizione & Precondizioni / Input | Risultato Atteso | Automazione | Stato |
|---|---|---|---|---|---|
| `TC-ENG-01` | Fondamenta (Data-Driven) | Caricamento dinamico delle contromisure da `backend/data/countermeasures.json` tramite `load_countermeasures_map()` e ispezione sorgente di `backend/api/engine.py`. | Mappa di 16 contromisure caricata da JSON con cache su `mtime`; **zero ID `CTRL-*` hardcoded** in `backend/api/engine.py`. | `Auto` + `Statico` | `PASS` |
| `TC-ENG-02` | Fondamenta (Modello Conservativo) | Applicazione di `CTRL-PREP-STMT` su vettore SQLi critico `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` (Base `9.8`) e controllo su tutto il catalogo contromisure. | Applica `MAC:H/MI:L`, riduce lo score mantenendolo `> 0.0`, non imposta mai `MC:N`, `MI:N` o `MA:N` su nessun controllo del catalogo attuale. | `Auto` | `PASS` |
| `TC-ENG-03` | Fondamenta (Anti-Peggioramento) | Guardia anti-peggioramento metriche: (a) vettore con `A:N` + `CTRL-DDOS` (`MA:L`); (b) vettore con `AV:L` + `CTRL-NET-SEG` (`MAV:A, MAC:H`). | (a) `MA:L` NON viene applicato e `real_risk_score == original_score`; (b) `MAV:A` NON viene applicato su `AV:L` (si applica solo `MAC:H`). In generale `real_risk_score <= original_score`. | `Auto` | `PASS` |
| `TC-ENG-04` | Fondamenta (Merge Commutativo) | Selezione multipla di contromisure che incidono sulla stessa metrica in ordini inversi (`["CM-STRONG", "CM-WEAK"]` vs `["CM-WEAK", "CM-STRONG"]`) e gestione duplicati/ID sconosciuti. | Risultato identico indipendentemente dall'ordine (`modified_vector` canonico `MAV..MA` e `real_risk_score` identici); vince sempre la mitigazione più forte; ID duplicati deduplicati, ID ignoti ignorati senza eccezioni. | `Auto` | `PASS` |
| `TC-ENG-05` | `FA-03` (`CTRL-NET-SEG`) | Semantica FIRST CVSS 3.1 per `CTRL-NET-SEG`: `modified_metrics == {"MAV": "A", "MAC": "H"}` (mai `MUI:R`), testato su `AV:N` e `AV:L`. | Su `AV:N` applica `/MAV:A/MAC:H` e riduce lo score; su `AV:L` applica solo `/MAC:H` senza peggiorare `AV:L`; `MUI:` mai presente nel vettore modificato. | `Auto` | `PASS` |
| `TC-ENG-06` | `FA-03` (`CTRL-RATE-LIMIT`) | Semantica FIRST CVSS 3.1 per `CTRL-RATE-LIMIT`: `modified_metrics == {"MAC": "H", "MA": "L"}`, testato su vettore ATO (`A:N`) e vettore DoS (`A:H`). | Su ATO (`A:N`) applica `/MAC:H`, omette `MA:L` e riduce comunque lo score; su DoS (`A:H`) applica `/MAC:H/MA:L` e riduce lo score. | `Auto` | `PASS` |
| `TC-ENG-07` | Fondamenta (Detective) | Applicazione di soli controlli Detective (`CTRL-EDR`, `CTRL-SIEM`) su vettore critico `9.8`. | `real_risk_score == original_score`, `modified_vector == original_vector`, `applied_mitigations` riporta entrambi i controlli con effetto `Controllo Detective (0.0 variazione CVSS)`. | `Auto` | `PASS` |
| `TC-ENG-08` | Fondamenta (Coerenza Rating) | Coerenza di `severity_rating` rispetto a `real_risk_score` su tutte le fasce CVSS (`None`, `Low`, `Medium`, `High`, `Critical`), inclusa mitigazione fino a `0.0`. | `severity_rating == score_to_severity(real_risk_score)` in tutti i casi (`0.0` → `None`, `0.1–3.9` → `Low`, `4.0–6.9` → `Medium`, `7.0–8.9` → `High`, `9.0–10.0` → `Critical`). | `Auto` | `PASS` |
| `TC-ENG-09` | `FA-04` (Action Guidance Onesta) | Verifica di `action_priority` e `action_guidance` con `original_score == 0.0`, senza contromisure, con soli controlli Detective, e con riduzioni Preventive su tutte le fasce. | `original_score == 0.0` → `P4 - Informational / None`; senza riduzione preventiva (nessun CM o solo Detective) non dichiara mai mitigazioni attive/compensative (`contromisure attive`, `compensative`, `difese attive` assenti); con riduzione preventiva distingue correttamente stato mitigato vs non mitigato. | `Auto` | `PASS` |
| `TC-ENG-10` | `IDEA-08` (`FA-08-01`, `FA-08-02`) | Calcolo `catalog_base_score`/`catalog_severity_rating` in `clean_vulnerability_record()` (inclusi vettori invalidi) e diff/delta in `calculate_real_risk(..., catalog_vector_str=...)`: (a) attenuazione Tab 1 (`AV: N → A`) + Tab 3 (`CTRL-ENC-REST`); (b) catalogo `CVSS:3.0/` invariato vs `CVSS:3.1/` Tab 1; (c) aggravamento Tab 1 (`C: L → H`, `profile_delta == +2.2`) + mitigazione parziale Tab 3 (`CTRL-RATE-LIMIT`, `countermeasure_delta == -1.6`). | `clean_vulnerability_record()` popola `catalog_base_score` e `catalog_severity_rating` via `CVSS3()` (`None`/`""` su vettori invalidi) senza sovrascrivere `cvss_base_score` ServiceNow; (a) `is_profile_modified == True`, `base_metric_changes` in ordine canonico `AV..A`, `profile_delta < 0`, `countermeasure_delta < 0`, `total_delta == round(real - catalog, 1)`; (b) `is_profile_modified == False`, `base_metric_changes == []`, `profile_delta == 0.0` (mai `-0.0`); (c) `total_delta == +0.6`. | `Auto` | `PASS` |

---

## 3. Endpoint REST API (`TC-API-*`)

| ID | Requisito / Origine | Descrizione & Precondizioni / Input | Risultato Atteso | Automazione | Stato |
|---|---|---|---|---|---|
| `TC-API-01` | Fondamenta (API Data) + `IDEA-07` | `GET /api/data/` | HTTP 200; JSON contiene **275** `vulnerabilities` (su 284 totali: `185` `servicenow_native`, `82` `servicenow_normalized`, `2` `servicenow_truncated_reconstructed`, `6` `po_approved_baseline`; 9 `servicenow_unscorable` esclusi; tutte con CVSS valido, nessun `cwe_id` hex 32-char, testi puliti e metadati round-trip), 16 `countermeasures`, `cvss_submetrics`, `context_questions`, `technical_triage_questions`. | `Auto` | `PASS` |
| `TC-API-02` | Fondamenta (API Calculate) | `POST /api/calculate/` con `cvss_vector` valido, `active_countermeasures` miste (`CTRL-WAF`, `CTRL-SIEM`) e `technical_answers`. | HTTP 200; ritorna `original_score`, `real_risk_score`, `contextualized_severity_score`, `severity_rating`, `modified_vector` (`/MAC:H/MA:L`), `applied_mitigations`, `action_priority`, `action_guidance`, ed echeggia `technical_answers`. | `Auto` | `PASS` |
| `TC-API-03` | Fondamenta (Retrocompatibilità) | `POST /api/calculate/` con campo legacy `context_answers` (senza `technical_answers`), e verifica precedenza quando entrambi sono presenti. | HTTP 200; con solo `context_answers` popola `technical_answers` col suo valore; con entrambi vince `technical_answers`. | `Auto` | `PASS` |
| `TC-API-04` | Fondamenta (Validazione Input) | `POST /api/calculate/` senza `cvss_vector`, con `cvss_vector` vuoto o malformato (`CVSS:3.0////////`, metriche mancanti). | HTTP 400 con campo `error` esplicativo. | `Auto` | `PASS` |
| `TC-API-05` | Fondamenta (Endpoint Ausiliari) | `GET /api/submetrics/` e `GET /api/context-questions/`. | HTTP 200 con struttura JSON valida per submetrics (`metrics` con `AV..A`) e context questions (`questions`). | `Auto` | `PASS` |
| `TC-API-06` | `IDEA-08` (`FA-08-01`, `FA-08-02`) | Contratto REST `IDEA-08`: (a) `GET /api/data/` su tutti i 275 record validi; (b) `POST /api/calculate/` con `catalog_vector` omesso/`None`, invalido (`""`, `123`, `"INVALID"`) e valido. | `GET /api/data/` espone `catalog_base_score` e `catalog_severity_rating` coerenti con `CVSS3()` su tutti i 275 record validi senza sovrascrivere `cvss_base_score`; `POST /api/calculate/` con `catalog_vector` omesso/`None` è retrocompatibile (HTTP 200, `is_profile_modified == False`); con `catalog_vector` invalido restituisce HTTP 400; con `catalog_vector` valido restituisce HTTP 200 con tutti i 9 nuovi campi (`original_severity_rating`, `catalog_vector`, `catalog_score`, `catalog_severity_rating`, `base_metric_changes`, `is_profile_modified`, `profile_delta`, `countermeasure_delta`, `total_delta`). | `Auto` | `PASS` |

---

## 4. Matching Famiglie Triage (Tab 2) e Contromisure (Tab 3) (`TC-MATCH-*`)

| ID | Requisito / Origine | Descrizione & Precondizioni / Input | Risultato Atteso | Automazione | Stato |
|---|---|---|---|---|---|
| `TC-MATCH-01` | `FA-01` (Tab 2 — True Positives & Pass 1) | Simulazione `detectedFamily` sui 185 record validi per le famiglie `xss`, `sqli`, `ssrf`, `auth_session`, e verifica che vulnerabilità di storage/upload (`Insecure Secrets Storage`, `Secrets in Plain Text`, `Uploaded File Types Not Restricted`) non finiscano in `auth_session`. | `Reflected/Stored/DOM Cross-Site Scripting`, `Stored HTML Injection` → `xss`; `SQL Injection`, `NoSQL Injection` → `sqli`; `Server-Side Request Forgery`, `Insecure AWS IMDS Configuration` → `ssrf`; `Authentication Bypass`, `Account Takeover (ATO)...`, `JWT Missing Signature Verification`, `SAML/OAuth Misconfiguration` → `auth_session`; storage/upload NON in `auth_session`. | `Auto` + `Statico` | `PASS` |
| `TC-MATCH-02` | `FA-01` (Tab 2 — Zero Falsi Positivi Residui) | Audit sull'intero catalogo dei 185 record per verificare l'assenza di falsi positivi di famiglia triage in Pass 2 (`auth_session` su vulnerabilità crittografiche/TLS/CSRF). | `Deprecated Public Key Length`, `Lack of Perfect Forward Secrecy (PFS)` e `CSRF Token Misconfiguration` NON vengono classificate in `auth_session` (verificato dopo specializzazione delle `match_keywords` in `technical_triage_questions.json`). | `Auto` + `Statico` | `PASS` |
| `TC-MATCH-03` | `FA-02` (Tab 3 — True Positives) | Simulazione `matchedCountermeasures` sui 185 record validi per verificare la pertinenza dei controlli chiave sulle principali famiglie. | `SQL Injection` → `CTRL-WAF`, `CTRL-RASP`, `CTRL-PREP-STMT`, `CTRL-SIEM`; `XSS` → `CTRL-WAF`, `CTRL-CSP`, `CTRL-SIEM`; `SSRF` → `CTRL-NET-SEG`, `CTRL-SIEM`; `Denial of Service Attack` → `CTRL-DDOS`, `CTRL-RATE-LIMIT`, `CTRL-SIEM`; `Clickjacking` → `CTRL-CSP`, `CTRL-SIEM`; `Weak TLS Configuration` → `CTRL-ENC-TRANSIT`, `CTRL-SIEM`; `Insecure Password Storage` include `CTRL-ENC-REST`. | `Auto` + `Statico` | `PASS` |
| `TC-MATCH-04` | `FA-02` (Tab 3 — Zero Falsi Positivi Residui) | Audit sull'intero catalogo dei 185 record per verificare l'assenza di falsi positivi nelle `match_keywords` di `countermeasures.json`, con focus su `CTRL-MFA`, `CTRL-RATE-LIMIT`, `CTRL-API-GW`, `CTRL-ENC-REST`, `CTRL-ENC-TRANSIT`. | Tutti i 13 falsi positivi eliminati senza regressioni di recall: `NoSQL Injection` non matcha `CTRL-MFA`; `Insecure Password Storage` non matcha `CTRL-RATE-LIMIT`; `Source Map Files Present` e `Hardcoded/Reused/Displayed Secrets` non matchano `CTRL-API-GW` (6/6 match pertinenti); `Login Form` / `HTTP Basic` non matchano `CTRL-ENC-REST`; `Insecure Secrets Storage` non matcha `CTRL-ENC-TRANSIT`. | `Auto` + `Statico` | `PASS` |
| `TC-MATCH-05` | `IDEA-07` (`FA-07-04`) | Matching data-driven con `exclude_keywords` e nuovi record recuperati/Cloud sul catalogo da 275 record validi. | `Multi-Factor Authentication Brute-Forcing` → `CTRL-RATE-LIMIT`, **NON** `CTRL-MFA`; `Reusable Multi-Factor Authentication Code` → **NON** `CTRL-MFA`; `JSON Web Token Allows "None" Algorithm` → `CTRL-DIG-SIGN`; `Publicly Accessible S3 Bucket` / `Azure Storage Account Public Access` / `OCI Object Storage Public Visibility` → `CTRL-ENC-REST`, `CTRL-NET-SEG`, `CTRL-SIEM`; `Overly Permissive IAM Role` → `CTRL-PAM`, `CTRL-SIEM`, **NON** `CTRL-NET-SEG`; `Unrestricted Outbound Security Group` → `CTRL-NET-SEG`, `CTRL-SIEM`; `Missing MFA for Privileged Cloud Accounts` → `CTRL-PAM`, `CTRL-SIEM`, **NON** `CTRL-NET-SEG`; **zero regressioni** su `TC-MATCH-01..04`. | `Auto` + `Statico` | `PASS` |

---

## 5. UI / UX & Integrità Verbale (`TC-UI-*`)

| ID | Requisito / Origine | Descrizione & Precondizioni / Input | Risultato Atteso | Automazione | Stato |
|---|---|---|---|---|---|
| `TC-UI-01` | `FA-05` (Verbale Markdown) | Audit di `copyMeetingSummary()` in `frontend/src/App.vue`. | Le risposte di triage usano i titoli leggibili (`questionTitleById[k] \|\| k`) invece delle chiavi JSON; le contromisure usano il formato `- **[type] ID — Name**: effect (justification)`; la riga `CWE` è inclusa solo se `isValidCweCode(cwe_id)` è vero; `domain` e `root_cause` usano fallback `N/D`. | `Statico` + `Manuale` | `PASS` |
| `TC-UI-02` | `FA-05` (Colori Posture Tab 4) | Audit classi badge `posture` nel pannello Riscontri Tecnici di Tab 4 (`App.vue` linee 1030–1037). | Gestione distinta dei 3 stati coerente con Tab 2: `Mitigante` (emerald), `Aggravante` (red), `Neutro` (slate). | `Statico` + `Manuale` | `PASS` |
| `TC-UI-03` | `FA-05` (Persistenza & Badge Tab 3) | Audit `visibleBaseCountermeasures` e badge `Aggiunta manualmente` in Tab 3 (`App.vue` linee 222–235 e 824–829). | Disattivando `Mostra tutte`, le contromisure attivate manualmente non appartenenti ai match automatici restano visibili con badge `Aggiunta manualmente`. | `Statico` + `Manuale` | `PASS` |
| `TC-UI-04` | `FA-05` (Contatore `Tutte` Pre-Filtro) | Audit pulsante `Tutte (N)` in Tab 3 (`App.vue` linea 778). | Usa `visibleBaseCountermeasures.length` (pre-filtro `cmFilterType`), non `pertinentCountermeasures.length`, così il contatore non si riduce cliccando `Preventive` o `Detective`. | `Statico` + `Manuale` | `PASS` |
| `TC-UI-05` | `FA-05` (Reset Completo Stato) | Audit watcher `selectedVuln` in `App.vue` (linee 348–363). | Allo svuotamento o deselezione di `selectedVuln`, resetta `currentRisk`, `activeCMs`, `triageAnswers`, `cmFilterType` (`'ALL'`) e `showAllCountermeasures` (`false`). | `Statico` + `Manuale` | `PASS` |
| `TC-UI-06` | Audit UI Tab 1 (Guardia `selectedVuln`) | Audit badge `domain \| root_cause` in Tab 1 (`App.vue` linee 525–527) durante la digitazione in `<AutoComplete v-model="selectedVuln">`. | Il badge usa `v-if="selectedVuln && typeof selectedVuln === 'object'"` e `{{ selectedVuln.domain \|\| 'N/D' }} \| {{ selectedVuln.root_cause \|\| 'N/D' }}`; build Vite `npm run build` OK (`297 modules`). | `Statico` + `Manuale` | `PASS` |
| `TC-UI-07` | `IDEA-07` (`FA-07-03`, `FA-07-05`) | Verifica statica di [`frontend/src/App.vue`](../frontend/src/App.vue): gestione data-driven di `exclude_keywords` in `matchedCountermeasures`, ricerca round-trip `searchVuln` + `normalizeSearchText` su `source_id_raw`/`source_aliases` con mojibake, e coerenza placeholder Tab 1. | `exclude_keywords` valutato data-driven senza alcun ID hardcoded (`CTRL-MFA` e altri `CTRL-*` assenti da `App.vue`); `searchVuln` + `normalizeSearchText` risolve titoli grezzi ServiceNow (`source_id_raw`/`source_aliases` inclusi mojibake); i 3 esempi del placeholder Tab 1 (`Reflected Cross-Site Scripting`, `SQL Injection`, `S3 Bucket`) producono tutti ≥ 1 risultato sul catalogo bonificato (`1`, `2`, `1`); build Vite `npm run build` OK (`297 modules`). | `Auto` + `Statico` + `Manuale` | `PASS` |
| `TC-UI-08` | `IDEA-08` (`FA-08-03`, `FA-08-04`) | Verifica statica di [`frontend/src/App.vue`](../frontend/src/App.vue): invio `catalog_vector` in `calculateRisk`, helper `formatSignedDelta` / `deltaColorClass` / `resolveSubmetricLabel` data-driven, sezione Verbale `#### Profilazione Operativa CVSS (Tab 1):`, igiene template e coerenza Tab 4. | `calculateRisk` invia `catalog_vector: selectedVuln.value.cvss_vector`; `formatSignedDelta` e `deltaColorClass` gestiscono delta negativi/positivi/zero senza `-0.0`; `resolveSubmetricLabel` risolve le etichette in modo data-driven da `submetricsData`; il Verbale include `#### Profilazione Operativa CVSS (Tab 1):`; zero `v-html`, zero `CTRL-*` hardcoded e zero occorrenze di `"Riduzione"` su delta; Tab 4 distingue `Vettore Base di Catalogo` vs `Vettore Base Profilato (Tab 1)` con chip variazioni `modifiedTab1Metrics`; build Vite `npm run build` OK (`297 modules`). | `Auto` + `Statico` + `Manuale` | `PASS` |

---

## 6. Sicurezza & Igiene del Codice (`TC-SEC-*`)

| ID | Requisito / Origine | Descrizione & Precondizioni / Input | Risultato Atteso | Automazione | Stato |
|---|---|---|---|---|---|
| `TC-SEC-01` | Security Hygiene (XSS) | Verifica assenza di `v-html` in `frontend/src/App.vue` e sanitizzazione backend in `engine.py`. | Zero `v-html` nel frontend; tutto il testo del catalogo renderizzato via interpolazione mustache Vue (auto-escaped). | `Statico` | `PASS` |
| `TC-SEC-02` | Infrastruttura (`docker-compose.yml`) | Audit volumi e configurazione servizi in `docker-compose.yml`. | Volumi puliti (`./backend:/app`, `./frontend:/app`, `/app/node_modules`); nessun mount residuo di JSON duplicati dalla root. | `Statico` | `PASS` |
| `TC-SEC-03` | Security Hygiene (Validazione Tipo API) | Verifica in `backend/api/views.py` che `POST /api/calculate/` rifiuti con HTTP 400 valori non conformi per `active_countermeasures` (stringa `"CTRL-WAF"`, lista con non-stringhe `[123]`, dict, `None`) mantenendo valido il default omesso `[]`. | Implementata guardia `isinstance(active_cms, list) and all(isinstance(x, str) for x in active_cms)` → HTTP 400 `{"error": "active_countermeasures must be a list of strings"}`; coperta da test automatico in `tests.py`. *(Nota backlog pre-prod non bloccante: esternalizzare `DEBUG`, `ALLOWED_HOSTS`, `CORS_ALLOW_ALL_ORIGINS`, `SECRET_KEY` di `backend/config/settings.py` via variabili d'ambiente prima di un deploy di produzione).* | `Auto` + `Statico` | `PASS` |

---

## Storico Difetti Risolti (Blocco Fondamenta + `FA-01`..`FA-05`)

1. **`TC-MATCH-04` (`FA-02`) — RISOLTO**: Specializzate le `match_keywords` in [`backend/data/countermeasures.json`](../backend/data/countermeasures.json) per `CTRL-MFA` (11 match puliti), `CTRL-RATE-LIMIT` (14 match puliti), `CTRL-API-GW` (6/6 match pertinenti), `CTRL-ENC-REST` (10 match) e `CTRL-ENC-TRANSIT` (27 match). Eliminati tutti i 13 falsi positivi rilevati.
2. **`TC-MATCH-02` (`FA-01`) — RISOLTO**: Specializzate le `match_keywords` di `auth_session` in [`backend/data/technical_triage_questions.json`](../backend/data/technical_triage_questions.json) (`brute-force login`, `session fixation`, `session cookie`, `session token`, ecc.). `Deprecated Public Key Length`, `Lack of Perfect Forward Secrecy (PFS)` e `CSRF Token Misconfiguration` non rientrano più in `auth_session`.
3. **`TC-UI-06` — RISOLTO**: Aggiunta guardia `selectedVuln && typeof selectedVuln === 'object'` e fallback `|| 'N/D'` sul badge `domain | root_cause` in Tab 1 ([`frontend/src/App.vue`](../frontend/src/App.vue#L525-L527)).
4. **`TC-SEC-03` — RISOLTO**: Aggiunta validazione stretta di tipo su `active_countermeasures` in [`backend/api/views.py`](../backend/api/views.py#L74-L78) (HTTP 400 su non-lista o elementi non-stringa) e test automatico di regressione in [`backend/api/tests.py`](../backend/api/tests.py).

---

## Comandi di Verifica Docker (per Orchestratore)

```powershell
# 1. Suite automatica Django (TC-DATA-01..07, TC-ENG-01..10, TC-API-01..06, TC-MATCH-01..05, TC-UI-07..08, TC-SEC-03)
docker exec whatif-backend-1 python manage.py test api -v 2

# 2. Verifica compilazione frontend Vite / Vue 3 (include verifica build TC-UI-06..08)
docker exec whatif-frontend-1 npm run build
```
