# Backup Autorevole Sessione — 28–29 Dicembre 2026 (`IDEA-18`)

> **Branch attivo**: `evo/test` (allineato a `origin/evo/test`)  
> **Conversation ID**: `855c09df-739e-4e6b-bc5f-4e04cdfb6eaa`  
> **Transcript grezzo locale**: `C:\Users\ccalcante\.gemini\antigravity\brain\855c09df-739e-4e6b-bc5f-4e04cdfb6eaa\.system_generated\logs\transcript.jsonl`

---

## 1. Milestone Completata & Validata sul Campo: `IDEA-18`

**Titolo**: *UI Priority-First, Linguaggio Parlante PM & Note AVIT, Rimozione Sigle Environmental in Primo Piano, Associazione 1:1 Esempi→Label Fastweb, Policy VPN Corporate `AV:A`*  
**Flusso seguito**: Percorso standard completo (`01` → `02` → `03` + `06` → `07` → `08` → `05` → `07` → `09` + `06` → chiusura `OBS-01`/`OBS-02` → Verifica sul Campo PO → `Validata`).

### Decisioni & Risultati Consolidati
1. **Gerarchia Priority-First & Note AVIT (`frontend/src/App.vue`)**:
   - Header sticky e `4. Sintesi & Verbale` orientati alla **Priorità Risultante** e al **`Base CVSS (ServiceNow)`**.
   - Pulsante primario **`Copia Note AVIT`** + anteprima plain-text pronta per il campo note dell'AVIT su ServiceNow (priva di punteggio *Contextualized*, vettore ambientale e sigle tecniche).
   - Pannello secondario collassabile chiuso di default **`Dettaglio Tecnico & Audit CVSS`** con `Indice Contestuale (Audit)`, delta breakdown, `Vettore Tecnico Contestualizzato (Audit)` e pulsante secondario **`Copia Verbale Tecnico completo`**.
2. **Linguaggio Parlante Single Source of Truth (`backend/api/engine.py`, `backend/api/views.py`, 3 JSON in `backend/data/`)**:
   - Nuovo helper `build_plain_context_effect()` che genera i 4 campi additivi (`plain_effect`, `context_direction`, `effect_status`, `affected_base_metrics`) sia su `GET /api/data/` sia su `POST /api/calculate/`, azzerando ogni logica di traduzione CVSS in JavaScript.
   - Bonifica linguistica completa dei 3 JSON operativi (`cvss_submetrics.json`, `technical_triage_questions.json`, `countermeasures.json`): **0 sigle Environmental** (`MAV/MAC/MPR/MUI/MS/MC/MI/MA/CR/IR/AR`) e **0 termini vietati** (`double-counting`, `doppio sconto`, `doppie riduzioni`, `Tab 1..4`) nei campi descrittivi, con `modified_metrics` e matematica CVSS v3.1 **invariati al 100%**.
3. **Associazione 1:1 dei 39 `reference_examples` alle Label Fastweb (`backend/data/cvss_submetrics.json`, `frontend/src/App.vue`)**:
   - Tutti i **39/39 esempi storici** mappati 1:1 tramite `fastweb_submetric_id` (+ `also_applies_to_submetric_ids` per `FW_AC_L_VERY_LOW` e `FW_C_H_SPECIAL_PII`), sincronizzati sulle 3 viste (`metrics`, `flat_reference_examples`, `reference_examples_by_id`) e rigorosamente isolati da `resolve_fastweb_submetric()`.
   - In `1. Profilazione & CVSS`, il drawer mostra gli esempi diretti della label Fastweb attiva e lascia consultabili gli eventuali altri esempi della stessa fascia CVSS sotto *"Altri esempi della stessa fascia CVSS"*.
4. **Policy Fastweb VPN Corporate `AV:A` & Chiusura Osservazioni `08-security-architect` (`OBS-01`, `OBS-02`)**:
   - `FW_AV_A_VPN`: `domain_note_severity: "info"` (box blu informativo in UI, zero `FW_*` hardcoded in `App.vue`) con policy Fastweb `AV:A` (MFA obbligatorio e strumenti aziendali gestiti).
   - **`OBS-02` risolta**: `triage_guidance` su `FW_AV_A_VPN` (`auth_mfa_enforced` e `CTRL-MFA`) chiarisce di verificare l'**MFA aggiuntivo sull'accesso applicativo o SSO**, distinto dalla MFA del concentratore VPN già inclusa in `AV:A`.
   - **`OBS-01` risolta**: in `engine.py`, quando l'impatto effettivo di fase (`MC`/`MI`/`MA` o Base `C`/`I`/`A`) è `"N"`, i Security Requirements (`CR`/`IR`/`AR`) sono trattati come `already_covered` (`context_direction: "no_op"`, `is_triage_aggravated: False`); se invece l'impatto sale nella stessa fase (es. `MC:H + CR:H`), `CR:H` resta `effective`.

---

## 2. Verifiche & Qualità
- **Suite Django Docker 0-skip**: **`44/44 PASS`** (`0 FAIL`, `0 SKIP` in `1.911s` — inclusi `TC-DATA-10`, `TC-ENG-13`, `TC-UI-12` + regressioni `OBS-01`/`OBS-02`).
- **Build produzione Frontend Vite**: **`PASS`** (`1.97s`, 297 moduli).
- **Documentazione Security PM (`docs/user-guide/`)**: aggiornati `README.md`, `GUIDA_SECURITY_PM.md` e `CHANGELOG_FUNZIONALE.md`.

---

## 3. Prossime Idee Pronte in Backlog (`docs/IDEAS_BACKLOG.md`)
- **`IDEA-13`**: Modello di Priority a 6 Livelli & Risk SLA Matrix (`Req. 20` — 2LoD & Legge 90/2024 ACN).
- **`IDEA-14`**: Selettore Scenario Operativo (Segnalazione Esterna/Destrutturata vs Penetration Test Strutturato).
- **`IDEA-11`** *(Quick Win strutturale consigliato prima delle nuove schermate)*: Refactor Modulare di `frontend/src/App.vue`.
