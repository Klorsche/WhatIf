# Backup Autorevole Sessione — 25–28 Dicembre 2026

> **Branch attivo**: `evo/test` (allineato a `origin/evo/test` @ commit `e71c8e5`)  
> **Conversation ID**: `855c09df-739e-4e6b-bc5f-4e04cdfb6eaa`  
> **Transcript grezzo locale (per audit integrale)**: `C:\Users\ccalcante\.gemini\antigravity\brain\855c09df-739e-4e6b-bc5f-4e04cdfb6eaa\.system_generated\logs\transcript.jsonl`  
> **Artifact proposta CWE 120 record**: `C:\Users\ccalcante\.gemini\antigravity\brain\855c09df-739e-4e6b-bc5f-4e04cdfb6eaa\proposta_cwe_120.md`

---

## 1. Cronologia Commit Consolidati su `origin/evo/test`

| Commit | Milestone | Sintesi |
|---|---|---|
| `dacda67` | **Fondamenta** | Centralizzati i 5 JSON in `backend/data/`, eliminati duplicati, `engine.py` 100% data-driven (modello conservativo anti-peggioramento), fix matematica CVSS e CWE hex `sys_id`, creata `docs/QA_TEST_LIST.md` + 26 test. |
| `78aa0b3` | **Backlog & Governance** | Creati `docs/IDEAS_BACKLOG.md` (con `Req. 20` 6 livelli Priority & Risk SLA Matrix / ACN L. 90/2024 `IDEA-13`, scenari operativi `IDEA-14`, modello multi-sorgente `IDEA-01..06`, quick win `IDEA-07..12`) e team multi-agente (`AGENTS.md`, `.agents/roles/00..08`). |
| `20c3d97` | **`IDEA-07` (`Validata`)** | Bonifica catalogo (185 → 275 record, inclusi 6 Cloud PO-approved), Round-Trip ServiceNow lossless (`source_id_raw`, `source_aliases`, `repair_mojibake`, `cwe_sys_id`), `exclude_keywords` data-driven (30 test). |
| `b563382` | **Ruolo `09` & Guida PM** | Aggiunto `09-functional-docs-writer`, creata `docs/user-guide/` + schedulata automazione settimanale `whatif-weekly-docs-enrichment` (`CRON_TZ=Europe/Rome 45 11 * * 3`, attiva). |
| `7d3772a` | **`IDEA-08` (`Validata`)** | Tracciabilità completa Catalogo → Tab 1 → Ambientale nel Verbale e Tab 4 + fix Vite HMR su Docker Windows (`watch: { usePolling: true }` in `frontend/vite.config.js`) (33 test). |
| `e3f80d2` | **`IDEA-15` (`Validata`)** | Ponte attivo Tab 2 ↔ Tab 3 (auto-attivazione contromisure da Mitiganti, motore 2-fasi con Aggravanti real-time, reset singola/tutte le risposte, chiusura `BLK-01..05` di `08 Security Architect`) + registrazione `IDEA-16` (37 test). |
| `71934c8` | **`IDEA-16` (`Validata`)** | **CVSS Fastweb** (42 label ufficiali ServiceNow + 39 `reference_examples` sola lettura + helper lossless `resolve_fastweb_submetric`/`resolve_fastweb_cvss_profile` + suggerimenti Opzione A con veri titoli dei Tab + chiusura `BLK-01/02` di `08`) + registrazione `IDEA-17` e `IDEA-18` (40 test). |
| `e71c8e5` | **`IDEA-10` (`Validata`)** | Ricerca `CWE-xxx` (es. `CWE-89`, `89`, `CWE-79`) + badge CWE nel dropdown + debounce `120ms` su `/api/calculate/` + import 173 `Primary CWE` ufficiali ServiceNow + 9 nuovi record 2026 + 120 CWE `analyst_proposed` (**copertura 284/284 = 100%**, 41/41 test PASS). |

---

## 2. Decisioni Autorevoli & Vincoli del Product Owner (Non Negozabili)

1. **Governance & Rollback**:
   - Un'idea alla volta; commit atomico per idea; mai `git push` senza richiesta esplicita del PO.
   - Single Source of Truth in `backend/data/`; zero `CTRL-*`, `FW_*`, `question_id` hardcoded in `engine.py` o `App.vue`; zero `v-html`.
   - Mantenere sempre compatibilità lossless con ServiceNow (inclusi typo/caratteri sporchi come `Minimal –Guest`, `Confidential/ Personal/Standard PII`, `Significant/Dirupted`, `Internet - Fastweb`, `cwe_sys_id`).
2. **Terminologia UI & Verbale**:
   - Usare **sempre i veri titoli dei Tab** (`1. Profilazione & CVSS`, `2. Domande Triage Ingegneria`, `3. Contromisure Pertinenti`, `4. Sintesi & Verbale`) — mai `"Tab 1"`, `"Tab 2"`, `"Tab 3"`.
   - Mai usare *"doppio sconto / doppi sconti"* → usare **`Mitigazione o aggravante già considerata in 1. Profilazione & CVSS`**.
3. **Policy Fastweb su VPN Corporate (`AV:A`)**:
   - La **VPN Corporate Fastweb** è classificata **`AV:A`** perché protetta da MFA e tool aziendali. La cautela che suggeriva di rivalutarla a `AV:N` va rimossa/aggiornata in `IDEA-18`.
4. **Visione Priority-First, Linguaggio Parlante PM & Note AVIT (`IDEA-18`)**:
   - **In primo piano**: **Priorità risultante** e **giustificazioni parlanti pronte per essere trasferite nelle note dell'AVIT di riferimento su ServiceNow**.
   - **In secondo piano**: CVSS Contextualized, delta e vettore tecnico restano disponibili come dettaglio di audit e reattività del modello, evitando che un PM non tecnico provi a ricopiare lo score Contextualized sul Base Score di ServiceNow.
   - **Effetto parlante sul contesto (senza sigle criptiche)**: **non** nascondere l'effetto dei mitiganti/aggravanti, ma sostituire le sigle `MAV/MAC/MPR/MC/MI/MA/MS/CR` con **label parlanti** che indichino chiaramente **verso (mitiga / aggrava il contesto)** e **su quali voci del Base Score si riflette indirettamente** (es. *"Mitiga il contesto → incide su: Attack Complexity (AC)"*, *"Aggrava il contesto → incide su: Scope (S) e Confidentiality (C)"*).
5. **Efficienza Token (Piano Pro)**:
   - Usare `/compact` dopo grandi allegati o a fine `IDEA-XX`.
   - Salvare eventuali export grandi (Excel/CSV) in locale nel workspace invece di incollarli in chat.
   - Usare una **corsia snella con modelli leggeri** (`flash` / `Medium`) per feature di UX/copy/dati che non modificano le formule matematiche di rischio (`IDEA-18`), riservando i modelli `High`/`XHigh` (`01`, `02`, `08`) alle feature che cambiano il motore di rischio/SLA (`IDEA-13`, `IDEA-01`, `IDEA-06`).

---

## 3. Tassonomia Ufficiale CVSS Fastweb (42 Label → 22 Valori FIRST CVSS v3.1)

- **AV (8)**: `Internet` (`N`*), `Internet - Fastweb` (`N`), `Office` (`N`), `DataCenter` (`A`), `VPN` (`A`), `Subnet` (`A`*), `Local` (`L`*), `Physical` (`P`*)
- **AC (5)**: `Minimal` (`L`), `Very Low` (`L`), `Low` (`L`*), `High` (`H`*), `Very High` (`H`)
- **PR (5)**: `None` (`N`*), `Minimal –Guest` (`L`), `Standard User` (`L`*), `Elevated` (`H`*), `System` (`H`)
- **UI (3)**: `None` (`N`*), `Social Engineering` (`R`), `Active` (`R`*)
- **S (4)**: `Unchanged` (`U`*), `Credential of other system` (`U`), `Application to Infrastructure` (`C`*), `Other` (`C`)
- **C (6)**: `None` (`N`*), `Public` (`N`), `Internal` (`L`*), `Confidential/ Personal/Standard PII` (`H`*), `Special PII` (`H`), `Critical/Highly Sensitive` (`H`)
- **I (6)**: `None` (`N`*), `Minor/Cosmetic` (`L`*), `Operational/Configuration` (`H`), `Data Corruption` (`H`), `Manipulation` (`H`*), `Systemic/Critical` (`H`)
- **A (5)**: `None` (`N`*), `Minimal/Transient` (`L`), `Minor/Degraded` (`L`*), `Significant/Dirupted` (`H`*), `Critical/Catastrophic` (`H`)

*(Asterisco `*` = default semantico per valore CVSS).*

---

## 4. Proposta di Associazione 1:1 dei 39 Esempi Operativi alle Label Fastweb (Pronta per `IDEA-18`)

- **AV**: `Internet` ← *Public Internet-Facing* | `Internet - Fastweb` ← *ISP Backbone / Carrier Transit* | `Office` ← *Internal Routable LAN* | `DataCenter` ← *Intercompany Peering / B2B MPLS* | `VPN` ← *Corporate VPN / Tunnel Gateway* | `Subnet` ← *Same L2 Broadcast Domain*, *Wireless / Radio Proximity* | `Local` ← *Interactive Shell Access*, *Desktop / Endpoint Client* | `Physical` ← *Hardware Interface / Console*
- **AC**: `Minimal` ← *No Technical Experience Needed* | `Low` (e `Very Low`) ← *Script Kiddie / Commodity Tooling* | `High` ← *Senior Exploit Developer / Expert* | `Very High` ← *Nation-State / APT / Tier-1 Actor*
- **PR**: `None` ← *Anonymous / Public User* | `Standard User` ← *Standard End-User / Customer*, *Service Account / Low Scope* | `Elevated` ← *Application / Database DBA* | `System` ← *Domain / Enterprise Admin*
- **UI**: `None` ← *Zero-Click / Autonomous* | `Social Engineering` ← *1-Click Phishing / Link Click* | `Active` ← *File Download & Execution*
- **S**: `Unchanged` ← *Strict Application Sandbox*, *Intra-Service / Local Isolation*, *Contained in Component* | `Application to Infrastructure` ← *App-to-Host RCE (Breakout)*, *Container / VM Escape*, *Cross-Tenant Cloud / IAM Pivot* | `Other` ← *Cross-User Session (Stored XSS)*
- **C**: `None` ← *No Data Disclosure* | `Internal` ← *System Metadata / Error Leaks* | `Confidential/ Personal/Standard PII` / `Special PII` ← *PII / Sensitive Business Data* | `Critical/Highly Sensitive` ← *Critical Cryptographic Secrets*
- **I**: `None` ← *No Modification* | `Minor/Cosmetic` ← *Non-Critical Data Alteration* | `Systemic/Critical` ← *Arbitrary Code Execution (RCE)*
- **A**: `None` ← *No Impact* | `Minor/Degraded` ← *Degraded Performance / Thread Hang* | `Critical/Catastrophic` ← *Full System Crash / Outage*

---

## 5. Stato Ambiente Operativo & Prossimo Passo
- **Container Docker attivi**: `whatif-backend-1` (`:8000`) e `whatif-frontend-1` (`:5173`, HMR polling attivo).
- **Automazione ricorrente attiva**: `whatif-weekly-docs-enrichment` (`CRON_TZ=Europe/Rome 45 11 * * 3`).
- **Prossima feature concordata**: **`IDEA-18`** in **corsia snella a basso consumo token** subito dopo `/compact`.
