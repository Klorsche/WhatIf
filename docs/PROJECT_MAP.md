# What If Triage Copilot — Mappa Rapida del Progetto (`PROJECT_MAP`)

> **Leggere questo file per primo** all'inizio di ogni nuova chat (costa < 500 token ed evita esplorazioni inutili del repository).
> Mantenerlo aggiornato (max ~60 righe) quando si aggiungono file o moduli significativi.

---

## Mappa Funzionale → File da Toccare

| Area Funzionale (Business / PM) | File Esatti | Note / Dimensione |
|---|---|---|
| **Motore di calcolo rischio** (CVSS 3.1, mitiganti/aggravanti, delta, priority, label parlanti) | `backend/api/engine.py` | **79 KB** — usa ricerche mirate/range di righe |
| **Endpoint REST API** (`GET /api/data/`, `POST /api/calculate/`) | `backend/api/views.py`, `backend/api/urls.py` | Piccolo (~5 KB) |
| **Configurazione Django & Hardening** (`DEBUG`, `CORS`, `ALLOWED_HOSTS`) | `backend/config/settings.py`, `docker-compose.yml` | Piccolo |
| **Tassonomia CVSS Fastweb & Esempi Operativi** (Tab 1) | `backend/data/cvss_submetrics.json` | **310 KB** — cerca per chiave, non leggere tutto |
| **Domande Triage Ingegneria** (Tab 2, link a Tab 3, aggravanti) | `backend/data/technical_triage_questions.json` | ~34 KB |
| **Contromisure Pertinenti** (Tab 3) | `backend/data/countermeasures.json` | ~38 KB |
| **Regole Coerenza Cross-Tab & Giustificazioni** (Tab 1↔2↔3) | `backend/data/coherence_rules.json` | ~15 KB |
| **Contesto Asset** (System/Data Mapping base) | `backend/data/context_questions.json` | ~11 KB |
| **Catalogo Vulnerabilità ServiceNow** | `backend/data/sn_vul_app_vul_entry_cleaned.json` | **2 MB — MAI leggere per intero!** Usa script/grep |
| **Interfaccia Web — Shell & Header** (Vue 3 / PrimeVue / Tailwind) | `frontend/src/App.vue`, `frontend/src/components/TriageHeader.vue` | Shell snella (~100 righe) + Header Priority-First & Tab Bar |
| **Interfaccia Web — Tab Funzionali** | `frontend/src/components/Tab1CvssProfile.vue`, `Tab2TriageQuestions.vue`, `Tab3Countermeasures.vue`, `Tab4SummaryReport.vue`, `CoherenceWarningBox.vue` | 1 componente dedicato per Tab + box alert coerenza (`IDEA-19`) |
| **Frontend — Composables & Formattatori** | `frontend/src/composables/useTriageState.js`, `useTriageApi.js`, `useCoherence.js`, `useReportGenerator.js`, `frontend/src/utils/triageFormatters.js` | Stato reattivo, API/debounce `120 ms`, coerenza, Verbale/Note AVIT, helper puri |
| **Suite Test Automatici Backend** (`TC-*`) | `backend/api/tests.py` | **136 KB** — cerca per `TC-` o classe di test |
| **Backlog Idee Attive / Archivio Validate** | `docs/IDEAS_BACKLOG.md` / `docs/archive/IDEAS_DONE.md` | Non leggere `archive/` salvo necessità storica |
| **Test List Vivente QA** | `docs/QA_TEST_LIST.md` | **42 KB** — leggi solo le sezioni pertinenti |
| **Guide Utente Security PM** | `docs/user-guide/README.md`, `GUIDA_SECURITY_PM.md`, `CHANGELOG_FUNZIONALE.md` | Aggiornamento breve in coda o batch |

---

## Comandi Rapidi di Verifica (Docker Compose)

- **Test Backend Django**: `docker compose exec -T backend python manage.py test api -v 2`
- **Test singolo (più veloce)**: `docker compose exec -T backend python manage.py test api.tests.<NomeClasse> -v 2`
- **Build Frontend Vite**: `docker compose exec -T frontend npm run build`
- **Stato Container**: `docker compose ps` (Backend `:8000`, Frontend `:5173`)

---

## Regole Anti-Spreco Token per gli Agenti

1. **Mai leggere per intero** file > 30 KB (`engine.py`, `tests.py`, `useTriageState.js`, `cvss_submetrics.json`, `sn_vul_app_vul_entry_cleaned.json`, `QA_TEST_LIST.md`): usa sempre grep/ricerca mirata e leggi solo le righe necessarie.
2. **Leggi `docs/IDEAS_BACKLOG.md` solo per la scheda `IDEA-XX` richiesta**, non l'intero documento.
3. **Zero duplicazioni JSON**: i dati vivono solo in `backend/data/`; nessun ID contromisura hardcoded in `engine.py`.
