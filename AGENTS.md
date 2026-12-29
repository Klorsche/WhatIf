---
description: Regole di governance multi-agente, 3 corsie token-efficient, backlog idee e QA per What If Triage Copilot.
---

# What If Triage Copilot — Governance del Team Agenti

Questo progetto segue un processo strutturato, incrementale e **token-efficient** per evitare regressioni, garantire qualità Cybersecurity / RBVM e massimizzare la resa della quota su entrambi i pool (**Gemini** e **Claude**).

## Documenti di Riferimento (Leggere On-Demand)
- **Mappa Rapida File & Comandi (LEGGERE PER PRIMO)**: `docs/PROJECT_MAP.md`
- **Backlog Idee Attive**: `docs/IDEAS_BACKLOG.md` *(le idee già `Validata` stanno in `docs/archive/IDEAS_DONE.md`: non leggerlo salvo necessità storica)*
- **Test List Vivente QA**: `docs/QA_TEST_LIST.md` *(leggere solo le sezioni pertinenti)*
- **Documentazione Funzionale & d'Uso (Security PM)**: `docs/user-guide/README.md`
- **Attori, Strategia Dual-Pool (Gemini/Claude) e Flussi**: `.agents/roles/README.md` e `.agents/roles/00-*.md` .. `09-*.md`

## Regole Operative Obbligatorie
1. **Un'idea alla volta & Puntatori Automatici**: verificare lo stato dell'idea in `docs/IDEAS_BACKLOG.md` e confermare eventuali domande aperte col Product Owner. Quando si aggiunge una nuova `IDEA-XX`, l'agente compila sempre **`Corsia stimata` (`S`/`M`/`L`)** e **`File probabili`**. Quando un'idea diventa `Validata`, spostare la scheda in `docs/archive/IDEAS_DONE.md`.
2. **Efficienza Token & Contesto Chirurgico**:
   - All'avvio di una nuova chat leggere `docs/PROJECT_MAP.md` per andare subito sui file giusti senza esplorazioni cieche.
   - **Mai leggere per intero** file > 30 KB (`engine.py`, `tests.py`, `App.vue`, `cvss_submetrics.json`, `sn_vul_app_vul_entry_cleaned.json`, `QA_TEST_LIST.md`): usare sempre ricerche mirate e intervalli di righe.
   - **1 Idea = 1 Chat nuova** (usare `/compact` se la sessione si allunga).
3. **Flusso a 3 Corsie (T-Shirt Sizing — ZERO subagent inutili)**:
   - **Corsia S — Quick Win / Micro-feature** (`< ~100 righe`, tweak UI/Verbale, aggiunte JSON/catalogo, hardening config, **zero cambi a formule/pesi di rischio**):
     **0 subagent**. L'agente principale (ideale: **Claude Sonnet** in chat principale, oppure Gemini) legge `docs/PROJECT_MAP.md` + soli file toccati → implementa → esegue test/build Docker → breve nota changelog se visibile all'utente.
   - **Corsia M — Feature Standard** (nuova feature BE+FE senza stravolgere il modello matematico RBVM/Req. 20):
     **3 step max**: (1) **Analisi + Design + Test Case accorpati** in 1 solo brief compatto → (2) **Implementazione** (`03 Senior` + `05 Frontend`, o chat principale Claude Sonnet) → (3) **`07 Tester`** (suite + Vite build). Docs aggiornate sinteticamente in coda o in batch con `09`.
   - **Corsia L — Modello di Rischio / Architettura / AppSec** (modifiche a pesi mitiganti/aggravanti, SLA Req. 20, nuovi parser/upload):
     Come Corsia M **+ Gate indipendente `08 Security Architect`** subito dopo il PASS del Backend (prima del Frontend, ideale su **Claude Opus** in chat dedicata o `Gemini Neon (XHigh)`) + passaggio completo **`09 Docs Writer`**.
4. **Ruoli Deprecati / Accorpati**: `04-backend-junior-dev` è deprecato (accorpato in `03-backend-senior-dev` per eliminare l'overhead di briefing + code review).
5. **Single Source of Truth & Rollback**:
   - Tutti i JSON operativi vivono esclusivamente in `backend/data/`.
   - Nessun ID contromisura hardcoded in `backend/api/engine.py`.
   - Ogni idea/micro-blocco viene isolato in un commit atomico (o branch dedicato) così da permettere `git revert` immediato se la verifica sul campo non convince.
