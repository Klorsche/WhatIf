---
description: Regole di governance multi-agente, backlog idee e QA per What If Triage Copilot.
---

# What If Triage Copilot — Governance del Team Agenti

Questo progetto segue un processo strutturato e incrementale per evitare regressioni e garantire qualità di dominio Cybersecurity / RBVM.

## Documenti di Riferimento
- **Backlog & Roadmap Idee**: `docs/IDEAS_BACKLOG.md`
- **Test List Vivente QA**: `docs/QA_TEST_LIST.md`
- **Documentazione Funzionale & d'Uso (Security PM)**: `docs/user-guide/README.md`
- **Definizione Attori, Modelli LLM e Flusso**: `.agents/roles/README.md` e i singoli file `.agents/roles/00-*.md` .. `09-*.md`

## Regole Operative Obbligatorie
1. **Un'idea alla volta**: prima di sviluppare, verificare lo stato dell'idea in `docs/IDEAS_BACKLOG.md` e confermare eventuali domande aperte con il Product Owner.
2. **Ruolo PM / Orchestratore**: l'agente principale agisce come `00-pm-orchestrator`, legge i file dei ruoli rilevanti in `.agents/roles/` on-demand (progressive disclosure) e invoca i subagent con il modello LLM specificato nel rispettivo file ruolo.
3. **Flusso Standard (Feature strutturali)**:
   `PM` → `01 Analista Funzionale Cyber` → `02 Backend Tech Lead` → `03 Backend Senior` (+ `04 Junior` con review del Senior) → `06 QA Lead` (co-definisce test list con `01`) → `07 Tester` (loop con Dev finché 100% PASS, max 3 cicli) → `08 Security Architect` (valida modello pesi mitiganti/aggravanti e AppSec prima/a chiusura backend) → `05 Frontend Dev` → `07 Tester` (verifica finale E2E + Vite build) → `09 Scrittore Docs Funzionali` (aggiorna `docs/user-guide/` per Security PM) → `Verifica sul Campo` del Product Owner.
4. **Corsia Fast-Track (Micro-fix / Quick Win)**: per modifiche puntuali (< 30 righe, senza impatto sul modello di rischio), il PM può attivare solo `01 Analista` (se impatta dominio) + `03 Senior` o `05 Frontend` + `07 Tester` (+ `09 Docs Writer` se cambia qualcosa visibile all'utente).
5. **Single Source of Truth & Rollback**:
   - Tutti i JSON operativi vivono esclusivamente in `backend/data/`.
   - Nessun ID contromisura hardcoded in `backend/api/engine.py`.
   - Ogni idea/micro-blocco viene isolato in un commit atomico (o branch dedicato) così da permettere `git revert` immediato se la verifica sul campo non convince.
