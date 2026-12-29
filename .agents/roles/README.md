# Team Agenti — What If Triage Copilot (Assetto Token-Efficient & Dual-Pool)

Questa cartella contiene la formalizzazione degli attori che collaborano sul progetto, ottimizzati su **3 Corsie (`S` / `M` / `L`)** e sui **2 pool di quota separati** disponibili sul piano Google AI Pro (**Pool Gemini** e **Pool Claude**).

> **Thinking Levels**: i livelli di ragionamento dei modelli Gemini sono mantenuti **invariati** (nessun downgrade) per preservare la massima precisione e zero regressioni. Il risparmio quota (> 50–70%) deriva da: **3 corsie**, **accorpamento ruoli**, **zero cold-start inutili**, **`docs/PROJECT_MAP.md`** e **bilanciamento Dual-Pool Gemini + Claude**.

---

## Strategia Dual-Pool (Google AI Pro: Gemini + Claude Opus/Sonnet)

- **Pool 1 — Gemini** (`Neon`, `Carbon`, `Helium`, `Hydrogen`, `flash`, `Orchestrator`): alimenta tutti i subagent (`invoke_subagent`) e le chat principali su Gemini.
- **Pool 2 — Claude** (`Claude Sonnet` e `Claude Opus` condividono lo stesso pool, **indipendente dal pool Gemini**): non è selezionabile dentro `invoke_subagent`, quindi va sfruttato selezionandolo **come modello della chat principale** (o aprendo una chat dedicata per un singolo gate).
- **Regola pratica di bilanciamento**:
  - **Claude Sonnet (chat principale)**: ideale per **Corsia S** completa (0 subagent) e per l'implementazione **Backend/Frontend (`03`/`05`)** in Corsia M/L — altissima precisione al primo colpo e lascia intatto il pool Gemini.
  - **Claude Opus (chat dedicata, col contagocce)**: ideale per il **Gate `08 Security Architect`** su Corsia L o design architetturali complessi (`01+02` Corsia L). Ricorda che Opus e Sonnet condividono lo stesso pool Claude.
  - **Pool Gemini**: gestisce `00 PM` + tutti i subagent di analisi, test (`07`), docs (`09`), `research` e `browser`. Controlla il bilanciamento dei 2 pool con `/usage` o dal pannello *Models & Usage*.

---

## Matrice degli Attori & Assegnazione Modelli LLM

| File | Ruolo | Corsie Attive | Modello Gemini (Subagent / Chat) | Modello Claude (Chat Principale / Dedicata) | Note Token |
|---|---|---|---|---|---|
| [`00-pm-orchestrator.md`](./00-pm-orchestrator.md) | **PM / Orchestratore** | `S` (esecutore diretto), `M`, `L` | `Orchestrator (Neon)` *(o `Gemini Neon (Medium)`)* | **Claude Sonnet** *(consigliato su Corsia S)* | Legge `docs/PROJECT_MAP.md` per primo |
| [`01-cyber-functional-analyst.md`](./01-cyber-functional-analyst.md) | **Analista Funzionale Cyber** | `M` *(accorpato con 02+06)*, `L` | `Gemini Neon (High)` | **Claude Opus** *(solo Corsia L)* | Read-only |
| [`02-backend-tech-lead.md`](./02-backend-tech-lead.md) | **Backend Tech Lead** | `M` *(accorpato con 01+06)*, `L` | `Gemini Carbon (High)` | **Claude Opus** *(solo Corsia L)* | Read-only / Design |
| [`03-backend-senior-dev.md`](./03-backend-senior-dev.md) | **Backend Senior Developer** | `M`, `L` *(assorbe ex-04)* | `Gemini Carbon (Medium)` | **Claude Sonnet** *(consigliato)* | Read/Write |
| [`04-backend-junior-dev.md`](./04-backend-junior-dev.md) | ~~Backend Junior Developer~~ | **DEPRECATO** | — | — | Accorpato in `03` (zero overhead review) |
| [`05-frontend-dev.md`](./05-frontend-dev.md) | **Frontend Developer (Vue/Tailwind)** | `M`, `L` | `Gemini Helium (High)` | **Claude Sonnet** *(consigliato)* | Read/Write |
| [`06-qa-lead.md`](./06-qa-lead.md) | **QA Lead** | `M` *(accorpato)*, `L` | `Gemini Neon (Medium)` | **Claude Sonnet** | Aggiorna `docs/QA_TEST_LIST.md` |
| [`07-qa-tester.md`](./07-qa-tester.md) | **Agente Tester** | `M`, `L` | `Gemini Hydrogen (High)` *(o `Gemini Helium (Medium)`)* | Claude Sonnet | Test & build Docker |
| [`08-security-architect.md`](./08-security-architect.md) | **Security Architect** | **Solo `L`** (1 gate/ciclo) | `Gemini Neon (XHigh)` | **Claude Opus** *(chat dedicata consigliata)* | Audit Pesi & AppSec |
| [`09-functional-docs-writer.md`](./09-functional-docs-writer.md) | **Scrittore Docs Funzionali** | `L`, **Batch** (ogni 3–4 idee S/M) | `Gemini Helium (Medium)` *(o `flash`)* | Claude Sonnet | Su S/M: nota breve in coda o batch |

---

## Flusso Operativo a 3 Corsie (Anti-Regressione & Anti-Spreco)

```mermaid
flowchart TD
    PO["Product Owner<br/>(Sceglie IDEA-XX)"] --> PM["00 PM / Orchestratore<br/>Legge docs/PROJECT_MAP.md<br/>Classifica Corsia S / M / L"]

    PM -->|"Corsia S (<100 righe, no cambi modello rischio)"| S1["Chat Principale Unica (0 Subagent)<br/>Ideale: Claude Sonnet<br/>Implementa → Test Docker → Nota Changelog"]
    S1 --> FIELD["Verifica sul Campo (PO)<br/>Commit Atomico / Rollback"]

    PM -->|"Corsia M (Feature BE+FE standard)"| M1["Step 1: Brief Unico Accorpato<br/>(01 Analisi + 02 Design + 06 Test Case)"]
    M1 --> M2["Step 2: Implementazione<br/>03 Backend Senior + 05 Frontend<br/>(o chat Claude Sonnet)"]
    M2 --> M3["Step 3: 07 Tester<br/>(Test Backend + Build Vite, max 3 cicli)"]
    M3 --> M4["Nota Docs breve in coda<br/>(o 09 in Batch ogni 3-4 idee)"]
    M4 --> FIELD

    PM -->|"Corsia L (Modello Rischio / SLA / AppSec)"| L1["01 Analista + 02 Tech Lead + 06 QA Lead"]
    L1 --> L2["03 Backend Senior → 07 Tester (Backend PASS)"]
    L2 --> SA["08 Security Architect (1 Gate)<br/>Claude Opus (chat dedicata) o Gemini Neon XHigh"]
    SA -->|"Devianze"| PM
    SA -->|"Validato"| L3["05 Frontend Dev → 07 Tester (E2E + Build)"]
    L3 --> DOCS["09 Scrittore Docs Funzionali"]
    DOCS --> FIELD
```

### Regole di Sicurezza & Efficienza sul Flusso
- **Ordine Backend → Security Architect → Frontend (Corsia L)**: validare il modello di pesi col Security Architect *subito dopo* il PASS del backend evita di rifare la UI due volte.
- **Tetto ai loop**: massimo **3 cicli** di fix tra Tester e Sviluppatori (o 2 tra Security Architect e Analista/Tech Lead). Oltre il tetto, il PM si ferma ed escala al Product Owner.
- **1 Idea = 1 Chat nuova**: evitare chat infinite dove il contesto cresce quadraticamente; se una chat si allunga, usare `/compact`.
- **Arricchimento Batch / Settimanale Documentazione (`09`)**: su Corsia S/M accumulare 3–4 idee o lanciare `09` a fine settimana (con eventuale quota residua) per mantenere `docs/user-guide/` sempre aggiornata e interrogabile.
