# Team Agenti — What If Triage Copilot

Questa cartella contiene la formalizzazione di tutti i **10 attori** che collaborano sul progetto.
Puoi modificare liberamente qualsiasi file `0X-*.md` per aggiungere istruzioni, checklist, vincoli aziendali o cambiare il modello LLM assegnato.

---

## Matrice degli Attori & Assegnazione Modelli LLM

> **Nota sui modelli Claude**: nel piano *Google AI Pro* personale i modelli Claude sono utilizzabili se abilitati; su account *Google Workspace / Team* richiedono crediti PAYG abilitati dall'amministratore. In questa tabella è indicato sia il **Modello Primario Attivo** (eseguibile subito tramite `invoke_subagent` senza errori) sia l'**Alternativa Claude** da usare se/quando disponibile nel selettore modelli.

| File | Ruolo | Permessi | Modello Primario Attivo | Alternativa Claude | Fascia Token |
|---|---|---|---|---|---|
| [`00-pm-orchestrator.md`](./00-pm-orchestrator.md) | **PM / Orchestratore** | Coordinamento + Git/Docker | `Orchestrator (Neon)` *(o `Gemini Neon (Medium)`)* | Claude Sonnet | Media |
| [`01-cyber-functional-analyst.md`](./01-cyber-functional-analyst.md) | **Analista Funzionale Cybersecurity** | Read-only | `Gemini Neon (High)` | Claude Opus | Alta |
| [`02-backend-tech-lead.md`](./02-backend-tech-lead.md) | **Backend Tech Lead (Esperto)** | Read-only / Design | `Gemini Carbon (High)` | Claude Opus | Alta |
| [`03-backend-senior-dev.md`](./03-backend-senior-dev.md) | **Backend Senior Developer** | Read/Write | `Gemini Carbon (Medium)` | Claude Sonnet | Medio-Alta |
| [`04-backend-junior-dev.md`](./04-backend-junior-dev.md) | **Backend Junior Developer** | Read/Write | `Gemini Hydrogen (Medium)` *(o `flash`)* | Claude Haiku / Sonnet | Bassa |
| [`05-frontend-dev.md`](./05-frontend-dev.md) | **Frontend Developer (Vue/Tailwind)** | Read/Write | `Gemini Helium (High)` | Claude Sonnet | Media |
| [`06-qa-lead.md`](./06-qa-lead.md) | **QA Lead (Esperto)** | Read/Write (`docs/QA_TEST_LIST.md`) | `Gemini Neon (Medium)` | Claude Sonnet | Media |
| [`07-qa-tester.md`](./07-qa-tester.md) | **Agente Tester** | Read/Write (`tests.py`) + Run | `Gemini Hydrogen (High)` *(o `Gemini Helium (Medium)`)* | Claude Haiku / Sonnet | Basso-Media |
| [`08-security-architect.md`](./08-security-architect.md) | **Security Architect** | Read-only (Audit & Stress-test) | `Gemini Neon (XHigh)` | Claude Opus | Molto Alta (1 gate/ciclo) |
| [`09-functional-docs-writer.md`](./09-functional-docs-writer.md) | **Scrittore Docs Funzionali (Security PM)** | Read/Write (`docs/user-guide/`) | `Gemini Helium (Medium)` *(o `flash`)* | Claude Sonnet / Haiku | Basso-Media |

---

## Flusso Operativo Standard (Anti-Regressione)

```mermaid
flowchart TD
    PO["Product Owner<br/>(Sceglie IDEA-XX)"] --> PM["00 PM / Orchestratore"]
    PM --> FA["01 Analista Funzionale Cyber<br/>(Requisiti, Req. 20, AC)"]
    FA --> TL["02 Backend Tech Lead<br/>(Fattibilità, Architettura, Split Task)"]
    TL -->|"Contrasti di principio"| PM
    TL -->|"Task Complessi"| SR["03 Backend Senior Dev"]
    TL -->|"Task Routine"| JR["04 Backend Junior Dev"]
    JR -->|"Code Review obbligatoria"| SR
    FA -. "Co-definizione Test List" .-> QAL["06 QA Lead<br/>(Aggiorna docs/QA_TEST_LIST.md)"]
    SR --> TST1["07 Tester<br/>(Test Backend & API)"]
    QAL --> TST1
    TST1 -->|"FAIL (max 3 cicli)"| SR
    TST1 -->|"Backend PASS"| SA["08 Security Architect<br/>(Valida Pesi Mitiganti/Aggravanti & AppSec)"]
    SA -->|"Devianze modello / Anomalie"| PM
    SA -->|"Modello Validato"| FE["05 Frontend Dev<br/>(Collega UI Vue 3 + Verbale)"]
    FE --> TST2["07 Tester<br/>(Verifica Finale + Build Vite + Smoke UI)"]
    TST2 -->|"FAIL"| FE
    TST2 -->|"ALL PASS"| DOCS["09 Scrittore Docs Funzionali<br/>(Aggiorna docs/user-guide/ per Security PM)"]
    DOCS --> FIELD["Verifica sul Campo (PO)<br/>Commit Atomico / Rollback Sicuro"]
```

### Regole di Sicurezza sul Flusso
- **Ordine Backend → Security Architect → Frontend**: validare il modello di pesi col Security Architect *subito dopo* il PASS del backend evita di dover rifare la UI due volte se emergono devianze di calcolo.
- **Tetto ai loop**: massimo **3 cicli** di fix tra Tester e Sviluppatori (o 2 tra Security Architect e Analista/Tech Lead). Oltre il tetto, il PM ferma il ciclo ed escala al Product Owner con opzioni chiare.
- **Fast-Track**: per micro-fix (< 30 righe, nessun cambio al modello di rischio) il PM può snellire il flusso a `01` (se dominio) → `03` o `05` → `07` (+ `09` se impatta l'uso lato utente).
- **Arricchimento Settimanale Documentazione (`09`)**: a fine settimana (es. 4 ore prima del reset della quota token, se avanza capacità), il PM può lanciare `09-functional-docs-writer` in modalità *Arricchimento Settimanale* per rendere `docs/user-guide/` sempre più interrogabile e ricca di casi pratici per Security PM non tecnici.
