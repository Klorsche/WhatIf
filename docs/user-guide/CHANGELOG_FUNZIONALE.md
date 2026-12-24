# Registro Funzionale delle Novità — What If Triage Copilot

> Questo documento riassume in linguaggio semplice **cosa è già stato rilasciato e validato** nel tool, così puoi capire subito cosa cambia nel tuo lavoro quotidiano ai tavoli di condivisione.

---

## Baseline & Fondamenta (Già attive)

Le fondamenta del tool garantiscono valutazioni trasparenti, difendibili e pronte per essere condivise con Ingegneria e Pentester:

- **Motore di calcolo affidabile e conservativo**: le contromisure **`Preventive`** riducono il punteggio in modo coerente con lo standard CVSS, senza **mai aumentare** il rischio e senza azzerarlo artificialmente.
- **Netta distinzione `Preventive` vs `Detective`**: i controlli di monitoraggio (`SIEM`, `EDR`) vengono tracciati per il loro contributo sulla rapidità di scoperta (**MTTD**) senza alterare il punteggio CVSS numerico.
- **Filtro pulito delle contromisure (niente rumore)**: nel **Tab `3. Contromisure Pertinenti`** vedi solo le difese davvero pertinenti alla vulnerabilità selezionata. Se vuoi aggiungerne un'altra confermata dal team, puoi aprire **`Mostra tutte (16)`** e l'eventuale selezione extra viene segnalata con il badge **`Aggiunta manualmente`**.
- **Testi puliti e leggibili**: titoli, descrizioni e risposte sono privi di tag HTML o codici sporchi, così puoi proiettare lo schermo direttamente in riunione.
- **Guida operativa onesta anche a punteggio `0.0`**: i finding informativi con CVSS Base `0.0` vengono etichettati come **`P4 - Informational / None`** con un'indicazione chiara (*nessuna remediation urgente; valutare miglioramenti di hardening a backlog*).
- **Verbale leggibile e pronto per Jira / Confluence**: il pulsante **`Copia Verbale`** (in alto) e **`Copia Verbale per Ingegneria`** (nel Tab 4) generano un riassunto completo e formattato con nomi completi dei controlli, risposte del tavolo, vettori e priorità.

---

## `IDEA-07` — Catalogo Completo (275 vulnerabilità), Casi Cloud e Ricerca Compatibile con ServiceNow *(Validata)*

### Cosa è stato migliorato (in parole semplici)
- **Catalogo esteso a 275 vulnerabilità**: recuperate e rese utilizzabili anche voci che prima non comparivano o mancavano del vettore standard.
- **Inclusi i casi Cloud**: ora puoi cercare e valutare direttamente vulnerabilità di dominio **Cloud** (come i bucket **`S3 Bucket`**), adattando all'occorrenza il vettore di accesso (`AV`) da **`Network`** (Internet) ad **`Adjacent`** per contesti cloud interni/privati.
- **Ricerca compatibile con ServiceNow**: anche se copi e incolli un titolo direttamente da un export Excel di ServiceNow contenente caratteri rovinati o punteggiatura strana (es. `â€“`, apostrofi o virgolette curve), il tool trova comunque la vulnerabilità corretta e la mostra con il titolo pulito.

### Come provarlo subito
1. Vai al **Tab `1. Profilazione & CVSS`**.
2. Prova a cercare **`S3 Bucket`** per vedere un caso Cloud e simula il passaggio di `AV` da **`Network`** ad **`Adjacent`**.
3. Prova a incollare un titolo copiato da ServiceNow (anche con trattini o apostrofi strani) per verificare che la ricerca ti proponga subito la voce corretta e leggibile.

---

## `IDEA-08` — Tracciabilità Completa nel Verbale & Tab 4 *(Validata)*

### Cosa è stato migliorato (in parole semplici)
- **Confronto trasparente tra Catalogo, Profilazione Tab 1 e Contromisure Tab 3**:
  - Se nel **Tab 1** non modifichi le metriche CVSS di partenza, sia il **Tab 4** sia il Verbale mostrano il **`Vettore Base di Catalogo`** con la dicitura chiara **`Confermato invariato in Tab 1`**.
  - Se nel **Tab 1** sposti una o più metriche per adattarle al contesto reale (es. **`AV`** da `Network` ad `Adjacent` per un cloud interno, oppure alzi la Confidenzialità), sia la **barra in alto** sia il **Tab 4** passano a mostrare **`Catalogo → Tab 1`**, il **`Delta Complessivo`** con il segno corretto (**`-`** se il rischio scende, **`+`** se sale, **`0.0`** se invariato) scomposto tra **`Tab 1`** (profilazione) e **`Tab 3`** (contromisure), e i **chip riassuntivi** delle metriche cambiate con la sotto-opzione operativa scelta (es. `AV: N → A — Corporate VPN / Tunnel Gateway`).
- **Verbale Markdown completo e pronto per Audit / Jira / Confluence**: il testo copiato con **`Copia Verbale`** include ora la nuova sezione **`Profilazione Operativa CVSS (Tab 1)`** con tutte e 8 le metriche e le relative sotto-label operative scelte (anche quando la lettera CVSS non è cambiata, ma hai scelto una descrizione più precisa come *Internal Routable LAN*), oltre al confronto completo **Catalogo → Tab 1 → Ambientale**.

### Come provarlo subito
1. Seleziona una vulnerabilità nel **Tab `1. Profilazione & CVSS`** (es. `S3 Bucket` o una voce web).
2. Vai subito al **Tab `4. Sintesi & Verbale`**: vedrai il badge **`Confermato invariato in Tab 1`** accanto al **`Vettore Base di Catalogo`**.
3. Torna al **Tab 1**, sposta **`AV`** da `Network` ad `Adjacent` e scegli una sotto-opzione descrittiva (es. una rete interna o VPN).
4. Torna al **Tab 4** (e guarda la barra in alto): vedrai **`Catalogo → Tab 1`**, il **`Delta Complessivo`** scomposto tra **`Tab 1`** e **`Tab 3`**, e il chip riepilogativo della metrica cambiata.
5. Clicca **`Copia Verbale per Ingegneria`** e incolla in una nota o in Jira: troverai la sezione **`Profilazione Operativa CVSS (Tab 1)`** con tutte e 8 le metriche documentate.

---

## Prossimi passi in roadmap *(non ancora attivi)*

Tra le idee già censite nel backlog (non ancora rilasciate in questa versione) ci sono:
- Passaggio dalla scala **`P1`–`P4`** alla **Priority a 6 livelli con Risk SLA Matrix** (*Req. 20* / notifiche ACN L. 90/2024).
- **Selettore di scenario** (segnalazione esterna vs Penetration Test strutturato).
- **Import Excel multi-issue da ServiceNow** con schede *System Mapping* e *Data Mapping*.
- Nuove famiglie di domande nel Tab 2.
