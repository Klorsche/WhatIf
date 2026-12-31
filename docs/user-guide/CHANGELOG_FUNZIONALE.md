# Registro Funzionale delle Novità — What If Triage Copilot

> Questo documento riassume in linguaggio semplice **cosa è già stato rilasciato e validato** nel tool, così puoi capire subito cosa cambia nel tuo lavoro quotidiano ai tavoli di condivisione.

---

## `IDEA-09` — Espansione Famiglie Domande Triage in Tab 2: CSRF, IDOR, RCE, TLS, Secrets *(Validata)*

### Cosa è stato migliorato (in parole semplici)
- **5 nuove famiglie tecniche dedicate in `2. Domande Triage Ingegneria`**: 38 vulnerabilità del catalogo ServiceNow escono dal profilo generico e ricevono domande mirate ad alto valore decisionale (2 domande per famiglia, 10 nuove domande totali, portando il catalogo da 6 a **11 famiglie** e da 17 a **27 domande**):
  - **CSRF & Richieste State-Changing** (4 finding, incluso *Cookie Without SameSite Attribute*): trasporto credenziali cross-origin (cookie ambientale vs header esplicito / JSON con preflight CORS restrittivo) e criticità dell'azione forgiabile / conferma step-up.
  - **IDOR & Broken Access Control** (6 finding): non-enumerabilità degli identificatori (attiva solo sui finding con object ID, esclusa automaticamente sui finding di pura autorizzazione funzionale) e raggio d'azione intra-tenant vs cross-tenant.
  - **Command Injection, Deserializzazione & RCE** (5 finding): privilegi e confinamento verificato del runtime (root/host vs non-root vs distroless/no-shell/seccomp) e raggiungibilità post-exploitation (segreti cloud/movimento laterale vs worker effimero isolato).
  - **TLS, Crittografia in Transito & Certificati** (11 finding): tratta in cui termina il canale debole (esclusa automaticamente su finding crittografici offline o browser come chiave corta, pinning, OCSP, HSTS, mixed content) e sensibilità dei dati sul canale.
  - **Secrets, Credenziali & Archiviazione Dati Sensibili** (12 finding): validità/privilegi del segreto o dato esposto e punto di esposizione dell'artefatto (pubblico/distribuito vs accesso interno ristretto).
- **13 nuove regole di coerenza Cross-Tab (`COH-R01E..R07C`, `COH-F15..F17`, totale 64 regole)**: segnalano disallineamenti tra `1. Profilazione & CVSS` e `2. Domande Triage Ingegneria` su Confidenzialità, Integrità, Privilegi Richiesti e Vettore d'Attacco, oltre a 3 nuove **Contraddizioni col Finding** su CSRF, risorse di altri clienti e segreti riutilizzati / dati di produzione esposti.
- **Zero cannibalizzazione e Gate `08-security-architect` recepito**: tutte le famiglie esistenti (`auth_session`, `cloud_misconfig`, `xss`, `sqli`, `ssrf`) restano invariate; sul confinamento RCE il mitigante agisce solo sulla complessità d'attacco senza annullare eventuali estensioni di Scope dovute a segreti/rete raggiungibili.

---

## `IDEA-20` — Pertinenza Autorevole Tab 2 & Tab 3: "Vere Incoerenze" vs "Fuori Contesto" *(Validata)*

### Cosa è stato migliorato (in parole semplici)
- **Separazione netta tra controlli/risposte pertinenti e fuori contesto (calcolata dal Backend)**: per ogni vulnerabilità selezionata, il motore valuta automaticamente quali domande di **`2. Domande Triage Ingegneria`** e quali contromisure di **`3. Contromisure Pertinenti`** incidono davvero sul vettore tecnico della issue e quali invece sono **fuori contesto**.
- **Impatto `0.0` garantito e zero falsi allarmi sul fuori contesto**: puoi comunque annotare una risposta fuori contesto in Tab 2 o attivare in Tab 3 una difesa presente sull'asset (es. *Cifratura at Rest* su una *SQL Injection*, o *WAF* su un *IDOR*) per documentare quanto dichiarato da Ingegneria — il tool garantisce **impatto `0.0`** su punteggio e Priority Req. 20 e **non genera falsi alert di incoerenza**, distinguendoli nettamente dalle **vere incoerenze** (che continuano a scattare quando entrambi i lati sono pertinenti).
- **UX pulita e simmetrica in Tab 2 e Tab 3**: le domande di triage fuori contesto restano nascoste di default dietro il pulsante **`Mostra anche domande fuori contesto (N)`** (esattamente come **`Mostra anche non pertinenti (N)`** in Tab 3), con badge neutro **`Fuori contesto · 0.0 impatto`**. Le risposte di Tab 2 fuori contesto non auto-attivano più contromisure non pertinenti in Tab 3.
- **Tracciabilità separata in Tab 4, Verbale Markdown e Note AVIT**: i controlli *Presenti sull'asset — Non mitiganti per questa issue* e i riscontri *Fuori contesto* compaiono in sezioni neutre dedicate, senza mescolarsi alle mitigazioni o aggravanti effettive.
- **Alert espliciti di *Contraddizione col Finding* (`COH-F01..F14`, 21 regole su 69 Security Issue)**: quando una risposta di Tab 2 o una contromisura di Tab 3 contraddice direttamente il finding stesso (es. *HttpOnly / Token-Based Refresh Token HttpOnly* su *Cookie Without HttpOnly*, *MFA Obbligatorio / Solo su Amministratori / `CTRL-MFA`* su *Missing MFA*, *Nessun MFA* su *MFA Brute-Forcing / Reusable MFA*, *Reverse Proxy* su *WAF Bypass via Direct IP*, *Log locali / SIEM* su *No Auditing or Logging Logic*, *Account Aziendali* su *Registration*, *PAM* su *Root Login / Default / Hardcoded Secrets*, *Cifratura in Transit/at Rest*, *Hardening*, *JWT/Signature*, *IMDSv2*), il tool segnala esplicitamente la **Contraddizione col Finding**, mantenendo a `0.0` eventuali voci escluse.
- **Protezione anti-over-mitigation (2LoD)**: *IP Allowlist* è ora pertinente su tutte le vulnerabilità esposte di rete dove riduce la superficie d'attacco (es. SQLi, IDOR, Console Admin), ma automaticamente esclusa (`0.0`) su vettori client-side (`UI:R`, tutti gli XSS, CSRF, Clickjacking, CORS, Open Redirect), TLS/cleartext, at-rest/segreti, DNS/mail e supply-chain outbound.

---

## `IDEA-19` — Controllo di Coerenza Cross-Tab (Tab 1 ↔ Tab 2 ↔ Tab 3) & Giustificazione Analista *(Validata)*

### Cosa è stato migliorato (in parole semplici)
- **Avvisi automatici di incoerenza tra Tab (non bloccanti)**: se compili scelte in palese contraddizione tra **`1. Profilazione & CVSS`**, **`2. Domande Triage Ingegneria`** e **`3. Contromisure Pertinenti`** (es. *Confidenzialità None/Public* in Tab 1 ma *Credenziali/PII nel DB* in Tab 2, oppure *Nessun MFA* in Tab 2 ma *MFA attivo* in Tab 3), il tool segnala l'incoerenza con un badge **`⚠ N`** sulla Tab Bar e un riquadro contestuale **senza modificare automaticamente il Base Score**.
- **Azioni rapide sul posto**: pulsante **"Ricontrolla Tab X →"** (con salto diretto ed evidenziazione della metrica in Tab 1) e pulsante **"Disattiva contromisura"** nei Tab 3 e 4.
- **Possibilità di "difendere" l'incoerenza**: l'analista può selezionare una delle motivazioni predefinite (incluso **`⏳ Action Item aperto`** e fallback ***Altro*** con testo libero min. 20 caratteri), con avvertenza 2LoD quando resta attiva una contromisura preventiva che abbassa score/Priority.
- **Tracciabilità nel Verbale & Note AVIT**: sia le incoerenze aperte/Action Item sia quelle giustificate vengono riportate in linguaggio parlante nelle **Note AVIT** e nel **Verbale Tecnico completo** (con dettaglio tecnico nella sezione Audit).

---

## `IDEA-12` — Hardening Pre-Produzione Configurazione Backend *(Validata)*

- **`DEBUG`, `SECRET_KEY`, `ALLOWED_HOSTS` e `CORS_ALLOWED_ORIGINS`** ora sono letti da variabili d'ambiente in `docker-compose.yml` con default sicuri (`DEBUG=False`, nessun wildcard `*` su host o CORS).

---

## `IDEA-13` + `CTRL-IP-ALLOWLIST` — Priority a 6 Livelli & Risk SLA (Req. 20) e IP Allowlist *(Validata)*

### Cosa è stato migliorato (in parole semplici)
- **Nuova Priority a 6 livelli con Risk SLA (Req. 20 — Rischio Tecnico)**: al posto della vecchia scala `P1`–`P4` ora vedi subito sia nella **barra superiore fissa** (con SLA) sia nel Tab **`4. Sintesi & Verbale`**, nelle **Note AVIT** e nel **Verbale completo** una priorità a 6 livelli:
  - **`P1 - Emergency` (7 giorni)** · **`P2 - Urgent` (15 giorni)** · **`P3 - Critical` (30 giorni)** · **`P4 - High` (3 mesi / 90 gg)** · **`P5 - Medium` (6 mesi / 180 gg)** · **`P6 - Low` (12 mesi / 365 gg)**.
- **Regole chiare e difendibili**:
  - **Impatto Critico**: compromissione su almeno 2 pilastri C/I/A `High`, oppure 1 `High` con severità critica, oppure anche un singolo `C:H`/`I:H`/`A:H` su asset pubblico senza autenticazione. Una contromisura fa scendere sotto Critico solo se porta C/I/A sotto `High`.
  - **Controlli compensativi L7 (WAF, API Gateway, Reverse Proxy)**: su una vulnerabilità critica mitigano al massimo fino a **`P3 - Critical` (30 gg)**, mai `P4 - High`; l'MFA non mitiga endpoint senza autenticazione.
  - **Non immediatamente sfruttabile (`P4 - High`, 90 gg)**: autenticazione forte, complessità intrinseca alta, interazione utente richiesta, asset non esposto, accesso locale/fisico, oppure accesso interno ristretto (VPN o IP Allowlist ristretta).
  - **Asset dietro VPN o IP Allowlist**: se l'accesso è ristretto a bastion/subnet dedicate → **`P4 - High` (90 gg)**; se l'allowlist o la VPN coprono un'ampia superficie interna (es. NAT egress di tutti i dipendenti) seleziona ***Ampia superficie interna*** → **`P3 - Critical` (30 gg)**.
  - **Asset ibrido**: in caso di dubbio tra **Corporate** e **Prodotto/Servizio Clienti**, scegli sempre **Corporate** (criterio conservativo).
  - **Self-Registration Pubblica**: nuova domanda in **`2. Domande Triage Ingegneria`** (*Provisioning degli Account Autenticati*), che tratta gli account liberamente registrabili su Internet come assenza di autenticazione.
  - **Notifica ACN (Legge n. 90/2024)**: impone il floor **`P2 - Urgent` (15 gg)** (`P1 - Emergency` vince se applicabile), blocca l'esposizione su *Pubblica* con l'avviso *"ACN segnala solo tematiche su asset esposti"*; un eventuale downgrade sotto `P2 - Urgent` richiede la spunta **Deroga formale ACN approvata** (tracciata nel Verbale).
  - **Software vulnerabile non exploitabile**: deselezionando *Sfruttabile nel contesto attuale* la Priority diventa **`P6 - Low`** (salvo notifica ACN).
  - **Nota informativa Attack Chain**: spuntabile solo come contesto nel Verbale, non altera la Priority tecnica (niente double counting).
  - **Override 2LoD**: consente di forzare qualsiasi livello con motivazione obbligatoria (min. 20 caratteri), tracciata nel Verbale e nelle Note AVIT.
- **Nuova contromisura `IP Allowlist (Restrizione Accesso per IP Sorgente)`**: il catalogo nel Tab **`3. Contromisure Pertinenti`** passa da **16** a **17** controlli. Attivala **solo** se il filtro opera a livello di rete (Firewall, Load Balancer, Security Group, IP-set WAF) sull'IP sorgente reale (mai header HTTP falsificabili) e su range ristretti.

### Come provarlo subito
1. Apri una vulnerabilità critica in **`1. Profilazione & CVSS`** e guarda nella barra superiore fissa la **Priority a 6 livelli con SLA** (es. `P1 - Emergency · 7 gg`).
2. Nel Tab **`2. Domande Triage Ingegneria`** cerca la domanda ***Provisioning degli Account Autenticati*** per verificare il comportamento in caso di self-registration pubblica.
3. Nel Tab **`3. Contromisure Pertinenti`** clicca **`Mostra tutte (17)`** e individua **`IP Allowlist (Restrizione Accesso per IP Sorgente)`**.
4. Nel Tab **`4. Sintesi & Verbale`** prova a spuntare **Notifica ACN** (vedrai l'esposizione bloccata su *Pubblica* e il floor `P2 - Urgent`) oppure prova **`Override 2LoD`** inserendo una motivazione di almeno 20 caratteri.

---

## Baseline & Fondamenta (Già attive)

Le fondamenta del tool garantiscono valutazioni trasparenti, difendibili e pronte per essere condivise con Ingegneria e Pentester:

- **Motore di calcolo affidabile e conservativo**: le contromisure **`Preventive`** riducono il punteggio in modo coerente con lo standard CVSS, senza **mai aumentare** il rischio e senza azzerarlo artificialmente.
- **Netta distinzione `Preventive` vs `Detective`**: i controlli di monitoraggio (`SIEM`, `EDR`) vengono tracciati per il loro contributo sulla rapidità di scoperta (**MTTD**) senza alterare il punteggio CVSS numerico.
- **Filtro pulito delle contromisure (niente rumore)**: nel **Tab `3. Contromisure Pertinenti`** vedi solo le difese davvero pertinenti alla vulnerabilità selezionata. Se vuoi aggiungerne un'altra confermata dal team, puoi aprire **`Mostra tutte (17)`** e l'eventuale selezione extra viene segnalata con il badge **`Aggiunta manualmente`**.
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

## `IDEA-15` — Tab 2 Attivo: Auto-Attivazione Contromisure, Aggravanti Real-Time & Reset Risposte *(Validata)*

### Cosa è stato migliorato (in parole semplici)
- **Le risposte del Tab 2 ora aggiornano il punteggio in tempo reale**:
  - Scegliere una risposta **`Mitigante`** può **attivare automaticamente la contromisura collegata nel Tab 3** (badge blu/indaco **`Attivata da Tab 2`**, comunque spegnibile a mano se serve) oppure applicare una mitigazione diretta prudente, riducendo subito lo score in alto.
  - Scegliere una risposta **`Aggravante`** (es. *LocalStorage senza HttpOnly*, *DBA/Root*, *IMDSv1*, *Nessun MFA*) aggiorna subito il punteggio **verso l'alto** mostrando un Delta positivo in rosso (**`+`**).
- **Chip chiari sulle opzioni del Tab 2**: sotto alle risposte vedi in anticipo se accenderanno una contromisura (**`Attiva: ...`**) e quali parametri CVSS verranno toccati (chip verdi o rossi).
- **Reset semplice se clicchi per sbaglio**: puoi **ricliccare la stessa risposta** per deselezionarla, oppure usare **`Azzera risposta`** (sulla singola domanda) o **`Azzera tutte le risposte`** (in alto a destra nel Tab 2). Rientrano immediatamente aggravanti e contromisure auto-attivate, senza toccare eventuali controlli che avevi acceso a mano nel Tab 3.
- **Chiarezza visiva nel Tab 3 e nel Tab 4**:
  - Nel **Tab 3** distingui a colpo d'occhio i controlli **`Attivata da Tab 2`** (badge blu/indaco) da quelli **`Aggiunta manualmente`** (badge ambra con l'avviso *"Controllo fuori profilo — verificare applicabilità reale"*).
  - Nel **Tab 4** compare il nuovo riquadro **`Vettore con Aggravanti (Tab 2)`** quando emergono aggravanti, il **`Delta Complessivo`** scomposto tra **`Tab 1`**, **`Aggravanti Tab 2`** e **`Mitigazioni`**, e il verbale Markdown riporta ogni riscontro del tavolo con effetto, motivazione e origine delle contromisure.

### Come provarlo subito
1. Nel **Tab `1. Profilazione & CVSS`** cerca **`No Method to Change Password`** (Base CVSS **`5.3`**).
2. Vai al **Tab `2. Domande Triage Ingegneria`**:
   - Seleziona **`MFA Obbligatorio`**: lo score in alto scende subito **`5.3 → 3.7`**.
   - Cambia risposta e seleziona **`Nessun MFA`**: lo score in alto sale subito **`5.3 → 6.1`** (con Delta rosso **`+0.8`**) e nel **Tab 4** vedi il riquadro **`Vettore con Aggravanti (Tab 2)`**.
   - **Riclicca `Nessun MFA`** (oppure premi **`Azzera risposta`**): lo score rientra immediatamente a **`5.3`** senza perdere eventuali contromisure accese a mano nel Tab 3.

---

## `IDEA-16` — CVSS Fastweb (Label ServiceNow), Esempi Operativi & Spunti tra Tab *(Validata)*

### Cosa è stato migliorato (in parole semplici)
- **42 label ufficiali CVSS Fastweb nel Tab `1. Profilazione & CVSS`**: sotto ogni metrica (`AV`, `AC`, `PR`, `UI`, `S`, `C`, `I`, `A`) scegli prima la branca standard CVSS 3.1 (es. *Network* o *Adjacent*) e poi la **label ufficiale usata su ServiceNow** (es. `Internet`, `Internet - Fastweb`, `Office`, `DataCenter`, `VPN`, `Subnet`, `Minimal –Guest`, `Social Engineering`, `Special PII`, `Significant/Dirupted`). Ogni label è collegata 1:1 al relativo valore numerico standard CVSS v3.1.
- **Cassetto espandibile `Esempi operativi di riferimento` (sola consultazione)**: sotto ogni metrica trovi un cassetto richiudibile che conserva gli esempi concreti di riferimento senza modificare il calcolo. È utile soprattutto nei **triage senza pentester al tavolo** (es. segnalazioni *Responsible Disclosure / Bug Bounty*) per confrontare la valorizzazione letta su ServiceNow con il contesto reale e capire se confermarla o ricalibrarla.
- **Avvisi di attenzione contestuali (`⚠️`)**: quando selezioni una label che richiede cautela operativa (es. `DataCenter`, `VPN`, `Office`, `Credential of other system`, `Minimal –Guest`), compare subito un breve riquadro ambra direttamente sotto la scheda.
- **Spunti chiari tra Tab (mai automatici o bloccanti)**: le scelte fatte in **`1. Profilazione & CVSS`** **non attivano né spengono mai controlli di nascosto**, ma mostrano un box compatto **`Spunti da 1. Profilazione & CVSS`** e badge dedicati in **`2. Domande Triage Ingegneria`** e **`3. Contromisure Pertinenti`**:
  - **Badge azzurro `Verifica consigliata da 1. Profilazione & CVSS`**: segnala subito quali domande o contromisure conviene verificare con Ingegneria;
  - **Badge ambra `Mitigazione o aggravante già considerata in 1. Profilazione & CVSS`**: avvisa quando un fattore è già espresso nel punteggio Base Fastweb per evitare di conteggiarlo due volte, **senza bloccare l'analista** se esiste davvero una protezione aggiuntiva.
- **Nomi dei Tab uniformati ovunque e Verbale completo**: badge, box riepilogativi, **`4. Sintesi & Verbale`** e il testo Markdown copiato usano sempre i **veri titoli dei Tab** (`1. Profilazione & CVSS`, `2. Domande Triage Ingegneria`, `3. Contromisure Pertinenti`, `4. Sintesi & Verbale`) e riportano tutte e 8 le label Fastweb nella sezione **`Profilazione Operativa CVSS Fastweb (1. Profilazione & CVSS)`**.

### Come provarlo subito
1. Nel Tab **`1. Profilazione & CVSS`** cerca **`SQL Injection`** e simula un contesto interno con dati sensibili: in `AV` scegli **`Adjacent` → `VPN`** (leggi il breve avviso `⚠️` che compare sotto) e in `C` scegli **`High` → `Special PII`**.
2. Apri il cassetto **`Esempi operativi di riferimento`** sotto `AV` o `C`: puoi consultare gli esempi concreti in sola lettura senza alterare il punteggio.
3. Passa al Tab **`2. Domande Triage Ingegneria`** e al Tab **`3. Contromisure Pertinenti`**: vedrai il box **`Spunti da 1. Profilazione & CVSS`** con i badge azzurri **`Verifica consigliata da 1. Profilazione & CVSS`** e ambra **`Mitigazione o aggravante già considerata in 1. Profilazione & CVSS`**. Verifica che nessun controllo sia stato attivato automaticamente solo per aver cambiato label nel Tab 1.
4. Vai al Tab **`4. Sintesi & Verbale`** e clicca **`Copia Verbale per Ingegneria`**: controlla che la sezione **`Profilazione Operativa CVSS Fastweb (1. Profilazione & CVSS)`** riporti tutte e 8 le label scelte e i veri titoli dei Tab.

---

## `IDEA-10` — Ricerca per Codice `CWE-xxx` in `1. Profilazione & CVSS` *(Validata)*

### Cosa è stato migliorato (in parole semplici)
- **Ricerca diretta per codice CWE**: nella barra di ricerca di **`1. Profilazione & CVSS`** ora puoi digitare direttamente un codice CWE preso da un report di pentest o da ServiceNow (es. `CWE-89`, `CWE-79` oppure anche solo il numero `89`).
- **Riconoscimento immediato nei risultati**: accanto alle voci trovate nel menu a tendina vedi subito il badge **`CWE-...`**, così scegli al volo la vulnerabilità corretta anche senza ricordarne il titolo esatto.
- **Click rapidi più fluidi**: i click veloci sui controlli dell'interfaccia rispondono ora in modo fluido e senza rallentamenti durante il triage.

### Come provarlo subito
1. Vai al Tab **`1. Profilazione & CVSS`**.
2. Nella barra di ricerca digita **`CWE-89`** (oppure **`CWE-79`** o solo **`89`**).
3. Nel menu a tendina vedrai comparire le vulnerabilità corrispondenti con il badge **`CWE-...`** ben visibile accanto al titolo.

---

## `IDEA-18` — UI Priority-First, Note AVIT per ServiceNow, Linguaggio Parlante & Policy VPN *(Validata — 29/12/2026)*

### Quale problema operativo risolve
Durante i tavoli di condivisione e il successivo aggiornamento di ServiceNow, mostrare il punteggio *Contextualized* e le sigle tecniche Environmental in primo piano poteva generare confusione con i campi **Base Score** ufficiali dell'AVIT. Inoltre, i PM dovevano filtrare a mano cosa copiare nelle note operative e cosa tenere solo per audit interno.

### Cosa è stato migliorato (in parole semplici)
- **Gerarchia Priority-First nell'intestazione e in `4. Sintesi & Verbale`**: ora al centro c'è subito la **`Priorità Risultante`** (es. `P2 - High Priority`) insieme allo stato sintetico del contesto (*Mitigata dal contesto*, *Aggravata dal contesto* o *Allineata al Base CVSS*) e al **`Base CVSS (ServiceNow)`** ben distinto. L'indice contestuale resta visibile in modo discreto nell'intestazione come pillola di audit (*`Indice Contestuale (Audit)`*, con promemoria *"non copiare sul Base Score di ServiceNow"*).
- **Pulsante primario `Copia Note AVIT`**: presente sia nella barra dei Tab sia in **`4. Sintesi & Verbale`** (con anteprima **`Note Giustificative per AVIT (ServiceNow)`**). Copia un testo semplice, pulito e pronto da incollare direttamente nelle note dell'AVIT su ServiceNow, **senza** punteggio *Contextualized*, delta o sigle tecniche che possano confondere i campi Base Score.
- **Linguaggio parlante al posto delle sigle criptiche Environmental**: in **`2. Domande Triage Ingegneria`**, **`3. Contromisure Pertinenti`** e **`4. Sintesi & Verbale`** non compaiono più in primo piano le vecchie sigle tecniche. Al loro posto trovi frasi chiare che spiegano subito il verso (*Mitiga* / *Aggrava il contesto*) e su quali voci del Base Score incide quel fattore.
- **Pannello collassabile `Dettaglio Tecnico & Audit CVSS`** *(chiuso di default in `4. Sintesi & Verbale`)*: quando serve approfondire per audit interno, Jira o Confluence, basta aprirlo per consultare l'indice contestuale, i delta scomposti, i vettori tecnici e gli effetti raw, oppure cliccare **`Copia Verbale Tecnico completo`**.
- **Esempi operativi associati 1:1 alla label Fastweb scelta**: in **`1. Profilazione & CVSS`**, aprendo **`Esempi operativi di riferimento`**, trovi in evidenza gli esempi specifici della label Fastweb selezionata (con contatore `specifici / totali`). Tutti gli altri esempi della stessa fascia CVSS restano sempre consultabili subito sotto nella sezione ***"Altri esempi della stessa fascia CVSS"***.
- **Policy Fastweb su VPN Corporate (`AV:A`)**: selezionando **`Adjacent` → `VPN`** in **`1. Profilazione & CVSS`**, al posto dell'avviso giallo di cautela compare una **nota informativa blu** che conferma la policy aziendale: la VPN Corporate è classificata come **`AV:A`** in quanto protetta da MFA obbligatorio e strumenti aziendali gestiti (con promemoria di verificare comunque eventuali controlli applicativi o di microsegmentazione aggiuntivi).

### Come provarlo subito
1. Seleziona una vulnerabilità in **`1. Profilazione & CVSS`** (es. `SQL Injection`).
2. In **`AV`** scegli **`Adjacent` → `VPN`**: vedrai la **nota informativa blu** della policy Fastweb su VPN Corporate.
3. Apri **`Esempi operativi di riferimento`** sotto **`AV`**: in alto vedi gli esempi specifici per **`VPN`**, e sotto ***"Altri esempi della stessa fascia CVSS"*** trovi quelli delle altre label adiacenti.
4. Passa a **`2. Domande Triage Ingegneria`** e **`3. Contromisure Pertinenti`**: osserva che sulle risposte e sulle contromisure compaiono frasi leggibili al posto delle sigle tecniche.
5. Vai a **`4. Sintesi & Verbale`**: verifica la priorità in primo piano, l'anteprima **`Note Giustificative per AVIT (ServiceNow)`** e il pulsante **`Copia Note AVIT`**. Per i vettori di audit e il pulsante **`Copia Verbale Tecnico completo`**, espandi **`Dettaglio Tecnico & Audit CVSS`**.

---

## Prossimi passi in roadmap *(non ancora attivi)*

Tra le idee già censite nel backlog (non ancora rilasciate in questa versione) ci sono:
- **Selettore di scenario** (segnalazione esterna vs Penetration Test strutturato).
- **Import Excel multi-issue da ServiceNow** con schede *System Mapping* e *Data Mapping*.
- Nuove famiglie di domande nel Tab 2.
