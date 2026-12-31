import { ref, computed } from 'vue'
import {
  isValidCweCode,
  priorityDetailLines,
  contextStatusSummary,
  formatSignedDelta,
  formatVerbaleDeltaBreakdown
} from '../utils/triageFormatters'

export function useReportGenerator({
  selectedVuln,
  currentRisk,
  tab1ProfileSummary,
  isAutoActiveFromTab2,
  coherenceWarnings,
  coherenceScopeLabel,
  getWarningStatus,
  getJustificationText
}) {
  const copyFeedback = ref(false)
  const copyAvitFeedback = ref(false)

  // Plain-text justification notes ready for ServiceNow (AVIT) — Priority-First, zero audit score/vectors/env codes
  const avitNotesText = computed(() => {
    if (!selectedVuln.value || typeof selectedVuln.value !== 'object' || !currentRisk.value) {
      return ''
    }
    const r = currentRisk.value
    const cwePart = isValidCweCode(selectedVuln.value.cwe_id) ? ` (${selectedVuln.value.cwe_id})` : ''
    const domainPart = selectedVuln.value.domain || 'N/D'
    const rootCausePart = selectedVuln.value.root_cause || 'N/D'

    const baseLine = r.is_profile_modified
      ? `Base CVSS Fastweb (riferimento ServiceNow): ${r.original_score} (${r.original_severity_rating}) — ricalibrato dal Base di catalogo ${r.catalog_score} (${r.catalog_severity_rating})`
      : `Base CVSS Fastweb (riferimento ServiceNow): ${r.original_score} (${r.original_severity_rating}) — confermato in 1. Profilazione & CVSS`

    const profileLines = tab1ProfileSummary.value.map((m) =>
      m.modified
        ? `- ${m.code} (${m.title}): ${m.sublabel} [valore ${m.value}, ricalibrato da ${m.from}]`
        : `- ${m.code} (${m.title}): ${m.sublabel} [valore ${m.value}]`
    )

    const appliedFactors = Array.isArray(r.applied_triage_factors) ? r.applied_triage_factors : []
    const triageLines = appliedFactors.length > 0
      ? appliedFactors.map((f) => {
          const effectTxt = f.plain_effect || f.posture
          const justTxt = f.justification ? ` — ${f.justification}` : ''
          return `- ${f.question_title}: ${f.answer_label} (${f.posture}) | ${effectTxt}${justTxt}`
        })
      : ['- Nessun riscontro specifico annotato in 2. Domande Triage Ingegneria.']

    const nonPertinentFactors = Array.isArray(r.non_pertinent_triage_factors) ? r.non_pertinent_triage_factors : []
    const nonPertinentTriageLines = nonPertinentFactors.map((f) => {
      const reasonTxt = f.pertinence_reason ? ` — ${f.pertinence_reason}` : ''
      return `- ${f.question_title}: ${f.answer_label} [Fuori contesto — 0.0 impatto su questa issue]${reasonTxt}`
    })

    const mitigations = Array.isArray(r.applied_mitigations) ? r.applied_mitigations : []
    const cmLines = mitigations.length > 0
      ? mitigations.map((m) => {
          const originTag = isAutoActiveFromTab2(m.countermeasure)
            ? ' [attivata da 2. Domande Triage Ingegneria]'
            : ''
          const effectTxt = m.plain_effect || m.type
          const justTxt = m.justification ? ` — ${m.justification}` : ''
          return `- [${m.type}] ${m.name || m.countermeasure}${originTag} | ${effectTxt}${justTxt}`
        })
      : ['- Nessuna contromisura tecnica attiva in 3. Contromisure Pertinenti.']

    const nonPertinentCms = Array.isArray(r.non_pertinent_countermeasures) ? r.non_pertinent_countermeasures : []
    const nonPertinentCmLines = nonPertinentCms.map((m) => {
      const reasonTxt = m.pertinence_reason ? ` — ${m.pertinence_reason}` : ''
      return `- [${m.type}] ${m.name || m.countermeasure} [Presente sull'asset — Non mitigante per questa security issue · 0.0 impatto]${reasonTxt}`
    })

    const coherenceLines = coherenceWarnings.value.map((w) => {
      const scopeTxt = coherenceScopeLabel(w.scope)
      const status = getWarningStatus(w)
      const activeCmNote = w.reduces_risk_warning
        ? ' (Nota 2LoD: contromisura preventiva mantenuta attiva)'
        : ''
      if (status === 'justified') {
        return `- [${scopeTxt} — Giustificata] ${w.avit_summary}. Motivazione analista: ${getJustificationText(w)}${activeCmNote}`
      }
      if (status === 'action_item') {
        return `- [${scopeTxt} — Action Item aperto] ${w.avit_summary}. ${getJustificationText(w)}${activeCmNote}`
      }
      return `- [${scopeTxt} — Da verificare] ${w.avit_summary}. Incoerenza aperta da confermare prima della chiusura.`
    })

    const avitParts = [
      `VALUTAZIONE DI TRIAGE: ${selectedVuln.value.name}${cwePart}`,
      `Dominio / Causa Radice: ${domainPart} | ${rootCausePart}`,
      `Priorità Risultante: ${r.action_priority} | Risk SLA: ${r.risk_sla?.text || 'N/D'}`,
      ...priorityDetailLines(r),
      `Guida Operativa Ingegneria: ${r.action_guidance}`,
      baseLine,
      '',
      'PROFILAZIONE CVSS FASTWEB (1. Profilazione & CVSS):',
      ...profileLines,
      '',
      'RISCONTRI TECNICI (2. Domande Triage Ingegneria):',
      ...triageLines,
      '',
      'CONTROMISURE PERTINENTI (3. Contromisure Pertinenti):',
      ...cmLines
    ]

    if (nonPertinentTriageLines.length > 0) {
      avitParts.push('', 'RISCONTRI TECNICI FUORI CONTESTO (0.0 IMPATTO SU QUESTA ISSUE):', ...nonPertinentTriageLines)
    }

    if (nonPertinentCmLines.length > 0) {
      avitParts.push('', 'CONTROLLI PRESENTI SULL\'ASSET — NON MITIGANTI PER QUESTA ISSUE (0.0 IMPATTO):', ...nonPertinentCmLines)
    }

    if (coherenceLines.length > 0) {
      avitParts.push('', 'VERIFICA COERENZA CROSS-TAB:', ...coherenceLines)
    }

    return avitParts.join('\n')
  })

  const copyAvitNotes = () => {
    if (!avitNotesText.value) return
    navigator.clipboard.writeText(avitNotesText.value)
    copyAvitFeedback.value = true
    setTimeout(() => { copyAvitFeedback.value = false }, 3000)
  }

  // Copy Meeting Summary for Engineering Minutes (Priority-First Markdown + collapsible Audit section)
  const copyMeetingSummary = () => {
    if (!selectedVuln.value || !currentRisk.value) return

    const r = currentRisk.value

    const mitigationsText = r.applied_mitigations.length > 0
      ? r.applied_mitigations
          .map(m => {
            const originTag = isAutoActiveFromTab2(m.countermeasure) ? ' (Attivata da 2. Domande Triage Ingegneria)' : ''
            return `- **[${m.type}] ${m.name || m.countermeasure}${originTag}**: ${m.plain_effect || m.type} (${m.justification})`
          })
          .join('\n')
      : '_Nessuna contromisura tecnica attiva._'

    const appliedFactors = Array.isArray(r.applied_triage_factors) ? r.applied_triage_factors : []
    const triageText = appliedFactors.length > 0
      ? appliedFactors
          .map(f => `- **${f.question_title}**: ${f.answer_label} _(${f.posture})_ — **${f.plain_effect || f.posture}** (${f.justification})`)
          .join('\n')
      : '_Nessun chiarimento tecnico annotato._'

    const nonPertinentFactors = Array.isArray(r.non_pertinent_triage_factors) ? r.non_pertinent_triage_factors : []
    const nonPertinentTriageVerbaleSection = nonPertinentFactors.length > 0
      ? `\n#### Riscontri Tecnici Annotati Fuori Contesto (0.0 Impatto):\n${nonPertinentFactors
          .map(f => `- **${f.question_title}**: ${f.answer_label} — _Fuori contesto · 0.0 impatto su questa issue_ (${f.pertinence_reason || f.justification})`)
          .join('\n')}\n`
      : ''

    const nonPertinentCms = Array.isArray(r.non_pertinent_countermeasures) ? r.non_pertinent_countermeasures : []
    const nonPertinentCmVerbaleSection = nonPertinentCms.length > 0
      ? `\n#### Controlli Presenti sull'Asset — Non Mitiganti per Questa Issue (0.0 Impatto):\n${nonPertinentCms
          .map(m => `- **[${m.type}] ${m.name || m.countermeasure}**: _Presente sull'asset — Non mitigante per questa security issue (0.0 impatto)_ (${m.pertinence_reason || m.justification})`)
          .join('\n')}\n`
      : ''

    const profileLinesText = tab1ProfileSummary.value
      .map(m =>
        m.modified
          ? `- **${m.code} (${m.title})**: \`${m.from} → ${m.value}\` _(Modificato rispetto al catalogo)_ — **${m.sublabel}**`
          : `- **${m.code} (${m.title})**: \`${m.value}\` — ${m.sublabel}`
      )
      .join('\n')

    const changesInline = (r.base_metric_changes || [])
      .map(ch => `\`${ch.metric}: ${ch.from} → ${ch.to}\``)
      .join(', ')

    const vectorLineParts = []
    if (r.is_profile_modified) {
      vectorLineParts.push(
        `- **Vettore Base di Catalogo**: \`${r.catalog_vector}\` (Score: **${r.catalog_score}** — ${r.catalog_severity_rating})`
      )
      vectorLineParts.push(
        `- **Vettore Base Profilato (1. Profilazione & CVSS)**: \`${r.original_vector}\` (Score: **${r.original_score}** — ${r.original_severity_rating} | Delta 1. Profilazione & CVSS: **${formatSignedDelta(r.profile_delta)}** | Modifiche: ${changesInline})`
      )
    } else {
      vectorLineParts.push(
        `- **Vettore Base di Catalogo**: \`${r.catalog_vector}\` (Score: **${r.catalog_score}** — ${r.catalog_severity_rating}) — _Confermato invariato in 1. Profilazione & CVSS_`
      )
    }
    if (r.is_triage_aggravated) {
      vectorLineParts.push(
        `- **Vettore con Aggravanti (2. Domande Triage Ingegneria)**: \`${r.aggravated_vector}\` (Score: **${r.aggravated_score}** — ${r.aggravated_severity_rating} | Delta 2. Domande Triage Ingegneria: **${formatSignedDelta(r.triage_aggravation_delta)}**)`
      )
    }
    const vectorLines = vectorLineParts.join('\n')

    const deltaBreakdown = formatVerbaleDeltaBreakdown(r)

    const auditTechnicalEffects = [
      ...appliedFactors.map(f => `- [Triage] ${f.question_title} (${f.answer_label}): \`${f.effect}\``),
      ...r.applied_mitigations.map(m => `- [${m.countermeasure}] ${m.name || m.countermeasure}: \`${m.effect}\``),
      ...nonPertinentFactors.map(f => `- [Triage · Fuori contesto] ${f.question_title} (${f.answer_label}): \`${f.effect}\``),
      ...nonPertinentCms.map(m => `- [${m.countermeasure} · Fuori contesto] ${m.name || m.countermeasure}: \`${m.effect}\``)
    ]
    const auditEffectsBlock = auditTechnicalEffects.length > 0
      ? `\n\n**Dettaglio Effetti Tecnici Raw (Audit):**\n${auditTechnicalEffects.join('\n')}`
      : ''

    const auditCoherenceLines = coherenceWarnings.value.map((w) => {
      const status = getWarningStatus(w)
      const statusTxt = status === 'justified'
        ? `Giustificata (${getJustificationText(w)})`
        : status === 'action_item'
          ? `ACTION ITEM APERTO (${getJustificationText(w)})`
          : 'APERTA (non giustificata)'
      return `- [${w.id}] ${w.audit_detail} — Stato: ${statusTxt}`
    })
    const auditCoherenceBlock = auditCoherenceLines.length > 0
      ? `\n\n**Audit Regole Coerenza Cross-Tab:**\n${auditCoherenceLines.join('\n')}`
      : ''

    const coherenceVerbaleSection = coherenceWarnings.value.length > 0
      ? `\n#### Verifica di Coerenza Cross-Tab:\n${coherenceWarnings.value
          .map((w) => {
            const scopeTxt = coherenceScopeLabel(w.scope)
            const status = getWarningStatus(w)
            const activeCmNote = w.reduces_risk_warning
              ? ' _(Nota 2LoD: contromisura preventiva mantenuta attiva)_'
              : ''
            if (status === 'justified') {
              return `- **Nota di coerenza [${scopeTxt}]**: ${w.avit_summary}. _Giustificazione analista:_ ${getJustificationText(w)}${activeCmNote}`
            }
            if (status === 'action_item') {
              return `- **⏳ Action Item aperto [${scopeTxt}]**: ${w.avit_summary}. ${getJustificationText(w)}${activeCmNote}`
            }
            return `- **⚠️ Incoerenza aperta [${scopeTxt}]**: ${w.avit_summary}. _Da verificare/confermare prima della chiusura._`
          })
          .join('\n')}\n`
      : ''

    const cweLine = isValidCweCode(selectedVuln.value.cwe_id)
      ? `\n- **CWE**: ${selectedVuln.value.cwe_id}`
      : ''

    const domainVal = selectedVuln.value.domain || 'N/D'
    const rootCauseVal = selectedVuln.value.root_cause || 'N/D'
    const baseServiceNowLine = r.is_profile_modified
      ? `**${r.original_score}** (${r.original_severity_rating}) — _ricalibrato dal catalogo ${r.catalog_score} (${r.catalog_severity_rating})_`
      : `**${r.original_score}** (${r.original_severity_rating})`

    const summary = `### Verbale di Condivisione Vulnerabilità: ${selectedVuln.value.name}
- **Priorità Risultante**: **${r.action_priority}** _(${contextStatusSummary(r).label})_
- **Risk SLA**: ${r.risk_sla?.text || 'N/D'}
${priorityDetailLines(r).map((l) => `- ${l}`).join('\n')}
- **Guida Operativa Ingegneria**: ${r.action_guidance}
- **Base CVSS Fastweb (ServiceNow)**: ${baseServiceNowLine}
- **Dominio / Causa Radice**: ${domainVal} | ${rootCauseVal}${cweLine}

#### Profilazione Operativa CVSS Fastweb (1. Profilazione & CVSS):
${profileLinesText}

#### Domande di Triage & Chiarimenti con Ingegneria / Pentester:
${triageText}

#### Contromisure Tecniche Applicate:
${mitigationsText}
${nonPertinentTriageVerbaleSection}${nonPertinentCmVerbaleSection}${coherenceVerbaleSection}
#### Dettaglio Tecnico & Audit CVSS:
_Uso interno di audit — non copiare sul Base Score di ServiceNow._
${vectorLines}
- **Vettore Tecnico Contestualizzato (Audit)**: \`${r.modified_vector}\`
- **Indice Contestuale (Audit)**: **${r.real_risk_score}** (${r.severity_rating}) | **Delta Complessivo vs Catalogo**: **${formatSignedDelta(r.total_delta)}** ${deltaBreakdown}${auditEffectsBlock}${auditCoherenceBlock}
`
    navigator.clipboard.writeText(summary)
    copyFeedback.value = true
    setTimeout(() => { copyFeedback.value = false }, 3000)
  }

  return {
    copyFeedback,
    copyAvitFeedback,
    avitNotesText,
    copyAvitNotes,
    copyMeetingSummary
  }
}
