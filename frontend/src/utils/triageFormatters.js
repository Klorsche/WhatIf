// Pure formatters, constants, and stateless helpers for What If Triage Copilot

export const BASE_METRIC_ORDER = ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A']

// Metric metadata with junior-friendly Italian descriptions and questions
export const metricMeta = {
  AV: {
    code: 'AV',
    title: 'Vettore d\'Attacco (Accesso)',
    hint: 'Da dove può colpire l\'attaccante?',
    values: ['N', 'A', 'L', 'P'],
    valueLabels: { N: 'Network', A: 'Adjacent', L: 'Local', P: 'Physical' }
  },
  AC: {
    code: 'AC',
    title: 'Complessità d\'Attacco',
    hint: 'Quanto è difficile preparare ed eseguire l\'exploit?',
    values: ['L', 'H'],
    valueLabels: { L: 'Low (Facile)', H: 'High (Complesso)' }
  },
  PR: {
    code: 'PR',
    title: 'Privilegi Richiesti',
    hint: 'Quali credenziali servono prima di lanciare l\'attacco?',
    values: ['N', 'L', 'H'],
    valueLabels: { N: 'None (Anonimo)', L: 'Low (Utente Base)', H: 'High (Admin / DBA)' }
  },
  UI: {
    code: 'UI',
    title: 'Interazione Utente',
    hint: 'Serve che una vittima compia un\'azione (es. click o download)?',
    values: ['N', 'R'],
    valueLabels: { N: 'None (Zero-Click)', R: 'Required (Serve Click)' }
  },
  S: {
    code: 'S',
    title: 'Scope (Salto di Contesto)',
    hint: 'L\'attacco può evadere dal componente iniziale (es. container o app)?',
    values: ['U', 'C'],
    valueLabels: { U: 'Unchanged (Confinato)', C: 'Changed (Fuga/Pivot)' }
  },
  C: {
    code: 'C',
    title: 'Impatto Confidenzialità',
    hint: 'Cosa può leggere o esfiltrare l\'attaccante?',
    values: ['N', 'L', 'H'],
    valueLabels: { N: 'None (Zero)', L: 'Low (Metadati/Parziale)', H: 'High (Tutto/PII)' }
  },
  I: {
    code: 'I',
    title: 'Impatto Integrità',
    hint: 'Cosa può alterare, cancellare o eseguire?',
    values: ['N', 'L', 'H'],
    valueLabels: { N: 'None (Zero)', L: 'Low (Modifiche Minori)', H: 'High (RCE/Alterazione DB)' }
  },
  A: {
    code: 'A',
    title: 'Impatto Disponibilità',
    hint: 'Il servizio può bloccarsi, crashare o rallentare?',
    values: ['N', 'L', 'H'],
    valueLabels: { N: 'None (Zero)', L: 'Low (Rallentamento)', H: 'High (Crash/Disservizio)' }
  }
}

export const EXPOSURE_LABELS = {
  public: 'Pubblica',
  wide_internal: 'Ampia superficie interna',
  restricted_internal: 'Interna ristretta',
  not_exposed: 'Non esposta'
}

export const AUTH_LABELS = { none: 'Nessuna', weak: 'Debole', strong: 'Forte' }

export const IMPACT_LABELS = {
  critical: 'Critico',
  severe: 'Severo',
  moderate: 'Moderato',
  marginal: 'Marginale'
}

export const escapeRegex = (str) => str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')

// Word-boundary match for all single alphanumeric/hyphenated tokens to prevent substring false positives,
// substring match for multi-word phrases or symbol-prefixed tokens (e.g. ".ht files").
export const matchesKeyword = (haystack, keyword) => {
  const kw = (keyword || '').trim().toLowerCase()
  if (!kw) return false
  if (!/\s/.test(kw) && /^[a-z0-9][a-z0-9-]*$/i.test(kw)) {
    return new RegExp(`(?<![a-z0-9])${escapeRegex(kw)}(?![a-z0-9])`, 'i').test(haystack)
  }
  return haystack.includes(kw)
}

export const isValidCweCode = (cwe) => typeof cwe === 'string' && /^CWE-\d+$/i.test(cwe.trim())

// Normalize search strings for round-trip matching against raw ServiceNow mojibake & Unicode punctuation
export const normalizeSearchText = (str) => {
  if (typeof str !== 'string') return ''
  return str
    .replace(/\u00e2\u20ac\u2122/g, "'")   // â€™
    .replace(/\u00e2\u20ac\u02dc/g, "'")   // â€˜
    .replace(/\u00e2\u20ac\u201c/g, '-')   // â€“
    .replace(/\u00e2\u20ac\u201d/g, '-')   // â€”
    .replace(/\u00e2\u20ac\u0153/g, '"')   // â€œ
    .replace(/\u00e2\u20ac\u009d/g, '"')   // â€\u009d
    .replace(/\u00e2\u20ac\u00a6/g, '...') // â€¦
    .replace(/\u00c2\u00a0/g, ' ')         // Â\u00a0
    .replace(/[\u2018\u2019\u201a\u201b\u02bc\u00b4]/g, "'")
    .replace(/[\u201c\u201d\u201e\u00ab\u00bb]/g, '"')
    .replace(/[\u2010-\u2015\u2212]/g, '-')
    .toLowerCase()
    .replace(/\s+/g, ' ')
    .trim()
}

export const sanitizeSingleLine = (val) =>
  String(val || '')
    .replace(/[\x00-\x1f\x7f\u0085\u200b-\u200f\u2028\u2029\u202a-\u202e\u2060\u2066-\u2069\ufeff]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()

// Pure delta & submetric helpers (data-driven, no CVSS math on client)
export const formatSignedDelta = (val) => {
  const n = Number(val || 0)
  const rounded = Math.round(n * 10) / 10
  if (rounded === 0) return '0.0'
  return rounded > 0 ? `+${rounded.toFixed(1)}` : rounded.toFixed(1)
}

export const deltaColorClass = (val) => {
  const n = Number(val || 0)
  const rounded = Math.round(n * 10) / 10
  return rounded < 0 ? 'text-emerald-400' : rounded > 0 ? 'text-red-400' : 'text-slate-400'
}

export const priorityBadgeClasses = (priorityStr) => {
  const p = String(priorityStr || '').trim()
  if (p.startsWith('P1')) return 'bg-red-950/90 text-red-200 border-red-500/80 ring-1 ring-red-500/40'
  if (p.startsWith('P2')) return 'bg-orange-950/90 text-orange-200 border-orange-500/80 ring-1 ring-orange-500/40'
  if (p.startsWith('P3')) return 'bg-amber-950/80 text-amber-200 border-amber-500/70 ring-1 ring-amber-500/30'
  if (p.startsWith('P4')) return 'bg-yellow-950/80 text-yellow-200 border-yellow-500/70 ring-1 ring-yellow-500/30'
  if (p.startsWith('P5')) return 'bg-sky-950/80 text-sky-200 border-sky-500/70 ring-1 ring-sky-500/30'
  return 'bg-emerald-950/80 text-emerald-200 border-emerald-500/70 ring-1 ring-emerald-500/30'
}

export const priorityDetailLines = (r) => {
  if (!r || !r.priority_factors) return []
  const f = r.priority_factors
  const explSuffix = f.exploitable === false ? ', Non exploitabile nel contesto attuale' : ''
  const lines = [
    `Priority Proposta: ${r.priority_proposed?.display} | Priority Finale 2LoD: ${r.priority_final?.display}`,
    `Fattori Priorità & SLA (rischio tecnico): Asset ${f.asset_type === 'corporate' ? 'Corporate' : 'Prodotto/Servizio Clienti'}, Esposizione ${EXPOSURE_LABELS[f.exposure] || f.exposure}${f.exposure_defaulted_from_av ? ' (derivata da AV)' : ''}, Autenticazione ${AUTH_LABELS[f.authentication] || f.authentication}, Impatto CIA ${IMPACT_LABELS[f.impact_class] || f.impact_class}${explSuffix}`,
    ...(r.priority_rationale || []).map((x) => `Motivazione regola: ${x}`)
  ]
  if (f.acn_notification) lines.push('Notifica ACN (L. 90/2024): sì' + (f.acn_floor_applied ? ' — floor Urgent applicato' : '') + (f.acn_derogation_applied ? ' — [DEROGA FLOOR NORMATIVO ACN L. 90/2024]' : ''))
  if (r.priority_override_applied) lines.push(`Override 2LoD — motivazione: ${sanitizeSingleLine(r.priority_override_reason)}`)
  const info = r.priority_informational || {}
  if (info.chain_present) lines.push('Nota informativa: attack chain presente (non incide sul calcolo tecnico)')
  return lines
}

export const contextStatusSummary = (r) => {
  if (!r) return { label: '', badgeClass: 'bg-slate-800 text-slate-300 border-slate-700' }
  if (r.priority_override_applied) {
    return {
      label: 'Override 2LoD',
      badgeClass: 'bg-purple-950/70 text-purple-200 border-purple-700/80'
    }
  }
  if (r.priority_factors?.acn_floor_applied) {
    return {
      label: 'Floor ACN (L. 90/2024)',
      badgeClass: 'bg-amber-950/70 text-amber-200 border-amber-700/80'
    }
  }
  const rounded = Math.round(Number(r.total_delta || 0) * 10) / 10
  if (rounded < 0) {
    return {
      label: 'Mitigata dal contesto',
      badgeClass: 'bg-emerald-950/70 text-emerald-300 border-emerald-800/80'
    }
  }
  if (rounded > 0) {
    return {
      label: 'Aggravata dal contesto',
      badgeClass: 'bg-red-950/70 text-red-300 border-red-800/80'
    }
  }
  return {
    label: 'Allineata al Base CVSS',
    badgeClass: 'bg-slate-800/90 text-slate-300 border-slate-700'
  }
}

export const plainEffectBadgeClass = (item) => {
  const status = item?.effect_status
  const direction = item?.context_direction
  if (
    status === 'superseded' ||
    status === 'already_covered' ||
    status === 'linked_inactive' ||
    status === 'neutral' ||
    direction === 'no_op' ||
    direction === 'neutral'
  ) {
    return 'bg-slate-800/90 text-slate-300 border-slate-700'
  }
  if (direction === 'detective') {
    return 'bg-purple-950/70 text-purple-300 border-purple-800/70'
  }
  if (direction === 'aggravating' || direction === 'aggravating_operational') {
    return 'bg-red-950/70 text-red-300 border-red-800/70'
  }
  if (direction === 'mitigating' || direction === 'mitigating_operational') {
    return 'bg-emerald-950/70 text-emerald-300 border-emerald-800/70'
  }
  return 'bg-slate-800/90 text-slate-300 border-slate-700'
}

export const plainEffectTextClass = (item) => {
  const status = item?.effect_status
  const direction = item?.context_direction
  if (
    status === 'superseded' ||
    status === 'already_covered' ||
    status === 'linked_inactive' ||
    status === 'neutral' ||
    direction === 'no_op' ||
    direction === 'neutral'
  ) {
    return 'text-slate-400'
  }
  if (direction === 'detective') return 'text-purple-300'
  if (direction === 'aggravating' || direction === 'aggravating_operational') return 'text-red-400'
  if (direction === 'mitigating' || direction === 'mitigating_operational') return 'text-emerald-400'
  return 'text-slate-400'
}

export const formatHeroDeltaBreakdown = (r) => {
  if (!r) return ''
  const parts = []
  if (r.is_profile_modified) {
    parts.push(`1. Profilazione & CVSS: ${formatSignedDelta(r.profile_delta)}`)
  }
  if (r.is_triage_aggravated) {
    parts.push(`Aggravanti 2. Domande Triage Ingegneria: ${formatSignedDelta(r.triage_aggravation_delta)}`)
  }
  if (parts.length > 0 || Number(r.countermeasure_delta || 0) !== 0) {
    parts.push(`Mitigazioni: ${formatSignedDelta(r.countermeasure_delta)}`)
  }
  return parts.length > 0 ? parts.join(' | ') : 'Da contromisure attive'
}

export const formatVerbaleDeltaBreakdown = (r) => {
  if (!r) return '_(Nessuna variazione di score)_'
  const parts = []
  if (r.is_profile_modified) {
    parts.push(`1. Profilazione & CVSS: ${formatSignedDelta(r.profile_delta)}`)
  }
  if (r.is_triage_aggravated) {
    parts.push(`Aggravanti 2. Domande Triage Ingegneria: ${formatSignedDelta(r.triage_aggravation_delta)}`)
  }
  if (Number(r.countermeasure_delta || 0) !== 0) {
    parts.push(`Mitigazioni (2. Domande Triage Ingegneria / 3. Contromisure Pertinenti): ${formatSignedDelta(r.countermeasure_delta)}`)
  }
  return parts.length > 0 ? `_(${parts.join('; ')})_` : '_(Nessuna variazione di score)_'
}
