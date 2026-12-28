<script setup>
import { ref, onMounted, onBeforeUnmount, watch, computed } from 'vue'
import axios from 'axios'

const apiBaseUrl = 'http://localhost:8000/api'
const loading = ref(true)

// Core Collections
const vulnerabilities = ref([])
const countermeasures = ref([])
const submetricsData = ref(null)
const technicalQuestionsData = ref(null)

// Navigation: Fluid Tabs (No heavy wizard)
const activeTab = ref(1)
const tabs = [
  { id: 1, name: '1. Profilazione & CVSS', short: 'Profilazione' },
  { id: 2, name: '2. Domande Triage Ingegneria', short: 'Domande Triage' },
  { id: 3, name: '3. Contromisure Pertinenti', short: 'Contromisure' },
  { id: 4, name: '4. Sintesi & Verbale', short: 'Sintesi & Score' }
]

// State: Selected Vulnerability
const selectedVuln = ref(null)
const filteredVulns = ref([])

// State: CVSS Base Metrics & Selected Submetrics
const baseMetrics = ref({
  AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'N', I: 'N', A: 'N'
})

const selectedSubmetrics = ref({
  AV: '', AC: '', PR: '', UI: '', S: '', C: '', I: '', A: ''
})

// State: Technical Triage Questions Answers
const triageAnswers = ref({})

// State: Active Countermeasures (intentional manual state + 2. Domande Triage Ingegneria auto-activation overrides)
const manualCMs = ref({})
const suppressedAutoCMs = ref({})
const cmFilterType = ref('ALL') // 'ALL', 'PREVENTIVE', 'DETECTIVE'
const showAllCountermeasures = ref(false)
const expandedReferenceExamples = ref({})

// State: Calculation Output
const currentRisk = ref(null)
const copyFeedback = ref(false)

// Metric metadata with junior-friendly Italian descriptions and questions
const metricMeta = {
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

// Submetrics & Read-Only Reference Examples grouped by Metric and CVSS Value
const groupedSubmetrics = computed(() => {
  if (!submetricsData.value || !submetricsData.value.metrics) return {}
  const res = {}
  for (const [mKey, mObj] of Object.entries(submetricsData.value.metrics)) {
    res[mKey] = {}
    for (const [vKey, vObj] of Object.entries(mObj.values || {})) {
      res[mKey][vKey] = vObj.submetrics || []
    }
  }
  return res
})

const groupedReferenceExamples = computed(() => {
  if (!submetricsData.value || !submetricsData.value.metrics) return {}
  const res = {}
  for (const [mKey, mObj] of Object.entries(submetricsData.value.metrics)) {
    res[mKey] = {}
    for (const [vKey, vObj] of Object.entries(mObj.values || {})) {
      res[mKey][vKey] = vObj.reference_examples || []
    }
  }
  return res
})

const toggleReferenceExamples = (mKey) => {
  expandedReferenceExamples.value[mKey] = !expandedReferenceExamples.value[mKey]
}

const verifyHintLabel = computed(() =>
  submetricsData.value?.metadata?.verify_hint_label || 'Verifica consigliata da 1. Profilazione & CVSS'
)

const overlapWarningLabel = computed(() =>
  submetricsData.value?.metadata?.overlap_warning_label || 'Mitigazione o aggravante già considerata in 1. Profilazione & CVSS'
)

// Custom Base Vector computed property
const customVector = computed(() => {
  if (!selectedVuln.value || typeof selectedVuln.value === 'string') return null
  return `CVSS:3.1/AV:${baseMetrics.value.AV}/AC:${baseMetrics.value.AC}/PR:${baseMetrics.value.PR}/UI:${baseMetrics.value.UI}/S:${baseMetrics.value.S}/C:${baseMetrics.value.C}/I:${baseMetrics.value.I}/A:${baseMetrics.value.A}`
})

const escapeRegex = (str) => str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')

// Word-boundary match for all single alphanumeric/hyphenated tokens to prevent substring false positives,
// substring match for multi-word phrases or symbol-prefixed tokens (e.g. ".ht files").
const matchesKeyword = (haystack, keyword) => {
  const kw = (keyword || '').trim().toLowerCase()
  if (!kw) return false
  if (!/\s/.test(kw) && /^[a-z0-9][a-z0-9-]*$/i.test(kw)) {
    return new RegExp(`(?<![a-z0-9])${escapeRegex(kw)}(?![a-z0-9])`, 'i').test(haystack)
  }
  return haystack.includes(kw)
}

const isValidCweCode = (cwe) => typeof cwe === 'string' && /^CWE-\d+$/i.test(cwe.trim())

const PASS2_AMBIGUOUS_KEYWORDS = new Set(['password', 'credential', 'credentials'])
const STORAGE_OR_UPLOAD_TITLE_RE = /\b(secrets?|storage|plain\s*text|plaintext|encryption|upload(?:ed)?|file\s+types?)\b/i

// Detect Vulnerability Family for targeted technical questions (data-driven from technical_triage_questions.json)
// Two-pass priority matching:
// Pass 1 (high precision): match against valid CWE + vulnerability title.
// Pass 2 (fallback): match against threat cleaned of parenthetical examples, excluding ambiguous keywords.
const detectedFamily = computed(() => {
  if (!selectedVuln.value || typeof selectedVuln.value === 'string') return 'generic'
  const families = technicalQuestionsData.value?.families
  if (!families) return 'generic'

  const vulnCwe = isValidCweCode(selectedVuln.value.cwe_id) ? selectedVuln.value.cwe_id.trim().toLowerCase() : ''
  const vulnTitle = (selectedVuln.value.name || '').toLowerCase()
  const pass1Text = [vulnCwe, vulnTitle].filter(Boolean).join(' ')

  for (const [famKey, fam] of Object.entries(families)) {
    if (famKey === 'generic') continue
    const kws = fam.match_keywords || []
    if (kws.some(kw => matchesKeyword(pass1Text, kw))) {
      return famKey
    }
  }

  const cleanedThreat = (selectedVuln.value.threat || '')
    .replace(/\(\s*(?:e\.g\.|es\.|for example|ad es\.)[^)]*\)/gi, ' ')
    .toLowerCase()

  if (!cleanedThreat.trim()) return 'generic'

  const isStorageOrUploadTitle = STORAGE_OR_UPLOAD_TITLE_RE.test(vulnTitle)

  for (const [famKey, fam] of Object.entries(families)) {
    if (famKey === 'generic') continue
    if (famKey === 'auth_session' && isStorageOrUploadTitle) continue
    const kws = (fam.match_keywords || []).filter(
      kw => !PASS2_AMBIGUOUS_KEYWORDS.has((kw || '').trim().toLowerCase())
    )
    if (kws.some(kw => matchesKeyword(cleanedThreat, kw))) {
      return famKey
    }
  }

  return 'generic'
})

// Active technical questions for the selected family
const activeTechnicalQuestions = computed(() => {
  if (!technicalQuestionsData.value || !technicalQuestionsData.value.families) return []
  const famKey = detectedFamily.value
  const fam = technicalQuestionsData.value.families[famKey] || technicalQuestionsData.value.families['generic']
  return fam ? fam.questions : []
})

const activeFamilyName = computed(() => {
  if (!technicalQuestionsData.value || !technicalQuestionsData.value.families) return 'Generale'
  const fam = technicalQuestionsData.value.families[detectedFamily.value]
  return fam ? fam.name : 'Generale'
})

// Pure data-driven exclusion guard (reused by matchedCountermeasures and Tab 2 auto-activation)
const isCountermeasureExcludedForVuln = (cm) => {
  if (!cm || !selectedVuln.value || typeof selectedVuln.value === 'string') return false
  const text = [
    selectedVuln.value.name || '',
    selectedVuln.value.threat || ''
  ].join(' ').toLowerCase()
  const excludes = Array.isArray(cm.exclude_keywords) ? cm.exclude_keywords : []
  return excludes.some(kw => matchesKeyword(text, kw))
}

const countermeasuresById = computed(() => {
  const map = {}
  for (const cm of countermeasures.value) {
    if (cm && cm.id) {
      map[cm.id] = cm
    }
  }
  return map
})

// Data-driven pertinent countermeasures matching (real CWE-xxx + match_keywords from countermeasures.json)
const matchedCountermeasures = computed(() => {
  if (!selectedVuln.value || typeof selectedVuln.value === 'string') return []

  const vulnCwe = isValidCweCode(selectedVuln.value.cwe_id) ? selectedVuln.value.cwe_id.trim().toUpperCase() : ''
  const text = [
    selectedVuln.value.name || '',
    selectedVuln.value.threat || ''
  ].join(' ').toLowerCase()

  return countermeasures.value.filter(cm => {
    // 0. Data-driven exclusion guard (evaluated before cwe_affinity and match_keywords)
    if (isCountermeasureExcludedForVuln(cm)) return false

    const affs = cm.cwe_affinity || []
    // 1. Universal controls (e.g. Detective SIEM)
    if (affs.some(a => a.trim().toLowerCase() === 'all')) return true

    // 2. Exact CWE-xxx match when the vulnerability carries a real CWE code
    if (vulnCwe && affs.some(a => isValidCweCode(a) && a.trim().toUpperCase() === vulnCwe)) {
      return true
    }

    // 3. Data-driven keyword match exclusively from cm.match_keywords
    const keywords = cm.match_keywords || []
    return keywords.some(kw => matchesKeyword(text, kw))
  })
})

const matchedCountermeasureIds = computed(() => new Set(matchedCountermeasures.value.map(cm => cm.id)))

// Derived auto-activations from Tab 2 Mitigante answers (respecting exclude_keywords)
const autoCMsEvaluationFromTab2 = computed(() => {
  const activeMap = {}
  const excludedByQuestion = {}
  for (const [qId, opt] of Object.entries(triageAnswers.value)) {
    if (!opt || opt.posture !== 'Mitigante' || !Array.isArray(opt.linked_countermeasures)) {
      continue
    }
    for (const cmId of opt.linked_countermeasures) {
      const cm = countermeasuresById.value[cmId]
      if (!cm) continue
      if (isCountermeasureExcludedForVuln(cm)) {
        if (!excludedByQuestion[qId]) excludedByQuestion[qId] = []
        if (!excludedByQuestion[qId].includes(cmId)) {
          excludedByQuestion[qId].push(cmId)
        }
      } else {
        if (!activeMap[cmId]) activeMap[cmId] = []
        if (!activeMap[cmId].includes(qId)) {
          activeMap[cmId].push(qId)
        }
      }
    }
  }
  return { activeMap, excludedByQuestion }
})

const autoCMsMapFromTab2 = computed(() => autoCMsEvaluationFromTab2.value.activeMap)
const excludedAutoCMsFromTab2 = computed(() => autoCMsEvaluationFromTab2.value.excludedByQuestion)

const isAutoActiveFromTab2 = (cmId) =>
  Boolean(autoCMsMapFromTab2.value[cmId]?.length) && !suppressedAutoCMs.value[cmId]

const isCMActive = (cmId) =>
  Boolean(manualCMs.value[cmId]) || isAutoActiveFromTab2(cmId)

const effectiveActiveCMIds = computed(() =>
  countermeasures.value.map(c => c.id).filter(id => isCMActive(id))
)

const toggleCountermeasure = (cmId) => {
  if (isCMActive(cmId)) {
    delete manualCMs.value[cmId]
    if (autoCMsMapFromTab2.value[cmId]?.length) {
      suppressedAutoCMs.value[cmId] = true
    }
  } else {
    if (autoCMsMapFromTab2.value[cmId]?.length) {
      delete suppressedAutoCMs.value[cmId]
    } else {
      manualCMs.value[cmId] = true
    }
  }
}

const clearTriageAnswer = (question) => {
  if (!question) return
  delete triageAnswers.value[question.id]
  for (const opt of question.options || []) {
    if (Array.isArray(opt.linked_countermeasures)) {
      for (const cmId of opt.linked_countermeasures) {
        delete suppressedAutoCMs.value[cmId]
      }
    }
  }
}

const selectTriageOption = (question, opt) => {
  if (!question || !opt) return
  if (triageAnswers.value[question.id]?.label === opt.label) {
    clearTriageAnswer(question)
    return
  }
  const prevOpt = triageAnswers.value[question.id]
  const affectedIds = new Set([
    ...(Array.isArray(prevOpt?.linked_countermeasures) ? prevOpt.linked_countermeasures : []),
    ...(Array.isArray(opt.linked_countermeasures) ? opt.linked_countermeasures : [])
  ])
  affectedIds.forEach((cmId) => {
    delete suppressedAutoCMs.value[cmId]
  })
  triageAnswers.value[question.id] = opt
}

const clearAllTriageAnswers = () => {
  triageAnswers.value = {}
  suppressedAutoCMs.value = {}
}

const formatTriageModifiedMetrics = (opt) => {
  const mods = opt?.triage_cvss_impact?.modified_metrics
  if (!mods || typeof mods !== 'object') return []
  return Object.entries(mods)
    .filter(([k, v]) => Boolean(k) && Boolean(v))
    .map(([k, v]) => `${k}→${v}`)
}

const visibleBaseCountermeasures = computed(() => {
  if (showAllCountermeasures.value) {
    return countermeasures.value
  }
  const base = [...matchedCountermeasures.value]
  const existingIds = new Set(base.map(cm => cm.id))
  for (const cm of countermeasures.value) {
    if (isCMActive(cm.id) && !existingIds.has(cm.id)) {
      base.push(cm)
      existingIds.add(cm.id)
    }
  }
  return base
})

const pertinentCountermeasures = computed(() => {
  const baseList = visibleBaseCountermeasures.value
  if (cmFilterType.value === 'PREVENTIVE') {
    return baseList.filter(c => c.type === 'Preventive')
  } else if (cmFilterType.value === 'DETECTIVE') {
    return baseList.filter(c => c.type === 'Detective')
  }
  return baseList
})

// Fetch initial data
const fetchInitialData = async () => {
  try {
    const res = await axios.get(`${apiBaseUrl}/data/`)
    vulnerabilities.value = res.data.vulnerabilities.map(v => ({ ...v, name: v.id }))
    countermeasures.value = res.data.countermeasures
    submetricsData.value = res.data.cvss_submetrics
    technicalQuestionsData.value = res.data.technical_triage_questions
    loading.value = false
  } catch (err) {
    console.error('Failed to load initial data:', err)
  }
}

// Normalize search strings for round-trip matching against raw ServiceNow mojibake & Unicode punctuation
const normalizeSearchText = (str) => {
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

// Search autocomplete (supports raw ServiceNow strings & aliases while displaying clean names)
const searchVuln = (event) => {
  setTimeout(() => {
    const rawQuery = (event.query || '').trim().toLowerCase()
    const normQuery = normalizeSearchText(event.query || '')

    if (!rawQuery.length) {
      filteredVulns.value = [...vulnerabilities.value]
    } else {
      const cweMatch = rawQuery.match(/^(?:cwe[\s-]?)?(\d+)$/)
      const targetCwe = cweMatch ? `cwe-${cweMatch[1]}` : ''
      const hits = []
      for (const vuln of vulnerabilities.value) {
        const validCwe = isValidCweCode(vuln.cwe_id) ? vuln.cwe_id.trim().toLowerCase() : ''
        const cweExact = Boolean(targetCwe && validCwe === targetCwe)
        const cwePartial = Boolean(validCwe && !cweMatch && validCwe.includes(rawQuery))
        const textHit = [
          vuln.name,
          vuln.id,
          vuln.source_id_raw,
          ...(Array.isArray(vuln.source_aliases) ? vuln.source_aliases : [])
        ].some((cand) => {
          if (typeof cand !== 'string' || !cand) return false
          return cand.toLowerCase().includes(rawQuery) || (normQuery && normalizeSearchText(cand).includes(normQuery))
        })
        if (cweExact || cwePartial || textHit) hits.push({ vuln, cweExact })
      }
      filteredVulns.value = hits.sort((a, b) => Number(b.cweExact) - Number(a.cweExact)).map(h => h.vuln)
    }
  }, 200)
}

// Deterministic API payload & signature (single source for POST /api/calculate/)
const calculationPayload = computed(() => {
  if (!customVector.value || !selectedVuln.value || typeof selectedVuln.value !== 'object') {
    return null
  }
  const minimalAnswers = {}
  for (const qId of Object.keys(triageAnswers.value).sort()) {
    const ans = triageAnswers.value[qId]
    if (ans && typeof ans.label === 'string') {
      minimalAnswers[qId] = { label: ans.label }
    }
  }
  return {
    cvss_vector: customVector.value,
    catalog_vector: selectedVuln.value.cvss_vector,
    triage_family: detectedFamily.value,
    active_countermeasures: effectiveActiveCMIds.value,
    technical_answers: minimalAnswers
  }
})

const calculationSignature = computed(() => {
  if (!calculationPayload.value) return ''
  return JSON.stringify({
    _vuln: selectedVuln.value?.sys_id || selectedVuln.value?.id || selectedVuln.value?.name || '',
    ...calculationPayload.value
  })
})

// Calculate Risk (guarding against out-of-order responses)
let latestCalcRequestId = 0
const calculateRisk = async () => {
  const payload = calculationPayload.value
  if (!payload) return
  const reqId = ++latestCalcRequestId

  try {
    const res = await axios.post(`${apiBaseUrl}/calculate/`, payload)
    if (reqId === latestCalcRequestId) {
      currentRisk.value = res.data
    }
  } catch (e) {
    console.error('Calculate error:', e)
  }
}

// Pure delta & submetric helpers (data-driven, no CVSS math on client)
const BASE_METRIC_ORDER = ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A']

const formatSignedDelta = (val) => {
  const n = Number(val || 0)
  const rounded = Math.round(n * 10) / 10
  if (rounded === 0) return '0.0'
  return rounded > 0 ? `+${rounded.toFixed(1)}` : rounded.toFixed(1)
}

const deltaColorClass = (val) => {
  const n = Number(val || 0)
  const rounded = Math.round(n * 10) / 10
  return rounded < 0 ? 'text-emerald-400' : rounded > 0 ? 'text-red-400' : 'text-slate-400'
}

const triageFactorEffectClass = (factor) => {
  const effect = String(factor?.effect || '')
  if (
    effect.includes('0.0 variazione CVSS') ||
    effect.includes('Già riflesso nel vettore base') ||
    effect.includes('Nessuna ulteriore') ||
    effect.includes('Controllo collegato non attivo')
  ) {
    return 'text-slate-400'
  }
  if (factor?.posture === 'Aggravante') return 'text-red-400'
  if (factor?.posture === 'Mitigante') return 'text-emerald-400'
  return 'text-slate-400'
}

const formatHeroDeltaBreakdown = (r) => {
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

const formatVerbaleDeltaBreakdown = (r) => {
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

const submetricsById = computed(() => {
  const map = {}
  const metrics = submetricsData.value?.metrics
  if (!metrics) return map
  for (const mObj of Object.values(metrics)) {
    for (const vObj of Object.values(mObj.values || {})) {
      for (const sub of vObj.submetrics || []) {
        if (sub && sub.id) {
          map[sub.id] = sub
        }
      }
    }
  }
  return map
})

// Data-driven default submetric lookup per CVSS value
const getDefaultSubmetric = (mKey, valKey) => {
  const subList = groupedSubmetrics.value[mKey]?.[valKey] || []
  return subList.find(s => s.is_default_for_cvss_value) || subList[0] || null
}

const activeSubmetricByMetric = computed(() => {
  const map = {}
  for (const mKey of BASE_METRIC_ORDER) {
    const currentVal = baseMetrics.value[mKey]
    const selectedId = selectedSubmetrics.value[mKey]
    const selectedSub = selectedId ? submetricsById.value[selectedId] : null
    if (selectedSub && selectedSub.cvss_value === currentVal) {
      map[mKey] = selectedSub
    } else {
      map[mKey] = getDefaultSubmetric(mKey, currentVal)
    }
  }
  return map
})

const activeFastwebSubmetrics = computed(() =>
  BASE_METRIC_ORDER.map(mKey => activeSubmetricByMetric.value[mKey]).filter(Boolean)
)

const resolveSubmetricLabel = (mKey) => {
  const activeSub = activeSubmetricByMetric.value[mKey]
  if (activeSub && activeSub.label) {
    return activeSub.label
  }
  const currentVal = baseMetrics.value[mKey]
  return (
    getDefaultSubmetric(mKey, currentVal)?.label ||
    metricMeta[mKey]?.valueLabels?.[currentVal] ||
    currentVal
  )
}

// Cross-tab advisory guidance (pure read-only hints & warnings; zero automatic mutations)
const formatSubmetricSource = (sub) => `${sub.metric}: ${sub.label}`

const profileGuidanceSummaries = computed(() => {
  if (!selectedVuln.value || typeof selectedVuln.value !== 'object') return []
  return activeFastwebSubmetrics.value
    .filter(sub => sub?.triage_guidance?.summary_hint)
    .map(sub => ({
      id: sub.id,
      source: formatSubmetricSource(sub),
      metric: sub.metric,
      label: sub.label,
      text: sub.triage_guidance.summary_hint
    }))
})

const pushUniqueGuidanceItem = (list, item) => {
  const exists = list.some(
    existing =>
      existing.source === item.source &&
      existing.relation === item.relation &&
      existing.reason === item.reason
  )
  if (!exists) {
    list.push(item)
  }
}

const questionGuidanceMap = computed(() => {
  const map = {}
  if (!selectedVuln.value || typeof selectedVuln.value !== 'object') return map
  const activeIds = new Set(activeTechnicalQuestions.value.map(q => q.id))
  if (activeIds.size === 0) return map

  for (const sub of activeFastwebSubmetrics.value) {
    const qGuides = sub?.triage_guidance?.questions
    if (!Array.isArray(qGuides)) continue
    const source = formatSubmetricSource(sub)

    for (const entry of qGuides) {
      const qId = entry?.question_id
      if (!qId || !activeIds.has(qId)) continue

      if (!map[qId]) {
        map[qId] = { verifies: [], warnings: [], byOption: {} }
      }
      const item = {
        source,
        relation: entry.relation || 'verify',
        reason: entry.reason || ''
      }

      if (item.relation === 'already_considered') {
        const optLabels = Array.isArray(entry.option_labels) ? entry.option_labels : []
        if (optLabels.length > 0) {
          for (const optLabel of optLabels) {
            if (!map[qId].byOption[optLabel]) {
              map[qId].byOption[optLabel] = []
            }
            pushUniqueGuidanceItem(map[qId].byOption[optLabel], item)
          }
        } else {
          pushUniqueGuidanceItem(map[qId].warnings, item)
        }
      } else {
        pushUniqueGuidanceItem(map[qId].verifies, item)
      }
    }
  }
  return map
})

const getOptionGuidance = (qId, optLabel) =>
  questionGuidanceMap.value[qId]?.byOption?.[optLabel] || []

const tab2RelevantSources = computed(() => {
  const sources = new Set()
  for (const g of Object.values(questionGuidanceMap.value)) {
    for (const item of g.verifies) sources.add(item.source)
    for (const item of g.warnings) sources.add(item.source)
    for (const optList of Object.values(g.byOption)) {
      for (const item of optList) sources.add(item.source)
    }
  }
  return sources
})

const tab2GuidanceSummaries = computed(() =>
  profileGuidanceSummaries.value.filter(s => tab2RelevantSources.value.has(s.source))
)

const countermeasureGuidanceMap = computed(() => {
  const map = {}
  if (!selectedVuln.value || typeof selectedVuln.value !== 'object') return map
  const visibleIds = new Set(pertinentCountermeasures.value.map(cm => cm.id))
  if (visibleIds.size === 0) return map

  for (const sub of activeFastwebSubmetrics.value) {
    const cmGuides = sub?.triage_guidance?.countermeasures
    if (!Array.isArray(cmGuides)) continue
    const source = formatSubmetricSource(sub)

    for (const entry of cmGuides) {
      const cmId = entry?.countermeasure_id
      if (!cmId || !visibleIds.has(cmId)) continue

      if (!map[cmId]) {
        map[cmId] = { warnings: [], verifies: [], dominantRelation: 'verify' }
      }
      const item = {
        source,
        relation: entry.relation || 'verify',
        reason: entry.reason || ''
      }
      if (item.relation === 'already_considered') {
        pushUniqueGuidanceItem(map[cmId].warnings, item)
        map[cmId].dominantRelation = 'already_considered'
      } else {
        pushUniqueGuidanceItem(map[cmId].verifies, item)
      }
    }
  }
  return map
})

const tab3RelevantSources = computed(() => {
  const sources = new Set()
  for (const g of Object.values(countermeasureGuidanceMap.value)) {
    for (const item of g.warnings) sources.add(item.source)
    for (const item of g.verifies) sources.add(item.source)
  }
  return sources
})

const tab3GuidanceSummaries = computed(() =>
  profileGuidanceSummaries.value.filter(s => tab3RelevantSources.value.has(s.source))
)

const formatGuidanceSources = (items) => {
  const unique = []
  for (const item of items || []) {
    if (item?.source && !unique.includes(item.source)) {
      unique.push(item.source)
    }
  }
  return unique.join(', ')
}

const formatGuidanceTooltip = (items) =>
  (items || [])
    .map(item => (item.reason ? `${item.source}: ${item.reason}` : item.source))
    .join('\n')

const baseMetricChangeMap = computed(() => {
  const map = {}
  const changes = currentRisk.value?.base_metric_changes || []
  for (const ch of changes) {
    if (ch && ch.metric) {
      map[ch.metric] = ch
    }
  }
  return map
})

const tab1ProfileSummary = computed(() =>
  BASE_METRIC_ORDER.map((code) => {
    const ch = baseMetricChangeMap.value[code]
    const value = baseMetrics.value[code]
    return {
      code,
      title: metricMeta[code]?.title || code,
      value,
      from: ch ? ch.from : value,
      modified: Boolean(ch),
      sublabel: resolveSubmetricLabel(code)
    }
  })
)

const modifiedTab1Metrics = computed(() =>
  tab1ProfileSummary.value.filter(m => m.modified)
)

// Select a CVSS Value macro-branch (data-driven Fastweb default)
const selectMacroValue = (metricKey, valKey) => {
  baseMetrics.value[metricKey] = valKey
  const defaultSub = getDefaultSubmetric(metricKey, valKey)
  selectedSubmetrics.value[metricKey] = defaultSub ? defaultSub.id : ''
}

// Select a specific Fastweb sub-metric option
const selectSubmetric = (metricKey, sub) => {
  baseMetrics.value[metricKey] = sub.cvss_value
  selectedSubmetrics.value[metricKey] = sub.id
}

// Sync submetrics when a vulnerability is selected (data-driven Fastweb default)
const syncSubmetricsFromVector = (vectorStr) => {
  if (!vectorStr) return
  const parts = vectorStr.split('/')
  parts.forEach(p => {
    const [k, v] = p.split(':')
    if (baseMetrics.value[k] !== undefined) {
      baseMetrics.value[k] = v
      const defaultSub = getDefaultSubmetric(k, v)
      selectedSubmetrics.value[k] = defaultSub ? defaultSub.id : ''
    }
  })
}

// Copy Meeting Summary for Engineering Minutes
const copyMeetingSummary = () => {
  if (!selectedVuln.value || !currentRisk.value) return

  const r = currentRisk.value

  const mitigationsText = r.applied_mitigations.length > 0
    ? r.applied_mitigations
        .map(m => {
          const originTag = isAutoActiveFromTab2(m.countermeasure) ? ' (Attivata da 2. Domande Triage Ingegneria)' : ''
          return `- **[${m.type}] ${m.countermeasure} — ${m.name}${originTag}**: ${m.effect} (${m.justification})`
        })
        .join('\n')
    : '_Nessuna contromisura tecnica attiva._'

  const appliedFactors = Array.isArray(r.applied_triage_factors) ? r.applied_triage_factors : []
  const triageText = appliedFactors.length > 0
    ? appliedFactors
        .map(f => `- **${f.question_title}**: ${f.answer_label} _(${f.posture})_ — **${f.effect}** (${f.justification})`)
        .join('\n')
    : '_Nessun chiarimento tecnico annotato._'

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

  const cweLine = isValidCweCode(selectedVuln.value.cwe_id)
    ? `\n- **CWE**: ${selectedVuln.value.cwe_id}`
    : ''

  const domainVal = selectedVuln.value.domain || 'N/D'
  const rootCauseVal = selectedVuln.value.root_cause || 'N/D'

  const summary = `### Verbale di Condivisione Vulnerabilità: ${selectedVuln.value.name}
- **Dominio / Causa Radice**: ${domainVal} | ${rootCauseVal}${cweLine}
${vectorLines}
- **Vettore Ambientale Modificato**: \`${r.modified_vector}\`
- **Contextualized Severity**: **${r.contextualized_severity_score}** (${r.severity_rating}) | **Delta Complessivo vs Catalogo**: **${formatSignedDelta(r.total_delta)}** ${deltaBreakdown}
- **Priorità Remediation**: **${r.action_priority}**
- **Guida Operativa Ingegneria**: ${r.action_guidance}

#### Profilazione Operativa CVSS Fastweb (1. Profilazione & CVSS):
${profileLinesText}

#### Domande di Triage & Chiarimenti con Ingegneria / Pentester:
${triageText}

#### Contromisure Tecniche Applicate:
${mitigationsText}
`
  navigator.clipboard.writeText(summary)
  copyFeedback.value = true
  setTimeout(() => { copyFeedback.value = false }, 3000)
}

// Debounced watcher for POST /api/calculate/
let calcDebounceTimer = null
const cancelPendingCalc = () => {
  if (calcDebounceTimer) {
    clearTimeout(calcDebounceTimer)
    calcDebounceTimer = null
  }
}

watch(selectedVuln, (newVal) => {
  cancelPendingCalc()
  manualCMs.value = {}
  suppressedAutoCMs.value = {}
  triageAnswers.value = {}
  expandedReferenceExamples.value = {}
  cmFilterType.value = 'ALL'
  showAllCountermeasures.value = false
  if (newVal && typeof newVal === 'object' && newVal.cvss_vector) {
    syncSubmetricsFromVector(newVal.cvss_vector)
  } else {
    ++latestCalcRequestId
    currentRisk.value = null
  }
})

watch(calculationSignature, (newSig) => {
  cancelPendingCalc()
  if (!newSig) return
  calcDebounceTimer = setTimeout(() => {
    calcDebounceTimer = null
    calculateRisk()
  }, 120)
})

onBeforeUnmount(cancelPendingCalc)

onMounted(() => {
  fetchInitialData()
})
</script>

<template>
  <div class="min-h-screen bg-slate-900 text-slate-100 font-sans selection:bg-blue-600 selection:text-white pb-20">
    
    <!-- Top Persistent Summary Header -->
    <header class="sticky top-0 z-50 bg-slate-900/95 backdrop-blur-md border-b border-slate-800 px-6 py-3.5 shadow-lg">
      <div class="max-w-7xl mx-auto flex flex-col md:flex-row items-center justify-between gap-3">
        
        <!-- Brand & Mentor Persona -->
        <div class="flex items-center space-x-3">
          <div class="w-10 h-10 rounded-xl bg-gradient-to-br from-blue-500 to-indigo-600 flex items-center justify-center font-black text-xl shadow-md text-white">
            W
          </div>
          <div>
            <h1 class="text-lg font-bold tracking-tight text-white flex items-center gap-2">
              What If <span class="text-blue-400 font-mono text-xs px-2 py-0.5 rounded bg-blue-950 border border-blue-800">Triage Copilot</span>
            </h1>
            <p class="text-[11px] text-slate-400">Guida esperta per analisti di sicurezza nei tavoli tecnici con Ingegneria</p>
          </div>
        </div>

        <!-- Real-time Score Pill Summary -->
        <div v-if="currentRisk" class="flex items-center gap-3 bg-slate-800/90 border border-slate-700 px-4 py-2 rounded-xl shadow-inner">
          <div class="text-right border-r border-slate-700 pr-3">
            <div class="text-[9px] uppercase font-bold tracking-wider text-slate-400">
              {{ currentRisk.is_profile_modified ? 'Catalogo → 1. Profilazione & CVSS' : 'Base CVSS' }}
            </div>
            <div class="text-sm font-bold font-mono text-slate-300">
              <template v-if="currentRisk.is_profile_modified">
                {{ currentRisk.catalog_score }} → {{ currentRisk.original_score }}
              </template>
              <template v-else>
                {{ currentRisk.catalog_score }}
              </template>
            </div>
          </div>

          <div class="text-right border-r border-slate-700 pr-3">
            <div class="text-[9px] uppercase font-bold tracking-wider text-blue-400">Contextualized</div>
            <div class="text-lg font-black font-mono" :class="[
              currentRisk.contextualized_severity_score >= 9.0 ? 'text-red-400' :
              currentRisk.contextualized_severity_score >= 7.0 ? 'text-orange-400' :
              currentRisk.contextualized_severity_score >= 4.0 ? 'text-yellow-400' : 'text-emerald-400'
            ]">
              {{ currentRisk.contextualized_severity_score }}
            </div>
          </div>

          <div class="text-right border-r border-slate-700 pr-3">
            <div class="text-[9px] uppercase font-bold tracking-wider text-slate-400">Delta</div>
            <span class="text-xs font-bold font-mono" :class="deltaColorClass(currentRisk.total_delta)">
              {{ formatSignedDelta(currentRisk.total_delta) }}
            </span>
          </div>

          <div>
            <div class="text-[9px] uppercase font-bold tracking-wider text-slate-400">Priorità</div>
            <span class="text-xs font-bold font-mono px-2 py-0.5 rounded bg-blue-900/60 text-blue-200 border border-blue-700/60">
              {{ currentRisk.action_priority?.split(' - ')[0] || 'P3' }}
            </span>
          </div>
        </div>

      </div>

      <!-- Fluid Tab Bar (Fast & Non-blocking) -->
      <div class="max-w-7xl mx-auto mt-3 pt-2.5 border-t border-slate-800 flex items-center justify-between overflow-x-auto gap-2">
        <div class="flex items-center gap-2">
          <button 
            v-for="t in tabs" 
            :key="t.id" 
            @click="activeTab = t.id"
            class="px-4 py-2 rounded-xl text-xs font-bold tracking-wide transition-all cursor-pointer flex items-center gap-2"
            :class="[
              activeTab === t.id 
                ? 'bg-blue-600 text-white shadow-md shadow-blue-500/25' 
                : 'bg-slate-800/60 text-slate-400 hover:text-slate-200 hover:bg-slate-800'
            ]"
          >
            <span>{{ t.name }}</span>
            <span v-if="t.id === 2 && Object.keys(triageAnswers).length > 0" class="w-2 h-2 rounded-full bg-emerald-400 animate-pulse"></span>
            <span v-if="t.id === 3 && effectiveActiveCMIds.length > 0" class="w-4 h-4 rounded-full bg-blue-900 text-blue-300 text-[10px] flex items-center justify-center font-mono">
              {{ effectiveActiveCMIds.length }}
            </span>
          </button>
        </div>

        <button 
          v-if="selectedVuln && currentRisk"
          @click="copyMeetingSummary" 
          class="px-3.5 py-1.5 bg-slate-800 hover:bg-slate-700 border border-slate-600 rounded-lg text-xs font-bold text-slate-200 flex items-center gap-1.5 transition-all cursor-pointer shadow whitespace-nowrap"
        >
          <span>📋</span>
          <span>{{ copyFeedback ? 'Copiato!' : 'Copia Verbale' }}</span>
        </button>
      </div>
    </header>

    <!-- Main Container -->
    <main class="max-w-7xl mx-auto px-6 pt-6">

      <!-- Loading State -->
      <div v-if="loading" class="text-center py-24 text-slate-400">
        <div class="inline-block animate-spin rounded-full h-8 w-8 border-b-2 border-blue-500 mb-4"></div>
        <p class="font-medium text-sm">Caricamento Catalogo Vulnerabilità, Matrice Sotto-Parametri e Domande di Triage...</p>
      </div>

      <div v-else>

        <!-- TAB 1: Profilazione & Sotto-Parametri con Selettori Raggruppati -->
        <div v-show="activeTab === 1" class="space-y-6">
          
          <!-- Search & Vulnerability Card -->
          <div class="bg-slate-800/60 border border-slate-700 rounded-2xl p-5 shadow-sm">
            <div class="flex flex-col md:flex-row md:items-center justify-between gap-3 mb-4">
              <div>
                <h2 class="text-lg font-bold text-white flex items-center gap-2">
                  <span class="text-blue-400">1.</span> Ricerca & Profilazione della Vulnerabilità
                </h2>
                <p class="text-xs text-slate-400 mt-0.5">
                  Digita il nome o il CWE per importare la vulnerabilità a catalogo con il suo vettore base standard.
                </p>
              </div>
              <span v-if="selectedVuln && typeof selectedVuln === 'object'" class="px-3 py-1 bg-blue-950 text-blue-300 text-xs font-mono font-semibold rounded-full border border-blue-800 self-start md:self-auto">
                {{ selectedVuln.domain || 'N/D' }} | {{ selectedVuln.root_cause || 'N/D' }}
              </span>
            </div>

            <AutoComplete 
              v-model="selectedVuln" 
              :suggestions="filteredVulns" 
              @complete="searchVuln" 
              optionLabel="name" 
              placeholder="Cerca vulnerabilità a catalogo (es. Reflected Cross-Site Scripting, SQL Injection, CWE-89...)"
              class="w-full"
              inputClass="w-full px-4 py-3 bg-slate-900 border border-slate-700 text-white placeholder-slate-500 rounded-xl focus:outline-none focus:ring-2 focus:ring-blue-500 text-sm font-medium"
            >
              <template #option="{ option }">
                <div class="flex items-center justify-between gap-3 w-full">
                  <span class="truncate text-sm">{{ option.name }}</span>
                  <span v-if="isValidCweCode(option.cwe_id)" class="text-[10px] font-mono font-semibold px-2 py-0.5 rounded bg-blue-950 text-blue-300 border border-blue-800 shrink-0">
                    {{ option.cwe_id }}
                  </span>
                </div>
              </template>
            </AutoComplete>

            <!-- Vulnerability Details Box -->
            <div v-if="selectedVuln && typeof selectedVuln === 'object'" class="mt-4 p-4 bg-slate-900/90 rounded-xl border border-slate-700/80">
              <div class="flex items-center justify-between">
                <h3 class="font-bold text-sm text-slate-100">{{ selectedVuln.name }}</h3>
                <span v-if="isValidCweCode(selectedVuln.cwe_id)" class="text-xs font-mono text-slate-400">
                  CWE: {{ selectedVuln.cwe_id }}
                </span>
                <span v-else class="text-xs font-mono text-slate-500">
                  CWE: Non mappato
                </span>
              </div>
              <p class="text-xs text-slate-400 mt-1.5 leading-relaxed">{{ selectedVuln.threat || 'Nessuna descrizione a catalogo disponibile.' }}</p>
            </div>
          </div>

          <!-- Grouped Submetrics Selector Grid -->
          <div v-if="selectedVuln && typeof selectedVuln === 'object'" class="bg-slate-800/60 border border-slate-700 rounded-2xl p-5 shadow-sm space-y-4">
            <div>
              <h3 class="text-base font-bold text-white">Declinazione Operativa CVSS Fastweb</h3>
              <p class="text-xs text-slate-400 mt-0.5">
                Seleziona prima la branca CVSS 3.1 (es. <em>Network</em> o <em>Adjacent</em>) e poi la label ufficiale CVSS Fastweb / ServiceNow. Gli esempi operativi di riferimento restano di sola consultazione e non alterano il calcolo.
              </p>
            </div>

            <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
              
              <!-- Metric Card Component -->
              <div 
                v-for="(meta, mKey) in metricMeta" 
                :key="mKey" 
                class="p-4 bg-slate-900/80 border border-slate-700/80 rounded-xl flex flex-col justify-between"
              >
                <!-- Metric Header -->
                <div>
                  <div class="flex items-center justify-between mb-1">
                    <span class="text-xs font-bold text-slate-200 flex items-center gap-1.5">
                      <span class="text-blue-400 font-mono font-black">{{ meta.code }}</span>
                      <span>{{ meta.title }}</span>
                    </span>
                    <span class="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-800 text-blue-300 border border-slate-700 font-bold">
                      Valore: {{ baseMetrics[mKey] }}
                    </span>
                  </div>
                  <p class="text-[11px] text-slate-400 mb-3">{{ meta.hint }}</p>

                  <!-- Level 1: Macro-Branch Selector (Network, Adjacent, Local, etc.) -->
                  <div class="flex flex-wrap gap-1 mb-3">
                    <button 
                      v-for="val in meta.values" 
                      :key="val"
                      @click="selectMacroValue(mKey, val)"
                      class="px-2.5 py-1 text-[11px] font-bold rounded-lg transition-all cursor-pointer border"
                      :class="[
                        baseMetrics[mKey] === val
                          ? 'bg-blue-600 text-white border-blue-500 shadow-sm'
                          : 'bg-slate-800 text-slate-400 border-slate-700 hover:text-slate-200'
                      ]"
                    >
                      {{ meta.valueLabels[val] || val }}
                    </button>
                  </div>

                  <!-- Level 2: Clickable Official CVSS Fastweb Labels for the Active Branch -->
                  <div class="space-y-1.5">
                    <div 
                      v-for="sub in (groupedSubmetrics[mKey]?.[baseMetrics[mKey]] || [])" 
                      :key="sub.id"
                      @click="selectSubmetric(mKey, sub)"
                      class="p-2.5 rounded-lg border transition-all cursor-pointer flex items-start justify-between gap-2"
                      :class="[
                        activeSubmetricByMetric[mKey]?.id === sub.id 
                          ? 'bg-blue-950/80 border-blue-500 ring-1 ring-blue-500/50 text-white' 
                          : 'bg-slate-800/40 border-slate-800 hover:bg-slate-800/80 text-slate-300'
                      ]"
                    >
                      <div class="flex-1">
                        <div class="text-xs font-bold leading-tight flex items-center gap-1.5">
                          <span>{{ sub.label }}</span>
                          <span v-if="activeSubmetricByMetric[mKey]?.id === sub.id" class="text-blue-400 font-bold text-[11px]">✓</span>
                        </div>
                        <div class="text-[10px] text-slate-400 mt-1 leading-snug">{{ sub.description }}</div>
                      </div>
                    </div>
                  </div>

                  <!-- Domain Note Box for Active Fastweb Submetric -->
                  <div
                    v-if="activeSubmetricByMetric[mKey]?.domain_note"
                    class="mt-2.5 p-2.5 rounded-lg bg-amber-950/35 border border-amber-800/50 flex items-start gap-2"
                  >
                    <span class="text-amber-400 text-xs shrink-0">⚠️</span>
                    <p class="text-[10px] text-amber-200/90 leading-relaxed">
                      {{ activeSubmetricByMetric[mKey].domain_note }}
                    </p>
                  </div>

                  <!-- Expandable Read-Only Reference Examples Drawer -->
                  <div
                    v-if="(groupedReferenceExamples[mKey]?.[baseMetrics[mKey]] || []).length > 0"
                    class="mt-2.5 pt-2 border-t border-slate-800/80"
                  >
                    <button
                      type="button"
                      @click="toggleReferenceExamples(mKey)"
                      :aria-expanded="Boolean(expandedReferenceExamples[mKey])"
                      class="w-full flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg bg-slate-950/60 hover:bg-slate-950 border border-slate-800 text-[11px] font-semibold text-slate-400 hover:text-slate-200 transition-all cursor-pointer"
                    >
                      <span>Esempi operativi di riferimento ({{ groupedReferenceExamples[mKey][baseMetrics[mKey]].length }})</span>
                      <span class="font-mono text-[10px]">{{ expandedReferenceExamples[mKey] ? '−' : '+' }}</span>
                    </button>

                    <div
                      v-if="expandedReferenceExamples[mKey]"
                      class="mt-2 p-2.5 rounded-lg bg-slate-950/50 border border-dashed border-slate-700/80 space-y-2"
                    >
                      <div class="text-[10px] text-slate-400 italic">
                        Solo consultazione: aiuta a verificare la coerenza tra la label Fastweb/ServiceNow e il contesto reale.
                      </div>
                      <ul class="space-y-1.5">
                        <li
                          v-for="ex in groupedReferenceExamples[mKey][baseMetrics[mKey]]"
                          :key="ex.id"
                          class="p-2 rounded bg-slate-900/60 border border-slate-800/70"
                        >
                          <div class="text-[11px] font-semibold text-slate-300">{{ ex.label }}</div>
                          <div class="text-[10px] text-slate-500 mt-0.5 leading-snug">{{ ex.description }}</div>
                        </li>
                      </ul>
                    </div>
                  </div>
                </div>

              </div>

            </div>

            <!-- Vector String Banner -->
            <div class="p-3 bg-slate-950 rounded-xl border border-slate-800 flex flex-col md:flex-row md:items-center justify-between gap-3">
              <div>
                <span class="text-[10px] font-bold uppercase tracking-wider text-slate-500">Vettore CVSS Calcolato</span>
                <div class="font-mono text-xs text-blue-300 break-all">{{ customVector }}</div>
              </div>
              <button 
                @click="activeTab = 2" 
                class="px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white text-xs font-bold rounded-lg transition-all cursor-pointer shadow whitespace-nowrap"
              >
                Vai alle Domande di Triage &rarr;
              </button>
            </div>
          </div>

        </div>

        <!-- TAB 2: Domande di Triage Tecnico & Pentest Challenge (Vulnerability-Specific) -->
        <div v-show="activeTab === 2" class="space-y-6">
          <div class="bg-slate-800/60 border border-slate-700 rounded-2xl p-5 shadow-sm">
            <div class="flex flex-col md:flex-row md:items-center justify-between gap-3 mb-4">
              <div>
                <h2 class="text-lg font-bold text-white flex items-center gap-2">
                  <span class="text-blue-400">2.</span> Guida Domande di Triage & Pentest Challenge
                </h2>
                <p class="text-xs text-slate-400 mt-0.5">
                  Domande tecniche specifiche per <strong class="text-blue-300">{{ activeFamilyName }}</strong> per condurre la riunione con Ingegneria, evitare silenzi imbarazzanti e validare tecnicamente le affermazioni del report.
                </p>
              </div>

              <div class="flex flex-wrap items-center gap-2 self-start md:self-auto">
                <button
                  v-if="Object.keys(triageAnswers).length > 0"
                  @click="clearAllTriageAnswers"
                  type="button"
                  class="px-3 py-1 rounded-full text-xs font-semibold bg-slate-900 hover:bg-slate-800 text-slate-300 border border-slate-700 transition-all cursor-pointer"
                >
                  Azzera tutte le risposte
                </button>
                <span class="px-3 py-1 rounded-full text-xs font-mono font-bold bg-indigo-950 text-indigo-300 border border-indigo-800">
                  Categoria: {{ activeFamilyName }}
                </span>
              </div>
            </div>

            <!-- Compact Advisory Box: Hints from 1. Profilazione & CVSS -->
            <div
              v-if="tab2GuidanceSummaries.length > 0"
              class="mb-4 p-3.5 rounded-xl bg-indigo-950/35 border border-indigo-800/60 space-y-2"
            >
              <div class="flex flex-wrap items-center justify-between gap-2">
                <div class="text-xs font-bold text-indigo-200 flex items-center gap-1.5">
                  <span>🧭</span>
                  <span>Spunti da 1. Profilazione & CVSS</span>
                </div>
                <span class="text-[10px] text-indigo-300/80">
                  Solo supporto decisionale: nessuna risposta viene selezionata automaticamente
                </span>
              </div>
              <ul class="space-y-1">
                <li
                  v-for="item in tab2GuidanceSummaries"
                  :key="item.id"
                  class="text-[11px] text-slate-300 leading-snug flex items-start gap-2"
                >
                  <span class="text-[10px] font-mono font-bold px-1.5 py-0.5 rounded bg-indigo-950 text-indigo-300 border border-indigo-800/80 shrink-0">
                    {{ item.source }}
                  </span>
                  <span>{{ item.text }}</span>
                </li>
              </ul>
            </div>

            <!-- Technical Questions List -->
            <div class="space-y-5 mt-4">
              <div 
                v-for="(q, qIdx) in activeTechnicalQuestions" 
                :key="q.id"
                class="p-4 bg-slate-900/80 border border-slate-800 rounded-xl space-y-3"
              >
                <!-- Title & Question to Ask -->
                <div class="border-b border-slate-800 pb-2.5">
                  <div class="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400 mb-1">
                    <div class="flex flex-wrap items-center gap-2">
                      <span class="font-mono font-bold text-blue-400">Punto di Confronto #{{ qIdx + 1 }}</span>
                      <span
                        v-if="questionGuidanceMap[q.id]?.verifies?.length"
                        :title="formatGuidanceTooltip(questionGuidanceMap[q.id].verifies)"
                        class="text-[10px] font-semibold px-2 py-0.5 rounded-full bg-sky-950 text-sky-300 border border-sky-800"
                      >
                        {{ verifyHintLabel }} · {{ formatGuidanceSources(questionGuidanceMap[q.id].verifies) }}
                      </span>
                      <span
                        v-if="questionGuidanceMap[q.id]?.warnings?.length"
                        :title="formatGuidanceTooltip(questionGuidanceMap[q.id].warnings)"
                        class="text-[10px] font-semibold px-2 py-0.5 rounded-full bg-amber-950 text-amber-300 border border-amber-800"
                      >
                        {{ overlapWarningLabel }} · {{ formatGuidanceSources(questionGuidanceMap[q.id].warnings) }}
                      </span>
                    </div>
                    <div class="flex items-center gap-2">
                      <span class="font-semibold text-slate-300">{{ q.title }}</span>
                      <button
                        v-if="triageAnswers[q.id]"
                        @click="clearTriageAnswer(q)"
                        type="button"
                        class="text-[10px] font-semibold px-2 py-0.5 rounded-md bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 transition-all cursor-pointer"
                      >
                        Azzera risposta
                      </button>
                    </div>
                  </div>
                  <div
                    v-if="questionGuidanceMap[q.id]?.verifies?.length"
                    class="mb-2 space-y-1"
                  >
                    <p
                      v-for="(vItem, vIdx) in questionGuidanceMap[q.id].verifies"
                      :key="`${q.id}-v-${vIdx}`"
                      class="text-[10px] text-sky-300/90 leading-snug"
                    >
                      <strong class="font-mono">{{ vItem.source }}</strong> — {{ vItem.reason }}
                    </p>
                  </div>
                  <div
                    v-if="questionGuidanceMap[q.id]?.warnings?.length"
                    class="mb-2 space-y-1"
                  >
                    <p
                      v-for="(wItem, wIdx) in questionGuidanceMap[q.id].warnings"
                      :key="`${q.id}-w-${wIdx}`"
                      class="text-[10px] text-amber-300/90 leading-snug"
                    >
                      <strong class="font-mono">{{ wItem.source }}</strong> — {{ wItem.reason }}
                    </p>
                  </div>
                  <div class="text-sm font-bold text-white bg-slate-950/70 p-3 rounded-lg border border-slate-800/80 flex items-start gap-2.5">
                    <span class="text-blue-400 text-base">💬</span>
                    <div>
                      <div class="text-[10px] uppercase font-bold text-blue-400 tracking-wider">Cosa Chiedere in Riunione:</div>
                      <div class="text-xs text-slate-200 mt-0.5">{{ q.question_to_ask }}</div>
                    </div>
                  </div>
                </div>

                <!-- Guidance for Junior Analyst -->
                <div class="bg-amber-950/30 border border-amber-800/40 p-2.5 rounded-lg flex items-start gap-2">
                  <span class="text-amber-400 text-sm">💡</span>
                  <div class="text-[11px] text-amber-200/90 leading-relaxed">
                    <strong class="text-amber-300">Cosa deve ascoltare l'analista:</strong> {{ q.analyst_guidance }}
                  </div>
                </div>

                <!-- Selectable Response Options -->
                <div>
                  <div class="text-[10px] uppercase font-bold text-slate-500 mb-1.5 tracking-wider">Risposta / Riscontro Tecnico del Team:</div>
                  <div class="grid grid-cols-1 md:grid-cols-3 gap-2">
                    <button 
                      v-for="opt in q.options" 
                      :key="opt.label"
                      @click="selectTriageOption(q, opt)"
                      type="button"
                      class="p-2.5 rounded-lg border text-left transition-all cursor-pointer flex flex-col justify-between"
                      :class="[
                        triageAnswers[q.id]?.label === opt.label
                          ? 'bg-blue-950/80 border-blue-500 ring-1 ring-blue-500 text-white'
                          : 'bg-slate-800/50 border-slate-700/80 hover:bg-slate-800 text-slate-300'
                      ]"
                    >
                      <div>
                        <div class="flex items-center justify-between mb-1">
                          <span class="text-xs font-bold">{{ opt.label }}</span>
                          <span 
                            class="text-[9px] font-mono px-1.5 py-0.2 rounded font-bold"
                            :class="[
                              opt.posture === 'Mitigante' ? 'bg-emerald-950 text-emerald-300 border border-emerald-800' :
                              opt.posture === 'Aggravante' ? 'bg-red-950 text-red-300 border border-red-800' :
                              'bg-slate-800 text-slate-300'
                            ]"
                          >
                            {{ opt.posture }}
                          </span>
                        </div>
                        <p class="text-[10px] text-slate-400 leading-snug">{{ opt.details }}</p>
                        <div
                          v-if="getOptionGuidance(q.id, opt.label).length > 0"
                          :title="formatGuidanceTooltip(getOptionGuidance(q.id, opt.label))"
                          class="mt-2 p-1.5 rounded bg-amber-950/40 border border-amber-800/60 space-y-0.5"
                        >
                          <div class="text-[9px] font-bold text-amber-300 leading-tight">
                            {{ overlapWarningLabel }}
                          </div>
                          <div
                            v-for="(oItem, oIdx) in getOptionGuidance(q.id, opt.label)"
                            :key="`${q.id}-${opt.label}-${oIdx}`"
                            class="text-[9px] text-amber-200/85 leading-snug"
                          >
                            <strong class="font-mono">{{ oItem.source }}</strong>: {{ oItem.reason }}
                          </div>
                        </div>
                        <div
                          v-if="opt.linked_countermeasures?.length || formatTriageModifiedMetrics(opt).length"
                          class="flex flex-wrap gap-1 mt-2"
                        >
                          <span
                            v-if="opt.linked_countermeasures?.length"
                            class="text-[9px] font-mono font-semibold px-1.5 py-0.5 rounded bg-emerald-950/80 text-emerald-300 border border-emerald-800/80"
                          >
                            Attiva: {{ opt.linked_countermeasures.join(', ') }}
                          </span>
                          <span
                            v-for="chip in formatTriageModifiedMetrics(opt)"
                            :key="chip"
                            class="text-[9px] font-mono font-semibold px-1.5 py-0.5 rounded border"
                            :class="[
                              opt.posture === 'Aggravante'
                                ? 'bg-red-950/80 text-red-300 border-red-800/80'
                                : opt.posture === 'Mitigante'
                                  ? 'bg-emerald-950/80 text-emerald-300 border-emerald-800/80'
                                  : 'bg-slate-800 text-slate-300 border-slate-700'
                            ]"
                          >
                            {{ chip }}
                          </span>
                        </div>
                      </div>
                    </button>
                  </div>
                  <div
                    v-if="excludedAutoCMsFromTab2[q.id]?.length"
                    class="mt-2 px-2.5 py-1.5 rounded-lg bg-amber-950/30 border border-amber-800/40 text-[11px] text-amber-300/90"
                  >
                    Nota: {{ excludedAutoCMsFromTab2[q.id].join(', ') }} non auto-attivata perché esclusa per questa tipologia di vulnerabilità.
                  </div>
                </div>

              </div>
            </div>

            <!-- Tab Navigation Footer -->
            <div class="mt-6 flex items-center justify-between pt-4 border-t border-slate-800">
              <button 
                @click="activeTab = 1" 
                class="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-bold rounded-lg transition-all cursor-pointer"
              >
                &larr; Torna alla Profilazione
              </button>
              <button 
                @click="activeTab = 3" 
                class="px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white text-xs font-bold rounded-lg transition-all cursor-pointer shadow"
              >
                Procedi alle Contromisure &rarr;
              </button>
            </div>
          </div>
        </div>

        <!-- TAB 3: Contromisure Pertinenti (Strict Filtering & Exact CVSS Math) -->
        <div v-show="activeTab === 3" class="space-y-6">
          <div class="bg-slate-800/60 border border-slate-700 rounded-2xl p-5 shadow-sm">
            <div class="flex flex-col md:flex-row md:items-center justify-between gap-3 mb-4">
              <div>
                <h2 class="text-lg font-bold text-white flex items-center gap-2">
                  <span class="text-blue-400">3.</span> Contromisure Tecniche Pertinenti
                </h2>
                <p class="text-xs text-slate-400 mt-0.5">
                  Filtrate rigorosamente per la vulnerabilità in esame. I controlli <strong class="text-emerald-400">Preventive</strong> riducono il CVSS; i controlli <strong class="text-purple-400">Detective</strong> abbattono l'MTTD senza falsare lo score.
                </p>
              </div>

              <!-- Filter Pills -->
              <div class="flex flex-wrap items-center gap-2 self-start md:self-auto">
                <button
                  @click="showAllCountermeasures = !showAllCountermeasures"
                  class="px-2.5 py-1.5 text-xs font-semibold rounded-lg border transition-all cursor-pointer"
                  :class="showAllCountermeasures ? 'bg-indigo-600 text-white border-indigo-500' : 'bg-slate-900 text-slate-300 border-slate-700 hover:text-white'"
                >
                  {{ showAllCountermeasures ? `Catalogo completo (${countermeasures.length})` : `Mostra tutte (${countermeasures.length})` }}
                </button>
                <div class="flex items-center gap-1 bg-slate-900 p-1 rounded-lg border border-slate-800">
                  <button 
                    @click="cmFilterType = 'ALL'" 
                    class="px-2.5 py-1 text-xs font-semibold rounded-md transition-all cursor-pointer"
                    :class="cmFilterType === 'ALL' ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-white'"
                  >
                    Tutte ({{ visibleBaseCountermeasures.length }})
                  </button>
                  <button 
                    @click="cmFilterType = 'PREVENTIVE'" 
                    class="px-2.5 py-1 text-xs font-semibold rounded-md transition-all cursor-pointer"
                    :class="cmFilterType === 'PREVENTIVE' ? 'bg-emerald-600 text-white' : 'text-slate-400 hover:text-white'"
                  >
                    Preventive
                  </button>
                  <button 
                    @click="cmFilterType = 'DETECTIVE'" 
                    class="px-2.5 py-1 text-xs font-semibold rounded-md transition-all cursor-pointer"
                    :class="cmFilterType === 'DETECTIVE' ? 'bg-purple-600 text-white' : 'text-slate-400 hover:text-white'"
                  >
                    Detective
                  </button>
                </div>
              </div>
            </div>

            <!-- Compact Advisory Box: Hints from 1. Profilazione & CVSS -->
            <div
              v-if="tab3GuidanceSummaries.length > 0"
              class="mb-4 p-3.5 rounded-xl bg-indigo-950/35 border border-indigo-800/60 space-y-2"
            >
              <div class="flex flex-wrap items-center justify-between gap-2">
                <div class="text-xs font-bold text-indigo-200 flex items-center gap-1.5">
                  <span>🧭</span>
                  <span>Spunti da 1. Profilazione & CVSS</span>
                </div>
                <span class="text-[10px] text-indigo-300/80">
                  Avvisi informativi e non bloccanti: le checkbox restano sempre modificabili manualmente
                </span>
              </div>
              <ul class="space-y-1">
                <li
                  v-for="item in tab3GuidanceSummaries"
                  :key="item.id"
                  class="text-[11px] text-slate-300 leading-snug flex items-start gap-2"
                >
                  <span class="text-[10px] font-mono font-bold px-1.5 py-0.5 rounded bg-indigo-950 text-indigo-300 border border-indigo-800/80 shrink-0">
                    {{ item.source }}
                  </span>
                  <span>{{ item.text }}</span>
                </li>
              </ul>
            </div>

            <!-- Zero State if no pertinent countermeasure -->
            <div v-if="pertinentCountermeasures.length === 0" class="p-8 text-center bg-slate-900/60 rounded-xl border border-slate-800 text-slate-400 text-xs">
              Nessuna contromisura tecnica specifica a catalogo per questa tipologia di vulnerabilità.
            </div>

            <!-- Countermeasure List -->
            <div v-else class="grid grid-cols-1 md:grid-cols-2 gap-3.5">
              <div 
                v-for="cm in pertinentCountermeasures" 
                :key="cm.id"
                class="p-4 rounded-xl border transition-all flex items-start justify-between gap-3"
                :class="[
                  isCMActive(cm.id)
                    ? 'bg-slate-900 border-blue-500/80 shadow-md ring-1 ring-blue-500/30' 
                    : 'bg-slate-900/50 border-slate-800 hover:border-slate-700'
                ]"
              >
                <div class="flex-1">
                  <div class="flex flex-wrap items-center gap-2 mb-1">
                    <span class="text-xs font-mono font-bold text-slate-400">{{ cm.id }}</span>
                    <span 
                      class="text-[9px] font-semibold px-2 py-0.5 rounded-full"
                      :class="cm.type === 'Preventive' ? 'bg-emerald-950 text-emerald-300 border border-emerald-800' : 'bg-purple-950 text-purple-300 border border-purple-800'"
                    >
                      {{ cm.type }}
                    </span>
                    <span
                      v-if="isAutoActiveFromTab2(cm.id)"
                      class="text-[9px] font-semibold px-2 py-0.5 rounded-full bg-indigo-950 text-indigo-300 border border-indigo-800"
                    >
                      Attivata da 2. Domande Triage Ingegneria
                    </span>
                    <span
                      v-else-if="manualCMs[cm.id] && !matchedCountermeasureIds.has(cm.id)"
                      class="text-[9px] font-semibold px-2 py-0.5 rounded-full bg-amber-950 text-amber-300 border border-amber-800"
                    >
                      Aggiunta manualmente
                    </span>
                    <span
                      v-if="countermeasureGuidanceMap[cm.id]?.dominantRelation === 'already_considered'"
                      :title="formatGuidanceTooltip(countermeasureGuidanceMap[cm.id].warnings)"
                      class="text-[9px] font-semibold px-2 py-0.5 rounded-full bg-amber-950 text-amber-300 border border-amber-800"
                    >
                      {{ overlapWarningLabel }} · {{ formatGuidanceSources(countermeasureGuidanceMap[cm.id].warnings) }}
                    </span>
                    <span
                      v-else-if="countermeasureGuidanceMap[cm.id]?.verifies?.length"
                      :title="formatGuidanceTooltip(countermeasureGuidanceMap[cm.id].verifies)"
                      class="text-[9px] font-semibold px-2 py-0.5 rounded-full bg-sky-950 text-sky-300 border border-sky-800"
                    >
                      {{ verifyHintLabel }} · {{ formatGuidanceSources(countermeasureGuidanceMap[cm.id].verifies) }}
                    </span>
                    <span class="text-[10px] text-slate-500 font-mono">{{ cm.category }}</span>
                  </div>

                  <h3 class="font-bold text-sm text-slate-200 cursor-pointer" @click="toggleCountermeasure(cm.id)">
                    {{ cm.name }}
                  </h3>

                  <p
                    v-if="manualCMs[cm.id] && !matchedCountermeasureIds.has(cm.id) && !isAutoActiveFromTab2(cm.id)"
                    class="mt-1 text-[10px] text-amber-300/90 font-medium"
                  >
                    Controllo fuori profilo — verificare applicabilità reale
                  </p>

                  <p class="text-xs text-slate-400 mt-1 leading-relaxed">{{ cm.description }}</p>

                  <div
                    v-if="countermeasureGuidanceMap[cm.id]?.warnings?.length"
                    class="mt-2 p-2 rounded-lg bg-amber-950/30 border border-amber-800/50 space-y-0.5"
                  >
                    <p
                      v-for="(wItem, wIdx) in countermeasureGuidanceMap[cm.id].warnings"
                      :key="`${cm.id}-cw-${wIdx}`"
                      class="text-[10px] text-amber-200/90 leading-snug"
                    >
                      <strong class="font-mono">{{ wItem.source }}</strong>: {{ wItem.reason }}
                    </p>
                  </div>
                  <div
                    v-if="countermeasureGuidanceMap[cm.id]?.verifies?.length"
                    class="mt-2 p-2 rounded-lg bg-sky-950/30 border border-sky-800/50 space-y-0.5"
                  >
                    <p
                      v-for="(vItem, vIdx) in countermeasureGuidanceMap[cm.id].verifies"
                      :key="`${cm.id}-cv-${vIdx}`"
                      class="text-[10px] text-sky-200/90 leading-snug"
                    >
                      <strong class="font-mono">{{ vItem.source }}</strong>: {{ vItem.reason }}
                    </p>
                  </div>

                  <div v-if="cm.technical_specification" class="mt-2 text-[10px] text-slate-500 bg-slate-950/70 p-2 rounded-lg border border-slate-800/80 font-mono">
                    {{ cm.technical_specification }}
                  </div>
                </div>

                <div class="pt-1">
                  <ToggleSwitch :modelValue="isCMActive(cm.id)" @update:modelValue="toggleCountermeasure(cm.id)" />
                </div>
              </div>
            </div>

            <!-- Tab Navigation Footer -->
            <div class="mt-6 flex items-center justify-between pt-4 border-t border-slate-800">
              <button 
                @click="activeTab = 2" 
                class="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-bold rounded-lg transition-all cursor-pointer"
              >
                &larr; Torna alle Domande di Triage
              </button>
              <button 
                @click="activeTab = 4" 
                class="px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white text-xs font-bold rounded-lg transition-all cursor-pointer shadow"
              >
                Visualizza Sintesi & Score &rarr;
              </button>
            </div>
          </div>
        </div>

        <!-- TAB 4: Sintesi & Contextualized Severity -->
        <div v-show="activeTab === 4" class="space-y-6">
          <div v-if="!currentRisk" class="text-center py-20 text-slate-400">
            Seleziona una vulnerabilità in 1. Profilazione & CVSS per visualizzare la severità contestualizzata.
          </div>

          <div v-else class="space-y-6">
            
            <!-- Hero Dashboard Banner -->
            <div class="bg-gradient-to-br from-slate-900 via-slate-850 to-slate-900 border border-slate-700 rounded-3xl p-6 shadow-xl">
              <div class="grid grid-cols-1 lg:grid-cols-3 gap-6 items-center">
                
                <!-- Score Dial Display -->
                <div class="flex flex-col items-center justify-center text-center">
                  <div 
                    class="relative w-40 h-40 rounded-full flex flex-col items-center justify-center border-8 shadow-inner transition-all duration-500"
                    :class="[
                      currentRisk.contextualized_severity_score >= 9.0 ? 'border-red-500 bg-red-950/20' :
                      currentRisk.contextualized_severity_score >= 7.0 ? 'border-orange-500 bg-orange-950/20' :
                      currentRisk.contextualized_severity_score >= 4.0 ? 'border-yellow-400 bg-yellow-950/20' : 'border-emerald-400 bg-emerald-950/20'
                    ]"
                  >
                    <div class="text-4xl font-black font-mono tracking-tight text-white">
                      {{ currentRisk.contextualized_severity_score }}
                    </div>
                    <div class="text-xs font-bold uppercase tracking-wider text-slate-400 mt-0.5">
                      {{ currentRisk.severity_rating }}
                    </div>
                  </div>
                  <div class="mt-2 text-xs font-bold uppercase tracking-wider text-blue-400">
                    Contextualized Severity Score
                  </div>
                </div>

                <!-- Metrics & Prioritization Box -->
                <div class="lg:col-span-2 space-y-3.5">
                  <div class="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <span class="text-[10px] font-bold uppercase tracking-wider text-slate-400">Vulnerabilità Valutata</span>
                      <h2 class="text-xl font-bold text-white mt-0.5">{{ selectedVuln?.name }}</h2>
                    </div>

                    <button 
                      @click="copyMeetingSummary" 
                      class="px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white rounded-xl text-xs font-bold flex items-center gap-1.5 transition-all cursor-pointer shadow"
                    >
                      <span>📋</span>
                      <span>{{ copyFeedback ? 'Copiato!' : 'Copia Verbale per Ingegneria' }}</span>
                    </button>
                  </div>

                  <!-- Metric Comparison Badges -->
                  <div class="grid grid-cols-3 gap-3 pt-1">
                    <div class="p-3 bg-slate-950/80 rounded-xl border border-slate-800">
                      <div class="text-[9px] font-bold text-slate-500 uppercase tracking-wider">
                        {{ currentRisk.is_profile_modified ? 'Base CVSS (Catalogo → 1. Profilazione & CVSS)' : 'Base CVSS (Catalogo)' }}
                      </div>
                      <div class="text-lg font-bold font-mono text-slate-300 mt-0.5">
                        <template v-if="currentRisk.is_profile_modified">
                          {{ currentRisk.catalog_score }} → {{ currentRisk.original_score }}
                        </template>
                        <template v-else>
                          {{ currentRisk.catalog_score }}
                        </template>
                      </div>
                      <div class="text-[10px] text-slate-500">
                        <template v-if="currentRisk.is_profile_modified">
                          Delta 1. Profilazione & CVSS: {{ formatSignedDelta(currentRisk.profile_delta) }}
                        </template>
                        <template v-else>
                          Confermato in 1. Profilazione & CVSS
                        </template>
                      </div>
                    </div>

                    <div class="p-3 bg-slate-950/80 rounded-xl border border-slate-800">
                      <div class="text-[9px] font-bold text-slate-500 uppercase tracking-wider">
                        {{ (currentRisk.is_profile_modified || currentRisk.is_triage_aggravated) ? 'Delta Complessivo' : 'Delta Contromisure' }}
                      </div>
                      <div class="text-lg font-bold font-mono mt-0.5" :class="deltaColorClass(currentRisk.total_delta)">
                        {{ formatSignedDelta(currentRisk.total_delta) }}
                      </div>
                      <div class="text-[10px] text-slate-500">
                        {{ formatHeroDeltaBreakdown(currentRisk) }}
                      </div>
                    </div>

                    <div class="p-3 bg-slate-950/80 rounded-xl border border-slate-800">
                      <div class="text-[9px] font-bold text-slate-500 uppercase tracking-wider">Priorità Concordata</div>
                      <div class="text-sm font-bold font-mono text-blue-300 mt-0.5 truncate">
                        {{ currentRisk.action_priority?.split(' - ')[0] }}
                      </div>
                      <div class="text-[10px] text-slate-500">Remediation SLA</div>
                    </div>
                  </div>

                  <!-- Action Guidance Banner -->
                  <div class="p-3 bg-blue-950/40 border border-blue-800/60 rounded-xl">
                    <div class="text-[10px] font-bold uppercase tracking-wider text-blue-400 mb-0.5">Guida Operativa Ingegneria:</div>
                    <p class="text-xs text-slate-200 leading-relaxed">{{ currentRisk.action_guidance }}</p>
                  </div>
                </div>

              </div>
            </div>

            <!-- Detail Grid: Vectors & Triage Answers -->
            <div class="grid grid-cols-1 lg:grid-cols-2 gap-5">
              
              <!-- Left: Vector Traceability -->
              <div class="bg-slate-800/60 border border-slate-700 rounded-2xl p-5 shadow-sm space-y-3">
                <h3 class="text-sm font-bold text-white flex items-center gap-2">
                  <span>📐</span> Tracciabilità Tecnica dei Vettori CVSS
                </h3>

                <div class="space-y-2">
                  <div class="p-2.5 bg-slate-950 rounded-xl border border-slate-800">
                    <div class="flex flex-wrap items-center justify-between gap-2 mb-0.5">
                      <div class="text-[9px] font-bold uppercase text-slate-500">Vettore Base di Catalogo</div>
                      <div class="flex items-center gap-1.5">
                        <span class="text-[10px] font-mono text-slate-400">
                          Score: {{ currentRisk.catalog_score }}
                        </span>
                        <span
                          v-if="!currentRisk.is_profile_modified"
                          class="text-[9px] font-semibold px-2 py-0.5 rounded-full bg-emerald-950 text-emerald-300 border border-emerald-800"
                        >
                          Confermato invariato in 1. Profilazione & CVSS
                        </span>
                      </div>
                    </div>
                    <code class="text-xs font-mono text-slate-300 break-all">{{ currentRisk.catalog_vector }}</code>
                  </div>

                  <div
                    v-if="currentRisk.is_profile_modified"
                    class="p-2.5 bg-slate-950 rounded-xl border border-amber-800/60 space-y-2"
                  >
                    <div class="flex flex-wrap items-center justify-between gap-2">
                      <div class="text-[9px] font-bold uppercase text-amber-400">Vettore Base Profilato (1. Profilazione & CVSS)</div>
                      <div class="flex items-center gap-1.5">
                        <span class="text-[10px] font-mono text-slate-300">
                          Score: {{ currentRisk.original_score }}
                        </span>
                        <span
                          class="text-[9px] font-mono font-bold px-2 py-0.5 rounded-full bg-slate-900 border border-slate-700"
                          :class="deltaColorClass(currentRisk.profile_delta)"
                        >
                          Delta 1. Profilazione & CVSS: {{ formatSignedDelta(currentRisk.profile_delta) }}
                        </span>
                      </div>
                    </div>
                    <code class="text-xs font-mono text-amber-200 break-all">{{ currentRisk.original_vector }}</code>
                    <div v-if="modifiedTab1Metrics.length > 0" class="flex flex-wrap gap-1.5 pt-0.5">
                      <span
                        v-for="m in modifiedTab1Metrics"
                        :key="m.code"
                        class="text-[10px] font-mono px-2 py-0.5 rounded-lg bg-amber-950/60 text-amber-200 border border-amber-800/60"
                      >
                        {{ m.code }}: {{ m.from }} → {{ m.value }} — {{ m.sublabel }}
                      </span>
                    </div>
                  </div>

                  <div
                    v-if="currentRisk.is_triage_aggravated"
                    class="p-2.5 bg-slate-950 rounded-xl border border-red-800/60 space-y-1.5"
                  >
                    <div class="flex flex-wrap items-center justify-between gap-2">
                      <div class="text-[9px] font-bold uppercase text-red-400">Vettore con Aggravanti (2. Domande Triage Ingegneria)</div>
                      <div class="flex items-center gap-1.5">
                        <span class="text-[10px] font-mono text-slate-300">
                          Score: {{ currentRisk.aggravated_score }}
                        </span>
                        <span
                          class="text-[9px] font-mono font-bold px-2 py-0.5 rounded-full bg-red-950/80 border border-red-800 text-red-300"
                        >
                          Delta 2. Domande Triage Ingegneria: {{ formatSignedDelta(currentRisk.triage_aggravation_delta) }}
                        </span>
                      </div>
                    </div>
                    <code class="text-xs font-mono text-red-200 break-all">{{ currentRisk.aggravated_vector }}</code>
                  </div>

                  <div class="p-2.5 bg-slate-950 rounded-xl border border-slate-800">
                    <div class="text-[9px] font-bold uppercase text-blue-400">Vettore Ambientale Modificato</div>
                    <code class="text-xs font-mono text-blue-300 break-all">{{ currentRisk.modified_vector }}</code>
                  </div>

                  <!-- All 8 Official CVSS Fastweb Labels -->
                  <div class="p-2.5 bg-slate-950 rounded-xl border border-slate-800 space-y-2">
                    <div class="text-[9px] font-bold uppercase text-slate-400">
                      Profilazione CVSS Fastweb (1. Profilazione & CVSS)
                    </div>
                    <div class="grid grid-cols-1 sm:grid-cols-2 gap-1.5">
                      <div
                        v-for="m in tab1ProfileSummary"
                        :key="`summary-${m.code}`"
                        class="px-2 py-1.5 rounded-lg border text-[10px] flex items-center justify-between gap-2"
                        :class="m.modified ? 'bg-amber-950/40 border-amber-800/60 text-amber-200' : 'bg-slate-900/70 border-slate-800 text-slate-300'"
                      >
                        <div class="min-w-0 truncate">
                          <span class="font-mono font-bold text-blue-400 mr-1">{{ m.code }}</span>
                          <span class="font-semibold">{{ m.sublabel }}</span>
                        </div>
                        <span class="font-mono text-[9px] shrink-0 text-slate-400">
                          {{ m.modified ? `${m.from}→${m.value}` : m.value }}
                        </span>
                      </div>
                    </div>
                  </div>
                </div>

                <!-- Applied Mitigations list -->
                <div class="pt-2">
                  <div class="text-[10px] font-bold uppercase tracking-wider text-slate-400 mb-2">Effetti delle Contromisure Attive:</div>
                  <div v-if="currentRisk.applied_mitigations.length > 0" class="space-y-2 max-h-[180px] overflow-y-auto pr-1">
                    <div 
                      v-for="m in currentRisk.applied_mitigations" 
                      :key="m.countermeasure"
                      class="p-2.5 bg-slate-900 rounded-lg border border-slate-800"
                    >
                      <div class="flex flex-wrap items-center justify-between gap-1 text-xs mb-1">
                        <div class="flex flex-wrap items-center gap-1.5">
                          <span class="font-bold text-slate-200">{{ m.countermeasure }}</span>
                          <span v-if="m.name" class="text-slate-300 font-medium">— {{ m.name }}</span>
                          <span
                            class="text-[9px] font-semibold px-1.5 py-0.5 rounded-full"
                            :class="m.type === 'Preventive' ? 'bg-emerald-950 text-emerald-300 border border-emerald-800' : 'bg-purple-950 text-purple-300 border border-purple-800'"
                          >
                            {{ m.type }}
                          </span>
                          <span
                            v-if="isAutoActiveFromTab2(m.countermeasure)"
                            class="text-[9px] font-semibold px-1.5 py-0.5 rounded-full bg-indigo-950 text-indigo-300 border border-indigo-800"
                          >
                            Attivata da 2. Domande Triage Ingegneria
                          </span>
                        </div>
                        <span class="text-[10px] font-mono text-emerald-400">{{ m.effect }}</span>
                      </div>
                      <p class="text-[11px] text-slate-400 leading-snug">{{ m.justification }}</p>
                    </div>
                  </div>
                  <div v-else class="text-xs text-slate-500 italic p-3 bg-slate-950/40 rounded-lg border border-slate-800">
                    Nessuna contromisura tecnica attiva.
                  </div>
                </div>
              </div>

              <!-- Right: Triage Questions Verified in Meeting (exclusively from currentRisk.applied_triage_factors) -->
              <div class="bg-slate-800/60 border border-slate-700 rounded-2xl p-5 shadow-sm space-y-3">
                <h3 class="text-sm font-bold text-white flex items-center gap-2">
                  <span>💬</span> Riscontri Tecnici della Condivisione
                </h3>

                <div v-if="currentRisk.applied_triage_factors?.length > 0" class="space-y-2 max-h-[300px] overflow-y-auto pr-1">
                  <div 
                    v-for="factor in currentRisk.applied_triage_factors" 
                    :key="factor.question_id"
                    class="p-2.5 bg-slate-900 rounded-lg border border-slate-800"
                  >
                    <div class="flex flex-wrap items-start justify-between gap-2 text-xs mb-1">
                      <div>
                        <div class="text-[10px] text-slate-400 font-semibold">{{ factor.question_title }}</div>
                        <span class="font-bold text-slate-200">{{ factor.answer_label }}</span>
                      </div>
                      <span 
                        class="text-[9px] font-mono px-1.5 py-0.5 rounded font-bold shrink-0"
                        :class="[
                          factor.posture === 'Mitigante' ? 'bg-emerald-950 text-emerald-300 border border-emerald-800' :
                          factor.posture === 'Aggravante' ? 'bg-red-950 text-red-300 border border-red-800' :
                          'bg-slate-800 text-slate-300 border border-slate-700'
                        ]"
                      >
                        {{ factor.posture }}
                      </span>
                    </div>
                    <div class="text-[10px] font-mono font-semibold mb-1" :class="triageFactorEffectClass(factor)">
                      {{ factor.effect }}
                    </div>
                    <p class="text-[11px] text-slate-400 leading-snug">{{ factor.justification }}</p>
                  </div>
                </div>

                <div v-else class="text-xs text-slate-500 italic p-6 text-center bg-slate-950/40 rounded-xl border border-slate-800">
                  Nessuna domanda di triage annotata. Vai a 2. Domande Triage Ingegneria per consultare le domande specifiche per {{ activeFamilyName }}.
                </div>
              </div>

            </div>

            <!-- Tab Navigation Footer -->
            <div class="flex items-center justify-between pt-4 border-t border-slate-800">
              <button 
                @click="activeTab = 3" 
                class="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-bold rounded-lg transition-all cursor-pointer"
              >
                &larr; Modifica Contromisure
              </button>
              <button 
                @click="activeTab = 1" 
                class="px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white text-xs font-bold rounded-lg transition-all cursor-pointer shadow"
              >
                Nuova Vulnerabilità &rarr;
              </button>
            </div>

          </div>
        </div>

      </div>
    </main>

  </div>
</template>
