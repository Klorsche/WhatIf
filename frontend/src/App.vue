<script setup>
import { ref, onMounted, onBeforeUnmount, watch, computed } from 'vue'
import axios from 'axios'
import CoherenceWarningBox from './components/CoherenceWarningBox.vue'

const apiBaseUrl = 'http://localhost:8000/api'
const loading = ref(true)

// Core Collections
const vulnerabilities = ref([])
const countermeasures = ref([])
const submetricsData = ref(null)
const technicalQuestionsData = ref(null)
const priorityMatrix = ref(null)
const coherenceConfig = ref(null)

// State: Priority context (IDEA-13 — Req. 20, rischio tecnico). Esposizione vuota = derivata da AV.
const defaultPriorityCtx = () => ({
  asset_type: 'corporate',
  exposure: '',
  exploitable: true,
  acn_notification: false,
  acn_derogation_approved: false,
  chain_present: false,
  override_level: '',
  override_reason: ''
})
const priorityCtx = ref(defaultPriorityCtx())
const prevExposureBeforeAcn = ref('')
const calcError = ref('')
const overrideReasonMin = computed(() => priorityMatrix.value?.rules?.override_reason_min_chars ?? 20)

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
const showOutOfContextQuestions = ref(false)

// State: Active Countermeasures (intentional manual state + 2. Domande Triage Ingegneria auto-activation overrides)
const manualCMs = ref({})
const suppressedAutoCMs = ref({})
const cmFilterType = ref('ALL') // 'ALL', 'PREVENTIVE', 'DETECTIVE'
const showAllCountermeasures = ref(false)
const expandedReferenceExamples = ref({})

// State: Calculation Output
const currentRisk = ref(null)
const copyFeedback = ref(false)
const copyAvitFeedback = ref(false)
const showAuditDetail = ref(false)
const coherenceJustifications = ref({})
const highlightedMetric = ref('')
let highlightTimer = null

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

// Authoritative Vulnerability Family from Backend (Single Source of Truth — IDEA-20 G10)
const detectedFamily = computed(() => {
  if (!selectedVuln.value || typeof selectedVuln.value === 'string') return 'generic'
  const fromRisk = currentRisk.value?.resolved_triage_family
  if (typeof fromRisk === 'string' && fromRisk) return fromRisk
  const fromCatalog = selectedVuln.value.resolved_triage_family
  if (typeof fromCatalog === 'string' && fromCatalog) return fromCatalog
  return 'generic'
})

// Authoritative Backend Pertinence Maps (Single Source of Truth — IDEA-20 G7 & G10)
const cmPertinenceMap = computed(() =>
  (currentRisk.value?.pertinence_evaluated && currentRisk.value?.countermeasure_pertinence)
    ? currentRisk.value.countermeasure_pertinence
    : {}
)

const tqPertinenceMap = computed(() =>
  (currentRisk.value?.pertinence_evaluated && currentRisk.value?.triage_question_pertinence)
    ? currentRisk.value.triage_question_pertinence
    : {}
)

const isCountermeasurePertinent = (cmId) => {
  const info = cmPertinenceMap.value[cmId]
  if (info && typeof info.is_pertinent === 'boolean') {
    return info.is_pertinent
  }
  return true
}

const getCountermeasurePertinence = (cmId) => cmPertinenceMap.value[cmId] || null

const isQuestionPertinent = (qId) => {
  const info = tqPertinenceMap.value[qId]
  if (info && typeof info.is_pertinent === 'boolean') {
    return info.is_pertinent
  }
  return true
}

const getQuestionPertinence = (qId) => tqPertinenceMap.value[qId] || null

// All candidate technical questions for the selected vulnerability (specific family + generic)
const allCandidateTechnicalQuestions = computed(() => {
  if (!technicalQuestionsData.value || !technicalQuestionsData.value.families) return []
  const famKey = detectedFamily.value
  const families = technicalQuestionsData.value.families
  const famQuestions = (famKey !== 'generic' && families[famKey]?.questions) ? families[famKey].questions : []
  const genQuestions = families['generic']?.questions || []
  const seen = new Set()
  const merged = []
  for (const q of [...famQuestions, ...genQuestions]) {
    if (q && q.id && !seen.has(q.id)) {
      seen.add(q.id)
      merged.push(q)
    }
  }
  return merged
})

const pertinentTechnicalQuestions = computed(() =>
  allCandidateTechnicalQuestions.value.filter(q => isQuestionPertinent(q.id))
)

const outOfContextTechnicalQuestions = computed(() =>
  allCandidateTechnicalQuestions.value.filter(q => !isQuestionPertinent(q.id))
)

// Visible technical questions in Tab 2: pertinent by default (+ answered out-of-context, or all when toggle expanded)
const activeTechnicalQuestions = computed(() => {
  if (showOutOfContextQuestions.value) {
    return allCandidateTechnicalQuestions.value
  }
  return allCandidateTechnicalQuestions.value.filter(
    q => isQuestionPertinent(q.id) || Boolean(triageAnswers.value[q.id])
  )
})

const activeFamilyName = computed(() => {
  if (!technicalQuestionsData.value || !technicalQuestionsData.value.families) return 'Generale'
  const fam = technicalQuestionsData.value.families[detectedFamily.value]
  return fam ? fam.name : 'Generale'
})

// Pure data-driven exclusion guard (consumes backend authoritative pertinence with pre-calc exclude_keywords fallback)
const isCountermeasureExcludedForVuln = (cm) => {
  if (!cm || !selectedVuln.value || typeof selectedVuln.value === 'string') return false
  const info = cmPertinenceMap.value[cm.id]
  if (info && typeof info.is_pertinent === 'boolean') {
    return !info.is_pertinent
  }
  const titleText = (selectedVuln.value.name || selectedVuln.value.id || '').toLowerCase()
  const excludes = Array.isArray(cm.exclude_keywords) ? cm.exclude_keywords : []
  return excludes.some(kw => matchesKeyword(titleText, kw))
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

// Authoritative pertinent countermeasures from Backend response (IDEA-20 G7 — zero duplicated JS matching)
const matchedCountermeasures = computed(() => {
  if (!selectedVuln.value || typeof selectedVuln.value === 'string') return []
  if (currentRisk.value?.pertinence_evaluated) {
    return countermeasures.value.filter(cm => isCountermeasurePertinent(cm.id))
  }
  return countermeasures.value.filter(cm => !isCountermeasureExcludedForVuln(cm))
})

const matchedCountermeasureIds = computed(() => new Set(matchedCountermeasures.value.map(cm => cm.id)))

const nonPertinentCountermeasureCount = computed(() =>
  countermeasures.value.filter(cm => !matchedCountermeasureIds.value.has(cm.id)).length
)

// Derived auto-activations from Tab 2 Mitigante answers (IDEA-15 + IDEA-20 Opzione A: never auto-activate non-pertinent pair)
const autoCMsEvaluationFromTab2 = computed(() => {
  const activeMap = {}
  const excludedByQuestion = {}
  for (const [qId, opt] of Object.entries(triageAnswers.value)) {
    if (!opt || opt.posture !== 'Mitigante' || !Array.isArray(opt.linked_countermeasures)) {
      continue
    }
    const questionPertinent = isQuestionPertinent(qId)
    for (const cmId of opt.linked_countermeasures) {
      const cm = countermeasuresById.value[cmId]
      if (!cm) continue
      if (!questionPertinent || isCountermeasureExcludedForVuln(cm)) {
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

const getLinkedCountermeasureNames = (linkedIds) => {
  if (!Array.isArray(linkedIds) || linkedIds.length === 0) return ''
  return linkedIds
    .map(id => countermeasuresById.value[id]?.name || id)
    .join(', ')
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
    priorityMatrix.value = res.data.priority_matrix || null
    coherenceConfig.value = res.data.coherence_config || null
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
const sanitizeSingleLine = (val) => String(val || '').replace(/[\x00-\x1f\x7f\u0085\u200b-\u200f\u2028\u2029\u202a-\u202e\u2060\u2066-\u2069\ufeff]/g, ' ').replace(/\s+/g, ' ').trim()

const overrideReasonOk = computed(
  () => sanitizeSingleLine(priorityCtx.value.override_reason).length >= overrideReasonMin.value
)

const isAcnDowngradeSelected = computed(() => {
  if (!priorityCtx.value.acn_notification || !priorityCtx.value.override_level) return false
  const levels = priorityMatrix.value?.levels || []
  const floorId = priorityMatrix.value?.rules?.acn_floor_level || 'urgent'
  const floor = levels.find((l) => l.id === floorId)
  const chosen = levels.find((l) => l.id === priorityCtx.value.override_level)
  return Boolean(floor && chosen && chosen.rank > floor.rank)
})

const priorityContextPayload = computed(() => {
  const c = priorityCtx.value
  const ctx = {
    asset_type: c.asset_type,
    exploitable: c.exploitable,
    acn_notification: c.acn_notification,
    acn_derogation_approved: c.acn_notification ? c.acn_derogation_approved : false,
    chain_present: c.chain_present
  }
  if (c.exposure) ctx.exposure = c.exposure
  const canApplyOverride = c.override_level && overrideReasonOk.value && (!isAcnDowngradeSelected.value || c.acn_derogation_approved)
  if (canApplyOverride) {
    ctx.override = { level: c.override_level, reason: sanitizeSingleLine(c.override_reason) }
  }
  return ctx
})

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
  const vulnId =
    (typeof selectedVuln.value.sys_id === 'string' && selectedVuln.value.sys_id.trim()) ||
    (typeof selectedVuln.value.source_id_raw === 'string' && selectedVuln.value.source_id_raw.trim()) ||
    selectedVuln.value.id ||
    selectedVuln.value.name
  return {
    vulnerability_id: vulnId,
    cvss_vector: customVector.value,
    catalog_vector: selectedVuln.value.cvss_vector,
    triage_family: detectedFamily.value,
    active_countermeasures: effectiveActiveCMIds.value,
    technical_answers: minimalAnswers,
    priority_context: priorityContextPayload.value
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
      calcError.value = ''
      currentRisk.value = res.data
    }
  } catch (e) {
    if (reqId === latestCalcRequestId) {
      calcError.value = e?.response?.data?.error || 'Errore durante il calcolo della priority.'
    }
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

const priorityBadgeClasses = (priorityStr) => {
  const p = String(priorityStr || '').trim()
  if (p.startsWith('P1')) return 'bg-red-950/90 text-red-200 border-red-500/80 ring-1 ring-red-500/40'
  if (p.startsWith('P2')) return 'bg-orange-950/90 text-orange-200 border-orange-500/80 ring-1 ring-orange-500/40'
  if (p.startsWith('P3')) return 'bg-amber-950/80 text-amber-200 border-amber-500/70 ring-1 ring-amber-500/30'
  if (p.startsWith('P4')) return 'bg-yellow-950/80 text-yellow-200 border-yellow-500/70 ring-1 ring-yellow-500/30'
  if (p.startsWith('P5')) return 'bg-sky-950/80 text-sky-200 border-sky-500/70 ring-1 ring-sky-500/30'
  return 'bg-emerald-950/80 text-emerald-200 border-emerald-500/70 ring-1 ring-emerald-500/30'
}

const EXPOSURE_LABELS = {
  public: 'Pubblica', wide_internal: 'Ampia superficie interna',
  restricted_internal: 'Interna ristretta', not_exposed: 'Non esposta'
}
const AUTH_LABELS = { none: 'Nessuna', weak: 'Debole', strong: 'Forte' }
const IMPACT_LABELS = { critical: 'Critico', severe: 'Severo', moderate: 'Moderato', marginal: 'Marginale' }

const priorityDetailLines = (r) => {
  if (!r || !r.priority_factors) return []
  const f = r.priority_factors
  const explSuffix = f.exploitable === false ? ', Non exploitabile nel contesto attuale' : ''
  const lines = [
    `Priority Proposta: ${r.priority_proposed?.display} | Priority Finale 2LoD: ${r.priority_final?.display}`,
    `Fattori Req. 20 (rischio tecnico): Asset ${f.asset_type === 'corporate' ? 'Corporate' : 'Prodotto/Servizio Clienti'}, Esposizione ${EXPOSURE_LABELS[f.exposure] || f.exposure}${f.exposure_defaulted_from_av ? ' (derivata da AV)' : ''}, Autenticazione ${AUTH_LABELS[f.authentication] || f.authentication}, Impatto CIA ${IMPACT_LABELS[f.impact_class] || f.impact_class}${explSuffix}`,
    ...(r.priority_rationale || []).map((x) => `Motivazione regola: ${x}`)
  ]
  if (f.acn_notification) lines.push('Notifica ACN (L. 90/2024): sì' + (f.acn_floor_applied ? ' — floor Urgent applicato' : '') + (f.acn_derogation_applied ? ' — [DEROGA FLOOR NORMATIVO ACN L. 90/2024]' : ''))
  if (r.priority_override_applied) lines.push(`Override 2LoD — motivazione: ${sanitizeSingleLine(r.priority_override_reason)}`)
  const info = r.priority_informational || {}
  if (info.chain_present) lines.push('Nota informativa: attack chain presente (non incide sul calcolo tecnico)')
  return lines
}

const contextStatusSummary = (r) => {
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

const plainEffectBadgeClass = (item) => {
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

const plainEffectTextClass = (item) => {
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

const getPartitionedReferenceExamples = (mKey) => {
  const cvssVal = baseMetrics.value[mKey]
  const allExamples = groupedReferenceExamples.value[mKey]?.[cvssVal] || []
  const activeSubId = activeSubmetricByMetric.value[mKey]?.id
  if (!activeSubId) {
    return { total: allExamples.length, directExamples: [], otherBranchExamples: allExamples }
  }
  const directExamples = []
  const otherBranchExamples = []
  for (const ex of allExamples) {
    const alsoApplies = Array.isArray(ex.also_applies_to_submetric_ids)
      ? ex.also_applies_to_submetric_ids
      : []
    if (ex.fastweb_submetric_id === activeSubId || alsoApplies.includes(activeSubId)) {
      directExamples.push(ex)
    } else {
      otherBranchExamples.push(ex)
    }
  }
  return {
    total: allExamples.length,
    directExamples,
    otherBranchExamples
  }
}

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

// Cross-tab Coherence Warnings (IDEA-19 — non-blocking alerts + analyst justification)
const coherenceWarnings = computed(() =>
  Array.isArray(currentRisk.value?.coherence_warnings) ? currentRisk.value.coherence_warnings : []
)
const coherencePresets = computed(() => coherenceConfig.value?.justification_presets || [])
const coherenceReasonMin = computed(() => coherenceConfig.value?.reason_min_chars ?? 20)
const coherenceAntiElusionWarning = computed(
  () => coherenceConfig.value?.anti_elusion_warning || ''
)

const coherenceWarningKey = (warning) => {
  const cms = Array.isArray(warning?.countermeasure_ids)
    ? [...warning.countermeasure_ids].sort().join(',')
    : ''
  return `${warning?.id || ''}|${warning?.question_id || ''}|${warning?.option_label || ''}|${cms}`
}

const ensureJustificationEntry = (warning) => {
  const key = coherenceWarningKey(warning)
  if (!coherenceJustifications.value[key]) {
    coherenceJustifications.value[key] = {
      presetId: '',
      customText: '',
      openEditor: false
    }
  }
  return coherenceJustifications.value[key]
}

const getJustificationEntry = (warning) =>
  coherenceJustifications.value[coherenceWarningKey(warning)] || {
    presetId: '',
    customText: '',
    openEditor: false
  }

const getJustificationPreset = (presetId) =>
  coherencePresets.value.find((p) => p.id === presetId) || null

const getWarningStatus = (warning) => {
  const entry = getJustificationEntry(warning)
  if (!entry.presetId) return 'open'
  const preset = getJustificationPreset(entry.presetId)
  if (!preset) return 'open'
  if (warning?.reduces_risk_warning && preset.exclude_when_reduces_risk) return 'open'
  if (preset.requires_free_text) {
    return sanitizeSingleLine(entry.customText).length >= coherenceReasonMin.value ? 'justified' : 'open'
  }
  if (preset.is_action_item) return 'action_item'
  return 'justified'
}

const isWarningJustified = (warning) => getWarningStatus(warning) === 'justified'

const getJustificationText = (warning) => {
  const entry = getJustificationEntry(warning)
  const preset = getJustificationPreset(entry.presetId)
  if (!preset) return ''
  if (preset.requires_free_text) {
    return sanitizeSingleLine(entry.customText).slice(0, 1000)
  }
  return preset.verbale_text || preset.label || ''
}

const toggleJustificationEditor = (warning) => {
  const entry = ensureJustificationEntry(warning)
  entry.openEditor = !entry.openEditor
}

const setJustificationPreset = (warning, presetId) => {
  const entry = ensureJustificationEntry(warning)
  entry.presetId = presetId
}

const setJustificationCustomText = (warning, text) => {
  const entry = ensureJustificationEntry(warning)
  entry.customText = String(text || '').slice(0, 1000)
}

const clearJustification = (warning) => {
  const key = coherenceWarningKey(warning)
  if (coherenceJustifications.value[key]) {
    delete coherenceJustifications.value[key]
  }
}

// Prune orphan justifications when active warnings change (prevents silent piggybacking)
watch(coherenceWarnings, (list) => {
  const activeKeys = new Set((list || []).map((w) => coherenceWarningKey(w)))
  for (const key of Object.keys(coherenceJustifications.value)) {
    if (!activeKeys.has(key)) {
      delete coherenceJustifications.value[key]
    }
  }
})

const openCoherenceWarnings = computed(() =>
  coherenceWarnings.value.filter((w) => getWarningStatus(w) !== 'justified')
)

const actionItemCoherenceWarnings = computed(() =>
  coherenceWarnings.value.filter((w) => getWarningStatus(w) === 'action_item')
)

const justifiedCoherenceWarnings = computed(() =>
  coherenceWarnings.value.filter((w) => getWarningStatus(w) === 'justified')
)

const coherenceOpenCountForTab = (tabId) => {
  if (tabId === 4) return openCoherenceWarnings.value.length
  return openCoherenceWarnings.value.filter(
    (w) => Array.isArray(w.tabs) && w.tabs.includes(tabId)
  ).length
}

const getWarningsForMetric = (mKey) =>
  coherenceWarnings.value.filter(
    (w) => w.target_metric === mKey && Array.isArray(w.tabs) && w.tabs.includes(1)
  )

const getWarningsForQuestion = (qId) =>
  coherenceWarnings.value.filter(
    (w) => w.question_id === qId && Array.isArray(w.tabs) && w.tabs.includes(2)
  )

const getWarningsForCountermeasure = (cmId) =>
  coherenceWarnings.value.filter(
    (w) =>
      Array.isArray(w.countermeasure_ids) &&
      w.countermeasure_ids.includes(cmId) &&
      Array.isArray(w.tabs) &&
      w.tabs.includes(3)
  )

const coherenceTargetLabel = (warning) => {
  const t = warning.target_tab || 1
  if (t === 1 && warning.target_metric && metricMeta[warning.target_metric]) {
    return `Ricontrolla Tab 1 (${metricMeta[warning.target_metric].title})`
  }
  if (t === 2) return 'Ricontrolla Tab 2 (Domande Triage)'
  if (t === 3) return 'Ricontrolla Tab 3 (Contromisure)'
  return `Ricontrolla Tab ${t}`
}

const jumpToCoherenceTarget = (warning) => {
  const targetTab = warning.target_tab || 1
  activeTab.value = targetTab
  if (targetTab === 1 && warning.target_metric) {
    highlightedMetric.value = warning.target_metric
    if (highlightTimer) clearTimeout(highlightTimer)
    highlightTimer = setTimeout(() => {
      highlightedMetric.value = ''
      highlightTimer = null
    }, 3200)
    setTimeout(() => {
      const el = document.getElementById(`metric-card-${warning.target_metric}`)
      if (el) el.scrollIntoView({ behavior: 'smooth', block: 'center' })
    }, 60)
  }
}

const coherenceScopeLabel = (scope) => {
  if (scope === 'tab1_tab2') return 'Tab 1 ↔ Tab 2'
  if (scope === 'tab1_tab3') return 'Tab 1 ↔ Tab 3'
  if (scope === 'tab2_tab3') return 'Tab 2 ↔ Tab 3'
  if (scope === 'finding_contradiction') return 'Contraddizione col Finding'
  return 'Cross-Tab'
}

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
  coherenceJustifications.value = {}
  highlightedMetric.value = ''
  cmFilterType.value = 'ALL'
  showAllCountermeasures.value = false
  showOutOfContextQuestions.value = false
  showAuditDetail.value = false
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

watch(selectedVuln, () => {
  priorityCtx.value = defaultPriorityCtx()
  prevExposureBeforeAcn.value = ''
  calcError.value = ''
})

// ACN segnala solo tematiche su asset esposti: spuntando ACN l'esposizione diventa Pubblica (e si ripristina alla deselezione)
watch(() => priorityCtx.value.acn_notification, (isAcn) => {
  if (isAcn) {
    prevExposureBeforeAcn.value = priorityCtx.value.exposure
    priorityCtx.value.exposure = 'public'
  } else {
    priorityCtx.value.exposure = prevExposureBeforeAcn.value
    priorityCtx.value.acn_derogation_approved = false
  }
})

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

        <!-- Real-time Priority-First Summary Header -->
        <div v-if="currentRisk" class="flex flex-wrap items-center justify-end gap-2.5">
          <!-- Primary: Resulting Priority + Context Status -->
          <div class="flex items-center gap-3 bg-slate-800/90 border border-slate-700 px-3.5 py-2 rounded-xl shadow-md">
            <div class="flex flex-col items-start gap-1">
              <div class="flex items-center gap-1.5">
                <span class="text-[9px] uppercase font-bold tracking-wider text-slate-400">Priorità Risultante</span>
                <span
                  class="text-[9px] font-semibold px-1.5 py-0.5 rounded border"
                  :class="contextStatusSummary(currentRisk).badgeClass"
                >
                  {{ contextStatusSummary(currentRisk).label }}
                </span>
              </div>
              <div class="flex items-center gap-2">
                <span
                  class="text-xs sm:text-sm font-black px-2.5 py-0.5 rounded-lg border whitespace-nowrap"
                  :class="priorityBadgeClasses(currentRisk.action_priority)"
                >
                  {{ currentRisk.action_priority }}
                </span>
                <span v-if="currentRisk.risk_sla?.text" class="text-[10px] font-semibold text-slate-300 whitespace-nowrap">
                  SLA: {{ currentRisk.risk_sla.text }}
                </span>
              </div>
            </div>

            <!-- Alongside: Base CVSS (ServiceNow) -->
            <div class="text-right border-l border-slate-700 pl-3">
              <div class="text-[9px] uppercase font-bold tracking-wider text-slate-400">
                Base CVSS (ServiceNow)
              </div>
              <div class="text-sm font-bold font-mono text-slate-100 whitespace-nowrap">
                <template v-if="currentRisk.is_profile_modified">
                  <span class="text-slate-400 line-through font-normal mr-1">{{ currentRisk.catalog_score }}</span>
                  <span>{{ currentRisk.original_score }}</span>
                </template>
                <template v-else>
                  {{ currentRisk.original_score }}
                </template>
                <span class="text-[10px] font-sans font-semibold text-slate-400 ml-1">
                  ({{ currentRisk.original_severity_rating }})
                </span>
              </div>
            </div>
          </div>

          <!-- Secondary Discreet Audit Pill -->
          <div
            title="Indice interno di reattività al contesto — non copiare sul Base Score di ServiceNow"
            class="flex items-center gap-2 bg-slate-900/70 border border-slate-700/70 px-2.5 py-1.5 rounded-lg text-slate-400 cursor-help"
          >
            <div class="text-right">
              <div class="text-[8px] uppercase font-semibold tracking-wider text-slate-500">Indice Contestuale (Audit)</div>
              <div class="text-xs font-mono font-semibold text-slate-300 flex items-center justify-end gap-1.5">
                <span>{{ currentRisk.real_risk_score }}</span>
                <span class="text-[10px]" :class="deltaColorClass(currentRisk.total_delta)">
                  (Δ {{ formatSignedDelta(currentRisk.total_delta) }})
                </span>
              </div>
            </div>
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
            <span
              v-if="coherenceOpenCountForTab(t.id) > 0"
              :title="`${coherenceOpenCountForTab(t.id)} incoerenza/e cross-tab da verificare`"
              class="px-1.5 py-0.5 rounded-full bg-rose-600 text-white text-[10px] font-mono font-bold leading-none"
            >
              ⚠ {{ coherenceOpenCountForTab(t.id) }}
            </span>
          </button>
        </div>

        <div v-if="selectedVuln && currentRisk" class="flex items-center gap-2 shrink-0">
          <button
            type="button"
            @click="copyAvitNotes"
            class="px-3.5 py-1.5 bg-emerald-700 hover:bg-emerald-600 border border-emerald-500/70 rounded-lg text-xs font-bold text-white flex items-center gap-1.5 transition-all cursor-pointer shadow whitespace-nowrap"
          >
            <span>📝</span>
            <span>{{ copyAvitFeedback ? 'Note AVIT Copiate!' : 'Copia Note AVIT' }}</span>
          </button>
        </div>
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
                :id="`metric-card-${mKey}`"
                class="p-4 bg-slate-900/80 border rounded-xl flex flex-col justify-between transition-all"
                :class="[
                  highlightedMetric === mKey
                    ? 'border-rose-500 ring-2 ring-rose-500/80 shadow-lg shadow-rose-900/30'
                    : getWarningsForMetric(mKey).some(w => !isWarningJustified(w))
                      ? 'border-rose-600/70'
                      : 'border-slate-700/80'
                ]"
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

                  <!-- Domain Note Box for Active Fastweb Submetric (data-driven severity) -->
                  <div
                    v-if="getWarningsForMetric(mKey).length > 0"
                    class="mt-2.5"
                  >
                    <CoherenceWarningBox
                      :warnings="getWarningsForMetric(mKey)"
                      :presets="coherencePresets"
                      :reason-min-chars="coherenceReasonMin"
                      :anti-elusion-warning="coherenceAntiElusionWarning"
                      :get-entry="getJustificationEntry"
                      :get-status="getWarningStatus"
                      :get-justification-text="getJustificationText"
                      :sanitize-text="sanitizeSingleLine"
                      :target-label="coherenceTargetLabel"
                      :scope-label="coherenceScopeLabel"
                      :current-tab="1"
                      compact
                      @jump="jumpToCoherenceTarget"
                      @toggle-editor="toggleJustificationEditor"
                      @select-preset="setJustificationPreset"
                      @update-custom-text="setJustificationCustomText"
                      @clear-justification="clearJustification"
                    />
                  </div>

                  <div
                    v-if="activeSubmetricByMetric[mKey]?.domain_note"
                    class="mt-2.5 p-2.5 rounded-lg border flex items-start gap-2"
                    :class="activeSubmetricByMetric[mKey].domain_note_severity === 'info'
                      ? 'bg-sky-950/40 border-sky-700/60'
                      : 'bg-amber-950/35 border-amber-800/50'"
                  >
                    <svg
                      v-if="activeSubmetricByMetric[mKey].domain_note_severity === 'info'"
                      class="w-3.5 h-3.5 text-sky-400 shrink-0 mt-0.5 pi-info-circle"
                      viewBox="0 0 20 20"
                      fill="currentColor"
                      aria-hidden="true"
                    >
                      <path
                        fill-rule="evenodd"
                        d="M18 10a8 8 0 11-16 0 8 8 0 0116 0zm-7-4a1 1 0 11-2 0 1 1 0 012 0zM9 9a.75.75 0 000 1.5h.253a.25.25 0 01.244.304l-.459 2.066A1.75 1.75 0 0010.747 15H11a.75.75 0 000-1.5h-.253a.25.25 0 01-.244-.304l.459-2.066A1.75 1.75 0 009.253 9H9z"
                        clip-rule="evenodd"
                      />
                    </svg>
                    <svg
                      v-else
                      class="w-3.5 h-3.5 text-amber-400 shrink-0 mt-0.5 pi-exclamation-triangle"
                      viewBox="0 0 20 20"
                      fill="currentColor"
                      aria-hidden="true"
                    >
                      <path
                        fill-rule="evenodd"
                        d="M8.485 2.495c.673-1.167 2.357-1.167 3.03 0l6.28 10.875c.673 1.167-.17 2.625-1.516 2.625H3.72c-1.347 0-2.189-1.458-1.515-2.625L8.485 2.495zM10 5a.75.75 0 01.75.75v3.5a.75.75 0 01-1.5 0v-3.5A.75.75 0 0110 5zm0 9a1 1 0 100-2 1 1 0 000 2z"
                        clip-rule="evenodd"
                      />
                    </svg>
                    <p
                      class="text-[10px] leading-relaxed"
                      :class="activeSubmetricByMetric[mKey].domain_note_severity === 'info'
                        ? 'text-sky-200/95'
                        : 'text-amber-200/90'"
                    >
                      {{ activeSubmetricByMetric[mKey].domain_note }}
                    </p>
                  </div>

                  <!-- Expandable Read-Only Reference Examples Drawer (1:1 partitioned by active Fastweb label) -->
                  <div
                    v-if="getPartitionedReferenceExamples(mKey).total > 0"
                    class="mt-2.5 pt-2 border-t border-slate-800/80"
                  >
                    <button
                      type="button"
                      @click="toggleReferenceExamples(mKey)"
                      :aria-expanded="Boolean(expandedReferenceExamples[mKey])"
                      class="w-full flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg bg-slate-950/60 hover:bg-slate-950 border border-slate-800 text-[11px] font-semibold text-slate-400 hover:text-slate-200 transition-all cursor-pointer"
                    >
                      <span class="flex items-center gap-2 min-w-0">
                        <span class="truncate">Esempi operativi di riferimento</span>
                        <span
                          v-if="getPartitionedReferenceExamples(mKey).directExamples.length > 0"
                          class="text-[9px] font-mono px-1.5 py-0.5 rounded bg-blue-950/90 text-blue-300 border border-blue-800/80 shrink-0"
                        >
                          {{ getPartitionedReferenceExamples(mKey).directExamples.length }} specifici / {{ getPartitionedReferenceExamples(mKey).total }}
                        </span>
                        <span
                          v-else
                          class="text-[9px] font-mono px-1.5 py-0.5 rounded bg-slate-900 text-slate-400 border border-slate-700 shrink-0"
                        >
                          0 specifici / {{ getPartitionedReferenceExamples(mKey).total }}
                        </span>
                      </span>
                      <span class="font-mono text-[10px] shrink-0">{{ expandedReferenceExamples[mKey] ? '−' : '+' }}</span>
                    </button>

                    <div
                      v-if="expandedReferenceExamples[mKey]"
                      class="mt-2 p-2.5 rounded-lg bg-slate-950/50 border border-dashed border-slate-700/80 space-y-2.5"
                    >
                      <div class="text-[10px] text-slate-400 italic">
                        Solo consultazione: aiuta a verificare la coerenza tra la label Fastweb/ServiceNow e il contesto reale.
                      </div>

                      <!-- Direct examples for selected Fastweb label -->
                      <div class="space-y-1.5">
                        <div class="flex items-center justify-between gap-2">
                          <span class="text-[10px] font-bold uppercase tracking-wider text-blue-300">
                            Esempi per «{{ activeSubmetricByMetric[mKey]?.label }}»
                          </span>
                          <span class="text-[9px] font-mono text-blue-400">
                            {{ getPartitionedReferenceExamples(mKey).directExamples.length }}
                          </span>
                        </div>
                        <ul v-if="getPartitionedReferenceExamples(mKey).directExamples.length > 0" class="space-y-1.5">
                          <li
                            v-for="ex in getPartitionedReferenceExamples(mKey).directExamples"
                            :key="ex.id"
                            class="p-2 rounded bg-blue-950/25 border border-blue-800/50"
                          >
                            <div class="text-[11px] font-semibold text-slate-200">{{ ex.label }}</div>
                            <div class="text-[10px] text-slate-400 mt-0.5 leading-snug">{{ ex.description }}</div>
                          </li>
                        </ul>
                        <div
                          v-else
                          class="p-2 rounded bg-slate-900/50 border border-slate-800/70 text-[10px] text-slate-400 italic"
                        >
                          Nessun esempio operativo specifico per questa label
                        </div>
                      </div>

                      <!-- Other examples in the same CVSS branch -->
                      <div v-if="getPartitionedReferenceExamples(mKey).otherBranchExamples.length > 0" class="space-y-1.5 pt-2 border-t border-slate-800/70">
                        <div class="flex items-center justify-between gap-2">
                          <span class="text-[10px] font-semibold text-slate-400">
                            Altri esempi della stessa fascia CVSS
                          </span>
                          <span class="text-[9px] font-mono text-slate-500">
                            {{ getPartitionedReferenceExamples(mKey).otherBranchExamples.length }}
                          </span>
                        </div>
                        <ul class="space-y-1.5">
                          <li
                            v-for="ex in getPartitionedReferenceExamples(mKey).otherBranchExamples"
                            :key="ex.id"
                            class="p-2 rounded bg-slate-900/40 border border-slate-800/60"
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
                  v-if="outOfContextTechnicalQuestions.length > 0"
                  @click="showOutOfContextQuestions = !showOutOfContextQuestions"
                  type="button"
                  class="px-3 py-1 rounded-full text-xs font-semibold border transition-all cursor-pointer"
                  :class="showOutOfContextQuestions ? 'bg-indigo-600 text-white border-indigo-500' : 'bg-slate-900 hover:bg-slate-800 text-slate-300 border-slate-700'"
                >
                  {{ showOutOfContextQuestions ? `Nascondi domande fuori contesto (${outOfContextTechnicalQuestions.length})` : `Mostra anche domande fuori contesto (${outOfContextTechnicalQuestions.length})` }}
                </button>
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
                class="p-4 rounded-xl space-y-3 border"
                :class="isQuestionPertinent(q.id) ? 'bg-slate-900/80 border-slate-800' : 'bg-slate-900/45 border-slate-700/70 border-dashed'"
              >
                <!-- Title & Question to Ask -->
                <div class="border-b border-slate-800 pb-2.5">
                  <div class="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400 mb-1">
                    <div class="flex flex-wrap items-center gap-2">
                      <span class="font-mono font-bold text-blue-400">Punto di Confronto #{{ qIdx + 1 }}</span>
                      <span
                        v-if="!isQuestionPertinent(q.id)"
                        :title="getQuestionPertinence(q.id)?.reason || ''"
                        class="text-[10px] font-semibold px-2 py-0.5 rounded-full bg-slate-800 text-slate-300 border border-slate-600"
                      >
                        Fuori contesto · 0.0 impatto
                      </span>
                      <span
                        v-if="isQuestionPertinent(q.id) && questionGuidanceMap[q.id]?.verifies?.length"
                        :title="formatGuidanceTooltip(questionGuidanceMap[q.id].verifies)"
                        class="text-[10px] font-semibold px-2 py-0.5 rounded-full bg-sky-950 text-sky-300 border border-sky-800"
                      >
                        {{ verifyHintLabel }} · {{ formatGuidanceSources(questionGuidanceMap[q.id].verifies) }}
                      </span>
                      <span
                        v-if="isQuestionPertinent(q.id) && questionGuidanceMap[q.id]?.warnings?.length"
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
                    v-if="!isQuestionPertinent(q.id) && getQuestionPertinence(q.id)?.reason"
                    class="mb-2 px-2.5 py-1.5 rounded-lg bg-slate-800/70 border border-slate-700 text-[11px] text-slate-300 leading-snug"
                  >
                    <strong class="text-slate-200">Fuori contesto (0.0 impatto):</strong> {{ getQuestionPertinence(q.id).reason }} Puoi comunque annotare il riscontro per il Verbale senza incidere sullo score né generare alert di incoerenza.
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
                          v-if="opt.linked_countermeasures?.length || opt.plain_effect"
                          class="flex flex-col gap-1.5 mt-2"
                        >
                          <span
                            v-if="opt.plain_effect"
                            class="text-[10px] font-medium px-2 py-1 rounded-md border leading-snug"
                            :class="plainEffectBadgeClass(opt)"
                          >
                            {{ opt.plain_effect }}
                          </span>
                          <span
                            v-if="opt.linked_countermeasures?.length"
                            class="self-start text-[9px] font-semibold px-1.5 py-0.5 rounded bg-emerald-950/80 text-emerald-300 border border-emerald-800/80"
                          >
                            Attiva: {{ getLinkedCountermeasureNames(opt.linked_countermeasures) }}
                          </span>
                        </div>
                      </div>
                    </button>
                  </div>
                  <div
                    v-if="excludedAutoCMsFromTab2[q.id]?.length"
                    class="mt-2 px-2.5 py-1.5 rounded-lg bg-slate-800/80 border border-slate-700 text-[11px] text-slate-300"
                  >
                    Nota: <strong class="text-slate-200">{{ getLinkedCountermeasureNames(excludedAutoCMsFromTab2[q.id]) }}</strong> non auto-attivata in Tab 3 perché fuori contesto / non mitigante per questa security issue (0.0 impatto). Se presente sull'asset puoi comunque tracciarla manualmente in 3. Contromisure Pertinenti.
                  </div>
                  <div
                    v-if="getWarningsForQuestion(q.id).length > 0"
                    class="mt-3"
                  >
                    <CoherenceWarningBox
                      :warnings="getWarningsForQuestion(q.id)"
                      :presets="coherencePresets"
                      :reason-min-chars="coherenceReasonMin"
                      :anti-elusion-warning="coherenceAntiElusionWarning"
                      :get-entry="getJustificationEntry"
                      :get-status="getWarningStatus"
                      :get-justification-text="getJustificationText"
                      :sanitize-text="sanitizeSingleLine"
                      :target-label="coherenceTargetLabel"
                      :scope-label="coherenceScopeLabel"
                      :current-tab="2"
                      @jump="jumpToCoherenceTarget"
                      @toggle-editor="toggleJustificationEditor"
                      @select-preset="setJustificationPreset"
                      @update-custom-text="setJustificationCustomText"
                      @clear-justification="clearJustification"
                    />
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
                  {{ showAllCountermeasures ? `Catalogo completo (${countermeasures.length})` : `Mostra anche non pertinenti (${nonPertinentCountermeasureCount})` }}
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
                  !matchedCountermeasureIds.has(cm.id)
                    ? (isCMActive(cm.id) ? 'bg-slate-900/80 border-slate-500/80 border-dashed shadow-sm' : 'bg-slate-900/40 border-slate-800 border-dashed')
                    : isCMActive(cm.id)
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
                      v-else-if="!matchedCountermeasureIds.has(cm.id)"
                      :title="getCountermeasurePertinence(cm.id)?.reason || ''"
                      class="text-[9px] font-semibold px-2 py-0.5 rounded-full bg-slate-800 text-slate-300 border border-slate-600"
                    >
                      {{ isCMActive(cm.id) ? "Presente sull'asset · Non mitigante (0.0)" : "Fuori contesto · 0.0 impatto" }}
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
                    v-if="!matchedCountermeasureIds.has(cm.id)"
                    class="mt-1.5 px-2 py-1 rounded bg-slate-800/70 border border-slate-700 text-[10px] text-slate-300 leading-snug"
                  >
                    <strong class="text-slate-200">Controllo fuori profilo:</strong> {{ getCountermeasurePertinence(cm.id)?.reason || "Presente sull'asset ma non mitigante per questa security issue (0.0 impatto)." }}
                  </p>

                  <p class="text-xs text-slate-400 mt-1 leading-relaxed">{{ cm.description }}</p>

                  <div v-if="cm.plain_effect" class="mt-2">
                    <span
                      class="inline-block text-[10px] font-medium px-2 py-1 rounded-md border leading-snug"
                      :class="plainEffectBadgeClass(cm)"
                    >
                      {{ cm.plain_effect }}
                    </span>
                  </div>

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

                  <div
                    v-if="getWarningsForCountermeasure(cm.id).length > 0"
                    class="mt-2.5"
                  >
                    <CoherenceWarningBox
                      :warnings="getWarningsForCountermeasure(cm.id)"
                      :presets="coherencePresets"
                      :reason-min-chars="coherenceReasonMin"
                      :anti-elusion-warning="coherenceAntiElusionWarning"
                      :get-entry="getJustificationEntry"
                      :get-status="getWarningStatus"
                      :get-justification-text="getJustificationText"
                      :sanitize-text="sanitizeSingleLine"
                      :target-label="coherenceTargetLabel"
                      :scope-label="coherenceScopeLabel"
                      :current-tab="3"
                      :context-cm-id="cm.id"
                      compact
                      @jump="jumpToCoherenceTarget"
                      @toggle-editor="toggleJustificationEditor"
                      @select-preset="setJustificationPreset"
                      @update-custom-text="setJustificationCustomText"
                      @clear-justification="clearJustification"
                      @deactivate-cm="(cmId) => toggleCountermeasure(cmId)"
                    />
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

        <!-- Sintesi Priority-First, Note AVIT & Pannello Audit Collassabile -->
        <div v-show="activeTab === 4" class="space-y-6">
          <div v-if="!currentRisk" class="text-center py-20 text-slate-400">
            Seleziona una vulnerabilità in 1. Profilazione & CVSS per visualizzare la priorità e le note di triage.
          </div>

          <div v-else class="space-y-6">

            <!-- Hero Priority-First Banner -->
            <div class="bg-gradient-to-br from-slate-900 via-slate-850 to-slate-900 border border-slate-700 rounded-3xl p-6 shadow-xl space-y-5">
              <div class="flex flex-col lg:flex-row lg:items-start justify-between gap-5">
                <div class="space-y-2.5 flex-1">
                  <div class="flex flex-wrap items-center gap-2">
                    <span class="text-[10px] font-bold uppercase tracking-wider text-slate-400">Vulnerabilità Valutata</span>
                    <span
                      class="text-[10px] font-semibold px-2 py-0.5 rounded-full border"
                      :class="contextStatusSummary(currentRisk).badgeClass"
                    >
                      {{ contextStatusSummary(currentRisk).label }}
                    </span>
                  </div>
                  <h2 class="text-xl font-bold text-white leading-tight">{{ selectedVuln?.name }}</h2>

                  <div class="pt-1 flex flex-wrap items-center gap-3">
                    <div
                      class="px-4 py-2 rounded-xl border text-base sm:text-lg font-black tracking-tight shadow-sm"
                      :class="priorityBadgeClasses(currentRisk.action_priority)"
                    >
                      {{ currentRisk.action_priority }}
                    </div>

                    <div class="px-3.5 py-2 bg-slate-950/80 rounded-xl border border-slate-800">
                      <div class="text-[9px] font-bold text-slate-400 uppercase tracking-wider">
                        Base CVSS Fastweb (riferimento ServiceNow)
                      </div>
                      <div class="text-sm font-bold font-mono text-slate-100 mt-0.5 flex flex-wrap items-center gap-2">
                        <span>{{ currentRisk.original_score }} ({{ currentRisk.original_severity_rating }})</span>
                        <span
                          v-if="currentRisk.is_profile_modified"
                          class="text-[10px] font-sans font-semibold px-2 py-0.5 rounded bg-amber-950/60 text-amber-200 border border-amber-800/60"
                        >
                          Ricalibrato da catalogo {{ currentRisk.catalog_score }} ({{ currentRisk.catalog_severity_rating }})
                        </span>
                        <span
                          v-else
                          class="text-[10px] font-sans font-semibold px-2 py-0.5 rounded bg-emerald-950/60 text-emerald-300 border border-emerald-800/60"
                        >
                          Confermato invariato
                        </span>
                      </div>
                    </div>
                  </div>
                </div>

                <!-- Primary Action: Copy AVIT Notes -->
                <div class="flex flex-col sm:flex-row lg:flex-col items-stretch sm:items-center lg:items-end gap-2 shrink-0">
                  <button
                    type="button"
                    @click="copyAvitNotes"
                    class="px-5 py-2.5 bg-emerald-600 hover:bg-emerald-500 text-white rounded-xl text-xs font-bold flex items-center justify-center gap-2 transition-all cursor-pointer shadow-lg shadow-emerald-900/30 whitespace-nowrap"
                  >
                    <span>📝</span>
                    <span>{{ copyAvitFeedback ? 'Note AVIT Copiate!' : 'Copia Note AVIT' }}</span>
                  </button>
                  <span class="text-[10px] text-slate-400 text-center lg:text-right">
                    Pronte per il campo Note di ServiceNow (AVIT)
                  </span>
                </div>
              </div>

              <!-- Cross-Tab Coherence Summary Banner (Tab 4 pre-copy review) -->
              <div
                v-if="coherenceWarnings.length > 0"
                class="p-4 rounded-2xl border space-y-3"
                :class="openCoherenceWarnings.length > 0
                  ? 'bg-rose-950/25 border-rose-700/70'
                  : 'bg-sky-950/25 border-sky-700/60'"
              >
                <div class="flex flex-wrap items-center justify-between gap-2">
                  <div class="text-xs font-bold flex items-center gap-2" :class="openCoherenceWarnings.length > 0 ? 'text-rose-200' : 'text-sky-200'">
                    <span>{{ openCoherenceWarnings.length > 0 ? '⚠️' : '✓' }}</span>
                    <span>
                      Verifica Coerenza Cross-Tab:
                      {{ openCoherenceWarnings.length > 0
                        ? `${openCoherenceWarnings.length} incoerenza/e aperta/e prima di copiare il Verbale`
                        : `${justifiedCoherenceWarnings.length} incoerenza/e giustificata/e e tracciata/e nel Verbale` }}
                    </span>
                  </div>
                  <span class="text-[10px] font-mono text-slate-400">
                    Aperte: {{ openCoherenceWarnings.length - actionItemCoherenceWarnings.length }} · Action Item: {{ actionItemCoherenceWarnings.length }} · Giustificate: {{ justifiedCoherenceWarnings.length }}
                  </span>
                </div>
                <CoherenceWarningBox
                  :warnings="coherenceWarnings"
                  :presets="coherencePresets"
                  :reason-min-chars="coherenceReasonMin"
                  :anti-elusion-warning="coherenceAntiElusionWarning"
                  :get-entry="getJustificationEntry"
                  :get-status="getWarningStatus"
                  :get-justification-text="getJustificationText"
                  :sanitize-text="sanitizeSingleLine"
                  :target-label="coherenceTargetLabel"
                  :scope-label="coherenceScopeLabel"
                  :current-tab="4"
                  @jump="jumpToCoherenceTarget"
                  @toggle-editor="toggleJustificationEditor"
                  @select-preset="setJustificationPreset"
                  @update-custom-text="setJustificationCustomText"
                  @clear-justification="clearJustification"
                  @deactivate-cm="(cmId) => toggleCountermeasure(cmId)"
                />
              </div>

              <!-- Priority Req. 20: contesto, SLA e Override 2LoD -->
              <div class="p-4 bg-slate-950/80 border border-slate-800 rounded-2xl space-y-3">
                <div class="flex flex-wrap items-center justify-between gap-2">
                  <div class="text-xs font-bold text-slate-200">Priority & Risk SLA (Req. 20 — rischio tecnico)</div>
                  <div class="text-[11px] text-slate-300">
                    Proposta: <b>{{ currentRisk.priority_proposed?.display }}</b>
                    · SLA: <b>{{ currentRisk.risk_sla?.text }}</b>
                  </div>
                </div>
                <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-[11px]">
                  <label class="flex flex-col gap-1 text-slate-400">Tipo asset
                    <select v-model="priorityCtx.asset_type" class="bg-slate-900 border border-slate-700 rounded px-2 py-1 text-slate-100">
                      <option v-for="a in priorityMatrix?.rules?.asset_types || []" :key="a.id" :value="a.id">{{ a.label }}</option>
                    </select>
                    <span v-if="priorityMatrix?.rules?.asset_type_hint" class="text-[10px] text-slate-500 leading-tight">{{ priorityMatrix.rules.asset_type_hint }}</span>
                  </label>
                  <label class="flex flex-col gap-1 text-slate-400">Esposizione
                    <select v-model="priorityCtx.exposure" :disabled="priorityCtx.acn_notification" class="bg-slate-900 border border-slate-700 rounded px-2 py-1 text-slate-100 disabled:opacity-60">
                      <option value="">Automatica (da AV)</option>
                      <option v-for="e in priorityMatrix?.rules?.exposures || []" :key="e.id" :value="e.id">{{ e.label }}</option>
                    </select>
                  </label>
                  <label class="flex flex-col gap-1 text-slate-300 mt-4">
                    <span class="flex items-center gap-2"><input type="checkbox" v-model="priorityCtx.exploitable" /> Sfruttabile nel contesto attuale</span>
                    <span v-if="!priorityCtx.exploitable" class="text-[10px] text-amber-300">Non exploitabile → P6 - Low (salvo notifica ACN)</span>
                  </label>
                  <label class="flex items-center gap-2 text-slate-300 mt-4">
                    <input type="checkbox" v-model="priorityCtx.acn_notification" /> Notifica ACN (L. 90/2024)
                    <span v-if="priorityCtx.acn_notification" class="text-amber-300">ACN segnala solo tematiche su asset esposti</span>
                  </label>
                  <label class="flex items-center gap-2 text-slate-400">
                    <input type="checkbox" v-model="priorityCtx.chain_present" /> Chain presente (solo nota, non incide)
                  </label>
                </div>
                <ul class="text-[11px] text-slate-400 list-disc pl-4 space-y-0.5">
                  <li v-for="(line, i) in currentRisk.priority_rationale || []" :key="i">{{ line }}</li>
                </ul>
                <div v-if="calcError" class="p-2.5 bg-red-950/80 border border-red-700/80 rounded-lg text-[11px] text-red-200">
                  {{ calcError }}
                </div>
                <div class="grid grid-cols-1 sm:grid-cols-3 gap-3 text-[11px] border-t border-slate-800 pt-3">
                  <label class="flex flex-col gap-1 text-slate-400">Override 2LoD (Priority finale)
                    <select v-model="priorityCtx.override_level" class="bg-slate-900 border border-slate-700 rounded px-2 py-1 text-slate-100">
                      <option value="">Conferma proposta</option>
                      <option v-for="l in priorityMatrix?.levels || []" :key="l.id" :value="l.id">{{ l.code }} - {{ l.label }} ({{ l.sla_text }})</option>
                    </select>
                  </label>
                  <label class="flex flex-col gap-1 text-slate-400 sm:col-span-2">
                    <span class="flex items-center justify-between">
                      <span>Motivazione (obbligatoria, min. {{ overrideReasonMin }} caratteri, tracciata nel Verbale)</span>
                      <span :class="overrideReasonOk ? 'text-emerald-400' : 'text-slate-500'">{{ sanitizeSingleLine(priorityCtx.override_reason).length }} / {{ overrideReasonMin }}</span>
                    </span>
                    <textarea v-model="priorityCtx.override_reason" rows="2" maxlength="1000" class="bg-slate-900 border border-slate-700 rounded px-2 py-1 text-slate-100"></textarea>
                    <span v-if="priorityCtx.override_level && !overrideReasonOk" class="text-amber-300">L'override non è applicato finché la motivazione non è sufficiente.</span>
                  </label>
                </div>
                <div v-if="isAcnDowngradeSelected" class="p-3 bg-red-950/70 border border-red-700/80 rounded-xl text-[11px] text-red-200 space-y-1.5">
                  <div class="font-bold">ATTENZIONE — Floor normativo ACN (L. 90/2024): SLA massimo 15 giorni (P2 - Urgent).</div>
                  <label class="flex items-center gap-2 text-red-100 cursor-pointer">
                    <input type="checkbox" v-model="priorityCtx.acn_derogation_approved" />
                    <span>Deroga formale ACN approvata (verrà tracciata come [DEROGA FLOOR NORMATIVO ACN L. 90/2024] nel Verbale)</span>
                  </label>
                </div>
              </div>

              <!-- Action Guidance Banner -->
              <div class="p-3.5 bg-blue-950/40 border border-blue-800/60 rounded-xl">
                <div class="text-[10px] font-bold uppercase tracking-wider text-blue-400 mb-0.5">Guida Operativa Ingegneria:</div>
                <p class="text-xs text-slate-100 leading-relaxed">{{ currentRisk.action_guidance }}</p>
              </div>

              <!-- Preview Box: Plain-text AVIT Justification Notes -->
              <div class="p-4 bg-slate-950/90 border border-slate-800 rounded-2xl space-y-2">
                <div class="flex flex-wrap items-center justify-between gap-2">
                  <div class="text-xs font-bold text-slate-200 flex items-center gap-2">
                    <span>📄</span>
                    <span>Note Giustificative per AVIT (ServiceNow)</span>
                  </div>
                  <span class="text-[10px] text-slate-500">
                    Testo semplice pronto all'incolla — senza punteggi di audit né vettori interni
                  </span>
                </div>
                <pre class="text-[11px] leading-relaxed text-slate-300 font-sans whitespace-pre-wrap break-words max-h-[260px] overflow-y-auto pr-1">{{ avitNotesText }}</pre>
              </div>
            </div>

            <!-- Central Justification Cards (Plain Language) -->
            <div class="grid grid-cols-1 lg:grid-cols-2 gap-5">

              <!-- Left: 1. Profilazione & CVSS + 3. Contromisure Pertinenti -->
              <div class="bg-slate-800/60 border border-slate-700 rounded-2xl p-5 shadow-sm space-y-4">
                <!-- All 8 Official CVSS Fastweb Labels -->
                <div class="space-y-2">
                  <h3 class="text-sm font-bold text-white flex items-center gap-2">
                    <span>🧭</span> Profilazione CVSS Fastweb (1. Profilazione & CVSS)
                  </h3>
                  <div class="grid grid-cols-1 sm:grid-cols-2 gap-1.5">
                    <div
                      v-for="m in tab1ProfileSummary"
                      :key="`summary-${m.code}`"
                      class="px-2.5 py-1.5 rounded-lg border text-[10px] flex items-center justify-between gap-2"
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

                <!-- Applied Countermeasures (Plain Effect) -->
                <div class="pt-2 border-t border-slate-700/70 space-y-2">
                  <h3 class="text-sm font-bold text-white flex items-center gap-2">
                    <span>🛡️</span> Contromisure di 3. Contromisure Pertinenti
                  </h3>
                  <div v-if="currentRisk.applied_mitigations.length > 0" class="space-y-2 max-h-[260px] overflow-y-auto pr-1">
                    <div
                      v-for="m in currentRisk.applied_mitigations"
                      :key="m.countermeasure"
                      class="p-3 bg-slate-900 rounded-lg border border-slate-800 space-y-1.5"
                    >
                      <div class="flex flex-wrap items-center gap-1.5 text-xs">
                        <span class="font-bold text-slate-100">{{ m.name || m.countermeasure }}</span>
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
                      <div class="text-[11px] font-semibold leading-snug" :class="plainEffectTextClass(m)">
                        {{ m.plain_effect }}
                      </div>
                      <p class="text-[11px] text-slate-400 leading-snug">{{ m.justification }}</p>
                    </div>
                  </div>
                  <div v-else class="text-xs text-slate-500 italic p-3 bg-slate-950/40 rounded-lg border border-slate-800">
                    Nessuna contromisura tecnica attiva in 3. Contromisure Pertinenti.
                  </div>

                  <!-- Non-Pertinent Countermeasures Tracked on Asset (0.0 impact — IDEA-20 G7) -->
                  <div
                    v-if="currentRisk.non_pertinent_countermeasures?.length > 0"
                    class="pt-2.5 border-t border-slate-700/60 space-y-2"
                  >
                    <div class="text-xs font-bold text-slate-300 flex items-center gap-1.5">
                      <span>📌</span>
                      <span>Presenti sull'asset — Non mitiganti per questa issue (0.0 impatto)</span>
                    </div>
                    <div class="space-y-1.5 max-h-[180px] overflow-y-auto pr-1">
                      <div
                        v-for="npm in currentRisk.non_pertinent_countermeasures"
                        :key="`np-cm-${npm.countermeasure}`"
                        class="p-2.5 bg-slate-900/50 rounded-lg border border-slate-700/70 border-dashed space-y-1"
                      >
                        <div class="flex flex-wrap items-center gap-1.5 text-xs">
                          <span class="font-bold text-slate-200">{{ npm.name || npm.countermeasure }}</span>
                          <span class="text-[9px] font-semibold px-1.5 py-0.5 rounded-full bg-slate-800 text-slate-300 border border-slate-600">
                            Fuori contesto · 0.0 impatto
                          </span>
                        </div>
                        <p class="text-[11px] text-slate-400 leading-snug">{{ npm.pertinence_reason }}</p>
                      </div>
                    </div>
                  </div>
                </div>
              </div>

              <!-- Right: Triage Questions Verified in Meeting (Plain Effect) -->
              <div class="bg-slate-800/60 border border-slate-700 rounded-2xl p-5 shadow-sm space-y-3">
                <h3 class="text-sm font-bold text-white flex items-center gap-2">
                  <span>💬</span> Riscontri di 2. Domande Triage Ingegneria
                </h3>

                <div v-if="currentRisk.applied_triage_factors?.length > 0" class="space-y-2 max-h-[380px] overflow-y-auto pr-1">
                  <div
                    v-for="factor in currentRisk.applied_triage_factors"
                    :key="factor.question_id"
                    class="p-3 bg-slate-900 rounded-lg border border-slate-800 space-y-1.5"
                  >
                    <div class="flex flex-wrap items-start justify-between gap-2 text-xs">
                      <div>
                        <div class="text-[10px] text-slate-400 font-semibold">{{ factor.question_title }}</div>
                        <span class="font-bold text-slate-100">{{ factor.answer_label }}</span>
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
                    <div class="text-[11px] font-semibold leading-snug" :class="plainEffectTextClass(factor)">
                      {{ factor.plain_effect }}
                    </div>
                    <p class="text-[11px] text-slate-400 leading-snug">{{ factor.justification }}</p>
                  </div>
                </div>

                <div v-else class="text-xs text-slate-500 italic p-6 text-center bg-slate-950/40 rounded-xl border border-slate-800">
                  Nessuna domanda di triage annotata. Vai a 2. Domande Triage Ingegneria per consultare le domande specifiche per {{ activeFamilyName }}.
                </div>

                <!-- Non-Pertinent Triage Answers Annotated Out of Context (0.0 impact — IDEA-20 G10) -->
                <div
                  v-if="currentRisk.non_pertinent_triage_factors?.length > 0"
                  class="pt-2.5 border-t border-slate-700/60 space-y-2"
                >
                  <div class="text-xs font-bold text-slate-300 flex items-center gap-1.5">
                    <span>📌</span>
                    <span>Riscontri annotati fuori contesto — 0.0 impatto su questa issue</span>
                  </div>
                  <div class="space-y-1.5 max-h-[180px] overflow-y-auto pr-1">
                    <div
                      v-for="npf in currentRisk.non_pertinent_triage_factors"
                      :key="`np-tf-${npf.question_id}`"
                      class="p-2.5 bg-slate-900/50 rounded-lg border border-slate-700/70 border-dashed space-y-1"
                    >
                      <div class="flex flex-wrap items-start justify-between gap-2 text-xs">
                        <div>
                          <div class="text-[10px] text-slate-400 font-semibold">{{ npf.question_title }}</div>
                          <span class="font-bold text-slate-200">{{ npf.answer_label }}</span>
                        </div>
                        <span class="text-[9px] font-semibold px-1.5 py-0.5 rounded-full bg-slate-800 text-slate-300 border border-slate-600 shrink-0">
                          Fuori contesto · 0.0 impatto
                        </span>
                      </div>
                      <p class="text-[11px] text-slate-400 leading-snug">{{ npf.pertinence_reason }}</p>
                    </div>
                  </div>
                </div>
              </div>

            </div>

            <!-- Secondary Collapsible Audit Panel (closed by default) -->
            <div class="bg-slate-900/80 border border-slate-700/80 rounded-2xl overflow-hidden shadow-sm">
              <button
                type="button"
                @click="showAuditDetail = !showAuditDetail"
                :aria-expanded="showAuditDetail"
                class="w-full px-5 py-3.5 flex flex-wrap items-center justify-between gap-3 hover:bg-slate-800/60 transition-all cursor-pointer text-left"
              >
                <div class="flex flex-wrap items-center gap-2.5">
                  <span class="text-sm font-bold text-slate-200 flex items-center gap-2">
                    <span>📐</span>
                    <span>Dettaglio Tecnico & Audit CVSS</span>
                  </span>
                  <span class="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-950 border border-slate-700 text-slate-300">
                    Indice contestuale: {{ currentRisk.real_risk_score }} | Delta:
                    <span :class="deltaColorClass(currentRisk.total_delta)">{{ formatSignedDelta(currentRisk.total_delta) }}</span>
                  </span>
                </div>
                <div class="flex items-center gap-3">
                  <span class="text-[10px] text-slate-400 italic">
                    Uso interno di audit — non copiare sul Base Score di ServiceNow
                  </span>
                  <span class="font-mono text-xs text-slate-400 font-bold">{{ showAuditDetail ? '−' : '+' }}</span>
                </div>
              </button>

              <div v-if="showAuditDetail" class="px-5 pb-5 pt-3 border-t border-slate-800 space-y-4">
                <!-- Audit Metrics Row -->
                <div class="grid grid-cols-2 lg:grid-cols-4 gap-3">
                  <div class="p-3 bg-slate-950 rounded-xl border border-slate-800">
                    <div class="text-[9px] font-bold uppercase tracking-wider text-slate-500">Contextualized Score (Audit)</div>
                    <div class="text-lg font-black font-mono text-slate-100 mt-0.5">
                      {{ currentRisk.real_risk_score }}
                      <span class="text-[10px] font-sans font-semibold text-slate-400">({{ currentRisk.severity_rating }})</span>
                    </div>
                  </div>
                  <div class="p-3 bg-slate-950 rounded-xl border border-slate-800">
                    <div class="text-[9px] font-bold uppercase tracking-wider text-slate-500">Delta 1. Profilazione & CVSS</div>
                    <div class="text-lg font-bold font-mono mt-0.5" :class="deltaColorClass(currentRisk.profile_delta)">
                      {{ formatSignedDelta(currentRisk.profile_delta) }}
                    </div>
                  </div>
                  <div class="p-3 bg-slate-950 rounded-xl border border-slate-800">
                    <div class="text-[9px] font-bold uppercase tracking-wider text-slate-500">Delta Aggravanti Triage</div>
                    <div class="text-lg font-bold font-mono mt-0.5" :class="deltaColorClass(currentRisk.triage_aggravation_delta)">
                      {{ formatSignedDelta(currentRisk.triage_aggravation_delta) }}
                    </div>
                  </div>
                  <div class="p-3 bg-slate-950 rounded-xl border border-slate-800">
                    <div class="text-[9px] font-bold uppercase tracking-wider text-slate-500">Delta Contromisure</div>
                    <div class="text-lg font-bold font-mono mt-0.5" :class="deltaColorClass(currentRisk.countermeasure_delta)">
                      {{ formatSignedDelta(currentRisk.countermeasure_delta) }}
                    </div>
                  </div>
                </div>

                <!-- Vector Traceability -->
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
                    <div class="text-[9px] font-bold uppercase text-blue-400">Vettore Tecnico Contestualizzato (Audit)</div>
                    <code class="text-xs font-mono text-blue-300 break-all">{{ currentRisk.modified_vector }}</code>
                  </div>
                </div>

                <!-- Raw Technical Effects (Audit) -->
                <div
                  v-if="currentRisk.applied_triage_factors?.length > 0 || currentRisk.applied_mitigations?.length > 0 || currentRisk.non_pertinent_triage_factors?.length > 0 || currentRisk.non_pertinent_countermeasures?.length > 0"
                  class="p-3 bg-slate-950/70 rounded-xl border border-slate-800 space-y-1.5"
                >
                  <div class="text-[10px] font-bold uppercase tracking-wider text-slate-400">
                    Dettaglio Effetti Tecnici Raw (Audit)
                  </div>
                  <ul class="space-y-1 text-[10px] font-mono text-slate-400">
                    <li v-for="factor in currentRisk.applied_triage_factors" :key="`raw-tf-${factor.question_id}`">
                      <span class="text-slate-300">[Triage] {{ factor.question_title }} ({{ factor.answer_label }}):</span>
                      <span class="ml-1 text-slate-400">{{ factor.effect }}</span>
                    </li>
                    <li v-for="m in currentRisk.applied_mitigations" :key="`raw-cm-${m.countermeasure}`">
                      <span class="text-slate-300">[{{ m.countermeasure }}] {{ m.name || m.countermeasure }}:</span>
                      <span class="ml-1 text-slate-400">{{ m.effect }}</span>
                    </li>
                    <li v-for="npf in currentRisk.non_pertinent_triage_factors" :key="`raw-np-tf-${npf.question_id}`">
                      <span class="text-slate-500">[Triage · Fuori contesto] {{ npf.question_title }} ({{ npf.answer_label }}):</span>
                      <span class="ml-1 text-slate-500">{{ npf.effect }}</span>
                    </li>
                    <li v-for="npm in currentRisk.non_pertinent_countermeasures" :key="`raw-np-cm-${npm.countermeasure}`">
                      <span class="text-slate-500">[{{ npm.countermeasure }} · Fuori contesto] {{ npm.name || npm.countermeasure }}:</span>
                      <span class="ml-1 text-slate-500">{{ npm.effect }}</span>
                    </li>
                  </ul>
                </div>

                <div class="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-800">
                  <span class="text-[10px] text-slate-500">
                    Delta complessivo vs catalogo: <strong class="font-mono" :class="deltaColorClass(currentRisk.total_delta)">{{ formatSignedDelta(currentRisk.total_delta) }}</strong>
                    — {{ formatHeroDeltaBreakdown(currentRisk) }}
                  </span>
                  <button
                    type="button"
                    @click="copyMeetingSummary"
                    class="px-3.5 py-2 bg-slate-800 hover:bg-slate-700 border border-slate-600 text-slate-200 rounded-lg text-xs font-bold flex items-center gap-1.5 transition-all cursor-pointer"
                  >
                    <span>📋</span>
                    <span>{{ copyFeedback ? 'Verbale Tecnico Copiato!' : 'Copia Verbale Tecnico completo' }}</span>
                  </button>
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
