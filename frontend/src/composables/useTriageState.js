import { ref, computed, watch } from 'vue'
import {
  BASE_METRIC_ORDER,
  metricMeta,
  matchesKeyword,
  isValidCweCode,
  normalizeSearchText,
  sanitizeSingleLine
} from '../utils/triageFormatters'
import { useTriageApi } from './useTriageApi'

// State: Priority context (IDEA-13 — Priorità & SLA, rischio tecnico). Esposizione vuota = derivata da AV.
export const defaultPriorityCtx = () => ({
  asset_type: 'corporate',
  exposure: '',
  exploitable: true,
  acn_notification: false,
  acn_derogation_approved: false,
  chain_present: false,
  override_level: '',
  override_reason: ''
})

export function useTriageState({ onVulnReset } = {}) {
  // Core Collections
  const vulnerabilities = ref([])
  const countermeasures = ref([])
  const submetricsData = ref(null)
  const technicalQuestionsData = ref(null)
  const priorityMatrix = ref(null)
  const coherenceConfig = ref(null)

  // Priority Context State (IDEA-13 — Priorità & SLA)
  const priorityCtx = ref(defaultPriorityCtx())
  const prevExposureBeforeAcn = ref('')
  const overrideReasonMin = computed(() => priorityMatrix.value?.rules?.override_reason_min_chars ?? 20)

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

  // State: Tab 4 UI flags
  const showAuditDetail = ref(false)

  // Note: currentRisk ref placeholder is replaced by useTriageApi's ref right after initialization below
  const currentRiskRef = { value: null }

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

  // Authoritative Vulnerability Family from Backend (Single Source of Truth — IDEA-20 G10)
  const detectedFamily = computed(() => {
    if (!selectedVuln.value || typeof selectedVuln.value === 'string') return 'generic'
    const fromRisk = currentRiskRef.value?.value?.resolved_triage_family
    if (typeof fromRisk === 'string' && fromRisk) return fromRisk
    const fromCatalog = selectedVuln.value.resolved_triage_family
    if (typeof fromCatalog === 'string' && fromCatalog) return fromCatalog
    return 'generic'
  })

  // Authoritative Backend Pertinence Maps (Single Source of Truth — IDEA-20 G7 & G10)
  const cmPertinenceMap = computed(() => {
    const risk = currentRiskRef.value?.value
    return (risk?.pertinence_evaluated && risk?.countermeasure_pertinence)
      ? risk.countermeasure_pertinence
      : {}
  })

  const tqPertinenceMap = computed(() => {
    const risk = currentRiskRef.value?.value
    return (risk?.pertinence_evaluated && risk?.triage_question_pertinence)
      ? risk.triage_question_pertinence
      : {}
  })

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
    if (currentRiskRef.value?.value?.pertinence_evaluated) {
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

  // Priority context validation & payload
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

  // Wire API composable (fetch, debounced POST /api/calculate/, race-condition guard)
  const api = useTriageApi({
    calculationPayload,
    calculationSignature,
    onDataLoaded: (data) => {
      vulnerabilities.value = data.vulnerabilities.map(v => ({ ...v, name: v.id }))
      countermeasures.value = data.countermeasures
      submetricsData.value = data.cvss_submetrics
      technicalQuestionsData.value = data.technical_triage_questions
      priorityMatrix.value = data.priority_matrix || null
      coherenceConfig.value = data.coherence_config || null
    }
  })

  const { loading, calcError, currentRisk, fetchInitialData, calculateRisk, cancelPendingCalc, invalidatePendingCalc } = api
  currentRiskRef.value = currentRisk

  // Submetrics lookup & active Fastweb submetrics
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

  // Reset per-vulnerability state when selectedVuln changes
  watch(selectedVuln, (newVal) => {
    cancelPendingCalc()
    manualCMs.value = {}
    suppressedAutoCMs.value = {}
    triageAnswers.value = {}
    expandedReferenceExamples.value = {}
    if (typeof onVulnReset === 'function') {
      onVulnReset()
    }
    cmFilterType.value = 'ALL'
    showAllCountermeasures.value = false
    showOutOfContextQuestions.value = false
    showAuditDetail.value = false
    priorityCtx.value = defaultPriorityCtx()
    prevExposureBeforeAcn.value = ''
    calcError.value = ''
    if (newVal && typeof newVal === 'object' && newVal.cvss_vector) {
      syncSubmetricsFromVector(newVal.cvss_vector)
    } else {
      invalidatePendingCalc()
    }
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

  return {
    // API & lifecycle
    loading,
    calcError,
    currentRisk,
    fetchInitialData,
    calculateRisk,
    cancelPendingCalc,
    invalidatePendingCalc,
    // Collections
    vulnerabilities,
    countermeasures,
    submetricsData,
    technicalQuestionsData,
    priorityMatrix,
    coherenceConfig,
    // Priority & SLA
    priorityCtx,
    prevExposureBeforeAcn,
    overrideReasonMin,
    overrideReasonOk,
    isAcnDowngradeSelected,
    priorityContextPayload,
    // Vulnerability selection & search
    selectedVuln,
    filteredVulns,
    searchVuln,
    // Tab 1 CVSS & submetrics
    baseMetrics,
    selectedSubmetrics,
    expandedReferenceExamples,
    groupedSubmetrics,
    groupedReferenceExamples,
    toggleReferenceExamples,
    verifyHintLabel,
    overlapWarningLabel,
    customVector,
    submetricsById,
    getDefaultSubmetric,
    activeSubmetricByMetric,
    activeFastwebSubmetrics,
    getPartitionedReferenceExamples,
    resolveSubmetricLabel,
    formatSubmetricSource,
    baseMetricChangeMap,
    tab1ProfileSummary,
    modifiedTab1Metrics,
    selectMacroValue,
    selectSubmetric,
    syncSubmetricsFromVector,
    // Tab 2 Triage & Pertinence
    triageAnswers,
    showOutOfContextQuestions,
    detectedFamily,
    tqPertinenceMap,
    isQuestionPertinent,
    getQuestionPertinence,
    allCandidateTechnicalQuestions,
    pertinentTechnicalQuestions,
    outOfContextTechnicalQuestions,
    activeTechnicalQuestions,
    activeFamilyName,
    clearTriageAnswer,
    selectTriageOption,
    clearAllTriageAnswers,
    getLinkedCountermeasureNames,
    profileGuidanceSummaries,
    questionGuidanceMap,
    getOptionGuidance,
    tab2RelevantSources,
    tab2GuidanceSummaries,
    // Tab 3 Countermeasures & Auto-CMs
    manualCMs,
    suppressedAutoCMs,
    cmFilterType,
    showAllCountermeasures,
    cmPertinenceMap,
    isCountermeasurePertinent,
    getCountermeasurePertinence,
    isCountermeasureExcludedForVuln,
    countermeasuresById,
    matchedCountermeasures,
    matchedCountermeasureIds,
    nonPertinentCountermeasureCount,
    autoCMsEvaluationFromTab2,
    autoCMsMapFromTab2,
    excludedAutoCMsFromTab2,
    isAutoActiveFromTab2,
    isCMActive,
    effectiveActiveCMIds,
    toggleCountermeasure,
    visibleBaseCountermeasures,
    pertinentCountermeasures,
    countermeasureGuidanceMap,
    tab3RelevantSources,
    tab3GuidanceSummaries,
    formatGuidanceSources,
    formatGuidanceTooltip,
    // Tab 4 UI
    showAuditDetail,
    // Calculation payload
    calculationPayload,
    calculationSignature
  }
}
