import { ref, computed, watch, onBeforeUnmount } from 'vue'
import { metricMeta, sanitizeSingleLine } from '../utils/triageFormatters'

// Cross-tab Coherence Warnings (IDEA-19 — non-blocking alerts + analyst justification)
export function useCoherence({ currentRisk, coherenceConfig, activeTab }) {
  const coherenceJustifications = ref({})
  const highlightedMetric = ref('')
  let highlightTimer = null

  const clearHighlightTimer = () => {
    if (highlightTimer) {
      clearTimeout(highlightTimer)
      highlightTimer = null
    }
  }

  onBeforeUnmount(clearHighlightTimer)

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
      clearHighlightTimer()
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

  const resetCoherenceState = () => {
    coherenceJustifications.value = {}
    highlightedMetric.value = ''
    clearHighlightTimer()
  }

  return {
    coherenceJustifications,
    highlightedMetric,
    coherenceWarnings,
    coherencePresets,
    coherenceReasonMin,
    coherenceAntiElusionWarning,
    coherenceWarningKey,
    ensureJustificationEntry,
    getJustificationEntry,
    getJustificationPreset,
    getWarningStatus,
    isWarningJustified,
    getJustificationText,
    toggleJustificationEditor,
    setJustificationPreset,
    setJustificationCustomText,
    clearJustification,
    openCoherenceWarnings,
    actionItemCoherenceWarnings,
    justifiedCoherenceWarnings,
    coherenceOpenCountForTab,
    getWarningsForMetric,
    getWarningsForQuestion,
    getWarningsForCountermeasure,
    coherenceTargetLabel,
    jumpToCoherenceTarget,
    coherenceScopeLabel,
    resetCoherenceState
  }
}
