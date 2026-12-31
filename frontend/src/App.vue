<script setup>
import { ref, onMounted } from 'vue'
import { useTriageState } from './composables/useTriageState'
import { useCoherence } from './composables/useCoherence'
import { useReportGenerator } from './composables/useReportGenerator'
import TriageHeader from './components/TriageHeader.vue'
import Tab1CvssProfile from './components/Tab1CvssProfile.vue'
import Tab2TriageQuestions from './components/Tab2TriageQuestions.vue'
import Tab3Countermeasures from './components/Tab3Countermeasures.vue'
import Tab4SummaryReport from './components/Tab4SummaryReport.vue'

// Navigation: Fluid Tabs (No heavy wizard)
const activeTab = ref(1)
const tabs = [
  { id: 1, name: '1. Profilazione & CVSS', short: 'Profilazione' },
  { id: 2, name: '2. Domande Triage Ingegneria', short: 'Domande Triage' },
  { id: 3, name: '3. Contromisure Pertinenti', short: 'Contromisure' },
  { id: 4, name: '4. Sintesi & Verbale', short: 'Sintesi & Score' }
]

// Orchestration order: triage -> coherence -> wire reset callback -> report
let resetCoherence = () => {}
const triage = useTriageState({
  onVulnReset: () => resetCoherence()
})
const coherence = useCoherence({
  currentRisk: triage.currentRisk,
  coherenceConfig: triage.coherenceConfig,
  activeTab
})
resetCoherence = coherence.resetCoherenceState

const report = useReportGenerator({
  selectedVuln: triage.selectedVuln,
  currentRisk: triage.currentRisk,
  tab1ProfileSummary: triage.tab1ProfileSummary,
  isAutoActiveFromTab2: triage.isAutoActiveFromTab2,
  coherenceWarnings: coherence.coherenceWarnings,
  coherenceScopeLabel: coherence.coherenceScopeLabel,
  getWarningStatus: coherence.getWarningStatus,
  getJustificationText: coherence.getJustificationText
})

const { loading, fetchInitialData } = triage

const setActiveTab = (tabId) => {
  activeTab.value = tabId
}

onMounted(() => {
  fetchInitialData()
})
</script>

<template>
  <div class="min-h-screen bg-slate-900 text-slate-100 font-sans selection:bg-blue-600 selection:text-white pb-20">
    <TriageHeader
      :triage="triage"
      :coherence="coherence"
      :report="report"
      :active-tab="activeTab"
      :tabs="tabs"
      @update:active-tab="setActiveTab"
    />

    <!-- Main Container -->
    <main class="max-w-7xl mx-auto px-6 pt-6">
      <!-- Loading State -->
      <div v-if="loading" class="text-center py-24 text-slate-400">
        <div class="inline-block animate-spin rounded-full h-8 w-8 border-b-2 border-blue-500 mb-4"></div>
        <p class="font-medium text-sm">Caricamento Catalogo Vulnerabilità, Matrice Sotto-Parametri e Domande di Triage...</p>
      </div>

      <div v-else>
        <Tab1CvssProfile
          v-show="activeTab === 1"
          :triage="triage"
          :coherence="coherence"
          @go-tab="setActiveTab"
        />
        <Tab2TriageQuestions
          v-show="activeTab === 2"
          :triage="triage"
          :coherence="coherence"
          @go-tab="setActiveTab"
        />
        <Tab3Countermeasures
          v-show="activeTab === 3"
          :triage="triage"
          :coherence="coherence"
          @go-tab="setActiveTab"
        />
        <Tab4SummaryReport
          v-show="activeTab === 4"
          :triage="triage"
          :coherence="coherence"
          :report="report"
          @go-tab="setActiveTab"
        />
      </div>
    </main>
  </div>
</template>
