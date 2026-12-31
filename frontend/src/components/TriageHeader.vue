<script setup>
import {
  contextStatusSummary,
  priorityBadgeClasses,
  deltaColorClass,
  formatSignedDelta
} from '../utils/triageFormatters'

const props = defineProps({
  triage: {
    type: Object,
    required: true
  },
  coherence: {
    type: Object,
    required: true
  },
  report: {
    type: Object,
    required: true
  },
  activeTab: {
    type: Number,
    required: true
  },
  tabs: {
    type: Array,
    required: true
  }
})

const emit = defineEmits(['update:activeTab'])

const {
  selectedVuln,
  currentRisk,
  triageAnswers,
  effectiveActiveCMIds
} = props.triage

const { coherenceOpenCountForTab } = props.coherence
const { copyAvitNotes, copyAvitFeedback } = props.report
</script>

<template>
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
          @click="emit('update:activeTab', t.id)"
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
</template>
