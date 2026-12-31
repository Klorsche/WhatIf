<script setup>
import CoherenceWarningBox from './CoherenceWarningBox.vue'
import { metricMeta, isValidCweCode, sanitizeSingleLine } from '../utils/triageFormatters'

const props = defineProps({
  triage: {
    type: Object,
    required: true
  },
  coherence: {
    type: Object,
    required: true
  }
})

const emit = defineEmits(['go-tab'])

const {
  selectedVuln,
  currentRisk,
  filteredVulns,
  searchVuln,
  baseMetrics,
  groupedSubmetrics,
  activeSubmetricByMetric,
  expandedReferenceExamples,
  toggleReferenceExamples,
  getPartitionedReferenceExamples,
  selectMacroValue,
  selectSubmetric,
  customVector
} = props.triage

const {
  highlightedMetric,
  coherencePresets,
  coherenceReasonMin,
  coherenceAntiElusionWarning,
  getJustificationEntry,
  getWarningStatus,
  isWarningJustified,
  getJustificationText,
  toggleJustificationEditor,
  setJustificationPreset,
  setJustificationCustomText,
  clearJustification,
  getWarningsForMetric,
  coherenceTargetLabel,
  jumpToCoherenceTarget,
  coherenceScopeLabel
} = props.coherence
</script>

<template>
  <!-- TAB 1: Profilazione & Sotto-Parametri con Selettori Raggruppati -->
  <div class="space-y-6">
    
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

      <div
        v-if="currentRisk && currentRisk.catalog_score === 0 && !currentRisk.is_profile_modified"
        class="mt-3 p-3 rounded-xl bg-amber-950/35 border border-amber-700/60 flex items-start gap-2.5 text-[11px] text-amber-200 leading-snug"
      >
        <span class="shrink-0">⚠️</span>
        <span>
          Vettore di catalogo non profilato (0.0 — C/I/A None): imposta in 1. Profilazione &amp; CVSS i parametri reali della vulnerabilità prima di valutare le risposte di triage.
        </span>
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
          @click="emit('go-tab', 2)" 
          class="px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white text-xs font-bold rounded-lg transition-all cursor-pointer shadow whitespace-nowrap"
        >
          Vai alle Domande di Triage &rarr;
        </button>
      </div>
    </div>

  </div>
</template>
