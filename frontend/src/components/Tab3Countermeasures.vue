<script setup>
import CoherenceWarningBox from './CoherenceWarningBox.vue'
import { plainEffectBadgeClass, sanitizeSingleLine } from '../utils/triageFormatters'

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
  countermeasures,
  showAllCountermeasures,
  nonPertinentCountermeasureCount,
  cmFilterType,
  visibleBaseCountermeasures,
  pertinentCountermeasures,
  tab3GuidanceSummaries,
  matchedCountermeasureIds,
  isCMActive,
  isAutoActiveFromTab2,
  getCountermeasurePertinence,
  countermeasureGuidanceMap,
  verifyHintLabel,
  overlapWarningLabel,
  formatGuidanceTooltip,
  formatGuidanceSources,
  toggleCountermeasure
} = props.triage

const {
  coherencePresets,
  coherenceReasonMin,
  coherenceAntiElusionWarning,
  getJustificationEntry,
  getWarningStatus,
  getJustificationText,
  toggleJustificationEditor,
  setJustificationPreset,
  setJustificationCustomText,
  clearJustification,
  getWarningsForCountermeasure,
  coherenceTargetLabel,
  jumpToCoherenceTarget,
  coherenceScopeLabel
} = props.coherence
</script>

<template>
  <!-- TAB 3: Contromisure Pertinenti (Strict Filtering & Exact CVSS Math) -->
  <div class="space-y-6">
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
          @click="emit('go-tab', 2)" 
          class="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-bold rounded-lg transition-all cursor-pointer"
        >
          &larr; Torna alle Domande di Triage
        </button>
        <button 
          @click="emit('go-tab', 4)" 
          class="px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white text-xs font-bold rounded-lg transition-all cursor-pointer shadow"
        >
          Visualizza Sintesi & Score &rarr;
        </button>
      </div>
    </div>
  </div>
</template>
