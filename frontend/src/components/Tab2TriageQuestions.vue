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
  activeFamilyName,
  outOfContextTechnicalQuestions,
  showOutOfContextQuestions,
  triageAnswers,
  clearAllTriageAnswers,
  tab2GuidanceSummaries,
  activeTechnicalQuestions,
  isQuestionPertinent,
  getQuestionPertinence,
  questionGuidanceMap,
  verifyHintLabel,
  overlapWarningLabel,
  formatGuidanceTooltip,
  formatGuidanceSources,
  clearTriageAnswer,
  selectTriageOption,
  getOptionGuidance,
  getLinkedCountermeasureNames,
  excludedAutoCMsFromTab2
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
  getWarningsForQuestion,
  coherenceTargetLabel,
  jumpToCoherenceTarget,
  coherenceScopeLabel
} = props.coherence
</script>

<template>
  <!-- TAB 2: Domande di Triage Tecnico & Pentest Challenge (Vulnerability-Specific) -->
  <div class="space-y-6">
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
          @click="emit('go-tab', 1)" 
          class="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-bold rounded-lg transition-all cursor-pointer"
        >
          &larr; Torna alla Profilazione
        </button>
        <button 
          @click="emit('go-tab', 3)" 
          class="px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white text-xs font-bold rounded-lg transition-all cursor-pointer shadow"
        >
          Procedi alle Contromisure &rarr;
        </button>
      </div>
    </div>
  </div>
</template>
