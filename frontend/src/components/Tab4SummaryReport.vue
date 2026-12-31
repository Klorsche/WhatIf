<script setup>
import CoherenceWarningBox from './CoherenceWarningBox.vue'
import {
  sanitizeSingleLine,
  contextStatusSummary,
  priorityBadgeClasses,
  plainEffectTextClass,
  deltaColorClass,
  formatSignedDelta,
  formatHeroDeltaBreakdown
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
  }
})

const emit = defineEmits(['go-tab'])

const {
  selectedVuln,
  currentRisk,
  priorityMatrix,
  priorityCtx,
  overrideReasonMin,
  overrideReasonOk,
  isAcnDowngradeSelected,
  calcError,
  tab1ProfileSummary,
  modifiedTab1Metrics,
  isAutoActiveFromTab2,
  activeFamilyName,
  showAuditDetail,
  toggleCountermeasure
} = props.triage

const {
  coherenceWarnings,
  coherencePresets,
  coherenceReasonMin,
  coherenceAntiElusionWarning,
  openCoherenceWarnings,
  actionItemCoherenceWarnings,
  justifiedCoherenceWarnings,
  getJustificationEntry,
  getWarningStatus,
  getJustificationText,
  toggleJustificationEditor,
  setJustificationPreset,
  setJustificationCustomText,
  clearJustification,
  coherenceTargetLabel,
  jumpToCoherenceTarget,
  coherenceScopeLabel
} = props.coherence

const {
  avitNotesText,
  copyAvitNotes,
  copyAvitFeedback,
  copyMeetingSummary,
  copyFeedback
} = props.report
</script>

<template>
  <!-- Sintesi Priority-First, Note AVIT & Pannello Audit Collassabile -->
  <div class="space-y-6">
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
          v-if="currentRisk.catalog_score === 0 && !currentRisk.is_profile_modified"
          class="p-3 rounded-xl bg-amber-950/35 border border-amber-700/60 flex items-start gap-2.5 text-[11px] text-amber-200 leading-snug"
        >
          <span class="shrink-0">⚠️</span>
          <span>
            Vettore di catalogo non profilato (0.0 — C/I/A None): imposta in 1. Profilazione &amp; CVSS i parametri reali della vulnerabilità prima di valutare le risposte di triage.
          </span>
        </div>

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

        <!-- Priorità & SLA di Remediation: contesto, SLA e Override 2LoD -->
        <div class="p-4 bg-slate-950/80 border border-slate-800 rounded-2xl space-y-3">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <div class="text-xs font-bold text-slate-200">Priorità &amp; SLA di Remediation (rischio tecnico)</div>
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
          @click="emit('go-tab', 3)" 
          class="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-bold rounded-lg transition-all cursor-pointer"
        >
          &larr; Modifica Contromisure
        </button>
        <button 
          @click="emit('go-tab', 1)" 
          class="px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white text-xs font-bold rounded-lg transition-all cursor-pointer shadow"
        >
          Nuova Vulnerabilità &rarr;
        </button>
      </div>

    </div>
  </div>
</template>
