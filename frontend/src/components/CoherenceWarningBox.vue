<script setup>
defineProps({
  warnings: {
    type: Array,
    required: true
  },
  presets: {
    type: Array,
    default: () => []
  },
  reasonMinChars: {
    type: Number,
    default: 20
  },
  antiElusionWarning: {
    type: String,
    default: ''
  },
  getEntry: {
    type: Function,
    required: true
  },
  getStatus: {
    type: Function,
    required: true
  },
  getJustificationText: {
    type: Function,
    required: true
  },
  sanitizeText: {
    type: Function,
    required: true
  },
  targetLabel: {
    type: Function,
    required: true
  },
  scopeLabel: {
    type: Function,
    required: true
  },
  currentTab: {
    type: Number,
    default: 0
  },
  contextCmId: {
    type: String,
    default: ''
  },
  compact: {
    type: Boolean,
    default: false
  }
})

const emit = defineEmits([
  'jump',
  'toggle-editor',
  'select-preset',
  'update-custom-text',
  'clear-justification',
  'deactivate-cm'
])

const visiblePresets = (presets, warning) =>
  (presets || []).filter((p) => !(warning?.reduces_risk_warning && p.exclude_when_reduces_risk))

const isOtherPreset = (presets, presetId) => {
  const found = (presets || []).find((p) => p.id === presetId)
  return Boolean(found?.requires_free_text)
}
</script>

<template>
  <div v-if="warnings && warnings.length > 0" class="space-y-2.5">
    <div
      v-for="w in warnings"
      :key="w.id"
      class="rounded-xl border transition-all"
      :class="[
        compact ? 'p-2.5' : 'p-3.5',
        getStatus(w) === 'justified'
          ? 'bg-sky-950/30 border-sky-700/60'
          : getStatus(w) === 'action_item'
            ? 'bg-amber-950/35 border-amber-600/70'
            : w.severity === 'info'
              ? 'bg-amber-950/30 border-amber-700/60'
              : 'bg-rose-950/35 border-rose-600/70'
      ]"
    >
      <!-- Header -->
      <div class="flex flex-wrap items-start justify-between gap-2">
        <div class="flex items-start gap-2 min-w-0 flex-1">
          <span class="text-sm shrink-0 mt-0.5">
            {{ getStatus(w) === 'justified' ? '✓' : (getStatus(w) === 'action_item' ? '⏳' : '⚠️') }}
          </span>
          <div class="min-w-0 flex-1">
            <div class="flex flex-wrap items-center gap-1.5">
              <span
                class="text-[10px] font-bold uppercase tracking-wider px-1.5 py-0.5 rounded border"
                :class="getStatus(w) === 'justified'
                  ? 'bg-sky-950 text-sky-300 border-sky-700'
                  : getStatus(w) === 'action_item'
                    ? 'bg-amber-950 text-amber-200 border-amber-600'
                    : w.severity === 'info'
                      ? 'bg-amber-950 text-amber-300 border-amber-700'
                      : 'bg-rose-950 text-rose-300 border-rose-700'"
              >
                {{
                  getStatus(w) === 'justified'
                    ? 'Incoerenza giustificata'
                    : getStatus(w) === 'action_item'
                      ? 'Action Item aperto'
                      : 'Incoerenza ' + scopeLabel(w.scope)
                }}
              </span>
              <span class="text-xs font-bold text-white leading-snug">{{ w.title }}</span>
            </div>
            <p class="text-[11px] text-slate-300 mt-1 leading-relaxed">
              {{ w.message }}
            </p>
            <p
              v-if="getStatus(w) !== 'open'"
              class="text-[11px] mt-1.5 rounded-lg px-2.5 py-1.5 leading-snug border"
              :class="getStatus(w) === 'action_item'
                ? 'text-amber-200/95 bg-amber-950/50 border-amber-700/60'
                : 'text-sky-200/95 bg-sky-950/50 border-sky-800/60'"
            >
              <strong :class="getStatus(w) === 'action_item' ? 'text-amber-300' : 'text-sky-300'">
                {{ getStatus(w) === 'action_item' ? 'Action Item tracciato:' : 'Motivazione analista:' }}
              </strong>
              {{ getJustificationText(w) }}
            </p>
          </div>
        </div>
      </div>

      <!-- Actions row -->
      <div class="mt-2.5 flex flex-wrap items-center gap-2">
        <button
          v-if="w.target_tab && w.target_tab !== currentTab"
          type="button"
          @click="emit('jump', w)"
          class="px-2.5 py-1 rounded-lg text-[11px] font-bold bg-slate-800 hover:bg-slate-700 text-slate-100 border border-slate-600 transition-all cursor-pointer"
        >
          {{ targetLabel(w) }} &rarr;
        </button>

        <!-- Single-CM deactivate in Tab 3 (works even when multiple CMs triggered the same rule) -->
        <button
          v-if="currentTab === 3 && contextCmId && getStatus(w) !== 'justified'"
          type="button"
          @click="emit('deactivate-cm', contextCmId)"
          class="px-2.5 py-1 rounded-lg text-[11px] font-bold bg-rose-900/70 hover:bg-rose-800 text-rose-100 border border-rose-600/80 transition-all cursor-pointer"
        >
          Disattiva contromisura
        </button>

        <!-- Multi-CM deactivate buttons in Tab 4 -->
        <template v-if="currentTab === 4 && Array.isArray(w.countermeasure_ids) && w.countermeasure_ids.length > 0 && getStatus(w) !== 'justified'">
          <button
            v-for="(cmId, idx) in w.countermeasure_ids"
            :key="`${w.id}-deact-${cmId}`"
            type="button"
            @click="emit('deactivate-cm', cmId)"
            class="px-2.5 py-1 rounded-lg text-[11px] font-bold bg-rose-900/70 hover:bg-rose-800 text-rose-100 border border-rose-600/80 transition-all cursor-pointer"
          >
            Disattiva {{ (w.countermeasure_names && w.countermeasure_names[idx]) || 'contromisura' }}
          </button>
        </template>

        <button
          type="button"
          @click="emit('toggle-editor', w)"
          class="px-2.5 py-1 rounded-lg text-[11px] font-semibold border transition-all cursor-pointer"
          :class="getStatus(w) === 'justified'
            ? 'bg-sky-950/70 hover:bg-sky-900/70 text-sky-200 border-sky-700'
            : 'bg-slate-900/80 hover:bg-slate-800 text-amber-200 border-amber-700/70'"
        >
          {{ getEntry(w).openEditor ? 'Chiudi motivazione' : (getStatus(w) !== 'open' ? 'Modifica motivazione' : 'Giustifica incoerenza') }}
        </button>

        <button
          v-if="getStatus(w) !== 'open'"
          type="button"
          @click="emit('clear-justification', w)"
          class="px-2 py-1 rounded-lg text-[10px] font-semibold text-slate-400 hover:text-slate-200 bg-slate-900/60 border border-slate-700 transition-all cursor-pointer"
        >
          Rimuovi motivazione
        </button>
      </div>

      <!-- Inline Justification Editor -->
      <div
        v-if="getEntry(w).openEditor"
        class="mt-2.5 p-3 rounded-lg bg-slate-950/85 border border-slate-700/90 space-y-2.5"
      >
        <div
          v-if="w.reduces_risk_warning && antiElusionWarning"
          class="p-2 rounded-lg bg-amber-950/45 border border-amber-700/60 text-[11px] text-amber-200 leading-snug"
        >
          <strong>Nota 2LoD:</strong> {{ antiElusionWarning }}
        </div>

        <label class="block text-[11px] text-slate-300 font-semibold">
          Motivazione della scelta (tracciata nel Verbale e nelle Note AVIT):
          <select
            :value="getEntry(w).presetId"
            @change="emit('select-preset', w, $event.target.value)"
            class="mt-1 w-full bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-100 focus:outline-none focus:border-blue-500"
          >
            <option value="">-- Seleziona una motivazione --</option>
            <option v-for="preset in visiblePresets(presets, w)" :key="preset.id" :value="preset.id">
              {{ preset.label }}
            </option>
          </select>
        </label>

        <div v-if="isOtherPreset(presets, getEntry(w).presetId)" class="space-y-1">
          <textarea
            :value="getEntry(w).customText"
            @input="emit('update-custom-text', w, $event.target.value)"
            rows="2"
            maxlength="1000"
            :placeholder="`Descrivi la motivazione tecnica (min. ${reasonMinChars} caratteri)...`"
            class="w-full bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-100 focus:outline-none focus:border-blue-500"
          ></textarea>
          <div
            class="text-[10px] font-mono"
            :class="sanitizeText(getEntry(w).customText).length >= reasonMinChars ? 'text-emerald-400' : 'text-amber-400'"
          >
            {{ sanitizeText(getEntry(w).customText).length }} / {{ reasonMinChars }} caratteri minimi (max 1000)
          </div>
        </div>
      </div>
    </div>
  </div>
</template>
