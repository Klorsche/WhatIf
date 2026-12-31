import { ref, watch, onBeforeUnmount } from 'vue'
import axios from 'axios'

const DEFAULT_API_BASE_URL = 'http://localhost:8000/api'

export function useTriageApi({
  calculationPayload,
  calculationSignature,
  onDataLoaded,
  apiBaseUrl = DEFAULT_API_BASE_URL
}) {
  const loading = ref(true)
  const calcError = ref('')
  const currentRisk = ref(null)

  let latestCalcRequestId = 0
  let calcDebounceTimer = null

  const cancelPendingCalc = () => {
    if (calcDebounceTimer) {
      clearTimeout(calcDebounceTimer)
      calcDebounceTimer = null
    }
  }

  const invalidatePendingCalc = () => {
    ++latestCalcRequestId
    currentRisk.value = null
  }

  const fetchInitialData = async () => {
    try {
      const res = await axios.get(`${apiBaseUrl}/data/`)
      if (typeof onDataLoaded === 'function') {
        onDataLoaded(res.data)
      }
      loading.value = false
    } catch (err) {
      console.error('Failed to load initial data:', err)
    }
  }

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

  // Debounced watcher for POST /api/calculate/ (120ms)
  watch(calculationSignature, (newSig) => {
    cancelPendingCalc()
    if (!newSig) return
    calcDebounceTimer = setTimeout(() => {
      calcDebounceTimer = null
      calculateRisk()
    }, 120)
  })

  onBeforeUnmount(cancelPendingCalc)

  return {
    loading,
    calcError,
    currentRisk,
    cancelPendingCalc,
    invalidatePendingCalc,
    fetchInitialData,
    calculateRisk
  }
}
