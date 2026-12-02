import { ref } from 'vue'

import { config } from '@/config'

/**
 * Google Analytics 4 with Consent Mode v2 (ADR 0001, D9). gtag.js loads only
 * after the visitor accepts; until then nothing is sent to Google.
 */
export type Consent = 'granted' | 'denied' | 'unset'

const STORAGE_KEY = 'securesbom-verify-analytics-consent'
const LINKED_DOMAINS = [
  'shiftleftcyber.io',
  'verify.securesbom.com',
  'app.securesbom.com',
]

type Gtag = (...args: unknown[]) => void
declare global {
  interface Window {
    dataLayer?: unknown[]
    gtag?: Gtag
  }
}

function readConsent(): Consent {
  try {
    const value = localStorage.getItem(STORAGE_KEY)
    return value === 'granted' || value === 'denied' ? value : 'unset'
  } catch {
    return 'unset'
  }
}

export const consent = ref<Consent>(
  config.gaMeasurementId ? readConsent() : 'denied',
)
export const gaEnabled = Boolean(config.gaMeasurementId)

let loaded = false

function load() {
  if (loaded || !config.gaMeasurementId) return
  loaded = true
  window.dataLayer = window.dataLayer || []
  window.gtag = function gtag() {
    // gtag.js expects the arguments object itself.
    // eslint-disable-next-line prefer-rest-params
    window.dataLayer!.push(arguments)
  }
  window.gtag('consent', 'default', {
    ad_storage: 'denied',
    ad_user_data: 'denied',
    ad_personalization: 'denied',
    analytics_storage: 'granted',
  })
  window.gtag('js', new Date())
  window.gtag('config', config.gaMeasurementId, {
    linker: { domains: LINKED_DOMAINS },
  })
  const script = document.createElement('script')
  script.async = true
  script.src = `https://www.googletagmanager.com/gtag/js?id=${encodeURIComponent(config.gaMeasurementId)}`
  document.head.appendChild(script)
}

export function initAnalytics(): void {
  if (consent.value === 'granted') load()
}

export function setConsent(value: 'granted' | 'denied'): void {
  consent.value = value
  try {
    localStorage.setItem(STORAGE_KEY, value)
  } catch {
    // Consent is then asked again next visit.
  }
  if (value === 'granted') load()
  else window.gtag?.('consent', 'update', { analytics_storage: 'denied' })
}

export function gaEvent(name: string, params: Record<string, unknown>): void {
  if (consent.value !== 'granted') return
  window.gtag?.('event', name, params)
}
