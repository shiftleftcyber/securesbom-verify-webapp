import { ref } from 'vue'

import { config } from '@/config'

/**
 * Google Analytics 4 (ADR 0001, D9).
 *
 * Visitors in regions whose law requires opt-in consent for analytics cookies
 * (EU/EEA, UK, Switzerland) are asked first, and gtag.js loads only after they
 * accept. Everyone else gets a notice in the footer and no banner.
 *
 * The region is inferred from the browser time zone, so no request or IP
 * lookup is needed. As a backstop, Consent Mode also defaults
 * analytics_storage to denied for those countries using Google's own
 * geolocation, so a European visitor with a non-European time zone still gets
 * no analytics cookies.
 */
export type Consent = 'granted' | 'denied' | 'unset'

const STORAGE_KEY = 'securesbom-verify-analytics-consent'
const LINKED_DOMAINS = [
  'shiftleftcyber.io',
  'verify.securesbom.com',
  'app.securesbom.com',
]

/** EU/EEA member states, the UK and Switzerland (ISO 3166-1 alpha-2). */
export const CONSENT_REGIONS = [
  'AT',
  'BE',
  'BG',
  'HR',
  'CY',
  'CZ',
  'DK',
  'EE',
  'FI',
  'FR',
  'DE',
  'GR',
  'HU',
  'IE',
  'IT',
  'LV',
  'LT',
  'LU',
  'MT',
  'NL',
  'PL',
  'PT',
  'RO',
  'SK',
  'SI',
  'ES',
  'SE',
  'IS',
  'LI',
  'NO',
  'GB',
  'CH',
]

// Europe/* plus EU/EEA time zones outside it: Portuguese and Spanish islands,
// Faroe, Iceland, Svalbard, Ceuta, Cyprus and the EU's outermost regions.
const CONSENT_TIME_ZONE =
  /^(Europe\/.+|Arctic\/Longyearbyen|Atlantic\/(Azores|Canary|Faroe|Madeira|Reykjavik)|Africa\/Ceuta|Asia\/(Nicosia|Famagusta)|America\/(Guadeloupe|Martinique|Cayenne|St_Barthelemy|Marigot)|Indian\/(Reunion|Mayotte))$/

function currentTimeZone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone ?? ''
  } catch {
    return ''
  }
}

/** Whether a visitor in this time zone must opt in. Unknown zones ask. */
export function needsConsent(timeZone = currentTimeZone()): boolean {
  return !timeZone || CONSENT_TIME_ZONE.test(timeZone)
}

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

export const gaEnabled = Boolean(config.gaMeasurementId)
/** True when this visitor sees the consent banner and settings link. */
export const consentRequired = gaEnabled && needsConsent()

export const consent = ref<Consent>(
  !gaEnabled ? 'denied' : consentRequired ? readConsent() : 'granted',
)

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
  const noAds = {
    ad_storage: 'denied',
    ad_user_data: 'denied',
    ad_personalization: 'denied',
  }
  window.gtag('consent', 'default', { ...noAds, analytics_storage: 'granted' })
  window.gtag('consent', 'default', {
    ...noAds,
    analytics_storage: 'denied',
    region: CONSENT_REGIONS,
  })
  if (consentRequired) {
    // An explicit opt-in overrides the regional default.
    window.gtag('consent', 'update', { analytics_storage: 'granted' })
  }
  window.gtag('js', new Date())
  window.gtag('config', config.gaMeasurementId, {
    linker: { domains: LINKED_DOMAINS },
  })
  const script = document.createElement('script')
  script.async = true
  script.src = `https://www.googletagmanager.com/gtag/js?id=${encodeURIComponent(config.gaMeasurementId)}`
  document.head.appendChild(script)
}

function deleteAnalyticsCookies() {
  for (const cookie of document.cookie.split(';')) {
    const name = cookie.split('=')[0].trim()
    if (!name.startsWith('_ga')) continue
    const expired = `${name}=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/`
    document.cookie = expired
    document.cookie = `${expired}; domain=${location.hostname}`
    document.cookie = `${expired}; domain=.${location.hostname}`
  }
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
  if (value === 'granted') {
    load()
  } else {
    window.gtag?.('consent', 'update', { analytics_storage: 'denied' })
    deleteAnalyticsCookies()
  }
}

/** Shows the consent banner again so the visitor can change their choice. */
export function reopenConsent(): void {
  consent.value = 'unset'
}

export function gaEvent(name: string, params: Record<string, unknown>): void {
  if (consent.value !== 'granted') return
  window.gtag?.('event', name, params)
}
