import { config } from '@/config'
import { gaEvent } from './ga'

/**
 * First-party, cookieless usage events (ADR 0001, D9). Events carry a random
 * per-tab session id and structural data only; SBOM content never leaves the
 * browser.
 */
export const SCHEMA_VERSION = 1

export type EventName =
  | 'verify_completed'
  | 'key_lookup'
  | 'sample_loaded'
  | 'edit_invalidated'
  | 'report_downloaded'
  | 'cta_click'

const GA_EVENTS = new Set<EventName>(['verify_completed', 'cta_click'])

function sessionId(): string {
  const key = 'securesbom-verify-session'
  try {
    const existing = sessionStorage.getItem(key)
    if (existing) return existing
    const created = crypto.randomUUID()
    sessionStorage.setItem(key, created)
    return created
  } catch {
    return crypto.randomUUID()
  }
}

function browserFamily(): string {
  const ua = navigator.userAgent
  if (/Edg\//.test(ua)) return 'edge'
  if (/Firefox\//.test(ua)) return 'firefox'
  if (/Chrome\//.test(ua)) return 'chrome'
  if (/Safari\//.test(ua)) return 'safari'
  return 'other'
}

function attribution() {
  const params = new URLSearchParams(location.search)
  let referrerHost: string | undefined
  try {
    referrerHost = document.referrer
      ? new URL(document.referrer).host
      : undefined
  } catch {
    referrerHost = undefined
  }
  return {
    referrer_host: referrerHost,
    utm_source: params.get('utm_source') ?? undefined,
    utm_medium: params.get('utm_medium') ?? undefined,
    utm_campaign: params.get('utm_campaign') ?? undefined,
  }
}

const context = () => ({
  schema_version: SCHEMA_VERSION,
  session_id: sessionId(),
  occurred_at: new Date().toISOString(),
  app_env: config.appEnv,
  browser_family: browserFamily(),
  ...attribution(),
})

function post(path: string, body: unknown): Promise<Response> | undefined {
  if (!config.telemetryEnabled) return undefined
  return fetch(`${config.ingestUrl}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    keepalive: true,
    credentials: 'omit',
  })
}

export function track(
  event: EventName,
  props: Record<string, unknown> = {},
): void {
  if (GA_EVENTS.has(event)) {
    gaEvent(event, {
      tier: props.tier,
      format: props.format,
      cta_id: props.cta_id,
    })
  }
  post('/v1/events', { ...context(), event, props })?.catch(() => {
    // Telemetry is best effort.
  })
}

export interface LeadInput {
  email: string
  interests: string[]
  /** Honeypot: real people leave it empty. */
  website?: string
}

/** Records an explicit, opt-in email sign-up. */
export async function submitLead(lead: LeadInput): Promise<void> {
  gaEvent('lead_submit', { interests: lead.interests.join(',') })
  const request = post('/v1/leads', { ...context(), ...lead })
  if (!request) return
  const res = await request
  if (!res.ok) throw new Error(`Sign-up failed (HTTP ${res.status})`)
}
