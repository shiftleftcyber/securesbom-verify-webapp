const env = import.meta.env

export const config = {
  appEnv: env.VITE_APP_ENV || (env.DEV ? 'local' : 'prod'),
  // "/" means same origin (Firebase Hosting rewrites /v1/** to the ingest
  // service). Unset disables telemetry and lead capture.
  telemetryEnabled: Boolean(env.VITE_INGEST_URL),
  ingestUrl: (env.VITE_INGEST_URL || '').replace(/\/+$/, ''),
  gaMeasurementId: env.VITE_GA_MEASUREMENT_ID || '',
  signupUrl: env.VITE_SIGNUP_URL || 'https://app.securesbom.com/sign-in',
  privacyUrl: env.VITE_PRIVACY_URL || '',
  maxSbomBytes: 25 * 1024 * 1024,
  repoUrl: 'https://github.com/shiftleftcyber/securesbom-verify-webapp',
  verifierRepoUrl: 'https://github.com/shiftleftcyber/securesbom-verifier',
  learnUrl: 'https://shiftleftcyber.io/securesbom/',
}

/** Adds UTM parameters so sign-ups from the tool can be attributed. */
export function withUtm(url: string, content: string): string {
  const target = new URL(url)
  target.searchParams.set('utm_source', 'securesbom-verify')
  target.searchParams.set('utm_medium', 'web')
  target.searchParams.set('utm_campaign', 'free-verification')
  target.searchParams.set('utm_content', content)
  return target.toString()
}
