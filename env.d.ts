/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly VITE_APP_ENV?: string
  readonly VITE_SECURE_SBOM_API_URL?: string
  readonly VITE_INGEST_URL?: string
  readonly VITE_GA_MEASUREMENT_ID?: string
  readonly VITE_SIGNUP_URL?: string
  readonly VITE_PRIVACY_URL?: string
  readonly VITE_VERIFIER_CDN_URL?: string
}

/** The pinned verifier WASM on the CDN, or null to load public/verifier/. */
declare const __VERIFIER_WASM__: { url: string; integrity: string } | null

interface ImportMeta {
  readonly env: ImportMetaEnv
}
