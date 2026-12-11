import { computed, ref, watch } from 'vue'

import { config } from '@/config'
import { track } from '@/telemetry/telemetry'
import { detect } from '@/verifier/detect'
import { extractMetadata } from '@/verifier/metadata'
import { cachedLookupKey } from '@/verifier/registry'
import { createSbomVerifier } from '@/verifier/sbomVerifier'
import { isValidTier } from '@/verifier/tiers'
import type { KeyInput, VerificationOutcome } from '@/verifier/types'
import { runVerifier } from '@/verifier/wasmClient'

export type LoadSource = 'upload' | 'paste' | 'sample'

export interface LoadedInputs {
  sbom: string
  signature?: string
  key?: string
  keyId?: string
}

const EDIT_DEBOUNCE_MS = 300

const verifier = createSbomVerifier({
  runVerifier,
  lookupKey: cachedLookupKey,
})

const sbomText = ref('')
const signatureText = ref('')
const keyText = ref('')
const keyIdText = ref('')
const original = ref({ sbom: '', signature: '' })
const outcome = ref<VerificationOutcome>()
const running = ref(false)
const tooLarge = ref(false)
const loadSource = ref<LoadSource>()
const sampleId = ref<string>()

let sequence = 0
let reportedInvalidation = false
let suppressWatch = false
let debounce: ReturnType<typeof setTimeout> | undefined

function keyInput(): KeyInput | undefined {
  const key = keyText.value.trim()
  if (key) return { kind: key.startsWith('{') ? 'jwk' : 'pem', value: key }
  const keyId = keyIdText.value.trim()
  if (keyId) return { kind: 'keyId', value: keyId }
  return undefined
}

function reportCompleted(result: VerificationOutcome) {
  const bytes = new TextEncoder().encode(sbomText.value).length
  const registrySigner =
    result.keySource === 'registry' ? result.signer : undefined
  track('verify_completed', {
    ...extractMetadata(detect(sbomText.value), bytes),
    tier: result.tier,
    mode: result.mode,
    algorithm: result.algorithm,
    key_source: result.keySource,
    key_lookup: result.keyLookup,
    signer_key_id: registrySigner?.keyId,
    signer_key_type: registrySigner?.keyType,
    signer_org: registrySigner?.orgName,
    duration_ms: result.durationMs,
    load_source: loadSource.value,
    sample_id: sampleId.value,
  })
  if (result.keyLookup !== 'skipped') {
    track('key_lookup', {
      result: result.keyLookup,
      key_type: registrySigner?.keyType,
    })
  }
}

async function verify(reason: 'load' | 'edit') {
  const id = ++sequence
  if (!sbomText.value.trim()) {
    outcome.value = undefined
    running.value = false
    return
  }
  tooLarge.value = new Blob([sbomText.value]).size > config.maxSbomBytes
  if (tooLarge.value) {
    outcome.value = undefined
    return
  }

  const previous = outcome.value
  running.value = true
  const result = await verifier.verify({
    sbomText: sbomText.value,
    signatureText: signatureText.value || undefined,
    key: keyInput(),
  })
  if (id !== sequence) return
  outcome.value = result
  running.value = false

  if (reason === 'load') {
    reportCompleted(result)
  } else if (
    !reportedInvalidation &&
    previous &&
    isValidTier(previous.tier) &&
    result.tier === 'invalid'
  ) {
    reportedInvalidation = true
    track('edit_invalidated', {
      format: result.format,
      sample_id: sampleId.value,
    })
  }
}

watch([sbomText, signatureText, keyText, keyIdText], () => {
  if (suppressWatch) return
  clearTimeout(debounce)
  debounce = setTimeout(() => void verify('edit'), EDIT_DEBOUNCE_MS)
})

function load(inputs: LoadedInputs, source: LoadSource, sample?: string) {
  clearTimeout(debounce)
  suppressWatch = true
  sbomText.value = inputs.sbom
  signatureText.value = inputs.signature ?? ''
  keyText.value = inputs.key ?? ''
  keyIdText.value = inputs.keyId ?? ''
  original.value = { sbom: inputs.sbom, signature: inputs.signature ?? '' }
  loadSource.value = source
  sampleId.value = sample
  reportedInvalidation = false
  suppressWatch = false
  void verify('load')
}

/** Adds one input (from a drop or paste) and re-verifies as a fresh load. */
function setInput(
  slot: 'sbom' | 'signature' | 'key',
  text: string,
  source: LoadSource,
) {
  load(
    {
      sbom: slot === 'sbom' ? text : sbomText.value,
      signature: slot === 'signature' ? text : signatureText.value,
      key: slot === 'key' ? text : keyText.value,
      keyId: keyIdText.value,
    },
    source,
    sampleId.value,
  )
}

function reset() {
  load(
    {
      sbom: original.value.sbom,
      signature: original.value.signature,
      key: keyText.value,
      keyId: keyIdText.value,
    },
    loadSource.value ?? 'paste',
    sampleId.value,
  )
}

function clear() {
  load({ sbom: '' }, 'paste')
  outcome.value = undefined
}

function prettyPrint(text: string): string | undefined {
  try {
    return JSON.stringify(JSON.parse(text), null, 2)
  } catch {
    return undefined
  }
}

/**
 * Pretty-prints the SBOM. Signatures cover the RFC 8785 canonical form, so
 * whitespace changes keep them valid. The original is formatted too so that
 * "Show changes" still shows only real edits. Returns false if the SBOM is
 * not valid JSON.
 */
function format(): boolean {
  const formatted = prettyPrint(sbomText.value)
  if (formatted === undefined) return false
  const formattedOriginal = prettyPrint(original.value.sbom)
  if (formattedOriginal !== undefined) {
    original.value = { ...original.value, sbom: formattedOriginal }
  }
  sbomText.value = formatted
  return true
}

const edited = computed(
  () =>
    sbomText.value !== original.value.sbom ||
    signatureText.value !== original.value.signature,
)

export function useVerification() {
  return {
    sbomText,
    signatureText,
    keyText,
    keyIdText,
    original,
    outcome,
    running,
    tooLarge,
    edited,
    sampleId,
    load,
    setInput,
    reset,
    clear,
    format,
  }
}
