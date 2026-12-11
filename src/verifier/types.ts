export type SbomFormat =
  | 'cyclonedx'
  | 'aibom'
  | 'spdx2'
  | 'spdx3'
  | 'cyclonedx-xml'
  | 'spdx-tag-value'
  | 'unknown'

/** Signature object embedded in a CycloneDX (`signature`) or AI-SBOM
 * (`metadata.sbomAuthorSignature`) document. */
export interface EmbeddedSignature {
  location: 'signature' | 'metadata.sbomAuthorSignature'
  algorithm?: string
  keyId?: string
  publicKeyJwk?: JsonWebKey
}

export interface Detection {
  format: SbomFormat
  specVersion?: string
  embedded?: EmbeddedSignature
  doc?: Record<string, unknown>
  parseError?: string
}

/** Modes understood by the securesbom-verifier WASM build. */
export type VerifyMode =
  | 'cyclonedx-embedded'
  | 'cyclonedx-detached'
  | 'aibom-embedded'
  | 'spdx-detached'

export type WasmCode =
  | 'valid'
  | 'signature_invalid'
  | 'invalid_sbom'
  | 'missing_signature'
  | 'invalid_key'
  | 'invalid_request'
  | 'error'

export interface WasmRequest {
  mode: VerifyMode
  sbom: string
  signature?: string
  publicKeyPem: string
}

export interface WasmResponse {
  valid: boolean
  code: WasmCode
  message: string
  algorithm?: string
}

export type KeyInput =
  | { kind: 'pem'; value: string }
  | { kind: 'jwk'; value: string }
  | { kind: 'keyId'; value: string }

export interface SbomInput {
  sbomText: string
  signatureText?: string
  key?: KeyInput
}

export type KeySource = 'provided' | 'registry' | 'embedded'

export type KeyLookup = 'hit' | 'not_found' | 'error' | 'skipped'

export type KeyType = 'signing' | 'attestation' | 'demo'

export interface Signer {
  keyId?: string
  keyType?: KeyType
  orgName?: string
  orgDomain?: string
}

/**
 * Result tiers separate integrity (the bytes match the signature) from
 * identity (whose key it is). See ADR 0001, D5.
 */
export type Tier =
  | 'registered'
  | 'provided'
  | 'demo'
  | 'self-asserted'
  | 'invalid'
  | 'unsigned'
  | 'needs-key'
  | 'coming-soon'
  | 'unsupported'
  | 'malformed'

/**
 * Why an input the visitor gave could not be used. It only changes the
 * wording; the tier stays one of the tiers above.
 */
export type InputProblem =
  'signature-unreadable' | 'key-unreadable' | 'key-id-not-found'

export interface VerificationOutcome {
  tier: Tier
  format: SbomFormat
  specVersion?: string
  mode?: VerifyMode
  keySource?: KeySource
  keyLookup: KeyLookup
  signer?: Signer
  algorithm?: string
  problem?: InputProblem
  /** Short technical reason from the verifier or the detection step. */
  detail?: string
  durationMs: number
}

/**
 * Contract every artifact verifier implements (ADR 0001, D13). Phase 1 ships
 * only the SBOM verifier; digests and attestations add their own input types.
 */
export interface ArtifactVerifier<I> {
  id: string
  label: string
  verify(input: I): Promise<VerificationOutcome>
}
