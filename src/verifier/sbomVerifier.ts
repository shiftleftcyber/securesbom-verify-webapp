import { detect } from './detect'
import { jwkToPem } from './keys'
import type { RegistryResult } from './registry'
import type { RunVerifier } from './wasmClient'
import type {
  ArtifactVerifier,
  KeyLookup,
  KeySource,
  SbomInput,
  Signer,
  Tier,
  VerificationOutcome,
  VerifyMode,
} from './types'

export interface SbomVerifierDeps {
  runVerifier: RunVerifier
  lookupKey: (keyId: string) => Promise<RegistryResult>
  now?: () => number
}

interface ResolvedKey {
  pem: string
  source: KeySource
  signer?: Signer
}

interface DetachedEnvelope {
  keyId?: string
  publicKey?: JsonWebKey
}

function parseEnvelope(text: string): DetachedEnvelope | undefined {
  try {
    const parsed: unknown = JSON.parse(text)
    if (typeof parsed !== 'object' || parsed === null) return undefined
    const obj = parsed as Record<string, unknown>
    return {
      keyId: typeof obj.keyId === 'string' ? obj.keyId : undefined,
      publicKey:
        typeof obj.publicKey === 'object' && obj.publicKey !== null
          ? (obj.publicKey as JsonWebKey)
          : undefined,
    }
  } catch {
    return undefined
  }
}

export function createSbomVerifier(
  deps: SbomVerifierDeps,
): ArtifactVerifier<SbomInput> {
  const now = deps.now ?? (() => performance.now())

  return {
    id: 'sbom',
    label: 'SBOM',
    async verify(input) {
      const started = now()
      const detection = detect(input.sbomText)
      let keyLookup: KeyLookup = 'skipped'

      const finish = (
        tier: Tier,
        extra: Partial<VerificationOutcome> = {},
      ): VerificationOutcome => ({
        tier,
        format: detection.format,
        specVersion: detection.specVersion,
        keyLookup,
        durationMs: Math.round(now() - started),
        ...extra,
      })

      if (detection.parseError) {
        return finish('malformed', { detail: detection.parseError })
      }
      switch (detection.format) {
        case 'spdx3':
          return finish('coming-soon')
        case 'cyclonedx-xml':
        case 'spdx-tag-value':
        case 'unknown':
          return finish('unsupported')
      }

      const signature = input.signatureText?.trim() || undefined
      let mode: VerifyMode | undefined
      let envelope: DetachedEnvelope | undefined

      if (detection.format === 'cyclonedx') {
        if (signature) {
          envelope = parseEnvelope(signature)
          if (!envelope) {
            return finish('unsupported', {
              detail:
                'Detached CycloneDX signatures are JSON signature objects (JSF), not base64 text.',
            })
          }
          mode = 'cyclonedx-detached'
        } else if (detection.embedded) {
          mode = 'cyclonedx-embedded'
        }
      } else if (detection.format === 'aibom') {
        if (detection.embedded) mode = 'aibom-embedded'
      } else if (detection.format === 'spdx2') {
        if (signature) mode = 'spdx-detached'
      }

      if (!mode) return finish('unsigned')

      const embeddedJwk =
        envelope?.publicKey ?? detection.embedded?.publicKeyJwk
      const documentKeyId = envelope?.keyId ?? detection.embedded?.keyId

      const fromRegistry = async (
        keyId: string,
      ): Promise<ResolvedKey | undefined> => {
        const result = await deps.lookupKey(keyId)
        keyLookup = result.status
        if (result.status !== 'hit') return undefined
        return {
          pem: result.key.publicKeyPem,
          source: 'registry',
          signer: result.key.signer,
        }
      }

      let key: ResolvedKey | undefined
      try {
        if (input.key?.kind === 'pem') {
          key = { pem: input.key.value, source: 'provided' }
        } else if (input.key?.kind === 'jwk') {
          key = {
            pem: await jwkToPem(JSON.parse(input.key.value) as JsonWebKey),
            source: 'provided',
          }
        } else if (input.key?.kind === 'keyId') {
          key = await fromRegistry(input.key.value)
        }
      } catch {
        return finish('needs-key', {
          mode,
          detail: 'The public key you provided could not be read.',
        })
      }

      if (!key && documentKeyId && input.key?.kind !== 'keyId') {
        key = await fromRegistry(documentKeyId)
      }
      if (!key && embeddedJwk) {
        try {
          key = { pem: await jwkToPem(embeddedJwk), source: 'embedded' }
        } catch {
          // An unreadable embedded key is treated like no key.
        }
      }
      if (!key) {
        return finish('needs-key', {
          mode,
          signer: documentKeyId ? { keyId: documentKeyId } : undefined,
        })
      }

      let response
      try {
        response = await deps.runVerifier({
          mode,
          sbom: input.sbomText,
          signature,
          publicKeyPem: key.pem,
        })
      } catch (err) {
        return finish('malformed', {
          mode,
          keySource: key.source,
          detail: err instanceof Error ? err.message : 'Verification failed',
        })
      }

      const common = {
        mode,
        keySource: key.source,
        signer:
          key.signer ?? (documentKeyId ? { keyId: documentKeyId } : undefined),
        detail: response.message,
      }

      switch (response.code) {
        case 'valid': {
          const tier: Tier =
            key.source === 'provided'
              ? 'provided'
              : key.source === 'embedded'
                ? 'self-asserted'
                : key.signer?.keyType === 'demo'
                  ? 'demo'
                  : 'registered'
          return finish(tier, { ...common, algorithm: response.algorithm })
        }
        case 'signature_invalid':
        case 'missing_signature':
          return finish('invalid', common)
        case 'invalid_key':
          return finish('needs-key', common)
        default:
          return finish('malformed', common)
      }
    },
  }
}
