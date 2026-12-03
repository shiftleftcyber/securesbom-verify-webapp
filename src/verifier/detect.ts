import type { Detection, EmbeddedSignature, SbomFormat } from './types'

type Json = Record<string, unknown>

const isObject = (value: unknown): value is Json =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

function readSignature(
  value: unknown,
  location: EmbeddedSignature['location'],
): EmbeddedSignature | undefined {
  if (!isObject(value)) return undefined
  const algorithm =
    typeof value.algorithm === 'string'
      ? value.algorithm
      : typeof value.alg === 'string'
        ? value.alg
        : undefined
  return {
    location,
    algorithm,
    keyId: typeof value.keyId === 'string' ? value.keyId : undefined,
    publicKeyJwk: isObject(value.publicKey)
      ? (value.publicKey as JsonWebKey)
      : undefined,
  }
}

function isSpdx3(doc: Json): boolean {
  const context = doc['@context']
  const contexts = Array.isArray(context) ? context : [context]
  if (
    contexts.some((c) => typeof c === 'string' && c.includes('spdx.org/rdf/3'))
  ) {
    return true
  }
  return (
    typeof doc.spdxVersion === 'string' && doc.spdxVersion.startsWith('SPDX-3')
  )
}

/** Identifies the document format without trusting or verifying anything. */
export function detect(text: string): Detection {
  const trimmed = text.trimStart()

  if (trimmed.startsWith('<')) {
    return {
      format: trimmed.includes('cyclonedx') ? 'cyclonedx-xml' : 'unknown',
    }
  }
  if (/^SPDXVersion:/m.test(trimmed.slice(0, 2000))) {
    return { format: 'spdx-tag-value' }
  }

  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch (err) {
    return {
      format: 'unknown',
      parseError: err instanceof Error ? err.message : 'Invalid JSON',
    }
  }
  if (!isObject(parsed)) {
    return { format: 'unknown', parseError: 'Expected a JSON object' }
  }
  const doc = parsed

  if (isSpdx3(doc)) {
    return { format: 'spdx3', specVersion: '3', doc }
  }
  if (typeof doc.spdxVersion === 'string') {
    return {
      format: 'spdx2',
      specVersion: doc.spdxVersion.replace(/^SPDX-/, ''),
      doc,
    }
  }
  if (doc.bomFormat === 'CycloneDX') {
    return {
      format: 'cyclonedx',
      specVersion:
        typeof doc.specVersion === 'string' ? doc.specVersion : undefined,
      embedded: readSignature(doc.signature, 'signature'),
      doc,
    }
  }
  const metadata = doc.metadata
  if (
    typeof doc.schemaVersion === 'string' &&
    isObject(metadata) &&
    ('models' in doc || 'sbomAuthorSignature' in metadata || 'system' in doc)
  ) {
    return {
      format: 'aibom',
      specVersion: doc.schemaVersion,
      embedded: readSignature(
        metadata.sbomAuthorSignature,
        'metadata.sbomAuthorSignature',
      ),
      doc,
    }
  }
  return { format: 'unknown', doc }
}

export const formatLabel: Record<SbomFormat, string> = {
  cyclonedx: 'CycloneDX',
  aibom: 'AI-SBOM',
  spdx2: 'SPDX',
  spdx3: 'SPDX 3',
  'cyclonedx-xml': 'CycloneDX XML',
  'spdx-tag-value': 'SPDX tag-value',
  unknown: 'Unknown format',
}

export type DroppedFileKind = 'sbom' | 'signature' | 'key'

/**
 * Sorts a dropped or pasted file into the SBOM, signature or key slot.
 * Detached CycloneDX signatures are JSF objects; detached SPDX signatures are
 * base64 text; keys are PEM or JWK.
 */
export function classifyFile(text: string, name = ''): DroppedFileKind {
  const trimmed = text.trim()
  const lower = name.toLowerCase()

  if (trimmed.includes('-----BEGIN PUBLIC KEY-----')) return 'key'
  if (/\.(sig|signature)$/.test(lower)) return 'signature'
  if (/^[A-Za-z0-9+/_=-]+$/.test(trimmed) && trimmed.length < 1024) {
    return 'signature'
  }

  try {
    const parsed: unknown = JSON.parse(trimmed)
    if (isObject(parsed)) {
      if (typeof parsed.kty === 'string') return 'key'
      if (
        typeof parsed.value === 'string' &&
        (typeof parsed.algorithm === 'string' || typeof parsed.alg === 'string')
      ) {
        return 'signature'
      }
    }
  } catch {
    // Not JSON: fall through.
  }
  return 'sbom'
}
