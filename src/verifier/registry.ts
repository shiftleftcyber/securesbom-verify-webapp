import { isPlausibleKeyId } from './keys'
import type { KeyType, Signer } from './types'

export interface RegistryKey {
  publicKeyPem: string
  signer: Signer
}

export type RegistryResult =
  | { status: 'hit'; key: RegistryKey }
  | { status: 'not_found' }
  | { status: 'error'; reason: string }

const KEY_TYPES = new Set<KeyType>(['signing', 'attestation', 'demo'])

export function registryBaseUrl(): string {
  return (import.meta.env.VITE_SECURE_SBOM_API_URL || '/registry').replace(
    /\/+$/,
    '',
  )
}

interface PublicKeyResponse {
  id?: string
  key_type?: string
  public_key_pem?: string
  organization?: { name?: string; domain?: string }
}

/**
 * Fetches a public key from the SecureSBOM key registry. Only the key id
 * leaves the browser.
 */
export async function lookupKey(
  keyId: string,
  { baseUrl = registryBaseUrl(), timeoutMs = 8000, fetchImpl = fetch } = {},
): Promise<RegistryResult> {
  const id = keyId.trim()
  if (!isPlausibleKeyId(id)) return { status: 'not_found' }

  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), timeoutMs)
  try {
    const res = await fetchImpl(
      `${baseUrl}/api/v1/public/keys/${encodeURIComponent(id)}?expand=organization`,
      { signal: controller.signal, credentials: 'omit' },
    )
    if (res.status === 404 || res.status === 400) return { status: 'not_found' }
    if (!res.ok) return { status: 'error', reason: `HTTP ${res.status}` }

    const body = (await res.json()) as PublicKeyResponse
    if (typeof body.public_key_pem !== 'string' || !body.public_key_pem) {
      return { status: 'error', reason: 'Response had no public key' }
    }
    const keyType = KEY_TYPES.has(body.key_type as KeyType)
      ? (body.key_type as KeyType)
      : undefined
    return {
      status: 'hit',
      key: {
        publicKeyPem: body.public_key_pem,
        signer: {
          keyId: body.id ?? id,
          keyType,
          orgName: body.organization?.name || undefined,
          orgDomain: body.organization?.domain || undefined,
        },
      },
    }
  } catch (err) {
    return {
      status: 'error',
      reason: err instanceof Error ? err.message : 'Network error',
    }
  } finally {
    clearTimeout(timer)
  }
}

const cache = new Map<string, Promise<RegistryResult>>()

/**
 * lookupKey with a per-page cache, so editing a document does not re-query
 * the registry on every keystroke. Errors are not cached and are retried.
 */
export function cachedLookupKey(keyId: string): Promise<RegistryResult> {
  const id = keyId.trim()
  const cached = cache.get(id)
  if (cached) return cached
  const pending = lookupKey(id).then((result) => {
    if (result.status === 'error') cache.delete(id)
    return result
  })
  cache.set(id, pending)
  return pending
}
