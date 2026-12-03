import { describe, expect, it, vi } from 'vitest'

import { jwkToPem } from '../keys'
import { lookupKey } from '../registry'

const response = (status: number, body: unknown = {}) =>
  new Response(JSON.stringify(body), { status })

describe('lookupKey', () => {
  it('returns the PEM and signer for a registered key', async () => {
    const fetchImpl = vi.fn(async () =>
      response(200, {
        id: 'b28a8abe-a794-4221-8e9c-f13c5fe39844',
        key_type: 'signing',
        public_key_pem: 'PEM',
        organization: { name: 'ShiftLeftCyber Inc.' },
      }),
    )
    const result = await lookupKey('b28a8abe-a794-4221-8e9c-f13c5fe39844', {
      baseUrl: 'https://api.example',
      fetchImpl,
    })

    expect(fetchImpl).toHaveBeenCalledWith(
      'https://api.example/api/v1/public/keys/b28a8abe-a794-4221-8e9c-f13c5fe39844?expand=organization',
      expect.objectContaining({ credentials: 'omit' }),
    )
    expect(result).toEqual({
      status: 'hit',
      key: {
        publicKeyPem: 'PEM',
        signer: {
          keyId: 'b28a8abe-a794-4221-8e9c-f13c5fe39844',
          keyType: 'signing',
          orgName: 'ShiftLeftCyber Inc.',
          orgDomain: undefined,
        },
      },
    })
  })

  it('maps 404 to not_found and other failures to error', async () => {
    expect(
      await lookupKey('abc-123', { fetchImpl: async () => response(404) }),
    ).toEqual({
      status: 'not_found',
    })
    expect(
      (await lookupKey('abc-123', { fetchImpl: async () => response(500) }))
        .status,
    ).toBe('error')
    expect(
      (
        await lookupKey('abc-123', {
          fetchImpl: async () => {
            throw new TypeError('Failed to fetch')
          },
        })
      ).status,
    ).toBe('error')
  })

  it('never sends values that are not key ids', async () => {
    const fetchImpl = vi.fn()
    expect(await lookupKey('../../etc/passwd', { fetchImpl })).toEqual({
      status: 'not_found',
    })
    expect(fetchImpl).not.toHaveBeenCalled()
  })
})

describe('jwkToPem', () => {
  it('converts an EC P-256 JWK to SPKI PEM', async () => {
    const pem = await jwkToPem({
      kty: 'EC',
      crv: 'P-256',
      x: 'gyF2yWrfKgdMGM-l6IqU04xY6nRi3ltJCmZK1-q-K68',
      y: 'FzjW3iOqvUQ9jePuzLUI3XndAhAUqn564oFzQCm3p5k',
    })
    expect(pem).toContain(
      'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEgyF2yWrfKgdMGM+l6IqU04xY6nRi\n3ltJCmZK1+q+K68XONbeI6q9RD2N4+7MtQjded0CEBSqfnrigXNAKbenmQ==',
    )
  })

  it('rejects unsupported key types', async () => {
    await expect(jwkToPem({ kty: 'RSA', n: 'x', e: 'AQAB' })).rejects.toThrow()
  })
})
