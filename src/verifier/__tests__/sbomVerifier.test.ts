import fs from 'node:fs'
import path from 'node:path'

import { describe, expect, it, vi } from 'vitest'

import type { RegistryResult } from '../registry'
import { createSbomVerifier } from '../sbomVerifier'
import type { WasmRequest, WasmResponse } from '../types'

const fixture = (...p: string[]) =>
  fs.readFileSync(path.join(__dirname, '../../../fixtures', ...p), 'utf8')

const cdxSigned = fixture('registered', 'sample.cdx.signed.json')
const registeredPem = fixture('registered', 'pubkey.pem')
const keyId = JSON.parse(cdxSigned).signature.keyId as string

const valid: WasmResponse = {
  valid: true,
  code: 'valid',
  message: 'ok',
  algorithm: 'ES256',
}
const invalid: WasmResponse = {
  valid: false,
  code: 'signature_invalid',
  message: 'no',
}

function setup({
  response = valid,
  registry = { status: 'not_found' } as RegistryResult,
} = {}) {
  const runVerifier = vi.fn<(req: WasmRequest) => Promise<WasmResponse>>(
    async () => response,
  )
  const lookupKey = vi.fn<(id: string) => Promise<RegistryResult>>(
    async () => registry,
  )
  const verifier = createSbomVerifier({ runVerifier, lookupKey, now: () => 0 })
  return { verifier, runVerifier, lookupKey }
}

const hit = (keyType: 'signing' | 'demo'): RegistryResult => ({
  status: 'hit',
  key: {
    publicKeyPem: registeredPem,
    signer: { keyId, keyType, orgName: 'ShiftLeftCyber Inc.' },
  },
})

describe('createSbomVerifier', () => {
  it('resolves the embedded key id in the registry and reports the signer', async () => {
    const { verifier, lookupKey, runVerifier } = setup({
      registry: hit('signing'),
    })
    const result = await verifier.verify({ sbomText: cdxSigned })

    expect(lookupKey).toHaveBeenCalledWith(keyId)
    expect(runVerifier.mock.calls[0][0]).toMatchObject({
      mode: 'cyclonedx-embedded',
      publicKeyPem: registeredPem,
    })
    expect(result).toMatchObject({
      tier: 'registered',
      keySource: 'registry',
      keyLookup: 'hit',
      signer: { orgName: 'ShiftLeftCyber Inc.' },
    })
  })

  it('flags demo keys', async () => {
    const { verifier } = setup({ registry: hit('demo') })
    expect((await verifier.verify({ sbomText: cdxSigned })).tier).toBe('demo')
  })

  it('falls back to the embedded public key as self-asserted', async () => {
    const { verifier, runVerifier } = setup({
      registry: { status: 'not_found' },
    })
    const result = await verifier.verify({ sbomText: cdxSigned })

    expect(runVerifier.mock.calls[0][0].publicKeyPem).toContain(
      'BEGIN PUBLIC KEY',
    )
    expect(result).toMatchObject({
      tier: 'self-asserted',
      keySource: 'embedded',
    })
  })

  it('prefers a key the visitor provided and skips the registry', async () => {
    const { verifier, lookupKey } = setup()
    const result = await verifier.verify({
      sbomText: cdxSigned,
      key: { kind: 'pem', value: registeredPem },
    })

    expect(lookupKey).not.toHaveBeenCalled()
    expect(result.tier).toBe('provided')
  })

  it('reports tampering as invalid', async () => {
    const { verifier } = setup({ response: invalid, registry: hit('signing') })
    expect((await verifier.verify({ sbomText: cdxSigned })).tier).toBe(
      'invalid',
    )
  })

  it('uses the detached JSF object when one is supplied', async () => {
    const doc = JSON.parse(cdxSigned)
    const signature = JSON.stringify(doc.signature)
    delete doc.signature
    const { verifier, runVerifier } = setup({ registry: hit('signing') })
    await verifier.verify({
      sbomText: JSON.stringify(doc),
      signatureText: signature,
    })

    expect(runVerifier.mock.calls[0][0]).toMatchObject({
      mode: 'cyclonedx-detached',
      signature,
    })
  })

  it.each(['MEUCIQ==', 'dasdasd', '{"algorithm":"ES256"}'])(
    'reports an unreadable detached CycloneDX signature: %s',
    async (signatureText) => {
      const { verifier, runVerifier } = setup()
      const result = await verifier.verify({
        sbomText: cdxSigned,
        signatureText,
      })
      expect(result).toMatchObject({
        tier: 'malformed',
        mode: 'cyclonedx-detached',
        problem: 'signature-unreadable',
      })
      expect(runVerifier).not.toHaveBeenCalled()
    },
  )

  it('reports an unreadable SPDX signature instead of a mismatch', async () => {
    const { verifier, runVerifier } = setup()
    const result = await verifier.verify({
      sbomText: fixture('registered', 'sample.spdx.json'),
      signatureText: 'dasdasd',
      key: { kind: 'pem', value: registeredPem },
    })
    expect(result).toMatchObject({
      tier: 'malformed',
      problem: 'signature-unreadable',
    })
    expect(runVerifier).not.toHaveBeenCalled()
  })

  it('reports a signature the verifier could not decode', async () => {
    const { verifier } = setup({
      response: {
        valid: false,
        code: 'missing_signature',
        message: 'malformed signature object',
      },
      registry: hit('signing'),
    })
    const result = await verifier.verify({ sbomText: cdxSigned })
    expect(result).toMatchObject({
      tier: 'malformed',
      problem: 'signature-unreadable',
      detail: 'malformed signature object',
    })
  })

  it('reports a provided public key the verifier cannot parse', async () => {
    const { verifier, lookupKey } = setup({
      response: {
        valid: false,
        code: 'invalid_key',
        message: 'public key must be PEM encoded',
      },
    })
    const result = await verifier.verify({
      sbomText: cdxSigned,
      key: { kind: 'pem', value: 'fdfsdfd' },
    })
    expect(lookupKey).not.toHaveBeenCalled()
    expect(result).toMatchObject({
      tier: 'needs-key',
      keySource: 'provided',
      problem: 'key-unreadable',
    })
  })

  it('reports an unreadable JWK without calling the verifier', async () => {
    const { verifier, runVerifier } = setup()
    const result = await verifier.verify({
      sbomText: cdxSigned,
      key: { kind: 'jwk', value: '{"kty":"RSA"}' },
    })
    expect(result).toMatchObject({
      tier: 'needs-key',
      problem: 'key-unreadable',
    })
    expect(runVerifier).not.toHaveBeenCalled()
  })

  it('reports a typed key id that is not registered instead of using the embedded key', async () => {
    const { verifier, runVerifier } = setup({
      registry: { status: 'not_found' },
    })
    const result = await verifier.verify({
      sbomText: cdxSigned,
      key: { kind: 'keyId', value: 'fdsfsd' },
    })
    expect(result).toMatchObject({
      tier: 'needs-key',
      keyLookup: 'not_found',
      problem: 'key-id-not-found',
      signer: { keyId: 'fdsfsd' },
    })
    expect(runVerifier).not.toHaveBeenCalled()
  })

  it('treats SPDX without a signature as unsigned and never calls out', async () => {
    const { verifier, lookupKey, runVerifier } = setup()
    const result = await verifier.verify({
      sbomText: fixture('registered', 'sample.spdx.json'),
    })
    expect(result).toMatchObject({
      tier: 'unsigned',
      format: 'spdx2',
      specVersion: '2.3',
    })
    expect(lookupKey).not.toHaveBeenCalled()
    expect(runVerifier).not.toHaveBeenCalled()
  })

  it('asks for a key when an SPDX signature has nothing to verify against', async () => {
    const { verifier } = setup()
    const result = await verifier.verify({
      sbomText: fixture('registered', 'sample.spdx.json'),
      signatureText: fixture('registered', 'sample.spdx.sig'),
    })
    expect(result.tier).toBe('needs-key')
  })

  it('looks up a key id the visitor typed', async () => {
    const { verifier, lookupKey } = setup({ registry: hit('signing') })
    const result = await verifier.verify({
      sbomText: fixture('registered', 'sample.spdx.json'),
      signatureText: fixture('registered', 'sample.spdx.sig'),
      key: { kind: 'keyId', value: keyId },
    })
    expect(lookupKey).toHaveBeenCalledWith(keyId)
    expect(result).toMatchObject({ tier: 'registered', mode: 'spdx-detached' })
  })

  it('marks SPDX 3 as coming soon and XML as unsupported', async () => {
    const { verifier } = setup()
    const spdx3 = JSON.stringify({
      '@context': 'https://spdx.org/rdf/3.0.1/spdx-context.jsonld',
      '@graph': [],
    })
    expect((await verifier.verify({ sbomText: spdx3 })).tier).toBe(
      'coming-soon',
    )
    expect(
      (
        await verifier.verify({
          sbomText:
            '<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.6"/>',
        })
      ).tier,
    ).toBe('unsupported')
  })

  it('reports malformed JSON', async () => {
    const { verifier } = setup()
    expect((await verifier.verify({ sbomText: '{"bomFormat":' })).tier).toBe(
      'malformed',
    )
  })

  it('reports a verifier crash as malformed rather than throwing', async () => {
    const runVerifier = vi.fn(async () => {
      throw new Error('Verification timed out')
    })
    const verifier = createSbomVerifier({
      runVerifier,
      lookupKey: async () => hit('signing'),
      now: () => 0,
    })
    const result = await verifier.verify({ sbomText: cdxSigned })
    expect(result).toMatchObject({
      tier: 'malformed',
      detail: 'Verification timed out',
    })
  })
})
