import fs from 'node:fs'
import path from 'node:path'

import { describe, expect, it } from 'vitest'

import { classifyFile, detect } from '../detect'
import { extractMetadata } from '../metadata'

const fixture = (...p: string[]) =>
  fs.readFileSync(path.join(__dirname, '../../../fixtures', ...p), 'utf8')

describe('detect', () => {
  it('reads the embedded CycloneDX signature', () => {
    const result = detect(fixture('registered', 'sample.cdx.signed.json'))
    expect(result.format).toBe('cyclonedx')
    expect(result.specVersion).toBe('1.6')
    expect(result.embedded).toMatchObject({
      location: 'signature',
      algorithm: 'ES256',
      // Any registered key; the samples are re-signed when the key changes.
      keyId: expect.stringMatching(/^[0-9a-f-]{36}$/),
    })
    expect(result.embedded?.publicKeyJwk?.kty).toBe('EC')
  })

  it('detects AI-SBOM signatures in metadata', () => {
    const result = detect(fixture('formats', 'aibom.signed.json'))
    expect(result.format).toBe('aibom')
    expect(result.embedded?.location).toBe('metadata.sbomAuthorSignature')
  })

  it('detects SPDX 2 and SPDX 3', () => {
    expect(
      detect(fixture('unsigned', 'juice-shop.17.1.1.spdx-2.2.json')),
    ).toMatchObject({
      format: 'spdx2',
      specVersion: '2.2',
    })
    expect(detect(JSON.stringify({ spdxVersion: 'SPDX-3.0' })).format).toBe(
      'spdx3',
    )
  })

  it('recognises formats it cannot verify', () => {
    expect(detect('SPDXVersion: SPDX-2.3\nDataLicense: CC0-1.0').format).toBe(
      'spdx-tag-value',
    )
    expect(detect('{"hello":"world"}').format).toBe('unknown')
    expect(detect('not json').parseError).toBeTruthy()
  })
})

describe('classifyFile', () => {
  it('sorts dropped files into slots', () => {
    expect(classifyFile(fixture('registered', 'pubkey.pem'))).toBe('key')
    expect(classifyFile(fixture('registered', 'sample.spdx.sig'))).toBe(
      'signature',
    )
    expect(classifyFile('{"kty":"EC","crv":"P-256","x":"a","y":"b"}')).toBe(
      'key',
    )
    expect(classifyFile('{"algorithm":"ES256","value":"abc"}')).toBe(
      'signature',
    )
    expect(classifyFile(fixture('registered', 'sample.spdx.json'))).toBe('sbom')
    expect(classifyFile('anything', 'release.sig')).toBe('signature')
  })
})

describe('extractMetadata', () => {
  it('counts CycloneDX structure without names', () => {
    const text = fixture('unsigned', 'sample-1.5.cdx.json')
    const meta = extractMetadata(detect(text), text.length)
    expect(meta.format).toBe('cyclonedx')
    expect(meta.spec_version).toBe('1.5')
    expect(meta.component_count).toBeGreaterThan(0)
    expect(meta.ecosystems.npm).toBeGreaterThan(0)
    expect(Object.keys(meta).sort()).toEqual([
      'component_count',
      'dependency_count',
      'ecosystems',
      'format',
      'generator_tools',
      'has_licenses',
      'license_ids',
      'service_count',
      'size_bytes',
      'spec_version',
    ])
    const serialized = JSON.stringify(meta)
    for (const component of JSON.parse(text).components) {
      expect(serialized).not.toContain(`"${component.name}"`)
    }
  })

  it('reads SPDX packages, purls and generator tools', () => {
    const text = fixture('unsigned', 'juice-shop.17.1.1.spdx-2.3.json')
    const meta = extractMetadata(detect(text), text.length)
    expect(meta.component_count).toBeGreaterThan(100)
    expect(meta.ecosystems.maven).toBe(5)
    expect(meta.dependency_count).toBeGreaterThan(0)
  })

  it('splits license expressions into SPDX ids', () => {
    const doc = {
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      components: [
        { licenses: [{ expression: '(MIT OR Apache-2.0) AND BSD-3-Clause' }] },
        {
          licenses: [
            { license: { id: 'ISC' } },
            { license: { name: 'Custom licence text' } },
          ],
        },
      ],
    }
    const meta = extractMetadata(detect(JSON.stringify(doc)), 0)
    expect(meta.license_ids).toEqual([
      'Apache-2.0',
      'BSD-3-Clause',
      'ISC',
      'MIT',
    ])
  })
})
