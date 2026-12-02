// Builds the sample gallery in public/samples/ from fixtures/.
//
// - fixtures/registered/: real signatures by ShiftLeftCyber's registered key
//   (from securesbom-verifier's offline samples).
// - fixtures/demo/: signatures by the shared demo key (scripts/sign-samples.mjs).
// - Lesson samples are derived from those. The "self-asserted" lesson is signed
//   here with a throwaway key so it can never resolve in the key registry; that
//   signing code is test tooling only and is checked by the real verifier in
//   `npm run samples:verify`.
import { generateKeyPairSync, randomUUID, sign } from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

import canonicalize from 'canonicalize'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const fixtures = path.join(root, 'fixtures')
const outDir = path.join(root, 'public', 'samples')

const read = (...p) => fs.readFileSync(path.join(fixtures, ...p), 'utf8')
const readJson = (...p) => JSON.parse(read(...p))
const pretty = (value) => `${JSON.stringify(value, null, 2)}\n`

fs.rmSync(outDir, { recursive: true, force: true })
fs.mkdirSync(outDir, { recursive: true })

const samples = []

/**
 * @param {object} sample
 * @param {string} sample.id
 * @param {string} sample.group      "Signed SBOMs" | "Lessons" | "Demo key"
 * @param {string} sample.title
 * @param {string} sample.lesson     one line: what this teaches
 * @param {string} sample.expect     expected tier
 * @param {string} sample.sbom       file content
 * @param {string} [sample.signature]
 * @param {string} [sample.key]      PEM the visitor is given as "their" key
 * @param {string} [sample.keyId]    SecureSBOM key id the visitor is given
 * @param {string} sample.testKey    PEM the offline test uses
 * @param {string} sample.mode       verifier mode
 * @param {string[]} sample.tags
 */
function add(sample) {
  const dir = path.join(outDir, sample.id)
  fs.mkdirSync(dir)
  const files = { sbom: `samples/${sample.id}/sbom.json` }
  fs.writeFileSync(path.join(dir, 'sbom.json'), sample.sbom)
  if (sample.signature) {
    const name = sample.signature.trim().startsWith('{')
      ? 'signature.jsf.json'
      : 'signature.sig'
    fs.writeFileSync(path.join(dir, name), sample.signature)
    files.signature = `samples/${sample.id}/${name}`
  }
  if (sample.key) {
    fs.writeFileSync(path.join(dir, 'public-key.pem'), sample.key)
    files.key = `samples/${sample.id}/public-key.pem`
  }
  fs.writeFileSync(path.join(dir, 'test-key.pem'), sample.testKey)
  samples.push({
    id: sample.id,
    group: sample.group,
    title: sample.title,
    lesson: sample.lesson,
    expect: sample.expect,
    mode: sample.mode,
    tags: sample.tags,
    keyId: sample.keyId,
    files,
    testKey: `samples/${sample.id}/test-key.pem`,
  })
}

// --- Registered signer: ShiftLeftCyber Inc. -------------------------------
const registeredKey = read('registered', 'pubkey.pem')
const cdxSigned = read('registered', 'sample.cdx.signed.json')
const cdxDoc = JSON.parse(cdxSigned)
const registeredKeyId = cdxDoc.signature.keyId

add({
  id: 'cyclonedx-embedded',
  group: 'Signed SBOMs',
  title: 'CycloneDX 1.6, embedded signature',
  lesson:
    'The signature travels inside the SBOM and names its key, so the signer can be looked up.',
  expect: 'registered',
  mode: 'cyclonedx-embedded',
  tags: ['CycloneDX', 'Embedded'],
  sbom: cdxSigned,
  testKey: registeredKey,
})

const { signature: cdxEnvelope, ...cdxUnsigned } = cdxDoc
add({
  id: 'cyclonedx-detached',
  group: 'Signed SBOMs',
  title: 'CycloneDX 1.6, detached signature',
  lesson:
    'The SBOM stays untouched; the JSON signature object is shipped next to it.',
  expect: 'registered',
  mode: 'cyclonedx-detached',
  tags: ['CycloneDX', 'Detached'],
  sbom: pretty(cdxUnsigned),
  signature: pretty(cdxEnvelope),
  testKey: registeredKey,
})

add({
  id: 'aibom-embedded',
  group: 'Signed SBOMs',
  title: 'AI-SBOM, embedded signature',
  lesson:
    'AI-SBOMs carry the author signature in metadata.sbomAuthorSignature.',
  expect: 'registered',
  mode: 'aibom-embedded',
  tags: ['AI-SBOM', 'Embedded'],
  sbom: read('registered', 'sample.aibom.signed.json'),
  testKey: registeredKey,
})

add({
  id: 'spdx-detached',
  group: 'Signed SBOMs',
  title: 'SPDX 2.3, detached signature',
  lesson:
    'SPDX has no signature field, so the signature is a separate file. You supply the key or key id.',
  expect: 'registered',
  mode: 'spdx-detached',
  tags: ['SPDX', 'Detached'],
  sbom: read('registered', 'sample.spdx.json'),
  signature: read('registered', 'sample.spdx.sig'),
  keyId: registeredKeyId,
  testKey: registeredKey,
})

// --- Lessons ---------------------------------------------------------------
const reverseKeys = (value) => {
  if (Array.isArray(value)) return value.map(reverseKeys)
  if (value && typeof value === 'object') {
    return Object.fromEntries(
      Object.entries(value)
        .reverse()
        .map(([k, v]) => [k, reverseKeys(v)]),
    )
  }
  return value
}
add({
  id: 'lesson-reformatted',
  group: 'Lessons',
  title: 'Reformatted, still valid',
  lesson:
    'Whitespace and key order changed after signing. Canonicalization (RFC 8785) means the signature still holds.',
  expect: 'registered',
  mode: 'cyclonedx-embedded',
  tags: ['Canonicalization'],
  sbom: `${JSON.stringify(reverseKeys(cdxDoc), null, 4)}\n`,
  testKey: registeredKey,
})

const tampered = structuredClone(cdxDoc)
tampered.components[0].version = `${tampered.components[0].version ?? '1.0.0'}-patched`
add({
  id: 'lesson-tampered',
  group: 'Lessons',
  title: 'Tampered after signing',
  lesson:
    'One component version was changed after signing. Any content change breaks the signature.',
  expect: 'invalid',
  mode: 'cyclonedx-embedded',
  tags: ['Tampering'],
  sbom: pretty(tampered),
  testKey: registeredKey,
})

add({
  id: 'lesson-unsigned',
  group: 'Lessons',
  title: 'Unsigned SBOM',
  lesson:
    'Nothing proves who produced this SBOM or that it was not changed on the way to you.',
  expect: 'unsigned',
  mode: 'cyclonedx-embedded',
  tags: ['Unsigned'],
  sbom: pretty(cdxUnsigned),
  testKey: registeredKey,
})

const otherKey = generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
const otherKeyPem = otherKey.publicKey.export({ type: 'spki', format: 'pem' })
add({
  id: 'lesson-wrong-key',
  group: 'Lessons',
  title: 'Wrong public key',
  lesson:
    'The SBOM and signature are intact, but the key you were given is not the one that signed it.',
  expect: 'invalid',
  mode: 'spdx-detached',
  tags: ['Keys'],
  sbom: read('registered', 'sample.spdx.json'),
  signature: read('registered', 'sample.spdx.sig'),
  key: otherKeyPem,
  testKey: otherKeyPem,
})

const selfKey = generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
const selfDoc = readJson('unsigned', 'sample-1.7.cdx.json')
selfDoc.signature = {
  algorithm: 'ES256',
  keyId: randomUUID(),
  publicKey: selfKey.publicKey.export({ format: 'jwk' }),
}
const selfValue = sign(
  'sha256',
  Buffer.from(canonicalize(selfDoc)),
  selfKey.privateKey,
)
selfDoc.signature.value = selfValue.toString('base64url')
add({
  id: 'lesson-self-asserted',
  group: 'Lessons',
  title: 'Self-asserted key',
  lesson:
    'The signature checks out, but only against a key embedded in the document. An attacker could swap both.',
  expect: 'self-asserted',
  mode: 'cyclonedx-embedded',
  tags: ['Keys'],
  sbom: pretty(selfDoc),
  testKey: selfKey.publicKey.export({ type: 'spki', format: 'pem' }),
})

// --- Demo key (optional, produced by scripts/sign-samples.mjs) --------------
const demoIndexPath = path.join(fixtures, 'demo', 'index.json')
if (fs.existsSync(demoIndexPath)) {
  const demo = JSON.parse(fs.readFileSync(demoIndexPath, 'utf8'))
  const demoKey = read('demo', 'pubkey.pem')
  for (const s of demo.samples) {
    const sbomText = read('demo', s.sbom)
    const doc = JSON.parse(sbomText)
    const version = doc.specVersion ?? doc.spdxVersion?.replace('SPDX-', '')
    const format = doc.spdxVersion ? 'SPDX' : 'CycloneDX'
    const style = s.kind.endsWith('detached') ? 'detached' : 'embedded'
    add({
      id: `demo-${s.sbom.replace(/\.(signed\.)?json$/, '')}-${style}`.toLowerCase(),
      group: 'Demo key',
      title: `${format} ${version}, ${style}`,
      lesson:
        'Signed with the public demo key: the math is valid, but anyone can sign with this key.',
      expect: 'demo',
      mode: s.kind,
      tags: [
        format,
        style === 'detached' ? 'Detached' : 'Embedded',
        'Demo key',
      ],
      sbom: sbomText,
      signature: s.signature ? read('demo', s.signature) : undefined,
      keyId: s.kind === 'spdx-detached' ? demo.keyId : undefined,
      testKey: demoKey,
    })
  }
}

fs.writeFileSync(path.join(outDir, 'manifest.json'), pretty({ samples }))
console.log(`Wrote ${samples.length} samples to public/samples`)
