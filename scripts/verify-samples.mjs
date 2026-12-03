// Verifies every gallery sample with the pinned WASM verifier in Node and
// checks the outcome matches what the sample is meant to teach.
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const publicDir = path.join(root, 'public')
const verifierDir = path.join(publicDir, 'verifier')

await import(path.join(verifierDir, 'wasm_exec.js'))
const go = new globalThis.Go()
const { instance } = await WebAssembly.instantiate(
  fs.readFileSync(path.join(verifierDir, 'securesbom-verifier.wasm')),
  go.importObject,
)
go.run(instance)

const read = (rel) => fs.readFileSync(path.join(publicDir, rel), 'utf8')
const { samples } = JSON.parse(read('samples/manifest.json'))

const expectedCode = {
  registered: 'valid',
  provided: 'valid',
  demo: 'valid',
  'self-asserted': 'valid',
  invalid: 'signature_invalid',
  unsigned: 'missing_signature',
}

let failures = 0
for (const sample of samples) {
  const response = JSON.parse(
    globalThis.securesbomVerifier.verify(
      JSON.stringify({
        mode: sample.mode,
        sbom: read(sample.files.sbom),
        signature: sample.files.signature
          ? read(sample.files.signature)
          : undefined,
        publicKeyPem: read(sample.testKey),
      }),
    ),
  )
  try {
    assert.equal(response.code, expectedCode[sample.expect])
    console.log(`ok   ${sample.id} (${response.code})`)
  } catch {
    failures++
    console.error(
      `FAIL ${sample.id}: expected ${expectedCode[sample.expect]}, got ${response.code}: ${response.message}`,
    )
  }
}

if (failures > 0) process.exit(1)
console.log(`All ${samples.length} samples verified as expected.`)
process.exit(0)
