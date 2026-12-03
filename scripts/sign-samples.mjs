// Signs the unsigned fixtures with the shared SecureSBOM demo key through the
// SecureSBOM API and writes them to fixtures/demo/. Run it when the sample set
// changes, then run `npm run samples:generate` and commit both directories.
//
//   SECURESBOM_API_KEY=...            API key for an organisation that may use the demo key
//   SECURESBOM_DEMO_KEY_ID=...        shared demo key id
//   SECURESBOM_API_URL=...            optional, defaults to the production gateway
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const unsignedDir = path.join(root, 'fixtures', 'unsigned')
const outDir = path.join(root, 'fixtures', 'demo')

const apiUrl = (
  process.env.SECURESBOM_API_URL ||
  'https://secure-sbom-api-prod-gateway-dhncnyq8.uc.gateway.dev'
).replace(/\/+$/, '')
const apiKey = process.env.SECURESBOM_API_KEY
const keyId = process.env.SECURESBOM_DEMO_KEY_ID

if (!apiKey || !keyId) {
  console.error('SECURESBOM_API_KEY and SECURESBOM_DEMO_KEY_ID are required.')
  process.exit(2)
}

async function sign(sbom, detached) {
  const res = await fetch(`${apiUrl}/api/v2/sbom/sign`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-API-Key': apiKey },
    body: JSON.stringify({ key_id: keyId, sbom, detached, pretty: true }),
  })
  if (!res.ok) throw new Error(`sign: HTTP ${res.status} ${await res.text()}`)
  return res.json()
}

const write = (name, value) =>
  fs.writeFileSync(
    path.join(outDir, name),
    typeof value === 'string' ? value : `${JSON.stringify(value, null, 2)}\n`,
  )

fs.rmSync(outDir, { recursive: true, force: true })
fs.mkdirSync(outDir, { recursive: true })

const keyRes = await fetch(
  `${apiUrl}/api/v1/public/keys/${encodeURIComponent(keyId)}`,
)
if (!keyRes.ok) throw new Error(`public key: HTTP ${keyRes.status}`)
const publicKey = await keyRes.json()
write('pubkey.pem', publicKey.public_key_pem)

const index = { keyId, keyType: publicKey.key_type, samples: [] }

for (const file of fs.readdirSync(unsignedDir).sort()) {
  if (!file.endsWith('.json')) continue
  const sbom = JSON.parse(fs.readFileSync(path.join(unsignedDir, file), 'utf8'))
  const base = file.replace(/\.json$/, '')

  if (typeof sbom.spdxVersion === 'string') {
    const res = await sign(sbom, false)
    write(`${base}.json`, sbom)
    write(`${base}.sig`, `${res.signature_b64}\n`)
    index.samples.push({
      source: file,
      kind: 'spdx-detached',
      sbom: `${base}.json`,
      signature: `${base}.sig`,
    })
  } else {
    const embedded = await sign(sbom, false)
    write(`${base}.signed.json`, embedded.signed_sbom)
    index.samples.push({
      source: file,
      kind: 'cyclonedx-embedded',
      sbom: `${base}.signed.json`,
    })

    const detached = await sign(sbom, true)
    write(`${base}.json`, sbom)
    write(`${base}.jsf.json`, detached.signed_sbom)
    index.samples.push({
      source: file,
      kind: 'cyclonedx-detached',
      sbom: `${base}.json`,
      signature: `${base}.jsf.json`,
    })
  }
  console.log(`signed ${file}`)
}

write('index.json', index)
console.log(`Wrote ${index.samples.length} demo-key samples to fixtures/demo`)
