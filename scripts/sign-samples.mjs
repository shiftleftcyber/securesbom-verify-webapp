// Signs the gallery's source SBOMs with this site's registered SecureSBOM key
// and writes them to fixtures/registered/. Run it when the key or the sources
// change, then run `npm run samples:generate` and `npm run samples:verify`,
// and commit fixtures/ and public/samples/.
//
//   SECURE_SBOM_API_URL=...          SecureSBOM API base URL (production)
//   SECURE_SBOM_API_KEY=...          API key of the account that owns the key
//   SECURE_SBOM_SIGNING_KEY_ID=...   registered signing key id
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const unsignedDir = path.join(root, 'fixtures', 'unsigned')
const outDir = path.join(root, 'fixtures', 'registered')

const required = [
  'SECURE_SBOM_API_URL',
  'SECURE_SBOM_API_KEY',
  'SECURE_SBOM_SIGNING_KEY_ID',
]
const missing = required.filter((name) => !process.env[name])
if (missing.length) {
  console.error(`Missing ${missing.join(', ')}.`)
  process.exit(2)
}
const apiUrl = process.env.SECURE_SBOM_API_URL.replace(/\/+$/, '')
const apiKey = process.env.SECURE_SBOM_API_KEY
const keyId = process.env.SECURE_SBOM_SIGNING_KEY_ID

async function sign(sbom) {
  const res = await fetch(`${apiUrl}/api/v2/sbom/sign`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-API-Key': apiKey },
    body: JSON.stringify({
      key_id: keyId,
      sbom,
      detached: false,
      pretty: true,
    }),
  })
  if (!res.ok) throw new Error(`sign: HTTP ${res.status} ${await res.text()}`)
  return res.json()
}

const write = (name, text) => fs.writeFileSync(path.join(outDir, name), text)
const readUnsigned = (name) =>
  fs.readFileSync(path.join(unsignedDir, name), 'utf8')

// The verdict shows whatever the registry says about this key, so check it
// before signing anything.
const keyRes = await fetch(
  `${apiUrl}/api/v1/public/keys/${encodeURIComponent(keyId)}?expand=organization`,
)
if (!keyRes.ok) throw new Error(`public key: HTTP ${keyRes.status}`)
const publicKey = await keyRes.json()
if (publicKey.key_type !== 'signing') {
  throw new Error(
    `Key ${keyId} is a "${publicKey.key_type}" key; the samples need a signing key.`,
  )
}
const org = publicKey.organization
console.log(
  `Signing as ${org?.name ?? 'unknown organisation'} (${org?.domain ?? 'no domain'}) with key ${keyId}`,
)

fs.mkdirSync(outDir, { recursive: true })
write('pubkey.pem', publicKey.public_key_pem)

const cdx = await sign(JSON.parse(readUnsigned('sample-1.6.cdx.json')))
write('sample.cdx.signed.json', `${JSON.stringify(cdx.signed_sbom, null, 2)}\n`)
console.log('Signed sample.cdx.signed.json (CycloneDX, embedded)')

// Signatures cover the canonical form, so the source is published as is.
const spdxText = readUnsigned('sample-2.3.spdx.json')
const spdx = await sign(JSON.parse(spdxText))
write('sample.spdx.json', spdxText)
write('sample.spdx.sig', `${spdx.signature_b64}\n`)
console.log('Signed sample.spdx.json (SPDX, detached)')
