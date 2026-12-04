// Provides the securesbom-verifier WebAssembly build in public/verifier/.
//
//   node scripts/verifier.mjs fetch  download the release pinned in verifier.lock.json
//                                    and check its SHA-256 digests
//   node scripts/verifier.mjs pin    record the digests of the release named in
//                                    verifier.lock.json (review the diff before committing)
//   node scripts/verifier.mjs build  build from a local checkout
//                                    (VERIFIER_SRC, default ../securesbom-verifier)
import { createHash } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const lockPath = path.join(root, 'verifier.lock.json')
const outDir = path.join(root, 'public', 'verifier')
const localMarker = path.join(outDir, '.local-build')

const lock = JSON.parse(fs.readFileSync(lockPath, 'utf8'))
const sha256 = (buf) => createHash('sha256').update(buf).digest('hex')
// Release asset names that differ from the local file name.
const assetUrl = (file) =>
  `https://github.com/${lock.repository}/releases/download/${lock.version}/${lock.assets?.[file] ?? file}`

async function download(file) {
  const res = await fetch(assetUrl(file), { redirect: 'follow' })
  if (!res.ok) {
    throw new Error(`download ${file} from ${lock.version}: HTTP ${res.status}`)
  }
  return Buffer.from(await res.arrayBuffer())
}

async function fetchPinned() {
  if (fs.existsSync(localMarker) && !process.env.CI) {
    console.warn(
      `Using the locally built verifier in public/verifier (${fs.readFileSync(localMarker, 'utf8').trim()}).`,
    )
    return
  }

  const unpinned = Object.entries(lock.files).filter(([, digest]) => !digest)
  if (unpinned.length > 0) {
    throw new Error(
      `verifier.lock.json has no digest for ${unpinned.map(([f]) => f).join(', ')}. ` +
        `Run "npm run verifier:build" for local development, or "node scripts/verifier.mjs pin" once ${lock.version} is released.`,
    )
  }

  fs.mkdirSync(outDir, { recursive: true })
  for (const [file, expected] of Object.entries(lock.files)) {
    const target = path.join(outDir, file)
    if (fs.existsSync(target) && sha256(fs.readFileSync(target)) === expected) {
      continue
    }
    const data = await download(file)
    const actual = sha256(data)
    if (actual !== expected) {
      throw new Error(
        `${file}: SHA-256 mismatch (expected ${expected}, got ${actual})`,
      )
    }
    fs.writeFileSync(target, data)
  }
  fs.rmSync(localMarker, { force: true })
  console.log(`securesbom-verifier ${lock.version} ready in public/verifier`)
}

async function pin() {
  for (const file of Object.keys(lock.files)) {
    lock.files[file] = sha256(await download(file))
  }
  fs.writeFileSync(lockPath, `${JSON.stringify(lock, null, 2)}\n`)
  console.log(`Pinned ${lock.version}. Review and commit verifier.lock.json.`)
}

function buildLocal() {
  const src = path.resolve(
    root,
    process.env.VERIFIER_SRC || path.join('..', 'securesbom-verifier'),
  )
  if (!fs.existsSync(path.join(src, 'cmd', 'securesbom-verifier-wasm'))) {
    throw new Error(
      `${src} has no cmd/securesbom-verifier-wasm. Point VERIFIER_SRC at a securesbom-verifier checkout with WASM support.`,
    )
  }
  const revision = execFileSync('git', ['rev-parse', '--short', 'HEAD'], {
    cwd: src,
  })
    .toString()
    .trim()
  fs.mkdirSync(outDir, { recursive: true })
  execFileSync(
    'make',
    ['build-wasm', `WASM_DIR=${outDir}`, `WASM_VERSION=local-${revision}`],
    { cwd: src, stdio: 'inherit' },
  )
  fs.writeFileSync(localMarker, `local build of ${src} at ${revision}\n`)
  console.log(`Built securesbom-verifier from ${src} (${revision})`)
}

const commands = { fetch: fetchPinned, pin, build: buildLocal }
const command = commands[process.argv[2]]
if (!command) {
  console.error('usage: node scripts/verifier.mjs <fetch|pin|build>')
  process.exit(2)
}
try {
  await command()
} catch (err) {
  console.error(err.message)
  process.exit(1)
}
