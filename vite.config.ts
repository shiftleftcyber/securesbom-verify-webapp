import fs from 'node:fs'
import { fileURLToPath, URL } from 'node:url'

import tailwindcss from '@tailwindcss/vite'
import vue from '@vitejs/plugin-vue'
import { defineConfig, loadEnv } from 'vite'

// With a CDN base URL, the worker loads the WASM pinned in verifier.lock.json
// from <base>sha256/<digest>.wasm (where the deploy publishes it) and the
// browser checks it against that digest. Without one it loads the file in
// public/verifier/, which may be a local build.
function pinnedWasm(cdnUrl: string | undefined) {
  if (!cdnUrl) return null
  const lock = JSON.parse(
    fs.readFileSync(new URL('./verifier.lock.json', import.meta.url), 'utf8'),
  )
  const digest: string | null = lock.files['securesbom-verifier.wasm']
  if (!digest) {
    throw new Error(
      'VITE_VERIFIER_CDN_URL is set but verifier.lock.json has no digest for securesbom-verifier.wasm',
    )
  }
  const base = cdnUrl.endsWith('/') ? cdnUrl : `${cdnUrl}/`
  return {
    url: new URL(`sha256/${digest}.wasm`, base).href,
    integrity: `sha256-${Buffer.from(digest, 'hex').toString('base64')}`,
  }
}

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '')
  // The key registry does not send CORS headers for localhost, so the dev
  // server proxies it. Production calls the registry directly.
  const registryTarget =
    env.DEV_SECURE_SBOM_API_TARGET ||
    'https://secure-sbom-api-prod-gateway-dhncnyq8.uc.gateway.dev'

  return {
    plugins: [vue(), tailwindcss()],
    define: {
      __VERIFIER_WASM__: JSON.stringify(pinnedWasm(env.VITE_VERIFIER_CDN_URL)),
    },
    resolve: {
      alias: {
        '@': fileURLToPath(new URL('./src', import.meta.url)),
      },
    },
    worker: {
      format: 'es',
    },
    server: {
      proxy: {
        ...(env.DEV_INGEST_TARGET
          ? { '/v1': { target: env.DEV_INGEST_TARGET, changeOrigin: true } }
          : {}),
        '/registry': {
          target: registryTarget,
          changeOrigin: true,
          rewrite: (path) => path.replace(/^\/registry/, ''),
        },
      },
    },
  }
})
