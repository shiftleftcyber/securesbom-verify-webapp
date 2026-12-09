import { fileURLToPath, URL } from 'node:url'

import tailwindcss from '@tailwindcss/vite'
import vue from '@vitejs/plugin-vue'
import { defineConfig, loadEnv } from 'vite'

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '')
  // The key registry does not send CORS headers for localhost, so the dev
  // server proxies it. Production calls the registry directly.
  const registryTarget =
    env.DEV_SECURE_SBOM_API_TARGET ||
    'https://secure-sbom-api-prod-gateway-dhncnyq8.uc.gateway.dev'

  return {
    plugins: [vue(), tailwindcss()],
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
