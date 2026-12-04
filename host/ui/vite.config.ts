import { defineConfig } from 'vite'

const proxyTarget = process.env.TF_PROXY || ''

// The page is served by the worker's ASSETS binding: index.html at /, the
// rest under /ui/ (host/worker.js uiRoute).
export default defineConfig({
  base: '/',
  build: { outDir: 'dist', assetsDir: 'ui', emptyOutDir: true, sourcemap: false },
  oxc: { jsx: { runtime: 'automatic' } },
  server: proxyTarget
    ? {
        host: '0.0.0.0',
        allowedHosts: true,
        proxy: {
          '/blocks': { target: proxyTarget, changeOrigin: true },
          '/status': { target: proxyTarget, changeOrigin: true },
          '/_tf/blocks': { target: proxyTarget, changeOrigin: true },
          '/rpc': {
            target: proxyTarget,
            changeOrigin: true,
            rewrite: () => '/',
          },
        },
      }
    : undefined,
})
