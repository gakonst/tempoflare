import { defineConfig } from 'vite'
import { zyzz } from 'zyzz/vite'

// The page is served by the worker's ASSETS binding: index.html at /, the
// rest under /ui/ (host/worker.js uiRoute).
export default defineConfig({
  base: '/',
  plugins: [zyzz()],
  build: { outDir: 'dist', assetsDir: 'ui', emptyOutDir: true, sourcemap: false },
  oxc: { jsx: { runtime: 'automatic' } },
})
