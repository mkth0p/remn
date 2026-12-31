/// <reference types="vitest/config" />
import { build, defineConfig, type Plugin } from 'vite'
import react from '@vitejs/plugin-react'
import { fileURLToPath, URL } from 'node:url'
import { execSync } from 'node:child_process'
import { readdirSync, readFileSync } from 'node:fs'
import yaml from 'js-yaml'
import { measureFigures, type MeasureDetail, type MeasureFile } from './src/data/measureFigures.ts'

/**
 * Content Security Policy of the built app. No inline script anywhere (React refresh needs
 * them only in dev, so the tag is added at build time). WebAssembly for hash-wasm, blob workers
 * for the rule and ingest workers, http(s) connections for a browser-direct Ollama on any host,
 * frames only for the sandboxed mail / report documents. frame-ancestors is enforced by the
 * server header (a meta tag cannot carry it).
 */
const CSP = [
  "default-src 'self'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "font-src 'self' data:",
  "connect-src 'self' http: https:",
  "worker-src 'self' blob:",
  "frame-src 'self' blob: data: about:",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'self'",
].join('; ')
const cspPlugin = () => ({
  name: 'remn-csp',
  apply: 'build' as const,
  transformIndexHtml: (html: string) => html.replace('<meta charset="UTF-8" />', `<meta charset="UTF-8" />\n    <meta http-equiv="Content-Security-Policy" content="${CSP}" />`),
})

const BUILD_ID = Date.now().toString(36)

/**
 * The committed rule measure as the pages quote it (src/data/measureFigures.ts), read from
 * rules/measures.json, rules/measures-detail.json and the SigmaHQ packs when a page imports
 * `virtual:rule-measure`. A checkout or image without them fails the build rather than build pages
 * with no figures or old ones.
 */
const RULES = new URL('../rules/', import.meta.url)
/** Rule ids of the packs a new case does not enable, and of rules switched off in their pack, as tests/backend/test_quoted_measures.py reads them. */
function offByDefault(): Set<string> {
  const off = new Set<string>()
  for (const pack of ['sigma-windows', 'sigma-emerging-threats', 'sigma-threat-hunting']) {
    const dir = new URL(`community/${pack}/`, RULES)
    const on = (JSON.parse(readFileSync(new URL('pack.json', dir), 'utf-8')) as { defaultEnabled?: boolean }).defaultEnabled === true
    for (const file of readdirSync(dir)
      .filter((f) => /\.ya?ml$/.test(f))
      .sort())
      for (const doc of yaml.loadAll(readFileSync(new URL(file, dir), 'utf-8'))) {
        const rule = doc as { id?: unknown; enabled?: unknown } | null
        if (rule && typeof rule === 'object' && typeof rule.id === 'string' && (!on || rule.enabled === false)) off.add(rule.id)
      }
  }
  return off
}
const ruleMeasurePlugin = () => {
  const id = '\0virtual:rule-measure'
  let code: string | null = null
  return {
    name: 'remn-rule-measure',
    resolveId: (source: string) => (source === 'virtual:rule-measure' ? id : null),
    load(this: { addWatchFile: (f: string) => void }, loading: string) {
      if (loading !== id) return null
      const read = <T>(name: string) => {
        const file = new URL(name, RULES)
        this.addWatchFile(fileURLToPath(file))
        return JSON.parse(readFileSync(file, 'utf-8')) as T
      }
      code ??= `export default ${JSON.stringify(measureFigures(read<MeasureFile>('measures.json'), read<MeasureDetail>('measures-detail.json'), offByDefault()))}`
      return code
    },
  }
}

/**
 * The page that checks signed reports (src/verify), built apart into one script that needs nothing
 * else: a signed report carries it, and /verify.html serves it alone. The application reads the
 * script as text when a report is signed (src/data/verifiable/checker.ts).
 */
const CHECKER_PAGE = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'unsafe-inline'; img-src data:; font-src data:; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Report check</title>
</head>
<body>
<div id="checker"></div>
<script src="/verify.js"></script>
</body>
</html>
`
async function buildChecker(): Promise<string> {
  const out = await build({
    configFile: false,
    root: fileURLToPath(new URL('.', import.meta.url)),
    publicDir: false,
    logLevel: 'error',
    build: { write: false, target: 'es2022', lib: { entry: fileURLToPath(new URL('./src/verify/main.ts', import.meta.url)), formats: ['iife'], name: 'remnVerify' } },
  })
  const [result] = [out].flat() as { output: { type: string; code?: string }[] }[]
  const [script, ...rest] = result.output
  if (!script.code || rest.length) throw new Error('the report checker must build into one script')
  return script.code
}
export const checkerPlugin = (): Plugin => ({
  name: 'remn-checker',
  async generateBundle() {
    // the workers are built with these plugins as well; the page is the application's
    if (this.environment.name === 'ssr' || this.environment.name === 'client') {
      this.emitFile({ type: 'asset', fileName: 'verify.js', source: await buildChecker() })
      if (this.environment.name === 'client') this.emitFile({ type: 'asset', fileName: 'verify.html', source: CHECKER_PAGE })
    }
  },
  configureServer(server) {
    server.middlewares.use((req, res, next) => {
      if (req.url === '/verify.html') res.setHeader('Content-Type', 'text/html').end(CHECKER_PAGE)
      else if (req.url === '/verify.js') void buildChecker().then((code) => res.setHeader('Content-Type', 'text/javascript').end(code), next)
      else next()
    })
  },
})

/**
 * The source commit this page is built from, shown beside the server's so a visitor can check both
 * against the published source. The image build passes it (REMN_BUILD_ID: the checkout's .git is
 * not copied in); a checkout reads it from git.
 */
function sourceCommit(): string {
  const fromEnv = (process.env.REMN_BUILD_ID ?? '').trim().toLowerCase()
  if (/^[0-9a-f]{40}$/.test(fromEnv)) return fromEnv
  try {
    return execSync('git rev-parse HEAD', { stdio: ['ignore', 'pipe', 'ignore'] })
      .toString()
      .trim()
  } catch {
    return ''
  }
}
const COMMIT = sourceCommit()
const VERSION = (JSON.parse(readFileSync(new URL('./package.json', import.meta.url), 'utf-8')) as { version: string }).version
const REMN_BUILD = `${VERSION}+${COMMIT ? COMMIT.slice(0, 12) : 'unknown'}`

export default defineConfig({
  plugins: [react(), cspPlugin(), ruleMeasurePlugin(), checkerPlugin()],
  define: { __REMN_BUILD__: JSON.stringify(REMN_BUILD) },
  resolve: {
    alias: { '@': fileURLToPath(new URL('./src', import.meta.url)) },
  },
  server: {
    host: '127.0.0.1',
    port: 5173,
    proxy: {
      '/api': { target: 'http://127.0.0.1:8000', changeOrigin: false },
    },
  },
  // every build gets its own file names: assets are served immutable for a year, and a build that
  // changes only headers (a content security policy, say) must still reach browsers that cached the
  // previous one; index.html is served no-store and points at the new names
  worker: { format: 'es', rollupOptions: { output: { entryFileNames: `assets/[name]-[hash].${BUILD_ID}.js`, chunkFileNames: `assets/[name]-[hash].${BUILD_ID}.js` } } },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
    // each page is its own script (App.tsx); a chunk past this is a page that pulled in too much
    chunkSizeWarningLimit: 600,
    rollupOptions: {
      output: { entryFileNames: `assets/[name]-[hash].${BUILD_ID}.js`, chunkFileNames: `assets/[name]-[hash].${BUILD_ID}.js`, assetFileNames: `assets/[name]-[hash].${BUILD_ID}[extname]` },
    },
  },
  test: {
    environment: 'node',
    include: ['src/**/*.test.{ts,tsx}'],
    setupFiles: ['src/test/setup.ts'],
  },
})
