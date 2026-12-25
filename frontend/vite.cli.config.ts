import { defineConfig, mergeConfig } from 'vite'
import { fileURLToPath, URL } from 'node:url'
import app from './vite.config'

/**
 * The application's own modules for Node, behind the command line and the MCP server (src/cli,
 * started by backend/remn.py). Every package is built in, so the result runs without node_modules.
 */
const src = (path: string) => fileURLToPath(new URL(`./src/${path}`, import.meta.url))

export default mergeConfig(
  { ...app, build: undefined },
  defineConfig({
    publicDir: false,
    ssr: { noExternal: true, target: 'node' },
    build: {
      ssr: true,
      target: 'node22',
      outDir: 'dist-cli',
      emptyOutDir: true,
      chunkSizeWarningLimit: 5000,
      rollupOptions: {
        input: {
          remn: src('cli/main.ts'),
          'ingest.worker': src('workers/ingest.worker.ts'),
          'rules.worker': src('workers/rules.worker.ts'),
          'query.worker': src('workers/query.worker.ts'),
        },
        // side by side: cli/workers.ts finds the workers next to the chunk it is built into
        output: { format: 'es', entryFileNames: '[name].js', chunkFileNames: '[name]-[hash].js' },
      },
    },
  }),
)
