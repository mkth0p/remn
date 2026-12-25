/**
 * What the application expects of a browser, in Node: IndexedDB in memory, web workers, and paths
 * served by the REMN server the launcher started (backend/remn.py). Imported before anything else,
 * since the application reads some of these when it loads.
 */
import './indexedDb'
import { readFile } from 'node:fs/promises'
import { InProcessWorker } from './workers'

/** The server of this run: loopback, on a port and with a token made for it. */
export const SERVER = process.env.REMN_CLI_SERVER ?? ''

const plainFetch = globalThis.fetch
globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
  if (typeof input !== 'string' || !input.startsWith('/')) return plainFetch(input, init)
  // the page's own files; the server has them only where the web interface is built
  if (input.startsWith('/fonts/')) return new Response(await readFile(new URL(`../public${input}`, import.meta.url)))
  return plainFetch(SERVER + input, init)
}) as typeof fetch

/**
 * Node gives up on a request whose answer has not started after five minutes; the stories of a large
 * case can take longer, and the browser waits. The agent Node's own fetch uses is only reachable
 * through this symbol, set by its first request.
 */
export async function waitForSlowAnswers(): Promise<void> {
  await plainFetch(`${SERVER}/api/health`).catch(() => undefined)
  const key = Symbol.for('undici.globalDispatcher.1')
  const holder = globalThis as unknown as Record<symbol, { constructor: new (o: object) => object } | undefined>
  const agent = holder[key]
  if (agent) holder[key] = new agent.constructor({ headersTimeout: 0, bodyTimeout: 0 }) as typeof agent
}

globalThis.Worker = InProcessWorker as unknown as typeof Worker
