/**
 * A regular expression that backtracks without end holds this process's only thread, where a browser
 * would stop the worker that runs it. An agent can send one, so a second thread watches: when the
 * first has not moved for `seconds`, it answers the requests in hand with an error and ends the
 * process, rather than leave the client waiting for good.
 */
import { Worker } from 'node:worker_threads'

const CODE = `
const { workerData } = require('node:worker_threads')
const fs = require('node:fs')
const beat = new Int32Array(workerData.beat)
const id = new Uint8Array(workerData.id)
let last = -1, since = Date.now()
setInterval(() => {
  const now = Atomics.load(beat, 0)
  if (now !== last) { last = now; since = Date.now(); return }
  if (Date.now() - since < workerData.seconds * 1000) return
  const n = Atomics.load(beat, 1)
  const text = 'REMN stopped: a call held it for ' + workerData.seconds + ' s, most likely a regular expression that backtracks. Start it again and use a simpler pattern.'
  for (const open of n ? JSON.parse(Buffer.from(id.slice(0, n)).toString()) : []) fs.writeSync(1, JSON.stringify({ jsonrpc: '2.0', id: open, error: { code: -32603, message: text } }) + '\\n')
  fs.writeSync(2, text + '\\n')
  process.kill(process.pid, 'SIGKILL')
}, 1000)
`

/** Starts watching; the function returned is told the ids of the requests in hand each time they change. */
export function watch(seconds = 60): (ids: unknown[]) => void {
  const beat = new SharedArrayBuffer(8)
  const id = new SharedArrayBuffer(8192)
  const beats = new Int32Array(beat)
  setInterval(() => Atomics.add(beats, 0, 1), 1000).unref()
  const thread = new Worker(CODE, { eval: true, workerData: { beat, id, seconds } })
  thread.unref()
  return (ids) => {
    const bytes = new TextEncoder().encode(JSON.stringify(ids))
    Atomics.store(beats, 1, 0)
    if (!ids.length || bytes.length > 8192) return
    new Uint8Array(id).set(bytes)
    Atomics.store(beats, 1, bytes.length)
  }
}
