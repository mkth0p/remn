/**
 * The application's web workers, run in this process. They share the page's IndexedDB in a browser;
 * here that database is in this process's memory, which another thread cannot read, so a worker is
 * a separate copy of its module on the same thread. A worker module takes its global scope when it
 * loads (`const ctx = self`), so each copy is loaded under a query of its own with `self` set to its
 * port. A copy whose work has ended is used again.
 */
type Handler = ((ev: { data: unknown }) => unknown) | null

interface Port {
  onmessage: Handler
  postMessage: (data: unknown) => void
}

const free = new Map<string, Port[]>()
let loading: Promise<unknown> = Promise.resolve()
let copies = 0

/** The built file of a worker (vite.cli.config.ts), from the source file the application names. */
const fileOf = (url: string): string => {
  const name = ['ingest.worker', 'rules.worker', 'query.worker'].find((w) => url.includes(w))
  if (!name) throw new Error(`not a worker of the application: ${url}`)
  return name
}

function load(name: string): Promise<Port> {
  const kept = free.get(name)?.pop()
  if (kept) return Promise.resolve(kept)
  const made = loading.then(async () => {
    const port: Port = { onmessage: null, postMessage: () => undefined }
    const scope = globalThis as { self?: unknown }
    const before = scope.self
    scope.self = port
    try {
      await import(/* @vite-ignore */ new URL(`./${name}.js?copy=${++copies}`, import.meta.url).href)
    } finally {
      if (before === undefined) delete scope.self
      else scope.self = before
    }
    return port
  })
  // one at a time: two loading together would take each other's scope
  loading = made.catch(() => undefined)
  return made
}

export class InProcessWorker {
  onmessage: Handler = null
  onerror: ((ev: { message: string }) => void) | null = null
  private ended = false
  private busy = 0
  private readonly name: string
  private readonly port: Promise<Port>

  constructor(url: URL | string) {
    this.name = fileOf(String(url))
    this.port = load(this.name)
  }

  postMessage(data: unknown): void {
    this.busy++
    void this.port
      .then(async (port) => {
        port.postMessage = (out) => {
          if (!this.ended) this.onmessage?.({ data: out })
        }
        await port.onmessage?.({ data })
      })
      .catch((e: Error) => {
        if (!this.ended) this.onerror?.({ message: e.message || String(e) })
      })
      .finally(() => {
        this.busy--
        this.release()
      })
  }

  /** Its messages stop at once. What it is doing cannot be stopped part-way here, as a browser would: it runs to its end unheard. */
  terminate(): void {
    this.ended = true
    this.release()
  }

  private release(): void {
    if (!this.ended || this.busy) return
    this.busy = 1
    void this.port.then((port) => free.set(this.name, [...(free.get(this.name) ?? []), port])).catch(() => undefined)
  }
}
