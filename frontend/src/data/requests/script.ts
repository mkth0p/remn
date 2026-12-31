/**
 * The collection scripts: collect-windows.ps1 and collect-m365.ps1 with a request's lines written in.
 * REMN writes them and never runs them. What goes in comes from the evidence, which an attacker may
 * have written, so every value is checked against what it may be and none is quoted into safety.
 */
import m365 from './collect-m365.ps1?raw'
import windows from './collect-windows.ps1?raw'
import { M365_ITEMS, WINDOWS_ITEMS, safeHost, type RequestItem, type ScriptKind } from './build'

const REQUEST_ID = /^r\d{8}-[0-9a-f]{6}$/
const OPERATION = /^[A-Za-z0-9 .-]{1,80}$/

export function newRequestId(now = Date.now()): string {
  const bytes = crypto.getRandomValues(new Uint8Array(3))
  return `r${new Date(now).toISOString().slice(0, 10).replace(/-/g, '')}-${[...bytes].map((b) => b.toString(16).padStart(2, '0')).join('')}`
}
export const scriptName = (kind: ScriptKind, id: string) => `remn-collect-${kind}-${id}.ps1`

const utc = (ms: number | null, end: boolean) => (ms == null ? '' : new Date(end ? Math.ceil(ms / 1000) * 1000 : Math.floor(ms / 1000) * 1000).toISOString().replace('.000Z', 'Z'))

const DAY = 86_400_000
/** days a tenant's logs are kept at most, whatever its plan; the audit log a year with Audit Premium */
const KEPT: Record<string, number> = { 'entra-signin': 30, 'entra-audit': 30, 'message-trace': 89 }
const AUDIT_KEPT = 365
/** how far back the audit log is asked for when the case sets no period: what a common plan keeps */
const AUDIT_USUAL = 180

/** The lines of $Plan. Throws on a value that must not reach a script. */
export function planLines(kind: ScriptKind, items: RequestItem[], now: number): string[] {
  const known = kind === 'windows' ? WINDOWS_ITEMS : M365_ITEMS
  const out: string[] = []
  for (const it of items) {
    if (!known.includes(it.source)) throw new Error(`no script collects ${it.source}`)
    if (kind === 'windows' && (it.host == null || !safeHost(it.host))) throw new Error('a host name that cannot be written in a script')
    const only = it.only?.split(',').filter((o) => OPERATION.test(o)) ?? []
    for (const [from, to] of it.spans) {
      if (kind === 'windows') {
        out.push(`  @{ Host = '${it.host!.split('.')[0].toUpperCase()}'; Source = '${it.source}'; From = '${utc(from, false)}'; To = '${utc(to, true)}' }`)
        continue
      }
      // what the service has deleted is not worth a query, and a query that starts before it is refused
      const start = Math.max(from ?? now - (KEPT[it.source] ?? AUDIT_USUAL) * DAY, now - (KEPT[it.source] ?? AUDIT_KEPT) * DAY)
      const end = to != null && to < now ? to : null
      if (end != null && end <= start) continue
      out.push(`  @{ Source = '${it.source}'; From = '${utc(start, false)}'; To = '${utc(end, true)}'; Only = '${only.join(',')}' }`)
    }
  }
  return out
}

/** The script of a request, or '' when nothing of it can still be collected. The same request gives the same script. */
export function renderScript(kind: ScriptKind, id: string, items: RequestItem[], at: number): string {
  if (!REQUEST_ID.test(id)) throw new Error('not a request id')
  const lines = planLines(kind, items, at)
  if (!lines.length) return ''
  const text = (kind === 'windows' ? windows : m365)
    .replaceAll('@@REQUEST@@', id)
    .replaceAll('@@WRITTEN@@', utc(at, false))
    .replaceAll('@@FILE@@', scriptName(kind, id))
    .replace('@@PLAN@@', () => lines.join('\n'))
  // Windows tools expect its line ends
  return text.replace(/\r?\n/g, '\r\n')
}

/** What to type to run it. */
export const runLine = (kind: ScriptKind, id: string): string =>
  kind === 'windows'
    ? `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\\${scriptName(kind, id)} -Out E:\\evidence`
    : `pwsh -NoProfile -ExecutionPolicy Bypass -File ./${scriptName(kind, id)} -Out ./evidence`
