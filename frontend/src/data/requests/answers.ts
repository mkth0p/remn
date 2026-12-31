/**
 * What the collection scripts brought back, as the package parser keeps it with the evidence
 * (backend/services/ingest/answers.py): for each item asked, whether it was collected, and if not
 * why. A script that looked for a log and did not find it settles the question as surely as the log.
 */
import type { Evidence } from '../../db/schema'

/**
 * collected; partial: some of it; empty: it is there and holds nothing of the period; absent: it does
 * not exist there; off: it exists and nothing writes to it; locked: Windows would not let it be read
 */
export type Outcome = 'collected' | 'partial' | 'empty' | 'absent' | 'off' | 'locked' | 'failed'
/** a period in UTC milliseconds; null leaves that end open */
export type Span = [from: number | null, to: number | null]

export interface AnswerItem {
  source: string
  outcome: Outcome
  spans: Span[]
  detail?: string
  /** the oldest record the log held when it was read */
  oldest?: number
  /** the operations it was narrowed to */
  only?: string
  /** the person who ran the script asked for some accounts only */
  narrowed?: boolean
}
export interface HostSettings {
  at: number | null
  /** by subcategory GUID: 1 success, 2 failure, 3 both */
  audit?: Record<string, number>
  commandLine?: boolean
  scriptBlocks?: boolean
  unifiedAudit?: boolean
}
export interface Answer {
  /** the request the script was written for */
  id: string
  /** lower case, without its domain; null for the tenant */
  host: string | null
  at: number | null
  evidenceId: number
  items: AnswerItem[]
  settings: Omit<HostSettings, 'at'>
}

const time = (v: unknown): number | null => {
  const ms = typeof v === 'string' && v ? Date.parse(v) : NaN
  return Number.isNaN(ms) ? null : ms
}

/** The answers the evidence of a case carries, the latest first. */
export function readAnswers(evidence: Pick<Evidence, 'id' | 'stats'>[]): Answer[] {
  const out: Answer[] = []
  for (const e of evidence) {
    const list = Array.isArray(e.stats?.requests) ? (e.stats.requests as Record<string, unknown>[]) : []
    for (const r of list) {
      if (!r || typeof r.id !== 'string') continue
      out.push({
        id: r.id,
        host: typeof r.host === 'string' ? r.host.toLowerCase().split('.')[0] : null,
        at: time(r.collectedAt),
        evidenceId: e.id!,
        items: (Array.isArray(r.items) ? (r.items as (Omit<AnswerItem, 'spans' | 'oldest'> & { spans?: [string, string][]; oldest?: string })[]) : []).map(({ spans, oldest, ...i }) => ({
          ...i,
          spans: (spans ?? []).map(([a, z]): Span => [time(a), time(z)]),
          ...(time(oldest) != null ? { oldest: time(oldest)! } : {}),
        })),
        settings: (r.settings as Answer['settings']) ?? {},
      })
    }
  }
  return out.sort((a, b) => (b.at ?? 0) - (a.at ?? 0))
}

/** Whether these periods hold all of those. */
export function covers(have: Span[], want: Span[]): boolean {
  return want.every(([a, z]) => have.some(([x, y]) => (x == null || (a != null && x <= a)) && (y == null || (z != null && y >= z))))
}

/**
 * The answer after which asking again would bring nothing: it does not exist there, nothing writes to
 * it, or all it has of these periods was given. A script the operator narrowed to some accounts, or
 * one that failed or was refused, settles nothing.
 */
export function settledBy(answers: Answer[], host: string | null, source: string, spans: Span[], only?: string): { outcome: Outcome; at: number | null } | undefined {
  for (const a of answers) {
    if (a.host !== host) continue
    for (const i of a.items) {
      if (i.source !== source || i.narrowed) continue
      if (i.only && i.only !== only) continue
      if (i.outcome === 'absent' || i.outcome === 'off' || ((i.outcome === 'empty' || i.outcome === 'collected') && covers(i.spans, spans))) return { outcome: i.outcome, at: a.at }
    }
  }
  return undefined
}

/** The last settings a script read on a host. */
export function latestSettings(answers: Answer[], host: string | null): HostSettings | undefined {
  const a = answers.find((x) => x.host === host && Object.keys(x.settings).length > 0)
  return a && { at: a.at, ...a.settings }
}
