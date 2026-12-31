/**
 * The requests made in a case: what each script was written to collect, what the case could say at
 * that moment, and what came back. The script itself is not kept: the same request writes it again.
 */
import { getDb, type Case, type Finding } from '../../db/schema'
import { loadPanelState, savePanelState } from '../../investigation/panelState'
import type { Subject } from '../../investigation/contract'
import { sha256Hex } from '../../util/export'
import { hostKey, type AspectState, type CoverageMap } from '../coverage/analyse'
import { attackerFindings } from '../questions/coverage'
import { readAnswers, type Answer, type AnswerItem } from './answers'
import type { OpenQuestion, RequestItem, ScriptKind } from './build'
import { newRequestId, renderScript, scriptName } from './script'

/** How well a question of a host or the tenant is answered. */
export type Standing = AspectState['level'] | 'cut'

export interface EvidenceRequest {
  id: string
  at: number
  kind: ScriptKind
  items: RequestItem[]
  /** of the script as it was written; one written again by a later REMN may differ */
  sha256: string
  /** what the case could say when it was made, by `host|aspect` */
  before: { standing: Record<string, Standing>; findings: number }
}
interface Kept {
  requests: EvidenceRequest[]
}

const caseWide = (kase: Case): Subject => ({ kase, story: null, stories: [], result: null, identities: [] })

export async function loadRequests(kase: Case): Promise<EvidenceRequest[]> {
  return (await loadPanelState<Kept>('evidence-requests', caseWide(kase)))?.value.requests ?? []
}
const save = (kase: Case, requests: EvidenceRequest[]) => savePanelState<Kept>('evidence-requests', caseWide(kase), requests.length ? { requests } : null)

/** The answers in the case, the latest first. */
export async function loadAnswers(caseId: number): Promise<Answer[]> {
  return readAnswers(await getDb().evidence.where('caseId').equals(caseId).toArray())
}

const standing = (s: AspectState): Standing => (s.level === 'full' && (s.late || s.early) ? 'cut' : s.level)
const standingKey = (host: string | null, aspect: string) => `${host ?? ''}|${aspect}`

/** What the coverage map says of each question, to compare with later. */
export function standings(map: CoverageMap): Record<string, Standing> {
  const out: Record<string, Standing> = {}
  for (const h of map.hosts) for (const s of h.aspects) if (s.level !== 'na') out[standingKey(h.host, s.aspect)] = standing(s)
  for (const s of map.tenant?.aspects ?? []) out[standingKey(null, s.aspect)] = standing(s)
  return out
}

/** Writes the script of these items and keeps the request with the case. Null when none of it can still be collected. */
export async function makeRequest(
  kase: Case,
  kind: ScriptKind,
  items: RequestItem[],
  map: CoverageMap,
  findings: Finding[],
  now = Date.now(),
): Promise<{ request: EvidenceRequest; script: string } | null> {
  const id = newRequestId(now)
  const script = renderScript(kind, id, items, now)
  if (!script) return null
  const request: EvidenceRequest = { id, at: now, kind, items, sha256: await sha256Hex(script), before: { standing: standings(map), findings: attackerFindings(findings).length } }
  await save(kase, [request, ...(await loadRequests(kase))])
  return { request, script }
}
export async function forgetRequest(kase: Case, id: string): Promise<void> {
  await save(
    kase,
    (await loadRequests(kase)).filter((r) => r.id !== id),
  )
}
export const rewriteScript = (r: EvidenceRequest) => ({ name: scriptName(r.kind, r.id), text: renderScript(r.kind, r.id, r.items, r.at) })

export interface Change {
  host: string | null
  aspect: string
  from: Standing
  to: Standing
}
export interface Progress {
  /** hosts asked, and those of them that answered; for the tenant, one */
  asked: string[]
  answered: string[]
  /** each item that came back, by host */
  items: { host: string | null; item: AnswerItem }[]
  /** items asked for and not among the answers of a host that did answer */
  silent: { host: string | null; source: string }[]
  /** the questions of the hosts that answered whose standing is not what it was */
  changes: Change[]
  /** the open questions it was made for that nobody asks any more, and those still open */
  closed: { id: string; ask: string }[]
  open: { id: string; ask: string }[]
  /** findings of medium severity or more, now less then */
  findings: number
}

/**
 * What a request changed. Everything is read from the case as it is now, so removing the evidence
 * takes its answers back too.
 */
export function progressOf(r: EvidenceRequest, answers: Answer[], map: CoverageMap, findings: Finding[], questions: OpenQuestion[] | null): Progress {
  const mine = answers.filter((a) => a.id === r.id)
  const hosts = [...new Set(r.items.map((i) => (i.host == null ? '' : hostKey(i.host))))]
  const label = (key: string) => (key === '' ? 'Microsoft 365' : (r.items.find((i) => i.host != null && hostKey(i.host) === key)?.host ?? key))
  const back = new Set(mine.map((a) => a.host ?? ''))
  const now = standings(map)
  const changes: Change[] = []
  for (const [key, to] of Object.entries(now)) {
    const [host, aspect] = key.split('|')
    const from = r.before.standing[key] ?? 'none'
    if (back.has(host) && from !== to) changes.push({ host: host || null, aspect, from, to })
  }
  const asked = [...new Map(r.items.flatMap((i) => i.questions).map((q) => [q.id, q])).values()]
  const still = questions && new Set(questions.map((q) => q.id))
  return {
    asked: hosts.map(label),
    answered: hosts.filter((h) => back.has(h)).map(label),
    items: mine.flatMap((a) => a.items.map((item) => ({ host: a.host == null ? null : label(a.host), item }))),
    silent: r.items
      .filter((i) => {
        const key = i.host == null ? null : hostKey(i.host)
        const of = mine.filter((a) => a.host === key)
        return of.length > 0 && !of.some((a) => a.items.some((x) => x.source === i.source))
      })
      .map((i) => ({ host: i.host, source: i.source })),
    changes,
    closed: still && mine.length ? asked.filter((q) => !still.has(q.id)) : [],
    open: still ? asked.filter((q) => still.has(q.id)) : asked,
    findings: attackerFindings(findings).length - r.before.findings,
  }
}

/**
 * The questions the investigator left open, whichever story raised them; null when it has not run.
 * Read from what it keeps, by shape, so that this works in a build without it.
 */
export async function loadOpenQuestions(caseId: number): Promise<OpenQuestion[] | null> {
  const rows = await getDb().kv.bulkGet([`investigation-investigator-${caseId}`, `investigation-${caseId}`])
  const lists: unknown[] = []
  for (const row of rows) {
    const v = row?.value as { questions?: unknown; entries?: { value?: { questions?: unknown } }[] } | undefined
    if (v?.questions) lists.push(v.questions)
    for (const e of Array.isArray(v?.entries) ? v.entries : []) if (e?.value?.questions) lists.push(e.value.questions)
  }
  if (!lists.length) return null
  const out = new Map<string, OpenQuestion>()
  for (const q of lists.flatMap((l) => (Array.isArray(l) ? (l as Record<string, unknown>[]) : []))) {
    if (!q || typeof q.id !== 'string' || typeof q.ask !== 'string' || !Array.isArray(q.sources)) continue
    const operations = (q.look as { operations?: unknown } | undefined)?.operations
    out.set(q.id, {
      id: q.id,
      ask: q.ask,
      scope: q.scope === 'tenant' ? 'tenant' : 'host',
      host: typeof q.host === 'string' ? q.host : null,
      sources: q.sources.filter((s): s is string => typeof s === 'string'),
      ...(typeof q.aspect === 'string' ? { aspect: q.aspect } : {}),
      from: typeof q.from === 'number' ? q.from : null,
      to: typeof q.to === 'number' ? q.to : null,
      ...(Array.isArray(operations) ? { operations: operations.filter((o): o is string => typeof o === 'string') } : {}),
      notRecorded: q.reason === 'not-recorded',
    })
  }
  return [...out.values()]
}
