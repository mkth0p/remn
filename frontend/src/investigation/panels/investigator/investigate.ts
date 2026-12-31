/** Asks the server to test the explanations of a story, and turns the records it names into citations. */
import { apiPost } from '../../../api/client'
import { AUDITED_CHANNELS, RUN_CHANNELS } from '../../../data/coverage/registry'
import { scanCoverage } from '../../../data/coverage/scan'
import { rowCitation } from '../../../data/questions/answers'
import { settingsForRules } from '../../../data/rules'
import { fitRows, slimSessionRow } from '../../../data/sessions'
import { getSource } from '../../../data/source'
import { fitToBudget, refRow, selectRows, slimFinding } from '../../../data/stories'
import { getDb, type Case } from '../../../db/schema'
import type { Citation, Subject } from '../../contract'
import type { Answers, Check, Investigation, Matter, OpenQuestion, Rival } from './model'

type FromServer<T> = Omit<T, 'cites'> & { refs: number[] }
interface Reply {
  matters: (Omit<Matter, 'rivals'> & { rivals: (Omit<Rival, 'checks'> & { checks: FromServer<Check>[] })[] })[]
  questions: FromServer<OpenQuestion>[]
  stats: Investigation['stats']
}

const CLOUD = ['Microsoft 365 Unified Audit Log', 'Microsoft Entra ID Sign-in', 'Microsoft Entra ID Audit', 'Microsoft Entra ID Protection']
const MB = 1024 * 1024
/** a request holds 64 MiB: the records around the flags, those flagged in full, then the Microsoft 365 ones */
const EVENTS_BUDGET = 40 * MB
const SESSIONS_BUDGET = 12 * MB
/** flagged records sent whole: what a rule read of them is not in the fields a story build reads */
const WHOLE = 5_000
const IDS = 400

/** The records a browser case posts. */
async function rowsOf(kase: Case, findings: ReturnType<typeof slimFinding>[]) {
  const db = getDb()
  const caseId = kase.id!
  const picked = await selectRows(caseId, findings, { budget: EVENTS_BUDGET })
  const flagged = [...new Set(findings.filter((f) => f.source !== 'mails' && f.severity !== 'low' && f.severity !== 'info').flatMap((f) => f.refs))].slice(0, WHOLE)
  const whole = (await db.events.bulkGet(flagged)).flatMap((e) => (e && e.caseId === caseId ? [{ ...e, raw: undefined } as unknown as Record<string, unknown>] : []))
  const known = new Set(whole.map((e) => e.id))
  const { tiers, dropped } = fitToBudget([whole, picked.events.filter((e) => !known.has(e.id as number))], 0, EVENTS_BUDGET)
  const cloud: Record<string, unknown>[] = []
  await db.events
    .where('provider')
    .anyOf(CLOUD)
    .each((e) => {
      if (e.caseId === caseId && e.ts != null) cloud.push(slimSessionRow(e as unknown as Record<string, unknown>))
    })
  const sessions = fitRows(cloud, SESSIONS_BUDGET)
  const truncated = [...picked.truncated, ...(dropped ? ['size'] : []), ...(sessions.cut ? ['sessions'] : [])]
  const coverage = await scanCoverage(caseId, { sources: RUN_CHANNELS, audited: AUDITED_CHANNELS, operations: [], accounts: [] })
  return { body: { events: tiers.flat(), mails: picked.mails, sessionEvents: sessions.rows, coverage }, truncated: [...new Set(truncated)] }
}

async function citationsOf(kase: Case, ids: number[]): Promise<Map<number, Citation>> {
  const source = getSource(kase)
  const evidence = new Map((await getDb().evidence.where('caseId').equals(kase.id!).toArray()).map((e) => [e.id!, e]))
  const out = new Map<number, Citation>()
  for (let i = 0; i < ids.length; i += IDS) {
    const { rows } = await source.searchEvents({ conditions: [{ field: 'id', op: 'in', value: ids.slice(i, i + IDS) }] }, IDS)
    for (const r of rows) out.set(r.id!, rowCitation(r as unknown as Record<string, unknown>, 'events', evidence.get(r.evidenceId)))
  }
  return out
}

/** Test the explanations of this story (or of the whole case) with what the analyst answered. Keeps nothing. */
export async function investigate(subject: Subject, answers: Answers = {}): Promise<Investigation> {
  const { kase } = subject
  const settings = settingsForRules(kase)
  const found = await getDb().findings.where('caseId').equals(kase.id!).toArray()
  const findings = found.filter((f) => f.ruleId !== 'chain' && f.status !== 'false_positive').map(slimFinding)
  const scope = subject.story?.story.steps.flatMap((s) => s.refs.map(refRow)).flatMap((r) => (r?.source === 'events' ? [r.id] : [])) ?? null
  const asked = { settings, findings, answers, scope }
  let reply: Reply
  if (kase.storage === 'server' && kase.serverKey) reply = await apiPost<Reply>('/api/investigation/investigate', { storeKey: kase.serverKey, ...asked })
  else {
    const { body, truncated } = await rowsOf(kase, findings)
    reply = await apiPost<Reply>('/api/investigation/investigate', { ...body, ...asked })
    reply.stats.truncated = truncated
  }
  const checks = reply.matters.flatMap((m) => m.rivals.flatMap((r) => r.checks))
  const cites = await citationsOf(kase, [...new Set([...checks, ...reply.questions].flatMap((x) => x.refs))])
  const cite = <T extends { refs: number[] }>({ refs, ...rest }: T) => ({ ...rest, cites: refs.flatMap((r) => cites.get(r) ?? []) })
  return {
    version: 1,
    matters: reply.matters.map(({ id, kind, ask, host, account, start, end, outcome, survivor, why, records, rivals }) => ({
      id,
      kind,
      ask,
      host,
      account,
      start,
      end,
      outcome,
      survivor,
      why,
      records,
      rivals: rivals.map((r) => ({ ...r, checks: r.checks.map(cite) })),
    })),
    questions: reply.questions.map(cite),
    answers,
    stats: reply.stats,
  }
}
