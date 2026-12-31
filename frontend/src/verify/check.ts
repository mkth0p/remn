/**
 * What the checker works out from the signed content alone: whether the signature holds, and whether
 * each claim agrees with the records quoted beside it. Whether those records are the ones in the
 * evidence takes the evidence itself (evidence.ts).
 */
import { caseNames, checkFinding, checkText, rowText, type ClaimWhy } from '../data/claims'
import type { Finding } from '../db/schema'
import { parsePayload, readFile, type FindingClaim, type Payload, type SequenceClaim, type SignedClaim, type TextClaim } from '../data/verifiable/format'
import { fingerprintOf, verify } from '../data/verifiable/signature'

export type Row = Record<string, unknown>

export interface Opened {
  /** the signed content; null when the signature does not hold, and nothing in it is then shown */
  payload: Payload | null
  fingerprint: string
  bytes: Uint8Array<ArrayBuffer>
  signature: Uint8Array<ArrayBuffer>
  publicKey: Uint8Array<ArrayBuffer>
}

export async function openReport(html: string): Promise<Opened> {
  const env = await readFile(html)
  const fingerprint = await fingerprintOf(env.publicKey)
  const valid = await verify(env.publicKey, env.signature, env.payload)
  return { payload: valid ? parsePayload(env.payload) : null, fingerprint, bytes: env.payload, signature: env.signature, publicKey: env.publicKey }
}

/**
 * holds: the records quoted say what the claim says of them. nothing: it names no value to look for.
 * partly: some of it could not be checked. absent: a record or a value it names is not in the file.
 * contradicted: a quoted record says otherwise. judgement: a person's reading.
 */
export type Verdict = 'holds' | 'partly' | 'nothing' | 'absent' | 'contradicted' | 'judgement'

export type Why =
  | ClaimWhy
  | { kind: 'step'; n: number; what: 'record' | 'time' | 'host' | 'ip'; said: string }
  | { kind: 'withheld'; fields: string[] }
  | { kind: 'rule-unread' }
  | { kind: 'more-steps'; more: number }

export interface ClaimResult {
  verdict: Verdict
  why: Why[]
  /** records quoted, of those cited in the case */
  quoted: number
}

const rowsOf = (p: Payload, refs: number[]) => new Map(refs.flatMap((n) => (p.records[n - 1] ? [[n, p.records[n - 1].fields as Row] as const] : [])))
const quotedOf = (p: Payload, refs: number[]) => new Set(refs.filter((n) => p.records[n - 1])).size

function finding(p: Payload, c: FindingClaim): ClaimResult {
  const rows = rowsOf(p, c.refs)
  // the count it cites past the ones quoted: checkFinding then holds it only to what every row shares
  const refs = [...c.refs, ...Array<number>(Math.max(0, c.cited - c.refs.length)).fill(0)]
  const rule = p.rules[c.ruleId]
  const r = checkFinding({ finding: { ruleId: c.ruleId, source: c.source, ts: c.ts, entities: c.entities, refs } as Finding, rows, rule, settings: p.settings })
  const withheld = [...new Set(c.refs.flatMap((n) => p.records[n - 1]?.withheld ?? []))]
  // a field left out on purpose is not a record that says otherwise
  const why = withheld.length ? r.why.filter((w) => !(w.kind === 'no-match' || (w.kind === 'value-absent' && withheld.includes(w.field.split('.')[0])))) : r.why
  const extra: Why[] = withheld.length ? [{ kind: 'withheld', fields: withheld }] : r.partial ? [{ kind: 'rule-unread' }] : []
  const against = why.some((w) => w.kind === 'no-match' || w.kind === 'value-absent' || w.kind === 'time')
  return { verdict: against ? 'contradicted' : why.length ? 'absent' : extra.length ? 'partly' : 'holds', why: [...why, ...extra], quoted: quotedOf(p, c.refs) }
}

function text(p: Payload, c: TextClaim, names: string[]): ClaimResult {
  const rows = rowsOf(p, c.refs)
  const quoted = quotedOf(p, c.refs)
  const lost = c.refs.filter((n) => !rows.has(n)).length
  const lostWhy: Why[] = lost ? [{ kind: 'rows-missing', missing: lost, checked: c.refs.length }] : []
  const r = checkText(c.text, [...rows.values()], c.about.kind === 'summary' ? [] : names)
  return { verdict: lost || r.status === 'unsupported' ? 'absent' : r.status === 'nothing_to_check' ? 'nothing' : 'holds', why: [...lostWhy, ...r.why], quoted }
}

const TIME_SLACK = 1000
function sequence(p: Payload, c: SequenceClaim): ClaimResult {
  const why: Why[] = []
  c.steps.forEach((s, i) => {
    const rec = p.records[s.ref - 1]
    if (!rec) return why.push({ kind: 'step', n: i + 1, what: 'record', said: s.title })
    const ts = rec.fields[rec.source === 'mails' ? 'date' : 'ts']
    if (s.ts != null && typeof ts === 'number' && Math.abs(ts - s.ts) > TIME_SLACK) why.push({ kind: 'step', n: i + 1, what: 'time', said: new Date(s.ts).toISOString() })
    const text = rowText(rec.fields)
    if (s.host && !text.includes(s.host.toLowerCase())) why.push({ kind: 'step', n: i + 1, what: 'host', said: s.host })
    if (s.ip && !text.includes(s.ip.toLowerCase())) why.push({ kind: 'step', n: i + 1, what: 'ip', said: s.ip })
  })
  const against = why.some((w) => w.kind === 'step' && w.what === 'time')
  const more = c.cited - c.steps.length
  return { verdict: against ? 'contradicted' : why.length ? 'absent' : more > 0 ? 'partly' : 'holds', why: more > 0 ? [...why, { kind: 'more-steps', more }] : why, quoted: quotedOf(p, c.refs) }
}

export function checkClaims(p: Payload): Map<string, ClaimResult> {
  const names = caseNames(p.claims.filter((c) => c.kind === 'finding') as unknown as Finding[])
  const one = (c: SignedClaim): ClaimResult => {
    if (c.kind === 'finding') return finding(p, c)
    if (c.kind === 'text') return text(p, c, names)
    if (c.kind === 'sequence') return sequence(p, c)
    return { verdict: 'judgement', why: [], quoted: 0 }
  }
  return new Map(p.claims.map((c) => [c.id, one(c)]))
}
