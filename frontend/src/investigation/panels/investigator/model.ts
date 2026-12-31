/**
 * The rival explanations of a story's evidence, as the server tested them
 * (backend/services/analysis/investigator/; docs/investigator.md) and as the panel keeps them.
 */
import type { Citation } from '../../contract'

/** What a check did to its explanation: only `contradicts` removes one. */
export type CheckResult = 'contradicts' | 'against' | 'for' | 'open'

/** A log that recorded every such thing over a period: what the absence of one rests on. */
export interface Cover {
  source: string
  log: string
  host: string
  from: number
  to: number
  count: number
}
export interface Check {
  id: string
  result: CheckResult
  text: string
  /** the records the sentence rests on; `count` says how many there were */
  cites: Citation[]
  count: number
  covers: Cover[]
  /** the question that would settle it */
  question: string | null
  /** why the analyst does not accept it: it then counts for nothing */
  setAside: string | null
}
export interface Rival {
  id: string
  claim: string
  stands: boolean
  checks: Check[]
}
export interface OpenQuestion {
  /** the same across rebuilds */
  id: string
  /** the matter that raised it */
  matter: string
  ask: string
  /** the explanations the answer would tell apart */
  separates: string[]
  /** id in ASPECTS of data/coverage/registry.ts */
  aspect: string | null
  /** ids in SOURCES there, best first; empty when only a person can say */
  sources: string[]
  scope: 'host' | 'tenant'
  host: string | null
  account: string | null
  from: number
  to: number
  look: { eventIds?: number[]; operations?: string[] }
  reason: 'absent' | 'outside' | 'not-recorded' | 'ask'
  ifFound: string
  ifNot: string
  cites: Citation[]
}
export interface Matter {
  id: string
  kind: 'who' | 'start' | 'failed-logons' | 'password-found' | 'session'
  ask: string
  host: string | null
  account: string | null
  start: number
  end: number
  outcome: 'answered' | 'unsettled'
  /** the explanation left, when it is the answer */
  survivor: string | null
  why: string
  rivals: Rival[]
  /** how many records it is about */
  records: number
}
/** What the analyst said: an answer by question id, a check set aside by its id. */
export type Answers = Record<string, { value: 'yes' | 'no' | 'aside'; note?: string }>

export interface Investigation {
  version: 1
  matters: Matter[]
  questions: OpenQuestion[]
  answers: Answers
  stats: { matters: number; answered: number; unsettled: number; cut: number; records: number; truncated: string[] }
}

export const survivorOf = (m: Matter): Rival | null => m.rivals.find((r) => r.id === m.survivor) ?? null
export const standing = (m: Matter): Rival[] => m.rivals.filter((r) => r.stands)

/** Where a matter stands, in a few words. */
export function verdictLine(m: Matter): string {
  const left = standing(m).length
  if (m.outcome === 'answered') return survivorOf(m)?.claim ?? ''
  if (!left) return 'Not settled: every explanation is contradicted'
  return left === 1 ? 'Not settled: nothing speaks for the last one' : `Not settled: ${left} of ${m.rivals.length} explanations stand`
}
