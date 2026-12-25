/**
 * The attacker of the Sessions page, as the Mailbox exposure page takes it. The reading of the
 * sessions says which one someone else used and from where; the analyst says it is so by adding it.
 *
 * A stolen session keeps the owner's session id, so the id is handed over only when nobody but the
 * intruder used it: otherwise the owner's own reading would be counted as the attacker's. An
 * address an owner used too is left out for the same reason, and named.
 */
import type { M365Session } from '../sessions'
import type { AttackerInput } from './attacker'

export interface SessionSource {
  session: M365Session
  sessions: string[]
  addresses: string[]
  /** the intruder's addresses an account's owner used too: not added */
  shared: string[]
  /** addresses the reading counted and did not list */
  unlisted: number
}

const union = (a: string[], b: string[]) => [...a, ...b.filter((x) => !a.some((y) => y.toLowerCase() === x.toLowerCase()))]
const has = (xs: string[], v: string) => xs.some((x) => x.toLowerCase() === v.toLowerCase())

/** What each session judged stolen, or to check, gives of its intruder: the stolen ones first. */
export function sessionSources(sessions: M365Session[], quiet: M365Session[] = []): SessionSource[] {
  const owners = new Set([...sessions, ...quiet].flatMap((s) => s.places.filter((p) => p.role === 'owner').flatMap((p) => p.ips)))
  return sessions
    .filter((s) => s.verdict !== 'none')
    .map((s) => {
      const theirs = s.places.filter((p) => p.role !== 'owner')
      const seen = [...new Set([...theirs.flatMap((p) => p.ips), ...(s.steps ?? []).filter((x) => x.by !== 'owner' && x.ip).map((x) => x.ip)])]
      return {
        session: s,
        sessions: s.sessionId && !s.places.some((p) => p.role === 'owner') ? [s.sessionId] : [],
        addresses: seen.filter((ip) => !owners.has(ip)),
        shared: seen.filter((ip) => owners.has(ip)),
        unlisted: Math.max(0, theirs.reduce((n, p) => n + p.ipCount, 0) - seen.length),
      }
    })
    .sort((a, b) => Number(b.session.verdict === 'attacker') - Number(a.session.verdict === 'attacker') || a.session.start - b.session.start)
}

/** The input with these sources as the attacker's. What the analyst set as the owner's stays the owner's. */
export function addSources(input: AttackerInput, sources: SessionSource[]): AttackerInput {
  return {
    ...input,
    sessions: union(
      input.sessions,
      sources.flatMap((s) => s.sessions).filter((x) => !has(input.ownerSessions, x)),
    ),
    addresses: union(
      input.addresses,
      [...new Set(sources.flatMap((s) => s.addresses))].filter((x) => !has(input.ownerAddresses, x)),
    ),
  }
}

/** Whether adding the source would change nothing. */
export const isAdded = (input: AttackerInput, s: SessionSource): boolean => {
  const next = addSources(input, [s])
  return next.sessions.length === input.sessions.length && next.addresses.length === input.addresses.length
}
