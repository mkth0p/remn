/**
 * Which accesses are the attacker's. The analyst says so (or another part of REMN hands it over
 * with saveAttackerInput): sessions, addresses and applications of the attacker, and those known to
 * be the owner's. Everything else in this folder takes it as given and decides nothing itself.
 *
 * An address decides before a session, and a session before an application: a session token replayed
 * from another network carries the owner's session id, and only the address tells the two apart.
 */
import { getDb } from '../../db/schema'
import { ipInCidr } from '../../rules/filter'

export interface AttackerInput {
  /** session ids (SessionId, AppAccessContext.AADSessionId) */
  sessions: string[]
  /** addresses, or networks in CIDR form */
  addresses: string[]
  /** client application ids */
  apps: string[]
  /** sessions and addresses known to be the owner's */
  ownerSessions: string[]
  ownerAddresses: string[]
  /** only accesses between these times count, when set (UTC milliseconds) */
  from?: number | null
  to?: number | null
  /** the mail evidence read as each mailbox, by address in lower case, where the analyst corrected it */
  mailboxEvidence?: Record<string, number[]>
}

export type Actor = 'attacker' | 'owner' | 'undecided'

export const emptyInput = (): AttackerInput => ({ sessions: [], addresses: [], apps: [], ownerSessions: [], ownerAddresses: [] })

export const hasAttacker = (i: AttackerInput): boolean => i.sessions.length + i.addresses.length + i.apps.length > 0

const key = (caseId: number) => `exposure-${caseId}`
const list = (v: unknown): string[] => (Array.isArray(v) ? [...new Set(v.map((x) => String(x).trim()).filter(Boolean))] : [])

export async function loadAttackerInput(caseId: number): Promise<AttackerInput> {
  const v = ((await getDb().kv.get(key(caseId)))?.value ?? {}) as Partial<AttackerInput>
  return {
    sessions: list(v.sessions),
    addresses: list(v.addresses),
    apps: list(v.apps),
    ownerSessions: list(v.ownerSessions),
    ownerAddresses: list(v.ownerAddresses),
    from: typeof v.from === 'number' ? v.from : null,
    to: typeof v.to === 'number' ? v.to : null,
    ...(v.mailboxEvidence ? { mailboxEvidence: v.mailboxEvidence } : {}),
  }
}

export async function saveAttackerInput(caseId: number, input: AttackerInput): Promise<void> {
  await getDb().kv.put({ key: key(caseId), value: input })
}

const has = (xs: string[], v: string) => xs.some((x) => x.toLowerCase() === v.toLowerCase())
export const addressIn = (ip: string, xs: string[]) => xs.some((x) => ipInCidr(ip, x))

export interface Source {
  ts: number | null
  ip: string | null
  sessions: string[]
  app: string | null
}

/** Whose access this is. Outside the analyst's time window, nothing is the attacker's. */
export function actorOf(a: Source, input: AttackerInput): Actor {
  const attacker = (): Actor => {
    if (input.from == null && input.to == null) return 'attacker'
    // an access without a time cannot be placed in the window: left for the analyst
    if (a.ts == null) return 'undecided'
    return (input.from == null || a.ts >= input.from) && (input.to == null || a.ts <= input.to) ? 'attacker' : 'undecided'
  }
  if (a.ip && addressIn(a.ip, input.ownerAddresses)) return 'owner'
  if (a.ip && addressIn(a.ip, input.addresses)) return attacker()
  if (a.sessions.some((s) => has(input.ownerSessions, s))) return 'owner'
  if (a.sessions.some((s) => has(input.sessions, s))) return attacker()
  if (a.app && has(input.apps, a.app)) return attacker()
  return 'undecided'
}
