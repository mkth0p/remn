import { getDb, type Finding, type Severity } from '../db/schema'
import { KEY_FINDING_RULE } from '../rules/keyFinding'

export { KEY_FINDING_RULE }

/**
 * Key findings: what the investigation established that no detection rule raised (a copy to a USB
 * disk, a mailbox export, a sequence of ordinary actions that only reads as an attack together).
 * The agent proposes one with the rows it rests on (ai/tools.ts propose_key_finding); accepting it
 * adds a finding under this rule id, confirmed, that the report prints first among the incidents
 * and that no rule run replaces (findingReviews.ts keeps a decided finding whose rule is unknown).
 */
export const isKeyFinding = (f: Pick<Finding, 'ruleId'>) => f.ruleId === KEY_FINDING_RULE

export interface KeyFindingDraft {
  title: string
  description: string
  severity: Severity
  source: 'events' | 'mails'
  refs: number[]
  ts: number | null
  tsEnd: number | null
  entities: Record<string, string>
  attack: string[]
}

/** Add an accepted key finding to the case; returns its id. */
export async function addKeyFinding(caseId: number, k: KeyFindingDraft, by: 'analyst' | 'ai', reason?: string): Promise<number> {
  const now = Date.now()
  const row: Finding = {
    caseId,
    ruleId: KEY_FINDING_RULE,
    key: `${KEY_FINDING_RULE}|${now.toString(36)}-${Math.random().toString(36).slice(2, 8)}`,
    title: k.title,
    description: k.description,
    severity: k.severity,
    source: k.source,
    ts: k.ts,
    tsEnd: k.tsEnd,
    entities: k.entities,
    count: k.refs.length,
    refs: k.refs,
    attack: k.attack,
    tags: ['key-finding'],
    status: 'escalated',
    createdAt: now,
    decidedBy: by,
    decidedAt: now,
    ...(by === 'ai' && reason ? { aiReason: reason } : {}),
  }
  return getDb().findings.add(row) as Promise<number>
}
