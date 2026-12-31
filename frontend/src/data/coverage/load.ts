/** The evidence coverage map of a case: what its rows cover, read once from either store, held against the registry. */
import { getDb } from '../../db/schema'
import type { Case } from '../../db/schema'
import { activitySpan, attackerFindings } from '../questions/coverage'
import { fileSequences } from '../evidenceGaps'
import { getSource, type AggGroup, type DataSource } from '../source'
import { readAnswers } from '../requests/answers'
import type { Condition } from '../../rules/filter'
import { analyseCoverage, hostKey, type CoverageInput, type CoverageMap, type Period } from './analyse'
import { AUDITED_CHANNELS, OPERATIONS, RUN_CHANNELS, type Role } from './registry'

const periodKey = (caseId: number) => `coverage-period-${caseId}`

/** The period the analyst set, if any. */
export async function loadPeriod(caseId: number): Promise<Period | null> {
  const v = (await getDb().kv.get(periodKey(caseId)))?.value as { from?: unknown; to?: unknown } | undefined
  return typeof v?.from === 'number' && typeof v.to === 'number' && v.from < v.to ? { from: v.from, to: v.to, by: 'analyst' } : null
}
export async function savePeriod(caseId: number, period: { from: number; to: number } | null): Promise<void> {
  if (period) await getDb().kv.put({ key: periodKey(caseId), value: { from: period.from, to: period.to } })
  else await getDb().kv.delete(periodKey(caseId))
}

/** "2026-04-02 08:15" or "2026-04-02", read as UTC. */
export function readUtc(v: string): number | null {
  const m = /^(\d{4}-\d{2}-\d{2})(?:[T ](\d{2}:\d{2})(?::(\d{2}))?)?Z?$/.exec(v.trim())
  if (!m) return null
  const ms = Date.parse(`${m[1]}T${m[2] ?? '00:00'}:${m[3] ?? '00'}Z`)
  // a day past the end of its month rolls over instead of failing
  return Number.isNaN(ms) || new Date(ms).toISOString().slice(0, 10) !== m[1] ? null : ms
}

/** What says a host serves web pages, whether or not its web logs were collected. */
const WEB_SIGNS: Condition[] = [
  { field: 'provider', op: 'in', value: ['Microsoft-Windows-WAS', 'Microsoft-Windows-IIS-W3SVC', 'Microsoft-Windows-IIS-W3SVC-WP', 'W3SVC', 'WAS', 'IIS Express', 'Apache Service'] },
  { field: 'processName', op: 'endswith', value: '\\w3wp.exe' },
  { field: 'image', op: 'endswith', value: '\\w3wp.exe' },
  { field: 'image', op: 'endswith', value: '\\httpd.exe' },
  { field: 'image', op: 'endswith', value: '\\nginx.exe' },
  { field: 'image', op: 'contains', value: '\\tomcat' },
  { field: 'serviceName', op: 'in', value: ['W3SVC', 'WAS', 'World Wide Web Publishing Service'] },
]
const DC_SIGNS: Condition[] = [{ field: 'channel', op: 'in', value: ['Directory Service', 'DFS Replication', 'DNS Server'] }]

const TENANT_AUDIT = ['Set-AdminAuditLogConfig', 'Set-OrganizationConfig', 'Set-Mailbox', 'Set-MailboxAuditBypassAssociation']
const isTrue = (v: unknown) => /^\$?true$/i.test(String(v ?? ''))
const isFalse = (v: unknown) => /^\$?false$/i.test(String(v ?? ''))

/** What a change of the tenant's auditing did: off, on, or nothing about auditing. */
export function auditChange(operation: string, data: Record<string, unknown>): 'off' | 'on' | null {
  const flag = (v: unknown, off: (x: unknown) => boolean, on: (x: unknown) => boolean) => (off(v) ? 'off' : on(v) ? 'on' : null)
  if (operation === 'Set-AdminAuditLogConfig') return flag(data.UnifiedAuditLogIngestionEnabled, isFalse, isTrue)
  if (operation === 'Set-OrganizationConfig') return flag(data.AuditDisabled, isTrue, isFalse)
  if (operation === 'Set-Mailbox') return flag(data.AuditEnabled, isFalse, isTrue)
  if (operation === 'Set-MailboxAuditBypassAssociation') return flag(data.AuditBypassEnabled, isTrue, isFalse)
  return null
}

export async function loadCoverage(kase: Case, source: DataSource = getSource(kase), now = Date.now(), signal?: AbortSignal): Promise<CoverageMap> {
  const db = getDb()
  const id = kase.id!
  const [evidence, findings, set] = await Promise.all([db.evidence.where('caseId').equals(id).toArray(), db.findings.where('caseId').equals(id).toArray(), loadPeriod(id)])
  const span = activitySpan(findings)
  const period: Period | null = set ?? (span.first?.ts != null ? { from: span.first.ts, to: Math.max(span.last?.tsEnd ?? span.last?.ts ?? span.first.ts, span.first.ts), by: 'findings' } : null)
  const accounts = [
    ...new Set(
      attackerFindings(findings)
        .flatMap((f) => Object.values(f.entities ?? {}))
        .filter((v) => typeof v === 'string' && /^[^\s@]+@[^\s@]+$/.test(v))
        .map((v) => v.toLowerCase()),
    ),
  ]
  const [facts, mails] = await Promise.all([
    source.coverage(
      { sources: RUN_CHANNELS, audited: AUDITED_CHANNELS, operations: OPERATIONS, accounts },
      {
        counts: {
          web: { filter: { conditions: WEB_SIGNS, logic: 'or' }, field: 'computer', limit: 5000 },
          dc: { filter: { conditions: DC_SIGNS }, field: 'computer', limit: 5000 },
          operations: { filter: { conditions: [{ field: 'operation', op: 'in', value: OPERATIONS }] }, field: 'operation', limit: 50 },
          interactive: { filter: { conditions: [{ field: 'channel', op: 'eq', value: 'Entra SignIn' }] }, field: 'data.isInteractive', limit: 10 },
        },
        rows: { filter: { conditions: [{ field: 'operation', op: 'in', value: TENANT_AUDIT }], sort: { field: 'ts', dir: 'asc' } }, limit: 2000 },
      },
      signal,
    ),
    source.aggregateMails({}, 'folder', 5000, signal),
  ])
  const named = (id: string) => facts.counts[id].filter((x) => x.value && x.value !== '(empty)')
  const roles: CoverageInput['roles'] = new Map()
  for (const [role, found] of [
    ['web', named('web')],
    ['dc', named('dc')],
  ] as [Role, AggGroup[]][])
    for (const g of found) roles.set(hostKey(g.value), (roles.get(hostKey(g.value)) ?? new Set<Role>()).add(role))
  const token = facts.counts.interactive.find((g) => isFalse(g.value))
  return analyseCoverage({
    scan: facts.scan,
    mails: {
      count: mails.total,
      first: mails.groups.reduce<number | null>((n, g) => (g.first == null ? n : Math.min(n ?? g.first, g.first)), null),
      last: mails.groups.reduce<number | null>((n, g) => (g.last == null ? n : Math.max(n ?? g.last, g.last)), null),
    },
    operations: named('operations'),
    tokenSignins: { count: token?.count ?? 0, first: token?.first ?? null, last: token?.last ?? null },
    roles,
    sequences: fileSequences(evidence),
    accounts,
    tenantAudit: facts.rows.flatMap((r) => {
      const operation = String(r.operation ?? '')
      const change = auditChange(operation, r.data ?? {})
      if (!change || r.ts == null) return []
      const target = operation === 'Set-Mailbox' || operation === 'Set-MailboxAuditBypassAssociation' ? String(r.data?.Identity ?? r.objectName ?? r.targetUser ?? '') || null : null
      return [{ id: r.id!, ts: r.ts, operation, target, by: r.subjectUser ?? null, off: change === 'off' }]
    }),
    period,
    now,
    answers: readAnswers(evidence),
  })
}
