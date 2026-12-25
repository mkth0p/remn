import { describe, expect, it } from 'vitest'
import type { EventRow } from '../../db/schema'
import { assessHost, nameParents, sortResults, type HostFacts, type Hits, type Install } from './assess'
import { parseChecks, type SourceKind } from './checks'
import { fleetCsv, fleetHtml, utcFormats } from './export'
import type { HostSource } from './hosts'
import { cells } from './text'

const CHECK = parseChecks(`
id: example-flaw
title: Example <flaw>
cves: [CVE-2099-0001]
released: 2026-12-08
updates_known_until: 2027-01-12
exposure:
  role: { en: Example role, fr: Rôle exemple }
  present:
    - { id: svc, title: Example service, where: { artifactType: service, serviceName: Example } }
  absent_when_read: service
fix:
  updates:
    - { kb: KB5000001, builds: [20348, 14393] }
    - { kb: KB5000002, builds: [14393], confirm: { en: Only for one version., fr: Pour une seule version. } }
  no_fix_builds: [9600]
traces:
  - { id: strong, title: Strong trace, severity: strong, needs: temp-files, where: { artifactType: file, message|contains: bad.txt } }
  - { id: lead, title: Lead, severity: lead, needs: security-log, where: { eventId: 4720 } }
  - { id: web, title: Web request, severity: strong, needs: iis-log, where: { artifactType: iis, url|contains: bad } }
collect: [iis-log]
`).checks[0]

const T = (s: string) => Date.parse(s)
let id = 1
const row = (r: Partial<EventRow>) => ({ id: id++, caseId: 1, evidenceId: 1, ts: null, summary: 'a record', sourceFile: 'f', ...r }) as EventRow

interface Host {
  role?: boolean
  services?: Partial<HostSource> | null
  build?: number
  system?: boolean
  updates?: string[] | null
  boot?: string[]
  margin?: number
  collected?: string | null
  hits?: Record<string, Partial<Hits>>
  installs?: Omit<Install, 'row'>[]
  boots?: string[]
  log?: Partial<HostSource>
}
function facts(h: Host = {}): HostFacts {
  const src = (kind: SourceKind, extra: Partial<HostSource> = {}): [SourceKind, HostSource] => [kind, { kind, files: ['f'], rows: 5, evidenceIds: [1], ...extra }]
  const sources = new Map<SourceKind, HostSource>([
    ...(h.services === null ? [] : [src('service', h.services)]),
    src('temp-files'),
    src('security-log', { from: T('2026-12-01T00:00:00Z'), to: T('2026-12-12T00:00:00Z'), ...h.log }),
  ])
  const rows = [
    ...(h.role === false ? [] : [row({ artifactType: 'service', serviceName: 'Example' })]),
    ...(h.system === false
      ? []
      : [
          row({
            artifactType: 'system',
            data: {
              HostName: 'WEB01',
              OSName: 'Microsoft Windows Server',
              OSBuild: h.build ?? 20348,
              UpdatesListed: h.updates !== null,
              Updates: h.updates ?? [],
              BootTime: 'x',
              BootTimeReadings: h.boot ?? ['2026-12-11T14:00:00Z'],
              BootTimeToleranceMinutes: h.margin ?? 0,
            },
          }),
        ]),
  ]
  const collected = h.collected === null ? null : T(h.collected ?? '2026-12-12T00:00:00Z')
  const unit = { key: 'u', evidenceId: 1, prefix: '', name: 'web01.zip', sources, computers: [], unread: [], collected, added: T('2026-12-13T00:00:00Z') }
  return {
    host: { key: 'web01', name: 'WEB01', named: 'system', units: [unit] },
    snapshot: new Map([['u', rows]]),
    hits: new Map(Object.entries(h.hits ?? {}).map(([k, v]) => [k, { count: 1, rows: [row({ summary: '<img src=x>' })], ...v }])),
    boots: (h.boots ?? []).map((ts) => row({ ts: T(ts), eventId: 6005 })),
    installs: (h.installs ?? []).map((i) => ({ ...i, row: row({ eventId: 19 }) })),
    audited: new Map(),
  }
}
const read = (h: Host, dismissed = {}) => assessHost(CHECK, facts(h), dismissed)
const at = (s: string, applied = false) => ({ kb: 'KB5000001', from: T(s), to: T(s), applied })

describe('the status of a host', () => {
  it.each<[string, Host, string, string]>([
    ['the update is not in a list that was read', { updates: ['KB4999999'] }, 'exposed', 'missing'],
    ['the update is in, and Windows started before it existed', { updates: ['KB5000001'], boot: ['2026-12-06T00:00:00Z'] }, 'exposed', 'inactive'],
    ['the update went in after the last start', { updates: ['KB5000001'], installs: [at('2026-12-11T20:00:00Z')] }, 'exposed', 'inactive'],
    ['the update went in before the last start', { updates: ['KB5000001'], installs: [at('2026-12-11T10:00:00Z')] }, 'fixed', 'active'],
    ['Windows says the update reached its final state', { updates: ['KB5000001'], installs: [at('2026-12-11T20:00:00Z', true)] }, 'fixed', 'active'],
    ['nothing says which came first', { updates: ['KB5000001'] }, 'confirm', 'order-unknown'],
    ['the start is known only to a day', { updates: ['KB5000001'], margin: 840, installs: [at('2026-12-11T10:00:00Z')] }, 'confirm', 'order-unknown'],
    ['the update may not be enough', { build: 14393, updates: ['KB5000002'] }, 'confirm', 'confirm'],
    ['no fix exists for this Windows', { build: 9600, updates: ['KB4999999'] }, 'exposed', 'no-fix'],
    // everything below is something missing: none of it may read as fixed or as not concerned
    ['there is no system information', { system: false }, 'unknown', 'unknown'],
    ['no update is listed', { updates: null }, 'unknown', 'unknown'],
    ['the check does not know this Windows', { build: 26100, updates: ['KB5000001'] }, 'unknown', 'unknown'],
    ['the package is older than the fix', { updates: ['KB4999999'], collected: '2026-12-05T00:00:00Z' }, 'unknown', 'unknown'],
    ['later updates may carry the fix', { updates: ['KB4999999'], collected: '2027-01-20T00:00:00Z' }, 'unknown', 'unknown'],
    ['there is no list of services', { role: false, services: null, updates: ['KB4999999'] }, 'unknown', 'missing'],
    ['the list of services is empty', { role: false, services: { rows: 0 }, updates: ['KB4999999'] }, 'unknown', 'missing'],
    ['the list of services was read in part', { role: false, services: { partial: 'cut' }, updates: ['KB4999999'] }, 'unknown', 'missing'],
    ['the list of services was read whole, without the role', { role: false, updates: ['KB4999999'] }, 'not-concerned', 'missing'],
  ])('when %s', (_what, h, verdict, fix) => {
    const r = read(h)
    expect([r.verdict, r.fix.state]).toEqual([verdict, fix])
  })

  it('is "traces" for a strong one, whatever the fix and the role say', () => {
    expect(read({ role: false, hits: { strong: {} } }).verdict).toBe('traces')
    expect(read({ updates: ['KB5000001'], installs: [at('2026-12-11T10:00:00Z')], hits: { strong: {} } }).verdict).toBe('traces')
  })

  it('is not raised by a lead, which is given as something to read', () => {
    const r = read({ updates: ['KB5000001'], installs: [at('2026-12-11T10:00:00Z')], hits: { lead: {} } })
    expect(r.verdict).toBe('fixed')
    expect(r.steps.map((s) => s.kind)).toEqual(['read-leads', 'collect'])
  })

  it('leaves "traces" once each one is set aside, and keeps the reason', () => {
    const r = read({ updates: ['KB4999999'], hits: { strong: {} } }, { strong: 'our own test' })
    expect(r.verdict).toBe('exposed')
    expect(r.traces[0]).toMatchObject({ state: 'dismissed', note: 'our own test', count: 1 })
  })
})

describe('the last start', () => {
  it('that may be before or after the fix settles nothing', () => {
    const r = read({ updates: ['KB5000001'], boot: ['2026-12-06T00:00:00Z', '2026-06-12T00:00:00Z', '2026-12-11T00:00:00Z'] })
    expect([r.fix.restarted, r.fix.state]).toEqual(['unknown', 'order-unknown'])
  })
  it('cannot be after the package was made', () => {
    const r = read({ updates: ['KB5000001'], boot: ['2026-12-06T00:00:00Z', '2027-06-12T00:00:00Z'] })
    expect([r.fix.restarted, r.fix.state]).toEqual(['before', 'inactive'])
  })
  it('is settled by the start in the event log that agrees with it', () => {
    const r = read({ updates: ['KB5000001'], margin: 60, boot: ['2026-12-11T14:00:00Z'], boots: ['2026-12-11T13:00:05Z'], installs: [at('2026-12-11T12:30:00Z')] })
    expect(r.fix).toMatchObject({ state: 'active', boot: { fromLog: true } })
  })
  it('seen only in a log may not be the last one', () => {
    const r = read({ updates: ['KB5000001'], boot: [], boots: ['2026-12-01T00:00:00Z'] })
    expect(r.fix).toMatchObject({ restarted: 'unknown', state: 'order-unknown' })
  })
})

describe('a test that found nothing', () => {
  it('is "not checked" when the package has nothing for it', () => {
    const r = read({})
    expect(r.traces.map((t) => t.state)).toEqual(['none', 'none', 'not-checked'])
    expect(r.missing).toEqual(['iis-log'])
    expect(r.steps.at(-1)).toEqual({ kind: 'collect', source: 'iis-log' })
  })
  it('says when its log starts after the fix came out, or was read in part', () => {
    const r = read({ log: { from: T('2026-12-10T00:00:00Z'), partial: 'cut' } })
    expect(r.traces[1].gaps.map((g) => g.kind)).toEqual(['partial', 'starts-late'])
  })
})

describe('the parent of a listed process', () => {
  const p = (processId: number, processName: string, parentProcessId: number, processStart?: string) =>
    row({ artifactType: 'process', processId, processName, parentProcessId, ...(processStart ? { processStart } : {}) } as Partial<EventRow>)
  it('is named from the list, unless its number was used again', () => {
    const [, child] = nameParents([p(10, 'w3wp.exe', 1), p(20, 'cmd.exe', 10)])
    expect(child.parentProcessName).toBe('w3wp.exe')
    const [, other] = nameParents([p(10, 'w3wp.exe', 1, '2026-12-11T12:00:00Z'), p(20, 'cmd.exe', 10, '2026-12-11T10:00:00Z')])
    expect(other.parentProcessName).toBeUndefined()
  })
})

describe('what is handed over', () => {
  const results = () => sortResults([read({ updates: ['KB4999999'], hits: { strong: {}, lead: {} } }, { lead: 'known <admin>' }), { ...read({ role: false }), key: 'b', name: '=cmd' }])
  const report = (lang: 'en' | 'fr') => fleetHtml({ caseName: 'Case & co', check: CHECK, results: results(), lang, generatedAt: T('2026-12-12T00:00:00Z') })

  it('escapes what comes from the evidence, and holds the records behind each cell', () => {
    const html = report('en')
    expect(html).not.toContain('<img')
    expect(html).toContain('&lt;img src=x&gt;')
    expect(html).toContain('Example &lt;flaw&gt;')
    expect(html).toContain('known &lt;admin&gt;')
    expect(html).toContain('does not show that the host was not attacked')
  })
  it('is in French when the report is', () => {
    const html = report('fr')
    for (const s of ['lang="fr"', 'Traces trouvées', 'Rôle exemple', '08/12/2026']) expect(html).toContain(s)
    for (const s of ['Traces found', 'undefined', 'Example role']) expect(html).not.toContain(s)
  })
  it('is one CSV line per host, that a spreadsheet does not run', () => {
    const csv = fleetCsv({ check: CHECK, results: results(), lang: 'en' })
    expect(csv.trim().split(/\r?\n/)).toHaveLength(3)
    expect(csv).not.toMatch(/(^|\n)"?=cmd/)
  })
  it('names one update as one, and says when the order is not known', () => {
    const line = (h: Host) => cells(CHECK, read(h), 'en', utcFormats('en'))
    expect(line({ updates: ['KB4999999'] }).fix[0]).toBe('Missing: KB5000001 is not in the installed updates.')
    expect(line({ updates: ['KB4999999'] }).next[0]).toBe('Install KB5000001, then restart.')
    expect(line({ updates: ['KB5000001'] }).fix[0]).toMatch(/the package does not say/)
  })
})
