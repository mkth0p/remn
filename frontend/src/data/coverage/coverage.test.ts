import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { defaultSettings, RemnDB, setDb, type Case, type EventRow, type Evidence, type Finding } from '../../db/schema'
import type { CoverageMap, LimitSay } from './analyse'
import { silences } from './analyse'
import { loadCoverage, readUtc, savePeriod } from './load'
import { ASPECTS, SOURCE, SOURCES } from './registry'
import type { Run } from './scan'
import { coverageText } from './text'

/** Cases made for what the map must say of them: every name and address here is invented. */
const H = 3_600_000
const D = 24 * H
const T0 = Date.UTC(2026, 3, 1)
const NOW = T0 + 40 * D
const kase: Case = { id: 1, name: 'Coverage', createdAt: 1, updatedAt: 1, storage: 'browser', settings: defaultSettings() }
let db: RemnDB

beforeEach(async () => {
  db = new RemnDB(`coverage-${Math.random()}`)
  setDb(db)
  await db.cases.add(kase)
})
afterEach(async () => {
  await db.delete()
  setDb(null)
})

type Row = Partial<EventRow>
const add = (rows: Row[]) => db.events.bulkAdd(rows.map((r) => ({ caseId: 1, evidenceId: 1, ...r }) as EventRow))
const every = (from: number, to: number, step: number, row: Row): Row[] => Array.from({ length: Math.floor((to - from) / step) + 1 }, (_, i) => ({ ...row, ts: from + i * step }))
const sec = (computer: string, eventId: number, more: Row = {}): Row => ({ channel: 'Security', provider: 'Microsoft-Windows-Security-Auditing', computer, eventId, ...more })
const sys = (computer: string, eventId: number, more: Row = {}): Row => ({ channel: 'System', provider: 'Microsoft-Windows-Eventlog', computer, eventId, ...more })
const cmd: Row = { processName: 'C:\\Windows\\System32\\cmd.exe', commandLine: 'cmd /c whoami' }
/** a host that recorded all the map asks of a workstation, for ten days, a record every four hours */
const complete = (computer: string): Row[] => [
  ...every(T0, T0 + 10 * D, 4 * H, sec(computer, 4624)),
  ...every(T0, T0 + 10 * D, 4 * H, sec(computer, 4688, cmd)),
  ...every(T0, T0 + 10 * D, 4 * H, sec(computer, 4698)),
  ...every(T0, T0 + 10 * D, 4 * H, sys(computer, 7036)),
  ...every(T0, T0 + 10 * D, 4 * H, sys(computer, 7045)),
  ...every(T0, T0 + 10 * D, 4 * H, { channel: 'Microsoft-Windows-PowerShell/Operational', computer, eventId: 4104, level: 5 }),
  ...[1, 3, 11].flatMap((id) => every(T0, T0 + 10 * D, 4 * H, { channel: 'Microsoft-Windows-Sysmon/Operational', provider: 'Microsoft-Windows-Sysmon', computer, eventId: id, ...cmd })),
  ...every(T0, T0 + 10 * D, 4 * H, { channel: 'Microsoft-Windows-Windows Defender/Operational', computer, eventId: 1000 }),
]
const examine = (from = T0 + D, to = T0 + 9 * D) => savePeriod(1, { from, to })
const load = () => loadCoverage(kase, undefined, NOW)
const says = (m: CoverageMap, kind: LimitSay['kind']) => m.limits.filter((l) => l.say.kind === kind).map((l) => l.say)
const lines = (m: CoverageMap) => m.limits.map((l) => coverageText('en').limit(l.say))
const level = (m: CoverageMap, host: string, aspect: string) => m.hosts.find((h) => h.name === host)!.aspects.find((a) => a.aspect === aspect)!

describe('a Windows host', () => {
  it('has no limit when all that is asked was recorded for the whole period', async () => {
    await add(complete('WS01'))
    await examine()
    const m = await load()
    expect(lines(m)).toEqual([])
    expect(m.collect).toEqual([])
  })

  it('says that a device package without web logs or process auditing cannot rule out an attack', async () => {
    await add([
      ...every(T0, T0 + 10 * D, 4 * H, sec('WEB01', 4624)),
      // what Windows writes at its own start is not process auditing
      ...['Registry', 'C:\\Windows\\System32\\smss.exe', 'C:\\Windows\\System32\\services.exe'].map((processName) => sec('WEB01', 4688, { ts: T0, processName })),
      ...['service', 'process', 'connection', 'task', 'autorun', 'prefetch'].map((k): Row => ({
        computer: 'WEB01',
        recordKind: 'observation',
        category: `collection:${k}`,
        artifactType: k,
        observedAt: T0 + 10 * D,
      })),
      { computer: 'WEB01', recordKind: 'observation', category: 'collection:process', artifactType: 'process', image: 'C:\\Windows\\System32\\inetsrv\\w3wp.exe', observedAt: T0 + 10 * D },
    ])
    await examine()
    const m = await load()
    const text = lines(m).join('\n')
    expect(level(m, 'WEB01', 'web').level).toBe('none')
    expect(level(m, 'WEB01', 'commands').level).toBe('none')
    expect(level(m, 'WEB01', 'programs')).toMatchObject({ level: 'part' })
    expect(text).toMatch(/WEB01 cannot be told from the evidence \(not in the case: web server logs\)/)
    expect(text).toMatch(/only the events 4688 Windows writes while it starts: process creation was not audited/)
    const next = m.collect.map((c) => coverageText('en').collect(c).what)
    expect(next.some((x) => /^Web server logs on WEB01: .*inetpub/.test(x))).toBe(true)
    expect(next.some((x) => /^On WEB01, turn on: Audit Policy: "Process Creation"/.test(x))).toBe(true)
  })

  it('does not ask web logs of a host with no sign of a web server', async () => {
    await add(every(T0, T0 + D, H, sec('WS01', 4624)))
    expect(level(await load(), 'WS01', 'web').level).toBe('na')
  })

  it('names a log that starts after the period, and says when it was cleared', async () => {
    await add([
      ...complete('WS01').filter((r) => r.channel !== 'Security' || r.ts! >= T0 + 4 * D),
      { channel: 'Security', provider: 'Microsoft-Windows-Eventlog', computer: 'WS01', eventId: 1102, subjectUser: 'amy', ts: T0 + 4 * D },
    ])
    await examine()
    const m = await load()
    expect(says(m, 'cleared')).toEqual([{ kind: 'cleared', host: 'WS01', items: [{ log: 'Security', ts: T0 + 4 * D, by: 'amy' }], total: 1 }])
    expect(says(m, 'late')).toContainEqual(expect.objectContaining({ aspects: expect.arrayContaining(['logons']), items: [{ name: 'WS01', start: T0 + 4 * D, why: 'cleared' }] }))
    expect(lines(m).join('\n')).toContain('from 2026-04-05 00:00:00Z, where the log was cleared. Nothing can be said of the time between.')
    // Sysmon recorded the programs from the start
    expect(level(m, 'WS01', 'programs').late).toBeUndefined()
  })

  it('says a log rolled over when its first record is not its number one', async () => {
    await add(complete('WS01').filter((r) => r.channel !== 'Security' || r.ts! >= T0 + 4 * D))
    await db.evidence.add({
      caseId: 1,
      name: 'Security.evtx',
      size: 1,
      kind: 'evtx',
      format: 'evtx',
      status: 'done',
      integrity: 'verified',
      addedAt: 0,
      count: 1,
      stats: {
        sequences: [
          { file: 'Security.evtx', count: 10, channel: 'Security', channels: 1, computer: 'WS01', computers: 1, first: 88_001, last: 88_900, missing: 0, firstTs: T0 + 4 * D, lastTs: T0 + 10 * D },
        ],
      },
    } as Evidence)
    await examine()
    expect(says(await load(), 'late')).toContainEqual(expect.objectContaining({ aspects: expect.arrayContaining(['logons']), items: [expect.objectContaining({ why: 'overwritten' })] }))
  })

  it('finds the days a log was silent while the machine wrote to its others, and not a machine that was off', async () => {
    const quiet = (r: Row) => r.ts! > T0 + 3 * D && r.ts! < T0 + 5 * D
    await add([...complete('WS01').filter((r) => !(r.channel === 'Security' && quiet(r))), ...complete('WS02').filter((r) => !quiet(r)), sys('WS02', 6006, { ts: T0 + 3 * D })])
    await examine()
    const m = await load()
    expect(says(m, 'silent')).toEqual([{ kind: 'silent', source: 'security', items: [{ name: 'WS01', from: T0 + 3 * D, to: T0 + 5 * D, more: 0 }], total: 1 }])
    expect(says(m, 'dark')).toEqual([{ kind: 'dark', items: [{ name: 'WS02', from: T0 + 3 * D, to: T0 + 5 * D, stopped: true }], total: 1 }])
  })

  it('ends what was recorded where auditing was turned off, unless it went on being recorded', async () => {
    const off = (computer: string): Row =>
      sec(computer, 4719, { ts: T0 + 5 * D, subjectUser: 'amy', data: { SubcategoryGuid: '{0cce9215-69ae-11d9-bed3-505054503030}', AuditPolicyChanges: '%%8448' } })
    await add([...complete('WS01').filter((r) => r.eventId !== 4624 || r.ts! <= T0 + 5 * D), off('WS01'), ...complete('WS02'), off('WS02')])
    await examine()
    const m = await load()
    expect(says(m, 'audit-off').map((s) => (s as { host: string }).host)).toEqual(['WS01'])
    expect(level(m, 'WS01', 'logons')).toMatchObject({ early: true, last: T0 + 5 * D })
    expect(level(m, 'WS02', 'logons').early).toBeUndefined()
  })

  it('does not take a Defender for Endpoint timeline for the logs it is named after', async () => {
    await add(every(T0, T0 + D, H, sec('WS01', 4624, { provider: 'Microsoft-Windows-Security-Auditing via Defender for Endpoint' })))
    const m = await load()
    expect(level(m, 'WS01', 'logons')).toMatchObject({ level: 'part', by: ['mde'], missing: [{ source: 'security', why: 'absent' }] })
  })
})

describe('a Microsoft 365 tenant', () => {
  const ual = (operation: string, subjectUser: string, more: Row = {}): Row => ({ channel: 'Exchange', category: 'M365 Exchange', operation, subjectUser, ...more })
  const signin = (subjectUser: string, isInteractive: boolean): Row => ({ channel: 'Entra SignIn', category: 'sign-in', operation: 'SignIn', subjectUser, data: { isInteractive } })

  it('says what an export without message access, token sign-ins or files leaves open', async () => {
    await add([...every(T0, T0 + 10 * D, 6 * H, ual('New-InboxRule', 'amy@contoso.com')), ...every(T0 + 4 * D, T0 + 10 * D, 6 * H, signin('amy@contoso.com', true))])
    await examine()
    const m = await load()
    const text = lines(m).join('\n')
    expect(m.hosts).toEqual([])
    expect(text).toMatch(/Which messages were opened cannot be told from the evidence \(the records of the Unified Audit Log \(Exchange\) are there with no MailItemsAccessed among them/)
    expect(text).toMatch(/hold no non-interactive sign-in/)
    expect(says(m, 'late')).toContainEqual(expect.objectContaining({ aspects: ['signins'], items: [{ name: null, start: T0 + 4 * D }] }))
    // the sign-ins kept 30 days: past, forty days on; the audit log 180: still to be had
    expect(m.collect.find((c) => c.source === 'entra-signin')).toMatchObject({ since: NOW - 30 * D, gone: true })
    expect(m.collect.find((c) => c.source === 'ual-exchange')).toMatchObject({ before: T0 + D + 180 * D })
  })

  it('tells an account with no record from a tenant with none, and names auditing that was turned off', async () => {
    await add([
      ...every(T0, T0 + 10 * D, 6 * H, ual('MailItemsAccessed', 'amy@contoso.com')),
      ...every(T0, T0 + 10 * D, 6 * H, ual('Send', 'bob@contoso.com')),
      ual('Set-Mailbox', 'admin@contoso.com', { ts: T0 + 2 * D, data: { Identity: 'bob', AuditEnabled: 'False' } }),
      ual('Set-Mailbox', 'admin@contoso.com', { ts: T0 + 6 * D, data: { Identity: 'bob', AuditEnabled: 'True' } }),
    ])
    await db.findings.add({
      caseId: 1,
      ruleId: 'r',
      key: 'k',
      title: 't',
      severity: 'high',
      source: 'events',
      ts: T0 + D,
      tsEnd: T0 + 9 * D,
      entities: { user: 'Bob@contoso.com' },
      count: 1,
      refs: [1],
      attack: [],
      status: 'new',
      createdAt: 0,
    } as unknown as Finding)
    const m = await load()
    expect(m.period).toMatchObject({ by: 'findings', from: T0 + D })
    expect(says(m, 'quiet-accounts')).toEqual([{ kind: 'quiet-accounts', aspect: 'mail-read', where: { names: ['bob@contoso.com'], total: 1 } }])
    expect(says(m, 'tenant-audit-off')).toEqual([{ kind: 'tenant-audit-off', operation: 'Set-Mailbox', target: 'bob', ts: T0 + 2 * D, by: 'admin@contoso.com', until: T0 + 6 * D }])
    expect(m.accounts[0]).toMatchObject({ account: 'bob@contoso.com', named: true })
  })
})

describe('silences', () => {
  it('needs the others to go on: one stray record is not a machine at work', () => {
    const runs: Run[] = [
      [0, H, 40],
      [30 * H, 31 * H, 40],
    ]
    expect(silences(runs, [[0, 31 * H, 50]], 24)).toEqual([[H, 30 * H]])
    expect(silences(runs, [...runs, [15 * H, 15 * H, 1]], 24)).toEqual([])
    expect(silences(runs, [[0, 31 * H, 50]], 48)).toEqual([])
    // two records a day apart are a quiet log, not a silent one
    expect(
      silences(
        [
          [0, 0, 1],
          [30 * H, 30 * H, 1],
        ],
        [[0, 31 * H, 50]],
        24,
      ),
    ).toEqual([])
  })
})

describe('the words', () => {
  it('has a text in both languages for every limit and every item, with no gap in it', async () => {
    await add([
      ...complete('WS01').filter((r) => r.channel !== 'Security' || r.ts! >= T0 + 4 * D),
      ...every(T0, T0 + D, H, sec('SRV02', 4624)),
      { ts: T0, channel: 'Exchange', category: 'M365 Exchange', operation: 'Send', subjectUser: 'amy@contoso.com' },
    ])
    await examine()
    const m = await load()
    for (const lang of ['en', 'fr'] as const) {
      const t = coverageText(lang)
      const all = [...m.limits.map((l) => t.limit(l.say)), ...m.collect.flatMap((c) => Object.values(t.collect(c))), ...Object.values(t.report(m)).flat(3)]
      expect(all.length).toBeGreaterThan(20)
      for (const x of all) expect(x).not.toMatch(/undefined|null|NaN|\(\)|\[object/)
      expect(t.report(m).rows.map((r) => r[0])).toEqual(['SRV02', 'WS01', 'Microsoft 365'])
    }
  })
  it('knows every source an aspect asks for', () => {
    for (const a of ASPECTS) for (const id of [...a.full, ...a.part].map((n) => n.source).concat(a.collect)) expect(SOURCE.has(id), `${a.id} asks for ${id}`).toBe(true)
    expect(new Set(SOURCES.map((s) => s.id)).size).toBe(SOURCES.length)
  })
  it('reads a time as UTC and refuses a day that does not exist', () => {
    expect(readUtc('2026-04-02 08:15')).toBe(Date.UTC(2026, 3, 2, 8, 15))
    expect(readUtc('2026-04-02 08:15:30Z')).toBe(Date.UTC(2026, 3, 2, 8, 15, 30))
    expect(readUtc('2026-04-02')).toBe(Date.UTC(2026, 3, 2))
    expect(readUtc('2026-02-31')).toBeNull()
    expect(readUtc('yesterday')).toBeNull()
  })
})
