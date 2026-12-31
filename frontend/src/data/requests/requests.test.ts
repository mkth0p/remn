import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { defaultSettings, getDb, RemnDB, setDb, type Case, type EventRow, type Evidence, type Finding } from '../../db/schema'
import { loadCoverage, savePeriod } from '../coverage/load'
import { SOURCE } from '../coverage/registry'
import { coverageText } from '../coverage/text'
import { covers, readAnswers, settledBy } from './answers'
import { joined, M365_ITEMS, planRequests, safeHost, WINDOWS_ITEMS, type OpenQuestion, type RequestItem } from './build'
import windowsScript from './collect-windows.ps1?raw'
import { loadAnswers, loadOpenQuestions, loadRequests, makeRequest, progressOf } from './requests'
import { newRequestId, planLines, renderScript } from './script'

/** Every host, account and address here is invented. */
const H = 3_600_000
const D = 24 * H
const T0 = Date.UTC(2026, 3, 1)
const NOW = T0 + 20 * D
const ID = 'r20260401-0a1b2c'
const kase: Case = { id: 1, name: 'Requests', createdAt: 1, updatedAt: 1, storage: 'browser', settings: defaultSettings() }
let db: RemnDB
beforeEach(async () => {
  db = new RemnDB(`requests-${Math.random()}`)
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
const logon: Row = { channel: 'Security', provider: 'Microsoft-Windows-Security-Auditing', computer: 'WS01.corp.example', eventId: 4624 }
const load = () => loadCoverage(kase, undefined, NOW)
const iso = (ms: number) => new Date(ms).toISOString()
/** a package a script brought back, as the server's parser keeps it */
const back = (id: string, host: string | null, items: { source: string; outcome: string; spans?: [string, string][]; [k: string]: unknown }[], settings: object = {}, at = NOW) =>
  db.evidence.add({
    caseId: 1,
    name: 'back.zip',
    size: 1,
    kind: 'package',
    integrity: 'verified',
    addedAt: at,
    status: 'done',
    count: 0,
    stats: { requests: [{ id, host, collectedAt: iso(at), items: items.map((i) => ({ spans: [['', '']], ...i })), settings }] },
  } as Evidence)
const of = (items: RequestItem[], source: string) => items.find((i) => i.source === source)

describe('what is asked for', () => {
  it('is what the host lacks and no more, over the period examined', async () => {
    await add([...every(T0, T0 + 10 * D, 4 * H, logon), { computer: 'WS01.corp.example', category: 'collection:prefetch', recordKind: 'observation', observedAt: T0 }])
    await savePeriod(1, { from: T0 + D, to: T0 + 5 * D })
    const { items, byHand } = planRequests(await load())
    const asked = items.map((i) => i.source)
    expect(asked).toEqual(expect.arrayContaining(['sysmon', 'amcache', 'system', 'powershell', 'mft', 'task-scheduler']))
    expect(asked).not.toContain('security')
    expect(asked).not.toContain('prefetch')
    expect(asked).not.toContain('web')
    expect(of(items, 'sysmon')).toMatchObject({ host: 'WS01.corp.example', spans: [[T0 + D, T0 + 5 * D]], aspects: expect.arrayContaining(['programs', 'commands']) })
    // no script exports the portal's timeline or reads the raw change journal
    expect(byHand.map((i) => [i.source, i.why])).toEqual(
      expect.arrayContaining([
        ['mde', 'other'],
        ['usn', 'other'],
      ]),
    )
  })

  it('asks a log that starts late for the time before it, not for what the case holds', async () => {
    await add(every(T0 + 4 * D, T0 + 10 * D, 4 * H, logon))
    await savePeriod(1, { from: T0, to: T0 + 9 * D })
    expect(of(planRequests(await load()).items, 'security')).toMatchObject({ spans: [[T0, T0 + 4 * D]] })
  })

  it('widens by a week a period taken from the findings', async () => {
    await add(every(T0, T0 + D, 4 * H, logon))
    await db.findings.add({ caseId: 1, ruleId: 'x', title: 'x', severity: 'high', status: 'new', ts: T0 + 12 * H, entities: {}, refs: [] } as unknown as Finding)
    expect(of(planRequests(await load()).items, 'sysmon')!.spans).toEqual([[T0 + 12 * H - 7 * D, T0 + 12 * H + 7 * D]])
  })

  it('narrows the audit log to the operations it lacks, and the sign-ins to those made with a token', async () => {
    await add([
      ...every(T0, T0 + D, H, { channel: 'Exchange', category: 'M365 Exchange', operation: 'New-InboxRule', user: 'amy@example.test' }),
      ...every(T0, T0 + D, H, { channel: 'Entra SignIn', category: 'Entra sign-in', operation: 'SignIn', user: 'amy@example.test', data: { isInteractive: true } }),
    ])
    const { items } = planRequests(await load())
    expect(of(items, 'ual-exchange')).toMatchObject({ host: null, only: 'MailItemsAccessed,Send,SendAs,SendOnBehalf' })
    expect(of(items, 'entra-signin')).toMatchObject({ only: 'nonInteractiveUser', aspects: ['token-signins'] })
    expect(of(items, 'ual-files')!.only).toBeUndefined()
  })

  it('takes an open question of the investigator for its host and time, and leaves out the parts the case holds', async () => {
    await add(every(T0, T0 + D, 4 * H, logon))
    const q: OpenQuestion = {
      id: 'q1',
      ask: 'Which program on WS01 opened the connection?',
      scope: 'host',
      host: 'WS01',
      sources: ['sysmon', 'security', 'nonsense', 'ual-files'],
      from: T0,
      to: T0 + 3 * D,
    }
    const { items } = planRequests(await load(), [], [q])
    expect(of(items, 'sysmon')!.questions).toEqual([{ id: 'q1', ask: q.ask }])
    expect(of(items, 'security')).toMatchObject({ spans: [[T0 + D, T0 + 3 * D]], questions: [{ id: 'q1' }] })
    expect(items[0].questions).toHaveLength(1)
    expect(items.some((i) => i.source === 'ual-files' || i.source === 'nonsense')).toBe(false)
  })

  it('cannot name in a script a host known by its address, or one whose name is not a name', async () => {
    await add([...every(T0, T0 + D, 4 * H, { ...logon, computer: '10.0.0.5' }), ...every(T0, T0 + D, 4 * H, { ...logon, computer: "x'; Remove-Item C:\\" })])
    const { items, byHand } = planRequests(await load())
    expect(items).toEqual([])
    expect(new Set(byHand.map((i) => i.why))).toEqual(new Set(['other', 'address', 'name']))
  })

  it('joins periods that touch', () => {
    expect(joined([[5, 9], [1, 3], [3, 4], [8, null], [20, 21]])).toEqual([[1, 4], [5, null]]) // prettier-ignore
    expect(joined([[4, 5], [null, 2]])).toEqual([[null, 2], [4, 5]]) // prettier-ignore
  })
})

describe('the script', () => {
  const item = (more: Partial<RequestItem> = {}): RequestItem => ({ host: 'ws01.corp.example', source: 'sysmon', spans: [[T0 + 1, T0 + D + 1]], weight: 'high', aspects: [], questions: [], ...more })

  it('carries one line per item and period, and the same request writes the same script', () => {
    const text = renderScript('windows', ID, [item(), item({ source: 'settings', spans: [[null, null]] })], NOW)
    expect(text).toContain("  @{ Host = 'WS01'; Source = 'sysmon'; From = '2026-04-01T00:00:00Z'; To = '2026-04-02T00:00:01Z' }\r\n  @{ Host = 'WS01'; Source = 'settings'; From = ''; To = '' }")
    expect(text).not.toContain('@@')
    // Windows PowerShell reads a file without a byte order mark in the machine's own code page
    expect(/^[\x00-\x7f]*$/.test(text)).toBe(true) // eslint-disable-line no-control-regex
    expect(renderScript('windows', ID, [item(), item({ source: 'settings', spans: [[null, null]] })], NOW)).toBe(text)
    expect(newRequestId(NOW)).toMatch(/^r20260421-[0-9a-f]{6}$/)
  })

  it('takes no value of the evidence that is not a name', () => {
    for (const host of ["WS01'; Stop-Computer; '", 'WS01\u2019', 'WS01\n', '', '$(whoami)', 'a'.repeat(64), '10.0.0.5']) expect(safeHost(host)).toBe(false)
    expect(() => renderScript('windows', ID, [item({ host: "WS01'" })], NOW)).toThrow()
    expect(() => renderScript('windows', ID, [item({ source: "x'" })], NOW)).toThrow()
    expect(() => renderScript('windows', "x'", [item()], NOW)).toThrow()
    expect(planLines('m365', [item({ host: null, source: 'ual-exchange', only: "Send,x'; Remove-Mailbox" })], NOW)[0]).toContain("Only = 'Send' }")
  })

  it('does not ask a service for what it has deleted', () => {
    const cloud = (source: string, spans: RequestItem['spans']) => planLines('m365', [item({ host: null, source, spans })], NOW)
    expect(cloud('entra-signin', [[NOW - 90 * D, NOW - 40 * D]])).toEqual([])
    expect(renderScript('m365', ID, [item({ host: null, source: 'entra-signin', spans: [[NOW - 90 * D, NOW - 40 * D]] })], NOW)).toBe('')
    expect(cloud('entra-signin', [[NOW - 90 * D, NOW - D]])[0]).toContain(`From = '${iso(NOW - 30 * D).slice(0, 19)}Z'`)
    expect(cloud('ual-files', [[null, null]])[0]).toContain(`From = '${iso(NOW - 180 * D).slice(0, 19)}Z'; To = ''`)
  })

  it('knows every item the plan may give it, and reads the logs the coverage map looks for', () => {
    for (const id of [...WINDOWS_ITEMS, ...M365_ITEMS]) if (id !== 'settings') expect(SOURCE.get(id)?.scope).toBe(WINDOWS_ITEMS.includes(id) ? 'host' : 'tenant')
    for (const id of WINDOWS_ITEMS) {
      expect(windowsScript).toContain(`'${id}'`)
      for (const channel of SOURCE.get(id)?.channels ?? []) expect(windowsScript).toContain(`'${channel}'`)
    }
  })
})

describe('what comes back', () => {
  it('settles what the host does not have: the map says so, and it is not asked for again', async () => {
    await add(every(T0, T0 + 10 * D, 4 * H, logon))
    await savePeriod(1, { from: T0 + D, to: T0 + 5 * D })
    await back(ID, 'WS01', [
      { source: 'sysmon', outcome: 'absent', detail: 'Sysmon is not installed' },
      { source: 'system', outcome: 'empty', spans: [[iso(T0), iso(T0 + 6 * D)]] },
      { source: 'prefetch', outcome: 'off' },
      { source: 'amcache', outcome: 'locked' },
      { source: 'srum', outcome: 'failed' },
    ])
    const map = await load()
    const said = map.limits.map((l) => coverageText('en').limit(l.say)).join('\n')
    expect(said).toContain('does not exist there (asked on 2026-04-21): Sysmon log')
    expect(said).toContain('holds nothing of the period there (asked on 2026-04-21): System log')
    expect(map.limits.map((l) => coverageText('fr').limit(l.say)).join('\n')).toContain("n'existe pas sur place (demandé le 21/04/2026) : journal Sysmon")
    expect(map.collect.filter((c) => c.kind === 'collect').map((c) => c.source)).not.toEqual(expect.arrayContaining(['sysmon']))
    const { items, byHand } = planRequests(map, await loadAnswers(1))
    for (const gone of ['sysmon', 'system', 'prefetch']) expect(of(items, gone)).toBeUndefined()
    // a failure is tried again; what Windows locks is for another tool
    expect(of(items, 'srum')).toBeTruthy()
    expect(of(byHand, 'amcache')).toMatchObject({ why: 'locked' })
    // a wider period is a new question for a log that was read, not for one that does not exist
    await savePeriod(1, { from: T0 - 5 * D, to: T0 + 5 * D })
    const wider = planRequests(await load(), await loadAnswers(1)).items
    expect(of(wider, 'system')).toBeTruthy()
    expect(of(wider, 'sysmon')).toBeUndefined()
  })

  it('tells a quiet machine from one that records nothing, from the settings it read', async () => {
    const policy = (n: number) => ({ audit: { '0CCE9227-69AE-11D9-BED3-505054503030': n } })
    await add(every(T0, T0 + 10 * D, 4 * H, logon))
    expect(of(planRequests(await load()).items, 'settings')).toMatchObject({ aspects: expect.arrayContaining(['tasks']) })
    const id = await back(ID, 'WS01', [{ source: 'settings', outcome: 'collected' }], policy(0))
    let map = await load()
    const text = () => map.limits.map((l) => coverageText('en').limit(l.say)).join('\n')
    expect(text()).toContain('no event 4698: they were not being recorded, or none happened (settings read on the host on 2026-04-21: recording is off)')
    expect(map.collect.some((c) => c.kind === 'enable' && c.aspects.includes('tasks'))).toBe(true)
    expect(of(planRequests(map, await loadAnswers(1)).items, 'settings')).toBeUndefined()
    await db.evidence.delete(id)
    await back(ID, 'WS01', [{ source: 'settings', outcome: 'collected' }], policy(3))
    map = await load()
    expect(text()).toContain('recording is on)')
    expect(map.collect.some((c) => c.kind === 'enable' && c.aspects.includes('tasks'))).toBe(false)
  })

  it('says a log starts where it does because the host has nothing older', async () => {
    await add(every(T0 + 4 * D, T0 + 10 * D, 4 * H, logon))
    await savePeriod(1, { from: T0, to: T0 + 9 * D })
    await back(ID, 'WS01', [{ source: 'security', outcome: 'empty', spans: [[iso(T0), iso(T0 + 4 * D)]], oldest: iso(T0 + 4 * D) }])
    const map = await load()
    expect(map.limits.map((l) => coverageText('en').limit(l.say)).join('\n')).toContain('from 2026-04-05 00:00:00Z, the host having been asked and holding nothing older')
    expect(map.collect.some((c) => c.kind === 'extend')).toBe(false)
  })

  it('compares the case with what it could say when it asked', async () => {
    await add(every(T0, T0 + 10 * D, 4 * H, logon))
    const map = await load()
    const q: OpenQuestion = { id: 'q1', ask: 'Which program ran?', scope: 'host', host: 'WS01', sources: ['sysmon'], from: null, to: null }
    const { items } = planRequests(map, [], [q])
    const made = (await makeRequest(kase, 'windows', items, map, [], NOW))!
    expect(made.request.sha256).toMatch(/^[0-9a-f]{64}$/)
    expect((await loadRequests(kase)).map((r) => r.id)).toEqual([made.request.id])
    let p = progressOf(made.request, [], map, [], [q])
    expect(p).toMatchObject({ asked: ['WS01.corp.example'], answered: [], changes: [], open: [{ id: 'q1' }], closed: [] })

    await add(every(T0, T0 + 10 * D, 4 * H, { channel: 'Microsoft-Windows-Sysmon/Operational', computer: 'WS01', eventId: 1, commandLine: 'cmd', processName: 'cmd.exe' }))
    await back(made.request.id, 'WS01', [{ source: 'sysmon', outcome: 'collected' }])
    p = progressOf(made.request, await loadAnswers(1), await load(), [], [])
    expect(p.answered).toEqual(['WS01.corp.example'])
    expect(p.changes).toContainEqual({ host: 'ws01', aspect: 'programs', from: 'none', to: 'full' })
    expect(p.closed).toEqual([{ id: 'q1', ask: 'Which program ran?' }])
    expect(p.silent.map((s) => s.source)).toContain('system')
  })

  it('takes a narrowed or partial answer for what it is', () => {
    const answers = readAnswers([
      {
        id: 1,
        stats: {
          requests: [
            {
              id: ID,
              host: null,
              collectedAt: iso(NOW),
              items: [
                { source: 'ual-files', outcome: 'empty', narrowed: true, spans: [['', '']] },
                { source: 'ual-exchange', outcome: 'empty', only: 'MailItemsAccessed', spans: [['', '']] },
                { source: 'entra-signin', outcome: 'collected', spans: [[iso(T0), '']] },
              ],
            },
          ],
        },
      },
    ])
    expect(settledBy(answers, null, 'ual-files', [[T0, NOW]])).toBeUndefined()
    expect(settledBy(answers, null, 'ual-exchange', [[T0, NOW]])).toBeUndefined()
    expect(settledBy(answers, null, 'ual-exchange', [[T0, NOW]], 'MailItemsAccessed')?.outcome).toBe('empty')
    expect(settledBy(answers, null, 'entra-signin', [[T0 + 1, NOW]])?.outcome).toBe('collected')
    expect(settledBy(answers, null, 'entra-signin', [[T0 - 1, NOW]])).toBeUndefined()
    expect(settledBy(answers, 'ws01', 'entra-signin', [[T0 + 1, NOW]])).toBeUndefined()
    expect(covers([[null, 5]], [[1, null]])).toBe(false)
  })

  it('reads the questions the investigator keeps, by story or for the case', async () => {
    expect(await loadOpenQuestions(1)).toBeNull()
    const q = { id: 'a', ask: 'Who?', scope: 'tenant', host: null, sources: ['entra-signin', 4], aspect: 'signins', from: 1, to: 2, reason: 'not-recorded', look: { operations: ['x'] } }
    await getDb().kv.put({ key: 'investigation-investigator-1', value: { version: 1, entries: [{ value: { questions: [q, { id: 'broken' }] } }, { value: null }] } })
    expect(await loadOpenQuestions(1)).toEqual([
      { id: 'a', ask: 'Who?', scope: 'tenant', host: null, sources: ['entra-signin'], aspect: 'signins', from: 1, to: 2, operations: ['x'], notRecorded: true },
    ])
  })
})
