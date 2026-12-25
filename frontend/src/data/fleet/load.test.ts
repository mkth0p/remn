import 'fake-indexeddb/auto'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { defaultSettings, RemnDB, setDb, type Case } from '../../db/schema'
import { compileCond } from '../../rules/engine'
import { anonymizeCaseBundle } from '../anonymize/bundle'
import { restoreCaseBundle, writeCaseBundle } from '../caseBundle'
import { getSource } from '../source'
import { bundledChecks } from './checks'
import { loadDecisions, setDismissed } from './decisions'
import { branches, loadFleet, prefilter, runCheck } from './load'

const NEMESIIS = bundledChecks().checks.find((c) => c.cves.includes('CVE-2026-142748'))!
const kase = { id: 1, name: 'C', settings: defaultSettings(), storage: 'browser', createdAt: 0, updatedAt: 0 } as unknown as Case
let db: RemnDB

beforeEach(async () => {
  db = new RemnDB(`fleet-${Math.random()}`)
  setDb(db)
  await db.open()
  await db.cases.add(kase)
  const files = [
    { name: 'Services/Services.csv', status: 'parsed', artifactType: 'service', count: 1 },
    { name: 'Temp Directories/SYSTEM.txt', status: 'parsed', artifactType: 'file', count: 1 },
    { name: 'System Information/SystemInformation.txt', status: 'parsed', artifactType: 'system', count: 1 },
  ]
  await db.evidence.add({ id: 1, caseId: 1, name: 'one.zip', kind: 'events', status: 'done', count: 3, addedAt: Date.UTC(2026, 11, 12), stats: { files } } as never)
  const base = { caseId: 1, evidenceId: 1, ts: null, eventId: null, computer: 'NSWEB07' }
  await db.events.bulkAdd([
    { ...base, artifactType: 'service', serviceName: 'W3SVC', summary: 'service: W3SVC', sourceFile: files[0].name },
    { ...base, artifactType: 'file', message: '12/09/2026  10:14 AM  312 o_a1b2c3.txt', summary: 'file', sourceFile: files[1].name },
    { ...base, artifactType: 'system', data: { HostName: 'NSWEB07', OSBuild: 20348, UpdatesListed: true, Updates: ['KB5000001'] }, summary: 'system', sourceFile: files[2].name },
  ] as never)
})
afterEach(async () => {
  await db.delete()
  setDb(null)
})

const run = async (k: Case) => {
  const source = getSource(k)
  return runCheck(NEMESIIS, await loadFleet(k.id!, source), source, (await loadDecisions(k.id!)).dismissed[NEMESIIS.id] ?? {})
}

describe('a case read against a check', () => {
  it('gives its host a row with the records behind it', async () => {
    const [host] = await run(kase)
    expect([host.name, host.verdict]).toEqual(['NSWEB07', 'traces'])
    expect(host.traces.find((t) => t.id === 'output-files')!.cites).toHaveLength(1)
  })

  it('keeps a trace set aside through an anonymized bundle, which holds the name of no host', async () => {
    await setDismissed(1, NEMESIIS.id, 'nsweb07', 'output-files', 'checked on NSWEB07')
    expect((await run(kase))[0].verdict).toBe('exposed')
    const text: string[] = []
    await writeCaseBundle(kase, { write: async (t) => void text.push(t) })
    const anon: string[] = []
    await anonymizeCaseBundle(new File(text, 'a.ndjson'), { write: async (t) => void anon.push(t) }, {})
    expect(anon.join('').toLowerCase()).not.toContain('nsweb07')
    const id = await restoreCaseBundle(new File(anon, 'b.ndjson'))
    const [host] = await run((await db.cases.get(id))!)
    expect(host.verdict).toBe('exposed')
    expect(host.traces.find((t) => t.id === 'output-files')!.state).toBe('dismissed')
  })
})

describe('an IIS log in the package', () => {
  // the rows are what the web server log reader makes of a W3C log
  const log = async (requests: [string, string, number][]) => {
    const sourceFile = 'IIS Logs/W3SVC1/u_ex261210.log'
    const ev = (await db.evidence.get(1))!
    await db.evidence.update(1, { stats: { files: [...(ev.stats!.files as object[]), { name: sourceFile, status: 'parsed', artifactType: 'iis', count: requests.length }] } } as never)
    await db.events.bulkAdd(requests.map(([url, status, ts]) => ({ caseId: 1, evidenceId: 1, artifactType: 'iis', eventId: null, url, status, ts, sourceFile, summary: url })) as never)
    const traces = (await run(kase))[0].traces
    return (id: string) => traces.find((t) => t.id === id)!
  }
  const EXPLOIT = '/.../WinSxS/x/ASPNET_webadmin/default.aspx'

  it('gives a strong trace for an exploit answered 200, and a lead for another answer', async () => {
    const at = Date.UTC(2026, 11, 10)
    const t = await log([
      [EXPLOIT, '200', at],
      [EXPLOIT, '404', at],
      ['/index.html', '200', at],
    ])
    expect(t('exploit-request')).toMatchObject({ state: 'found', count: 1, severity: 'strong' })
    expect(t('exploit-attempt')).toMatchObject({ state: 'found', count: 1, severity: 'lead' })
  })
  it('that starts after the fix came out says so when nothing is seen', async () => {
    const at = Date.UTC(2026, 11, 11)
    const t = await log([['/index.html', '200', at]])
    expect(t('exploit-request')).toMatchObject({ state: 'none', gaps: [{ kind: 'starts-late', source: 'iis-log', from: at }] })
  })
})

describe('the two ways to read the rows', () => {
  it('one pass, or a search for each alternative, find the same', async () => {
    const at = Date.UTC(2026, 11, 10)
    const base = { caseId: 1, evidenceId: 1, computer: 'NSWEB07', channel: 'Security', sourceFile: 'Security event log/Security.evtx', summary: 'x' }
    const w3wp = { parentProcessName: 'C:\\Windows\\System32\\inetsrv\\w3wp.exe', processName: 'C:\\Windows\\System32\\cmd.exe' }
    await db.events.bulkAdd([
      { ...base, ts: at, eventId: 4688, ...w3wp },
      { ...base, ts: at, eventId: 4688, ...w3wp, parentProcessName: 'explorer.exe' },
      // too old to have to do with the flaw
      { ...base, ts: Date.UTC(2026, 0, 1), eventId: 4688, ...w3wp },
      { ...base, ts: at, eventId: 4720 },
      { ...base, caseId: 2, ts: at, eventId: 4720 },
    ] as never)
    const ev = (await db.evidence.get(1))!
    const files = [...(ev.stats!.files as object[]), { name: base.sourceFile, status: 'parsed', count: 4, sequences: [{ channel: 'Security', computer: 'NSWEB07', count: 4, firstTs: 0, lastTs: at }] }]
    await db.evidence.update(1, { stats: { ...ev.stats, files } } as never)
    const whole = getSource(kase)
    const searching = Object.assign(Object.create(whole), { scanEvents: undefined })
    const [a, b] = await Promise.all([whole, searching].map(async (s) => runCheck(NEMESIIS, await loadFleet(1, s, [NEMESIIS]), s)))
    expect(b).toEqual(a)
    expect(a[0].traces.filter((t) => t.count).map((t) => [t.id, t.count])).toEqual([
      ['worker-runs-command', 1],
      ['output-files', 1],
      ['account-change', 1],
    ])
    expect(a[0].traces[0].read[0]).toMatchObject({ kind: 'process-audit', rows: 3 })
  })
})

describe('the searches of a condition', () => {
  const where = { artifactType: 'process', any_of: [{ a: 1 }, { 'b|contains': 'x' }], any_of_2: [{ c: 1 }, { d: 1 }] }
  it('are one per alternative, and together match what it matches', () => {
    const parts = branches(where)
    expect(parts).toHaveLength(4)
    const all = [0, 1].flatMap((a) => ['x', ''].flatMap((b) => [0, 1].flatMap((c) => [0, 1].map((d) => ({ artifactType: 'process', a, b, c, d })))))
    for (const r of all) expect(parts.some((p) => compileCond(p)(r))).toBe(compileCond(where)(r))
  })
  it('leave to the page what a search cannot say', () => expect(prefilter({ 'x|re': 'a', not: { y: 1 } })).toEqual([{ field: 'x', op: 're', value: 'a' }]))
})
