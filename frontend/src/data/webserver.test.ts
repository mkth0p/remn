import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import 'fake-indexeddb/auto'
import { defaultSettings, RemnDB, setDb, type Case, type EventRow } from '../db/schema'
import { requestCounter, selectWebRows } from './webserver'

const T = Date.UTC(2026, 11, 10, 10)
const kase: Case = { id: 1, name: 'Lab', storage: 'browser', createdAt: 1, updatedAt: 1, settings: defaultSettings() }
const SYSMON = 'Microsoft-Windows-Sysmon'
const guid = (n: number) => `{5770385F-0000-0000-0000-${String(n).padStart(12, '0')}}`

const ask = (id: number, ts: number, script: string, over: Partial<EventRow> = {}): EventRow => ({
  id, caseId: 1, evidenceId: 1, eventId: null, artifactType: 'iis', ts, computer: 'WEB1', operation: 'GET', url: script, path: script, status: '200', ipAddress: '198.51.100.7',
  data: { decodedUrl: script, script, durationMs: 100, timeIs: 'end', 'cs(Cookie)': 'secret' }, ...over,
}) // prettier-ignore
const host = (id: number, ts: number, eventId: number, over: Partial<EventRow>): EventRow => ({ id, caseId: 1, evidenceId: 1, eventId, provider: SYSMON, ts, computer: 'WEB1', ...over })

let db: RemnDB
beforeEach(() => {
  db = new RemnDB(`webserver-${Math.random()}`)
  setDb(db)
})
afterEach(async () => {
  await db.delete()
})

describe('what a browser case posts to the web server build', () => {
  it('reads what the web server started, what that did, and the requests around it and for the files it wrote', async () => {
    const day = 86_400_000
    await db.events.bulkAdd([
      ask(1, T + 100, '/up/x.aspx'),
      ask(2, T + 3 * day, '/up/x.aspx'),
      ask(3, T + 3 * day, '/default.aspx'),
      ask(4, T + 5 * 60_000, '/slow.aspx', { data: { decodedUrl: '/slow.aspx', script: '/slow.aspx', durationMs: 301_000, timeIs: 'end' } }),
      host(10, T, 1, { image: 'C:\\Windows\\System32\\cmd.exe', parentImage: 'C:\\Windows\\System32\\inetsrv\\w3wp.exe', processGuid: guid(10), parentProcessGuid: guid(1), commandLine: 'cmd /c a' }),
      host(11, T + 50, 1, { image: 'C:\\t\\a.exe', parentImage: 'C:\\Windows\\System32\\cmd.exe', processGuid: guid(11), parentProcessGuid: guid(10) }),
      host(12, T + 60, 3, { image: 'C:\\t\\a.exe', processGuid: guid(11), destinationIp: '203.0.113.9' }),
      host(13, T + 60, 3, { image: 'C:\\other.exe', processGuid: guid(99), destinationIp: '203.0.113.8' }),
      host(14, T - 9 * day, 11, { image: 'C:\\Windows\\System32\\inetsrv\\w3wp.exe', targetFilename: 'C:\\inetpub\\wwwroot\\up\\x.aspx' }),
      host(15, T, 1, { computer: 'OTHER', image: 'C:\\b.exe', parentImage: 'C:\\c.exe' }),
      { ...ask(20, T, '/up/x.aspx'), caseId: 2 },
    ])
    const got = await selectWebRows(kase.id!, [])
    expect(got.host.map((e) => e.id).sort()).toEqual([10, 11, 12, 14])
    // the page asked for days later is read because its file was written; the other page of that day is not
    expect(got.requests.map((e) => e.id).sort()).toEqual([1, 2, 4])
    expect(got.stats.requests).toBe(4)
    expect(JSON.stringify(got.requests)).not.toContain('secret')
  })

  it('counts each script as the server does: addresses, bodies, the first 404 and the first answer', () => {
    const c = requestCounter()
    c.add(ask(1, T, '/x.aspx', { status: '404' }))
    c.add(ask(2, T + 5, '/x.aspx', { operation: 'POST' }))
    c.add(ask(3, T + 9, '/x.aspx', { ipAddress: '203.0.113.4' }))
    const { pages, hosts } = c.result()
    expect(pages[0]).toMatchObject({ page: '/x.aspx', host: 'web1', hits: 3, ok: 2, clients: 2, posts: 1, missing: T, okFirst: T + 5, sample: ['198.51.100.7'], firstId: 1 })
    expect(hosts[0]).toMatchObject({ requests: 3, clients: 2, timed: 3, iis: true, access: false, hours: [T / 3_600_000] })
  })
})
