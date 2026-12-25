import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { defaultSettings, RemnDB, setDb, type Case } from '../db/schema'
import { clearDerivedState } from './caseState'
import { pruneOrphanFindings } from './findingReviews'
import { buildSessions, fitRows, loadSessions, SESSION_RULE, sessionFinding, sessionsStale, slimSessionRow, type M365Session, type SessionResult } from './sessions'

const UAL = 'Microsoft 365 Unified Audit Log'
const SIGNIN = 'Microsoft Entra ID Sign-in'
const SID = '6694abd0-131d-5ba3-9f40-147d117bd141'
const kase: Case = { id: 1, name: 'Lab', storage: 'browser', createdAt: 1, updatedAt: 1, settings: defaultSettings() }

const session = (over: Partial<M365Session> = {}): M365Session => ({
  id: SID,
  sessionId: SID,
  user: 'alice@contoso.com',
  verdict: 'attacker',
  certainty: 'high',
  how: 'replay',
  howLabel: "a session of the account's owner, used by someone else (stolen cookie or token)",
  start: 100,
  end: 900,
  records: 3,
  service: 0,
  evidence: [1],
  places: [
    {
      network: { asn: 212238, name: 'CDNEXT', kind: 'hosting', basis: 'listed', label: 'AS212238 CDNEXT' },
      role: 'attacker',
      ips: ['203.0.113.9'],
      ipCount: 1,
      country: 'NL',
      city: '',
      os: 'linux',
      browsers: ['chrome'],
      userAgent: '',
      first: 500,
      last: 900,
      records: 2,
      signIns: 1,
      usual: '',
      points: 11,
      reasons: [{ code: 'other-system', points: 3, text: 'the same session on linux, after windows', rows: [1, 2], corroborates: true }],
    },
  ],
  since: 500,
  until: 900,
  tokens: [],
  acts: { 'sign-in': 1, 'hiding-rule': 1 },
  links: { session: 2 },
  rowIds: [2, 3],
  rowCount: 2,
  followed: 0,
  steps: [],
  stepsCut: 0,
  ...over,
})
const answer = (sessions: M365Session[], rows = 3): SessionResult => ({
  version: 1,
  sessions,
  quiet: [],
  stats: { rows, signIns: 2, signInsWithSession: 2, audits: 1, auditsWithSession: 1, sessions: 1, attacker: sessions.length, suspect: 0, quiet: 0, unlinked: 0 },
  limits: [],
})

let db: RemnDB
let posted: { events?: Record<string, unknown>[]; storeKey?: string }[]
let reply: SessionResult

beforeEach(async () => {
  db = new RemnDB(`sessions-${Math.random()}`)
  setDb(db)
  posted = []
  reply = answer([session()])
  vi.stubGlobal(
    'fetch',
    vi.fn(async (_url: string, init: RequestInit) => {
      posted.push(JSON.parse(String(init.body)))
      return new Response(JSON.stringify(reply), { headers: { 'Content-Type': 'application/json' } })
    }),
  )
  const row = (id: number, caseId: number, provider: string, ts: number) => ({
    id,
    caseId,
    evidenceId: 1,
    ts,
    eventId: null,
    provider,
    operation: 'SignIn',
    user: 'alice@contoso.com',
    data: { sessionId: SID, noise: 'x' },
  })
  await db.events.bulkAdd([row(1, 1, SIGNIN, 100), row(2, 1, SIGNIN, 500), row(3, 1, UAL, 900), row(4, 2, UAL, 900), row(5, 1, 'Microsoft-Windows-Security-Auditing', 900)] as never[])
})
afterEach(async () => {
  vi.unstubAllGlobals()
  await db.delete()
})

describe('the sessions of a case', () => {
  it("posts the case's own Microsoft 365 records, with the fields the build reads", async () => {
    await buildSessions(kase)
    expect(posted[0].events!.map((e) => e.id).sort()).toEqual([1, 2, 3])
    expect(posted[0].events![0].data).toEqual({ sessionId: SID })
    expect((await loadSessions(1))!.sessions).toHaveLength(1)
  })

  it('names the store of a server case instead of sending rows', async () => {
    await buildSessions({ ...kase, storage: 'server', serverKey: 'k1' })
    expect(posted[0]).toMatchObject({ storeKey: 'k1' })
    expect(posted[0].events).toBeUndefined()
  })

  it('writes a finding per session, which a rule run keeps and whose decision survives a new build', async () => {
    await buildSessions(kase)
    const [f] = await db.findings.toArray()
    expect(f).toMatchObject({ ruleId: SESSION_RULE, severity: 'critical', ts: 500, refs: [2, 3], count: 2 })
    expect(f.attack).toEqual(['T1539', 'T1550.004', 'T1078.004', 'T1564.008'])
    expect(await pruneOrphanFindings(1, [])).toBe(0)
    await db.findings.update(f.id!, { status: 'escalated' })
    await buildSessions(kase)
    expect((await db.findings.toArray()).map((x) => x.status)).toEqual(['escalated'])
  })

  it('asks nothing of a case without such records, and takes the old reading away', async () => {
    await buildSessions(kase)
    await db.events.where('caseId').equals(1).delete()
    expect(await buildSessions(kase)).toBeNull()
    expect(posted).toHaveLength(1)
    expect(await loadSessions(1)).toBeNull()
    expect(await db.findings.count()).toBe(0)
  })

  it('says when the evidence changed after the reading, and goes with the derived state', async () => {
    const r = (await buildSessions(kase))!
    expect(await sessionsStale(1, r)).toBe(false)
    await db.evidence.add({ caseId: 1, name: 'more.json', status: 'done', count: 4, addedAt: 1 } as never)
    expect(await sessionsStale(1, r)).toBe(true)
    await clearDerivedState(1)
    expect(await loadSessions(1)).toBeNull()
  })
})

describe('what is sent', () => {
  it('drops the device text only when its named values are there', () => {
    expect(slimSessionRow({ id: 1, data: { DeviceProperties: '[…]', 'DeviceProperties.SessionId': SID } }).data).toEqual({ 'DeviceProperties.SessionId': SID })
    expect(slimSessionRow({ id: 1, data: { DeviceProperties: '[…]' } }).data).toEqual({ DeviceProperties: '[…]' })
  })

  it('keeps the sign-ins when the records do not fit one request, and counts what it leaves out', () => {
    const rows = Array.from({ length: 100 }, (_, i) => ({ id: i, ts: i, provider: i >= 90 ? SIGNIN : UAL, operation: i >= 90 ? 'SignIn' : 'MailItemsAccessed' }))
    const { rows: kept, cut } = fitRows(rows, 4096 + 2000)
    expect(kept.length + cut).toBe(100)
    expect(cut).toBeGreaterThan(0)
    expect(kept.filter((r) => r.provider === SIGNIN)).toHaveLength(10)
    expect(kept[10].id).toBe(0)
  })
})

describe('the finding of a session', () => {
  it('does not call a session stolen when it is only to check', () => {
    const f = sessionFinding(1, session({ verdict: 'suspect', certainty: 'low', acts: { 'sign-in': 1 } }))
    expect(f.title).toMatch(/to check/)
    expect(f.title).not.toMatch(/stolen/i)
    expect(f).toMatchObject({ severity: 'low', confidence: 'low', attack: ['T1078.004'] })
  })

  it('cites the first record and what was done to stay before the mail read', () => {
    const rowIds = Array.from({ length: 1000 }, (_, i) => i + 1)
    const steps = [{ act: 'hiding-rule', rows: [990] }] as never
    const f = sessionFinding(1, session({ rowIds, rowCount: 1000, steps }))
    expect(f.refs).toHaveLength(200)
    expect(f.refs[0]).toBe(1)
    expect(f.refs).toContain(990)
  })
})
