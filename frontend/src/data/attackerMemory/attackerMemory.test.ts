import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { defaultSettings, deleteCase, deleteCaseData, RemnDB, setDb, type Case, type EventRow, type Finding, type MailRow } from '../../db/schema'
import { writeCaseBundle } from '../caseBundle'
import type { StoryView } from '../storyDecisions'
import { compare, loadLast, saveLast, strengthOf } from './compare'
import { commandShape, fileMethod, mailRuleMethod, namedMethod } from './methods'
import { forgetTrait, loadMemory, remember, setKeep, setLink, setShared, traitKey } from './store'
import { readTraits } from './traits'
import { shareable } from './words'

const { apiPost } = vi.hoisted(() => ({ apiPost: vi.fn() }))
vi.mock('../../api/client', () => ({ apiPost, apiGet: vi.fn(), API_HEADERS: {} }))
// the facets of a browser case, read here without the query worker
vi.mock('../source', async () => {
  const { getDb } = await import('../../db/schema')
  return {
    getSource: (k: Case) => ({
      facets: async (table: 'events' | 'mails', field: string) => {
        const rows = (await getDb().table(table).where('caseId').equals(k.id!).toArray()) as Record<string, unknown>[]
        return [...new Set(rows.map((r) => r[field]).filter(Boolean))].map((value) => ({ value, count: 1 }))
      },
    }),
  }
})

/** The server's word on infrastructure, as tests/backend/test_infrastructure.py holds it to. */
const RENTED = '198.51.100.7'
const LINE = '203.0.113.9'
function answer(_: string, body: { values: { kind: string; value: string }[] }) {
  const values = body.values.map((v) => {
    const key = v.kind === 'domain' ? v.value.toLowerCase().split('.').slice(-2).join('.') : v.value.toLowerCase()
    const reach = v.value === RENTED || key === 'google.com' ? 'shared' : v.kind === 'domain' || v.kind === 'hash' ? 'own' : 'limited'
    return { ...v, key, reach: /^10\./.test(v.value) ? 'out' : reach, why: 'as the server says' }
  })
  return Promise.resolve({ values, seen: [] })
}

const DAY = 86_400_000
const T0 = Date.UTC(2026, 9, 5)
const HASH = 'ab'.repeat(32)
let db: RemnDB
let n = 0

async function newCase(name: string, domain: string, evidence = `${name}-file`): Promise<Case> {
  const id = await db.cases.add({ name, createdAt: 1, updatedAt: 1, storage: 'browser', settings: { ...defaultSettings(), internalDomains: [domain] } })
  await db.evidence.add({ caseId: id, name: 'x', size: 1, kind: 'evtx', integrity: 'verified', addedAt: 1, status: 'done', count: 1, sha256Client: evidence })
  return (await db.cases.get(id))!
}
async function finding(kase: Case, row: Partial<EventRow>, over: Partial<Finding> = {}) {
  const id = await db.events.add({ caseId: kase.id!, evidenceId: 1, eventId: 1, ts: T0, ...row } as EventRow)
  n++
  await db.findings.add({
    caseId: kase.id!,
    ruleId: `r${n}`,
    key: `r${n}|${id}`,
    title: 't',
    severity: 'high',
    source: 'events',
    ts: T0,
    entities: {},
    count: 1,
    refs: [id],
    attack: ['T1059.001'],
    status: 'escalated',
    createdAt: 1,
    ...over,
  })
  return id
}
const values = (r: { traits: { kind: string; value: string }[] }) => r.traits.map((t) => `${t.kind} ${t.value}`).sort()

beforeEach(() => {
  apiPost.mockReset().mockImplementation(answer)
  db = new RemnDB(`memory-${Math.random()}`)
  setDb(db)
})
afterEach(async () => {
  await db.delete()
})

describe('methods carry nothing of the client', () => {
  it.each([
    ['C:\\Users\\jdupont\\AppData\\rcl.exe copy "\\\\ACME-FS01\\Finance" kit:acme --config=C:\\acme.conf --transfers 8 --max-age 1y', 'rcl.exe --config --transfers --max-age'],
    ['"C:\\Temp\\7z9.exe" a -t7z -pS3cretAcme! -mhe=on out.7z D:\\Compta', '7z9.exe -t* -p* -m*'],
    ['psx.exe \\\\ACME-DC01 -u ACME\\admin -p Winter2026 -accepteula', 'psx.exe -u -p -accepteula'],
    ['net use z: \\\\srv\\c$ /user:ACME\\jdupont Pass /persistent:no', undefined],
    ['notepad.exe C:\\acme.txt', undefined],
    ['', undefined],
  ])('%s', (line, shape) => {
    expect(commandShape(line)?.value).toBe(shape)
  })
  it('counts neither an ordinary Windows command nor a public tool', () => {
    expect(commandShape('powershell.exe -nop -w hidden -enc AAAA')?.reach).toBe('shared')
    expect(commandShape('vssadmin.exe delete shadows /all /quiet /for=C:')?.reach).toBe('shared')
    expect(fileMethod('C:\\Windows\\System32\\cmd.exe')).toBeNull()
    expect(fileMethod('C:\\Program Files (x86)\\Vendor\\agent.exe')).toBeNull()
    expect(fileMethod('C:\\Users\\Public\\rclone.exe')?.reach).toBe('shared')
    expect(fileMethod('C:\\Users\\Public\\winhlpsvc.exe')).toMatchObject({ value: 'winhlpsvc.exe', reach: 'limited' })
    expect(fileMethod('C:\\Users\\jdupont\\Salaires Dupont.xlsx')).toBeNull()
    expect(namedMethod('\\Microsoft\\Windows\\Defrag')).toBeNull()
    expect(namedMethod('PSEXESVC')?.reach).toBe('shared')
    expect(mailRuleMethod('.')?.reach).toBe('shared')
    expect(mailRuleMethod(';;')?.reach).toBe('limited')
    expect(mailRuleMethod('Factures Dupont')).toBeNull()
  })
})

describe('what a case shows of its attacker', () => {
  it('reads its infrastructure and methods, and leaves out what names the client', async () => {
    const kase = await newCase('Acme', 'acme-corp.example')
    await finding(kase, { computer: 'ACME-FS01', targetUser: 'jdupont', image: 'C:\\Users\\Public\\winhlpsvc.exe', hashes: `MD5=${'c'.repeat(32)},SHA256=${HASH.toUpperCase()}` })
    await finding(kase, { eventId: 3, destinationIp: LINE, destinationHostname: 'cdn.kit-login.example' })
    await finding(kase, { eventId: 3, destinationIp: '10.0.0.4' })
    await finding(kase, { eventId: 22, query: 'acme-corp-login.example' })
    await finding(kase, { eventId: 11, targetFilename: 'C:\\Temp\\acme.exe' })
    await finding(kase, { eventId: 22, query: 'dismissed.example' }, { status: 'false_positive' })
    await finding(kase, { eventId: 22, query: 'guess.example' }, { status: 'new' })
    const r = await readTraits(kase, null, [])
    expect(values(r)).toEqual([`domain guess.example`, 'domain kit-login.example', 'file winhlpsvc.exe', `hash ${HASH}`, `ip ${LINE}`, 'technique T1059.001'])
    expect(r.named).toEqual({ domain: 1, file: 1 })
    // what nobody confirmed is offered and not ticked
    expect(r.traits.filter((t) => !t.chosen).map((t) => t.value)).toEqual(['guess.example'])
  })

  it('takes a phishing mail for its links and reply address, and doubts its sender', async () => {
    const kase = await newCase('Acme', 'acme.example')
    const id = await db.mails.add({
      caseId: kase.id!,
      evidenceId: 1,
      date: T0,
      fromDomain: 'partner.example',
      replyTo: [{ name: '', addr: 'x@reply-kit.example', domain: 'reply-kit.example' }],
      urls: [
        { host: 'portal.kit-login.example', domain: 'kit-login.example', flags: ['login_words'] },
        { host: 'www.realsite.example', domain: 'realsite.example', flags: [] },
      ],
      attachments: [{ sha256: HASH, ext: 'html', realExt: 'html', risk: 80 }],
    } as unknown as MailRow)
    await db.findings.add({
      caseId: kase.id!,
      ruleId: 'm',
      key: `m|${id}`,
      title: 't',
      severity: 'high',
      source: 'mails',
      ts: T0,
      entities: {},
      count: 1,
      refs: [id],
      attack: [],
      status: 'escalated',
      createdAt: 1,
    })
    const r = await readTraits(kase, null, [])
    expect(r.traits.filter((t) => t.chosen).map((t) => t.value)).toEqual(['kit-login.example', 'reply-kit.example', HASH])
    expect(r.traits.filter((t) => t.note).map((t) => t.value)).toEqual(['partner.example', 'realsite.example'])
  })

  it('follows the analyst on a story: its confirmed steps count, a disputed one does not', async () => {
    const kase = await newCase('Acme', 'acme.example')
    const a = await finding(kase, { eventId: 22, query: 'one-kit.example' }, { status: 'new', severity: 'low' })
    const b = await finding(kase, { eventId: 22, query: 'two-kit.example' }, { status: 'new' })
    await finding(kase, { eventId: 22, query: 'elsewhere.example' })
    const keys = (await db.findings.toArray()).map((f) => f.key)
    const step = (id: number, key: string) => ({ id: `event:${id}`, refs: [`event:${id}`], findings: [{ key }] })
    const story = {
      story: { id: 's', findings: keys.slice(0, 2), ips: [], start: T0, steps: [step(a, keys[0]), step(b, keys[1])] },
      call: { verdict: 'confirmed' },
      steps: new Map([[`event:${b}`, { verdict: 'disputed' }]]),
    } as unknown as StoryView
    const r = await readTraits(kase, story, [story])
    expect(r.traits.filter((t) => t.kind === 'domain')).toMatchObject([{ value: 'one-kit.example', confirmed: true, chosen: true }])
  })

  it('offers no address or domain when the server does not answer', async () => {
    apiPost.mockRejectedValue(new Error('down'))
    const kase = await newCase('Acme', 'acme.example')
    await finding(kase, { eventId: 3, destinationIp: LINE, image: 'C:\\x\\winhlpsvc.exe' })
    const r = await readTraits(kase, null, [])
    expect(r.assessed).toBe(false)
    expect(values(r)).toEqual(['file winhlpsvc.exe', 'technique T1059.001'])
  })
})

describe('strength', () => {
  const s = (...h: [string, string][]) => strengthOf(h.map(([kind, counts]) => ({ kind, counts }) as never)).strength
  it('needs two kinds of trace to be strong, and never counts what strangers share', () => {
    expect(s(['ip', 'shared'], ['agent', 'shared'], ['file', 'shared'], ['access', 'shared'])).toBe('weak')
    expect(s(['ip', 'shared'], ['domain', 'own'])).toBe('possible')
    expect(s(['ip', 'limited'], ['domain', 'own'])).toBe('possible')
    expect(s(['hash', 'own'], ['file', 'limited'])).toBe('possible')
    expect(s(['ip', 'limited'])).toBe('weak')
    expect(s(['ip', 'limited'], ['service', 'limited'])).toBe('possible')
    expect(s(['domain', 'own'], ['service', 'limited'])).toBe('strong')
    expect(s(['domain', 'own'], ['hash', 'own'])).toBe('strong')
  })
})

describe('across cases', () => {
  /** A case of Acme remembered, then another client's case with the same attacker. */
  async function two(when = T0 + 10 * DAY) {
    const first = await newCase('Acme', 'acme-corp.example')
    await finding(first, { computer: 'ACME-FS01', targetUser: 'jdupont', image: 'C:\\Users\\Public\\winhlpsvc.exe', hashes: `SHA256=${HASH}` })
    await finding(first, { eventId: 3, computer: 'ACME-FS01', destinationIp: LINE, destinationHostname: 'cdn.kit-login.example' })
    await finding(first, { eventId: 3, destinationIp: RENTED })
    const r = await readTraits(first, null, [])
    const record = await remember(first.id!, r.traits, false)
    const second = await newCase('Borealis', 'borealis.example')
    await finding(second, { ts: when, image: 'D:\\tmp\\winhlpsvc.exe', hashes: `SHA256=${HASH}` })
    await db.iocs.bulkAdd([
      { caseId: second.id!, kind: 'domain', value: 'www.kit-login.example', sources: [], firstSeen: when, lastSeen: when, count: 3 },
      { caseId: second.id!, kind: 'ip', value: LINE, sources: [], firstSeen: when, lastSeen: when, count: 1 },
      { caseId: second.id!, kind: 'ip', value: RENTED, sources: [], firstSeen: when, lastSeen: when, count: 9 },
    ])
    return { first, second, record }
  }
  const run = async (k: Case) => compare(k, await readTraits(k, null, []), null)

  it('recognises the attacker, from a finding or from a record nothing flagged', async () => {
    const { second } = await two()
    const c = await run(second)
    expect(c).toMatchObject({ compared: 1, assessed: true })
    const m = c.matches[0]
    expect(m).toMatchObject({ caseName: 'Acme', strength: 'strong', sameEvidence: 0, sameOrganisation: false, techniques: { shared: ['T1059.001'] } })
    expect(m.hits.map((h) => [h.kind, h.counts, h.where])).toEqual([
      ['domain', 'own', 'records'],
      ['hash', 'own', 'finding'],
      ['file', 'limited', 'finding'],
      ['ip', 'limited', 'records'],
      ['ip', 'shared', 'records'],
    ])
  })

  it('keeps nothing of the client in the memory, and nothing of the memory in a bundle or in shared words', async () => {
    const { second, record } = await two()
    const stored = JSON.stringify(await loadMemory())
    expect(stored).not.toMatch(/acme|jdupont|FS01|Acme-file/i)
    expect(Object.keys(record).sort()).toEqual(['caseId', 'evidence', 'id', 'keep', 'links', 'ref', 'savedAt', 'traits'])
    expect(Object.keys(record.traits[0]).sort()).toEqual(['first', 'kind', 'last', 'value'])
    const c = await run(second)
    await saveLast(second.id!, 'case', c)
    expect((await loadLast(second.id!, 'case'))?.strong).toBe(1)
    let bundle = ''
    await writeCaseBundle(second, { write: (t: string) => void (bundle += t) } as never)
    expect(bundle).toContain('Borealis')
    expect(bundle).not.toMatch(new RegExp(`attacker-memory|${record.id}|acme`, 'i'))
    const m = c.matches[0]
    for (const lang of ['en', 'fr'] as const) {
      const text = shareable(m, lang)
      expect(text).toContain('kit-login[.]example')
      expect(text).toContain(HASH)
      // neither the client, nor the record, nor when, nor what strangers share
      expect(text).not.toMatch(/acme|2026/i)
      expect(text).not.toContain(m.record.ref)
      expect(text).not.toContain(RENTED.replaceAll('.', '[.]'))
    }
  })

  it('counts an address less after three months and a domain after a year', async () => {
    const { second } = await two(T0 + 400 * DAY)
    const counts = Object.fromEntries((await run(second)).matches[0].hits.map((h) => [traitKey(h), h.counts]))
    expect(counts).toMatchObject({ [`ip|${LINE}`]: 'shared', 'domain|kit-login.example': 'limited', [`hash|${HASH}`]: 'own' })
  })

  it('follows the analyst: a trace strangers share, another attacker, a trace forgotten', async () => {
    const { second, record } = await two()
    await setShared({ kind: 'domain', value: 'kit-login.example' }, true)
    await setShared({ kind: 'ip', value: LINE }, true)
    expect((await run(second)).matches[0].strength).toBe('possible')
    await setLink(record.id, second.id!, 'different')
    expect((await run(second)).matches[0].link).toBe('different')
    for (const t of record.traits) await forgetTrait(record.id, t)
    expect(await loadMemory()).toEqual([])
  })

  it('says when the earlier case is a copy, or the same organisation', async () => {
    await two()
    const copy = await newCase('Copy', 'acme-corp.example', 'Acme-file')
    await finding(copy, { hashes: `SHA256=${HASH}` })
    expect((await run(copy)).matches[0]).toMatchObject({ sameEvidence: 1, sameOrganisation: true })
  })

  it('does not match a case with itself, nor two intrusions on their techniques alone', async () => {
    const { first } = await two()
    expect(await run(first)).toMatchObject({ compared: 0, matches: [] })
    const other = await newCase('Other', 'other.example')
    await finding(other, {})
    expect(await run(other)).toMatchObject({ compared: 1, matches: [] })
  })

  it('forgets a deleted case, or keeps its traces without the case when asked to', async () => {
    const { first, second, record } = await two()
    await setLink(record.id, second.id!, 'same')
    await setKeep(record.id, true)
    await deleteCaseData(db, first.id!)
    expect((await loadMemory())[0].caseId).toBe(first.id)
    await deleteCase(db, first.id!)
    expect((await run(second)).matches[0]).toMatchObject({ caseName: null, strength: 'strong', link: 'same' })
    await deleteCase(db, second.id!)
    expect((await loadMemory())[0]).toMatchObject({ caseId: null, links: {} })
    const third = await newCase('Third', 'third.example')
    await remember(third.id!, record.traits, false)
    await deleteCase(db, third.id!)
    expect(await loadMemory()).toHaveLength(1)
  })
})
