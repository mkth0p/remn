import { readFileSync } from 'node:fs'
import { gunzipSync } from 'node:zlib'
import { beforeAll, describe, expect, it } from 'vitest'
import { defaultSettings, getDb, RemnDB, setDb, type Case } from '../../db/schema'
import { getSource } from '../source'
import { emptyInput, loadAttackerInput, saveAttackerInput, type AttackerInput } from './attacker'
import type { Way } from './exposure'
import { loadExposure, type LoadedExposure } from './load'
import { scanMessages } from './scan'

/**
 * A compromised mailbox read end to end: files the synthetic generator writes, parsed by the server
 * (tools/exposure_fixture.py), read from a browser case, compared with the answer written down with
 * the plan (samples/synthetic/make_exposure.py).
 */
interface Fixture {
  answer: {
    attacker: { addresses: string[]; sessions: string[] }
    owner: { addresses: string[] }
    alice: Record<Way | 'notHeld' | 'never', string[]>
    answers: Record<string, string>
    personalData: Record<string, number[]>
    attachments: { total: number; unread: number }
  }
  evidence: { name: string; kind: 'evtx' | 'mail'; rows: Record<string, unknown>[] }[]
}
const fixture = JSON.parse(gunzipSync(readFileSync(new URL('../../../../tests/fixtures/exposure/case.json.gz', import.meta.url))).toString('utf8')) as Fixture
const key = fixture.answer
const ALICE = 'alice@contoso.example'

let kase: Case
let input: AttackerInput
let result: LoadedExposure
const sorted = (xs: (string | null)[]) => [...xs].map((x) => (x ?? '').toLowerCase()).sort()

beforeAll(async () => {
  setDb(new RemnDB('exposure-case'))
  const db = getDb()
  const id = await db.cases.add({ name: 'x', createdAt: 1, updatedAt: 1, settings: defaultSettings(), storage: 'browser' })
  kase = (await db.cases.get(id))!
  for (const e of fixture.evidence) {
    const evidenceId = await db.evidence.add({ caseId: id, name: e.name, size: 1, kind: e.kind, integrity: 'verified', addedAt: 1, status: 'done', count: e.rows.length })
    for (const row of e.rows) {
      if (e.kind === 'evtx') {
        await db.events.add({ ...row, caseId: id, evidenceId } as never)
        continue
      }
      const { bodyText, bodyHtml, headersText, visibleText, attachmentText, ...mail } = row as Record<string, never>
      const mailId = await db.mails.add({ ...(mail as object), caseId: id, evidenceId } as never)
      await db.mailBodies.put({ mailId, caseId: id, bodyText, bodyHtml, headersText, visibleText, attachmentText })
    }
  }
  input = { ...emptyInput(), addresses: key.attacker.addresses, sessions: key.attacker.sessions, ownerAddresses: key.owner.addresses }
  result = await loadExposure(kase, input)
})

const ofAlice = () => result.messages.filter((m) => m.mailbox === ALICE)
const box = (mailbox: string, r = result) => r.mailboxes.find((m) => m.mailbox === mailbox)!
const limit = (mailbox: string, kind: string) => box(mailbox).limits.filter((l) => l.kind === kind)

describe('a compromised mailbox', () => {
  it.each(['read', 'sent', 'forwarded', 'synced', 'handled', 'in-forward-period'] as Way[])('lists exactly the messages %s', (way) => {
    expect(sorted(ofAlice().filter((m) => m.ways.includes(way)).map((m) => m.messageId))).toEqual(sorted(key.alice[way]))
  })

  it('names no message the attacker did not reach', () => {
    const listed = new Set(sorted(result.messages.map((m) => m.messageId)))
    expect(key.alice.never.filter((id) => listed.has(id.toLowerCase()))).toEqual([])
  })

  it('says a message is established only when a record names it', () => {
    const established = new Set([...key.alice.read, ...key.alice.sent, ...key.alice.forwarded].map((x) => x.toLowerCase()))
    for (const m of ofAlice()) expect([m.messageId, m.established]).toEqual([m.messageId, established.has(m.messageId!.toLowerCase())])
  })

  it('gives each message its records and, when the case holds it, the message', async () => {
    for (const m of ofAlice()) {
      expect(m.evidence.length).toBeGreaterThan(0)
      for (const e of m.evidence) expect(await getDb().events.get(e.rowId)).toBeTruthy()
    }
    expect(sorted(ofAlice().filter((m) => !m.mail).map((m) => m.messageId))).toEqual(sorted(key.alice.notHeld))
    // sent and since deleted: the audit record still gives its subject
    expect(ofAlice().find((m) => m.messageId!.startsWith('<fraud2'))).toMatchObject({ subject: 'Urgent payment', mail: null })
  })

  it('answers for each mailbox, and says unknown where no record could answer', () => {
    expect(Object.fromEntries(result.mailboxes.map((m) => [m.mailbox, m.answer]))).toEqual(key.answers)
    expect(limit('carol@contoso.example', 'no-records')).toMatchObject([{ elsewhere: true }])
    expect(box('bob@contoso.example').limits).toEqual([])
  })

  it('names the throttled day, the item without an id, the synchronised folder and what the case does not hold', () => {
    const t = Date.UTC(2026, 9, 5, 10, 30)
    expect(limit(ALICE, 'throttled')).toEqual([{ kind: 'throttled', mailbox: ALICE, from: t, to: t + 86_400_000, attackerPresent: true }])
    expect(limit(ALICE, 'items-unnamed')).toMatchObject([{ items: 1 }])
    expect(limit(ALICE, 'messages-not-held')).toMatchObject([{ messages: 2 }])
    expect(box(ALICE).folders).toMatchObject([{ name: 'Finance', messages: 7, records: 1 }])
    expect(limit(ALICE, 'forward-open')).toMatchObject([{ to: ['drop@mailbox.example'], conditional: true, traced: true, until: Date.UTC(2026, 9, 6, 9) }])
    expect(limit(ALICE, 'undecided')).toEqual([])
  })

  it('counts the planted personal data and nothing else', async () => {
    const seen: number[] = []
    const count = await scanMessages(getSource(kase), result.messages, new Map(), (d) => seen.push(d))
    const got = Object.fromEntries(
      count.categories.filter((c) => c.established + c.possible > 0).map((c) => [c.id, [c.established, c.possible, ...(c.values ? [c.values.established, c.values.all] : [])]]),
    )
    expect(got).toEqual(key.personalData)
    expect(count.attachments).toEqual(key.attachments)
    expect(count.notRead).toEqual({ established: 2, possible: 0 })
    expect(seen.at(-1)).toBe(result.messages.filter((m) => m.mail).length)
  })

  it('leaves an undecided source open instead of calling it safe', async () => {
    const r = await loadExposure(kase, { ...input, ownerAddresses: [] })
    expect(box(ALICE, r).limits.find((l) => l.kind === 'undecided')).toMatchObject({ records: 6, sources: 1 })
    expect(r.mailboxes.find((m) => m.mailbox === 'bob@contoso.example')?.answer).toBe('unknown')
  })

  it('reads a replayed session by its address, and a network given as CIDR', async () => {
    const bySession = await loadExposure(kase, { ...emptyInput(), sessions: key.attacker.sessions })
    expect(bySession.messages.some((m) => m.messageId!.startsWith('<staff'))).toBe(false)
    const byNet = await loadExposure(kase, { ...emptyInput(), addresses: ['203.0.113.0/24'], ownerAddresses: ['198.51.100.0/24'] })
    expect(byNet.messages.map((m) => m.key).sort()).toEqual(result.messages.map((m) => m.key).sort())
    expect(Object.fromEntries(byNet.mailboxes.map((m) => [m.mailbox, m.answer]))).toEqual(key.answers)
  })

  it('keeps the attacker input with the case', async () => {
    await saveAttackerInput(kase.id!, input)
    expect(await loadAttackerInput(kase.id!)).toEqual({ ...input, from: null, to: null })
  })
})
