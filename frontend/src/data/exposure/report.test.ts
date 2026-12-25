import { beforeAll, describe, expect, it } from 'vitest'
import { getDb, RemnDB, setDb, type Case } from '../../db/schema'
import { anonymizeCaseBundle } from '../anonymize/bundle'
import { restoreCaseBundle, writeCaseBundle } from '../caseBundle'
import { reportDocumentXml } from '../reportDocx'
import { buildReportHtml, type ReportData } from '../reportHtml'
import { reportText } from '../reportText'
import { DEFAULT_REPORT } from '../review'
import { getSource } from '../source'
import { loadAttackerInput, markSource, saveAttackerInput } from './attacker'
import type { ExposedMessage, Limit } from './exposure'
import { loadExposure, type LoadedExposure } from './load'
import { CATEGORIES } from './personalData'
import { article33Draft, exposureBlocks, exposureStale, loadExposureReport, messageRows, saveExposureReport, type ExposureReport } from './report'
import { scanMessages } from './scan'
import { ALICE, answer, attackerInput, writeTestCase } from './testCase'
import { exposureWords } from './words'

const en = exposureWords('en')
const fr = exposureWords('fr')
let kase: Case
let result: LoadedExposure
let kept: ExposureReport
beforeAll(async () => {
  setDb(new RemnDB('exposure-report'))
  kase = await writeTestCase()
  await saveAttackerInput(kase.id!, attackerInput())
  result = await loadExposure(kase, attackerInput())
  const personal = await scanMessages(getSource(kase), result.messages)
  kept = await saveExposureReport(kase.id!, attackerInput(), result, personal, true, Date.UTC(2026, 9, 8))
})

const reportData = (language: 'en' | 'fr'): ReportData => ({
  kase,
  generatedAt: 1,
  settings: { ...DEFAULT_REPORT, language },
  summary: '',
  evidence: [],
  chains: [],
  reviews: {},
  membersOf: new Map(),
  graphs: {},
  campaignInsights: [],
  incidents: [],
  findings: [],
  iocs: [],
  timeline: [],
  tasks: [],
  notes: [],
  undecided: 0,
  issue: { status: 'draft', open: [], waived: [] },
  exposure: { result: kept, stale: false },
})

/** The text of a page or a Word document: tags out, entities read. */
const plain = (markup: string) =>
  markup
    .replace(/<[^>]+>/g, '\n')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&amp;/g, '&')

/** what must not leave the page: the messages' subjects and ids, and who writes in them */
const secrets = () => [...new Set(result.messages.flatMap((m) => [m.subject, m.messageId, m.from !== ALICE ? m.from : null]).filter((x): x is string => !!x && x.length > 4))]

describe('the kept figures and what is written from them', () => {
  it('hold counts and no message, subject or correspondent', () => {
    expect(secrets().length).toBeGreaterThan(20)
    for (const text of [
      JSON.stringify(kept),
      article33Draft(kept, false, en, reportText('en')),
      article33Draft(kept, false, fr, reportText('fr')),
      buildReportHtml(reportData('en')),
      reportDocumentXml(reportData('fr')),
    ])
      expect(secrets().filter((x) => text.includes(x))).toEqual([])
  })

  it('print the same section in the HTML and the Word report, in both languages', () => {
    for (const [language, w] of [
      ['en', en],
      ['fr', fr],
    ] as const) {
      const html = plain(buildReportHtml(reportData(language)))
      const docx = plain(reportDocumentXml(reportData(language)))
      for (const b of exposureBlocks(kept, false, w, reportText(language))) {
        const texts = 'list' in b ? b.list : 'head' in b ? [...b.head, ...b.rows.flat()] : [Object.values(b)[0] as string]
        for (const x of texts.filter(Boolean)) {
          expect(html).toContain(x)
          expect(docx).toContain(x)
        }
      }
    }
  })

  it('are left out of a report that has none', () => {
    expect(buildReportHtml({ ...reportData('en'), exposure: undefined })).not.toContain('Mailbox exposure')
  })

  it('give the answer of the plan for each mailbox', () => {
    const table = exposureBlocks(kept, false, en, reportText('en')).find((b) => 'head' in b) as { rows: string[][] }
    expect(Object.fromEntries(table.rows.map((r) => [r[0], r[1]]))).toEqual(Object.fromEntries(Object.entries(answer.answers).map(([m, a]) => [m, en.answer[a as never]])))
  })

  it('are out of date once the attribution or the evidence changes', async () => {
    const id = kase.id!
    expect(await exposureStale(id, kept, attackerInput())).toBe(false)
    expect(await exposureStale(id, kept, { ...attackerInput(), ownerAddresses: [] })).toBe(true)
    const added = await getDb().evidence.add({ caseId: id, name: 'y', size: 1, kind: 'evtx', integrity: 'verified', addedAt: 1, status: 'done', count: 3 })
    expect(await exposureStale(id, kept, attackerInput())).toBe(true)
    await getDb().evidence.delete(added)
  })
})

describe('the article 33 draft', () => {
  it('fills in the figures, numbers the mailboxes and leaves the rest to complete', () => {
    const draft = article33Draft(kept, false, en, reportText('en'))
    expect(draft).toContain('Mailboxes with messages reached: 1.')
    expect(draft).toContain('Mailboxes for which the records cannot tell: 1.')
    expect(draft).not.toContain('contoso.example')
    expect(draft).toContain('- Mailbox 1: ')
    expect(draft.match(/\[to complete: /g)!.length).toBe(6)
    const unique = new Set(result.messages.map((m) => m.messageId!.toLowerCase()))
    const [, e, p] = draft.match(/Messages: (\d+) established .*?; (\d+) more/)!
    expect(Number(e) + Number(p)).toBe(unique.size)
  })

  it('keeps text of the evidence inside its table cell', () => {
    const limits: Limit[] = [{ kind: 'export-cut', file: '<img src=x>|a', records: 5 }]
    expect(article33Draft({ ...kept, limits }, false, en, reportText('en'))).not.toContain('<img')
  })
})

describe('the sentences', () => {
  const L = (x: object) => ({ mailbox: 'a@b.example', ...x }) as Limit
  const limits: Limit[] = [
    L({ kind: 'throttled', from: 1, to: 2, attackerPresent: true }),
    L({ kind: 'throttled', from: 1, to: 2, attackerPresent: false }),
    L({ kind: 'no-records', elsewhere: true, from: 1, to: 2 }),
    L({ kind: 'no-records', elsewhere: false, from: null, to: null }),
    L({ kind: 'starts-late', attacker: 1, first: 2 }),
    L({ kind: 'ends-early', attacker: 2, last: 1 }),
    L({ kind: 'export-cut', file: 'x.csv', records: null }),
    L({ kind: 'undecided', records: 1, sources: 1 }),
    L({ kind: 'undecided', records: 3, sources: 2 }),
    L({ kind: 'unattributable', records: 1 }),
    L({ kind: 'ids-not-kept', messages: 2 }),
    L({ kind: 'items-unnamed', items: 1 }),
    L({ kind: 'synced-offline', folders: ['Inbox'], last: null }),
    L({ kind: 'folder-not-held', folders: ['Inbox', 'Sent'] }),
    L({ kind: 'mailbox-not-held', messages: 0 }),
    L({ kind: 'messages-not-held', messages: 1 }),
    L({ kind: 'forward-open', to: [], from: null, until: null, conditional: true, traced: false }),
    L({ kind: 'mailbox-export', operation: 'New-MailboxExportRequest', ts: null }),
    L({ kind: 'permission', operation: 'Add-MailboxPermission', ts: 1 }),
    L({ kind: 'audit-changed', operation: 'Set-Mailbox', ts: 1 }),
    L({ kind: 'rows-cut', what: 'messages', kept: 60_000 }),
  ]
  it('say every limit and category in both languages, with nothing left unsaid', () => {
    for (const [w, t] of [
      [en, reportText('en')],
      [fr, reportText('fr')],
    ] as const) {
      const said = limits.map((l) => w.limit(l, t))
      expect(new Set(said).size).toBe(limits.length)
      for (const s of [...said, ...CATEGORIES.map((c) => w.category[c.id])]) expect(s).not.toMatch(/undefined|null|NaN|^$|\u2014/)
    }
  })
})

describe('the list of messages', () => {
  it('gives one line per message with the records behind it', () => {
    const rows = messageRows(result.messages)
    expect(rows.length).toBe(result.messages.length)
    for (const r of rows) expect(String(r.record_rows)).toMatch(/^\d+(; \d+)*$/)
    const m = result.messages.find((x: ExposedMessage) => x.ways.includes('synced') && !x.established)!
    expect(rows.find((r) => r.message_id === m.messageId)).toMatchObject({ established: 'no', ways: expect.stringContaining('synced (possible)') })
  })
})

describe('marking a source', () => {
  it('goes by the address, then the session, then the application, and can be undone', () => {
    const base = attackerInput()
    const s = { ip: '192.0.2.9', session: 's1', app: 'a1' }
    const a = markSource(base, s, 'attacker')
    expect(a.addresses).toContain('192.0.2.9')
    expect(markSource(a, s, 'owner')).toMatchObject({ addresses: base.addresses, ownerAddresses: [...base.ownerAddresses, '192.0.2.9'] })
    expect(markSource(a, s, 'undecided')).toEqual(base)
    expect(markSource(base, { ...s, ip: null }, 'owner').ownerSessions).toEqual(['s1'])
    expect(markSource(base, { ip: null, session: null, app: 'a1' }, 'attacker').apps).toEqual(['a1'])
  })
})

describe('a case bundle', () => {
  const written = async () => {
    const parts: string[] = []
    await writeCaseBundle(kase, { write: async (s: string) => void parts.push(s) } as never)
    return new File(parts, 'case.jsonl')
  }
  it('carries the attribution, the chosen mail file and the figures to another browser', async () => {
    const mail = result.mailFiles[0].id
    await saveAttackerInput(kase.id!, { ...attackerInput(), mailboxEvidence: [{ mailbox: ALICE, evidenceId: mail }] })
    const id = await restoreCaseBundle(await written())
    const input = await loadAttackerInput(id)
    const files = await getDb().evidence.where('caseId').equals(id).toArray()
    expect(input.mailboxEvidence).toEqual([{ mailbox: ALICE, evidenceId: files.find((f) => f.name === 'alice.zip')!.id }])
    expect((await loadExposureReport(id))?.personal).toEqual(kept.personal)
    const again = await loadExposure((await getDb().cases.get(id))!, input)
    expect(again.mailboxes.map((m) => [m.mailbox, m.answer, m.established, m.possible])).toEqual(result.mailboxes.map((m) => [m.mailbox, m.answer, m.established, m.possible]))
    await saveAttackerInput(kase.id!, attackerInput())
  })

  it('anonymized, gives the same answers under other names', async () => {
    const parts: string[] = []
    await anonymizeCaseBundle(await written(), { write: async (s: string) => void parts.push(s) } as never, { passphrase: 'synthetic' })
    const text = parts.join('')
    expect(text).not.toContain('alice@contoso')
    const id = await restoreCaseBundle(new File(parts, 'anon.jsonl'))
    const again = await loadExposure((await getDb().cases.get(id))!, await loadAttackerInput(id))
    expect(again.mailboxes.map((m) => [m.answer, m.established, m.possible])).toEqual(result.mailboxes.map((m) => [m.answer, m.established, m.possible]))
    expect(await exposureStale(id, (await loadExposureReport(id))!, await loadAttackerInput(id))).toBe(false)
  })
})
