import { describe, expect, it } from 'vitest'
import { Reidentifier } from './anonymize/reverse'
import { readBackReport, type WrittenTexts } from './reportReadBack'
import { preflightChecks } from './reportPreflight'
import { reportText } from './reportText'
import type { Finding } from '../db/schema'

const back = (numbers: [string, string][] = []) => ({
  numbers: new Map(numbers),
  names: new Reidentifier([
    { type: 'user', original: 'dupont', pseudonym: 'user-4be2c1' },
    { type: 'person', original: 'Dupont', pseudonym: 'Name-4be2c1' },
    { type: 'host', original: 'PAR-DC01', pseudonym: 'DC-3FA9C2' },
    { type: 'label', original: 'acme', pseudonym: 'org-77aa01' },
  ]),
})
const finding = (id: number, notes?: string) => ({ id, caseId: 1, ruleId: 'r', title: 't', notes }) as unknown as Finding

describe('pseudonyms in the texts of a report', () => {
  it('puts the names back in every written text and leaves the rest as it is', () => {
    const untouched = finding(1, 'nothing to read here')
    const noted = finding(2, 'j--user-4be2c1 confirmed by phone')
    const d = {
      summary: 'Name-4be2c1 signed in to DC-3FA9C2 at org-77aa01-corp.fr; user-9999ff did too.',
      reviews: { c1: { verdict: 'confirmed', narrative: 'The mailbox of user‑4be2c1 was read.', aiReason: 'org-77aa01 lookalike' }, c2: { verdict: 'benign' } },
      findings: [untouched, noted],
      timeline: [{ caseId: 1, kind: 'timeline', text: 'DC-3FA9C2 isolated', ts: 1, createdAt: 1, updatedAt: 1 }],
      stories: [{ story: { id: 's1' }, key: 's1', note: 'user-4be2c1 again' }],
      incidents: [{ lead: noted, findings: [untouched, noted] }],
      membersOf: new Map([['c1', [noted]]]),
    } as unknown as WrittenTexts
    const r = readBackReport(d, back())
    const out = r.data as unknown as {
      summary: string
      reviews: Record<string, { narrative?: string; aiReason?: string }>
      findings: Finding[]
      timeline: { text: string }[]
      stories: { note: string }[]
      incidents: { lead: Finding; findings: Finding[] }[]
      membersOf: Map<string, Finding[]>
    }
    expect(out.summary).toBe('Dupont signed in to PAR-DC01 at acme-corp.fr; user-9999ff did too.')
    expect(out.reviews.c1.narrative).toBe('The mailbox of dupont was read.')
    expect(out.reviews.c1.aiReason).toBe('acme lookalike')
    expect(out.reviews.c2).toBe(d.reviews.c2)
    expect(out.findings[0]).toBe(untouched)
    expect(out.findings[1].notes).toBe('jdupont confirmed by phone')
    expect(out.timeline[0].text).toBe('PAR-DC01 isolated')
    expect(out.stories[0].note).toBe('dupont again')
    // what groups the findings holds the same ones
    expect(out.incidents[0].lead).toBe(out.findings[1])
    expect(out.incidents[0].findings).toEqual([untouched, out.findings[1]])
    expect(out.membersOf.get('c1')![0]).toBe(out.findings[1])
    expect(r.restored).toBe(8)
    expect(r.unread).toEqual(['user-9999ff'])
    // the texts given are not changed
    expect(d.summary).toContain('Name-4be2c1')
    expect(noted.notes).toContain('user-4be2c1')
  })

  it('lists what is written as a pseudonym in a case that has none, and nothing in a plain text', () => {
    const d = { summary: 'host-ab12cd9 was rebuilt; see KB-502101 and user-guide.', reviews: {}, findings: [] } as unknown as WrittenTexts
    expect(readBackReport(d, null)).toMatchObject({ restored: 0, unread: ['host-ab12cd9'] })
    expect(readBackReport({ ...d, summary: 'The user-facing portal and id-card readers were not touched.' }, null).unread).toEqual([])
  })

  it('points out an address or a SID that is a pseudonym in this case, and leaves it as written', () => {
    const d = { summary: 'From 10.76.148.194 (not 10.76.148.1940), SID S-1-5-21-11-22-33-1105, then 10.20.30.41.', reviews: {}, findings: [] } as unknown as WrittenTexts
    const r = readBackReport(
      d,
      back([
        ['10.76.148.194', '10.20.30.41'],
        ['s-1-5-21-11-22-33-1105', 'S-1-5-21-7-8-9-1105'],
      ]),
    )
    expect(r.data.summary).toBe(d.summary)
    expect(r.numbers).toEqual([
      ['10.76.148.194', '10.20.30.41'],
      ['S-1-5-21-11-22-33-1105', 'S-1-5-21-7-8-9-1105'],
    ])
    const check = preflightChecks({ evidence: [], undecided: 0, aiDecided: 0, unprintedConfirmed: 0, pseudonyms: r }).find((c) => c.id === 'pseudonyms')!
    expect(check.ok).toBe(false)
    expect(check.detail).toContain('10.76.148.194 (for 10.20.30.41)')
  })

  it('is a preflight check only when a pseudonym was met, and an open one when one cannot be read', () => {
    const base = { evidence: [], undecided: 0, aiDecided: 0, unprintedConfirmed: 0 }
    expect(preflightChecks(base).some((c) => c.id === 'pseudonyms')).toBe(false)
    expect(preflightChecks({ ...base, pseudonyms: { restored: 0, unread: [] } }).some((c) => c.id === 'pseudonyms')).toBe(false)
    expect(preflightChecks({ ...base, pseudonyms: { restored: 3, unread: [] } }).find((c) => c.id === 'pseudonyms')).toMatchObject({ ok: true, detail: expect.stringContaining('3 pseudonym(s)') })
    const open = preflightChecks({ ...base, pseudonyms: { restored: 0, unread: ['user-9999ff', 'a', 'b', 'c', 'd', 'e', 'f'] } }, reportText('fr')).find((c) => c.id === 'pseudonyms')!
    expect(open.ok).toBe(false)
    expect(open.detail).toContain('user-9999ff')
    expect(open.detail).toContain('et 2 de plus')
  })
})
