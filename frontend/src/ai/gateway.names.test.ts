import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { defaultSettings, RemnDB, setDb, type Case } from '../db/schema'
import { useStore } from '../state/store'
import { wrapEvidence } from './evidence'
import { outbound, resetShields, shieldFor } from './gateway'
import type { ChatTurnParams } from './transport'

/**
 * People's names however they are typed. The case knows each person from one record; the analyst,
 * the notes and the logs then write the name without capitals, without accents or with them, alone
 * or in a path. Every form is sent through the gateway and what leaves is searched for the name.
 */
const PEOPLE = [
  'Hélène Prévôt',
  'Jean Dupont',
  'François Lefèvre',
  'Claire Fontaine',
  'Pierre Garnier',
  'Anaïs Muñoz',
  'Karim Benali',
  'Zoé Roy',
  'Björn Lindqvist',
  'Siobhan Gallagher',
  'Mehdi Haddad',
  'Rose Marchand',
  'Priya Raghunathan',
  'Noémie Kim',
  'Oskar Nowak',
  'Thibault Rousseau',
]
const plain = (s: string) => s.normalize('NFKD').replace(/\p{M}/gu, '')
const TEXTS: ((n: string) => string)[] = [
  (n) => `check what ${n} did yesterday`,
  (n) => `qui est ${n} ?`,
  (n) => `${n}'s laptop, then (${n}) and "${n}"`,
  (n) => `mail sent by ${n}, forwarded`,
  (n) => `C:\\Data\\${n}\\export_${n}_2026.csv`,
  (n) => `https://files.example/share/${n}?owner=${n}`,
  (n) => `robocopy /home/${n}-old D:\\x`,
  (n) => `${n}@gmail.com`,
]

let db: RemnDB
let kase: Case
beforeEach(() => {
  db = new RemnDB(`gwn-${Math.random()}`)
  setDb(db)
  kase = { id: 1, name: 'case', analyst: '', createdAt: 1, updatedAt: 1, storage: 'browser', settings: { ...defaultSettings(), internalDomains: ['acme-corp.fr'] } }
  useStore.setState({ currentCase: kase, aiConfig: { ...useStore.getState().aiConfig, transport: 'claude', pseudonyms: 'auto', pseudonymExternal: false, pseudonymStrict: false } })
  resetShields()
})
afterEach(async () => {
  await db.delete()
  setDb(null)
})

const turn = (question: string, rows: object[]): ChatTurnParams => ({
  mode: 'analyst',
  tools: true,
  messages: [
    { role: 'user', content: question },
    { role: 'tool', tool_name: 'search_events', tool_call_id: 'c1', content: wrapEvidence('search_events', JSON.stringify({ rows }), []) },
  ],
  context: { memory: question },
})

async function send(question: string, rows: object[]) {
  const shield = await shieldFor(kase)
  const p = turn(question, rows)
  return { p, wire: outbound(shield, p), shield }
}

describe("people's names in lower case", () => {
  it('never leave, in any spelling, once a display name or an account of the case tells them', async () => {
    const leaks: string[] = []
    let tried = 0
    for (const byAccount of [false, true]) {
      resetShields()
      await db.kv.clear()
      const rows = PEOPLE.map((n) => (byAccount ? { userId: `${plain(n).toLowerCase().replace(' ', '.')}@acme-corp.fr` } : { displayName: n }))
      for (const person of PEOPLE)
        for (const part of [...person.split(' '), person])
          for (const form of new Set([part.toLowerCase(), plain(part).toLowerCase(), part.toUpperCase(), part, part.toLowerCase().normalize('NFD')])) {
            const question = TEXTS.map((t) => t(form)).join('\n')
            const { wire } = await send(question, rows)
            const sent = plain(`${wire.messages[0].content}\n${JSON.stringify(wire.context.memory)}`).toLowerCase()
            const lines = sent.split('\n').filter((l) => new RegExp(`(?<![a-z])(${plain(part).toLowerCase().split(' ').join('|')})(?![a-z])`).test(l))
            tried += TEXTS.length
            leaks.push(...lines.map((l) => `${form}: ${l}`))
          }
    }
    console.info(`names: ${tried} sentences sent, ${leaks.length} with a name left`)
    expect(leaks).toEqual([])
  }, 60_000)

  it('come back as they were typed', async () => {
    const { p, wire, shield } = await send('compare dupont and hélène with Jean Dupont', [{ displayName: 'Jean Dupont' }, { displayName: 'Hélène Prévôt' }])
    expect(wire.messages[0].content).toMatch(/^compare name-[0-9a-f]{6} and name-[0-9a-f]{6} with Name-[0-9a-f]{6} Name-[0-9a-f]{6}$/)
    expect(shield.back().text(wire.messages[0].content)).toBe(p.messages[0].content)
  })

  it('leave ordinary words and the vocabulary of an investigation alone, and say which of them is also a name', async () => {
    const rows = [{ displayName: 'Will Grant' }, { displayName: 'Mark Page' }, { displayName: 'Service Desk' }, { displayName: 'Rapport Final' }]
    const text = 'the service will then grant access to this page; mark the final version, rapport du service informatique, a desk'
    const { wire, shield } = await send(text, rows)
    expect(wire.messages[0].content).toBe(text)
    const left = shield.stats.inside.map(([w]) => w)
    expect(left).toEqual(expect.arrayContaining(['will', 'grant', 'page', 'mark']))
    expect(left).not.toContain('service')
    // with a capital, beside the other name, before an @ or listed, the name is the name
    const { wire: named } = await send('Will said it, will grant too, will@acme-corp.fr as well', rows)
    expect(named.messages[0].content).not.toMatch(/will|grant/i)
    await (await shieldFor(kase)).setTerms(['Mark'])
    expect((await send('ask mark', rows)).wire.messages[0].content).toMatch(/^ask term-/)
  })

  it('are replaced even as an ordinary word when names inside longer words are to be replaced too', async () => {
    useStore.setState({ aiConfig: { ...useStore.getState().aiConfig, pseudonymStrict: true } })
    const { wire } = await send('ask will about it', [{ displayName: 'Will Grant' }])
    expect(wire.messages[0].content).toMatch(/^ask name-[0-9a-f]{6} about it$/)
  })

  it('are known from an account that gives one of them and an initial, and from what systeminfo prints', async () => {
    const info = 'Registered Owner:          Odile Vasseur\r\nRegistered Organization:   Northstar Marine\r\nProduct ID:                00454-00000-00001-AA000'
    const { wire } = await send('has garnier, vasseur or northstar marine been here?', [{ user: 'p.garnier@acme-corp.fr' }, { data: { Text: info, LogonServer: 'NSDC01' }, summary: 'from NSDC01' }])
    const sent = `${wire.messages[0].content}\n${JSON.stringify(wire.messages)}`
    expect(sent).not.toMatch(/garnier|vasseur|odile|northstar|nsdc01/i)
  })
})
