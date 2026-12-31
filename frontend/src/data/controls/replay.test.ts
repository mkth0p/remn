import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import type { Need, ReadStep, Reading, Verdict } from './load'
import { replayBlocks, replaysBlocks } from './report'
import { bill, emptyPlan, rank, replay, shortest, tally, type Plan } from './replay'
import { controlName, controlWords, whyText } from './words'

const T0 = Date.UTC(2026, 8, 1, 8)
const st = (id: string, min: number, over: Partial<ReadStep> = {}): ReadStep => ({
  id,
  ts: T0 + min * 60_000,
  title: `step ${id}`,
  host: null,
  phase: null,
  attack: true,
  failed: false,
  keys: [`k-${id}`],
  ...over,
})
const v = (control: string, step: string, effect: Verdict['effect'], over: Partial<Verdict> = {}): Verdict => ({ control, step, effect, why: 'waf', args: {}, ...over })
const need = (from: string, to: string, over: Partial<Need> = {}): Need => ({ from, to, kind: 'session', all: true, sure: true, ...over })
const reading = (steps: ReadStep[], verdicts: Verdict[], needs: Need[] = []): Reading => ({
  version: 1,
  controls: [...new Set(verdicts.map((x) => x.control))].map((id) => ({ id, group: 'host', mitigations: [], source: '' })),
  verdicts,
  needs,
  steps,
  stats: { steps: steps.length, read: steps.length, attack: steps.length, failed: 0, withoutRecord: 0 },
})
const plan = (over: Partial<Plan>): Plan => ({ ...emptyPlan(), ...over })
const states = (r: Reading, p: Plan) => Object.fromEntries([...replay(r, p)].map(([id, o]) => [id, o.state]))

describe('the replay', () => {
  it('ends what depends on a stopped step, as surely as the tie between them', () => {
    const r = reading([st('a', 0), st('b', 1), st('c', 2), st('d', 3), st('e', 4)], [v('mfa', 'a', 'stops')], [need('a', 'b'), need('b', 'c', { sure: false, kind: 'presence' }), need('c', 'd')])
    expect(states(r, plan({}))).toEqual({ a: 'goes-on', b: 'goes-on', c: 'goes-on', d: 'goes-on', e: 'goes-on' })
    expect(states(r, plan({ on: ['mfa'] }))).toEqual({ a: 'stopped', b: 'unreached', c: 'maybe', d: 'maybe', e: 'goes-on' })
    expect(replay(r, plan({ on: ['mfa'] })).get('b')).toEqual({ state: 'unreached', by: ['mfa'], from: 'a' })
  })

  it('ends a step with several ways to it only when all of them fall', () => {
    const r = reading([st('a', 0), st('b', 1), st('c', 2)], [v('x', 'a', 'stops'), v('y', 'b', 'stops')], [need('a', 'c', { all: false }), need('b', 'c', { all: false })])
    expect(states(r, plan({ on: ['x'] })).c).toBe('goes-on')
    expect(states(r, plan({ on: ['x', 'y'] })).c).toBe('unreached')
  })

  it('never turns a possible effect into a sure one, down the chain either', () => {
    const r = reading([st('a', 0), st('b', 1)], [v('edr', 'a', 'may')], [need('a', 'b')])
    expect(states(r, plan({ on: ['edr'] }))).toEqual({ a: 'maybe', b: 'maybe' })
    expect(tally(r, replay(r, plan({ on: ['edr'] })))).toMatchObject({ stopped: 0, unreached: 0, maybe: 2, first: null })
  })

  it('takes a control as in place from its date', () => {
    const r = reading([st('a', 0), st('b', 60)], [v('mfa', 'a', 'stops'), v('mfa', 'b', 'stops')])
    expect(states(r, plan({ on: ['mfa'], since: { mfa: T0 + 1 } }))).toEqual({ a: 'goes-on', b: 'stopped' })
  })

  it('counts on the fix of a vulnerability only once its date is known, and only if it was out', () => {
    const r = reading([st('a', 0)], [v('patch:CVE-2026-1111', 'a', 'may', { dated: true, args: { cve: 'CVE-2026-1111' } })])
    const at = (since?: number) => states(r, plan({ on: ['patch:CVE-2026-1111'], since: since == null ? {} : { 'patch:CVE-2026-1111': since } })).a
    expect([at(), at(T0 - 1), at(T0 + 1)]).toEqual(['maybe', 'stopped', 'goes-on'])
  })

  it('takes the word of the analyst over the records, on that step only', () => {
    const r = reading([st('a', 0), st('b', 1)], [v('seg', 'a', 'may'), v('seg', 'b', 'may')])
    // found again by the record's key: the step's id changed since
    const call = { control: 'seg', keys: ['k-a'], step: 'old', title: '', ts: 0, effect: 'stops' as const, reason: 'both are workstations', at: 0 }
    expect(states(r, plan({ on: ['seg'], calls: [call] }))).toEqual({ a: 'stopped', b: 'maybe' })
  })

  it('counts neither the records around the attack nor what was refused at the time', () => {
    const r = reading([st('a', 0, { attack: false }), st('b', 1, { failed: true }), st('c', 2)], [])
    expect(tally(r, replay(r, plan({})))).toMatchObject({ attack: 1, goesOn: 1 })
  })
})

describe('the list of fixes', () => {
  const r = reading([st('a', 0), st('b', 1), st('c', 2), st('d', 3)], [v('one', 'a', 'stops'), v('two', 'a', 'stops'), v('two', 'b', 'stops'), v('three', 'd', 'stops'), v('four', 'c', 'may')])
  it('puts first what ends the most, and says what each adds to the others', () => {
    expect(rank(r, plan({}), ['one', 'two', 'three', 'four']).map((x) => [x.control, x.adds.sure, x.adds.maybe])).toEqual([
      ['two', 2, 0],
      ['three', 1, 0],
      ['four', 0, 1],
      ['one', 0, 0],
    ])
    expect(shortest(r, plan({}))).toEqual(['two', 'three'])
  })

  it('adds up only the prices entered, and says when one is an estimate', () => {
    const p = plan({
      on: ['one', 'two', 'three'],
      cost: { one: { amount: 1000, per: 'once', basis: 'quote' }, two: { amount: 50, per: 'month', basis: 'quote' }, four: { amount: 9, per: 'once', basis: 'estimate' } },
    })
    expect(bill(p)).toEqual({ once: 1000, year: 600, quoted: true, unpriced: ['three'], priced: 2 })
    expect(bill({ ...p, cost: { ...p.cost, one: { amount: 1000, per: 'once', basis: 'estimate' } } }).quoted).toBe(false)
  })

  it('prints estimates as estimates and missing prices as missing, in both languages', () => {
    const kept = { plan: plan({ on: ['one', 'two'], printed: true, cost: { two: { amount: 50, per: 'month', basis: 'estimate', note: 'licences' } } }), reading: r, title: 'alice', readAt: 0 }
    const f = { ts: (ms: number | null | undefined) => new Date(ms!).toISOString(), num: (n: number | null | undefined) => String(n) }
    const en = JSON.stringify(replayBlocks({ kept, stale: true }, controlWords('en'), f))
    expect(en).toContain('50 EUR a month (estimate, licences)')
    expect(en).toContain('not priced')
    expect(en).toContain('Some of these prices are estimates')
    expect(en).toContain('The case changed')
    const fr = JSON.stringify(replaysBlocks([{ kept, stale: false }], controlWords('fr'), f))
    expect(fr).toContain('50 EUR par mois (estimation, licences)')
    expect(fr).toContain('Ce que cela ne dit pas')
  })
})

describe('the words', () => {
  const py = readFileSync('../backend/services/analysis/controls.py', 'utf-8')
  it.each(['en', 'fr'])('%s has a sentence for every control and every reason the server gives', (lang) => {
    const w = controlWords(lang)
    const ids = [...py.matchAll(/\{"id": "([a-z-]+)"/g)].map((m) => m[1])
    expect(ids.length).toBeGreaterThan(20)
    expect(ids.filter((id) => !w.control[id])).toEqual([])
    const reasons = new Set([...py.matchAll(/(?:(?:STOPS|MAY|NO),|"why":) "([a-z-]+)"(?!:)/g)].map((m) => m[1]))
    for (const x of ['mfa-aitm', 'mfa-replay', 'exposed-smb', 'exposed-rdp', 'type-refused', 'type-page', 'analyst', 'not-yet', 'patch-late', 'patch-dated']) reasons.add(x)
    expect([...reasons].filter((x) => !w.why[x])).toEqual([])
    expect(Object.keys(w.why).filter((x) => !reasons.has(x))).toEqual([])
    expect(controlName(w, 'patch:CVE-2026-1111').name).toContain('CVE-2026-1111')
    expect(whyText(w, { why: 'patch-dated', args: { cve: 'CVE-1', since: 5 } }, (ms) => `<${ms}>`)).toContain('<5>')
  })
})
