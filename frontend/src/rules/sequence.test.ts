import { describe, expect, it } from 'vitest'
import { ruleApplicable, ruleEventIds, ruleReadFields, runRule, validateRule, type Rule } from './engine'
import { ruleScope } from './sequence'

// what a sequence matches is held to the SQL engine by parity.test.ts; here is what only the browser side does
const rule = (steps: Record<string, unknown>[], more: Record<string, unknown> = {}): Rule =>
  ({ id: 't', title: 't', severity: 'high', source: 'events', sequence: { by: ['computer'], within: '10m', steps, ...more } }) as unknown as Rule
const step = (eventId: number, more: Record<string, unknown> = {}) => ({ name: `step ${eventId}`, where: { eventId }, ...more })

describe('sequence rules in the browser engine', () => {
  it('reads the rows of any step, by event id, with the heavy columns a step names', () => {
    const r = rule([step(1, { exclude: { 'raw|contains': 'x' } }), step(2, { link: ['processGuid=data.Parent'] })])
    expect(ruleEventIds(ruleScope(r))).toEqual([1, 2])
    expect([...ruleReadFields(r)].sort()).toEqual(['computer', 'data.Parent', 'eventId', 'processGuid', 'raw'])
  })

  it('is not applicable when a step it needs has no event id in the evidence', () => {
    const present = { eventIds: new Set([1, 2]), channels: [] }
    expect(ruleApplicable(rule([step(1), step(2), step(3)]), present)).toEqual({ ok: false, detail: 'no event id 3 in this evidence' })
    expect(ruleApplicable(rule([step(1), step(2), step(3)], { ordered: false, min_steps: 2 }), present)).toEqual({ ok: true })
  })

  it('cites the rows step after step', () => {
    const rows = [
      { id: 1, eventId: 2, computer: 'A', ts: 2000 },
      { id: 2, eventId: 1, computer: 'a', ts: 1000 },
    ]
    const [f] = runRule(rule([step(1), step(2)]), { rows })
    expect([f.refs, f.steps]).toEqual([
      [2, 1],
      [
        { name: 'step 1', rows: 1, ts: 1000 },
        { name: 'step 2', rows: 1, ts: 2000 },
      ],
    ])
  })

  it.each([
    ['a key that counts rows', { ...rule([step(1), step(2)]), threshold: '>= 2' }, 'cannot be combined with threshold'],
    ['one step', rule([step(1)]), 'at least two steps'],
    ['an unknown key', rule([step(1), step(2, { then: 1 })]), 'unknown key in step 2: then'],
    ['no way to join', rule([step(1), step(2)], { by: [] }), 'step 2 needs a link'],
    ['a bad pattern', rule([step(1), { name: 'b', where: { 'image|re': '(' } }]), 'invalid regex'],
    ['an unknown operator', rule([step(1), { name: 'b', where: { 'image|like': 'x' } }]), 'unknown operator'],
  ])('refuses %s', (_, r, says) => {
    const v = validateRule(r)
    expect(v.ok ? '' : v.error).toContain(says)
  })
})
