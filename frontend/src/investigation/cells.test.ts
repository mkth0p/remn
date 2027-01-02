import { describe, expect, it } from 'vitest'
import type { StoryStep } from '../data/stories'
import { columns, gridOf, kindOf, LANES_MAX, laneOf, sameSchedule, type CellRow } from './cells'

const T = Date.UTC(2026, 8, 2, 9)
const MIN = 60_000
const step = (id: string, minute: number, over: Partial<StoryStep> = {}) =>
  ({ id, refs: [id], source: 'events', origin: 'host', ts: T + minute * MIN, tsEnd: T + minute * MIN, title: '', host: 'ws-1.corp.example', findings: [], ...over }) as unknown as StoryStep
const row = (channel: string, eventId: number | null = null, operation: string | null = null): CellRow => ({ channel, eventId, operation, text: '' })

describe('the grid of a story', () => {
  it('reads what a step is and where it happened from its record', () => {
    expect(kindOf({ source: 'events', title: '' }, row('Microsoft-Windows-Sysmon/Operational', 1))).toBe('run')
    expect(kindOf({ source: 'events', title: '' }, row('Security', 1102))).toBe('wipe')
    expect(kindOf({ source: 'events', title: 'by ana' }, row('M365 UAL', null, 'New-InboxRule'))).toBe('rule')
    expect(kindOf({ source: 'mails', title: 'x' })).toBe('mail')
    expect(laneOf(step('a', 0), row('Microsoft-Windows-Sysmon/Operational'))).toBe('WS-1 Sysmon')
    expect(laneOf(step('a', 0, { origin: 'cloud', host: null }), row('Entra SignIn'))).toBe('Entra sign-ins')
    expect(laneOf(step('a', 0), row('System'))).toBe('WS-1 System')
  })

  it('closes long pauses up and says how long they lasted', () => {
    const { cols, colOf, unit } = columns([T, T + 2 * MIN, T + 120 * MIN])
    expect(unit).toBe(MIN)
    expect(cols.map((c) => c.gap ?? 0)).toEqual([0, 0, 0, 117 * MIN, 0])
    expect(colOf(T + 120 * MIN + 30_000)).toBe(4)
  })

  it('takes longer columns rather than more of them than fit', () => {
    const { cols, unit } = columns(Array.from({ length: 300 }, (_, i) => T + i * 5 * MIN))
    expect(cols.length).toBeLessThanOrEqual(64)
    expect(unit).toBeGreaterThan(5 * MIN)
  })

  it('puts the records of one log and minute in one cell, mail first, and the least used logs together', () => {
    const steps = [step('a', 1), step('b', 1), step('m', 3, { source: 'mails', host: null })]
    const g = gridOf(steps, new Map())
    expect(g.lanes).toEqual(['Mail', 'WS-1'])
    expect(g.cells.map((c) => c.items.length)).toEqual([2, 1])
    const many = Array.from({ length: LANES_MAX + 5 }, (_, i) => step(`h${i}`, i, { host: `h${i}` }))
    const wide = gridOf(many, new Map())
    expect(wide.lanes).toHaveLength(LANES_MAX)
    expect(wide.lanes.at(-1)).toBe('Other logs')
  })

  it('tells the stories that follow one schedule from those that do not', () => {
    const at = (id: string, minutes: number[]) => ({ id, marks: minutes.map((m) => ({ at: m * MIN, kind: 'run' as const })) })
    expect(sameSchedule([at('a', [0, 2, 5, 9]), at('b', [0, 2, 5, 9, 30]), at('c', [0, 41, 77, 90])])).toEqual({ ids: ['a', 'b'], shared: 4 })
    expect(sameSchedule([at('a', [0, 2]), at('b', [0, 2])])).toBeNull()
  })
})
