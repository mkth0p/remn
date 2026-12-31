import { describe, expect, it } from 'vitest'
import type { Story, StoryStep } from '../data/stories'
import { pathLine, stagePath, stageSteps } from './stagePath'

const H = 3_600_000
const st = (id: number, over: Partial<StoryStep> = {}) =>
  ({
    id: `event:${id}`,
    refs: [`event:${id}`],
    source: 'events',
    origin: 'host',
    ts: id * 60_000,
    tsEnd: id * 60_000,
    title: `step ${id}`,
    host: 'ws-1',
    ip: null,
    phase: null,
    severity: 'medium',
    findings: [{}],
    tie: { kind: 'identity' },
    ...over,
  }) as StoryStep
const story = (steps: StoryStep[], over: object = {}) => ({ steps, attackerAddresses: ['203.0.113.5'], ...over }) as unknown as Story
const ids = (s: StoryStep[]) => s.map((x) => x.id)

describe('the path of a story', () => {
  it('draws the flagged steps, those of the chain and those of an attacker address, in time order', () => {
    const steps = [st(3), st(1, { findings: [], ip: '203.0.113.5' }), st(2, { findings: [] }), st(4, { findings: [], tie: { kind: 'chain' } as never })]
    expect(ids(stageSteps(story(steps)))).toEqual(['event:1', 'event:3', 'event:4'])
  })

  it('falls back to the steps that carry the story, then to the worst ones, when there are too many', () => {
    const steps = [st(1), st(2, { severity: 'critical' }), st(3, { severity: 'high' })]
    expect(ids(stageSteps(story(steps, { spine: ['event:3'] }), 2))).toEqual(['event:3'])
    expect(ids(stageSteps(story(steps), 2))).toEqual(['event:2', 'event:3'])
    expect(ids(stageSteps(story([st(1, { findings: [] })])))).toEqual(['event:1'])
  })

  it('gives each place a line, and the least used hosts one together', () => {
    const p = stagePath([
      st(1, { host: 'z9' }),
      st(2, { host: null, origin: 'mail', source: 'mails' }),
      st(3, { host: null, origin: 'cloud' }),
      ...['a.corp.example', 'A.corp.example', 'b', 'b', 'c', 'c'].map((host, i) => st(4 + i, { host })),
    ])
    expect(p.lanes).toEqual(['Mail', 'Cloud', 'A', 'B', 'C', 'Other hosts'])
    expect(p.nodes[0].lane).toBe(5)
    expect(p.nodes.map((n) => n.x)).toEqual([0, 0.125, 0.25, 0.375, 0.5, 0.625, 0.75, 0.875, 1])
  })

  it('names a phase where it changes, and says the long pauses', () => {
    const p = stagePath([st(1, { phase: 'initial-access' }), st(2, { phase: 'initial-access' }), st(3), st(4, { phase: 'execution' }), st(4, { ts: 30 * H, tsEnd: 30 * H })])
    expect(p.nodes.map((n) => n.code)).toEqual(['IA', null, null, 'EX', null])
    expect(p.gaps).toEqual([{ x: 0.875, ms: 30 * H - 4 * 60_000 }])
  })

  it('places a lone step in the middle, and draws nothing from none', () => {
    expect(stagePath([st(1)]).nodes[0].x).toBe(0.5)
    expect(pathLine(stagePath([]).nodes, () => 0)).toBe('')
  })

  it('runs straight along a line and curves from one to another', () => {
    const y = (l: number) => 10 + l * 20
    expect(
      pathLine(
        [
          { x: 0, lane: 0 },
          { x: 0.5, lane: 0 },
          { x: 1, lane: 1 },
        ],
        y,
      ),
    ).toBe('M0 10L500 10C750 10 750 30 1000 30')
  })
})
