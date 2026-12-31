import { spineSteps } from '../data/storyFlow'
import { PHASES, type Story, type StoryStep } from '../data/stories'

/**
 * The path of a story as the top of the Investigation area draws it (docs/investigation.md): its steps
 * evenly spaced in time order, on a line for each place they happened. The time between two steps is
 * said where it is long; drawn to scale, a night's pause would push everything else into a corner.
 */

export const STEPS_MAX = 48
const HOST_LANES = 3
const LONG_GAP = 3_600_000
const GAPS_SAID = 4
const SEVERITY = ['info', 'low', 'medium', 'high', 'critical']
const CODE = new Map(PHASES.map((p) => [p.id, p.short]))

export interface Node {
  step: StoryStep
  /** 0 to 1, from the first step to the last */
  x: number
  lane: number
  /** the phase's short code, where the phase changes */
  code: string | null
}
export interface StagePath {
  nodes: Node[]
  lanes: string[]
  /** the long pauses: between which steps, and how long */
  gaps: { x: number; ms: number }[]
}

/** The steps to draw, as the controls count them: flagged, of the mail's chain, or from an attacker's address; past what fits, the ones that carry the story. */
export function stageSteps(story: Story, max = STEPS_MAX): StoryStep[] {
  const attack = story.steps.filter((s) => s.findings.length || s.tie.kind === 'flag' || s.tie.kind === 'chain' || (s.ip && story.attackerAddresses.includes(s.ip)))
  if (attack.length && attack.length <= max) return inTime(attack)
  const spine = spineSteps(story)
  if (spine?.length && spine.length <= max) return inTime(spine)
  const worst = [...(attack.length ? attack : story.steps)].sort((a, b) => SEVERITY.indexOf(b.severity ?? '') - SEVERITY.indexOf(a.severity ?? '') || a.ts - b.ts)
  return inTime(worst.slice(0, max))
}
const inTime = (steps: StoryStep[]) => [...steps].sort((a, b) => a.ts - b.ts)

const placeOf = (s: StoryStep) => (s.host ? `host:${s.host.toLowerCase()}` : s.origin === 'mail' || s.source === 'mails' ? 'mail' : s.origin === 'cloud' ? 'cloud' : 'host:')
const nameOf = (place: string) => (place === 'mail' ? 'Mail' : place === 'cloud' ? 'Cloud' : place === 'others' ? 'Other hosts' : place.slice(5).split('.')[0].toUpperCase() || 'Unnamed host')

export function stagePath(steps: StoryStep[]): StagePath {
  const places = steps.map(placeOf)
  const uses = new Map<string, number>()
  for (const p of places) if (p.startsWith('host:')) uses.set(p, (uses.get(p) ?? 0) + 1)
  // one line too many costs more than it says: the least used hosts share one
  const own = new Set(
    uses.size <= HOST_LANES
      ? uses.keys()
      : [...uses]
          .sort((a, b) => b[1] - a[1])
          .slice(0, HOST_LANES)
          .map(([p]) => p),
  )
  const lane = places.map((p) => (p.startsWith('host:') && !own.has(p) ? 'others' : p))
  const lanes = [...new Set(lane)].sort((a, b) => Number(a === 'others') - Number(b === 'others'))
  const x = (i: number) => (steps.length > 1 ? i / (steps.length - 1) : 0.5)
  let phase: string | null = null
  const nodes = steps.map((step, i): Node => {
    const changed = step.phase != null && step.phase !== phase
    if (step.phase) phase = step.phase
    return { step, x: x(i), lane: lanes.indexOf(lane[i]), code: changed ? (CODE.get(step.phase!) ?? null) : null }
  })
  const pauses = steps
    .slice(1)
    .map((s, i) => ({ i, x: (x(i) + x(i + 1)) / 2, ms: s.ts - steps[i].tsEnd }))
    .filter((g) => g.ms >= LONG_GAP)
    .sort((a, b) => b.ms - a.ms)
  const gaps: typeof pauses = []
  for (const g of pauses) if (gaps.length < GAPS_SAID && !gaps.some((o) => Math.abs(o.i - g.i) < 3)) gaps.push(g)
  return { nodes, lanes: lanes.map(nameOf), gaps: gaps.sort((a, b) => a.i - b.i).map(({ x, ms }) => ({ x, ms })) }
}

/** The line through the nodes, in a drawing 1000 wide: `y` gives the height of a lane. */
export function pathLine(nodes: Pick<Node, 'x' | 'lane'>[], y: (lane: number) => number): string {
  const n = (v: number) => Number(v.toFixed(1))
  return nodes
    .map((p, i) => {
      const [px, py] = [n(p.x * 1000), n(y(p.lane))]
      if (!i) return `M${px} ${py}`
      const q = nodes[i - 1]
      const mid = n(((q.x + p.x) / 2) * 1000)
      return q.lane === p.lane ? `L${px} ${py}` : `C${mid} ${n(y(q.lane))} ${mid} ${py} ${px} ${py}`
    })
    .join('')
}
