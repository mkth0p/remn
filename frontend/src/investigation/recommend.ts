import { dismissed, type StoryView } from '../data/storyDecisions'
import type { StoryStep } from '../data/stories'
import { hostName } from './cells'
import type { Subject } from './contract'

const SEVERITY = ['info', 'low', 'medium', 'high', 'critical']
const reached = (v: StoryView) => {
  const at = new Map<string, number>()
  for (const s of v.story.steps) if (s.host && !at.has(s.host.toLowerCase())) at.set(s.host.toLowerCase(), s.ts)
  return at
}

/**
 * The story to open first, and why: one already confirmed is gone on with; else, among the worst not
 * decided, the one that reached a machine before the others that reached it; else the best ranked.
 */
export function recommend(views: StoryView[]): { view: StoryView; why: string } | null {
  const sure = views.find((v) => v.call?.verdict === 'confirmed')
  if (sure) return { view: sure, why: 'You confirmed it as an incident. The steps after that decision are still to go through.' }
  const open = views.filter((v) => !dismissed(v.call?.verdict))
  if (!open.length) return null
  const worst = Math.max(...open.map((v) => SEVERITY.indexOf(v.story.severity)))
  const top = open.filter((v) => SEVERITY.indexOf(v.story.severity) === worst)
  const hosts = new Map<string, { view: StoryView; at: number }[]>()
  for (const view of top) for (const [host, at] of reached(view)) hosts.set(host, [...(hosts.get(host) ?? []), { view, at }])
  const shared = [...hosts].filter(([, l]) => l.length > 1 && l.length < Math.max(3, top.length)).map(([host, l]) => ({ host, l: [...l].sort((a, b) => a.at - b.at) }))
  const first = shared.sort((a, b) => b.l.length - a.l.length || a.l[0].at - b.l[0].at)[0]
  if (first) {
    const [lead, ...later] = first.l
    return {
      view: lead.view,
      why: `It is the first to reach ${hostName(first.host)}. ${later.length === 1 ? `The story of ${later[0].view.story.title} reaches the same machine later.` : `${later.length} other stories reach the same machine later.`}`,
    }
  }
  return { view: top[0], why: `It ranks first: ${top[0].story.severity} severity, ${top[0].story.confidence} confidence.` }
}

const COMPARED = 8
/** the stories set side by side: the best ranked, and the open one whatever its rank */
export function compared(subject: Subject): StoryView[] {
  const active = subject.stories.filter((v) => !dismissed(v.call?.verdict))
  const list = active.slice(0, COMPARED)
  const open = subject.story
  return open && !list.some((v) => v.story.id === open.story.id) ? [...list.slice(0, COMPARED - 1), open] : list
}
/** The steps that say something of the attack: flagged, of the mail's chain, or from an attacker's address. */
export const telling = (v: StoryView): StoryStep[] => {
  const s = v.story.steps.filter((x) => x.findings.length || x.tie.kind === 'chain' || (x.ip && v.story.attackerAddresses.includes(x.ip)))
  return s.length ? s : v.story.steps
}
