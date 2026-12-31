import type { Staleness } from '../data/findingsState'
import type { StoryView } from '../data/storyDecisions'
import type { View } from '../state/store'
import { fmtNum } from '../util/format'
import { PANEL_IDS, type NextStep, type PanelId, type PanelStatus } from './contract'

/** One line of the overview's list: what to do, and where it is done. */
export interface Step extends NextStep {
  /** what doing it opens or starts */
  at: { panel: PanelId } | { view: View } | { run: 'rules' | 'stories' }
}

export interface CaseFacts {
  /** evidence files read */
  evidence: number
  staleness: Staleness | null
  /** whether the case has a build of its stories, and how many it holds */
  built: boolean
  stories: number
  /** why that build no longer reads the case as it is */
  storiesStale: string[]
  story: StoryView | null
  /** the rules are running or the stories are being built: neither is asked for again */
  working: boolean
}

/** What the case itself asks for before, or beside, the panels: evidence, a rule run, the stories, the verdict on this one. */
export function caseSteps(f: CaseFacts): Step[] {
  if (!f.evidence) return [{ rank: 1, text: 'Add evidence', why: 'The case holds no file yet.', at: { view: 'evidence' } }]
  if (f.working) return []
  const out: Step[] = []
  const s = f.staleness
  if (s && s.lastRun == null) return [{ rank: 1, text: 'Run the rules', why: 'The stories start from their findings.', at: { run: 'rules' } }]
  if (s && s.evidenceAfter > 0) out.push({ rank: 1, text: 'Run the rules again', why: `${fmtNum(s.evidenceAfter)} evidence file(s) came in after the last run.`, at: { run: 'rules' } })
  if (!f.built) out.push({ rank: 1, text: 'Build the stories', why: 'Every part of the investigation works on one of them.', at: { run: 'stories' } })
  // a rule run comes first: the stories built before it would be out of date again
  else if (f.storiesStale.length && !out.length) out.push({ rank: 1, text: 'Build the stories again', why: `Since the last build: ${f.storiesStale.join('; ')}.`, at: { run: 'stories' } })
  const verdict = f.story?.call?.verdict ?? 'open'
  if (f.story && (verdict === 'open' || verdict === 'reviewed'))
    out.push({ rank: 2, text: 'Decide whether this story is an incident', why: 'A detection rule and the report rest on a confirmed story.', at: { view: 'stories' } })
  return out
}

/** Everything to do, the most pressing first; within a rank, the case's own then the panels' in their order. */
export function nextSteps(facts: CaseFacts, status: Partial<Record<PanelId, PanelStatus | null>>): Step[] {
  const panels = PANEL_IDS.flatMap((id) => (status[id]?.next ?? []).map((n): Step => ({ ...n, at: { panel: id } })))
  return [...caseSteps(facts), ...panels].sort((a, b) => a.rank - b.rank)
}
