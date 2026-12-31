import type { NextStep, PanelStatus, Subject } from '../../contract'
import { loadPanelState } from '../../panelState'
import type { Investigation } from './model'

/** Where the explanations of this story stand, from what is stored. */
export async function status(subject: Subject): Promise<PanelStatus> {
  const saved = await loadPanelState<Investigation>('investigator', subject)
  if (!saved) return { state: 'none', line: 'Not tested yet', next: [{ text: 'Test the rival explanations of the records', rank: 3 }] }
  const { matters, questions, stats } = saved.value
  if (saved.stale.length) return { state: 'stale', line: 'The case changed since', next: [{ text: 'Test the explanations again', why: saved.stale[0], rank: 2 }] }
  if (!matters.length) return { state: 'done', line: 'Nothing here to explain' }
  const line = [stats.answered && `${stats.answered} answered`, stats.unsettled && `${stats.unsettled} not settled`].filter(Boolean).join(', ')
  const ask = questions.filter((q) => q.reason === 'ask')
  const next: NextStep[] = ask.slice(0, 2).map((q) => ({ text: `Answer: ${q.ask}`, why: q.ifFound, rank: 2 as const }))
  return { state: ask.length ? 'review' : 'done', line, next }
}
