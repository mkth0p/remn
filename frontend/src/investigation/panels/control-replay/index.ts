import { definePanel, type PanelStatus } from '../../contract'

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`

/** Which steps of the story a control would have stopped (docs/controls.md). */
export default definePanel({
  id: 'control-replay',
  load: () => import('./Panel'),
  status: async (subject): Promise<PanelStatus> => {
    if (!subject.story) return { state: 'none', line: 'needs a story' }
    const [{ loadPanelState }, { bill, replay, tally }] = await Promise.all([import('../../panelState'), import('../../../data/controls/replay')])
    const saved = await loadPanelState<import('../../../data/controls/replay').KeptReplay>('control-replay', subject)
    const plan = saved?.value.plan
    if (!saved || !plan?.on.length)
      return { state: 'none', line: 'no control tried', next: [{ rank: 3, text: 'Try the controls that would have stopped this attack', why: 'They make the list of fixes for the client.' }] }
    const t = tally(saved.value.reading, replay(saved.value.reading, plan))
    const line = `${plural(plan.on.length, 'control')}: ${t.stopped + t.unreached} of ${plural(t.attack, 'step')} ended`
    if (saved.stale.length) return { state: 'stale', line, next: [{ rank: 3, text: 'Replay the controls on the case as it is now', why: saved.stale[0] }] }
    const unpriced = bill(plan).unpriced.length
    return {
      state: 'done',
      line,
      ...(plan.printed && unpriced ? { next: [{ rank: 3 as const, text: `Price ${plural(unpriced, 'control')} of the list of fixes`, why: 'The report prints them as not priced.' }] } : {}),
    }
  },
})
