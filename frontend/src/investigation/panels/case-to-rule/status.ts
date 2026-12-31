import { confirmedStories, loadAttackRules } from '../../../data/attackRules'
import type { PanelStatus, Subject } from '../../contract'

const rules = (n: number) => `${n} rule${n === 1 ? '' : 's'}`

/** Where the rules of this attack stand, from what is stored. */
export async function status(subject: Subject): Promise<PanelStatus> {
  if (!confirmedStories(subject).length) return { state: 'blocked', line: subject.story ? 'the story is not confirmed' : 'no story is confirmed' }
  const saved = await loadAttackRules(subject)
  if (!saved)
    return {
      state: 'none',
      line: 'not searched yet',
      next: [{ text: 'Look for detection rules in this attack', why: 'What no rule flagged here would be missed in the next case too.', rank: 3 }],
    }
  const waiting = saved.value.proposals.filter((p) => !p.decision).length
  const on = saved.value.proposals.filter((p) => p.decision?.what === 'approved').length
  if (waiting)
    return {
      state: 'review',
      line: `${rules(waiting)} to decide on`,
      next: [{ text: `Decide on ${rules(waiting)} written from this attack`, why: 'None is on until you say so.', rank: 2 }],
    }
  if (saved.stale.length) return { state: 'stale', line: 'the case changed since' }
  return { state: 'done', line: on ? `${rules(on)} on` : saved.value.proposals.length ? 'all set aside' : 'no rule to add' }
}
