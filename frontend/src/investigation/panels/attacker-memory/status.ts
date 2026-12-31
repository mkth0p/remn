import { loadLast, memoryStamp } from '../../../data/attackerMemory/compare'
import { loadMemory, loadRecord } from '../../../data/attackerMemory/store'
import type { PanelStatus, Subject } from '../../contract'
import { loadPanelState } from '../../panelState'

/** What this panel keeps with the case: the id of its record. A random id: it says nothing in a case bundle. */
export interface Kept {
  record: string
}

export const subjectKey = (s: Pick<Subject, 'story'>) => s.story?.story.id ?? 'case'
const cases = (n: number) => `${n} earlier case${n === 1 ? '' : 's'}`

export async function status(subject: Subject): Promise<PanelStatus> {
  const caseId = subject.kase.id!
  const kept = await loadPanelState<Kept>('attacker-memory', subject)
  const mine = kept ? await loadRecord(kept.value.record) : null
  const memory = await loadMemory()
  const others = memory.filter((r) => r.caseId !== caseId && r.id !== mine?.id)
  const last = await loadLast(caseId, subjectKey(subject))
  const confirmed = subject.story?.call?.verdict === 'confirmed'
  const remember =
    !mine && confirmed ? [{ text: 'Remember this attacker for later cases', why: 'The story is confirmed, and a later case can only be compared with what was kept.', rank: 3 as const }] : []
  if (!others.length) return { state: mine ? 'done' : 'none', line: mine ? 'remembered; no earlier case to compare with' : 'no earlier case remembered', next: remember }
  const compare = { text: `Compare with ${cases(others.length)}`, why: 'The same infrastructure or methods would add what the earlier case established.', rank: 3 as const }
  if (!last) return { state: 'none', line: `not compared with ${cases(others.length)}`, next: [compare, ...remember] }
  if (last.memory !== memoryStamp(memory, caseId)) return { state: 'stale', line: 'the memory changed since the comparison', next: [compare, ...remember] }
  if (last.undecided)
    return {
      state: 'review',
      line: `${last.undecided} earlier case${last.undecided === 1 ? '' : 's'} to check${last.strong ? `, ${last.strong} strong` : ''}`,
      next: [
        {
          text: `Say whether ${last.undecided === 1 ? 'the earlier case is' : `the ${last.undecided} earlier cases are`} the same attacker`,
          why: 'They share infrastructure or methods with this one.',
          rank: 2,
        },
        ...remember,
      ],
    }
  return { state: 'done', line: last.strong + last.possible ? `${last.strong + last.possible} earlier case(s) linked` : `no link with ${cases(last.compared)}`, next: remember }
}
