import { loadPanelState, savePanelState, type Saved } from '../../panelState'
import type { PanelStatus, Subject } from '../../contract'
import { getDb } from '../../../db/schema'
import { fmtNum } from '../../../util/format'

/** The last signed file made of the case: what it was, never the key. */
export interface Made {
  name: string
  /** SHA-256 of the whole file */
  sha256: string
  fingerprint: string
  signer: string
  status: 'draft' | 'final'
  claims: number
  records: number
}

// a report covers the case, whichever story is under investigation
const whole = (s: Subject): Subject => ({ ...s, story: null })
export const loadMade = (s: Subject): Promise<Saved<Made> | null> => loadPanelState<Made>('verifiable-report', whole(s))
export const saveMade = (s: Subject, made: Made): Promise<void> => savePanelState('verifiable-report', whole(s), made)

export async function panelStatus(subject: Subject): Promise<PanelStatus> {
  if (!(await getDb().findings.where('caseId').equals(subject.kase.id!).count())) return { state: 'blocked', line: 'no finding to report yet' }
  const made = await loadMade(subject)
  if (!made) return { state: 'none', line: 'no signed file made' }
  if (made.stale.length)
    return {
      state: 'stale',
      line: 'the case changed since the signed file',
      next: [{ text: 'Sign the report again', why: 'The case changed after the last signed file was made.', rank: 3 }],
    }
  return { state: 'done', line: `${made.value.status === 'draft' ? 'draft signed' : 'signed'}, ${fmtNum(made.value.claims)} claims` }
}
