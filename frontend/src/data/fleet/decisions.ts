/** What the analyst decided on the Hosts page: the check last opened, and the traces read and set aside, each with its reason. */
import { getDb } from '../../db/schema'

export interface FleetDecisions {
  checkId: string | null
  /** check id > host key > trace id > the reason */
  dismissed: Record<string, Record<string, Record<string, string>>>
}

const KEY = (caseId: number) => `fleet-${caseId}`

export async function loadDecisions(caseId: number): Promise<FleetDecisions> {
  const v = (await getDb().kv.get(KEY(caseId)))?.value as Partial<FleetDecisions> | undefined
  return { checkId: typeof v?.checkId === 'string' ? v.checkId : null, dismissed: v?.dismissed && typeof v.dismissed === 'object' ? v.dismissed : {} }
}

async function change(caseId: number, fn: (d: FleetDecisions) => void): Promise<FleetDecisions> {
  const db = getDb()
  return db.transaction('rw', db.kv, async () => {
    const d = await loadDecisions(caseId)
    fn(d)
    await db.kv.put({ key: KEY(caseId), value: d })
    return d
  })
}

export const chooseCheck = (caseId: number, checkId: string) => change(caseId, (d) => void (d.checkId = checkId))

/** Set a trace aside with a reason, or take that back (null). */
export const setDismissed = (caseId: number, checkId: string, host: string, trace: string, reason: string | null) =>
  change(caseId, (d) => {
    const hosts = (d.dismissed[checkId] ??= {})
    const traces = (hosts[host] ??= {})
    if (reason == null) delete traces[trace]
    else traces[trace] = reason
  })
