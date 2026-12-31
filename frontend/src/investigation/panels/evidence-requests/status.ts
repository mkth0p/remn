import { loadAnswers, loadRequests } from '../../../data/requests/requests'
import { hostKey } from '../../../data/coverage/analyse'
import { fmtNum } from '../../../util/format'
import type { PanelStatus, Subject } from '../../contract'

/** Where the requests of the case stand, from what is stored: the coverage of the evidence is read when the part opens. */
export async function status({ kase }: Subject): Promise<PanelStatus> {
  const [requests, answers] = await Promise.all([loadRequests(kase), loadAnswers(kase.id!)])
  if (!requests.length) return { state: 'none', line: 'nothing asked for yet', next: [{ text: 'See what the case cannot answer, and write the script that collects it', rank: 3 }] }
  let asked = 0
  let back = 0
  for (const r of requests) {
    const hosts = new Set(r.items.map((i) => (i.host == null ? null : hostKey(i.host))))
    const said = new Set(answers.filter((a) => a.id === r.id).map((a) => a.host))
    asked += hosts.size
    back += [...hosts].filter((h) => said.has(h)).length
  }
  const line = `${fmtNum(back)} of ${fmtNum(asked)} package${asked === 1 ? '' : 's'} back`
  if (back >= asked) return { state: 'done', line }
  return {
    state: 'review',
    line,
    next: [
      {
        text: `Run the collection script${requests.length > 1 ? 's' : ''} and import what comes back`,
        why: `${fmtNum(asked - back)} package${asked - back === 1 ? ' is' : 's are'} still to come.`,
        rank: 2,
      },
    ],
  }
}
