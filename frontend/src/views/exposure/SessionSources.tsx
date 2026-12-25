import { useEffect, useState } from 'react'
import { Badge } from '../../components/ui'
import type { AttackerInput } from '../../data/exposure/attacker'
import { addSources, isAdded, sessionSources, type SessionSource } from '../../data/exposure/fromSessions'
import { loadSessions, sessionsStale } from '../../data/sessions'
import { useStore } from '../../state/store'
import { fmtNum, fmtTs } from '../../util/format'

const SHOWN = 50

/** The stolen sessions the Sessions page found, to take as the attacker's. The analyst adds them; none is added alone. */
export function SessionSources({ caseId, input, onChange }: { caseId: number; input: AttackerInput; onChange: (next: AttackerInput) => void }) {
  const setView = useStore((s) => s.setView)
  const [found, setFound] = useState<{ sources: SessionSource[]; stale: boolean } | null>(null)
  const [read, setRead] = useState(false)
  useEffect(() => {
    let dead = false
    void loadSessions(caseId).then(async (r) => {
      const next = r ? { sources: sessionSources(r.sessions, r.quiet), stale: await sessionsStale(caseId, r) } : null
      if (dead) return
      setFound(next)
      setRead(true)
    })
    return () => {
      dead = true
    }
  }, [caseId])
  if (!read) return null
  const sources = found?.sources ?? []
  const stolen = sources.filter((s) => s.session.verdict === 'attacker' && !isAdded(input, s))
  return (
    <div className="panel">
      <div className="panel-h">
        Stolen sessions found in the case ({fmtNum(sources.filter((s) => s.session.verdict === 'attacker').length)})
        <span className="spacer" />
        <button className="btn xs" onClick={() => setView('sessions')}>
          open Sessions
        </button>
        <button className="btn xs" disabled={!stolen.length} onClick={() => onChange(addSources(input, stolen))}>
          add the {fmtNum(stolen.length)} stolen as the attacker's
        </button>
      </div>
      {!sources.length ? (
        <div className="panel-b small dim">{found ? 'No session was judged stolen or to check.' : 'The sessions of this case were not read yet: the Sessions page reads them.'}</div>
      ) : (
        <>
          <div className="panel-b small dim">
            Adding one fills in the lists above, to correct before the exposure is worked out. A session the owner used too is added by its addresses only.
            {found?.stale && ' The evidence changed after these sessions were read: read them again on the Sessions page.'}
          </div>
          <div style={{ overflowX: 'auto' }}>
            <table className="table compact">
              <thead>
                <tr>
                  {['', 'verdict', 'account', 'how', 'since', 'until', 'addresses', 'session'].map((x, i) => (
                    <th key={x || i}>{x}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {sources.slice(0, SHOWN).map((s) => (
                  <tr key={s.session.id}>
                    <td>
                      {!s.sessions.length && !s.addresses.length ? (
                        <span className="small dim">nothing to add</span>
                      ) : isAdded(input, s) ? (
                        <span className="small dim">added</span>
                      ) : (
                        <button className="btn xs" aria-label={`add the session of ${s.session.user}`} onClick={() => onChange(addSources(input, [s]))}>
                          add
                        </button>
                      )}
                    </td>
                    <td>
                      <Badge sev={s.session.verdict === 'attacker' ? 'critical' : 'medium'}>{s.session.verdict === 'attacker' ? 'stolen' : 'to check'}</Badge>
                    </td>
                    <td>{s.session.user}</td>
                    <td>{s.session.howLabel}</td>
                    <td className="nowrap">{fmtTs(s.session.since)}</td>
                    <td className="nowrap">{fmtTs(s.session.until)}</td>
                    <td title={s.addresses.join('\n')}>
                      {s.addresses.slice(0, 3).join(', ')}
                      {s.addresses.length > 3 && ` and ${fmtNum(s.addresses.length - 3)} more`}
                      {s.shared.length > 0 && <div className="small dim">not added, an owner used it too: {s.shared.slice(0, 3).join(', ')}</div>}
                      {s.unlisted > 0 && <div className="small dim">{fmtNum(s.unlisted)} more not listed</div>}
                    </td>
                    <td title={s.session.sessionId ?? undefined}>{s.sessions.length ? s.sessions[0].slice(0, 13) : <span className="small dim">by address</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {sources.length > SHOWN && <div className="small dim panel-b">The first {fmtNum(SHOWN)} are listed; the button above adds every stolen one.</div>}
          </div>
        </>
      )}
    </div>
  )
}
