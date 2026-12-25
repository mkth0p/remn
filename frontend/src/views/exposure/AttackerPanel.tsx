import { useMemo, useState } from 'react'
import { Empty, ListInput } from '../../components/ui'
import { actorOf, hasAttacker, markSource, type Actor, type AttackerInput } from '../../data/exposure/attacker'
import type { AccessSource, Exposure } from '../../data/exposure/exposure'
import type { Finding } from '../../db/schema'
import { fmtNum, fmtTs } from '../../util/format'
import { SessionSources } from './SessionSources'

const SHOWN = 200
const LISTS: { key: 'addresses' | 'sessions' | 'apps' | 'ownerAddresses' | 'ownerSessions'; label: string; placeholder: string }[] = [
  { key: 'addresses', label: "attacker's addresses or networks", placeholder: '203.0.113.50\n203.0.113.0/24' },
  { key: 'sessions', label: "attacker's session ids", placeholder: 'one per line' },
  { key: 'apps', label: "attacker's application ids", placeholder: 'one per line' },
  { key: 'ownerAddresses', label: "owner's addresses or networks", placeholder: 'one per line' },
  { key: 'ownerSessions', label: "owner's session ids", placeholder: 'one per line' },
]
const toField = (ms: number | null | undefined) => (ms == null ? '' : new Date(ms).toISOString().slice(0, 16))
const fromField = (s: string) => (s ? Date.parse(`${s}Z`) : null)

/** Whose each source is under the input as it stands; what falls outside the time window reads as undecided. */
const ownerOf = (s: AccessSource, input: AttackerInput): Actor => actorOf({ ts: s.first, ip: s.ip, sessions: s.session ? [s.session] : [], app: s.app }, input)

/** Who reached the mailboxes, and whose each source is. Nothing here is decided for the analyst. */
export function AttackerPanel({
  caseId,
  input,
  onChange,
  exposure,
  findings,
  busy,
  changed,
  onRun,
}: {
  caseId: number
  input: AttackerInput
  onChange: (next: AttackerInput) => void
  exposure: Exposure | null
  findings: Finding[]
  busy: boolean
  changed: boolean
  onRun: () => void
}) {
  const [text, setText] = useState('')
  const [undecidedOnly, setUndecidedOnly] = useState(false)
  const named = useMemo(() => {
    const by = new Map<string, number>()
    for (const f of findings) if (f.status !== 'false_positive') for (const v of new Set(Object.values(f.entities ?? {}).flatMap((x) => String(x).split(/[\s,;]+/)))) by.set(v, (by.get(v) ?? 0) + 1)
    return by
  }, [findings])
  const q = text.trim().toLowerCase()
  const rows = (exposure?.sources ?? [])
    .map((s) => ({ s, actor: ownerOf(s, input) }))
    .filter(({ s, actor }) => (!undecidedOnly || actor === 'undecided') && (!q || [s.mailbox, s.ip, s.session, s.app, s.client].some((v) => v?.toLowerCase().includes(q))))
  const markAll = (actor: Actor) => onChange(rows.filter((r) => r.actor === 'undecided').reduce((i, r) => markSource(i, r.s, actor), input))
  const open = rows.filter((r) => r.actor === 'undecided').length
  return (
    <div className="view-body col" style={{ gap: 12 }}>
      <div className="panel">
        <div className="panel-h">
          Whose access it was
          <span className="spacer" />
          <button className="btn primary sm" disabled={busy || !changed || !hasAttacker(input)} onClick={onRun}>
            work out the exposure
          </button>
        </div>
        <div className="panel-b col" style={{ gap: 10 }}>
          <div className="small dim">
            An address decides before a session, and a session before an application: a stolen session keeps the owner's session id and shows by its address. What is set as neither is not counted, and
            is said to be open.
          </div>
          <div className="grid-3">
            {LISTS.map((l) => (
              <label key={l.key} className="col small dim" style={{ gap: 4 }}>
                {l.label}
                <ListInput mono value={input[l.key]} placeholder={l.placeholder} onChange={(v) => v.join('\n') !== input[l.key].join('\n') && onChange({ ...input, [l.key]: [...new Set(v)] })} />
              </label>
            ))}
            <div className="col small dim" style={{ gap: 4 }}>
              only accesses between (UTC), when set
              <input type="datetime-local" className="input mono" aria-label="from (UTC)" value={toField(input.from)} onChange={(e) => onChange({ ...input, from: fromField(e.target.value) })} />
              <input type="datetime-local" className="input mono" aria-label="to (UTC)" value={toField(input.to)} onChange={(e) => onChange({ ...input, to: fromField(e.target.value) })} />
            </div>
          </div>
        </div>
      </div>
      <SessionSources caseId={caseId} input={input} onChange={onChange} />
      <div className="panel">
        <div className="panel-h">
          Sources in the mailbox audit records ({fmtNum(rows.length)})
          <span className="spacer" />
          <label className="row small dim" style={{ gap: 6 }}>
            <input type="checkbox" checked={undecidedOnly} onChange={(e) => setUndecidedOnly(e.target.checked)} />
            undecided only
          </label>
          <input className="input" aria-label="filter the sources" placeholder="mailbox, address, session, client" value={text} onChange={(e) => setText(e.target.value)} />
          <button className="btn xs" disabled={!open} onClick={() => markAll('owner')} title="sets every undecided source listed, those past the first rows included">
            set the {fmtNum(open)} undecided as the owner's
          </button>
        </div>
        {!exposure?.sources.length ? (
          <Empty
            title={exposure ? 'No mailbox audit record' : 'reading…'}
            hint={exposure ? 'The case holds no MailItemsAccessed, Send or mailbox change record. Import a Unified Audit Log export; docs/exposure.md says which operations it needs.' : undefined}
          />
        ) : (
          <div style={{ overflowX: 'auto' }}>
            <table className="table compact">
              <thead>
                <tr>
                  {['whose', 'mailbox', 'address', 'session', 'client', 'reads', 'syncs', 'sent', 'changes', 'first', 'last', 'findings'].map((x) => (
                    <th key={x}>{x}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {rows.slice(0, SHOWN).map(({ s, actor }) => (
                  <tr key={s.key}>
                    <td>
                      <select className="select" aria-label={`whose is ${s.ip ?? s.session ?? s.app}`} value={actor} onChange={(e) => onChange(markSource(input, s, e.target.value as Actor))}>
                        <option value="undecided">undecided</option>
                        <option value="attacker">attacker</option>
                        {(s.ip || s.session) && <option value="owner">owner</option>}
                      </select>
                    </td>
                    <td>{s.mailbox}</td>
                    <td>{s.ip}</td>
                    <td title={s.session ?? undefined}>{s.session?.slice(0, 13)}</td>
                    <td title={s.app ?? undefined}>{s.client || s.app}</td>
                    <td>{fmtNum(s.reads)}</td>
                    <td>{fmtNum(s.syncs)}</td>
                    <td>{fmtNum(s.sent)}</td>
                    <td>{fmtNum(s.handled)}</td>
                    <td className="nowrap">{fmtTs(s.first)}</td>
                    <td className="nowrap">{fmtTs(s.last)}</td>
                    <td title="findings that name this address">{s.ip && named.get(s.ip) ? fmtNum(named.get(s.ip)) : ''}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {rows.length > SHOWN && <div className="small dim panel-b">The first {fmtNum(SHOWN)} are listed: filter to reach the others.</div>}
          </div>
        )}
      </div>
    </div>
  )
}
