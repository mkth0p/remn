import { EventDetail, MailDetail, Drawer } from '../components/Detail'
import { Badge, Sev } from '../components/ui'
import { useStore } from '../state/store'
import { fmtNum, fmtTs } from '../util/format'
import type { OpenRecord } from './useRecord'

const ROWS = 12

/** A cited record beside the panel that cites it, or what is known when it cannot be shown. */
export function RecordPane({ record, onClose, onRow }: { record: OpenRecord; onClose: () => void; onRow: (ref: string) => void }) {
  if (record.kind === 'event') return <EventDetail key={record.row.id} row={record.row} onClose={onClose} />
  if (record.kind === 'mail') return <MailDetail key={record.row.id} row={record.row} onClose={onClose} />
  if (record.kind === 'missing')
    return (
      <Drawer title={record.label} onClose={onClose}>
        <div role="status">{record.why}</div>
      </Drawer>
    )
  const f = record.finding
  const openFinding = () => {
    useStore.getState().setFocusFinding(f.id!)
    useStore.getState().setView('findings')
  }
  return (
    <Drawer title={f.title} onClose={onClose}>
      <div className="row wrap" style={{ gap: 8 }}>
        <Sev sev={f.severityOverride ?? f.severity} />
        <Badge>{f.status.replace('_', ' ')}</Badge>
        <span className="mono small dim">{f.ruleId}</span>
      </div>
      {f.description && <div>{f.description}</div>}
      <div className="kv">
        <div className="k">time</div>
        <div className="v">
          {fmtTs(f.ts)}
          {f.tsEnd && f.tsEnd !== f.ts ? ` to ${fmtTs(f.tsEnd)}` : ''}
        </div>
        {Object.entries(f.entities).map(([k, v]) => (
          <div key={k} style={{ display: 'contents' }}>
            <div className="k">{k}</div>
            <div className="v">{v}</div>
          </div>
        ))}
      </div>
      <div className="section">
        <h3>records it rests on ({fmtNum(f.count)})</h3>
        <div className="row wrap" style={{ gap: 6 }}>
          {f.refs.slice(0, ROWS).map((id) => {
            const ref = `${f.source === 'mails' ? 'mail' : 'event'}:${id}`
            return (
              <button key={id} className="btn xs mono" onClick={() => onRow(ref)}>
                {f.source === 'mails' ? 'mail' : 'event'} {id}
              </button>
            )
          })}
        </div>
      </div>
      <div className="row">
        <button className="btn sm" onClick={openFinding}>
          Open in Findings
        </button>
      </div>
    </Drawer>
  )
}
