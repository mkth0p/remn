import { Empty } from '../../components/ui'
import type { PersonalDataCount } from '../../data/exposure/personalData'
import type { ExposureWords } from '../../data/exposure/words'
import { fmtNum } from '../../util/format'
import type { MessageFilter } from './messageFilter'

/** Counts by category over the exposed messages. No value is kept or shown: a category opens its messages. */
export function PersonalDataPanel({ personal, words: w, onMessages }: { personal: PersonalDataCount | null; words: ExposureWords; onMessages: (f: Partial<MessageFilter>) => void }) {
  if (!personal) return <Empty title="Not counted" hint="The messages are still being examined, or the examination was stopped." />
  const { read, notRead, correspondents, attachments } = personal
  const rows = personal.categories.filter((c) => c.established + c.possible > 0)
  return (
    <div className="view-body col" style={{ gap: 12 }}>
      <div className="panel">
        <div className="panel-h">{w.report.dataHead}</div>
        <div className="panel-b col small" style={{ gap: 6 }}>
          <div>{w.report.dataIntro(fmtNum(read.established + read.possible), fmtNum(notRead.established + notRead.possible))}</div>
          <div>{w.report.correspondents(fmtNum(correspondents.established), fmtNum(correspondents.all))}</div>
          {attachments.total > 0 && <div>{w.report.attachments(fmtNum(attachments.total), fmtNum(attachments.unread))}</div>}
        </div>
        {rows.length ? (
          <table className="table compact">
            <thead>
              <tr>
                {w.report.categoryHead.map((x) => (
                  <th key={x}>{x}</th>
                ))}
                <th />
              </tr>
            </thead>
            <tbody>
              {rows.map((c) => (
                <tr key={c.id}>
                  <td className="sans">
                    {w.category[c.id]}
                    {(c.special || c.kind === 'subject') && (
                      <div className="small dim">{[c.special ? w.report.special : '', c.kind === 'subject' ? w.report.subject : ''].filter(Boolean).join('; ')}</div>
                    )}
                  </td>
                  <td>{fmtNum(c.established)}</td>
                  <td>{fmtNum(c.possible)}</td>
                  <td>{c.values ? fmtNum(c.values.established) : ''}</td>
                  <td>{c.values ? fmtNum(c.values.all) : ''}</td>
                  <td>
                    <button className="btn xs" onClick={() => onMessages({ category: c.id })}>
                      messages
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <div className="panel-b small dim">{w.report.noData}</div>
        )}
      </div>
      <div className="panel">
        <div className="panel-h">{w.report.methodHead}</div>
        <ul className="panel-b small" style={{ margin: 0, paddingLeft: 30 }}>
          {w.report.method.map((m) => (
            <li key={m}>{m}</li>
          ))}
        </ul>
      </div>
    </div>
  )
}
