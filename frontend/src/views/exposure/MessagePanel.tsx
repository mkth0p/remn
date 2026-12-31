import { useMemo, useState } from 'react'
import { Drawer } from '../../components/Detail'
import { Badge } from '../../components/ui'
import { VirtualTable, type Column } from '../../components/VirtualTable'
import { ESTABLISHED, WAYS, type ExposedMessage, type Exposure } from '../../data/exposure/exposure'
import type { PersonalDataCount } from '../../data/exposure/personalData'
import type { ExposureWords } from '../../data/exposure/words'
import { useStore } from '../../state/store'
import { fmtNum, fmtTs, timeColumnWidth } from '../../util/format'
import type { MessageFilter } from './messageFilter'

/** Every exposed message with how it was reached; one opens to its records. */
export function MessagePanel({
  exposure,
  personal,
  words: w,
  filter,
  onFilter,
}: {
  exposure: Exposure
  personal: PersonalDataCount | null
  words: ExposureWords
  filter: MessageFilter
  onFilter: (f: MessageFilter) => void
}) {
  const [selected, setSelected] = useState<ExposedMessage | null>(null)
  const setFocus = useStore((s) => s.setFocus)
  const setView = useStore((s) => s.setView)
  const holding = personal?.categories.filter((c) => c.messages.length) ?? []
  const inCategory = useMemo(() => new Set(personal?.categories.find((c) => c.id === filter.category)?.messages ?? []), [personal, filter.category])
  // a message in two mailboxes is scanned once, under the first: its other rows are matched by message id
  const idsInCategory = useMemo(() => new Set(exposure.messages.filter((m) => inCategory.has(m.key) && m.messageId).map((m) => m.messageId!.trim().toLowerCase())), [exposure, inCategory])
  const rows = exposure.messages.filter(
    (m) =>
      (!filter.mailbox || m.mailbox === filter.mailbox) &&
      (!filter.way || m.ways.includes(filter.way)) &&
      (!filter.degree || m.established === (filter.degree === 'established')) &&
      (!filter.category || inCategory.has(m.key) || (!!m.messageId && idsInCategory.has(m.messageId.trim().toLowerCase()))),
  )
  const open = (source: 'events' | 'mails', id: number) => {
    setFocus({ source, id })
    setView(source)
  }
  const columns: Column<ExposedMessage>[] = [
    { key: 'established', label: 'degree', width: 100, render: (m) => <Badge sev={m.established ? 'high' : 'medium'}>{m.established ? w.established : w.possible}</Badge> },
    { key: 'ways', label: 'how', width: 190, render: (m) => m.ways.map((x) => w.way[x]).join(', '), title: (m) => m.ways.map((x) => w.wayNote[x]).join('\n') },
    { key: 'last', label: 'last record', width: timeColumnWidth(150), render: (m) => fmtTs(m.last) },
    { key: 'mailbox', label: 'mailbox', width: '1fr' },
    { key: 'subject', label: 'subject', width: '2fr', render: (m) => m.subject ?? <span className="dim">not in the case</span> },
    { key: 'from', label: 'from', width: '1fr', render: (m) => m.from },
    { key: 'folder', label: 'folder', width: 140, render: (m) => m.folder },
    { key: 'evidenceCount', label: 'records', width: 70, render: (m) => fmtNum(m.evidenceCount) },
  ]
  const select = <K extends keyof MessageFilter>(k: K, label: string, options: [string, string][]) => (
    <select className="select" aria-label={label} value={filter[k]} onChange={(e) => onFilter({ ...filter, [k]: e.target.value })}>
      <option value="">{label}: all</option>
      {options.map(([v, text]) => (
        <option key={v} value={v}>
          {text}
        </option>
      ))}
    </select>
  )
  return (
    <div className="col" style={{ flex: 1, minHeight: 0, gap: 0 }}>
      <div className="row wrap" style={{ padding: '8px 16px' }}>
        {select(
          'mailbox',
          'mailbox',
          exposure.mailboxes.map((m) => [m.mailbox, m.mailbox]),
        )}
        {select('degree', 'degree', [
          ['established', w.established],
          ['possible', w.possible],
        ])}
        {select(
          'way',
          'how',
          WAYS.map((x) => [x, w.way[x]]),
        )}
        {holding.length > 0 &&
          select(
            'category',
            'personal data',
            holding.map((c) => [c.id, w.category[c.id]]),
          )}
        <span className="spacer" />
        <span className="small dim">{fmtNum(rows.length)} message(s)</span>
      </div>
      <div className="relative" style={{ flex: 1, minHeight: 0, display: 'flex', flexDirection: 'column' }}>
        <VirtualTable
          label="Exposed messages"
          rows={rows}
          columns={columns}
          rowKey={(m) => m.key}
          onRowClick={setSelected}
          selectedKey={selected?.key}
          empty="no message matches; the Mailboxes tab says what the records cannot tell"
        />
        {selected && (
          <Drawer title={selected.subject ?? selected.messageId ?? 'message'} onClose={() => setSelected(null)}>
            <div className="col" style={{ gap: 10 }}>
              <div className="small mono dim" style={{ overflowWrap: 'anywhere' }}>
                {selected.messageId ?? 'no message identifier'}
              </div>
              {selected.mail ? (
                <div>
                  <button className="btn sm" onClick={() => open('mails', selected.mail!.id)}>
                    open the message
                  </button>
                </div>
              ) : (
                <div className="small dim">The case does not hold this message; only its records name it.</div>
              )}
              {selected.ways.map((x) => (
                <div key={x} className="small">
                  <Badge sev={ESTABLISHED.has(x) ? 'high' : 'medium'}>{w.way[x]}</Badge> {w.wayNote[x]}
                </div>
              ))}
              {selected.attachments.length > 0 && <div className="small">Attached files: {selected.attachments.join(', ')}</div>}
              <table className="table compact">
                <thead>
                  <tr>
                    <th>time</th>
                    <th>record</th>
                    <th>address</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {selected.evidence.map((e) => (
                    <tr key={`${e.rowId}-${e.way}`}>
                      <td className="nowrap">{fmtTs(e.ts)}</td>
                      <td>{e.operation}</td>
                      <td title={e.session ? `session ${e.session}` : undefined}>{e.ip}</td>
                      <td>
                        <button className="btn xs" onClick={() => open('events', e.rowId)}>
                          open
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {selected.evidenceCount > selected.evidence.length && (
                <div className="small dim">
                  The first {fmtNum(selected.evidence.length)} of {fmtNum(selected.evidenceCount)} records.
                </div>
              )}
            </div>
          </Drawer>
        )}
      </div>
    </div>
  )
}
