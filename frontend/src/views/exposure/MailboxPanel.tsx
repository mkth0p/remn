import { Badge, Empty } from '../../components/ui'
import type { AttackerInput } from '../../data/exposure/attacker'
import { isOpen, WAYS, type Answer } from '../../data/exposure/exposure'
import type { LoadedExposure } from '../../data/exposure/load'
import type { ExposureWords, Fmt } from '../../data/exposure/words'
import type { MessageFilter } from './messageFilter'

const ANSWER_SEV: Record<Answer, string> = { read: 'high', possible: 'medium', unknown: 'medium', 'none-recorded': 'info' }

/** The answer for each mailbox: how many messages by which way, the folders synchronised, and what the records cannot tell. */
export function MailboxPanel({
  exposure,
  words: w,
  fmt,
  input,
  onChange,
  onMessages,
}: {
  exposure: LoadedExposure
  words: ExposureWords
  fmt: Fmt
  input: AttackerInput
  onChange: (next: AttackerInput) => void
  onMessages: (f: Partial<MessageFilter>) => void
}) {
  const pick = (mailbox: string, evidenceId: number, on: boolean, now: number[]) => {
    const ids = on ? [...now, evidenceId] : now.filter((id) => id !== evidenceId)
    const others = (input.mailboxEvidence ?? []).filter((c) => c.mailbox !== mailbox)
    onChange({ ...input, mailboxEvidence: [...others, ...ids.map((id) => ({ mailbox, evidenceId: id }))] })
  }
  return (
    <div className="view-body col" style={{ gap: 12 }}>
      {exposure.limits.length > 0 && (
        <div className="panel">
          <div className="panel-h">Limits of the evidence as a whole</div>
          <ul className="panel-b small" style={{ margin: 0, paddingLeft: 30 }}>
            {exposure.limits.map((l, i) => (
              <li key={i}>{w.limit(l, fmt)}</li>
            ))}
          </ul>
        </div>
      )}
      {!exposure.mailboxes.length && <Empty title={w.report.noMailbox} />}
      {exposure.mailboxes.map((m) => (
        <section key={m.mailbox} className="panel" aria-label={m.mailbox}>
          <div className="panel-h">
            <span className="mono">{m.mailbox}</span>
            <Badge sev={ANSWER_SEV[m.answer]}>{w.answer[m.answer]}</Badge>
            <span className="spacer" />
            <span className="small dim">{m.activity.first != null ? `attacker active ${fmt.ts(m.activity.first)} to ${fmt.ts(m.activity.last)}` : ''}</span>
          </div>
          <div className="panel-b col" style={{ gap: 10 }}>
            <div className="row wrap" style={{ gap: 6 }}>
              <button className="btn sm" disabled={!m.established} onClick={() => onMessages({ mailbox: m.mailbox, degree: 'established' })}>
                {fmt.num(m.established)} established
              </button>
              <button className="btn sm" disabled={!m.possible} onClick={() => onMessages({ mailbox: m.mailbox, degree: 'possible' })}>
                {fmt.num(m.possible)} possible
              </button>
              {WAYS.filter((x) => m.counts[x]).map((x) => (
                <button key={x} className="btn ghost sm" title={w.wayNote[x]} onClick={() => onMessages({ mailbox: m.mailbox, way: x })}>
                  {w.way[x]}: {fmt.num(m.counts[x])}
                </button>
              ))}
            </div>
            {m.folders.length > 0 && (
              <div className="small dim">
                Synchronised folders: {m.folders.map((f) => `${f.name} (${f.messages == null ? 'not in the case' : `${fmt.num(f.messages)} message(s) held`}, last ${fmt.ts(f.last)})`).join('; ')}
              </div>
            )}
            {m.limits.length ? (
              <div>
                <div className="small dim">{w.report.unknownHead}</div>
                <ul className="small" style={{ margin: '4px 0 0', paddingLeft: 18 }}>
                  {m.limits.map((l, i) => (
                    <li key={i} className={isOpen(l) ? undefined : 'dim'}>
                      {w.limit(l, fmt)}
                    </li>
                  ))}
                </ul>
              </div>
            ) : (
              <div className="small dim">No gap was found in this mailbox's records for the time the attacker was active.</div>
            )}
            {exposure.mailFiles.length > 0 && (
              <details className="small dim">
                <summary>
                  read as this mailbox:{' '}
                  {exposure.mailFiles
                    .filter((f) => m.mailEvidence.includes(f.id))
                    .map((f) => f.name)
                    .join(', ') || 'no file of the case'}
                </summary>
                <div className="col" style={{ gap: 4, marginTop: 6 }}>
                  {exposure.mailFiles.map((f) => (
                    <label key={f.id} className="row" style={{ gap: 6 }}>
                      <input type="checkbox" checked={m.mailEvidence.includes(f.id)} onChange={(e) => pick(m.mailbox, f.id, e.target.checked, m.mailEvidence)} />
                      {f.name} ({fmt.num(f.count)})
                    </label>
                  ))}
                  <span>Synchronised folders and forwarding periods are counted in these files. With none ticked, the file whose messages mostly name the mailbox is taken.</span>
                </div>
              </details>
            )}
          </div>
        </section>
      ))}
    </div>
  )
}
