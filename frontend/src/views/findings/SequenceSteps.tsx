import { useEffect, useMemo, useState } from 'react'
import { pressable } from '../../components/pressable'
import { getSource } from '../../data/source'
import type { Finding } from '../../db/schema'
import { stepRefs } from '../../rules/sequence'
import { useStore } from '../../state/store'
import { fmtNum, fmtTs } from '../../util/format'

const ROWS_SHOWN = 3

/** The steps of a sequence finding in the order they were met, each with the records behind it. */
export function SequenceSteps({ finding, onOpenRow, onOpenRefs }: { finding: Finding; onOpenRow: (id: number) => void; onOpenRefs: (refs: number[]) => void }) {
  const steps = useMemo(() => stepRefs(finding), [finding])
  const kase = useStore((s) => s.currentCase)
  const [text, setText] = useState<Record<number, string>>({})
  useEffect(() => {
    let live = true
    setText({})
    if (!kase) return
    void (async () => {
      const ds = getSource(kase)
      const out: Record<number, string> = {}
      for (const id of steps.flatMap((s) => s.refs.slice(0, ROWS_SHOWN))) {
        const row = finding.source === 'mails' ? (await ds.getMail(id))?.row : await ds.getEvent(id)
        const r = (row ?? {}) as Record<string, unknown>
        out[id] = String(r.commandLine || r.summary || r.subject || '')
      }
      if (live) setText(out)
    })().catch(() => undefined)
    return () => {
      live = false
    }
  }, [finding, steps, kase])
  if (!steps.length) return null
  return (
    <div className="section" data-steps>
      <h3>Steps</h3>
      <ol style={{ margin: 0, paddingLeft: 20 }}>
        {steps.map((s) => (
          <li key={s.name} style={{ marginBottom: 8 }}>
            <div>
              {s.name} <span className="muted small nowrap">{fmtTs(s.ts)}</span>
            </div>
            {s.refs.slice(0, ROWS_SHOWN).map((id) => (
              <div key={id} className="small" style={{ overflowWrap: 'anywhere' }}>
                <span {...pressable} className="click mono" onClick={() => onOpenRow(id)} title="open the record">
                  #{id}
                </span>{' '}
                <span className="muted">{text[id]?.slice(0, 240)}</span>
              </div>
            ))}
            {s.refs.length > ROWS_SHOWN && (
              <button className="btn link small" onClick={() => onOpenRefs(s.refs)}>
                all {fmtNum(s.refs.length)} records of this step
              </button>
            )}
          </li>
        ))}
      </ol>
    </div>
  )
}
