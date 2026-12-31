import { useCallback, useRef, useState } from 'react'
import { resolveCitation } from '../data/questions/answers'
import { getSource } from '../data/source'
import { refRow } from '../data/stories'
import { getDb, type Case, type EventRow, type Finding, type MailRow } from '../db/schema'
import type { Citation } from './contract'

export type OpenRecord = { kind: 'event'; row: EventRow } | { kind: 'mail'; row: MailRow } | { kind: 'finding'; finding: Finding } | { kind: 'missing'; label: string; why: string }

const GONE = 'It is no longer in the case: its evidence was removed, or was added again and reads differently.'

async function find(kase: Case, what: Citation | string): Promise<OpenRecord> {
  const label = typeof what === 'string' ? what : what.label
  let source: Citation['source']
  let id: number | null
  if (typeof what === 'string') {
    const row = refRow(what)
    if (!row) return { kind: 'missing', label, why: 'This does not name a record of the case.' }
    source = row.source
    id = row.id
  } else {
    const db = getDb()
    const [evidence, findings] = await Promise.all([
      db.evidence.where('caseId').equals(kase.id!).toArray(),
      what.source === 'findings' ? db.findings.where('caseId').equals(kase.id!).toArray() : Promise.resolve([] as Finding[]),
    ])
    source = what.source
    id = (await resolveCitation(what, getSource(kase), evidence, findings)).id
    if (source === 'findings') {
      const finding = findings.find((f) => f.id === id)
      return finding ? { kind: 'finding', finding } : { kind: 'missing', label, why: 'No finding of the case is this one now: the rules were run again since, or its evidence was removed.' }
    }
  }
  if (id == null) return { kind: 'missing', label, why: GONE }
  if (source === 'mails') {
    const mail = await getSource(kase).getMail(id)
    return mail ? { kind: 'mail', row: mail.row } : { kind: 'missing', label, why: GONE }
  }
  const row = await getSource(kase).getEvent(id)
  return row ? { kind: 'event', row } : { kind: 'missing', label, why: GONE }
}

/** The record shown beside the panel. The last one asked for is shown, whatever order the answers come in. */
export function useRecord(kase: Case | null) {
  const [record, setRecord] = useState<OpenRecord | null>(null)
  const asked = useRef(0)
  const open = useCallback(
    (what: Citation | string) => {
      if (!kase) return
      const mine = ++asked.current
      find(kase, what)
        .catch((e: Error): OpenRecord => ({ kind: 'missing', label: typeof what === 'string' ? what : what.label, why: `It could not be read: ${e.message}` }))
        .then((r) => mine === asked.current && setRecord(r))
    },
    [kase],
  )
  const close = useCallback(() => {
    asked.current++
    setRecord(null)
  }, [])
  return { record, open, close }
}
