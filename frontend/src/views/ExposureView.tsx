import { useCallback, useEffect, useRef, useState } from 'react'
import { Empty, Progress, Tabs } from '../components/ui'
import { hasAttacker, loadAttackerInput, saveAttackerInput, type AttackerInput } from '../data/exposure/attacker'
import { loadExposure, type LoadedExposure } from '../data/exposure/load'
import type { PersonalDataCount } from '../data/exposure/personalData'
import { article33Draft, clearExposureReport, exposureStale, loadExposureReport, messageRows, CSV_COLUMNS, saveExposureReport, setExposurePrinted, type ExposureReport } from '../data/exposure/report'
import { scanMessages, type ScanCache } from '../data/exposure/scan'
import { exposureWords } from '../data/exposure/words'
import { isAbort } from '../data/queryClient'
import { reportText } from '../data/reportText'
import { loadReportSettings } from '../data/review'
import { getSource } from '../data/source'
import { getDb, type Finding } from '../db/schema'
import { toast, useStore } from '../state/store'
import { downloadBlob, exportCsv } from '../util/export'
import { fmtNum, fmtTs } from '../util/format'
import { AttackerPanel } from './exposure/AttackerPanel'
import { MailboxPanel } from './exposure/MailboxPanel'
import { EVERY_MESSAGE, type MessageFilter } from './exposure/messageFilter'
import { MessagePanel } from './exposure/MessagePanel'
import { PersonalDataPanel } from './exposure/PersonalDataPanel'

type Tab = 'attacker' | 'mailboxes' | 'messages' | 'data'
interface Worked {
  attacker: AttackerInput
  exposure: LoadedExposure
  personal: PersonalDataCount | null
}

/**
 * Mailbox exposure (docs/exposure.md): the analyst says which addresses and sessions are the
 * attacker's, and the page answers what they reached in each mailbox, by which records, what the
 * records cannot tell, and how much personal data the messages hold, by category.
 */
export function ExposureView() {
  const kase = useStore((s) => s.currentCase)
  const [input, setInput] = useState<AttackerInput | null>(null)
  /** what the figures shown were worked out from; the input can have moved on */
  const [worked, setWorked] = useState<Worked | null>(null)
  const [kept, setKept] = useState<ExposureReport | null>(null)
  const [stale, setStale] = useState(false)
  const [findings, setFindings] = useState<Finding[]>([])
  const [tab, setTab] = useState<Tab>('attacker')
  const [filter, setFilter] = useState<MessageFilter>(EVERY_MESSAGE)
  const [progress, setProgress] = useState<{ text: string; share?: number } | null>(null)
  const [error, setError] = useState<string | null>(null)
  const running = useRef<AbortController | null>(null)
  const scans = useRef<ScanCache>(new Map())

  const run = useCallback(
    async (next: AttackerInput, show: boolean) => {
      if (!kase?.id) return
      running.current?.abort()
      const ctl = new AbortController()
      running.current = ctl
      setError(null)
      setProgress({ text: 'reading the mailbox audit records' })
      try {
        await saveAttackerInput(kase.id, next)
        const exposure = await loadExposure(kase, next, ctl.signal)
        ctl.signal.throwIfAborted()
        setWorked({ attacker: next, exposure, personal: null })
        if (!hasAttacker(next)) {
          await clearExposureReport(kase.id)
          setKept(null)
          return
        }
        if (show) setTab('mailboxes')
        const personal = await scanMessages(
          getSource(kase),
          exposure.messages,
          scans.current,
          (done, total) => running.current === ctl && setProgress({ text: `examining the exposed messages: ${fmtNum(done)} of ${fmtNum(total)}`, share: done / Math.max(total, 1) }),
          ctl.signal,
        )
        ctl.signal.throwIfAborted()
        setWorked({ attacker: next, exposure, personal })
        const before = await loadExposureReport(kase.id)
        setKept(await saveExposureReport(kase.id, next, exposure, personal, before?.printed ?? true))
        setStale(false)
      } catch (e) {
        if (!isAbort(e)) setError((e as Error).message)
      } finally {
        if (running.current === ctl) {
          running.current = null
          setProgress(null)
        }
      }
    },
    [kase],
  )

  useEffect(() => {
    if (!kase?.id) return
    const caseId = kase.id
    let dead = false
    void (async () => {
      const [saved, found] = await Promise.all([loadAttackerInput(caseId), getDb().findings.where('caseId').equals(caseId).toArray()])
      if (dead) return
      setInput(saved)
      setFindings(found)
      await run(saved, hasAttacker(saved))
    })()
    return () => {
      dead = true
      running.current?.abort()
    }
  }, [kase, run])

  // the attribution edited since the figures were worked out
  useEffect(() => {
    if (!kase?.id || !kept || !input) return
    let dead = false
    void exposureStale(kase.id, kept, input).then((s) => !dead && setStale(s))
    return () => {
      dead = true
    }
  }, [kase, kept, input])

  if (!kase?.id || !input) return null
  const caseId = kase.id
  const fileBase = kase.name.replace(/[^a-z0-9_-]+/gi, '_')
  const w = exposureWords('en')
  const { exposure, personal } = worked ?? { exposure: null, personal: null }
  const ready = !!exposure && !!worked && hasAttacker(worked.attacker)
  const exportDraft = async () => {
    if (!kept) return
    const { language } = await loadReportSettings(caseId)
    downloadBlob(`${fileBase}-article-33.md`, new Blob([article33Draft(kept, stale, exposureWords(language), reportText(language))], { type: 'text/markdown;charset=utf-8' }))
  }
  const showMessages = (f: Partial<MessageFilter>) => {
    setFilter({ ...EVERY_MESSAGE, ...f })
    setTab('messages')
  }
  return (
    <div className="view">
      <div className="view-header">
        <div className="desc">
          <h1>Mailbox exposure</h1>
          <span className="sub">
            {ready
              ? `${fmtNum(exposure.mailboxes.length)} mailbox(es) · ${fmtNum(exposure.messages.filter((m) => m.established).length)} message(s) established · ${fmtNum(exposure.messages.filter((m) => !m.established).length)} possible`
              : 'which messages an attacker read, sent or synchronised, and the personal data in them, once their addresses or sessions are set'}
          </span>
        </div>
        <span className="spacer" />
        {ready && (
          <>
            <label className="row small dim" style={{ gap: 6 }}>
              <input
                type="checkbox"
                checked={kept?.printed ?? false}
                disabled={!kept}
                onChange={async (e) => {
                  const printed = e.target.checked
                  await setExposurePrinted(caseId, printed)
                  setKept((k) => (k ? { ...k, printed } : k))
                }}
              />
              in the report
            </label>
            <button className="btn sm" disabled={!exposure.messages.length} onClick={() => exportCsv(`${fileBase}-exposed-messages.csv`, messageRows(exposure.messages), CSV_COLUMNS)}>
              messages (CSV)
            </button>
            <button
              className="btn sm"
              disabled={!kept || !personal || stale}
              onClick={() => void exportDraft().catch((e) => toast('err', (e as Error).message))}
              title="counts and categories for an article 33 notification, in the report's language, with what remains to complete"
            >
              article 33 draft
            </button>
          </>
        )}
      </div>
      {progress && (
        <div className="row" style={{ padding: '8px 16px', gap: 10 }} role="status">
          <span className="small dim">{progress.text}</span>
          <div style={{ flex: 1, maxWidth: 260 }}>
            <Progress value={progress.share} indeterminate={progress.share == null} />
          </div>
          <button className="btn xs" onClick={() => running.current?.abort()}>
            stop
          </button>
        </div>
      )}
      {error && (
        <div className="hint" role="alert" style={{ margin: '8px 16px' }}>
          The exposure could not be worked out: {error}
        </div>
      )}
      <div style={{ padding: '0 16px' }}>
        <Tabs<Tab>
          active={tab}
          onChange={setTab}
          tabs={[
            { id: 'attacker', label: `Attribution${stale ? ' (changed)' : ''}` },
            { id: 'mailboxes', label: 'Mailboxes' },
            { id: 'messages', label: 'Messages' },
            { id: 'data', label: 'Personal data' },
          ]}
        />
      </div>
      {tab === 'attacker' ? (
        <AttackerPanel caseId={caseId} input={input} onChange={setInput} exposure={exposure} findings={findings} busy={!!progress} changed={stale || !ready} onRun={() => void run(input, true)} />
      ) : !ready ? (
        <Empty
          title={progress ? 'Working out the exposure…' : 'Nothing worked out'}
          hint={progress ? undefined : 'Set at least one address, session or application as the attacker’s on the Attribution tab, then work out the exposure.'}
        />
      ) : tab === 'mailboxes' ? (
        <MailboxPanel exposure={exposure} words={w} fmt={{ ts: fmtTs, num: fmtNum }} input={input} onChange={(next) => (setInput(next), void run(next, false))} onMessages={showMessages} />
      ) : tab === 'messages' ? (
        <MessagePanel exposure={exposure} personal={personal} words={w} filter={filter} onFilter={setFilter} />
      ) : (
        <PersonalDataPanel personal={personal} words={w} onMessages={showMessages} />
      )}
    </div>
  )
}
