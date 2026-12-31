import { createElement, lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState, type ComponentType, type LazyExoticComponent } from 'react'
import '../investigation/investigation.css'
import { ErrorBoundary } from '../components/ErrorBoundary'
import { findingsStaleness, type Staleness } from '../data/findingsState'
import { getDb } from '../db/schema'
import type { Handoff, Paint, PanelId, PanelProps, PanelState } from '../investigation/contract'
import { nextSteps } from '../investigation/next'
import { Overview } from '../investigation/Overview'
import { RecordPane } from '../investigation/RecordPane'
import { PANELS, PANEL_TEXT } from '../investigation/registry'
import { Stage } from '../investigation/Stage'
import { stageSteps } from '../investigation/stagePath'
import { usePanelStatus } from '../investigation/usePanelStatus'
import { useRecord } from '../investigation/useRecord'
import { useSubject } from '../investigation/useSubject'
import { useImportsFinished, useStore } from '../state/store'
import { useRouteItem } from '../state/route'
import { fmtNum } from '../util/format'

// one lazy component per panel, made once: made while rendering, each would lose its state
const COMPONENTS = new Map<PanelId, LazyExoticComponent<ComponentType<PanelProps>>>(PANELS.map((p) => [p.id, lazy(p.load)]))
const has = (id: PanelId) => COMPONENTS.has(id)
const STATE_TEXT: Record<PanelState, string> = { none: 'not started', blocked: 'cannot start yet', busy: 'running', review: 'waiting for you', stale: 'out of date', done: 'done' }
const NO_STEPS: never[] = []

/**
 * The Investigation area (docs/investigation.md): one story of the case, the panels that each work on
 * it, the path of that story's attack above them, and the record a panel cites beside them. Its overview says what to do next, from the case and
 * from what every panel reports.
 */
export function InvestigationView() {
  const kase = useStore((s) => s.currentCase)
  const rulesVersion = useStore((s) => s.rulesVersion)
  const running = useStore((s) => !!s.rulesRun)
  const imported = useImportsFinished()
  const { subject, choose, ready, busy, error, stale, notice, setNotice, caseGaps, res, build } = useSubject(kase)
  const [panel, setPanel] = useState<PanelId | null>(() => {
    const asked = useStore.getState().focusPanel
    return asked && has(asked) ? asked : null
  })
  const [handoff, setHandoff] = useState<Handoff | null>(null)
  const [paint, setPaint] = useState<Paint | null>(null)
  const { record, open, close } = useRecord(kase)
  const { status, again } = usePanelStatus(ready ? subject : null, rulesVersion + imported)
  const [facts, setFacts] = useState<{ evidence: number; staleness: Staleness } | null>(null)
  useEffect(() => useStore.getState().setFocusPanel(null), [])
  useRouteItem('panel', panel)

  const caseId = kase?.id
  useEffect(() => {
    if (!caseId) return
    let alive = true
    Promise.all([
      getDb()
        .evidence.where('caseId')
        .equals(caseId)
        .filter((e) => e.status === 'done')
        .count(),
      findingsStaleness(caseId),
    ])
      .then(([evidence, staleness]) => alive && setFacts({ evidence, staleness }))
      .catch((e: Error) => useStore.getState().log('err', `the state of the case was not read: ${e.message}`))
    return () => {
      alive = false
    }
  }, [caseId, rulesVersion, imported, running])

  const goTo = useCallback((id: PanelId | null, h?: Handoff) => {
    setPanel(id)
    setHandoff(h ?? null)
    setPaint(null)
  }, [])
  const pick = (id: string) => {
    choose(id || null)
    setHandoff(null)
    setPaint(null)
    close()
  }
  const steps = useMemo(
    () => (facts ? nextSteps({ ...facts, built: !!res, stories: res?.stories.length ?? 0, storiesStale: stale, story: subject?.story ?? null, working: running || busy }, status) : []),
    [facts, res, stale, subject, running, busy, status],
  )
  const told = subject?.story?.story
  const path = useMemo(() => (told ? stageSteps(told) : NO_STEPS), [told])
  const onPath = useMemo(() => new Set(path.map((s) => s.id)), [path])
  // in a narrow window the parts scroll sideways: the open one stays in sight
  const parts = useRef<HTMLElement>(null)
  useEffect(() => {
    // some browsers return a promise here, which an effect must not
    void parts.current?.querySelector('[aria-current]')?.scrollIntoView?.({ block: 'nearest', inline: 'nearest' })
  }, [panel])
  if (!kase || !subject) return null

  const id = told?.id ?? null
  const component = panel && COMPONENTS.get(panel)
  return (
    <div className="view inv-area">
      <Stage
        subject={subject}
        steps={path}
        paint={paint}
        compact={!!panel}
        ready={ready}
        working={running ? 'running the rules' : busy ? 'building the stories' : null}
        current={record && (record.kind === 'event' || record.kind === 'mail') ? `${record.kind}:${record.row.id}` : null}
        onChoose={pick}
        openRecord={open}
      >
        <nav ref={parts} className="inv-list" aria-label="Parts of the investigation">
          <button className={`inv-item${panel ? '' : ' active'}`} aria-current={panel ? undefined : 'page'} onClick={() => goTo(null)}>
            <span className="t">Overview</span>
            <span className="l">{steps.length ? `${fmtNum(steps.length)} to do` : 'nothing waiting'}</span>
          </button>
          {PANELS.map((p) => {
            const s = status[p.id]
            const line = s ? s.line : s === null ? 'status not read' : '…'
            return (
              <button
                key={p.id}
                className={`inv-item${panel === p.id ? ' active' : ''}`}
                aria-current={panel === p.id ? 'page' : undefined}
                onClick={() => goTo(p.id)}
                title={`${PANEL_TEXT[p.id].about}: ${line}`}
              >
                <span className="t">
                  <span className={`inv-dot ${s?.state ?? 'none'}`} role="img" aria-label={s ? STATE_TEXT[s.state] : 'status not read'} />
                  {PANEL_TEXT[p.id].title}
                </span>
                <span className="l">{line}</span>
              </button>
            )
          })}
        </nav>
      </Stage>
      {error && (
        <div role="alert" className="inv-banner bad">
          The stories were not built: {error}
        </div>
      )}
      {notice && (
        <div role="status" className="inv-banner">
          {notice}
          <button className="btn xs ghost" onClick={() => setNotice('')}>
            dismiss
          </button>
        </div>
      )}
      {panel && stale.length > 0 && !busy && (
        <div role="status" className="inv-banner">
          The stories are out of date: {stale.join('; ')}.
          <button className="btn xs" onClick={() => build(null)}>
            build again
          </button>
        </div>
      )}
      <div className="inv-frame">
        <div className={`inv${record ? ' with-record' : ''}`}>
          <div className="inv-main">
            <div className="inv-panel" key={panel ?? 'overview'}>
              {component ? (
                <>
                  <div className="inv-panel-h">
                    <h2>{PANEL_TEXT[panel].title}</h2>
                    <span className="muted">{PANEL_TEXT[panel].about}</span>
                  </div>
                  {ready && (
                    <ErrorBoundary key={`${panel} ${id}`} what={`The ${PANEL_TEXT[panel].title} panel`}>
                      <Suspense fallback={<div className="empty">loading…</div>}>
                        {createElement(component, { ...subject, handoff, openRecord: open, goTo, has, changed: again, paint: setPaint, stage: onPath })}
                      </Suspense>
                    </ErrorBoundary>
                  )}
                </>
              ) : (
                <Overview
                  subject={subject}
                  steps={steps}
                  reading={!ready || !facts || PANELS.some((p) => status[p.id] === undefined)}
                  gaps={caseGaps}
                  has={has}
                  goTo={goTo}
                  openRecord={open}
                  onBuild={() => build(null)}
                />
              )}
            </div>
          </div>
          {record && (
            <aside className="inv-record" aria-label="Cited record">
              <RecordPane record={record} onClose={close} onRow={open} />
            </aside>
          )}
        </div>
      </div>
    </div>
  )
}
