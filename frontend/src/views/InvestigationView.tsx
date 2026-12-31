import { createElement, lazy, Suspense, useCallback, useEffect, useMemo, useState, type ComponentType, type LazyExoticComponent } from 'react'
import '../investigation/investigation.css'
import { ErrorBoundary } from '../components/ErrorBoundary'
import { Badge, Spinner } from '../components/ui'
import { findingsStaleness, type Staleness } from '../data/findingsState'
import { dismissed, STORY_VERDICT_LABEL, type StoryView } from '../data/storyDecisions'
import { getDb } from '../db/schema'
import type { Handoff, PanelId, PanelProps, PanelState } from '../investigation/contract'
import { nextSteps } from '../investigation/next'
import { Overview } from '../investigation/Overview'
import { RecordPane } from '../investigation/RecordPane'
import { PANELS, PANEL_TEXT } from '../investigation/registry'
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
const VERDICT_SEV: Record<string, string> = { confirmed: 'high', reviewed: 'accent', benign: 'info', false_positive: 'info', open: 'medium' }
const optionText = (v: StoryView) => `${v.story.title}${v.part === 'split' ? ' (second part)' : ''} · ${v.story.severity}, ${STORY_VERDICT_LABEL[v.call?.verdict ?? 'open']}`

/**
 * The Investigation area (docs/investigation.md): one story of the case, the panels that each work on
 * it, and the record a panel cites beside it. Its overview says what to do next, from the case and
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
  }, [])
  const pick = (id: string) => {
    choose(id || null)
    setHandoff(null)
    close()
  }
  const steps = useMemo(
    () => (facts ? nextSteps({ ...facts, built: !!res, stories: res?.stories.length ?? 0, storiesStale: stale, story: subject?.story ?? null, working: running || busy }, status) : []),
    [facts, res, stale, subject, running, busy, status],
  )
  if (!kase || !subject) return null

  const story = subject.story
  const id = story?.story.id ?? null
  const active = subject.stories.filter((v) => !dismissed(v.call?.verdict))
  const aside = subject.stories.filter((v) => dismissed(v.call?.verdict))
  const component = panel && COMPONENTS.get(panel)
  const groups = [...new Set(PANELS.map((p) => PANEL_TEXT[p.id].group))]
  return (
    <div className="view">
      <div className="view-header inv-header">
        <h1>Investigation</h1>
        <div className="inv-subject">
          <select className="select" aria-label="Story under investigation" value={id ?? ''} disabled={!ready} onChange={(e) => pick(e.target.value)}>
            <option value="">{subject.stories.length ? 'The whole case' : `The whole case (${ready && !busy ? 'no story yet' : 'reading…'})`}</option>
            {active.length > 0 && (
              <optgroup label="Stories">
                {active.map((v) => (
                  <option key={v.story.id} value={v.story.id}>
                    {optionText(v)}
                  </option>
                ))}
              </optgroup>
            )}
            {aside.length > 0 && (
              <optgroup label="Set aside">
                {aside.map((v) => (
                  <option key={v.story.id} value={v.story.id}>
                    {optionText(v)}
                  </option>
                ))}
              </optgroup>
            )}
          </select>
        </div>
        {story && <Badge sev={VERDICT_SEV[story.call?.verdict ?? 'open']}>{STORY_VERDICT_LABEL[story.call?.verdict ?? 'open']}</Badge>}
        {(busy || running) && (
          <span className="row small muted" role="status" style={{ gap: 6 }}>
            <Spinner /> {running ? 'running the rules' : 'building the stories'}
          </span>
        )}
      </div>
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
          <nav className="inv-list" aria-label="Parts of the investigation">
            <button className={`inv-item${panel ? '' : ' active'}`} aria-current={panel ? undefined : 'page'} onClick={() => goTo(null)}>
              <span className="t">Overview</span>
              <span className="l">{steps.length ? `${fmtNum(steps.length)} to do` : 'nothing waiting'}</span>
            </button>
            {groups.map((g) => (
              <div key={g} className="inv-group">
                <div className="nav-section">{g}</div>
                {PANELS.filter((p) => PANEL_TEXT[p.id].group === g).map((p) => {
                  const s = status[p.id]
                  return (
                    <button
                      key={p.id}
                      className={`inv-item${panel === p.id ? ' active' : ''}`}
                      aria-current={panel === p.id ? 'page' : undefined}
                      onClick={() => goTo(p.id)}
                      title={PANEL_TEXT[p.id].about}
                    >
                      <span className="t">
                        <span className={`inv-dot ${s?.state ?? 'none'}`} role="img" aria-label={s ? STATE_TEXT[s.state] : 'status not read'} />
                        {PANEL_TEXT[p.id].title}
                      </span>
                      <span className="l">{s ? s.line : s === null ? 'status not read' : '…'}</span>
                    </button>
                  )
                })}
              </div>
            ))}
          </nav>
          <div className="inv-main">
            <div className="inv-panel">
              {component ? (
                <>
                  <div className="inv-panel-h">
                    <h2>{PANEL_TEXT[panel].title}</h2>
                    <span className="muted">{PANEL_TEXT[panel].about}</span>
                  </div>
                  {ready && (
                    <ErrorBoundary key={`${panel} ${id}`} what={`The ${PANEL_TEXT[panel].title} panel`}>
                      <Suspense fallback={<div className="empty">loading…</div>}>{createElement(component, { ...subject, handoff, openRecord: open, goTo, has, changed: again })}</Suspense>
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
