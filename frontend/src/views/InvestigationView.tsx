import { createElement, lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState, type ComponentType, type LazyExoticComponent } from 'react'
import '@fontsource-variable/martian-mono/standard.css'
import '../investigation/investigation.css'
import { ErrorBoundary } from '../components/ErrorBoundary'
import { Spinner } from '../components/ui'
import { findingsStaleness, runEnabledRules, type Staleness } from '../data/findingsState'
import { loadOpenQuestions } from '../data/requests/requests'
import type { OpenQuestion } from '../data/requests/build'
import { STORY_VERDICT_LABEL, decideStory, dismissed, setCall, type StoryVerdict, type StoryView } from '../data/storyDecisions'
import { getDb } from '../db/schema'
import { Strip } from '../investigation/CellGrid'
import { STEP_IDS, type Handoff, type Paint, type PanelId, type PanelProps, type PanelState, type StepId } from '../investigation/contract'
import { EventsStep } from '../investigation/EventsStep'
import { Guide, type Act } from '../investigation/Guide'
import { GuideSlot } from '../investigation/guideSlot'
import { nextSteps, type Step } from '../investigation/next'
import { RecordPane } from '../investigation/RecordPane'
import { PANELS, PANEL_TEXT } from '../investigation/registry'
import { compared, telling } from '../investigation/recommend'
import { StoriesGrid, StoryStep } from '../investigation/StoryStep'
import { StoryGrid } from '../investigation/StoryGrid'
import { useDensity, useRows } from '../investigation/useCells'
import { usePanelStatus } from '../investigation/usePanelStatus'
import { useRecord } from '../investigation/useRecord'
import { useSubject } from '../investigation/useSubject'
import { useImportsFinished, useStore } from '../state/store'
import { useRouteItem } from '../state/route'
import { fmtNum, fmtTs } from '../util/format'

// one lazy component per panel, made once: made while rendering, each would lose its state
const COMPONENTS = new Map<StepId, LazyExoticComponent<ComponentType<PanelProps>>>(PANELS.map((p) => [p.id, lazy(p.load)]))
const has = (id: PanelId) => COMPONENTS.has(id)
const STEPS = STEP_IDS.filter((id) => id === 'story' || id === 'events' || COMPONENTS.has(id))
const STATE_TEXT: Record<PanelState, string> = { none: 'not started', blocked: 'cannot start yet', busy: 'running', review: 'waiting for you', stale: 'out of date', done: 'done' }
const BAR: Record<PanelState, string> = { none: '', blocked: '', busy: 'half', review: 'half', stale: 'half', done: 'done' }
const NO_STEPS: never[] = []
const WAITING = 4
const UNDO_KEPT = 20

/**
 * The Investigation area (docs/investigation.md): one story of the case taken through its steps, from
 * choosing it to the signed report. The grid of its records stays at the top and every step says
 * something else of them; beside the step, the guide says what to do next, and the record chosen is
 * shown under it.
 */
export function InvestigationView() {
  const kase = useStore((s) => s.currentCase)
  const rulesVersion = useStore((s) => s.rulesVersion)
  const running = useStore((s) => !!s.rulesRun)
  const imported = useImportsFinished()
  const { subject, choose, ready, busy, error, stale, notice, setNotice, caseGaps, res, build, setDecisions } = useSubject(kase)
  const [step, setStep] = useState<StepId>(() => {
    const asked = useStore.getState().focusPanel
    return asked && STEPS.includes(asked) ? asked : 'story'
  })
  const [handoff, setHandoff] = useState<Handoff | null>(null)
  const [paint, setPaint] = useState<Paint | null>(null)
  const [q, setQ] = useState('')
  const [undo, setUndo] = useState<{ text: string; run: () => Promise<unknown>; step: StepId; story: string | null }[]>([])
  const [undoing, setUndoing] = useState(false)
  // a panel is mounted afresh after what it kept was put back
  const [round, setRound] = useState(0)
  const { record, open, close } = useRecord(kase)
  const { status, again } = usePanelStatus(ready ? subject : null, rulesVersion + imported)
  const [facts, setFacts] = useState<{ evidence: number; staleness: Staleness } | null>(null)
  const [questions, setQuestions] = useState<OpenQuestion[]>([])
  const [slot, setSlot] = useState<HTMLElement | null>(null)
  const [bar, setBar] = useState<HTMLElement | null>(null)
  const slots = useMemo(() => ({ guide: slot, bar }), [slot, bar])
  const density = useDensity(kase)
  useEffect(() => useStore.getState().setFocusPanel(null), [])
  useRouteItem('panel', step === 'story' ? null : step)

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
  // what the explanations lack is drawn on the grid as not recorded
  useEffect(() => {
    if (!caseId) return
    let alive = true
    loadOpenQuestions(caseId)
      .then((list) => alive && setQuestions(list ?? []))
      .catch(() => undefined)
    return () => {
      alive = false
    }
  }, [caseId, status.investigator])

  const scroller = useRef<HTMLDivElement>(null)
  const goTo = useCallback((id: StepId, h?: Handoff) => {
    setStep(id)
    setHandoff(h ?? null)
    setPaint(null)
  }, [])
  // braces: Chromium's scrollTo returns a promise, which an effect must not
  useEffect(() => {
    scroller.current?.scrollTo?.({ top: 0 })
  }, [step])
  const pick = (id: string) => {
    choose(id || null)
    setHandoff(null)
    setPaint(null)
    setQ('')
    close()
  }
  const todo = useMemo(
    () => (facts ? nextSteps({ ...facts, built: !!res, stories: res?.stories.length ?? 0, storiesStale: stale, story: subject?.story ?? null, working: running || busy }, status) : []),
    [facts, res, stale, subject, running, busy, status],
  )
  const view = subject?.story ?? null
  const told = view?.story
  const steps = told?.steps ?? NO_STEPS
  const rows = useRows(kase, steps)
  const side = useMemo(() => (subject && step === 'story' ? compared(subject).flatMap(telling) : NO_STEPS), [subject, step])
  const sideRows = useRows(kase, side)
  const match = useMemo(() => {
    const words = q.trim().toLowerCase().split(/\s+/).filter(Boolean)
    if (!words.length) return null
    return new Set(
      steps
        .filter((s) => {
          const text = `${s.title} ${s.host ?? ''} ${s.ip ?? ''} ${s.findings.map((f) => f.title).join(' ')} ${fmtTs(s.ts)}`.toLowerCase() + (rows.get(s.id)?.text ?? '')
          return words.every((w) => text.includes(w))
        })
        .map((s) => s.id),
    )
  }, [q, steps, rows])

  // in a narrow window the steps scroll sideways: the open one stays in sight
  const rail = useRef<HTMLElement>(null)
  useEffect(() => {
    const on = rail.current?.querySelector<HTMLElement>('[aria-current]')
    if (on && rail.current && rail.current.scrollWidth > rail.current.clientWidth) rail.current.scrollLeft = on.offsetLeft - 14
  }, [step])

  // in a narrow window the record is above the list it was opened from: go to it, and back on closing
  const shown = useRef<HTMLElement>(null)
  const from = useRef<number | null>(null)
  useEffect(() => {
    const [box, at] = [scroller.current, shown.current]
    if (!box || !at) return
    const top = at.getBoundingClientRect().top - box.getBoundingClientRect().top
    if (top >= 0 && top < box.clientHeight * 0.8) return
    from.current ??= box.scrollTop
    box.scrollTo?.({ top: box.scrollTop + top - 10 })
  }, [record])
  const leave = () => {
    close()
    const back = from.current
    from.current = null
    if (back != null) requestAnimationFrame(() => scroller.current?.scrollTo?.({ top: back }))
  }

  const did = useCallback((text: string, run: () => Promise<unknown>, at: StepId, story: string | null) => setUndo((u) => [...u.slice(1 - UNDO_KEPT), { text, run, step: at, story }]), [])
  const id = told?.id ?? null
  const panelDid = useCallback((text: string, run: () => Promise<unknown>) => did(text, run, step, id), [did, step, id])
  // a decision is taken back on the story it was made on
  const last = [...undo].reverse().find((u) => u.story === id)
  const takeBack = async () => {
    if (!last) return
    setUndoing(true)
    try {
      await last.run()
      setUndo((u) => u.filter((x) => x !== last))
      if (last.step === step) {
        setRound((n) => n + 1)
        setPaint(null)
      }
      again()
    } catch (e) {
      useStore.getState().toast('err', `it was not taken back: ${(e as Error).message}`, 0)
    } finally {
      setUndoing(false)
    }
  }

  if (!kase || !subject) return null
  const decide = async (on: StoryView, verdict: StoryVerdict, reason: string) => {
    const was = on.call
    const set = async (v: StoryVerdict, r: string) => setDecisions(await decideStory(kase.id!, on.sources[0], subject.identities, (d) => setCall(d, on.part, v, r)))
    try {
      await set(verdict, reason)
      did(`Story marked ${STORY_VERDICT_LABEL[verdict]}`, () => set(was?.verdict ?? 'open', was?.reason ?? ''), 'events', on.story.id)
    } catch (e) {
      useStore.getState().toast('err', `the decision was not saved: ${(e as Error).message}`, 0)
    }
  }
  const verdict = view?.call?.verdict ?? 'open'
  const after = STEPS[STEPS.indexOf(step) + 1]
  const goOn: Act = { name: after ? `Go to ${PANEL_TEXT[after].title}` : 'Back to the stories', main: true, run: () => goTo(after ?? 'story') }
  const follow = (s: Step) => {
    if ('panel' in s.at) goTo(s.at.panel)
    else if ('view' in s.at) useStore.getState().setView(s.at.view)
    else if (s.at.run === 'stories') build(null)
    else void runEnabledRules(kase).catch((e: Error) => useStore.getState().toast('err', `the rules did not run: ${e.message}`, 0))
  }
  // what the case itself lacks comes before any step; the rest waits under the guide
  const needed = todo.filter((s) => s.rank === 1 && !('panel' in s.at))
  const elsewhere = todo.filter((s) => !needed.includes(s) && !('panel' in s.at && s.at.panel === step))
  const working = running ? 'running the rules' : busy ? 'building the stories' : null
  const ownLine: Record<'story' | 'events', { line: string; bar: string }> = {
    story: { line: !ready ? '…' : view ? view.story.title.replace(/@.*/, '') : subject.stories.length ? 'the whole case' : 'no story yet', bar: view && step !== 'story' ? 'done' : '' },
    events: {
      line: view ? (verdict === 'open' ? 'to decide' : STORY_VERDICT_LABEL[verdict]) : 'needs a story',
      bar: verdict === 'confirmed' || dismissed(verdict) ? 'done' : verdict === 'reviewed' ? 'half' : '',
    },
  }
  const component = COMPONENTS.get(step)
  const current = record && (record.kind === 'event' || record.kind === 'mail') ? `${record.kind}:${record.row.id}` : null
  const beside = steps.findIndex((s) => current && (s.id === current || s.refs.includes(current)))
  return (
    <div className="view inv-area" data-theme="dark">
      <div className="inv-scroll" ref={scroller}>
        <header className="inv-top">
          <h1 className="sr-only">Investigation</h1>
          <span className="inv-pick">
            <select aria-label="Story under investigation" value={view?.story.id ?? ''} disabled={!ready} onChange={(e) => pick(e.target.value)}>
              <option value="">{subject.stories.length ? 'The whole case' : `The whole case (${ready && !working ? 'no story yet' : 'reading…'})`}</option>
              {[
                { label: 'Stories', list: subject.stories.filter((v) => !dismissed(v.call?.verdict)) },
                { label: 'Set aside', list: subject.stories.filter((v) => dismissed(v.call?.verdict)) },
              ].map(
                ({ label, list }) =>
                  list.length > 0 && (
                    <optgroup key={label} label={label}>
                      {list.map((v) => (
                        <option key={v.story.id} value={v.story.id}>
                          {`${v.story.title}${v.part === 'split' ? ' (second part)' : ''}`}
                        </option>
                      ))}
                    </optgroup>
                  ),
              )}
            </select>
          </span>
          {view && (
            <>
              <span className={verdict === 'confirmed' ? 'hot' : dismissed(verdict) ? 'dim' : 'amb'}>{verdict === 'open' ? `${view.story.severity}, not decided` : STORY_VERDICT_LABEL[verdict]}</span>
              <span className="dim">
                {fmtTs(view.story.start)} to {fmtTs(view.story.end)}
              </span>
            </>
          )}
          {working && (
            <span className="inv-working" role="status">
              <Spinner /> {working}
            </span>
          )}
          {view && (
            <label className="inv-find">
              <span className="dim">find</span>
              <input type="search" value={q} placeholder="address, file, account, event number" aria-label="Find in this story" onChange={(e) => setQ(e.target.value)} />
              {match && (
                <span className="dim" role="status">
                  {fmtNum(match.size)} of {fmtNum(steps.length)}
                </span>
              )}
            </label>
          )}
        </header>

        <nav ref={rail} className="inv-list" aria-label="Steps of the investigation">
          {STEPS.map((s) => {
            const own = s === 'story' || s === 'events' ? ownLine[s] : null
            const st = own ? undefined : status[s as PanelId]
            const line = own ? own.line : st ? st.line : st === null ? 'status not read' : '…'
            return (
              <button key={s} className={`inv-item${step === s ? ' active' : ''}`} aria-current={step === s ? 'step' : undefined} onClick={() => goTo(s)} title={`${PANEL_TEXT[s].about}: ${line}`}>
                <i className={own ? own.bar : BAR[st?.state ?? 'none']} role={st ? 'img' : undefined} aria-label={st ? STATE_TEXT[st.state] : undefined} />
                <span className="t">{PANEL_TEXT[s].title}</span>
                <span className="l">{line}</span>
              </button>
            )
          })}
        </nav>

        <section className="inv-map" aria-label="Records">
          <Strip density={density} marks={(step === 'story' ? compared(subject) : view ? [view] : []).map((v) => ({ from: v.story.start, to: v.story.end, on: v.story.id === id }))} />
          {step === 'story' || !view ? (
            <StoriesGrid subject={subject} rows={sideRows} onChoose={pick} />
          ) : (
            <StoryGrid key={id} subject={subject} steps={steps} rows={rows} step={step} paint={paint} match={match} current={current} questions={questions} openRecord={open} />
          )}
        </section>

        {error && (
          <div role="alert" className="inv-banner bad">
            The stories were not built: {error}
          </div>
        )}
        {notice && (
          <div role="status" className="inv-banner">
            {notice}
            <button className="btn xs" onClick={() => setNotice('')}>
              dismiss
            </button>
          </div>
        )}

        <div className="inv-work">
          <div className={`inv-side${record ? ' reading' : ''}`}>
            {needed.length > 0 && (
              <section className="inv-guide" aria-label="Needed first">
                <span className="inv-tag">Needed first</span>
                <h2>{needed[0].text}</h2>
                <p>{needed[0].why}</p>
                <div className="inv-acts">
                  <button className="btn sm primary" onClick={() => follow(needed[0])}>
                    {'view' in needed[0].at ? 'Open Evidence' : needed[0].text}
                  </button>
                </div>
              </section>
            )}
            <div ref={setSlot} className="inv-slot" />
            {last && (
              <div className="inv-undo">
                <span>
                  {last.step !== step && `${PANEL_TEXT[last.step].title}: `}
                  {last.text}
                </span>
                <button className="btn link" disabled={undoing} onClick={() => void takeBack()}>
                  Undo
                </button>
              </div>
            )}
            {elsewhere.length > 0 && !record && (
              <section className="inv-waiting" aria-label="Also waiting">
                <h3>Also waiting</h3>
                {elsewhere.slice(0, WAITING).map((s) => (
                  <button key={s.text} onClick={() => follow(s)} title={s.why}>
                    <span>{s.text}</span>
                    <span className="dim">{'panel' in s.at ? PANEL_TEXT[s.at.panel].title : ''}</span>
                  </button>
                ))}
              </section>
            )}
            {record && (
              <section ref={shown} className="inv-record" aria-label="Cited record">
                {beside >= 0 && (
                  <div className="inv-beside">
                    <button className="btn link" disabled={beside === 0} onClick={() => open(steps[beside - 1].id)}>
                      before
                    </button>
                    <span className="dim">
                      {fmtNum(beside + 1)} of {fmtNum(steps.length)}
                    </span>
                    <button className="btn link" disabled={beside === steps.length - 1} onClick={() => open(steps[beside + 1].id)}>
                      after
                    </button>
                  </div>
                )}
                <RecordPane record={record} onClose={leave} onRow={open} />
              </section>
            )}
          </div>
          <div className="inv-main">
            <GuideSlot value={slots}>
              <div className="inv-panel" key={`${step} ${round}`}>
                <div className="inv-panel-h">
                  <h2>{PANEL_TEXT[step].title}</h2>
                  <span className="dim">{PANEL_TEXT[step].about}</span>
                </div>
                {step === 'story' ? (
                  <StoryStep subject={subject} rows={sideRows} ready={ready} onChoose={pick} goOn={goOn} onWhole={() => pick('')} />
                ) : step === 'events' ? (
                  <EventsStep
                    key={`${id} ${verdict}`}
                    subject={subject}
                    rows={rows}
                    match={match}
                    current={current}
                    gaps={caseGaps}
                    has={has}
                    goTo={goTo}
                    goOn={goOn}
                    openRecord={open}
                    decide={(v, reason) => decide(view!, v, reason)}
                  />
                ) : (
                  component &&
                  ready && (
                    <ErrorBoundary key={`${step} ${id}`} what={`The ${PANEL_TEXT[step].title} panel`}>
                      <Suspense fallback={<Guide tag="Reading" head={PANEL_TEXT[step].title} acts={[]} />}>
                        {createElement(component, { ...subject, handoff, openRecord: open, goTo, goOn, has, changed: again, paint: setPaint, did: panelDid })}
                      </Suspense>
                    </ErrorBoundary>
                  )
                )}
              </div>
            </GuideSlot>
          </div>
        </div>
      </div>
      <div ref={setBar} className="inv-barslot" />
    </div>
  )
}
