import { createElement, lazy, Suspense, useCallback, useEffect, useMemo, useState, type ComponentType, type LazyExoticComponent } from 'react'
import { ErrorBoundary } from '../components/ErrorBoundary'
import type { Handoff, PanelId, PanelProps, Subject } from '../investigation/contract'
import { PANELS, PANEL_TEXT } from '../investigation/registry'
import { applyStoryDecisions } from '../data/storyDecisions'
import { useStore } from '../state/store'
import { useRouteItem } from '../state/route'
import { useStories } from './stories/useStories'

// one lazy component per panel, made once: made while rendering, each would lose its state
const COMPONENTS = new Map<PanelId, LazyExoticComponent<ComponentType<PanelProps>>>(PANELS.map((p) => [p.id, lazy(p.load)]))

/** The Investigation area (docs/investigation.md): one story, and the panels that work on it. */
export function InvestigationView() {
  const kase = useStore((s) => s.currentCase)
  const [panel, setPanel] = useState<PanelId | null>(() => useStore.getState().focusPanel)
  const [handoff, setHandoff] = useState<Handoff | null>(null)
  const { res, decisions, storyId, setStoryId } = useStories(kase)
  useEffect(() => useStore.getState().setFocusPanel(null), [])
  useRouteItem('panel', panel)
  const decided = useMemo(() => applyStoryDecisions(res, decisions), [res, decisions])
  const go = useCallback((p: PanelId | null, h?: Handoff) => {
    setPanel(p)
    setHandoff(h ?? null)
  }, [])
  if (!kase) return null
  const subject: Subject = { kase, story: storyId ? (decided.byId.get(storyId) ?? null) : null, stories: decided.views, result: res, identities: res?.identities ?? [] }
  const component = panel && COMPONENTS.get(panel)
  return (
    <div className="view">
      <div className="view-header">
        <div className="desc">
          <h1>Investigation</h1>
        </div>
        <select className="select" aria-label="Story under investigation" value={storyId ?? ''} onChange={(e) => setStoryId(e.target.value || null)}>
          <option value="">whole case</option>
          {decided.views.map((v) => (
            <option key={v.story.id} value={v.story.id}>
              {v.story.title}
            </option>
          ))}
        </select>
      </div>
      <div className="split" style={{ flex: 1 }}>
        <div className="left">
          {PANELS.map((p) => (
            <button key={p.id} className={`nav-item ${panel === p.id ? 'active' : ''}`} onClick={() => go(p.id)}>
              {PANEL_TEXT[p.id].title}
            </button>
          ))}
        </div>
        <div className="right" style={{ overflow: 'auto' }}>
          {component && (
            <ErrorBoundary key={`${panel} ${storyId}`} what={PANEL_TEXT[panel].title}>
              <Suspense fallback={<div className="empty">loading…</div>}>
                {createElement(component, { ...subject, handoff, openRecord: () => undefined, goTo: go, has: (id) => COMPONENTS.has(id), changed: () => undefined })}
              </Suspense>
            </ErrorBoundary>
          )}
        </div>
      </div>
    </div>
  )
}
