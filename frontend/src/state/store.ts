import { useEffect, useRef, useState } from 'react'
import { create } from 'zustand'
import type { Case, CaseSettings } from '../db/schema'
import type { Health, Meta } from '../api/client'
import type { Filter } from '../rules/filter'
import type { PanelId } from '../investigation/contract'

export interface EntityRef {
  kind: 'user' | 'host' | 'ip' | 'address' | 'domain'
  value: string
}

export type View =
  | 'home'
  | 'dashboard'
  | 'evidence'
  | 'coverage'
  | 'investigation'
  | 'events'
  | 'mails'
  | 'findings'
  | 'stories'
  | 'sessions'
  | 'graph'
  | 'webserver'
  | 'exposure'
  | 'hosts'
  | 'timeline'
  | 'iocs'
  | 'ai'
  | 'anonymization'
  | 'review'
  | 'case'
  | 'questions'
  | 'report'
  | 'rules'
  | 'settings'

export interface ConsoleLine {
  id: number
  ts: number
  level: 'info' | 'ok' | 'warn' | 'err'
  text: string
}
export interface Toast {
  id: number
  kind: 'info' | 'ok' | 'warn' | 'err'
  text: string
}
export interface IngestJob {
  id: number
  evidenceId: number
  name: string
  kind: 'evtx' | 'mail' | 'package' | 'disk'
  phase: 'hashing' | 'uploading' | 'parsing' | 'done' | 'error'
  progress: number // 0..1 for hashing, rows for parsing
  rows: number
  bytes: number
  error?: string
  startedAt: number
  /** the analyst cancelled it; what it wrote is being removed */
  cancelling?: boolean
}

interface State {
  view: View
  setView: (v: View) => void
  currentCase: Case | null
  setCurrentCase: (c: Case | null) => void
  /** bumped when a case is created or deleted outside App, so the case list reloads */
  casesVersion: number
  bumpCases: () => void
  updateSettings: (patch: Partial<CaseSettings>) => void
  health: Health | null
  setHealth: (h: Health | null) => void
  meta: Meta | null
  setMeta: (m: Meta | null) => void
  console: ConsoleLine[]
  log: (level: ConsoleLine['level'], text: string) => void
  clearConsole: () => void
  toasts: Toast[]
  toast: (kind: Toast['kind'], text: string, ttl?: number) => void
  dismissToast: (id: number) => void
  jobs: IngestJob[]
  upsertJob: (job: Partial<IngestJob> & { id: number }) => void
  removeJob: (id: number) => void
  // cross-view navigation payloads
  eventsFilter: Filter
  setEventsFilter: (f: Filter | ((prev: Filter) => Filter)) => void
  mailsFilter: Filter
  setMailsFilter: (f: Filter | ((prev: Filter) => Filter)) => void
  focusId: { source: 'events' | 'mails'; id: number } | null
  setFocus: (f: { source: 'events' | 'mails'; id: number } | null) => void
  /** entity page (user, host, ip, address, domain) shown as a flyout over any view */
  entity: EntityRef | null
  setEntity: (e: EntityRef | null) => void
  /** progress of the rule run in flight (manual, or automatic after ingest) */
  rulesRun: { done: number; total: number; rule: string; reason: 'manual' | 'ingest' } | null
  setRulesRun: (r: State['rulesRun']) => void
  /** what the Stories page opens when it mounts: the story holding a chain, or a story, with '#<step id>' for one of its steps */
  focusChain: string | null
  setFocusChain: (id: string | null) => void
  /** finding to open when the Findings page mounts (a citation in an AI answer) */
  focusFinding: number | null
  setFocusFinding: (id: number | null) => void
  /** the investigative question the analyst is working on (Questions page): rows opened from its search are cited for it */
  activeQuestion: string | null
  setActiveQuestion: (id: string | null) => void
  /** the panel the Investigation area opens when it mounts (null: its overview); the story to open goes in focusChain */
  focusPanel: PanelId | null
  setFocusPanel: (id: PanelId | null) => void
  aiPrompt: string | null
  setAiPrompt: (p: string | null) => void
  counts: { events: number; mails: number; findings: number; iocs: number; evidence: number }
  setCounts: (c: Partial<State['counts']>) => void
  rulesVersion: number
  bumpRules: () => void
  storeThresholdMb: number
  setStoreThresholdMb: (mb: number) => void
  pendingIngest: { files: File[]; kindOverride?: 'evtx' | 'mail' | 'package'; reason: 'big' | 'archive' | 'notice' } | null
  setPendingIngest: (p: State['pendingIngest']) => void
  /** whether this browser has read where its evidence goes on this host (shown before the first upload to a remote parser) */
  dataNotice: 'unknown' | 'required' | 'acknowledged'
  setDataNotice: (v: State['dataNotice']) => void
  aiConfig: {
    transport: 'browser' | 'openai' | 'server' | 'claude'
    ollamaUrl: string
    openaiUrl: string
    model: string
    numCtx: number | null
    claudeModel: string
    /** pseudonyms on what goes to the model (ai/gateway.ts): when the model is outside the organisation (auto), always, or never */
    pseudonyms?: 'auto' | 'on' | 'off'
    /** also replace internet addresses and outside domains */
    pseudonymExternal?: boolean
    /** replace the organisation's names inside any longer word too */
    pseudonymStrict?: boolean
  }
  setAiConfig: (patch: Partial<State['aiConfig']>) => void
  /** what the pseudonym gateway did on the last turn sent to a model */
  aiShield: { names: number; inside: [string, number][]; caught: number; unread?: string[]; at: number } | null
  setAiShield: (s: State['aiShield']) => void
  aiStatus: { reachable: boolean | null; error?: string; models?: number; checkedAt: number }
  setAiStatus: (s: State['aiStatus']) => void
  authRequired: boolean
  /** the server asked for a personal token (it has accounts), not the shared one */
  authAccounts: boolean
  setAuthRequired: (v: boolean, accounts?: boolean) => void
}

let seq = 1
export const useStore = create<State>((set) => ({
  view: 'dashboard',
  setView: (view) => set({ view }),
  currentCase: null,
  setCurrentCase: (currentCase) => set({ currentCase }),
  casesVersion: 0,
  bumpCases: () => set((s) => ({ casesVersion: s.casesVersion + 1 })),
  updateSettings: (patch) => set((s) => (s.currentCase ? { currentCase: { ...s.currentCase, settings: { ...s.currentCase.settings, ...patch }, updatedAt: Date.now() } } : {})),
  health: null,
  setHealth: (health) => set({ health }),
  meta: null,
  setMeta: (meta) => set({ meta }),
  console: [],
  log: (level, text) => set((s) => ({ console: [...s.console.slice(-400), { id: seq++, ts: Date.now(), level, text }] })),
  clearConsole: () => set({ console: [] }),
  toasts: [],
  toast: (kind, text, ttl = 5000) => {
    const id = seq++
    set((s) => ({ toasts: [...s.toasts, { id, kind, text }] }))
    if (ttl > 0) setTimeout(() => set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) })), ttl)
  },
  dismissToast: (id) => set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) })),
  jobs: [],
  upsertJob: (job) =>
    set((s) => {
      const idx = s.jobs.findIndex((j) => j.id === job.id)
      if (idx === -1) return { jobs: [...s.jobs, { name: '', kind: 'evtx', evidenceId: 0, phase: 'hashing', progress: 0, rows: 0, bytes: 0, startedAt: Date.now(), ...job } as IngestJob] }
      const next = s.jobs.slice()
      next[idx] = { ...next[idx], ...job }
      return { jobs: next }
    }),
  removeJob: (id) => set((s) => ({ jobs: s.jobs.filter((j) => j.id !== id) })),
  eventsFilter: {},
  setEventsFilter: (f) => set((s) => ({ eventsFilter: typeof f === 'function' ? f(s.eventsFilter) : f })),
  mailsFilter: {},
  setMailsFilter: (f) => set((s) => ({ mailsFilter: typeof f === 'function' ? f(s.mailsFilter) : f })),
  focusId: null,
  setFocus: (focusId) => set({ focusId }),
  entity: null,
  setEntity: (entity) => set({ entity }),
  rulesRun: null,
  setRulesRun: (rulesRun) => set({ rulesRun }),
  focusChain: null,
  setFocusChain: (focusChain) => set({ focusChain }),
  focusFinding: null,
  setFocusFinding: (focusFinding) => set({ focusFinding }),
  activeQuestion: null,
  setActiveQuestion: (activeQuestion) => set({ activeQuestion }),
  focusPanel: null,
  setFocusPanel: (focusPanel) => set({ focusPanel }),
  aiPrompt: null,
  setAiPrompt: (aiPrompt) => set({ aiPrompt }),
  counts: { events: 0, mails: 0, findings: 0, iocs: 0, evidence: 0 },
  setCounts: (c) => set((s) => ({ counts: { ...s.counts, ...c } })),
  rulesVersion: 0,
  bumpRules: () => set((s) => ({ rulesVersion: s.rulesVersion + 1 })),
  storeThresholdMb: 150,
  setStoreThresholdMb: (storeThresholdMb) => set({ storeThresholdMb }),
  pendingIngest: null,
  setPendingIngest: (pendingIngest) => set({ pendingIngest }),
  dataNotice: 'unknown',
  setDataNotice: (dataNotice) => set({ dataNotice }),
  aiConfig: { transport: 'browser', ollamaUrl: 'http://localhost:11434', openaiUrl: 'http://localhost:1234/v1', model: '', numCtx: null, claudeModel: 'sonnet' },
  setAiConfig: (patch) => set((s) => ({ aiConfig: { ...s.aiConfig, ...patch } })),
  aiShield: null,
  setAiShield: (aiShield) => set({ aiShield }),
  aiStatus: { reachable: null, checkedAt: 0 },
  setAiStatus: (aiStatus) => set({ aiStatus }),
  authRequired: false,
  authAccounts: false,
  setAuthRequired: (authRequired, accounts) => set((s) => ({ authRequired, authAccounts: accounts ?? s.authAccounts })),
}))

/**
 * A count that grows each time the running imports have all finished, for a page that reads its
 * rows again then. Not at mount, where the page reads them anyway: a check that every job was
 * done held for an empty list too, so each page queried twice when it opened.
 */
export function useImportsFinished(): number {
  const importing = useStore((s) => s.jobs.some((j) => j.phase !== 'done' && j.phase !== 'error'))
  const was = useRef(importing)
  const [finished, setFinished] = useState(0)
  useEffect(() => {
    if (was.current && !importing) setFinished((n) => n + 1)
    was.current = importing
  }, [importing])
  return finished
}

export const log = (level: ConsoleLine['level'], text: string) => useStore.getState().log(level, text)
export const toast = (kind: Toast['kind'], text: string, ttl?: number) => useStore.getState().toast(kind, text, ttl)
