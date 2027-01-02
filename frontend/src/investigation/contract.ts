/**
 * What a panel of the Investigation area is given and what it gives back (docs/investigation.md).
 *
 * The area (views/InvestigationView.tsx) owns the page, the story under investigation, the steps, the
 * grid of records and the record shown. A panel says what to do next with `Guide` (Guide.tsx). A panel owns its own work and its own state. It lives in
 * `investigation/panels/<id>/index.ts`, whose default export is `definePanel({ ... })`; the area
 * finds it there, so adding a panel changes no shared file.
 */
import type { ComponentType } from 'react'
import type { Case, QuestionCitation } from '../db/schema'
import type { Identity, StoryResult } from '../data/stories'
import type { StoryView } from '../data/storyDecisions'
import type { Act } from './Guide'

/** The panels, in the order an investigation reaches them; also the names in the address (`?panel=`). */
export const PANEL_IDS = ['investigator', 'evidence-requests', 'attacker-memory', 'control-replay', 'case-to-rule', 'verifiable-report'] as const
export type PanelId = (typeof PANEL_IDS)[number]
/** Every step of the area: the two it has of its own, then the panels. */
export const STEP_IDS = ['story', 'events', ...PANEL_IDS] as const
export type StepId = (typeof STEP_IDS)[number]

/**
 * A record or finding a panel cites. It is the citation the Questions page keeps: `rowCitation` and
 * `findingCitation` (data/questions/answers.ts) make one, and it is found again after the evidence is
 * added again or the case is restored elsewhere. A panel keeps these, never bare row ids.
 */
export type Citation = QuestionCitation

/** What is under investigation. */
export interface Subject {
  kase: Case
  /** the story, with the analyst's decisions applied; null when the whole case is under investigation */
  story: StoryView | null
  /** every story of the case, best ranked first, the dismissed ones included */
  stories: StoryView[]
  /** the build they come from; null when the case has none yet */
  result: StoryResult | null
  identities: Identity[]
}

/** What one panel hands to another when it sends the analyst there. */
export interface Handoff {
  from: StepId
  /** what is asked, in a sentence the receiving panel can show as it is */
  text: string
  hosts?: string[]
  accounts?: string[]
  /** source ids of the coverage registry (data/coverage/registry.ts SOURCES) */
  sources?: string[]
  /** UTC milliseconds */
  period?: { from: number; to: number }
  cites?: Citation[]
}

/**
 * What a panel shows on the grid of records at the top of the area: a tone and a word for the
 * steps it has something to say about. The steps it does not mark step back.
 */
export type Tone = 'stopped' | 'after' | 'maybe' | 'bad' | 'mark' | 'plain'
export interface Paint {
  /** what the marks mean, in the order the area lists them, each with how many steps carry it */
  legend: { tone: Tone; label: string }[]
  /** by step reference (`event:12`); any record of a step marks it */
  marks: ReadonlyMap<string, { tone: Tone; label: string }>
  /** the step the panel is at, when it goes through them */
  here?: string | null
}

export interface PanelProps extends Subject {
  /** mark the steps of the grid (null: none); the area takes the marks off when the panel closes */
  paint?: (p: Paint | null) => void
  /**
   * Say what was just decided, and how to take it back: the area offers it beside the next action.
   * `undo` works from what is stored, since the panel may be closed by then; it is mounted afresh after.
   */
  did?: (text: string, undo: () => Promise<unknown>) => void
  /** show a record beside the panel: a citation, or a step's reference (`event:12`, `mail:3`) */
  openRecord: (what: Citation | string) => void
  /** open another panel; `handoff` reaches it as its `handoff` prop */
  goTo: (step: StepId, handoff?: Handoff) => void
  /** the action that leaves for the next step: what a panel offers once it is done */
  goOn?: Act
  /** whether that panel is in this build: hide a button that would lead nowhere */
  has: (panel: PanelId) => boolean
  /** what another panel sent, until the analyst leaves this one */
  handoff: Handoff | null
  /** call after saving: the area reads every panel's status again */
  changed: () => void
}

/**
 * Where a panel stands on this story:
 * `none` nothing done yet, `blocked` it cannot start (the line says what is missing), `busy` work is
 * running, `review` something waits for the analyst's decision, `stale` the case moved on since,
 * `done` its result stands.
 */
export type PanelState = 'none' | 'blocked' | 'busy' | 'review' | 'stale' | 'done'

export interface NextStep {
  /** what to do, starting with a verb: "Decide between the 2 explanations left" */
  text: string
  /** why it matters now, in one sentence */
  why?: string
  /** 1: the investigation cannot go on without it; 2: a decision is waiting; 3: it would add something */
  rank: 1 | 2 | 3
}

export interface PanelStatus {
  state: PanelState
  /** one short line under the panel's name: "2 of 5 explanations stand" */
  line: string
  /** what the analyst can do here, for the overview */
  next?: NextStep[]
}

export interface Panel {
  id: PanelId
  /** the component, a script of its own fetched when the panel opens; it is mounted afresh for each story */
  load: () => Promise<{ default: ComponentType<PanelProps> }>
  /**
   * Where it stands, from what is stored: fast, no model call, no scan of the evidence. Import what
   * it needs inside the function. One that throws shows as "status not read".
   */
  status: (subject: Subject) => Promise<PanelStatus>
}

export const definePanel = (p: Panel): Panel => p
