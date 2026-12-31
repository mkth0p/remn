/**
 * What a panel keeps, per story. A story's id, title and rows change when the evidence does, so each
 * entry holds on to its story as notes and decisions do (data/stories.ts StoryAnchor) and is found
 * again after a new build. Kept under `investigation-<panel>-<case>`, which case bundles carry and
 * deleting the case removes.
 */
import { anchorFit, storiesStaleness, storyAnchor, storyInputs, type Story, type StoryAnchor, type StoryInputs } from '../data/stories'
import { getDb } from '../db/schema'
import type { PanelId, Subject } from './contract'

interface Entry {
  /** null: kept for the whole case */
  anchor: StoryAnchor | null
  value: unknown
  savedAt: number
  inputs: StoryInputs
}
interface Kept {
  version: 1
  entries: Entry[]
}

export interface Saved<T> {
  value: T
  savedAt: number
  /** why it may no longer hold (the findings, the evidence or the settings changed since); empty when nothing did */
  stale: string[]
}

export const PANEL_STATE_KEY = (panel: PanelId, caseId: number) => `investigation-${panel}-${caseId}`

async function read(panel: PanelId, caseId: number): Promise<Entry[]> {
  return ((await getDb().kv.get(PANEL_STATE_KEY(panel, caseId)))?.value as Kept | undefined)?.entries ?? []
}

/** The story an anchor fits best, among these; null when none does. */
export function anchoredStory(anchor: StoryAnchor, subject: Pick<Subject, 'stories' | 'identities'>): Story | null {
  let best: { story: Story; score: number } | null = null
  for (const { story } of subject.stories) {
    const score = anchorFit(anchor, story, storyAnchor(story, subject.identities))
    if (score && (!best || score > best.score)) best = { story, score }
  }
  return best?.story ?? null
}

/** Where this subject's entry is; an entry that fits another story better is that story's. */
function indexFor(entries: Entry[], subject: Subject): number {
  const id = subject.story?.story.id
  // the latest first, should two entries have come to fit one story
  const order = entries.map((_, i) => i).sort((a, b) => entries[b].savedAt - entries[a].savedAt)
  return (
    order.find((i) => {
      const { anchor } = entries[i]
      return id ? !!anchor && anchoredStory(anchor, subject)?.id === id : !anchor
    }) ?? -1
  )
}

export async function loadPanelState<T>(panel: PanelId, subject: Subject): Promise<Saved<T> | null> {
  const entries = await read(panel, subject.kase.id!)
  const e = entries[indexFor(entries, subject)]
  if (!e) return null
  return { value: e.value as T, savedAt: e.savedAt, stale: storiesStaleness({ inputs: e.inputs } as never, await storyInputs(subject.kase)) }
}

/** Keep `value` for this story (null: forget it). Two tabs saving at once keep each other's stories. */
export async function savePanelState<T>(panel: PanelId, subject: Subject, value: T | null): Promise<void> {
  const db = getDb()
  const caseId = subject.kase.id!
  const inputs = await storyInputs(subject.kase)
  await db.transaction('rw', db.kv, async () => {
    const entries = await read(panel, caseId)
    const at = indexFor(entries, subject)
    if (at >= 0) entries.splice(at, 1)
    if (value != null) entries.push({ anchor: subject.story ? storyAnchor(subject.story.story, subject.identities) : null, value, savedAt: Date.now(), inputs })
    await db.kv.put({ key: PANEL_STATE_KEY(panel, caseId), value: { version: 1, entries } satisfies Kept })
  })
}
