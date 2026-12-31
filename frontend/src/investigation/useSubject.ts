import { useCallback, useEffect, useMemo, useState } from 'react'
import { applyStoryDecisions, dismissed, type StoryView } from '../data/storyDecisions'
import { storyAnchor, type StoryAnchor } from '../data/stories'
import { getDb, type Case } from '../db/schema'
import { useStore } from '../state/store'
import { useStories } from '../views/stories/useStories'
import type { Subject } from './contract'
import { anchoredStory } from './panelState'

export const SUBJECT_KEY = (caseId: number) => `investigation-${caseId}`

/** The analyst's choice: a story, held by its anchor so a new build does not lose it, or the whole case (null). */
type Choice = { anchor: StoryAnchor | null; id?: string }

/** The story to open when the analyst has not chosen: a confirmed one, else the best ranked not set aside. */
export function firstStory(views: StoryView[]): StoryView | null {
  return views.find((v) => v.call?.verdict === 'confirmed') ?? views.find((v) => !dismissed(v.call?.verdict)) ?? null
}

/** The story under investigation: the one a link asked for, the one chosen here before, or the first. */
export function useSubject(kase: Case | null) {
  // read before useStories takes it: a page that sent the analyst here with a story
  const [linked, setLinked] = useState(() => !!useStore.getState().focusChain)
  const stories = useStories(kase)
  const { res, decisions, storyId } = stories
  const [choice, setChoice] = useState<Choice | null>(null)
  const [read, setRead] = useState(false)
  const caseId = kase?.id
  useEffect(() => {
    if (!caseId) return
    let alive = true
    getDb()
      .kv.get(SUBJECT_KEY(caseId))
      .then((k) => {
        if (!alive) return
        setChoice((c) => c ?? (k?.value as Choice | undefined) ?? null)
        setRead(true)
      })
      .catch(() => alive && setRead(true))
    return () => {
      alive = false
    }
  }, [caseId])

  const decided = useMemo(() => applyStoryDecisions(res, decisions), [res, decisions])
  const identities = useMemo(() => res?.identities ?? [], [res])
  const story = useMemo(() => {
    if (linked) return storyId ? (decided.byId.get(storyId) ?? null) : null
    if (!choice) return firstStory(decided.views)
    if (!choice.anchor) return null
    const byId = choice.id ? decided.views.find((v) => v.story.id === choice.id) : undefined
    if (byId) return byId
    const fit = anchoredStory(choice.anchor, { stories: decided.views, identities })
    return (fit && decided.byId.get(fit.id)) ?? firstStory(decided.views)
  }, [linked, storyId, choice, decided, identities])

  const choose = useCallback(
    (id: string | null) => {
      const view = id ? decided.views.find((v) => v.story.id === id) : null
      const next: Choice = view ? { anchor: storyAnchor(view.story, identities), id: view.story.id } : { anchor: null }
      setLinked(false)
      setChoice(next)
      // a story's id is of this build only, and a restored case is built again: only the anchor is kept
      if (caseId) void getDb().kv.put({ key: SUBJECT_KEY(caseId), value: { anchor: next.anchor } })
    },
    [decided, identities, caseId],
  )
  const subject = useMemo<Subject | null>(() => (kase ? { kase, story, stories: decided.views, result: res, identities } : null), [kase, story, decided, res, identities])
  return { ...stories, subject, choose, ready: stories.loaded && read }
}
