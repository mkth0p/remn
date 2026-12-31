import { useCallback, useEffect, useState } from 'react'
import { log } from '../state/store'
import type { PanelId, PanelStatus, Subject } from './contract'
import { PANELS } from './registry'

/** null: it could not be read. Absent: it is being read. */
export type Statuses = Partial<Record<PanelId, PanelStatus | null>>

/** Every panel's status on this story, read again when the story, the findings (`version`) or a panel's work changes. */
export function usePanelStatus(subject: Subject | null, version: number) {
  const [of, setOf] = useState<{ story: string | null; status: Statuses }>({ story: null, status: {} })
  const [asked, setAsked] = useState(0)
  const story = subject?.story?.story.id ?? null
  useEffect(() => {
    if (!subject) return
    let alive = true
    for (const p of PANELS)
      Promise.resolve()
        .then(() => p.status(subject))
        .catch((e: Error) => {
          log('err', `the Investigation panel "${p.id}" did not say where it stands: ${e.message}`)
          return null
        })
        // another story's statuses go with it; the same story's stay until the new ones arrive
        .then((s) => alive && setOf((o) => ({ story, status: { ...(o.story === story ? o.status : {}), [p.id]: s } })))
    return () => {
      alive = false
    }
  }, [subject, story, version, asked])
  const again = useCallback(() => setAsked((n) => n + 1), [])
  return { status: of.story === story ? of.status : {}, again }
}
