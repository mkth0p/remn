import { useEffect } from 'react'
import type { StoryStep } from '../data/stories'
import type { Citation, Paint, PanelProps } from './contract'

/** a citation's time is its record's, and a step spans its records: a second for what was rounded */
const SLACK = 1000

/**
 * The steps these citations point at, by id. A row's id means another record once a case was
 * restored or its evidence added again, so the time has to agree too.
 */
export function stepsCited(cites: Citation[], steps: StoryStep[]): string[] {
  const byRef = new Map(steps.flatMap((s) => [s.id, ...s.refs].map((r) => [r, s] as const)))
  const out = new Set<string>()
  for (const c of cites) {
    if (c.rowId == null || c.source === 'findings') continue
    const s = byRef.get(`${c.source === 'mails' ? 'mail' : 'event'}:${c.rowId}`)
    if (s && (c.ts == null || (c.ts >= s.ts - SLACK && c.ts <= s.tsEnd + SLACK))) out.add(s.id)
  }
  return [...out]
}

/** Mark the path while the panel is open. `p` is kept by the caller (useMemo): a new one marks again. */
export function usePaint(paint: PanelProps['paint'], p: Paint | null) {
  useEffect(() => {
    paint?.(p)
  }, [paint, p])
}
