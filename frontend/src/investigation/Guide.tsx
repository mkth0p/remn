import { use, useEffect, useRef, useState, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { GuideSlot } from './guideSlot'

export interface Act {
  name: string
  run: () => void
  /** the one to take: filled, and kept in reach at the bottom when the guide is scrolled away */
  main?: boolean
  disabled?: boolean
  title?: string
}

/**
 * What to do next on the open step, why, and what REMN already did for it. A step says it with this;
 * the area shows it beside the work (first, in a narrow window). One step shows one guide.
 */
export function Guide({
  tag = 'Next',
  head,
  why,
  acts,
  did = [],
  children,
}: {
  tag?: string
  head: string
  why?: ReactNode
  acts: Act[]
  did?: (string | false | null | undefined)[]
  children?: ReactNode
}) {
  const slot = use(GuideSlot)
  const row = useRef<HTMLDivElement>(null)
  const [away, setAway] = useState(false)
  const bar = slot?.bar
  useEffect(() => {
    if (!row.current || !bar || typeof IntersectionObserver === 'undefined') return
    const seen = new IntersectionObserver((e) => setAway(!e[e.length - 1].isIntersecting))
    seen.observe(row.current)
    return () => seen.disconnect()
  }, [bar, slot?.guide])
  const main = acts.find((a) => a.main)
  const done = did.filter(Boolean)
  const guide = (
    <section className="inv-guide" aria-label="Next">
      <span className="inv-tag">{tag}</span>
      <h2>{head}</h2>
      {why && <p>{why}</p>}
      {children}
      <div className="inv-acts" ref={row}>
        {acts.map((a) => (
          <button key={a.name} className={`btn sm${a.main ? ' primary' : ''}`} disabled={a.disabled} title={a.title} onClick={a.run}>
            {a.name}
          </button>
        ))}
      </div>
      {done.length > 0 && (
        <ul aria-label="What REMN did">
          {done.map((d) => (
            <li key={String(d)}>{d}</li>
          ))}
        </ul>
      )}
    </section>
  )
  if (!slot) return guide
  return (
    <>
      {slot.guide && createPortal(guide, slot.guide)}
      {bar &&
        away &&
        main &&
        createPortal(
          <div className="inv-bar">
            <span>{head}</span>
            <button className="btn primary" disabled={main.disabled} aria-label={`${main.name}, next action`} onClick={main.run}>
              {main.name}
            </button>
          </div>,
          bar,
        )}
    </>
  )
}
