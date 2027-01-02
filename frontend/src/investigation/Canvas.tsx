import { useEffect, useEffectEvent, useRef } from 'react'

export interface Pen {
  g: CanvasRenderingContext2D
  /** in device pixels */
  w: number
  h: number
  /** device pixels to one of the page */
  px: number
}

/** A canvas as large as its box, drawn again when the box or what is drawn changes. */
export function Canvas({ draw, label }: { draw: (pen: Pen) => void; label?: string }) {
  const el = useRef<HTMLCanvasElement>(null)
  const again = useEffectEvent(() => {
    const c = el.current
    const g = c?.getContext('2d')
    if (!c || !g || !c.clientWidth) return
    const px = window.devicePixelRatio || 1
    const [w, h] = [Math.round(c.clientWidth * px), Math.round(c.clientHeight * px)]
    if (c.width !== w) c.width = w
    if (c.height !== h) c.height = h
    g.clearRect(0, 0, w, h)
    draw({ g, w, h, px })
  })
  useEffect(() => again())
  useEffect(() => {
    if (!el.current || typeof ResizeObserver === 'undefined') return
    const seen = new ResizeObserver(() => again())
    seen.observe(el.current)
    return () => seen.disconnect()
  }, [])
  return <canvas ref={el} {...(label ? { role: 'img', 'aria-label': label } : { 'aria-hidden': true })} />
}
