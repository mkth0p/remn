import { useEffect, useRef, useState, type CSSProperties, type KeyboardEvent, type ReactNode } from 'react'
import { fmtNum, fmtTs } from '../util/format'
import { spanText } from '../views/stories/model'
import { Canvas, type Pen } from './Canvas'
import { PIXELS, type Col, type Kind } from './cells'
import { BAYER, COLOUR, FILL, INK } from './look'
import type { Density } from './useCells'

/** A cell as drawn: its mark, how it is filled, and what it opens. */
export interface Drawn {
  lane: number
  col: number
  span: number
  kind: Kind
  /** a key of FILL (look.ts) */
  look: string
  current?: boolean
  label: string
  pick: () => void
}
export interface LegendItem {
  /** a key of FILL, or 'gap' (not recorded) or 'dots' (other records) */
  look: string
  label: string
  n?: number
}

function dots({ g }: Pen, [x, y, w, h]: number[], z: number, level: number, colour: string) {
  g.fillStyle = colour
  for (let j = 0; j < h; j += z) for (let i = 0; i < w; i += z) if (level > BAYER[((j / z) % 4) * 4 + ((i / z) % 4)]) g.fillRect(x + i, y + j, Math.min(z, w - i), Math.min(z, h - j))
}

function paintGrid(pen: Pen, cols: Col[], lanes: number, cells: Drawn[], around: number[][] | null, gaps: ReadonlyMap<number, [number, number]>) {
  const { g, w, h, px } = pen
  const line = Math.max(1, Math.round(px))
  const X = (c: number) => Math.round((c * w) / cols.length)
  const Y = (l: number) => Math.round((l * h) / lanes)
  const z = Math.max(Math.round(px), Math.round(w / cols.length / 9))
  const box = (c: number, l: number) => [X(c), Y(l), X(c + 1) - X(c) - line, Y(l + 1) - Y(l) - line]
  const top = Math.max(1, ...(around ?? []).flat())
  for (let l = 0; l < lanes; l++)
    for (let c = 0; c < cols.length; c++) {
      if (cols[c].gap) continue
      const b = box(c, l)
      g.fillStyle = COLOUR.cell
      g.fillRect(b[0], b[1], b[2], b[3])
      const n = around?.[l]?.[c] ?? 0
      if (n) dots(pen, b, z, 2 + Math.round(6 * Math.sqrt(n / top)), COLOUR.dot)
      const missing = gaps.get(l)
      if (missing && c >= missing[0] && c <= missing[1]) {
        g.fillStyle = '#a5614f'
        for (let j = 0; j < b[3]; j += z) for (let i = 0; i < b[2]; i += z) if (Math.round((i + j) / z) % 4 === 0) g.fillRect(b[0] + i, b[1] + j, Math.min(z, b[2] - i), Math.min(z, b[3] - j))
      }
    }
  for (const c of cells)
    for (let d = 0; d < c.span; d++) {
      const b = box(c.col + d, c.lane)
      g.fillStyle = FILL[c.look]
      g.fillRect(b[0], b[1], b[2], b[3])
      if (c.look === 'after') {
        const t = line * 2
        g.fillStyle = COLOUR.blue
        g.fillRect(b[0], b[1], b[2], t)
        g.fillRect(b[0], b[1] + b[3] - t, b[2], t)
        g.fillRect(b[0], b[1], t, b[3])
        g.fillRect(b[0] + b[2] - t, b[1], t, b[3])
      }
      if (c.look === 'maybe') dots(pen, b, z, 6, COLOUR.amber)
      const u = Math.max(1, Math.floor(Math.min(b[2], b[3]) / 9.5))
      const [x0, y0] = [b[0] + Math.floor((b[2] - 8 * u) / 2), b[1] + Math.floor((b[3] - 8 * u) / 2)]
      g.fillStyle = INK[c.look]
      for (const [x, y] of PIXELS[c.kind]) g.fillRect(x0 + x * u, y0 + y * u, u, u)
    }
  for (const c of cells)
    if (c.current) {
      const b = box(c.col, c.lane)
      const t = Math.max(2, Math.round(2 * px))
      g.strokeStyle = '#ffffff'
      g.lineWidth = t
      g.strokeRect(b[0] - t / 2, b[1] - t / 2, X(c.col + c.span) - X(c.col) - line + t, b[3] + t)
    }
}

/**
 * Cells on lines: one a log (or a story), a column for each stretch of time. The drawing is a
 * canvas; over it, a button for each cell. Tab reaches the grid and the arrows go from cell to cell.
 */
export function Cells({
  label,
  cols,
  lanes,
  cells,
  around = null,
  gaps = NO_GAPS,
  axis,
  legend,
  rowHeight = 26,
  children,
}: {
  label: string
  cols: Col[]
  lanes: ReactNode[]
  cells: Drawn[]
  around?: number[][] | null
  /** the lines with a stretch nobody recorded: from which column to which */
  gaps?: ReadonlyMap<number, [number, number]>
  axis: { at: number; text: string }[]
  legend: LegendItem[]
  rowHeight?: number
  children?: ReactNode
}) {
  const [stop, setStop] = useState(0)
  const nodes = useRef<(HTMLButtonElement | null)[]>([])
  const roll = useRef<HTMLDivElement>(null)
  const at = Math.min(stop, cells.length - 1)
  const move = (e: KeyboardEvent, i: number) => {
    const to = { ArrowRight: i + 1, ArrowDown: i + 1, ArrowLeft: i - 1, ArrowUp: i - 1, Home: 0, End: cells.length - 1 }[e.key]
    if (to === undefined) return
    e.preventDefault()
    nodes.current[Math.max(0, Math.min(cells.length - 1, to))]?.focus()
  }
  // in a narrow window the grid scrolls sideways: the cell that is open stays in sight
  const open = cells.findIndex((c) => c.current)
  const openCol = cells[open]?.col
  useEffect(() => {
    const el = roll.current
    if (el && openCol != null && el.scrollWidth > el.clientWidth) el.scrollLeft = (openCol / cols.length) * (el.scrollWidth - 98) - (el.clientWidth - 98) / 2
  }, [openCol, cols.length])
  const width = { '--cols': cols.length, '--rows': lanes.length, '--row': `${rowHeight}px` } as CSSProperties
  return (
    <>
      <div className="inv-roll" ref={roll}>
        <div className="inv-lane" style={width}>
          <div className="inv-names">
            {lanes.map((l, i) => (
              <span key={i}>{l}</span>
            ))}
          </div>
          <div className="inv-grid" role="group" aria-label={label}>
            <Canvas draw={(pen) => paintGrid(pen, cols, lanes.length, cells, around, gaps)} />
            <div className="inv-hits">
              {cols.map(
                (c, i) =>
                  c.gap && (
                    <span key={`gap${i}`} className="inv-pause" style={{ gridColumn: i + 1, gridRow: '1 / -1' }} title={`nothing of it for ${spanText(c.gap)}`}>
                      {spanText(c.gap)}
                    </span>
                  ),
              )}
              {cells.map((c, i) => (
                <button
                  key={`${c.lane} ${c.col}`}
                  ref={(el) => {
                    nodes.current[i] = el
                  }}
                  style={{ gridRow: c.lane + 1, gridColumn: `${c.col + 1} / span ${c.span}` }}
                  tabIndex={i === (open >= 0 ? open : at) ? 0 : -1}
                  aria-label={c.label}
                  aria-current={c.current ? 'true' : undefined}
                  title={c.label}
                  data-look={c.look}
                  onKeyDown={(e) => move(e, i)}
                  onFocus={() => setStop(i)}
                  onClick={c.pick}
                />
              ))}
            </div>
          </div>
        </div>
        <div className="inv-lane" style={width}>
          <span className="inv-names" />
          <div className="inv-axis">
            {axis.map((a) => (
              <span key={a.at} style={{ gridColumn: `${a.at + 1} / span 8` }}>
                {a.text}
              </span>
            ))}
          </div>
        </div>
      </div>
      <ul className="inv-key">
        {legend.map((l) => (
          <li key={l.label}>
            <i className={`k-${l.look}`} />
            {l.n != null && <b>{fmtNum(l.n)}</b>}
            {l.label}
          </li>
        ))}
        {children}
      </ul>
    </>
  )
}
const NO_GAPS: ReadonlyMap<number, [number, number]> = new Map()

const DAY_TEXT = (t: number) => fmtTs(t).split(' ')[0]

/** The whole case on one line: when each evidence file has records, and where the stories are. */
export function Strip({ density, marks }: { density: Density | null; marks: { from: number; to: number; on: boolean }[] }) {
  if (!density) return <div className="inv-strip" aria-hidden="true" />
  const { from, to, files } = density
  const label = `Records of ${files.length} evidence files, ${DAY_TEXT(from)} to ${DAY_TEXT(to)}`
  return (
    <div className="inv-strip">
      <div className="inv-lane">
        <span className="inv-names">
          <span>
            {DAY_TEXT(from)}
            <br />
            {DAY_TEXT(to)}
          </span>
        </span>
        <div title={label}>
          <Canvas
            label={label}
            draw={({ g, w, h, px }) => {
              const merge = w / px < 600 ? 2 : 1
              files.forEach(({ bins }, row) => {
                const v = Array.from({ length: bins.length / merge }, (_, x) => bins.slice(x * merge, (x + 1) * merge).reduce((a, b) => a + b, 0))
                const top = Math.max(1, ...v)
                const z = Math.max(1, Math.round(w / v.length / 4))
                const [y0, y1] = [Math.round((row * h) / files.length), Math.round(((row + 1) * h) / files.length) - Math.round(px)]
                g.fillStyle = COLOUR.line
                for (let x = 0; x < w; x += z)
                  for (let y = y0; y < y1; y += z) {
                    const n = v[Math.min(v.length - 1, Math.floor((x / w) * v.length))]
                    if (n && Math.sqrt(n / top) * 15 > BAYER[(((y / z) | 0) % 4) * 4 + (((x / z) | 0) % 4)]) g.fillRect(x, y, z, Math.min(z, y1 - y))
                  }
              })
              const X = (t: number) => ((t - from) / (to - from)) * w
              for (const m of [...marks].sort((a, b) => Number(a.on) - Number(b.on))) {
                g.fillStyle = m.on ? COLOUR.ivory : COLOUR.quiet
                const wide = Math.max(3 * px, Math.round(w / bins(files)))
                g.fillRect(Math.round(X(m.from)), 0, Math.max(wide, Math.round(X(m.to) - X(m.from))), h)
              }
            }}
          />
        </div>
      </div>
    </div>
  )
}
const bins = (files: Density['files']) => files[0]?.bins.length ?? 1

/** A mark on its own, as the grid draws it, for a list. */
export function Mark({ kind }: { kind: Kind }) {
  return (
    <svg className="inv-mark" viewBox="0 0 8 8" shapeRendering="crispEdges" aria-hidden="true">
      <path d={PIXELS[kind].map(([x, y]) => `M${x} ${y}h1v1h-1z`).join('')} />
    </svg>
  )
}
