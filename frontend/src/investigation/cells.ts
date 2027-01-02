import type { StoryStep } from '../data/stories'
import { fmtTs } from '../util/format'

/**
 * The records of a story as a grid (docs/investigation.md): a line for each log it reads, a column for
 * each stretch of time, a cell where the story has a record. Pure: the drawing is CellGrid.tsx.
 */

/** The marks: 8 by 8 pixels, a byte a line. */
const MARKS = {
  mail: 'ffc3a599818181ff',
  login: '3c24247e7e667e7e',
  fail: '00667e3c3c7e6600',
  net: '183c7e18187e3c18',
  file: 'f88c8682828282fe',
  run: '80c0603060c08f0f',
  task: '3c4291919d81423c',
  service: '5a7ee7c3c3e77e5a',
  read: '003c429999423c00',
  av: '187e7e7e7e3c3c18',
  wipe: 'ff81bd0000bd81ff',
  rule: 'ffff7e3c18181818',
  forward: '080cfefffffe0c08',
  app: '6666ffff7e3c1818',
  other: '007e7e66667e7e00',
} as const
export type Kind = keyof typeof MARKS
const ROWS = Object.fromEntries(Object.entries(MARKS).map(([k, hex]) => [k, hex.match(/../g)!.map((b) => parseInt(b, 16))])) as Record<Kind, number[]>
/** The filled pixels of a mark, as [x, y] from 0 to 7. */
export const PIXELS = Object.fromEntries(
  Object.entries(ROWS).map(([k, rows]) => [k, rows.flatMap((b, y) => [0, 1, 2, 3, 4, 5, 6, 7].filter((x) => b & (128 >> x)).map((x) => [x, y] as const))]),
) as Record<Kind, (readonly [number, number])[]>

/** What the grid needs of a step's first record; a step is drawn without it until it is read. */
export interface CellRow {
  channel: string | null
  eventId: number | null
  operation: string | null
  /** everything the record says, in lower case, for the search */
  text: string
}

const SYSMON: Record<number, Kind> = { 1: 'run', 3: 'net', 11: 'file', 15: 'file', 22: 'net', 23: 'file' }
const WINDOWS: Record<number, Kind> = {
  4624: 'login',
  4648: 'login',
  4768: 'login',
  4769: 'login',
  4776: 'login',
  4625: 'fail',
  4771: 'fail',
  4688: 'run',
  4103: 'run',
  4104: 'run',
  4698: 'task',
  4702: 'task',
  7045: 'service',
  4697: 'service',
  1102: 'wipe',
  104: 'wipe',
  1116: 'av',
  1117: 'av',
  5140: 'file',
  5145: 'file',
}
const SAID: [RegExp, Kind][] = [
  [/inboxrule/i, 'rule'],
  [/forward|set-mailbox/i, 'forward'],
  [/mailitemsaccessed/i, 'read'],
  [/consent|oauth|service principal|application/i, 'app'],
  [/fail|locked out/i, 'fail'],
  [/log(?:ged)?[- ]?(?:on|in)\b|signed in|sign-in/i, 'login'],
  [/download|upload|file/i, 'file'],
]

/** What a step is, for its mark: from its record when it is read, else from how the story words it. */
export function kindOf(step: Pick<StoryStep, 'source' | 'title'>, row?: CellRow): Kind {
  if (step.source === 'mails') return 'mail'
  const id = row?.eventId
  if (id != null) {
    const k = /sysmon/i.test(row!.channel ?? '') ? SYSMON[id] : WINDOWS[id]
    if (k) return k
  }
  const said = `${row?.operation ?? ''} ${step.title}`
  return SAID.find(([re]) => re.test(said))?.[1] ?? 'other'
}

const LOGS: [RegExp, string][] = [
  [/sysmon/i, 'Sysmon'],
  [/powershell/i, 'PowerShell'],
  [/windows defender/i, 'Defender'],
  [/taskscheduler/i, 'Task Scheduler'],
  [/terminalservices|remotedesktop/i, 'Remote Desktop'],
]
const CLOUD: [RegExp, string][] = [
  [/entra sign ?in/i, 'Entra sign-ins'],
  [/entra audit/i, 'Entra audit log'],
  [/messagetrace/i, 'Message trace'],
]
export const hostName = (h: string) => (/^[\d.]+$|:/.test(h) ? h : h.split('.')[0].toUpperCase())

/** The line a step is drawn on: its host and log, or the service it happened in. */
export function laneOf(step: Pick<StoryStep, 'source' | 'origin' | 'host'>, row?: CellRow): string {
  if (step.source === 'mails') return 'Mail'
  const channel = row?.channel ?? ''
  if (step.origin === 'cloud') return CLOUD.find(([re]) => re.test(channel))?.[1] ?? (channel ? 'M365 audit log' : 'Cloud')
  const log = LOGS.find(([re]) => re.test(channel))?.[1] ?? channel.replace(/^Microsoft-Windows-/, '').split('/')[0]
  return [step.host ? hostName(step.host) : 'Unnamed host', log].filter(Boolean).join(' ')
}

const MIN = 60_000
const HOUR = 60 * MIN
const DAY = 24 * HOUR
const UNITS = [MIN, 2 * MIN, 5 * MIN, 10 * MIN, 30 * MIN, HOUR, 3 * HOUR, 6 * HOUR, 12 * HOUR, DAY, 2 * DAY, 7 * DAY, 30 * DAY, 90 * DAY, 365 * DAY]
export const COLS_MAX = 64
/** the empty columns drawn as they are; more in a row become one that says how long */
const EMPTY_MAX = 6

export interface Col {
  /** where it starts; for a pause, where the pause does */
  t: number
  /** a pause: how long nothing of the story happened */
  gap?: number
}
export interface Cell<T> {
  lane: number
  col: number
  span: number
  items: T[]
}

/** Columns for these times: the finest unit that fits, long pauses closed up. */
export function columns(times: number[], max = COLS_MAX): { unit: number; cols: Col[]; colOf: (t: number) => number } {
  const make = (unit: number) => {
    const used = [...new Set(times.map((t) => Math.floor(t / unit)))].sort((a, b) => a - b)
    const cols: Col[] = []
    used.forEach((b, i) => {
      const empty = i ? b - used[i - 1] - 1 : 0
      if (empty > EMPTY_MAX) cols.push({ t: (used[i - 1] + 1) * unit, gap: empty * unit })
      else for (let e = b - empty; e < b; e++) cols.push({ t: e * unit })
      cols.push({ t: b * unit })
    })
    return cols
  }
  let unit = UNITS[0]
  let cols: Col[] = []
  for (unit of UNITS) {
    cols = make(unit)
    if (cols.length <= max) break
  }
  const at = new Map(cols.flatMap((c, i) => (c.gap ? [] : [[c.t, i] as const])))
  return { unit, cols, colOf: (t) => at.get(Math.floor(t / unit) * unit) ?? -1 }
}

export const LANES_MAX = 10

export interface Grid {
  unit: number
  cols: Col[]
  lanes: string[]
  cells: Cell<StoryStep>[]
}

/** The grid of a story: its steps in cells, the least used logs together on a last line. */
export function gridOf(steps: StoryStep[], rows: ReadonlyMap<string, CellRow>): Grid {
  const { unit, cols, colOf } = columns(steps.map((s) => s.ts))
  const named = steps.map((s) => laneOf(s, rows.get(s.id)))
  const uses = new Map<string, number>()
  for (const l of named) uses.set(l, (uses.get(l) ?? 0) + 1)
  const own = new Set(
    uses.size <= LANES_MAX
      ? uses.keys()
      : [...uses]
          .sort((a, b) => b[1] - a[1])
          .slice(0, LANES_MAX - 1)
          .map(([l]) => l),
  )
  const OTHER = 'Other logs'
  const lane = named.map((l) => (own.has(l) ? l : OTHER))
  // mail, the services, then the hosts as the story reaches them, each host's logs together
  const place = (i: number) => (steps[i].source === 'mails' ? 'a' : steps[i].origin === 'cloud' ? 'b' : `c${String(firstAt.get(steps[i].host ?? '')).padStart(16, '0')}`)
  const firstAt = new Map<string, number>()
  for (const s of steps) if (!firstAt.has(s.host ?? '')) firstAt.set(s.host ?? '', s.ts)
  const order = new Map<string, string>()
  lane.forEach((l, i) => {
    const p = l === OTHER ? 'z' : place(i)
    if (!order.has(l) || p < order.get(l)!) order.set(l, p)
  })
  const lanes = [...order].sort((a, b) => (a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0)).map(([l]) => l)
  const byPlace = new Map<string, Cell<StoryStep>>()
  steps.forEach((s, i) => {
    const at = { lane: lanes.indexOf(lane[i]), col: colOf(s.ts) }
    const key = `${at.lane}|${at.col}`
    const cell = byPlace.get(key)
    if (cell) cell.items.push(s)
    else byPlace.set(key, { ...at, span: 1, items: [s] })
  })
  const cells = [...byPlace.values()].sort((a, b) => a.col - b.col || a.lane - b.lane)
  // a step of many records reads as long as it lasted, where nothing else is in the way
  for (const c of cells) {
    const end = Math.max(...c.items.map((s) => s.tsEnd))
    while (c.col + c.span < cols.length && !cols[c.col + c.span].gap && cols[c.col + c.span].t <= end && !byPlace.has(`${c.lane}|${c.col + c.span}`)) c.span++
  }
  return { unit, cols, lanes, cells }
}

export interface StoryTimes {
  id: string
  /** each step's offset from the story's first record, and what it says */
  marks: { at: number; kind: Kind }[]
}
/**
 * How many of a story's steps fall on the same minute after its start, and do the same thing, in
 * every story of the longest list that shares most of them: attacks run from one script do.
 */
export function sameSchedule(stories: StoryTimes[]): { ids: string[]; shared: number } | null {
  const keys = stories.map((s) => new Set(s.marks.map((m) => `${Math.round(m.at / MIN)}|${m.kind}`)))
  let best: { ids: string[]; shared: number } | null = null
  for (let i = 0; i < stories.length; i++) {
    if (keys[i].size < 4) continue
    const like = keys.flatMap((k, j) => (j === i || (k.size >= 4 && [...k].filter((x) => keys[i].has(x)).length >= Math.min(k.size, keys[i].size) * 0.6) ? [j] : []))
    if (like.length < 2 || (best && like.length <= best.ids.length)) continue
    const shared = [...keys[i]].filter((x) => like.every((j) => keys[j].has(x))).length
    if (shared >= 3) best = { ids: like.map((j) => stories[j].id), shared }
  }
  return best
}

const AXIS = 6
/** Times under a grid, far enough apart to read: the day with the first of each. */
export function timeAxis(cols: Col[], unit: number): { at: number; text: string }[] {
  const every = Math.max(8, Math.ceil(cols.length / AXIS))
  const out: { at: number; text: string }[] = []
  let day = ''
  for (let i = 0; i < cols.length; i++) {
    if (cols[i].gap || (out.length && i - out[out.length - 1].at < every && !(cols[i - 1]?.gap && i - out[out.length - 1].at >= 8))) continue
    if (cols.length - i < 4) break
    const [date, time = ''] = fmtTs(cols[i].t).split(' ')
    out.push({ at: i, text: unit >= 86_400_000 ? date : date === day ? time.slice(0, 5) : `${date} ${time.slice(0, 5)}` })
    day = date
  }
  return out
}
