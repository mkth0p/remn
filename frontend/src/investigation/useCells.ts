import { useEffect, useState } from 'react'
import { getSource } from '../data/source'
import type { StoryStep } from '../data/stories'
import { refRow } from '../data/stories'
import { getDb, type Case } from '../db/schema'
import { log, useImportsFinished } from '../state/store'
import { laneOf, type CellRow, type Grid } from './cells'

const IDS = 400
const NO_ROWS: ReadonlyMap<string, CellRow> = new Map()
const words = (row: object) => JSON.stringify({ ...row, raw: undefined }).toLowerCase()

async function readRows(kase: Case, steps: StoryStep[], signal: AbortSignal): Promise<Map<string, CellRow>> {
  const source = getSource(kase)
  const ids = { events: [] as number[], mails: [] as number[] }
  for (const s of steps) {
    const r = refRow(s.id)
    if (r) ids[r.source].push(r.id)
  }
  const out = new Map<string, CellRow>()
  for (const kind of ['events', 'mails'] as const)
    for (let i = 0; i < ids[kind].length; i += IDS) {
      const filter = { conditions: [{ field: 'id', op: 'in' as const, value: ids[kind].slice(i, i + IDS) }] }
      if (kind === 'events') {
        const { rows } = await source.searchEvents(filter, IDS, signal, true)
        for (const r of rows)
          out.set(`event:${r.id}`, {
            channel: (r.channel as string | null) ?? null,
            eventId: typeof r.eventId === 'number' ? r.eventId : null,
            operation: (r.operation as string | null) ?? null,
            text: words(r),
          })
      } else {
        const { rows } = await source.searchMails(filter, IDS, signal)
        for (const r of rows) out.set(`mail:${r.id}`, { channel: null, eventId: null, operation: null, text: words(r) })
      }
    }
  return out
}

/** The first record of each of these steps; empty until they are read. */
export function useRows(kase: Case | null, steps: StoryStep[]): ReadonlyMap<string, CellRow> {
  const [read, setRead] = useState<{ of: StoryStep[]; rows: ReadonlyMap<string, CellRow> } | null>(null)
  useEffect(() => {
    if (!kase || !steps.length) return
    const stop = new AbortController()
    readRows(kase, steps, stop.signal)
      .then((rows) => !stop.signal.aborted && setRead({ of: steps, rows }))
      .catch((e: Error) => !stop.signal.aborted && log('err', `the records of the story were not read: ${e.message}`))
    return () => stop.abort()
  }, [kase, steps])
  return read?.of === steps ? read.rows : NO_ROWS
}

/** under this unit a column holds few enough records to be worth drawing what else went on */
const AROUND_UNIT = 3_600_000
const AROUND_LANES = 10

/** The other records of each line, by column: what went on around the story's own. */
export function useAround(kase: Case | null, grid: Grid, steps: StoryStep[], rows: ReadonlyMap<string, CellRow>): number[][] | null {
  const [found, setFound] = useState<{ of: Grid; counts: number[][] } | null>(null)
  useEffect(() => {
    if (!kase || !rows.size || grid.unit > AROUND_UNIT) return
    const stop = new AbortController()
    const source = getSource(kase)
    const lanes = new Map<string, { mail: boolean; channels: Set<string>; host: string | null; cloud: boolean }>()
    for (const s of steps) {
      const row = rows.get(s.id)
      const name = laneOf(s, row)
      if (!grid.lanes.includes(name)) continue
      const l = lanes.get(name) ?? { mail: s.source === 'mails', channels: new Set<string>(), host: s.host, cloud: s.origin === 'cloud' }
      if (row?.channel) l.channels.add(row.channel)
      lanes.set(name, l)
    }
    const from = grid.cols[0].t
    const to = grid.cols[grid.cols.length - 1].t + grid.unit - 1
    const colOf = (t: number) => {
      let i = grid.cols.length - 1
      while (i >= 0 && grid.cols[i].t > t) i--
      return i >= 0 && !grid.cols[i].gap ? i : -1
    }
    void (async () => {
      const counts = grid.lanes.map(() => grid.cols.map(() => 0))
      for (const [name, l] of [...lanes].slice(0, AROUND_LANES)) {
        if (!l.mail && !l.channels.size) continue
        const filter = {
          timeRange: { from, to },
          conditions: l.mail
            ? []
            : [{ field: 'channel', op: 'in' as const, value: [...l.channels] }, ...(l.cloud || !l.host ? [] : [{ field: 'computer', op: 'contains' as const, value: l.host.split('.')[0] }])],
        }
        const at = grid.lanes.indexOf(name)
        for (const b of await (l.mail ? source.timelineMails(filter, 'minute', stop.signal) : source.timelineEvents(filter, 'minute', stop.signal))) {
          const c = colOf(b.t)
          if (c >= 0) counts[at][c] += b.count
        }
      }
      // the story's own are drawn for themselves
      for (const c of grid.cells) counts[c.lane][c.col] = Math.max(0, counts[c.lane][c.col] - c.items.reduce((n, s) => n + s.count, 0))
      if (!stop.signal.aborted) setFound({ of: grid, counts })
    })().catch((e: Error) => !stop.signal.aborted && log('err', `what went on around the story was not read: ${e.message}`))
    return () => stop.abort()
  }, [kase, grid, steps, rows])
  return found?.of === grid ? found.counts : null
}

export interface Density {
  from: number
  to: number
  /** the records of each evidence file, in equal slices of the case's time */
  files: { name: string; bins: number[] }[]
}
const BINS = 168
const FILES = 8
const HOUR = 3_600_000
/** scanned once for a case as it is: the strip comes back at once with the page */
const kept = new Map<string, Density>()

/** When each evidence file has records, over the whole case. */
export function useDensity(kase: Case | null): Density | null {
  const imported = useImportsFinished()
  const key = kase ? `${kase.id}|${imported}` : ''
  const [density, setDensity] = useState<{ key: string; value: Density } | null>(null)
  useEffect(() => {
    if (!kase || kept.has(key)) return
    const stop = new AbortController()
    const source = getSource(kase)
    void (async () => {
      const files = (await getDb().evidence.where('caseId').equals(kase.id!).toArray())
        .filter((e) => e.status === 'done' && e.count)
        .sort((a, b) => b.count - a.count)
        .slice(0, FILES)
      const read: { name: string; at: { t: number; count: number }[] }[] = []
      for (const e of files) {
        const filter = { conditions: [{ field: 'evidenceId', op: 'eq' as const, value: e.id }] }
        const [events, mails] = [await source.timelineEvents(filter, 'hour', stop.signal), await source.timelineMails(filter, 'hour', stop.signal)]
        read.push({ name: e.name, at: [...events, ...mails] })
      }
      const all = read.flatMap((f) => f.at).sort((a, b) => a.t - b.t)
      if (!all.length || stop.signal.aborted) return
      // a few records with a clock that was wrong would push the rest into a corner
      const total = all.reduce((n, b) => n + b.count, 0)
      const at = (share: number) => {
        let n = 0
        return all.find((b) => (n += b.count) >= total * share)?.t ?? all[all.length - 1].t
      }
      const from = at(0.002)
      const to = Math.max(from, at(0.998)) + HOUR
      const value: Density = {
        from,
        to,
        files: read.map((f) => {
          const bins = Array.from({ length: BINS }, () => 0)
          for (const b of f.at) if (b.t >= from && b.t < to) bins[Math.floor(((b.t - from) / (to - from)) * BINS)] += b.count
          return { name: f.name, bins }
        }),
      }
      kept.set(key, value)
      setDensity({ key, value })
    })().catch((e: Error) => !stop.signal.aborted && log('err', `the records of the case were not counted: ${e.message}`))
    return () => stop.abort()
  }, [kase, key])
  return kept.get(key) ?? (density?.key === key ? density.value : null)
}
