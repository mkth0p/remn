import { apiGet, apiPost } from '../api/client'
import { getDb, type Case, type Evidence } from '../db/schema'
import { log, toast, useStore } from '../state/store'
import { persistEngineFindings, type EngineFinding } from './engineFindings'
import { autoRunAfterIngest } from './findingsState'
import { dropCancelledImport, refreshCounts, trackImport } from './ingest'
import { waitForJob } from './jobs'
import { getSource } from './source'

/** A disk image is read by the server where it lies, in one of its evidence folders: the page only names it. */
export interface FolderEntry {
  name: string
  path: string
  kind: 'dir' | 'image'
  size?: number
}
export interface FolderListing {
  dir: string | null
  parent: string | null
  entries: FolderEntry[]
  truncated: boolean
}
export interface DiskVolume {
  volume: number
  offset: number | null
  size: number
  format: string | null
  label?: string | null
  /** why nothing in it is read */
  reason: string | null
  encrypted: string | null
  empty?: boolean
  system: boolean
  mounts: string[]
  shadowCopies?: number
}
export interface DiskLayout {
  container: string
  size: number
  stored: Record<string, string>
  os: string | null
  hostname?: string | null
  version?: string | null
  timezone?: string | null
  volumes: DiskVolume[]
  notes: string[]
}
export interface Probe {
  path: string
  files: { name: string; size: number }[]
  size: number
  layout: DiskLayout
}
export type CellStatus = 'read' | 'cut' | 'absent' | 'empty' | 'encrypted' | 'unsupported' | 'skipped' | 'error'
export interface CoverageCell {
  volume: number
  extractor: string
  status: CellStatus
  count: number
  reason?: string | null
}
export interface DiskStats {
  layout: DiskLayout | null
  coverage: CoverageCell[]
  integrity: { status?: 'verified' | 'mismatch' | 'pending' | 'none'; stored?: Record<string, string>; computed?: Record<string, string>; reason?: string }
  parts?: { name: string; size: number; sha256: string }[]
}
export interface DiskOptions {
  fileSystem: boolean
  verify: boolean
}

export const listFolder = (kase: Case, dir: string | null) => apiGet<FolderListing>(`/api/store/${kase.serverKey}/images${dir ? `?dir=${encodeURIComponent(dir)}` : ''}`)

export async function probeImage(kase: Case, path: string, signal?: AbortSignal): Promise<Probe> {
  const { jobId } = await apiPost<{ jobId: string }>(`/api/store/${kase.serverKey}/images/probe`, { path })
  return (await waitForJob(jobId, kase.serverKey!, undefined, signal)).result as unknown as Probe
}

/** What the reader said of the image, on an evidence that is one. */
export function diskStats(stats: Record<string, unknown> | undefined): DiskStats | null {
  const image = stats?.image as DiskStats | undefined
  return image && typeof image === 'object' && Array.isArray(image.coverage) ? image : null
}

const highest = async (kase: Case): Promise<number> => {
  const held = ((await getSource(kase).summary()).evidence as { id?: unknown }[] | undefined) ?? []
  return Math.max(0, ...held.map((e) => Number(e.id)).filter(Number.isFinite))
}

/** Have the server hash an image and read it into the case. Resolves with the evidence once the job ended, whichever way. */
export async function registerImage(kase: Case, probe: Probe, options: DiskOptions): Promise<number> {
  const db = getDb()
  const name = probe.files[0].name
  const row: Evidence = { caseId: kase.id!, name, size: probe.size, kind: 'disk', integrity: 'pending', addedAt: Date.now(), status: 'hashing', count: 0, analyst: kase.analyst }
  const above = await highest(kase)
  const id = await db.transaction('rw', db.evidence, async () => {
    const own = await db.evidence.add(row)
    if (own > above) return own
    await db.evidence.delete(own)
    return db.evidence.add({ ...row, id: above + 1 })
  })
  let serverJob: string
  try {
    serverJob = (
      await apiPost<{ jobId: string }>(`/api/store/${kase.serverKey}/images/register`, {
        path: probe.path,
        evidence: { id, addedAt: row.addedAt },
        options: { includeRaw: kase.settings.includeRaw !== false, ...options },
      })
    ).jobId
  } catch (e) {
    await db.evidence.delete(id)
    throw e
  }
  await db.evidence.update(id, { serverJob })
  log('info', `[${name}] evidence #${id} (disk image), read in place on the server`)
  await follow(kase, { ...row, id, serverJob })
  return id
}

interface ImageResult {
  count?: number
  stats?: Record<string, unknown>
  format?: string
  integrity?: Evidence['integrity']
  sha256Server?: string
  seconds?: number
  findings?: EngineFinding[]
}

const followed = new Set<string>()

/** Show the progress of a job of this evidence and keep what it ends with. */
async function follow(kase: Case, evidence: Evidence): Promise<void> {
  const { id, name } = evidence
  const serverJob = evidence.serverJob!
  if (followed.has(serverJob)) return
  followed.add(serverJob)
  const db = getDb()
  const { jobId, signal, done } = trackImport()
  const show = useStore.getState().upsertJob
  show({ id: jobId, evidenceId: id!, name, kind: 'disk', phase: 'hashing', progress: 0, rows: 0, bytes: evidence.size, startedAt: Date.now() })
  try {
    const job = await patiently(
      serverJob,
      kase.serverKey!,
      (j) => {
        const p = j.progress as { phase?: string; read?: number; bytes?: number; rows?: number }
        if (p.phase === 'hashing') show({ id: jobId, phase: 'hashing', progress: Number(p.read ?? 0) / Math.max(1, Number(p.bytes ?? 1)) })
        else if (p.phase) show({ id: jobId, phase: 'parsing', rows: Number(p.rows ?? 0) })
      },
      signal,
    )
    const r = (job.result ?? {}) as ImageResult
    await db.evidence.update(id!, { status: 'done', count: r.count ?? 0, stats: r.stats, format: r.format, integrity: r.integrity ?? 'pending', sha256Server: r.sha256Server, serverJob: undefined })
    if (r.findings?.length) await persistEngineFindings(kase.id!, id!, String(r.findings[0].engine ?? 'hayabusa'), r.findings)
    show({ id: jobId, phase: 'done', rows: r.count ?? 0, progress: 1 })
    log('ok', `[${name}] ${r.count} rows read from the image in ${r.seconds ?? '?'} s, SHA-256 ${r.sha256Server}`)
    if (r.integrity === 'mismatch') toast('err', `${name}: the disk in the image does not match the hash its acquisition stored in it`, 0)
    else toast('ok', `${name}: ${(r.count ?? 0).toLocaleString('en-US')} rows read from the image`)
  } catch (e) {
    if (signal.aborted) return await dropCancelledImport({ name }, kase, id!, jobId, { serverJob })
    const error = (e as Error).message || String(e)
    // what was read before the job stopped is on the server, with its coverage
    const held = await onServer(kase, id!)
    await db.evidence.update(id!, held?.status === 'done' ? { ...held, serverJob: undefined } : { ...held, status: 'error', error, serverJob: undefined })
    show({ id: jobId, phase: 'error', error })
    log('err', `[${name}] ${error}`)
    toast('err', `${name}: ${error}`, 0)
  } finally {
    done()
    setTimeout(() => useStore.getState().removeJob(jobId), 4000)
    void refreshCounts(kase)
    autoRunAfterIngest(kase)
  }
}

/** Follow a job through a connection that drops: it runs for hours, and the server does not need the page. */
async function patiently(...args: Parameters<typeof waitForJob>): ReturnType<typeof waitForJob> {
  for (let left = 60; ; left--) {
    try {
      return await waitForJob(...args)
    } catch (e) {
      // fetch throws a TypeError when no answer came; an answer that says no is another error
      if (!(e instanceof TypeError) || left <= 0) throw e
      await new Promise((r) => setTimeout(r, 5000))
    }
  }
}

/** What the server's own record of the evidence says, for a job this page lost sight of. */
async function onServer(kase: Case, id: number): Promise<Partial<Evidence> | undefined> {
  try {
    const list = ((await getSource(kase).summary()).evidence as (Partial<Evidence> & { id?: number })[] | undefined) ?? []
    const e = list.find((x) => Number(x.id) === id)
    if (!e) return undefined
    return { status: e.status === 'done' ? 'done' : 'error', count: e.count ?? 0, stats: e.stats, format: e.format, sha256Server: e.sha256Server }
  } catch {
    return undefined
  }
}

/** Take up the jobs an earlier page started: an image takes hours, and the server goes on without the page. */
export function resumeImages(kase: Case, evidence: Evidence[]): void {
  for (const e of evidence) if (e.kind === 'disk' && e.serverJob && !['done', 'error'].includes(e.status)) void follow(kase, e)
}
