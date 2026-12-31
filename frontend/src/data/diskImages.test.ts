import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { RemnDB, setDb, type Case } from '../db/schema'
import { useStore } from '../state/store'
import { waitForJob, type JobInfo } from './jobs'
import { apiGet, apiPost } from '../api/client'
import { registerImage, resumeImages, type Probe } from './diskImages'
import { packageCoverageIssues } from './packageCoverage'

vi.mock('./jobs', () => ({ waitForJob: vi.fn() }))
vi.mock('./engineFindings', () => ({ persistEngineFindings: vi.fn(async () => 0) }))
vi.mock('./findingsState', () => ({ autoRunAfterIngest: vi.fn() }))
vi.mock('../api/client', () => ({ apiPost: vi.fn(), apiGet: vi.fn(), API_HEADERS: {} }))

const kase = { id: 1, name: 'c', createdAt: 0, updatedAt: 0, storage: 'server', serverKey: 'k'.repeat(16), settings: {} } as unknown as Case
const probe = { path: '/evidence/host-a.E01', files: [{ name: 'host-a.E01', size: 100 }], size: 100, layout: {} } as unknown as Probe
const options = { fileSystem: false, verify: true }
const done = (jobId: string): JobInfo => ({
  id: jobId,
  kind: 'image',
  label: '',
  status: 'done',
  progress: {},
  error: null,
  log: [],
  result: { count: 7, format: 'disk-image', integrity: 'verified', sha256Server: 'cd', stats: { errors: 1 } },
})

describe('a disk image read on the server', () => {
  let db: RemnDB
  let seq = 0
  beforeEach(async () => {
    db = new RemnDB(`disk-${Math.random()}`)
    setDb(db)
    await db.cases.add(kase)
    useStore.setState({ console: [], toasts: [], jobs: [] } as never)
    vi.mocked(waitForJob).mockReset()
    vi.mocked(waitForJob).mockImplementation(async (id) => done(id))
    vi.mocked(apiGet).mockReset()
    vi.mocked(apiGet).mockResolvedValue({ evidence: [{ id: 4, status: 'done', count: 9 }] })
    vi.mocked(apiPost).mockReset()
    vi.mocked(apiPost).mockImplementation(async () => ({ jobId: `j${++seq}` }))
  })
  afterEach(async () => {
    vi.useRealTimers()
    await db.delete()
  })

  it('takes a number above those the server holds, and keeps what the job ends with', async () => {
    const id = await registerImage(kase, probe, options)
    expect(id).toBe(5)
    const [url, body] = vi.mocked(apiPost).mock.calls[0]
    expect(url).toBe(`/api/store/${kase.serverKey}/images/register`)
    expect(body).toMatchObject({ path: '/evidence/host-a.E01', evidence: { id: 5 }, options: { includeRaw: true, fileSystem: false, verify: true } })
    const e = (await db.evidence.get(5))!
    expect(e).toMatchObject({ kind: 'disk', status: 'done', count: 7, integrity: 'verified', sha256Server: 'cd' })
    expect(e.serverJob).toBeUndefined()
    // what the reader could not read of the image counts in the report, as for a package
    expect(packageCoverageIssues(e)).toHaveLength(1)
  })

  it('leaves no evidence behind when the server refuses the image', async () => {
    vi.mocked(apiPost).mockRejectedValue(new Error('not in an evidence folder'))
    await expect(registerImage(kase, probe, options)).rejects.toThrow('not in an evidence folder')
    expect(await db.evidence.count()).toBe(0)
  })

  it('keeps following when the connection drops, and reports a job that failed', async () => {
    const setNow = globalThis.setTimeout
    vi.stubGlobal('setTimeout', (f: () => void) => setNow(f, 0))
    vi.mocked(waitForJob).mockRejectedValueOnce(new TypeError('Failed to fetch')).mockRejectedValueOnce(new Error('the image cannot be opened'))
    vi.mocked(apiGet).mockResolvedValue({ evidence: [] })
    const id = await registerImage(kase, probe, options)
    vi.unstubAllGlobals()
    expect(waitForJob).toHaveBeenCalledTimes(2)
    expect(await db.evidence.get(id)).toMatchObject({ status: 'error', error: 'the image cannot be opened' })
  })

  it('takes up a job an earlier page started, once', async () => {
    const row = { id: 8, caseId: 1, name: 'host-b.E01', size: 1, kind: 'disk' as const, integrity: 'pending' as const, addedAt: 0, status: 'hashing' as const, count: 0, serverJob: 'earlier' }
    await db.evidence.add(row)
    resumeImages(kase, [row])
    resumeImages(kase, [row])
    await vi.waitFor(async () => expect((await db.evidence.get(8))!.status).toBe('done'))
    expect(waitForJob).toHaveBeenCalledTimes(1)
  })
})
