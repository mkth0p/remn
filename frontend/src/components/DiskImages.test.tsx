// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { Case } from '../db/schema'
import { useStore } from '../state/store'
import { listFolder, probeImage, registerImage, type DiskLayout } from '../data/diskImages'
import { DiskCoverage, DiskImages } from './DiskImages'

vi.mock('../data/diskImages', () => ({ listFolder: vi.fn(), probeImage: vi.fn(), registerImage: vi.fn(async () => 1) }))

const kase = { id: 1, serverKey: 'k', settings: {} } as unknown as Case
const layout: DiskLayout = {
  container: 'E01',
  size: 4096,
  stored: { md5: 'aa' },
  os: 'windows',
  hostname: 'HOST-A',
  notes: [],
  volumes: [
    { volume: 1, offset: 0, size: 2048, format: 'ntfs', reason: null, encrypted: null, system: true, mounts: ['c:'], shadowCopies: 2 },
    { volume: 2, offset: 2048, size: 2048, format: 'bitlocker', reason: 'BitLocker volume: its key is not asked for', encrypted: 'bitlocker', system: false, mounts: [] },
  ],
}
const scope = { id: 'disk', limits: ['Deleted files are not recovered.'], unavailable: null as string | null }
const meta = (s: typeof scope | null) => useStore.setState({ meta: { scopes: s ? [s] : [] } } as never)
const openPanel = () => {
  const d = screen.getByText('Add a disk image from the server').closest('details')!
  d.open = true
  fireEvent(d, new Event('toggle'))
}

beforeEach(() => {
  vi.clearAllMocks()
  vi.mocked(listFolder).mockResolvedValue({ dir: '/evidence', parent: null, truncated: false, entries: [{ name: 'host-a.E01', path: '/evidence/host-a.E01', kind: 'image', size: 4096 }] })
  vi.mocked(probeImage).mockResolvedValue({ path: '/evidence/host-a.E01', files: [{ name: 'host-a.E01', size: 4096 }], size: 4096, layout })
})
afterEach(cleanup)

describe('the disk image panel', () => {
  it('shows what is on an image before it is read into the case', async () => {
    meta(scope)
    const added = vi.fn()
    render(<DiskImages kase={kase} onAdded={added} />)
    openPanel()
    fireEvent.click(await screen.findByRole('button', { name: 'open host-a.E01' }))
    expect(await screen.findByText(/BitLocker volume: its key/)).toBeTruthy()
    expect(screen.getByText('2 shadow copies')).toBeTruthy()
    expect(registerImage).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole('button', { name: 'Read into the case' }))
    expect(vi.mocked(registerImage).mock.calls[0][2]).toEqual({ fileSystem: false, verify: true })
    expect(added).toHaveBeenCalled()
  })

  it('says why an image cannot be opened', async () => {
    meta(scope)
    vi.mocked(probeImage).mockRejectedValue(new Error('segment 2 is missing'))
    render(<DiskImages kase={kase} onAdded={() => {}} />)
    openPanel()
    fireEvent.click(await screen.findByRole('button', { name: 'open host-a.E01' }))
    expect((await screen.findByRole('alert')).textContent).toBe('host-a.E01: segment 2 is missing')
  })

  it('says what a server without an evidence folder needs, and asks it for nothing', () => {
    meta({ ...scope, unavailable: 'set FORENSIC_EVIDENCE_DIRS' })
    render(<DiskImages kase={kase} onAdded={() => {}} />)
    openPanel()
    expect(screen.getByText('set FORENSIC_EVIDENCE_DIRS')).toBeTruthy()
    expect(listFolder).not.toHaveBeenCalled()
  })
})

describe('the coverage of a disk image', () => {
  it('has a line for each volume and extractor, and can keep only the gaps', () => {
    render(
      <DiskCoverage
        stats={{
          layout,
          integrity: { status: 'mismatch', stored: { md5: 'aa' }, computed: { md5: 'bb' } },
          coverage: [
            { volume: 1, extractor: 'amcache', status: 'read', count: 12 },
            { volume: 1, extractor: 'usnjrnl', status: 'cut', count: 500_000, reason: 'stopped at 500,000 records' },
            { volume: 2, extractor: 'files', status: 'encrypted', count: 0, reason: 'BitLocker' },
          ],
        }}
      />,
    )
    expect(screen.getByText('the disk does not match the hash stored at acquisition')).toBeTruthy()
    expect(screen.getByText(/the disk gives bb/)).toBeTruthy()
    const first = screen.getByRole('table', { name: 'volume 1' })
    expect(within(first).getByText('amcache').closest('tr')!.textContent).toContain('read whole')
    fireEvent.click(screen.getByText('only what was not read whole'))
    expect(screen.queryByText('amcache')).toBeNull()
    expect(screen.getByText('usnjrnl').closest('tr')!.textContent).toContain('stopped at 500,000 records')
    expect(within(screen.getByRole('table', { name: 'volume 2' })).getByText('encrypted, not read')).toBeTruthy()
  })
})
