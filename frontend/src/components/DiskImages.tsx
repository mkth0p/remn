import { useEffect, useRef, useState } from 'react'
import type { Case } from '../db/schema'
import { listFolder, probeImage, registerImage, type CellStatus, type DiskLayout, type DiskStats, type FolderListing, type Probe } from '../data/diskImages'
import { toast, useStore } from '../state/store'
import { fmtBytes, fmtNum } from '../util/format'
import { Badge, Spinner, Toggle } from './ui'

const SEV: Record<CellStatus, string> = { read: 'ok', cut: 'medium', absent: 'info', empty: 'info', encrypted: 'high', unsupported: 'medium', skipped: 'info', error: 'critical' }
const SAYS: Record<CellStatus, string> = {
  read: 'read whole',
  cut: 'read in part',
  absent: 'not on this disk',
  empty: 'nothing to read',
  encrypted: 'encrypted, not read',
  unsupported: 'not read',
  skipped: 'left out by the options',
  error: 'failed',
}

/** Add a disk image that lies in an evidence folder of the server: choose it, see what is on it, read it into the case. */
export function DiskImages({ kase, onAdded }: { kase: Case; onAdded: () => void }) {
  const scope = useStore((s) => s.meta)?.scopes?.find((s) => s.id === 'disk')
  const [open, setOpen] = useState(false)
  const [folder, setFolder] = useState<FolderListing | null>(null)
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')
  const [probe, setProbe] = useState<Probe | null>(null)
  const [fileSystem, setFileSystem] = useState(false)
  const [verify, setVerify] = useState(true)
  const running = useRef<AbortController | null>(null)
  useEffect(() => () => running.current?.abort(), [])
  if (!scope) return null

  const go = async (dir: string | null) => {
    setError('')
    setProbe(null)
    try {
      setFolder(await listFolder(kase, dir))
    } catch (e) {
      setError((e as Error).message)
    }
  }
  const look = async (path: string, name: string) => {
    setError('')
    setProbe(null)
    setBusy(name)
    const ctrl = new AbortController()
    running.current = ctrl
    try {
      setProbe(await probeImage(kase, path, ctrl.signal))
    } catch (e) {
      if (!ctrl.signal.aborted) setError(`${name}: ${(e as Error).message}`)
    } finally {
      setBusy('')
    }
  }
  const add = () => {
    const chosen = probe!
    setProbe(null)
    setOpen(false)
    registerImage(kase, chosen, { fileSystem, verify }).catch((e: Error) => toast('err', `${chosen.files[0].name}: ${e.message}`, 0))
    onAdded()
  }
  return (
    <details
      className="card"
      open={open}
      onToggle={(e) => {
        const now = e.currentTarget.open
        setOpen(now)
        if (now && !folder && !scope.unavailable) void go(null)
      }}
    >
      <summary style={{ cursor: 'pointer' }}>Add a disk image from the server</summary>
      <div className="col" style={{ gap: 10, marginTop: 10 }}>
        {scope.unavailable ? (
          <div className="hint">{scope.unavailable}</div>
        ) : (
          <>
            <div className="hint">The image is read where it lies on the server and never written to: E01, raw, VMDK, VHD, VHDX, QCOW2, VDI or ISO. Choose the first file of a split image.</div>
            {folder && (
              <div className="col" style={{ gap: 4 }}>
                <div className="row small mono">
                  {folder.dir && (
                    <button className="btn xs" onClick={() => go(folder.parent)}>
                      up
                    </button>
                  )}
                  <span style={{ overflowWrap: 'anywhere' }}>{folder.dir ?? 'evidence folders'}</span>
                </div>
                <div style={{ maxHeight: 260, overflow: 'auto' }}>
                  <table className="table">
                    <tbody>
                      {folder.entries.map((e) => (
                        <tr key={e.path}>
                          <td className="mono" style={{ overflowWrap: 'anywhere' }}>
                            {e.name}
                          </td>
                          <td>{e.kind === 'image' ? fmtBytes(e.size ?? 0) : ''}</td>
                          <td style={{ textAlign: 'right' }}>
                            <button className="btn xs" disabled={!!busy} onClick={() => (e.kind === 'dir' ? go(e.path) : look(e.path, e.name))} aria-label={`open ${e.name}`}>
                              open
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  {!folder.entries.length && <div className="hint">No folder and no disk image here.</div>}
                  {folder.truncated && <div className="hint">Only the first {fmtNum(folder.entries.length)} entries are shown.</div>}
                </div>
              </div>
            )}
            {busy && (
              <div className="row" role="status">
                <Spinner /> <span className="small">opening {busy}</span>
              </div>
            )}
            {error && (
              <div role="alert" className="small" style={{ color: 'var(--danger)' }}>
                {error}
              </div>
            )}
            {probe && (
              <div className="col" style={{ gap: 10 }}>
                <h3>{probe.files[0].name}</h3>
                <LayoutTable layout={probe.layout} files={probe.files.length} size={probe.size} />
                <Toggle on={fileSystem} onChange={setFileSystem} label="also read the $MFT and the USN journal (up to 500,000 records each, slow on a large volume)" />
                {Object.keys(probe.layout.stored).length > 0 && <Toggle on={verify} onChange={setVerify} label="read the whole disk again and compare it with the hash stored at acquisition" />}
                <div className="row">
                  <button className="btn primary" onClick={add}>
                    Read into the case
                  </button>
                  <button className="btn" onClick={() => setProbe(null)}>
                    Cancel
                  </button>
                </div>
              </div>
            )}
            <details>
              <summary className="small dim" style={{ cursor: 'pointer' }}>
                what a disk image cannot show
              </summary>
              <ul className="small">
                {scope.limits.map((l) => (
                  <li key={l}>{l}</li>
                ))}
              </ul>
            </details>
          </>
        )}
      </div>
    </details>
  )
}

function LayoutTable({ layout, files, size }: { layout: DiskLayout; files: number; size: number }) {
  const system = [layout.os, layout.version, layout.hostname].filter(Boolean).join(' · ')
  return (
    <>
      <div className="small">
        {layout.container} · {files > 1 ? `${files} files, ` : ''}
        {fmtBytes(size)} · disk of {fmtBytes(layout.size)} · {system || 'no operating system recognised: its volumes are listed file by file'}
      </div>
      <div style={{ overflowX: 'auto' }}>
        <table className="table">
          <thead>
            <tr>
              <th>volume</th>
              <th>size</th>
              <th>file system</th>
              <th>label</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {layout.volumes.map((v) => (
              <tr key={v.volume}>
                <td>{v.volume}</td>
                <td>{fmtBytes(v.size)}</td>
                <td>{v.format ?? '?'}</td>
                <td>{v.label ?? ''}</td>
                <td>
                  {v.system && <Badge sev="ok">operating system</Badge>}
                  {v.encrypted && <Badge sev="high">encrypted</Badge>}
                  {!!v.shadowCopies && <Badge sev="medium">{v.shadowCopies} shadow copies</Badge>}
                  <span className="small"> {v.reason ?? ''}</span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {layout.notes.length > 0 && (
        <details>
          <summary className="small dim" style={{ cursor: 'pointer' }}>
            {layout.notes.length} note(s) of the reader
          </summary>
          {layout.notes.map((n, i) => (
            <div key={i} className="small mono" style={{ overflowWrap: 'anywhere' }}>
              {n}
            </div>
          ))}
        </details>
      )}
    </>
  )
}

const SAID: Record<string, [string, string]> = {
  verified: ['ok', 'the disk matches the hash stored at acquisition'],
  mismatch: ['critical', 'the disk does not match the hash stored at acquisition'],
  pending: ['info', 'not compared with the hash stored at acquisition'],
  none: ['info', 'the image stores no hash to compare the disk with'],
}

/** What was read of a disk image: for each volume, each artifact, how far it was read and why not further. */
export function DiskCoverage({ stats }: { stats: DiskStats }) {
  const [gaps, setGaps] = useState(false)
  const volumes = [...new Set(stats.coverage.map((c) => c.volume))].sort((a, b) => a - b)
  const [sev, said] = SAID[stats.integrity.status ?? 'none']
  const hashes = Object.entries(stats.integrity.stored ?? {})
  return (
    <section className="col" style={{ gap: 10 }}>
      <h3>Disk image coverage</h3>
      {stats.layout && <LayoutTable layout={stats.layout} files={stats.parts?.length ?? 1} size={(stats.parts ?? []).reduce((n, p) => n + p.size, 0) || stats.layout.size} />}
      <div className="small">
        <Badge sev={sev}>{said}</Badge> {stats.integrity.status === 'pending' && stats.integrity.reason}
        {hashes.map(([k, v]) => (
          <div key={k} className="mono">
            {k} {v}
            {stats.integrity.computed?.[k] && stats.integrity.computed[k] !== v ? `, and the disk gives ${stats.integrity.computed[k]}` : ''}
          </div>
        ))}
      </div>
      <Toggle on={gaps} onChange={setGaps} label="only what was not read whole" />
      {volumes.map((v) => {
        const cells = stats.coverage.filter((c) => c.volume === v && (!gaps || !['read', 'absent', 'empty'].includes(c.status)))
        if (!cells.length) return null
        return (
          <div key={v} style={{ overflowX: 'auto' }}>
            <table className="table" aria-label={`volume ${v}`}>
              <thead>
                <tr>
                  <th style={{ width: '30%' }}>volume {v}</th>
                  <th style={{ width: 150 }}>status</th>
                  <th style={{ width: 90 }}>rows</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {cells.map((c) => (
                  <tr key={c.extractor}>
                    <td>{c.extractor}</td>
                    <td>
                      <Badge sev={SEV[c.status]}>{SAYS[c.status] ?? c.status}</Badge>
                    </td>
                    <td>{fmtNum(c.count)}</td>
                    <td className="small">{c.reason ?? ''}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )
      })}
      {(stats.parts?.length ?? 0) > 1 && (
        <details>
          <summary className="small dim" style={{ cursor: 'pointer' }}>
            the {stats.parts!.length} files of the image
          </summary>
          {stats.parts!.map((p) => (
            <div key={p.name} className="small mono">
              {p.name} · {fmtBytes(p.size)} · {p.sha256}
            </div>
          ))}
        </details>
      )}
    </section>
  )
}
