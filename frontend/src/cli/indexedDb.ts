/**
 * IndexedDB in memory (the fake-indexeddb package), with one of its costs removed. A cursor over an
 * index finds its next record by starting again at the first record of its key and passing all those
 * already read. Every row of a case has the same `caseId`, so a walk of the case's rows took time
 * that grew with the square of their number (over four minutes on 15,000 rows). Here the cursor goes straight to
 * the record after its last one, down the tree the index is kept in; the checks of the package run
 * unchanged on what it is given.
 */
import 'fake-indexeddb/auto'
import FDBCursor from 'fake-indexeddb/lib/FDBCursor'

interface Entry {
  key: unknown
  value: unknown
}
interface Node {
  record: Entry
  left?: Node
  right?: Node
  parent?: Node
  deleted: boolean
}
interface Range {
  lower?: unknown
  upper?: unknown
}
interface Records {
  records: { _root?: Node }
  values: (range?: Range, direction?: string) => Iterable<Entry>
}
interface Cursor {
  direction: string
  source: { _rawIndex?: { records: Records } }
  /** key of the record it stands on, and that record's primary key */
  _position: unknown
  _objectStorePosition: unknown
  _iterate: (key?: unknown, primaryKey?: unknown) => unknown
}

const cmp = (a: unknown, b: unknown) => indexedDB.cmp(a, b)

/** The records of an index after (or before) one of them, in order, up to the end of the range. */
function* beyond(root: Node | undefined, from: Entry, range: Range | undefined, back: boolean): Generator<Entry> {
  const [near, far] = back ? (['right', 'left'] as const) : (['left', 'right'] as const)
  const sign = back ? -1 : 1
  let next: Node | undefined
  for (let n = root; n;) {
    const order = sign * (cmp(n.record.key, from.key) || cmp(n.record.value, from.value))
    if (order > 0) {
      next = n
      n = n[near]
    } else n = n[far]
  }
  const end = back ? range?.lower : range?.upper
  while (next) {
    if (end !== undefined && sign * cmp(next.record.key, end) > 0) return
    if (!next.deleted) yield next.record
    if (next[far]) {
      next = next[far]
      while (next![near]) next = next![near]
    } else {
      while (next!.parent && next!.parent[far] === next) next = next!.parent
      next = next!.parent
    }
  }
}

const proto = FDBCursor.prototype as unknown as Cursor
const iterate = proto._iterate
proto._iterate = function (key, primaryKey) {
  const records = this.source._rawIndex?.records
  if (!records || this._position === undefined || (this.direction !== 'next' && this.direction !== 'prev')) return iterate.call(this, key, primaryKey)
  const from = { key: this._position, value: this._objectStorePosition }
  records.values = (range, direction) => beyond(records.records._root, from, range, direction === 'prev')
  try {
    return iterate.call(this, key, primaryKey)
  } finally {
    // back to the package's own, which every other reading uses
    delete (records as Partial<Records>).values
  }
}
