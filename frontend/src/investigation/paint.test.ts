import { expect, it } from 'vitest'
import type { StoryStep } from '../data/stories'
import type { Citation } from './contract'
import { stepsCited } from './paint'

const step = (id: string, ts: number, refs = [id]) => ({ id, refs, ts, tsEnd: ts + 5000 }) as StoryStep
const cite = (over: Partial<Citation>) => ({ source: 'events', label: '', addedAt: 0, ...over }) as Citation

it('finds the steps citations point at, and not another record that took the same number', () => {
  const steps = [step('event:1', 10_000, ['event:1', 'event:4']), step('mail:1', 90_000)]
  expect(stepsCited([cite({ rowId: 4, ts: 14_000 }), cite({ rowId: 1 }), cite({ source: 'mails', rowId: 1, ts: 90_000 })], steps)).toEqual(['event:1', 'mail:1'])
  expect(stepsCited([cite({ rowId: 1, ts: 900_000 }), cite({ rowId: 9 }), cite({ source: 'findings', rowId: 1 })], steps)).toEqual([])
})
