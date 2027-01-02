import { expect, it } from 'vitest'
import type { StoryView } from '../data/storyDecisions'
import { recommend } from './recommend'

const view = (title: string, severity: string, hosts: [string, number][], verdict?: string) =>
  ({ story: { id: title, title, severity, confidence: 'high', steps: hosts.map(([host, ts]) => ({ host, ts })) }, call: verdict ? { verdict } : undefined }) as unknown as StoryView

it('recommends the story the analyst confirmed, else the first to reach a machine, else the worst', () => {
  const a = view('ana', 'critical', [['fs-1.corp', 20]])
  const b = view('bob', 'critical', [['FS-1.corp', 10]])
  const c = view('cid', 'low', [['fs-1.corp', 1]])
  expect(recommend([a, b, c])).toMatchObject({ view: b, why: 'It is the first to reach FS-1. The story of ana reaches the same machine later.' })
  expect(recommend([a, c])?.view).toBe(a)
  expect(recommend([a, b, view('dan', 'low', [], 'confirmed')])?.view.story.title).toBe('dan')
  expect(recommend([view('e', 'high', [], 'benign')])).toBeNull()
})
