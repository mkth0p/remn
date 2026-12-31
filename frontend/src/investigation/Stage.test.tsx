// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import type { StoryStep } from '../data/stories'
import type { Paint, Subject } from './contract'
import { Stage } from './Stage'

afterEach(cleanup)
const step = (id: number, title: string) =>
  ({
    id: `event:${id}`,
    refs: [`event:${id}`, `event:${id}0`],
    source: 'events',
    origin: 'host',
    ts: id * 60_000,
    tsEnd: id * 60_000,
    title,
    host: 'ws-1',
    phase: 'execution',
    severity: 'high',
    findings: [{}],
  }) as unknown as StoryStep
const steps = [step(1, 'a mail came'), step(2, 'a program ran'), step(3, 'a file left')]
const view = (id: string) => ({ story: { id, title: id, headline: `what happened on ${id}`, start: 0, end: 60_000, records: 3, hosts: ['ws-1'], severity: 'high', confidence: 'high', steps } })
const one = view('s1')
const subject = (over: object = {}) => ({ kase: { id: 1 }, story: one, stories: [one, view('s2')], result: null, identities: [], ...over }) as unknown as Subject
const openRecord = vi.fn()
const onChoose = vi.fn()
const stage = (over: Partial<Parameters<typeof Stage>[0]> = {}) => (
  <Stage subject={subject()} steps={steps} paint={null} compact={false} ready working={null} current={null} onChoose={onChoose} openRecord={openRecord} {...over}>
    {null}
  </Stage>
)

it('says the step reached with the keyboard, and opens its record', () => {
  render(stage())
  const nodes = screen.getAllByRole('button')
  // one stop for the Tab key, the arrows go from step to step
  expect(nodes.map((n) => n.tabIndex)).toEqual([0, -1, -1])
  expect(screen.getByText('what happened on s1')).toBeTruthy()
  nodes[0].focus()
  fireEvent.keyDown(nodes[0], { key: 'ArrowRight' })
  expect(document.activeElement).toBe(nodes[1])
  expect(screen.getByText('a program ran')).toBeTruthy()
  fireEvent.keyDown(nodes[1], { key: 'End' })
  fireEvent.keyDown(nodes[2], { key: 'ArrowRight' })
  expect(document.activeElement).toBe(nodes[2])
  fireEvent.click(nodes[2])
  expect(openRecord).toHaveBeenCalledWith('event:3')
})

it('marks what the open part says of the steps, by any of their records, and counts it', () => {
  const stopped = { tone: 'stopped', label: 'stopped' } as const
  const bad = { tone: 'bad', label: 'still happens' } as const
  const paint: Paint = {
    legend: [stopped, bad],
    marks: new Map([
      ['event:1', stopped],
      ['event:20', stopped],
    ]),
  }
  const { rerender } = render(stage({ paint, compact: true }))
  expect(screen.getAllByRole('listitem').map((l) => l.textContent)).toEqual(['2 stopped', '0 still happens'])
  expect(screen.getByLabelText(/a program ran, ws-1, stopped$/).className).toContain('t-stopped')
  expect(screen.getByLabelText(/a file left, ws-1$/).className).toContain('t-none')
  rerender(stage({ paint: { ...paint, here: 'event:2' }, compact: true }))
  expect(screen.getByText('a program ran')).toBeTruthy()
  expect(screen.getByLabelText(/a file left/).className).toContain('later')
})

it('offers the stories when the whole case is under investigation, and says when there is none', () => {
  const { rerender } = render(stage({ subject: subject({ story: null }), steps: [] }))
  fireEvent.click(screen.getByRole('button', { name: 's2' }))
  expect(onChoose).toHaveBeenCalledWith('s2')
  rerender(stage({ subject: subject({ story: null, stories: [] }), steps: [] }))
  expect(screen.getByText(/No story yet/)).toBeTruthy()
})
