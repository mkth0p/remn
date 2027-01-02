import { describe, expect, it } from 'vitest'
import type { StoryView } from '../data/storyDecisions'
import { caseSteps, nextSteps, type CaseFacts } from './next'

const ran = { lastRun: 5, evidenceAfter: 0, rescoreIncomplete: false, baselineAfter: false, errors: [] }
const story = (verdict?: string) => ({ call: verdict ? { verdict } : undefined }) as unknown as StoryView
const facts = (p: Partial<CaseFacts> = {}): CaseFacts => ({ evidence: 2, staleness: ran, built: true, stories: 1, storiesStale: [], story: story('confirmed'), working: false, ...p })
const texts = (f: CaseFacts) => caseSteps(f).map((s) => s.text)

describe('what the case asks for next', () => {
  it('asks for one thing at a time until there is a story to work on', () => {
    expect(texts(facts({ evidence: 0, built: false, story: null }))).toEqual(['Add evidence'])
    expect(texts(facts({ staleness: { ...ran, lastRun: null, evidenceAfter: 2 }, built: false, story: null }))).toEqual(['Run the rules'])
    expect(texts(facts({ built: false, story: null }))).toEqual(['Build the stories'])
  })

  it('has the rules run before the stories are built again, and asks for neither while they are', () => {
    const stale = { storiesStale: ['findings changed'] }
    expect(texts(facts(stale))).toEqual(['Build the stories again'])
    expect(texts(facts({ ...stale, staleness: { ...ran, evidenceAfter: 1 } }))).toEqual(['Run the rules again'])
    expect(texts(facts({ ...stale, working: true }))).toEqual([])
  })

  it('asks for a verdict until the story is confirmed or set aside', () => {
    for (const v of [undefined, 'open', 'reviewed']) expect(texts(facts({ story: story(v) }))).toEqual(['Decide whether this story is an incident'])
    for (const v of ['confirmed', 'benign', 'false_positive']) expect(texts(facts({ story: story(v) }))).toEqual([])
  })

  it('puts what blocks first, then decisions, then additions, each in the order of the panels', () => {
    const steps = nextSteps(facts({ story: story() }), {
      'verifiable-report': { state: 'stale', line: '', next: [{ rank: 3, text: 'sign' }] },
      'case-to-rule': { state: 'review', line: '', next: [{ rank: 2, text: 'accept the rule' }] },
      investigator: { state: 'blocked', line: '', next: [{ rank: 1, text: 'connect a model' }] },
      'control-replay': null,
    })
    expect(steps.map((s) => s.text)).toEqual(['connect a model', 'Decide whether this story is an incident', 'accept the rule', 'sign'])
    expect(steps[1].at).toEqual({ panel: 'events' })
    expect(steps[2].at).toEqual({ panel: 'case-to-rule' })
  })
})
