import { describe, expect, it } from 'vitest'
import { PANEL_IDS, type Panel } from './contract'
import { inOrder, PANEL_TEXT } from './registry'

const panel = (id: string) => ({ default: { id, load: async () => ({ default: () => null }), status: async () => ({ state: 'none', line: '' }) } as unknown as Panel })

describe('the panels of the area', () => {
  it('come in the order of an investigation, whatever order their folders are read in', () => {
    expect(inOrder([panel('verifiable-report'), panel('investigator')]).map((p) => p.id)).toEqual(['investigator', 'verifiable-report'])
    expect(() => inOrder([panel('investigater')])).toThrow(/unknown/)
    expect(Object.keys(PANEL_TEXT).sort()).toEqual([...PANEL_IDS].sort())
  })
})
