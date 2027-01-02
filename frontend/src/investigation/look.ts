import type { Tone } from './contract'

/** How a cell is filled: what the open step says of its record. */
export const LOOK: Record<Tone, string> = { bad: 'open', mark: 'full', stopped: 'stopped', after: 'after', maybe: 'maybe', plain: 'quiet' }
/** two steps in one cell: the one that matters most is shown */
export const TONE_ORDER: Tone[] = ['bad', 'maybe', 'stopped', 'after', 'mark', 'plain']

export const COLOUR = { cell: '#343a43', dot: '#6d7682', line: '#8f969e', ivory: '#e6e4dc', soft: '#9aa1a9', hot: '#ff6a4d', blue: '#8db9e6', amber: '#a97a30', quiet: '#4f5863', ink: '#23282f' }
export const FILL: Record<string, string> = {
  full: COLOUR.ivory,
  soft: COLOUR.soft,
  open: COLOUR.hot,
  stopped: COLOUR.blue,
  after: COLOUR.cell,
  maybe: COLOUR.cell,
  quiet: COLOUR.quiet,
  dim: '#3b414a',
}
export const INK: Record<string, string> = { full: COLOUR.ink, soft: COLOUR.ink, open: COLOUR.ink, stopped: '#1d2a3a', after: COLOUR.blue, maybe: '#ffffff', quiet: '#c9cbc8', dim: '#6d7682' }

/** 4 by 4 ordered dither: a level from 0 to 16 as a pattern of pixels. */
export const BAYER = [0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5]
