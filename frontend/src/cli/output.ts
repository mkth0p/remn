/** What the command line prints. Evidence is written by strangers, and a terminal acts on control characters: they are never passed on. */

// C0 and C1 controls but tab and line feed, and the marks that reorder text
// eslint-disable-next-line no-control-regex
const CONTROLS = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g

export const printable = (text: string): string => text.replace(CONTROLS, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`)

/** Progress and messages: standard error, so standard output holds results only. */
export const say = (text: string): void => void process.stderr.write(`${printable(text)}\n`)
export const print = (text: string): void => void process.stdout.write(`${printable(text)}\n`)

/** An error the user can act on, printed without a stack; `code` is the exit code. */
export class CliError extends Error {
  constructor(
    message: string,
    readonly code = 1,
  ) {
    super(message)
  }
}
