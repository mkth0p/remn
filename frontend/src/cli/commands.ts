/** The commands, as backend/remn.py asks for them. */
import { existsSync, readFileSync } from 'node:fs'
import path from 'node:path'
import { shieldFor } from '../ai/gateway'
import { SeenSet } from '../ai/evidence'
import { runTool } from '../ai/tools'
import { useStore } from '../state/store'
import { analyze, writeReport, writeSignedReport, type AnalyzeOptions, type ReportOptions } from './analyze'
import { McpCase, McpServer, serve } from './mcp'
import { CliError, print, say } from './output'
import { caseFolder, openCase, start, writeBundle } from './session'
import { loadVault, reveal, saveVault } from './vault'
import { watch } from './watchdog'

export type Request = { quiet?: boolean } & (
  | ({ command: 'analyze' } & AnalyzeOptions)
  | ({ command: 'report'; case: string; out: string; signKey?: string; signer?: string; quoteBodies?: boolean } & ReportOptions)
  | { command: 'query'; case: string; tool: string; arguments: string }
  | { command: 'mcp'; case: string; pseudonyms: boolean; external: boolean; strict: boolean; terms: string[]; keep: string[]; proposals?: string; log?: string }
  | { command: 'reveal'; case: string; file?: string }
)

/** Reading tools only: nothing here takes a proposal. */
const QUERIES = ['get_case_summary', 'list_evidence', 'list_findings', 'get_finding', 'list_iocs', 'get_case_notes', 'facet_values', 'pivot', 'regex_test', 'search_rules', 'test_rule']
const MORE_QUERIES = ['search_events', 'count_events', 'aggregate_events', 'timeline_events', 'get_event', 'process_tree', 'logon_session']
const MAIL_QUERIES = ['search_mails', 'count_mails', 'aggregate_mails', 'timeline_mails', 'get_mail', 'get_chain', 'get_story', 'sql']
const READING = [...QUERIES, ...MORE_QUERIES, ...MAIL_QUERIES]

async function query(target: string, tool: string, text: string): Promise<number> {
  if (!READING.includes(tool)) throw new CliError(`no query is called "${tool}" (there are ${READING.join(', ')})`, 2)
  let args: unknown
  try {
    args = JSON.parse(text)
  } catch (e) {
    throw new CliError(`the arguments are not JSON: ${(e as Error).message}`, 2)
  }
  const { kase } = await openCase(target)
  const out = await runTool(tool, args as Record<string, unknown>, { kase, seen: new SeenSet() })
  // the markers are for a model; a program reads the JSON between them
  const from = out.content.indexOf('<evidence')
  const json = from < 0 ? out.content : out.content.slice(out.content.indexOf('\n', from) + 1, out.content.lastIndexOf('\n</evidence>'))
  if (json.includes('…[truncated ')) say('warning: the result is cut, as it is for a model, and is not whole JSON: ask for fewer rows or fields')
  print(json)
  return out.error ? 1 : 0
}

async function mcp(r: Extract<Request, { command: 'mcp' }>): Promise<number> {
  if (r.proposals && existsSync(r.proposals)) throw new CliError(`${r.proposals} exists: name a new file for the copy that holds the proposals`, 2)
  const { kase, vault } = await openCase(r.case)
  if (r.pseudonyms) {
    useStore.getState().setAiConfig({ pseudonyms: 'on', pseudonymExternal: r.external, pseudonymStrict: r.strict })
    await loadVault(kase, vault)
    const shield = await shieldFor(kase)
    if (r.terms.length) await shield.setTerms([...shield.terms, ...r.terms])
    if (r.keep.length) await shield.setKeep([...shield.keep, ...r.keep])
    if (!kase.settings.internalDomains.length && !shield.terms.length)
      say("warning: the case names no domain of the organisation and no --term was given: REMN cannot tell the organisation's names from anyone else's in free text")
  } else say('warning: pseudonyms are off: the agent, and whoever runs its model, reads the real names of this case')
  let pending = false
  let timer: ReturnType<typeof setTimeout> | undefined
  let writing: Promise<unknown> = Promise.resolve()
  const keep = () => {
    if (!pending || !r.proposals) return writing
    pending = false
    const file = r.proposals
    writing = writing.then(() => writeBundle(kase, file)).catch((e: Error) => say(`error: the proposals were not written: ${e.message}`))
    return writing
  }
  const served = await McpCase.open(kase, {
    pseudonyms: r.pseudonyms,
    proposals: !!r.proposals,
    log: r.log,
    afterCall: async (proposed) => {
      // before the answer leaves, so no pseudonym an agent holds is one this side cannot read back
      if (r.pseudonyms) await saveVault(kase, vault)
      if (!proposed) return
      pending = true
      clearTimeout(timer)
      timer = setTimeout(() => void keep(), 3000)
    },
  })
  say(
    `serving "${kase.name}" over MCP: ${served.tools.length} tools, ${r.pseudonyms ? `pseudonyms on (read an answer back with "reveal")` : 'real names'}, ${r.proposals ? `proposals to ${r.proposals}` : 'read-only'}`,
  )
  await serve(new McpServer(served, useStore.getState().health?.version ?? ''), process.stdin, (line) => void process.stdout.write(line), watch())
  clearTimeout(timer)
  await keep()
  return 0
}

/** Run one request; returns the exit code. */
export async function run(r: Request): Promise<number> {
  try {
    if (r.command === 'reveal') {
      const dir = caseFolder(r.case)
      const text = await reveal(dir ? path.join(dir, 'pseudonyms.json') : `${r.case}.pseudonyms.json`, readFileSync(r.file ?? 0, 'utf-8'))
      process.stdout.write(text)
      return 0
    }
    await start(!!r.quiet)
    switch (r.command) {
      case 'analyze':
        return await analyze(r)
      case 'report': {
        const { kase } = await openCase(r.case)
        if (r.signKey) {
          await writeSignedReport(kase, r, r.out, { file: r.signKey, signer: r.signer!, bodies: !!r.quoteBodies })
          say(`written: ${r.out}`)
          return 0
        }
        await writeReport(kase, r, r.out.toLowerCase().endsWith('.docx') ? null : r.out, r.out.toLowerCase().endsWith('.docx') ? r.out : null)
        say(`written: ${r.out}`)
        return 0
      }
      case 'query':
        return await query(r.case, r.tool, r.arguments)
      case 'mcp':
        return await mcp(r)
    }
    throw new CliError('unknown command', 2)
  } catch (e) {
    say(`error: ${(e as Error).message}`)
    if (!(e instanceof CliError)) say(String((e as Error).stack))
    return e instanceof CliError ? e.code : 1
  }
}
