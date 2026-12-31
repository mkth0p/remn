# Command line and MCP server

`backend/remn.py` analyses evidence without the web interface, and serves an analysed case to an
outside agent. It is not a second implementation: the import, the rules, the stories, the report
and the agent's tools are the application's own modules, built for Node, and run against a REMN
server that starts on a loopback port with a token of its own and ends with the command.

## Requirements

What [setup](setup.md) asks for (Python and the packages of `backend/requirements.txt`), Node.js
22 or later, and one build:

```
cd frontend
npm ci
npm run build:cli
```

The Docker image has no Node, so the command line does not run in it.

## Analyse evidence

```
python backend/remn.py analyze Security.evtx mailbox.mbox collection/ --out results --settings client.json
```

A file is read as one dropped on the Evidence page, a folder as a dropped folder (at most 20,000
entries; links in it are not followed). `--out` must be a new or empty folder, outside the
evidence: results are never written over. It receives:

| File | Content |
| --- | --- |
| `report.html` | the report, as the Report page writes it; `--docx` adds `report.docx` |
| `findings.json` | every finding, with the rows it rests on |
| `stories.json` | the stories, their steps and the chains |
| `summary.json` | counts, each file's SHA-256 and state, and `problems`: what was not read or not run |
| `case.remn.ndjson` | the case bundle, to open in the application (Cases, import); `--no-bundle` leaves it out |
| `case/` | the case for the commands below, much quicker to open than the bundle |

The options:

- `--settings FILE`: a JSON object of case settings, for example
  `{"internalDomains": ["client.example"], "vipNames": ["Ann Lee"]}`. The rules that need one stay
  silent without it, and say so. A setting that does not exist is refused. `networkAllowed` is
  ignored: this command looks nothing up.
- `--store browser`: keep the case as a browser does, for a bundle that a browser-only instance
  opens. The default is the server store.
- `--level`, `--pack`, `--no-pack`, `--rules FILE`: the detection level, rule packs, and rules of
  your own in YAML, one per file.
- `--language en|fr`, `--min-severity`: the report's.
- `--exports`: a Timesketch timeline and an ATT&CK Navigator layer of the findings.
- `--fail-on SEVERITY`, `--json`, `--quiet`: for a script.

Exit codes: 0 done; 1 failed, and the output folder is left empty; 2 refused before anything was
read; 3 done, with a finding at `--fail-on` or above; 4 done, but part of the evidence was not
read or a rule failed (`problems` says which). 4 wins over 3.

`report CASE --out FILE.html|FILE.docx` writes the report again, in another language for example.
With `--sign KEY --signer NAME` it writes a [signed report](verifiable-report.md) that its reader
checks without REMN; `--quote-bodies` adds the bodies of the messages a rule read.
`query CASE search_events '{"filter":{"conditions":[{"field":"eventId","op":"eq","value":4625}]}}'`
runs one of the reading tools of the [AI analyst](ai.md#tools) and prints its JSON, in real names.
`CASE` is the output folder, or a bundle, including one exported from the application.

## A case served to an outside agent

```
python backend/remn.py mcp results
```

This speaks the Model Context Protocol on standard input and output, so an MCP client starts it
as a command. Most clients take a configuration like this one, with absolute paths:

```json
{ "mcpServers": { "remn": { "command": "/path/to/.venv/bin/python", "args": ["/path/to/backend/remn.py", "mcp", "/path/to/results"] } } }
```

It answers revision 2026-07-28 of the protocol and the four before it, back to 2024-11-05. It
offers tools only: no resources, no prompts, no network transport.

**What the agent can do.** Read: the summary, the evidence list, findings, stories, chains,
events, mails, indicators and notes, with the tools the application's own agent has. The evidence
was written by strangers, and may tell whoever reads it what to do; no tool offered here changes
or deletes anything, and one that is not offered is refused by name. Reputation lookups are never
offered, whatever the case allows. Text in a result that addresses a model is pointed out in
front of it, as in the application ([AI analyst](ai.md#evidence-that-addresses-the-model)).

**Proposals.** `--proposals FILE` also offers the tools that propose a note, a decision, a rule or
a summary. They change nothing: the proposals wait in the approval inbox of a copy of the case,
written to `FILE`, a new bundle. Open it in the application to accept or reject each one. The
case served is not touched.

**Pseudonyms.** Each result goes through the [gateway](ai.md#pseudonyms) that stands in front of
the application's own model, second reading included, and what an agent sends is read back before
the tool runs. A result in which a name cannot be replaced is not sent. The pseudonyms are kept in
`case/pseudonyms.json` (`<bundle>.pseudonyms.json` beside a bundle), so they stay the same from
one session to the next. **That file undoes them: do not give it to the agent, and do not let an
agent that can read files work where it is.** The same goes for the case itself. To read what an
agent wrote:

```
python backend/remn.py reveal results answer.md
```

- `--term NAME` (repeatable): a name that must never leave, for the client, a project or a site.
- `--keep WORD`: a word taken for a name that is none.
- `--external`: also replace the names of outside parties. `--strict`: also replace a name found
  inside a longer word.
- `--no-pseudonyms`: real names, and the `sql` tool with them. SQL is left out otherwise because a
  query can return a name reversed or cut in pieces, which no reading recognises.

`--log FILE` adds a line per call: the time, the tool, its arguments as sent, and the size and
SHA-256 of the answer. It does not hold the answer.

## Limits

- Pseudonyms are not anonymity. The limits of the gateway hold here: a name that only stands in
  free text is not known unless it is listed with `--term`. An agent can also learn about a name
  from what its filters match, by asking whether a value starts with "a", then "ab"; use this with
  an agent you would trust with the pseudonymized case, not against one.
- The report has no chain graphs: the browser draws them.
- The sender baseline (Settings) is neither computed nor applied.
- One command at a time on a server-store `case/` folder: DuckDB locks its file.
- The findings, and all rows with `--store browser`, are held in memory.
- A regular expression that backtracks without end stops the MCP server after 60 seconds, with an
  error to the client, where the application would stop only the query.

## Measured

On the synthetic lab (`samples/synthetic/make_linked_lab.py --quick-only`: 1,000 mails and 14,000
events in 8 files), on a 4-core Linux container in December 2026:

| | server store | browser store |
| --- | --- | --- |
| `analyze`, everything written | 50 s | 28 s |
| largest process | 0.8 GB | 0.8 GB |
| findings, stories | 206, 6 | the same |

Every mail and event was read. Opening the case to serve it took about 2 seconds.
