# Investigation area

The Investigation area takes one story of the case ([Stories](stories.md)) from what happened to what
is handed over. The story is chosen at the top, or the whole case; the choice is kept with the case.
The first visit opens the confirmed story, or the best ranked one that was not set aside.

## Steps

Eight steps are listed across the top, each with one line on where it stands. The bar over the name is
full when the step is done, half full when something waits there or is out of date, and empty when
nothing was done yet. They can be opened in any order.

| step | id | what it is for |
| --- | --- | --- |
| Story | `story` | compare the stories of the case and choose one |
| Events | `events` | read what happened in order, and say whether it is an incident |
| [Explanations](investigator.md) | `investigator` | rival explanations, and the record that rules each one out |
| [Missing evidence](evidence-requests.md) | `evidence-requests` | what the case cannot answer, and the script that collects it |
| [Earlier cases](attacker-memory.md) | `attacker-memory` | the same attacker in another case |
| [Controls](controls.md) | `control-replay` | what would have stopped it |
| [Detection rule](attack-rules.md) | `case-to-rule` | a rule for what was missed |
| [Signed report](verifiable-report.md) | `verifiable-report` | one file others can check |

The address keeps the step that is open: `/case/<case>/investigation?panel=<id>`.

**Story** sets the stories over one another, each from its first record on, then gives the findings of
each by ATT&CK phase. It recommends the story the analyst confirmed, else the worst one that reached a
machine before the others did, else the best ranked. Stories whose records do the same thing in the
same minute after the first one are said to follow the same schedule.

**Events** lists the story's records, then what the records cannot show: the gaps of the story and of
the logs, each of which can be requested. The decision made there is the one of the Stories page. Its
reason is proposed from the findings that weigh most, and is the analyst's to correct.

## Grid of records

The strip at the top is the whole case: a line for each evidence file, denser where it holds more
records, with the stories marked on it. Under it, the story is a grid:

- a line for each log, or each service of the cloud; past ten, the least used share the last one;
- a column for each minute, or for the shortest time that keeps the grid under 64 columns. A pause of
  more than six empty columns is closed up and says how long it lasted;
- a mark for what the record is: a mail, a logon, a failed logon, a program, a file, a connection, a
  service, a task, an inbox rule, a forward, a consent, a cleared log, an antivirus alert;
- dots where the same log holds other records of that time, which are not part of the story;
- a hatched line for the logs a host lacks, from the questions Explanations left open.

Choosing a cell opens its record; choosing it again goes to the next record of the same cell. From the
keyboard, Tab reaches the grid and the arrows go from cell to cell. The open step colours the grid:

| step | what it marks |
| --- | --- |
| Events | what matched a rule, and what is critical |
| Explanations | the records cited for or against the explanations of the question shown |
| Earlier cases | the records that left a trace ticked to be remembered |
| Controls | what becomes of each record, and where the replay is |
| Detection rule | the records already detected, those a proposed rule would detect, those no rule was made from |

**find** keeps the records that hold every word typed, in any field: an address, a file, an account, an
event number. The others are dimmed on the grid and left out of the list.

## Guide

Beside the work, the guide says what to do next on the open step, why, and what was already done
for it. In a narrow window it comes first, and once it is scrolled away its main action stays at the
bottom. When the case itself lacks something (evidence, a rule run, the stories), that is asked for
above it. Nothing in the guide calls a model.

Under it, the last decision on this story can be undone: the verdict, an answer, a rule turned on, a
trace remembered, a list of controls. Undo puts back what was stored before. It is offered until the
area is left.

**Also waiting** lists what the other steps ask for, in three ranks: what the investigation cannot go
on without, then the decisions that wait for the analyst, then what would complete the answer. Within
a rank, what the case asks for comes first, then the steps in order. The list gives way to a record
while one is open.

## Adding a step

`frontend/src/investigation/contract.ts` holds the types. A step is a panel in a folder,
`frontend/src/investigation/panels/<id>/`, whose `index.ts` exports it; the area finds it there, and
no shared file changes:

```ts
import { definePanel } from '../../contract'

export default definePanel({
  id: 'control-replay',
  load: () => import('./Panel'),
  status: async (subject) => (await import('./status')).status(subject),
})
```

- The component receives the case, the story with the analyst's decisions applied (null for the whole
  case), the other stories, and the functions that open a record, open another part, and tell the area
  that something was saved. It is mounted afresh for each story.
- `status` answers from what is stored: no model call, no reading of the evidence.
- `investigation/panelState.ts` keeps a part's work per story. A story's id and rows change when the
  evidence does, so the work is held by the story's account or host and its findings, as notes and
  decisions are, and says when the case moved on since. It is exported with the case and deleted with
  it, so neither a private key nor anything of another case belongs in it.
- Records are cited as the Questions page cites them (`rowCitation`, `findingCitation`), so a citation
  is found again after the evidence is added again or the case is restored elsewhere.
- `Guide` (`investigation/Guide.tsx`) says what comes next. The panel renders one, with at most one main
  action, and the area shows it beside the work. `goOn` is the action that leaves for the next step: a
  panel offers it second, and first once it has nothing left to ask.
- `did(text, undo)` tells the area what was just decided and how to put it back. `undo` works from what
  is stored, since the panel may be closed by then; the panel is mounted afresh after it.
- `paint` marks records of the grid: a tone and a word for each, by step reference. `usePaint`
  (`investigation/paint.ts`) does it while the panel is open, and `stepsCited` finds the records its
  citations point at.
- Styles are the part's own, and ask the width of the panel (`@container inv-panel`), not the window's.
