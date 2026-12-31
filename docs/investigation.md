# Investigation area

The Investigation area takes one story of the case ([Stories](stories.md)) from what happened to what
is handed over. The story is chosen at the top, or the whole case; the choice is kept with the case.
The first visit opens the confirmed story, or the best ranked one that was not set aside.

## Path of the attack

The top of the area draws the story's attack as a path: a line for each place it touched (mail, cloud,
the three hosts it used most, then the others together), and a point for each step that carries a
finding, belongs to the mail's chain or comes from an attacker's address. Past 48 of them, only the
steps that carry the story are drawn. The points are evenly spaced, in time order; a pause of more
than an hour is written under the path when it is one of the four longest. The colour and the size
give the step's severity, the letters the ATT&CK phase where it changes.

Pointing at a step says what it is, and choosing it opens its record. From the keyboard, Tab reaches
the path and the arrows go from step to step. When a part is open the path takes one line, and the
part marks its steps on it:

| part | what it marks |
| --- | --- |
| Explanations | the steps that speak for or against an explanation of the question shown |
| Earlier cases | the steps that left a trace ticked to be remembered |
| Controls | what becomes of each step, and where the replay is |
| Detection rule | the steps already detected, those a proposed rule would detect, those no rule was made from |

## Overview

**Next** lists what to do, in three ranks:

| rank | meaning |
| --- | --- |
| needed | the investigation cannot go on without it: evidence, a rule run, the stories, or what a part says it lacks |
| to decide | a decision waits for the analyst |
| would add | it would complete the answer |

Within a rank, what the case itself asks for comes first, then the parts in the order of the list. The
rules are asked for before the stories, since stories built first would be out of date again. Each
line opens the place where the work is done, or starts the run. Nothing here calls a model.

**Main steps** lists the steps that carry the story; a step opens its record. **What the records
cannot show** gives the gaps of the story and of the logs, then what the build left out.

## Parts

The row under the path shows the parts this build has, each with one line on where it stands. The mark
before the name says it too: an empty ring for not started, a dotted ring for cannot start yet, a
filled mark for done, and amber for what waits for a decision or is out of date.

| part | id |
| --- | --- |
| [Explanations](investigator.md) | `investigator` |
| [Missing evidence](evidence-requests.md) | `evidence-requests` |
| [Earlier cases](attacker-memory.md) | `attacker-memory` |
| [Controls](controls.md) | `control-replay` |
| [Detection rule](attack-rules.md) | `case-to-rule` |
| [Signed report](verifiable-report.md) | `verifiable-report` |

A record or a finding cited by a part opens beside it, and over it in a narrow window. The address
keeps the part that is open: `/case/<case>/investigation?panel=<id>`.

## Adding a part

`frontend/src/investigation/contract.ts` holds the types. A part is a folder,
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
- `paint` marks steps of the path: a tone and a word for each, by step reference. `usePaint`
  (`investigation/paint.ts`) does it while the part is open, and `stepsCited` finds the steps its
  citations point at. `stage` holds the steps drawn.
- Styles are the part's own, and ask the width of the panel (`@container inv-panel`), not the window's.
