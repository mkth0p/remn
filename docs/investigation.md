# Investigation area

The Investigation area takes one story of the case ([Stories](stories.md)) from what happened to what
is handed over. The story is chosen at the top, or the whole case; the choice is kept with the case.
The first visit opens the confirmed story, or the best ranked one that was not set aside.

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

**What the records show** gives the story's phases and main steps; a step opens its record.
**What they cannot show** gives the gaps of the story and of the logs, then what the build left out.

## Parts

The list on the left shows the parts this build has, each with one line on where it stands. The mark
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
- Styles are the part's own, and ask the width of the panel (`@container inv-panel`), not the window's.
