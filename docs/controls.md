# Controls: what would have stopped it

The Controls part of the [Investigation area](investigation.md) replays a story with security controls
switched on, and says which steps each would have stopped, from what the step's own records state. The
controls that are switched on make a list of fixes, with the costs the analyst enters.

Nothing here calls a model, and no evidence leaves the case: the page posts the records of the
story's steps, only the fields the controls read, to `POST /api/controls/replay`, which keeps nothing.

## What it answers for a step

| state | meaning |
| --- | --- |
| stopped | a control that is on stops the step, and its record says why |
| not reached | the step needed one that is stopped |
| uncertain | a control may stop it, or it may depend on a step that falls |
| still happens | nothing switched on touches it |

Only the attack's steps are judged: those with a finding, a phase from the attacker's address, or a place in
the phishing chain. The person's own sign-ins, their reply to the lure and the other records around the
attack are left out of the counts, and so is a password refused at the time.

## A control and a step

Each control gives one of three answers, with its reason:

- **stops it**: the record states the fact the control acts on. `authenticationRequirement` says one
  factor was enough, the device was not compliant, the message failed DMARC, the program ran from a folder
  users can write to.
- **may stop it**: the control applies to this kind of step and the record leaves the fact open, or the
  answer depends on how the control is set.
- **does not stop it**: the record states the contrary. A second factor that was passed through a relaying
  page does not stop the sign-in, and a session replayed later is not asked for one again.

A step that folds several records is stopped only when each of them is, and at most "may" when some of
its records could not be read. A control that says nothing of a step is not shown for it.

The analyst can put their own verdict on a control for a step, with a reason. It wins over the records',
applies to that step only, and is printed as the analyst's.

| group | controls |
| --- | --- |
| Accounts and sign-in | multi-factor authentication, phishing-resistant sign-in, managed devices only, device code blocked, legacy authentication blocked, consent by administrators, lockout and banned passwords, protected registration of sign-in methods, approval of roles |
| Mail | phishing and malware filter, DMARC enforced, dangerous attachments refused, no forwarding outside |
| Exposed systems | security updates, remote access closed from outside, web application firewall, web folders read-only |
| Workstations and servers | Office macros and child processes, approved programs only, endpoint protection, tamper protection, no local administrators, LSASS protected, managed service accounts |
| Network | Windows LAPS, PsExec and WMI blocked, hosts separated, outgoing connections filtered |

Each names its MITRE ATT&CK mitigations and links the page it rests on. The list holds controls that
prevent a step. Alerting, log retention and backups matter as much and stop none, so they are not in it.

### Updates and dates

A vulnerability that a finding names by its CVE is a control of its own. No record says when its fix came
out, so it stays at "may" until the analyst enters that date: from then on it stops the steps after the
date and none before it. Any other control can be given a date as well, from which it counts as in place.

## What falls with a step

A step ends with the one it needed. The tie between them is only as sure as what it rests on:

| the step needed | rests on | sure |
| --- | --- | --- |
| the logon of its session | the logon id | yes |
| the program that started its own | the process ids | yes |
| the move that led to its host | the [chain](chains.md) of hops | when the hop is strong |
| the sign-in behind an action in the cloud | the attacker's address and the account | when the account is the same |
| the message that began the phishing chain | the attachment's name, or a domain it links to | for the attachment only |
| a message received before a sign-in outside the chain | the order in time | no |
| an open session on its host | the host and the hour | no |

When there were several ways to the step, such as two sign-ins from the same address, all have to fall. A
step reached by a tie that is not sure is "uncertain", never "not reached".

## The list of fixes

- **Shortest list** switches on the smallest set found that surely ends as many steps as all the controls
  together. It takes each time the control that adds the most, so a shorter one can exist.
- Each line says what the control adds to those above it.
- REMN holds no prices. A cost is what the analyst enters, once, by month or by year, and is marked an
  estimate until it is said to come from a quote. A control without a cost is counted as not priced, and
  the total says when an estimate is in it.
- **in the report** prints the list, the reasons and the limits as a section of the HTML and Word report.

The work is kept with the case for each story. When the case changed since, the part says so and reads
the records again.

## Limits

- A replay says what a control does to the steps as they were recorded. An intruder who is stopped tries
  something else, and nothing here predicts what.
- A control is taken as set for every account and host, with no exception. Real exceptions are the first
  thing to check.
- What was not recorded cannot be judged. A story that starts in the middle of an attack shows no way in,
  and so no control that closes it.
- The verdicts were checked on synthetic cases written with REMN, where the way in is known. They were not
  compared with a real incident followed by its fixes.
- A story is judged up to 2,000 steps, the attack's first.

## In the code

`backend/services/analysis/controls.py` holds the catalogue, one function for each control, and the ties.
`frontend/src/data/controls/` holds the reading (`load.ts`), the replay with the analyst's choices
(`replay.ts`), the wording in English and French (`words.ts`) and the report (`report.ts`). A control is
added with its catalogue entry, its function and its words; the tests fail when one of them is missing.
