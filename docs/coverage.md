# Evidence coverage

A search that finds nothing means one of two things: it did not happen, or it was not
recorded. The Coverage page says which, for each host and for the Microsoft 365 tenant and its
accounts, and the report carries the same statements. Nothing on it is a finding, and no model
takes part: every line follows from what the rows of the case are.

## What the page shows

- **The period examined.** From the first to the last finding of medium severity or more, until
  the analyst sets one. An attacker is often there before the first finding, so the period to
  answer for is worth setting. It is kept with the case in this browser.
- **What the evidence cannot establish**, in sentences, the heaviest first. "Copy" puts them on
  the clipboard as a list.
- **To collect or turn on next.** What is not in the case and where to get it; what is there and
  starts too late; and the auditing to turn on, which helps only for what comes next. For what a
  service deletes with time, the date by which to ask for it.
- **What was recorded, by host.** One cell per question (logons, programs, command lines,
  scripts, web requests, Kerberos, network, services, tasks, files, malware). *Recorded*: each
  occurrence was written down. *In part*: only traces that do not keep each one, such as
  Prefetch. *Not recorded*: nothing answers. A cell opens what it rests on and what is missing.
  Web requests are asked only of a host that shows a web server, and Kerberos only of a domain
  controller.
- **When the logs of a host were written.** One line per log, with its breaks of six hours or more.
- **Microsoft 365**, the same for the tenant (sign-ins, sign-ins by token, messages opened and
  sent, mailbox changes, files, directory changes) and for each account.

Missing evidence, in the Investigation area, writes a script for what can be collected that way
([Missing evidence](evidence-requests.md)). Once a script has looked for a log and found that it does
not exist there, is turned off, or has nothing of the period, the page says so with the date and no
longer lists it. Where the script read the audit settings, a missing record is given with them.

## What it reads as a limit

| Statement | What it rests on |
| --- | --- |
| Something cannot be told, or only in part | the log is not in the case, or it is and holds none of the events that would say it |
| Process creation was not audited | the only 4688 events are the ones Windows writes for its own start whatever the policy (`smss.exe`, `csrss.exe`, `services.exe` and the like) |
| Script block logging was not on | the only 4104 events are of warning level, which PowerShell writes for blocks it finds suspicious whatever the policy |
| Records start after the period, or stop before it ends | the first and last record of what answers the question; with the reason when the log was cleared at that time, or when its first record is not number 1 (older ones were overwritten) |
| A log was cleared | Security 1102, System 104 |
| Auditing was turned off | the last 4719 of a subcategory removes success auditing, and its events do not go on being written after it |
| A log was silent | 24 hours or more without a record in the Security or Sysmon log (48 for System), and twelve times the log's usual time between two records, while the same machine wrote to its other logs; for the tenant, 24 hours without an Exchange audit record while there are sign-ins, or the reverse |
| No record in any log | a day or more, inside the period, with whether a shutdown or sleep is recorded just before |
| A log holds fewer than 20 records | the Security, System or Sysmon log of a machine that writes to it all day: an extract, or a log that was emptied |
| The Security log lost events | 1101, 1104 |
| Microsoft 365 auditing was turned off | `Set-AdminAuditLogConfig`, `Set-OrganizationConfig`, `Set-Mailbox`, `Set-MailboxAuditBypassAssociation` in the audit log |
| An account of a finding has no record | the tenant has sign-ins or message access for other accounts and none for this one |

A Defender for Endpoint timeline names its rows after the Windows logs. The page counts it as
its own source, which answers in part, and never as the Security or Sysmon log.

## What it does not know

- Whether a log is complete between two records. Holes in a log's numbering and exports cut at a
  service limit are read by the [checks of each file](interface.md#report) and printed beside these.
- The audit policy itself, unless a collection script read it. It is read from what the log holds:
  "or none happened" is said where a quiet machine could explain the absence, as for scheduled tasks.
- The licence of a tenant. The time limits are those of the common plans: 30 days for Entra
  sign-ins with P1 or P2 (7 without), 180 for the Unified Audit Log (a year for Entra, Exchange
  and SharePoint with Audit Premium), 90 for the message trace.
- Windows accounts one by one. What is known of them is what the Security log of each host holds.
- Hosts that sent nothing at all: the page lists only the hosts some row names.

## Adding a source

`frontend/src/data/coverage/registry.ts` holds two tables. A new kind of evidence is one entry in
`SOURCES` (the channels or categories its rows carry, its name and how to collect it, in English
and French) and its id under `full` or `part` in the `ASPECTS` it answers. The page, the limits,
the report and the collection list read those tables, so nothing else changes.

`scan.ts` (browser store) and `backend/services/store/coverage.py` (server store) read the rows;
`tests/fixtures/parity/coverage.json`, written by `tools/parity_fixture.py`, holds the two to one
result. `analyse.ts` turns that into values and `text.ts` into sentences.

Checked on the seven Windows machines of the public
[evtx-baseline](https://github.com/NextronSystems/evtx-baseline) v0.8.4 (6.6 million records, 13
host names): the server store answers in about 1.5 seconds. Those recordings last hours, not
days, so the silences are checked on made-up cases only.
