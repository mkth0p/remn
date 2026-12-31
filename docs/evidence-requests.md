# Missing evidence

When the case cannot answer a question, **Missing evidence** in the [Investigation area](investigation.md)
says what would answer it and writes a script that collects exactly that. The script is run by
someone else, on the host or against the tenant; REMN never runs it. What it brings back is imported
into the same case, and the case then says what changed.

## What is asked for

The list comes from three places:

- the gaps of the [Coverage page](coverage.md): what the case lacks for each host and for the tenant;
- the questions the Explanations part left open, when it has run;
- what another part sends here, shown at the top.

A question is asked for the period it is about. A gap is asked for the period examined: as it is when
the analyst set it, a week wider on each side when it comes from the findings. Of a log the case
holds in part, only the missing time is asked for, so nothing comes in twice. Of the audit log, only
the operations the case lacks.

With a story chosen, the list keeps to its hosts, and to Microsoft 365 when the story names an
account of it; a button shows the others. Each line can be left out before the script is written.

A script cannot take everything. What it cannot is listed apart with how to collect it: the Defender
for Endpoint timeline, exported from the portal; the USN journal, and any file Windows kept locked,
which need a forensic tool or a disk image; and the hosts the case knows by their address only.

## The scripts

There are two, both PowerShell, both readable from top to bottom: what is asked is a list of lines
near the top (`$Plan`), the rest is the same every time.

| | Windows hosts | Microsoft 365 |
| --- | --- | --- |
| runs on | each host, as administrator, with the PowerShell Windows has | any computer, with the modules Microsoft.Graph.Authentication and ExchangeOnlineManagement installed |
| reads with | `wevtutil epl`, `reg save`, `auditpol /backup`, file copies, WMI queries | Graph `GET` requests, `Search-UnifiedAuditLog`, `Get-MessageTraceV2` |
| needs | an elevated prompt | `AuditLog.Read.All`; the View-Only Audit Logs role; a role that may trace messages |
| gives | `remn-<computer>-<request>.zip` | `remn-m365-<request>.zip` |

One Windows script serves every host of the request: each computer takes the lines under its own
name, and refuses when there are none (`-As` gives the name the case knows it by). `-List` says what
would be collected and collects nothing. `-Out` is the folder the package goes to: another disk or a
share, since writing on the examined disk covers deleted files.

The list of files goes through every folder of the fixed disks and stops after 20 minutes or 200,000
lines, which it then says. It took eight minutes on a build server; everything else took nine seconds.

What they do not do:

- change a setting, stop a program, install a module, delete anything but their own working folder,
  or send anything anywhere;
- make a shadow copy or read the disk below the file system, which some forensic tools do to reach
  locked files. A locked file is reported as locked: Amcache and SRUM can be, depending on the host;
- read the SAM, SECURITY or NTDS files. The SYSTEM hive is taken, for ShimCache, BAM and the services.

They are not without trace: PowerShell starts and is logged, and the searches in a tenant are
recorded in its audit log. What they copy can hold secrets, such as a password typed in a command line.

Host names come from the evidence, which an attacker may have written. A script takes only names
made of letters, digits, hyphens and underscores, and only sources and operations of a known form.

Microsoft retires `Search-UnifiedAuditLog` on 15 October 2027; the script will need the Graph audit
query API by then.

## What comes back

The package is a ZIP laid out like the drive it was taken from, with a manifest: the digest of each
file, checked at import, and for each item asked one of these answers.

| Answer | What the case does with it |
| --- | --- |
| collected | the records are in the case like any others |
| collected in part | the same, and the rest is still asked for |
| nothing of the period | the log was read and has nothing of that time: the Coverage page says so and does not ask again, unless the period grows |
| does not exist there, turned off there | said on the Coverage page and in the report, and never asked again |
| locked by Windows | listed under what to collect by hand |
| failed | asked again |

"Sysmon is not in the case" and "this host has no Sysmon" are different statements, and only the
second one closes a question. The script also reads the audit settings of a host where that matters,
so that "no scheduled task was recorded" can be told from "scheduled tasks are not recorded". They
are the settings of the day the script ran, and are said with that date.

After the import the rules run again and the coverage is worked out again. The request then lists,
for the hosts that answered, each question better or worse answered than when it was made, the
questions no longer open, how the count of findings changed, and each item with its answer. Nothing
of this is stored: it is read from the case as it is, so removing the package takes it back.

Packages of many hosts can be added one by one or zipped together. A request is kept with the case,
and exported and deleted with it. The script is not kept: it can be written again from the request,
and its SHA-256 is shown so that whoever runs it can check the file.

## What it was checked on

The Windows script runs in the test suite on Windows Server, in Windows PowerShell 5.1, on the test
machine's own logs, and its package is imported. The list of files is tested on a small folder there;
it was run once over the whole machine. The Microsoft 365 script runs against stand-ins of
the cmdlets, in the shapes Microsoft documents: it has not been run against a tenant. A test reads
the commands of both scripts and fails on one that is not on a list of reading commands.

## Adding a source

A source of `frontend/src/data/coverage/registry.ts` that a script can read needs its id in
`WINDOWS_ITEMS` or `M365_ITEMS` (`frontend/src/data/requests/build.ts`) and its part in
`collect-windows.ps1` or `collect-m365.ps1`. Any other is listed under what to collect by hand.
