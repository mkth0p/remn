# Hosts

The Hosts page reads every host of a case against one vulnerability and gives each its own row:
whether it was exposed, whether the fix is installed and active, what traces of an attack its
package holds, what the package cannot show, and what to do next.

Drop one Defender for Endpoint investigation package per host on the Evidence page, as many as
you have at once, or an archive that holds several of them. A case may be in the browser or on
the server; the page reads both the same way.

## How a package becomes a host

The name comes from the evidence, in this order: the host name `systeminfo` printed in
`System Information/SystemInformation.txt`, the computer named by the event logs, the computer
on the other rows. Failing all of these the package's file name is shown, and said to be a guess.
Two packages that name the same machine make one row. Two machines of the same short name in
different domains keep a row each, and packages that name no machine are never joined.

A folder dropped with "Import folder contents" becomes one evidence item per file, which nothing
ties together as one host: keep a package zipped.

## The statuses

| Status | When |
| --- | --- |
| Traces found | A strong trace was found and not set aside. It comes before everything else, on a fixed host too. |
| Exposed | The role is there, and the fix is missing, installed but not active, or does not exist for this Windows. |
| Unknown | Something needed to answer is missing or was read only in part. |
| Fix to confirm | An update is installed, but the package does not show that it is enough, or that Windows started after it. |
| Fix active | The fix is installed and active. This says nothing of what happened before. |
| Not concerned | The list that would name the role was read whole and does not name it. |

No status says that a host is clean. A test that had nothing to look in is "not checked", not
"none seen", and a log that starts after the fix came out says so in the row. The cases that end
in "unknown" include a package with no system information, a system description with no update
list, a Windows version the check does not list, a package older than the fix, a service list
that is missing or damaged, and a package made after the check's own list of updates went stale.

A fix that needs a restart is active when the last start is later than the installation. The
installation time comes from the System log (Windows Update event 19, Servicing event 2) or from
a `Get-HotFix` export; without one, a start after the fix came out leaves the order open and the
status is "fix to confirm". `systeminfo` prints the last start in the host's own date format, and
sometimes without a zone: every reading the text allows is kept with its margin, and one is
settled only by a start recorded in the event log.

## Reading a row

The name of a host opens its detail: each test with the records it matched, which open in Events,
what it read and over which dates, and the next steps in order. A trace that is normal on that
host can be set aside with a reason. It then no longer counts in the status, and the reason is
printed in the report. These decisions travel in the case bundle, and an anonymized bundle
replaces the host names in them.

"download HTML" writes one self-contained page with the table, the limits and the records behind
each cell, in the language of the case's report; "print / PDF" prints the same page and "CSV"
gives one line per host.

## Writing a check

A check is data. REMN ships three, in `frontend/src/data/fleet/checks/`, and reads any other one
from a YAML text through "add a check" on the page. An added check is kept in this browser and is
offered in every case; a check in the repository needs no code either, only its file.

```yaml
id: example-flaw                  # lower case, digits and hyphens
title: Example flaw in a web server
cves: [CVE-2099-0001]
released: 2026-12-08              # the day the fix came out
updates_known_until: 2027-01-12   # later updates may carry the fix under other numbers
references: [https://example.com/advisory]
exposure:
  role: { en: Web server, fr: Serveur web }
  note: What the package cannot say about the exposure.
  present:                        # any one of these shows the role
    - id: service
      title: Web service
      where: { artifactType: service, serviceName: W3SVC }
  absent_when_read: service       # the list that shows its absence, when read whole
fix:
  restart: true                   # the default
  updates:                        # any one of the numbers of an entry is enough
    - { kb: [KB5000001, KB5000002], builds: [20348] }
    - { kb: KB5000003, builds: [14393], confirm: Only fixes one version of the component. }
  no_fix_builds: [9600]           # Windows versions that get no fix
traces:
  - id: shell
    title: Command started by the web server
    severity: strong              # strong sets the status, lead is only given to read
    needs: [process-audit, sysmon, edr]
    where: { eventId: 4688, parentProcessName|endswith: w3wp.exe, processName|endswith: cmd.exe }
blind:                            # findings that make the silence of a test worth less
  - id: excluded
    title: The antivirus excludes the web server
    effect: Its silence says nothing.
    where: { artifactType: defender, message|contains: w3wp.exe }
collect: [iis-log, process-audit] # what to go and get when the package lacks it
if_compromised: What to do once a trace is confirmed.
```

`where` is the condition of a [rule](rules.md), with the same fields and operators. A text is a
string, or one per language with at least `en`. `needs` names the evidence a trace reads, which
is how the page tells "none seen" from "not checked": `system`, `process`, `service`, `task`,
`connection`, `account`, `autorun`, `program`, `temp-files`, `defender`, `security-log`,
`system-log`, `process-audit` (event 4688), `object-audit` (event 4663), `sysmon`, `edr` (a
Defender for Endpoint timeline) and `iis-log`. `exposure.same_as` and `traces_same_as` take those
parts from another check. A text that is not a valid check is refused with every reason.

Strong traces are looked for from thirty days before the fix, leads from the day it came out.

The shipped checks are `nemesiis-cve-2026-142748`, `iis-cve-2026-105519` and
`iis2bleed-cve-2026-145705`. The first is fixed by the .NET Framework update of its day and the
other two by Windows updates, which have other numbers: a server with one is not covered for the
other. Update numbers were read from Microsoft's articles, listed under each check's references.

## Limits

- The package does not hold the IIS logs, the version of .NET Framework or the sites'
  configuration, so the page says so and asks for the logs. IIS logs added to the case are read
  by the tests that need them only when they are inside the host's own package.
- The process list shows the processes that ran at collection. Without process creation records
  a command that ended before is invisible, and the test is "not checked".
- A log forwarded from many machines is not split by machine and gives no host.
- Update numbers are compared as listed. A check whose `updates_known_until` has passed reads a
  missing number as unknown until its list is extended.

`samples/synthetic/make_fleet.py` writes thirteen invented hosts with the status each check
should give them; `frontend/e2e/fleet.spec.ts` imports them in both stores and compares.
