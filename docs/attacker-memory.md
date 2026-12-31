# Attacker memory

The **Earlier cases** part of the [Investigation area](investigation.md) compares the open case, or one
of its stories, with the attackers remembered from earlier ones. It covers infrastructure and methods.
It holds no person, no account and nothing of the client, and it asks nobody outside REMN.

## What is remembered

Nothing is remembered until the analyst says so. The part lists what the records behind the findings
show, and the analyst ticks what to keep. What comes from an escalated finding, a confirmed story or
step, or an address set as the attacker's on the [Mailbox exposure](exposure.md) page is ticked
already; what only a finding of high or critical severity shows is listed and left unticked. Findings
set as false positives and disputed steps are not read.

| Trace | Read from | Kept as |
| --- | --- | --- |
| address | logons, connections, commands, links, stolen sessions | the address |
| domain | DNS queries, connections, commands, links and reply addresses of mail | the registered name, or the name under a platform such as `workers.dev` |
| file | attachments, programs outside Windows and Program Files | its hash, and the name of a program or script |
| client | sign-ins, application consents | the client's name when it is not a browser's, the application's id |
| service, task | their creation (7045, 4697, 4698, 4702) | the name |
| command | process creation | the program and the names of its options. What they were given (paths, hosts, accounts, passwords) is dropped: `rcl.exe --config --transfers` |
| mailbox rule | rule creation | the name, only when it is made of signs (`..`) |
| technique, way in | findings, sessions | the ATT&CK id, how a session was taken; for context only |

Each trace is kept with the first and last day it was seen, under a random name such as `R-4K7Q`.

**What names the client is left out.** The names are those the [pseudonyms](storage.md#anonymized-case-bundles)
are made from: domains, accounts, machines, people and brands of the case, its listed words, the words
of its title, and the names that imitate the client's (`acme-corp-login.com` would say who was
attacked). The part says how many traces were left out for it. A name that no field of the case tells
can still pass, inside a file name for example: read the list before keeping it.

## How a match is weighed

A trace counts by what it says of its user:

| Worth | Which |
| --- | --- |
| counts | a domain outside the 10,000 most visited, a file's hash |
| counts with another | an address of an access network, an application id, a client's own name, the name of a file, service, task or rule, the shape of a command |
| never counts | addresses of hosting providers, clouds, VPNs, web gateways and Microsoft; public mail, file and link services; Microsoft's own applications; public tools (PsExec, rclone, AnyDesk ...) and Windows programs; HTTP libraries; techniques and the way in |

An address counts for 90 days, since it may change hands; a domain counts less after a year. The
analyst can mark a trace as shared by strangers, and it stops counting in every case.

| Match | When |
| --- | --- |
| strong | two kinds of trace agree (network, files, client application, way of working), one of them counting by itself |
| possible | one kind that counts by itself, or two that count together |
| weak | anything less. It is listed apart and never asks for a decision |

A strong match says the same means were used. It does not name anyone, and a kit sold to several
attackers gives the same traces: the analyst decides, with **Same attacker** or **Another attacker**.

The whole case is searched for the remembered addresses, domains and hashes, not only its findings: a
trace that no finding cites is shown as such, and may be what the investigation had missed. The other
traces are compared with what the findings show. When the two cases hold the same evidence file, or the
same internal domain, the match says so: it may be a copy of the case, or one intrusion seen twice.

## What leaves REMN

The memory is kept in this browser, outside the case. A case bundle does not carry it, nor the result
of a comparison; it carries only the random id of the case's own record. The model and the command line
are not given it. The API weighs addresses, domains, hashes, application ids and client names
(`POST /api/infrastructure/assess`) and keeps none of them.

The earlier case's name is read from that case when the page is drawn, and appears on this page only.
The text offered for a report lists the traces that count, all of them in the open case's own evidence,
and says they were seen in a separate investigation: not which, for whom, when or how many times.
Saying even that much is the analyst's choice.

Deleting or emptying a case forgets what was remembered of it, unless **Keep them if this case is
deleted** was ticked: the traces then stay, and once the case is deleted they no longer say which one
they came from.

## What it does not do

- It is one browser's memory. Two analysts of one server do not share it, another browser starts with
  none, and clearing the site's data erases it. There is no export.
- It compares exact values. A recompiled file, a new domain or a renamed service does not match.
- An address behind a residential proxy reads as an access network's.
- A browser case collects at most 50,000 indicators an import, a server case 200,000; past that, a remembered trace may be in
  the records and not be found.
- The weights are a judgement, checked on synthetic cases. No pair of real cases by one attacker has
  been measured.
