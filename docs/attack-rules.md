# Rules from a confirmed attack

When a story is confirmed as an incident ([Stories](stories.md)), the **Detection rule** part of the
[Investigation area](investigation.md) writes detection rules from it. It looks at what the rules
missed, writes a rule for it, tries that rule, and shows the result. **No rule is on until the analyst
turns it on.** No model is involved.

## What a rule is made from

| what the attack shows | what is done with it |
| --- | --- |
| a step no rule flagged | a rule on one record |
| a step only a low or informational finding flagged | a rule on one record |
| a step flagged at medium or above | nothing: it is listed as already detected |
| two steps or more on one host, or of one account | a [sequence](rules.md) of them, when it says more than its parts |
| a step the analyst disputed | left out |

A record is read into parts: the program, what started it, its options and words, the kind of folder
it ran from, the registry key, the port, the calls of a script. The rule keeps the fewest parts that
no clean machine shows together, one to four of them, written wide: `-x` and `/x`, Sysmon's columns
and the Security log's. When a combination fails a test, the next best is tried. A step that gives no
rule is listed with the reason.

Rules are made from program starts, PowerShell scripts, services, scheduled tasks, registry values,
files, connections, named pipes, libraries, access to another process's memory, WMI consumers,
administration shares and Microsoft 365 operations. Logons, mails and web requests give none yet.

## What never goes into a rule

A rule runs in other cases, so it must not say whose case it came from.

- A word is kept only when it is public: a rule REMN ships looks for it, or two of the clean machines
  hold it. Any other word is withheld, whether or not the case knows it for a name.
- The names the case knows (hosts, accounts, people, domains, organisations) are refused even when
  they are public words. A client called `Falcon` keeps that word out of its rules.
- Addresses, links, mail addresses and account SIDs are refused by their form.

The words withheld are shown with the rule and stay in this case. The id of a rule is made from what
it matches, so the same rule from two cases is one rule.

This has a limit: a client whose name is a public word, and which no field of the case names, is not
recognised. Read a rule before turning it on in every case.

## How a rule is tried

**The attack done again.** The records are copied with changes, and REMN's own engine runs the rule
on the copies.

| group | what changes | when the rule misses it |
| --- | --- | --- |
| on another machine | host, account, address, folders, file names, the log that records it | not proposed |
| typed otherwise | case, spaces, quotes, `/x` for `-x` | not proposed |
| hidden on purpose | a renamed program, carets, short options, a step left out | proposed, and shown as not seen |

**Clean Windows machines.** REMN ships what seven clean installations logged: 6.4 million records of
Windows 7, 10, 11 and Server 2022, reduced to the fields a rule reads
(`backend/services/reference/clean_windows.parquet`). A rule that matches one is not proposed. Nobody
administers those machines, so an administrator's habits can still match. When they do not log what
the rule reads, and for every Microsoft 365 rule, the panel says **not tested**, never clean.

**This case.** The rule runs on the whole case. Findings outside the attack are listed with their
records: they are harmless, or a part of the attack not found yet. A finding on what the analyst
marked a false positive is counted apart.

## Deciding

- **Turn on in every case** saves it as a custom rule of this browser ([Rules](rules.md)). It holds
  nothing about the case. It is refused when the rule still holds a name.
- **This case only** saves it for this case.
- **Edit** opens the rule's text. It is tested again before it is kept, and gets another id when it
  matches something else.
- **Set aside** keeps the reason with the case. The next case that gives the same rule shows it as
  already set aside: only the rule's id is remembered.
- **Turn off** and **Take back** undo a decision.

A rule that failed a test after an edit can still be turned on, after a warning that names the test.
A rule finds something from the next time the rules run.

## Measured

Taken on 2026-12-31. The rules were chosen on four of the clean machines and run on the other three.
Every record of a recording was taken as part of the attack, with no finding on it.

| attack recordings | read | gave a rule | rules | could be tested there | fired on one of the three |
| --- | --- | --- | --- | --- | --- |
| EVTX-to-MITRE-Attack | 279 | 84 | 146 | 144 | 4 (3%) |
| EVTX-ATTACK-SAMPLES | 278 | 185 | 554 | 552 | 32 (6%) |

- Expect about one proposed rule in twenty to fire on the next clean machine. The estimate is on the
  low side: the kinds of rule that fired in earlier runs were seen on these same three machines before
  the method was corrected, and none of the machines has an administrator at work.
- Of 77 EVTX-to-MITRE-Attack recordings that gave a rule and share their technique with another
  recording, 18 had a rule that also saw another recording of that technique. A rule finds the same
  way of doing it, seldom another way.

## Where the data goes

The page sends the server up to 25 records of each step and the names the case knows. The server
runs the tests in a temporary store it deletes, and keeps neither. A server case works the same way.
Code: `backend/services/analysis/attackrules/`, `frontend/src/data/attackRules.ts` and
`frontend/src/investigation/panels/case-to-rule/`. `tools/clean_reference.py` rebuilds the reference.
