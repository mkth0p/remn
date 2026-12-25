# Sequence rules: what they find and what they cost, 2026-12-25

A sequence rule finds several events in order (or several different ones in any order) within a time
window, joined on the host, the session, the account, the process or a file ([rules.md](../rules.md),
Sequences). This page says how the shipped ones were chosen, what they find on public recordings, and
what was left out.

## Method

Thirty candidates (18 Windows, 12 Microsoft 365) were written from what is publicly known of these
attacks, before any of them was run on a recording. They were then run as written on:

- the 1,745 recordings of the rule measure and of the library figures (SigmaHQ regression samples,
  EVTX-ATTACK-SAMPLES, EVTX-to-MITRE-Attack, attack_data up to 20 MB, Security-Datasets, APT29);
- the seven clean Windows machines of evtx-baseline;
- 96 folders of splunk/attack_data that no REMN measure had read before (`malware`,
  `apt_simulations`, `emerging_threats` and `suspicious_behaviour`, up to 200 MB of Windows logs a
  folder, 1.55 million events; five larger folders were left out, and seven gave no event);
- the public Microsoft 365 audit log of Invictus Incident Response (`o365_dataset`, CC BY 4.0: 5,373
  records of a test tenant with staged account compromises, March to July 2021).

A candidate was kept when it found the attack in at least one recording and raised nothing on the clean
machines that log what it reads. One exception was made: the ransomware rule, which failed the second
condition, was corrected and measured again (below).

## Results of the rules kept

"Clean" is findings on the clean machines, then how many of the seven log what the rule reads.

| Rule | Recordings where it found the attack | Clean |
| --- | --- | --- |
| `win-seq-ransomware-preparation` | Clop (2 folders), a LockBit intrusion through ActiveMQ, one other ransomware folder, Olympic Destroyer, Azorult; 3 of the 1,745 | 0 of 7 after the correction, 4 before |
| `win-seq-network-session-deploys` | 4 of Security-Datasets, 1 of EVTX-to-MITRE-Attack, APT29 day 1 | 0 of 1 |
| `win-seq-share-write-then-service` | 1 of Security-Datasets, 1 of EVTX-to-MITRE-Attack, APT29 day 1 | 0 of 1 |
| `win-seq-task-created-then-deleted` | 1 of attack_data, 3 of EVTX-ATTACK-SAMPLES, 2 of EVTX-to-MITRE-Attack | none logs it |
| `win-seq-dropped-by-script-run-connects` | the LockBit intrusion, 1 of attack_data | 0 of 7 |
| `win-seq-download-tool-then-run` | the LockBit intrusion | 0 of 7 |
| `win-seq-rdp-opened-then-used` | Azorult | 0 of 7 |
| `m365-seq-mailbox-takeover` | 4 findings on 3 accounts of the Invictus tenant, all three with staged mailbox tampering | not measured |
| `m365-seq-guessed-password-then-persistence` | 1 account of the Invictus tenant | not measured |

**No recording of the 1,745 is detected that was not detected before.** Every one the sequences find
already had a finding of medium or above from a rule on a single event. This is what the earlier
measures of new rules showed too: these libraries hold one technique per recording, and the packs
already cover them. What a sequence adds is one finding that says what the events mean together, with
the records of each step. On the six malware folders where the ransomware rule fires, the other rules
raise between 190 and 2,050 findings, and on three of them (both Clop folders and Azorult) none is critical.

### The ransomware rule

As first written it raised one finding on four of the seven clean machines. Its last step, ten recovery
notes written in five minutes, took the README files of Python, of a Java kit and of a web server's
manual for ransom notes, and an ordinary second step (services stopped by an installer, a log cleared, the
antivirus switched off) completed the pair. The step now reads
only user folders, ProgramData and the root of a drive, outside AppData and package folders, and no
longer takes any "how to" page for a note. The clean figure after that is fitted to these machines: it says
the known causes are gone, not that another machine will be silent. The six malware folders are found
by the rule as first written and by the corrected one alike.

It fires on 4 of the 16 ransomware folders that hold events. In the other twelve the log shows one kind
of preparation or none: LockBit and one Conti run write notes only, Chaos deletes the shadow copies
only, Ryuk stops two services and writes notes, REvil shows none of the steps. Rules on single events
cover those steps.

### Microsoft 365

The Invictus tenant holds six episodes of mailbox tampering on three accounts. The takeover rule fires on
all three accounts and on no other of the 48. That tenant is small and staged. No clean tenant is
public, so the noise of both rules on a real one is unknown; they are rated high and not critical for
that reason. A person who sets up a new phone and an archiving rule on the same day would raise one.

## Candidates left out

| Candidate | Why |
| --- | --- |
| Program dropped, run, then made to start with Windows | Found Azorult and Remcos, but also fired on 4 of 7 clean machines: installers and updaters do the same. |
| Defences off, then credentials dumped | 1 clean machine; found no attack of its kind. |
| Driver from a user folder, then a security product stops | 1 clean machine; found nothing. |
| Application consent, then the mailbox read | 7 findings on the Invictus tenant, mostly ordinary mailbox reads after an ordinary consent. |
| Failed logons, then a change in the session; new account made administrator, then used; discovery, credentials, then another host; archive then upload; Office script that connects; Kerberoasted account used; new computer then delegation; LSASS read then other credentials | Found nothing in any recording, so nothing shows they work on real logs. |
| Nine Microsoft 365 candidates (sign-in method then inbox rule, inbox rule then sending, self-granted mailbox access, reset then sign-in from the same address, risky sign-in then persistence, auditing off then change, role then mail change, risky sign-in then bulk download, inbox rule removed) | Found nothing in the public records, which hold few of these events. They need a labelled tenant. |

## What the numbers do not cover

- One clean machine logs what the two lateral-movement rules on the Security log read, and none logs
  deleted tasks. Deployment tools will fire them in some environments.
- The malware folders are lab runs, not incidents: preparation there takes minutes. The windows of the
  rules (30 minutes for ransomware) come from public reports, not from a measure.
- `rules/measures.json` does not hold these rules yet; the rule measure writes them there.
