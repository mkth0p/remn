# Rival explanations

The **Explanations** part of the [Investigation area](investigation.md) states every explanation the
records of a story could have, looks for the records that contradict each, and keeps the one that is
left. When two are left, it says so and lists what would tell them apart. No model takes part: the same
evidence gives the same answer.

The engine is `backend/services/analysis/investigator/`. A server case is read in its store; a browser
case posts the records around its flags to `/api/investigation/investigate`, which keeps nothing.

## What it explains

| matter | explanations |
| --- | --- |
| who is behind the flagged activity of a host | an intruder; someone who works here; Windows or installed software by itself |
| how an intruder's activity started | a mail; a file a user opened; the web server; a remote logon from outside; another machine of the organisation; someone at the machine; something left before the evidence begins |
| failed logons (five or more from one source) | someone guessing; a program with an old password; the owner mistyping |
| whether a logon from that source then worked | yes; no |
| a Microsoft 365 session used from an unusual place ([Sessions](sessions.md)) | the owner; a page that relayed the sign-in; a stolen session; a device code; a known password; a way back left earlier |

Flagged records of one host make one matter until nothing was flagged for a quarter of an hour. Those
that installed software caused are read apart from the rest, so that one does not hide in the other. How
it started is asked once per host, for the first activity that only an intruder explains.

## How an explanation falls

Each explanation goes through checks. A check is a sentence, what it rests on, and what it does:

| result | effect |
| --- | --- |
| rules it out | the explanation falls |
| speaks for, speaks against | nothing by itself; it is there to be read |
| cannot be checked | nothing; it carries the question that would settle it |

An explanation is the answer only when it is the last one standing **and** a record speaks for it.
Otherwise the matter is not settled: several stand, the last one stands on nothing, or all of them fell.
There is no score.

The sentence opens the record it rests on; the numbers beside it open the others. Where a sentence rests
on something *not* being there, it names the log that would have shown it, with its count and period. A
log that was missing, did not reach that time, or was not recording such events never rules anything out.

**What rules out a colleague**: something ordinary work does not leave, such as a program reading the
password memory from code that belongs to no file, or steps of three different ATT&CK tactics in one
sitting, each seen by a rule that never fired on the clean machines it was measured on
([Measured rules](detection.md#measured-rules)). Copying the directory database, deleting the shadow
copies or dumping the password memory with a support tool count for an intruder and rule nobody out:
administrators do them too.

**What rules out an intruder**: every flagged record has another cause *and* the programs started on the
host were being recorded. One without the other leaves the intruder standing.

## What would settle it

Each open question names the logs that would answer it, best first, with the host, the period, and what
either answer would do. **Request it** hands it to the Missing evidence part. A question only a person can
answer (was this planned work?) has **Yes** and **No**: the answer is written into the reasoning with the
note given, and the explanations are tested again. It can be taken back.

A check the analyst does not accept can be **set aside** with a reason. It stays in sight, struck through,
and counts for nothing.

The answers belong to the story and travel in the case bundle. The part says when the evidence, the
findings or the settings changed since; it is tested again on demand.

## How often it is wrong

`tools/measure_investigator.py` puts it to evidence whose answer is known. An attack recording is right
when an intruder is found and wrong when everything flagged in it is put down to staff or software. A
clean machine is wrong each time an intruder is found on it.

RESULTS

## Limits

- "An intruder" includes someone testing with an intruder's tools: the records of a penetration test are
  those of an attack. The question about planned work is how that is told.
- An activity is explained from what the rules flagged. What no rule flags raises no matter, and a case
  with only low findings raises none.
- An administrator who does in one sitting what an attack does, in three tactics, is called an intruder
  until someone answers for them.
- Linux hosts, web server logs without Windows records, and mail on its own raise no matter.
- 60 matters are listed at most, those an intruder did first.
