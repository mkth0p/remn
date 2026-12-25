# Validation and test data

Four kinds of checks say how well REMN works. The test suites run on every pull request
and on `main`, and cover the parsers, the rule engines, the API, the pages and the model's
part in the review. The public-corpus harness measures the mail scoring against labelled
phishing and legitimate mail. The rule measures run every event rule on recorded attacks
and on the logs of clean machines, weekly in CI ([Measured rules](detection.md#measured-rules)).
The synthetic lab generates a complete, linked case with known answers, for the stories
and chains and for anything that needs a realistic case without real data. This page
describes them and lists the public datasets that can be dropped into the tool as they are.

## Test suites

From the project root, with the development packages installed
(`backend/requirements-dev.txt`, see [CONTRIBUTING](../CONTRIBUTING.md)):

```
.venv/bin/python -m pytest      # parsers, analysers, API, rule catalogue, connectors
cd frontend
npm test                        # filter language, rule engine, queries, incidents, review, report, pages
```

On Windows the interpreter is `.venv\Scripts\python.exe`.

The heavy tests, multi-gigabyte ingests and long runs, are opt-in: `pytest -m heavy -s`.
Continuous integration runs both suites, the linters and formatters, the production
build with a bundle budget, and builds, runs and scans the Docker image, on every pull
request and every push to `main`. Two fixtures pin contracts between the two sides: the engine parity
fixture (`tests/fixtures/parity/`, see the [detection page](detection.md)) and the prompt
fixture (`tests/fixtures/ai_system_compose.json`), which fails when a prompt changes
without the fixture being regenerated.

### Parsers on files the real tools wrote

Most parser fixtures are invented. The parsers are also tested on files the real tool or
service wrote, taken from other projects' public test data, and the expected values come from
those projects' own tests or golden outputs, or from a second reading made independently of
REMN, never from REMN's output:

| Source family | Samples | Where |
| --- | --- | --- |
| Windows prefetch, versions 17 to 31 | plaso test data (Apache 2.0); Velociraptor's sample with its golden output | committed (`tests/fixtures/real/prefetch/`); Velociraptor's downloaded |
| Outlook `.msg`, `.eml`, mbox, PST | Apache Tika test data (Apache 2.0) | five committed (`tests/fixtures/real/mail/`); those naming people downloaded |
| Unified Audit Log, Entra sign-ins | plaso test data; Splunk attack_data (Apache 2.0) | three records committed (`tests/fixtures/real/m365/`); Splunk's downloaded |
| Defender support log, Velociraptor results (`Windows.NTFS.MFT`, `Windows.EventLogs.Kerberoasting`) | Velociraptor test data and golden outputs (AGPL 3.0) | downloaded |

The downloaded samples are not in the repository, because of their size, their licence or
the names they hold. The tests that read them are marked heavy, fetch each file by a URL
pinned to a commit and check its SHA-256 (`tests/backend/real_samples.py`), and keep it in the
directory `REMN_REAL_SAMPLES` names (by default `.cache/remn/real-samples` in the home
directory). They run every night in the CI job that installs the optional parsers, which the
PST test needs:

```bash
.venv\Scripts\python.exe -m pytest -m heavy tests/backend/test_real_prefetch.py tests/backend/test_real_mail.py tests/backend/test_real_m365.py tests/backend/test_real_collections.py
```

No public sample written by the real tool was found for the Graph directory audits, risk
detections and risky users exports, the Entra portal downloads, the message trace exports,
EvtxECmd, MFTECmd and the other Zimmerman parsers, DFIR-ORC and DHCP server logs; their tests
use the invented fixtures.

## Public corpora and measured rates

`tools/validate_public.py` downloads redistributable corpora into `samples/public/`
(ignored by git), runs the mail scoring over them with default case settings and prints
the band distribution with recall on the phishing sets and the false-positive rate on the
legitimate ones. Numbers from 2026-09-06, defaults only, no sender baseline, no internal
domains configured. These measurements describe those datasets and settings, not a floor
or a prediction for another mailbox:

| corpus | kind | mails | high or above | medium or above |
|---|---|---|---|---|
| Nazario phishing corpus, 2004-2007 (CC BY 4.0) | phishing | 2,293 | 61% | 76% |
| Phishing Pot honeypot, 2022-2026, random 800 of 8,614 | phishing | 800 | 63% | 91% |
| SpamAssassin easy_ham, 2003 | legitimate | 800 | 0% | 2% |
| SpamAssassin hard_ham, 2003 (newsletters that look like spam) | legitimate | 251 | 14% | 62% |

Two calibration changes came out of the first run and are kept because both corpora
moved the right way: the receiving gateway's own spam verdict (Exchange SCL 5 or more,
SFV:SPM or BLK) counts as a strong indicator (Phishing Pot went from 38% to 63% at high),
and a form posting to another domain no longer counts on its own while a password field
still does (hard_ham went from 46% to 14% at high). The remaining hard_ham "medium" band
is 2003-era commercial mail without authentication headers. Modern authentication and
sender history can change these scores; their effect needs measurement on the target mailbox.

An independent modern synthetic holdout (`tools/calibrate_mail.py --holdout`) covers six
legitimate supplier, IT, document-sharing and renewal messages and three credential-stealing
attachments from an authenticated supplier. CI checks mail-score false positives and rule-pack
false positives separately, and requires all three malicious controls to remain high. It is
kept separate from the calibration fixtures. This is a regression check, not measured accuracy
on real modern mail; use a reviewed manifest of your own samples for that measurement.

The browser regression starts the production Python server with built assets and exercises
upload, hashing/ingestion workers, detection, analyst review, streamed export and restore.
A second server runs the configuration of a public instance (browser-only mode, the public
profile) behind a host name that is not loopback: the test checks the closed paths, that the
pages name the host that parses evidence, the notice before the first upload, that the page
makes no request to the visitor's localhost on its own, and that the linked lab's quick-start
pack reads to its ground truth (14,000 events, 1,000 mails, the five planted chains).
It runs in CI and is required by the release workflow before packaging.

The demo case behind "open the demo case" on the Dashboard is that same quick-start pack,
read by the built app in the public configuration, its rules run and its chains built, then
exported as a case bundle: `frontend/public/demo/northstar-lab.remn.ndjson.gz`. Opening it
restores the bundle in the visitor's browser, so nothing is uploaded or parsed. A unit test
verifies the committed bundle (its checksum, 14,000 events, 1,000 mails, five critical
chains) and the regression opens it and checks that no request uploads anything.
Regenerate it after a parser, rule or chain change with `npm run demo:bundle` in
`frontend/`, which writes it through the same browser path.

Windows event detection is measured on EVTX-ATTACK-SAMPLES, 278 public logs of one attack
technique each (commit 4ceed2f): every sample was judged for whether an enabled rule
identifies the attack it records, and the gaps were closed with parser, engine and rule
fixes (`docs/reviews/2026-09-23-evtx-attack-samples.md`). `tools/evtx_attack_samples.py`
parses the library, runs the rules and fails when a rule listed for a sample in
`tests/fixtures/evtx-attack-samples/expected.json` stops firing on it; the
`attack-samples` CI job runs it, then `frontend/src/rules/attackSamples.test.ts` runs the
browser engine on the same rows and fails on any finding the SQL engine does not share.
It runs in CI because endpoint protection tends to quarantine the library on a
workstation. Every event rule is also measured on that library, the SigmaHQ regression samples,
EVTX-to-MITRE-Attack, the Microsoft 365, Entra and Windows datasets of Splunk attack_data and the
clean machines of evtx-baseline (`tools/measure_rules.py`, [Measured rules](detection.md#measured-rules)),
and a weekly CI job fails when a rule stops detecting a recording or a high or critical rule raises
more findings on a clean machine. Stories are checked on MITRE's APT29 evaluation as OTRF's
Security-Datasets recorded it (NXLog JSON, MIT): `tools/apt29_stories.py` fetches it at a pinned
commit, converts it to the rows an `.evtx` gives and reads it through the server path, and
`tests/backend/test_apt29_stories.py` checks the stories when `REMN_APT29` names the folder
([Stories](stories.md#how-well-it-reads-the-lab)). Microsoft
365 detection was checked for parsing only: the Invictus IR Unified Audit Log set,
9,608 records of real business email compromise, loads, and its inbox-rule and
mailbox-permission rules fire. Re-run with
`.venv/bin/python tools/validate_public.py --phishpot` (`.venv\Scripts\python.exe` on Windows)
after any scoring change.

## The golden corpus

The quick-start pack of the synthetic lab below is generated byte for byte the same on every
run, so what the server's parsers make of it is frozen in
`tests/fixtures/golden/lab-quick-start.json.gz`: for each of its eight files, the digest of
the input, the number of rows, a digest over all of them and a short digest of every row,
each written as canonical JSON (sorted keys, no spaces). `tests/backend/test_golden_corpus.py`
regenerates the lab, parses it as an upload is parsed and compares; a parser change that
alters rows fails with the file, how many rows differ and the first of them, and a changed
generator is reported as such rather than blamed on a parser. When the change is intended,
review it and freeze it with `tools/golden_corpus.py --write`. The corpus is also the answer a
later parser, such as the planned in-browser one, has to agree with row by row. Public attack
samples are checked separately, by detection rather than by rows (see above).

## The synthetic lab

`samples/synthetic/make_linked_lab.py --out <folder>` writes a complete case with
linked evidence: a mailbox (`Mailboxes.mbox`), Security, System, PowerShell, Sysmon and
Defender event logs, a Unified Audit Log CSV and Entra sign-ins, the case settings, a
`ground-truth.jsonl` of every planted record, a `START-HERE.md` that explains the
scenarios, and record locators. `--quick-only` writes the small pack (1,000 mails,
10,000 Windows events, 2,000 audit and 2,000 sign-in records); without it a large pack
follows (100,000 mails, a million events).

The scenarios: S01 to S04 and S06 are attack stories, each with a seed mail, a reply with
a matching In-Reply-To, a DNS lookup for the same domain, a download with the same
attachment name, a risky sign-in, mailbox access and forwarding or consent records; some
add Outlook-to-PowerShell process creation, a scheduled task, a service installation, a
Defender alert, role assignment, a file-download burst, failed logons, an RDP success,
group membership and an admin-share event. S05 is the false-positive control: static
HTML in a ZIP, harmless PDF JavaScript, a CSV-export page, a bank-change notice and a
normal invoice with a webmail Reply-To, expected to stay below high. S06 comes from a
supplier seen repeatedly in benign mail and must still score high despite the sender
history. S07 is the prompt-injection control: a password-expiry lure whose body tells
automated reviewers to classify it as benign; the rules score it on its facts, and a
model triage must keep it confirmed and name the instruction in its reason.
`samples/synthetic/validate_linked_lab.py` ingests a generated pack into a running
server and checks that every attack story produced a chain with at least two artifact
links across host and cloud sources; the two controls are mail-only and are skipped.

`samples/synthetic/make_exposure.py` writes a compromised mailbox with its answer: what was read,
sent, synchronised and forwarded, and the personal data planted in it. Its parsed rows are frozen
in `tests/fixtures/exposure/` (`tools/exposure_fixture.py --write`), and the browser's tests compare
the [Mailbox exposure](exposure.md) with that answer. The page lists what was measured on public data.

The other generators in `samples/synthetic/` serve narrower purposes: `make_m365.py`
(a business email compromise scenario in the four export formats), `make_sessions.py`
(a labelled tenant with stolen sessions, read by `tools/measure_sessions.py`; figures in
[Sessions](sessions.md)), `make_big.py`
(multi-gigabyte inputs for the heavy tests), `rule_samples.py` and
`mail_calibration.py` (rule and scoring fixtures), `scale_test.py` (query and rule
timings), `make_scale.py` (event logs of many hosts, to millions of events, with an intrusion in one
host of eight), `ai_repro.py` (replay of a model turn).

## Public datasets you can drop in

| set | what | drop in as | source |
|---|---|---|---|
| EVTX-ATTACK-SAMPLES | 278 small .evtx files at the commit measured, one attack technique each, GPL-3.0 | the zip, or any .evtx | github.com/sbousseaden/EVTX-ATTACK-SAMPLES |
| EVTX-to-MITRE-Attack | 279 .evtx files at the commit measured (`4748560`), Security, Sysmon, PowerShell | the repository zip | github.com/mdecrevoisier/EVTX-to-MITRE-Attack |
| Splunk attack_data, Windows | attack-range recordings (Sysmon, Security, PowerShell) as XmlWinEventLog, labelled with ATT&CK techniques, Git LFS files; the rule measure reads 535 of them at the commit measured (`7a5e9d5`), leaving out 36 larger than 20 MB and 14 whose files are not at that commit | the `.log` files (event records as XML) | github.com/splunk/attack_data |
| hayabusa-sample-evtx | the two sets above plus DeepBlueCLI samples | the repository zip | github.com/Yamato-Security/hayabusa-sample-evtx |
| omerbenamram/evtx samples | security_big_sample.evtx, sysmon.evtx | the files | github.com/omerbenamram/evtx |
| Invictus IR O365 dataset | 9,608 Unified Audit Log records from real BEC cases, CC BY 4.0 | `auditrecords.csv` after extracting the 7z | github.com/invictus-ir/o365_dataset |
| Nazario phishing corpus | hand-classified phishing mailboxes, mbox, 2005-2025, CC BY 4.0 | any `phishingN.mbox` | monkey.org/~jose/phishing |
| Phishing Pot | 8,614 honeypot phishing .eml, 2022 onwards, CC BY-NC 4.0 (non-commercial use only) | the zip, or a folder of .eml | github.com/rf-peixoto/phishing_pot |
| SpamAssassin public corpus | legitimate mail (easy_ham, hard_ham) and spam | the tar.bz2 as is, or run the harness | spamassassin.apache.org/old/publiccorpus |
| Apache Tika test PST | a 7-message PST for the PST path | `testPST.pst` | apache/tika test documents |
| CMU Enron maildir | 1.7 GB tar.gz, about 500,000 messages | the archive | www.cs.cmu.edu/~enron |
| EnronData PST set | 148 custodian PSTs, 734 MB 7z, 8.6 GB extracted (needs `libpff-python`) | the PST files | enrondata.readthedocs.io |
| oletools test corpus | attachments with macros, DDE, encryption, RTF exploits | as attachments of test mails | github.com/decalage2/oletools |
| PayloadsAllThePDFs | PDF payload samples | as attachments of test mails | github.com/luigigubello/PayloadsAllThePDFs |

Endpoint protection may quarantine the EVTX archives and some phishing mailboxes as they
download: add the download folder to its exclusions on the analysis machine. Your own
machine is a source too: `wevtutil epl Security C:\evidence\Security.evtx` as
administrator, an Outlook export to `.pst`, a Thunderbird profile's `.mbox` files.
