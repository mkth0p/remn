# Changelog

Versions follow semantic versioning; the number lives in `backend/forensic/build.py`
and a `vX.Y.Z` tag on `main` makes a GitHub release with a built archive.

## Unreleased

- The Investigation area has a new design, in eight steps from choosing the story to the signed report.
  The story's records are a grid, a line for each log and a column for each minute, and each step
  colours it: what a rule flagged, what an explanation rests on, what a control stops, which logs are
  missing. A guide beside the work says what to do next and why, and takes the last decision back. The
  stories are compared side by side, the story is confirmed or dismissed without leaving the area, and
  its records can be searched ([Investigation area](docs/investigation.md)).
- A report can be signed into one file that anyone can check: the reader opens it in a browser,
  offline and without REMN, sees whether it changed since it was signed, and checks each claim
  against the records it quotes and against their own copy of the evidence. The file says what the
  signature proves and what it does not. Investigation, Signed report; or `remn.py report --sign`
  ([Signed report](docs/verifiable-report.md)).
- The command line's report left out every finding when `--min-severity` was not given; it now
  follows the case's setting.
- Django 6.1.4 and pypdf 7.4, which close published vulnerabilities of the versions installed so far
  (CVE-2026-132092, CVE-2026-124827, CVE-2026-150312).
- Earlier cases, in the Investigation area: the attacker's infrastructure and methods the analyst chose
  to remember are recognised in later cases, by a finding or by a record nothing flagged. Addresses and
  services that strangers share never make a link, nothing of the client is kept, and a case bundle
  carries none of it.
- The stolen sessions of the Sessions page can be taken as the attacker's on the Mailbox exposure
  page: the analyst adds one or all, and corrects them before the exposure is worked out.
- The pages that each examine one kind of evidence (Sessions, Mailbox exposure, Web server, Hosts)
  have a part of the sidebar of their own, and the sidebar fits the window of a laptop.
- Missing evidence, in the Investigation area, writes a read-only PowerShell script for what the case
  cannot answer: one for its Windows hosts, one for Microsoft 365, each asking only for the logs, the
  time and the operations the case lacks. REMN does not run it. The package it makes imports into the
  same case, which then says what it can answer that it could not. A log the script looked for and did
  not find is said to be missing there, on the Coverage page and in the report, and is not asked for
  again ([Missing evidence](docs/evidence-requests.md)).
- The owner, organisation, domain and logon server that `systeminfo` prints, the computer a shortcut
  was made on, and the surname in an account such as `p.martin` are replaced by pseudonyms too.
- IIS logs in the W3C extended format (`u_ex*.log`, a `W3SVC*` folder, or any log with the IIS
  `#Software` or `#Fields` header) are read in a package or on their own: one event per request,
  in UTC, with the client, the server, the method, the path and query, the status and every other
  column. A path with spaces in it, which IIS writes as it came, is read between the columns either
  side. Two rules look for the NemesIIS exploit (CVE-2026-142748) in them: a request to the .NET
  Framework's pages under WinSxS, or carrying the VB.NET the exploit compiles, answered 200
  (critical) or otherwise (high).
- A new Investigation area works on one story of the case, or on the whole case. Its overview lists
  what to do next, the most pressing first, with the story's main steps and what the evidence cannot
  show; a cited record opens beside the part that cites it. Each part keeps its work per story, finds
  it again when the stories are rebuilt, and the case bundle carries it
  ([Investigation area](docs/investigation.md)).
- The Controls part of the Investigation area replays a story with security controls switched on
  (28 controls, and the fix of each vulnerability a finding names) and says which steps each stops, may
  stop or does not, from what the step's record states, and which later steps fall with them. The
  controls kept make a list of fixes, with costs that the analyst enters and that are marked as
  estimates until they come from a quote; it can be printed in the report ([Controls](docs/controls.md)).
- A confirmed attack gives detection rules. For the steps the rules missed, the Investigation area
  writes a rule, runs it on altered copies of the attack, on what seven clean Windows machines logged
  and on the case itself, and shows the results. The analyst turns it on, for every case or for this
  one; until then it is off. Names, addresses and words that are not public are kept out of it
  ([Rules from a confirmed attack](docs/attack-rules.md)).
- The Investigation area states the rival explanations of a story's records (an intruder, a colleague,
  software; how it started; what failed logons were; who used a session), tests each against the
  records, and keeps the one left. Each sentence opens the record it rests on. When the evidence cannot
  say, it says so, and lists the logs or the person that would settle it
  ([Rival explanations](docs/investigator.md)).
- A case bundle imported from the Report page is in the case selector at once, not only after the page
  is loaded again.
- A window narrower than the top bar no longer cuts the pages off on the right.
- A new Web server page ties what a web server's process did on its host (programs started, files
  written, connections) to the requests in progress at that moment, says what each tie rests on and
  how sure it is, lists the scripts written to the site with who asked for them, and says what the
  logs cannot show. On a synthetic break-in, commands sent in an address were tied to their request
  every time and no sure tie was wrong; code run through an ordinary page of a busy site stays
  unsettled, and the page says so ([Web servers](docs/webservers.md)).
- Access logs of Apache, nginx and Tomcat are read beside those of IIS, rotated and compressed files
  included. Sixteen rules look in them for web shells, exploitation (path traversal, SQL injection,
  Log4Shell, ProxyShell, ToolShell, PHP code execution), scanning, password guessing and large
  downloads.
- A new Mailbox exposure page answers what an attacker reached in a Microsoft 365 mailbox. Once the
  analyst has said which addresses and sessions are the attacker's, it lists the messages opened,
  sent, synchronised, moved or forwarded with the records behind each, keeps what a record
  establishes apart from what it only makes possible, and says where throttling, missing records or
  a cut export leave the answer unknown. It counts the personal data in those messages by category,
  attached PDF, Office and text files included, without keeping any value, and fills in a draft
  article 33 notification. The report gains the section, in English and French. Attachment text is
  extracted at import, so evidence imported before has to be added again to be counted. Message
  files in an investigation package now keep their directory as their mail folder.
- A new Anonymization page holds what was in Settings → AI for pseudonyms and shows how the
  replacement went: what the case knows, every name replaced and what it became, the last turns
  in figures (what the second reading caught, names left inside longer words, what an answer
  wrote that could not be read back), and the last turn as it left beside what it was. Two
  lists correct it from there: the words that never leave, and the words that are no names and
  stay in clear. Every text a report prints is read once more for the case's pseudonyms, which
  are replaced by the names they stand for, whether a model drafted the text or it was pasted
  from an assistant outside REMN; a new preflight check stays open when a text holds a
  pseudonym the case does not know, or an address that is one of its pseudonyms. A pseudonym a
  model writes back with typographic or escaped hyphens is read back too.
- REMN runs from the command line: `backend/remn.py analyze` takes evidence files or folders and
  writes the report, the findings, the stories, a case bundle and a summary, with an exit code a
  script can act on. It is the application's own code run by Node against a private loopback
  server, so findings, stories and report are the ones the web interface gives. `backend/remn.py
  mcp` serves such a case, or a bundle, to an outside agent over the Model Context Protocol:
  reading only, with pseudonyms in place of the organisation's names unless turned off, no
  lookup by a third party, and proposals only on request and into a copy of the case. See
  docs/cli.md.
- Disk images are read. A server-store case can take an E01, raw, VMDK, VHD, VHDX, QCOW2, VDI or
  ISO image from a folder of the server (`FORENSIC_EVIDENCE_DIRS`): the Evidence page shows its
  volumes, then the server hashes it where it lies, compares it with the hash stored at acquisition
  and reads the Windows or Linux artifacts in it into the case, with a line for each volume and
  artifact saying how far it was read. ISO, IMG, VHD and VHDX files that arrive by mail or in a
  package are listed file by file, and the shortcuts in them have their targets read. Each kind of
  evidence is now declared in one place, so another can be added without touching the rest. The
  Linux and FAT file systems are an optional install (`backend/requirements-disk.txt`).
- Rules can find a sequence: several events in order, or several different ones in any order,
  within a time window, joined on the host, session, account, process or file, each step counted
  if need be (`sequence`, docs/rules.md). A finding lists the records behind each step. The server
  and the browser give the same findings. Nine rules ship with it, among them ransomware
  preparation on a Windows host and mailbox takeover in Microsoft 365. They were kept out of thirty
  candidates; what they find, their noise and what was left out are in
  docs/reviews/2026-12-25-sequence-rules.md.
- A Coverage page says what the evidence of a case can and cannot establish, for each host and for
  a Microsoft 365 tenant and its accounts: what was recorded and over which period, logs cleared,
  rolled over or silent while the machine went on, auditing that was off. It turns that into plain
  sentences, printed first under "Where it stops" in the HTML and Word reports, and into a list of
  what to collect or turn on next with the date by which a service deletes it. A device package
  without web logs or process auditing now says itself that finding nothing rules nothing out.
  See docs/coverage.md.
- What goes to a model can carry pseudonyms in place of the organisation's names (Settings → AI:
  when the model is outside the organisation, which is the default and means Claude Code; always;
  never). A gateway between the agent and the transport rewrites the question, the tool results,
  the case settings and the agent's memory on the way out, and translates the answer, the
  reasoning and the tool calls on the way back, so the tools run on the real case and the analyst
  reads real names. The key and the map stay in the browser with the case and are left out of
  case bundles. Each turn is read a second time before it leaves, and is not sent if a name
  cannot be replaced. The same translation is offered by hand for a text taken to an assistant
  REMN does not connect to. See docs/ai.md, "Pseudonyms".
- One intrusion reads as one story. Stories now also join by what the intruder left in both (an
  outside address or domain, a file, a service, a task, the web server's worker process) and by a
  host seen in their hands twice within a week; the page and the report show an incident's stories
  as one, "not part of it" takes one back out, and several stories ticked in the list merge at once.
- A person's first name or surname typed in lower case, or without its accents, is replaced by its
  pseudonym before a text goes to a model or into an anonymized bundle; it used to pass in clear. A
  name that is also an ordinary word (`will`, `mark`) is left alone in lower case, and shown.
- A new Sessions page follows a stolen Microsoft 365 session through the case. Sign-in, audit and
  mailbox records are put back into the session each one states, by session, token, request or
  correlation id, and by address and time when it states none; each record shows which. A session
  used by someone other than the account's owner (a phishing proxy, a stolen cookie, a device
  code, a device registered by the intruder) is a finding with its reasons, and starts the story
  of that account. The network of an address is named from a table that ships with REMN
  (IPtoASN, public domain), without any lookup. See docs/sessions.md.
- Pseudonyms keep what names share, in the gateway and in anonymized case bundles: a name is
  replaced part by part and a part's tail is the same wherever it appears, so one person's
  account, mailbox and display name (`jdupont`, `jean.dupont@…`, `Dupont, Jean`, `adm_jdupont`),
  and one company's domains, tenant, NetBIOS name and compound names (`acme-corp.fr`,
  `acmefr.onmicrosoft.com`, `AcmeVPN`) still read as one. A domain that imitates the organisation
  (a typo, look-alike characters, an `xn--` name) says which name it imitates instead of staying
  in clear. Computer names keep what they say of the machine's job (`DC-…`, `SRV-FILE-…`).
  Telephone numbers, IBANs and the organisation's own internet ranges are replaced, and text in
  base64 is decoded, rewritten and encoded again. Anonymized bundles are written with scheme
  `remn-pseudonyms-2`: a passphrase gives other pseudonyms than it did with the first scheme.
  A domain registered under the organisation's name (`acmegroup.com`) is read as a sister
  company's, a listed domain is the organisation's, and a listed name of several words is known
  written joined too.
- A new Hosts page reads many Defender for Endpoint packages against one vulnerability, one row per
  host: exposed or not, fix installed and active or not, traces found, what the package cannot show
  and the next step, each with the records behind it. A host with missing evidence reads "unknown",
  never clean. It exports as an HTML page, a PDF or a CSV, in English or French. The checks are YAML
  files and one can be pasted on the page, so a new vulnerability needs no code; three ship, for the
  IIS and ASP.NET flaws of December 2026. The host name, the last start and the installed updates
  that `systeminfo` printed in a package are now read, and the package's rows carry that host name.
  See docs/fleet.md.
- A server case of ten million events and more can be worked on. A long event log is decoded by
  several processes and written by column (`FORENSIC_PARSE_WORKERS`), the rules that read the same
  events share one scan, a pivot reads the case once instead of once a field, and a story build
  chooses its records by id before reading them: on a case of a million events it used to run out
  of the store's memory and give no story. An archive member may pass 4 GiB, and a package
  16 GiB, where the staging area has the room. Rows, findings and stories are those given before;
  accounts seen equally often now always come in the same order. `samples/synthetic/make_scale.py`
  generates cases of that size.
- Microsoft Defender for Endpoint device timelines are read. The portal's timeline export and
  the CSV of an Advanced Hunting query over the Device*Events tables are recognised by their
  header and read in the event-log import, alone or in an archive or a package. Process
  creations, network connections, image loads, process access, remote threads, file and registry
  changes, named pipes, DNS answers and logons become the Sysmon or Security event they stand
  for, so the Windows rules, stories and graph run on them; every other action type is kept as a
  Defender row with its action type as the operation. Times without a zone are read in the
  evidence's zone, else as UTC, and said so; a record exported twice is in the case once.
- A case exports as an anonymized bundle, for a machine not cleared for the case (Report, case
  bundle panel). Accounts, computers, the organisation's domains and addresses, private IP
  addresses, domain SIDs, tenant and object ids, MAC addresses, people's names and listed words
  are replaced by keyed pseudonyms in every field and in free text, the same pseudonym for a name
  everywhere, so findings, chains, stories and notes still join after import. Subnets, RIDs and
  Windows' own accounts are kept; internet indicators are kept unless asked. A passphrase gives
  the same pseudonyms in every package; a separate map file reads them back.
- The Windows run of the regex timing self-test no longer fails on a slow runner. On Windows the
  harness times a backtracking pattern in a child it stops after 30 s, and the test now counts
  that stopped child as the pattern failing, as the harness does, instead of failing the run.
- Server limits hold in more places, and a staged upload belongs to whoever started it. Each read
  of a mail rescore job runs within `FORENSIC_STORE_QUERY_MAX_S`; a read past it ends the job with
  an error that names the limit, and the mail scores are left as they were. A cancelled server
  rule run gives in `notRun` the number of enabled rules that did not run. Upload init and the
  room a package parse sets aside are decided from one count, under one lock: the files on disk,
  the bytes unfinished uploads have announced and the room running parses hold. An upload and a
  parse that ask together are no longer both promised the same free space. A parse process stopped
  by an error nothing caught logs it through the log filter and exits with status 1, instead of
  aborting with "Fatal Python error: _enter_buffered_busy" on the server's stderr. With accounts
  on, a staged upload is sent, finished, read, cancelled and parsed only by the account that
  started it or an admin; any other account gets the 404 an unknown upload id gets.
- Mail and cloud exports are read more completely, and reading a file again no longer puts the
  evidence at risk. A message attached to a mail (message/rfc822, also when GroupWise writes it in
  base64) is now an attachment of its own, analysed as a nested mail, rather than text in the
  outer message's body. A lure forwarded as an attachment therefore scores as an attachment, with
  its own risk in the attachment's details, and not as the forwarder's words. An Outlook message
  without transport headers keeps its recipients and sender when their display names hold an
  address, and such a name is read as a name. Defender MPLog lines are dated at the UTC time they
  start with. In a Unified Audit Log file, a record of another kind is counted as not read rather
  than as an error. Entra audit, risky user and risk detection records exported through Azure
  Monitor are read as their Graph records, and exports written in UTF-16 without a byte order mark
  are read. A Graph export whose last page links to a next one (@odata.nextLink) is counted
  (`nextPage`), named in its member note and shown as a gap on the Evidence page. A row that the
  admin centre's directory audit CSV repeats exactly is kept once and counted (`duplicates`).
  Reading a file again with another date order or time zone imports it beside the evidence and
  removes the old evidence only once that read has succeeded; a read that fails or is cancelled is
  removed instead, and the evidence stays as it was.
- The keyboard reaches the bars of the Events and Mails histogram (one Tab stop; the arrows, Home
  and End move between them), the values in table cells that filter on a press, a mail hop's
  address, a link's domain, an incident's entities and the citation chips of the AI analyst's
  answers. A package member is marked "partial" only when its note says part of the file was not
  read; a member read whole whose note only says how is marked "with notes". The explain, analyse
  and "ask the analyst" buttons of an event, a mail, a finding, an incident and an entity put what
  REMN read of the item between evidence markers, so text in it addressed to a model is caught and
  recorded in the ledger. An event over 6,000 characters is cut, and the cut says so. The ledger
  tab shows the chain's head whole, with a copy button, and says what its check finds and what it
  does not. The verdict bar and the Review page call the review's rating completeness. When
  Hayabusa and REMN's conversion of the same Sigma rule fire on the same record, one finding is
  kept and its flyout names both, matched only on an exact Sigma id, which the server now sends
  with each Hayabusa finding (`sigmaId`, from the `RuleID` Hayabusa writes). A new file in a
  server case is numbered above the highest evidence number the server holds, so a second
  browser's file is no longer refused for a number another browser already gave.
- A French report is in French from its first word to its last, rule authors go with their
  findings, and the two rule engines agree on more. A French report wrote REMN's own sentences
  (evidence gaps, claims, record names, story and chain lines, coverage, rule measures, DFIQ
  answers) in English; every sentence the report builds is now written from
  `frontend/src/data/reportText.ts` in the report's language, and what the model wrote is marked
  as quoted without translation. The rule author, which the Detection Rule License asks to keep,
  is shown in the finding's flyout, in a `ruleAuthor` column of the findings CSV and in the
  external references of a story's Attack Flow; a Hayabusa detection says its author was not
  recorded by Hayabusa. The Sublime converter keeps the case of `regex.contains` and `regex.match`
  (`re_cs`), and the Sublime pack, converted again from the MQL each rule keeps
  (`tools/import_community_rules.py sublime --from-pack`), carries each rule's conversion
  warnings. Two SigmaHQ admin-share patterns and a Sublime sender-name pattern, whose time grew
  with the cube of the value in the browser, are written in a linear form that matches the same
  values; the two Sigma rules measure as before. The browser engine no longer makes a burst at
  1970 of rows without a time, and cites a group's rows and orders grouped findings as the SQL
  engine does; the SQL engine breaks ties in time by row id; so a server case folds its findings
  at a detection level as a browser case does. The parity fixture now covers the Sublime pack and
  the paths of a large case.
- A fresh install works again and stays the same install. `backend/requirements.txt` had lower
  bounds only, so DuckDB 2.0 and pypdf 7.0 broke every import into the server store and 21 test
  files on the day they were released. The store now runs on DuckDB 1.5 and 2 (the new lambda
  syntax, and no table registered over an unfinished result). `backend/requirements.txt` and
  `requirements-dev.txt` are locks with hashes for every platform, written by
  `tools/lock_requirements.sh` from ranges that all have an upper bound, and the image installs
  from them. CI runs every night on `main`, and a nightly job runs the backend tests on the newest
  versions the ranges allow. The EVTX parser stays at 0.13.1, the version the rule measures were
  taken with: 0.15 writes GUID values in braces and lower case, and the rules that match a GUID,
  the browser decoder and the measures are on the bare form.
- A release can be checked, and CI runs on what the files say. A `vX.Y.Z` tag publishes the tagged
  source with the built frontend and an `INSTALL.md` that works as written, a CycloneDX bill of
  materials, SHA-256 sums and the Docker image on GitHub Container Registry, each with build
  provenance; the tag has to equal the version in `backend/forensic/build.py`
  (`tools/check_version.py`, steps in `docs/releasing.md`). Every workflow starts with read access
  only and every action is pinned to a commit. The optional parsers (`libpff-python`,
  `yara-python` and `py7zr`, which the 7z reader needed and nothing declared) are a third lock
  with hashes; the Docker build installs the names in `EXTRA_PIP` from it, and CI installs it so
  the 7z test runs. The backend tests also run on Windows and macOS. The image has a health check,
  the public proxy closes a connection that sends no headers within ten seconds, and a nightly or
  weekly run that fails opens an issue instead of failing unseen.
- The API gives away less and refuses more. `GET /api/jobs` lists the jobs of the case whose key
  is presented, a job is read, followed or cancelled only with its case's key
  (`/api/jobs/<id>?case=<key>`, a 404 otherwise), no job answer carries a case key, and reading a
  store never creates one. A request, parse or job that fails answers with what failed, the
  exception's type and a reference that is also in the server log, not with the exception's text,
  and the log reduces exceptions to type and place in every mode (`FORENSIC_DEBUG=1` keeps the
  text outside browser-only mode). `backend/run.py` no longer starts on an address other machines
  can reach without `FORENSIC_AUTH_TOKEN` unless `FORENSIC_ALLOW_NO_TOKEN=1` says so; a container
  is judged by `FORENSIC_PUBLISHED_ON`, which `docker-compose.yml` sets from `REMN_BIND`. On
  upgrade, a bare `docker run -p 8000:8000`, or compose with `REMN_BIND` off loopback and no
  `REMN_TOKEN`, now exits until it sets a token, `REMN_NO_TOKEN=1` (`FORENSIC_ALLOW_NO_TOKEN=1`)
  or a loopback publication with `FORENSIC_PUBLISHED_ON=127.0.0.1`; `docs/setup.md` lists each
  case. Wrong tokens are limited to ten a minute per client address
  (`FORENSIC_AUTH_FAILURES_PER_MIN`); the placeholder the page sends before it holds a token is
  not counted. A reputation lookup that would leave the machine needs `networkAllowed: true`,
  which the page sends from the case setting; values are checked by kind, a provider's redirect to
  another host is not followed, and a Spamhaus verdict no longer carries the DQS key. `GET
  /api/health` without the client header answers `{"ok": true}` only, which is what the image's
  health check now asks; `/api/meta` parses the bundled rules once; and a numeric parameter that
  is not a number is a 400.
- A Mac connects its Ollama to a REMN served from another host with one line in Terminal,
  `curl -fsSL https://remn.tech/ollama-mac.sh | bash`: the origin is allowed now and at every
  login, and Ollama is restarted and checked. Settings
  and the "cannot reach Ollama" message give the line for the page's own origin ([AI](docs/ai.md)).
- Each case adapts to its own machines and to the analyst's review. After every run, a rule that
  stands on its own on at least half the case's hosts is folded per host as that network's
  background, whatever the clean machines said, and each finding of a rule the analyst marks false
  positive halves the priority of the rule's other findings on that host and takes a fifth off
  elsewhere. On cases built from clean hosts with one recording merged in, at level 2, the lines
  per clean host fell from 81 to 69, and an analyst dismissing benign lines from the top read 30%,
  32% and 21% fewer lines before the first finding of the attack on attack_data,
  EVTX-to-MITRE-Attack and EVTX-ATTACK-SAMPLES ([detection level](docs/detection.md#detection-level)).
- A rule's regular expressions read the first 65,536 characters of a value in both engines, as
  many as the parsers keep of a command line or a script block, so a pattern that backtracks in
  the browser can no longer hold the rules worker for minutes on a long mail body. A rule that
  read a longer value says so: the Rules view shows "long values read in part" with how many of
  its rows held one, and the message at the end of the run counts those rules. The server looks
  for such values once per run, within the rule time limit and the cancel. Seven of REMN's own
  patterns that tried a run again from each occurrence of a token now bound the text between the
  tokens to 1,000 characters, so the timing test leaves no own rule out. The token duplication UAC
  bypass rule says in its title that it pairs the binary and the logon in either order. The 92
  event rules that had no measure are measured: 20 fire on a recording of what they look for, 61
  fire only on the library they were written against and 9 on no public recording
  ([detection](docs/detection.md)). `tools/measure_rules.py --rules` measures some rules alone and
  keeps the measures of the others, and a clean machine's archive is downloaded whole, with
  retries, before it is unpacked.
- Rules, the SQL view and the case store refuse what they used to let through, and accept what
  they used to refuse. A rule sent to the server with a source other than `events` or `mails` is
  refused before any query is built; a stacked statement there used to rewrite every evidence row
  of the case with no trace. A case store opens only when DuckDB reads back file access off and
  the configuration locked. The SQL view checks a statement with DuckDB's own parser rather than a
  keyword list: it answers searches for `Set-MpPreference`, 'update', `Import-Module` or a
  semicolon inside a string, and refuses `read_csv_auto`, `parquet_scan`, `sniff_csv`, `query()`,
  a file path used as a table, the catalog views (`information_schema`, `duckdb_*`; DESCRIBE, SHOW
  and SUMMARIZE answer the same questions) and any table function other than `range`,
  `generate_series`, `unnest`, `json_each` and `json_tree`. The address search in a From display
  name and in Microsoft 365 inbox rule fields is linear: a 300 KB display name used to stop every
  request thread for minutes, and a timing test now guards both modules. Both rule engines keep a
  rule's `max_findings`, or 2,000, and keep the same findings past it: the first rows in time
  order, the largest or rarest groups, bursts in the order of the grouped fields. The browser
  engine used to drop findings past 2,000 silently, and the SQL engine ignored `max_findings`. The
  number left out is shown beside the rule in the Rules view, above the list in the Findings view
  and on the findings of that rule ([detection](docs/detection.md)).
- The home page shows detection by library and by tactic from one run of every rule on five
  public libraries at one commit: 438 of 913 held-out recordings detected at medium and above
  (EVTX-to-MITRE-Attack 112 of 279, attack_data 246 of 535, OTRF Security-Datasets 80 of 99), 72
  of the 122 ATT&CK techniques they record, the lines to read per clean host at each detection
  level, and the findings on each host of MITRE's APT29 evaluation. OTRF's atomic Windows datasets
  are a third held-out library (`tools/security_datasets.py`), and `tools/library_measures.py`
  fetches, runs and scores them all
  ([review](docs/reviews/2026-09-28-measures-across-libraries.md)).
- Microsoft 365 and Entra exports are read for what they are, and what reading them cost is said.
  A directory audit, risk or user export that names a `userPrincipalName` was read as successful,
  undated sign-ins of nobody. A record is now a sign-in only when it carries a time, a client
  address and a user or application; other exports are listed as unread, and a record inside a
  sign-in file that is not a sign-in is counted as not read. The PascalCase columns of
  `Get-MgAuditLogSignIn | Export-Csv` are read, its .NET type names are left out, and a sign-in
  whose export gives no outcome is no longer counted as a success (its `status` is empty, so rules
  on `status: "0"` no longer count it). An AuditData field longer than 131,072 characters no
  longer ends a CSV; a row the CSV reader cannot take is one parse error and the rows after it are
  read. JSON arrays and Graph pages are read one record at a time instead of loaded whole in the
  server process (a 75 MB sign-in array peaked at 228 MB, now 3 MB). A value cut at its length
  limit ends with an ellipsis. Culture dates with minutes only, a 12-hour clock, the year first or
  an offset are read with their zone, and a sign-in CSV's date order is decided from the whole
  file. The ids kept to find repeated records stop growing at 64 MiB. The evidence statistics
  (`cut`, `undated`, `dateOrderGuessed`, `repeatsUnchecked`) and the archive or package member
  notes count each of these.
- A detection level per case, from 1 (fewest lines) to 5 (every finding on its own), set when the
  case is started (2 by default) and changed on the Rules page. No level drops a finding: the
  findings of a rule that fired too often on the evtx-baseline clean machines for its severity are
  folded into one per rule and host. Every level detects 249, 123 and 266 attack_data,
  EVTX-to-MITRE-Attack and EVTX-ATTACK-SAMPLES recordings, against 245, 112 and 264 with every
  medium and higher finding raised and nothing else, and the default gives 92 lines per clean
  machine against 241. Findings an analyst decided on stay on their own. Cases started before keep
  every finding on its own until their level is set ([detection level](docs/detection.md#detection-level)).
- Host collections no longer give wrong or empty output without saying so. A JSON export is read a
  record at a time to the 4 GiB member ceiling instead of yielding nothing past 64 MiB, and
  records that cannot be read are counted on the member. Eric Zimmerman tool output is recognised
  by its header wherever it sits, and a file the parser does not recognise is reported as such.
  Velociraptor event rows are dated from their epoch seconds or EventTime and their EventData is
  mapped. Numeric dates are read day-first or month-first as the file's own dates show; a date
  that stays ambiguous is left untimed and counted, never guessed. An event's unnamed Data is kept
  to 64 KiB in `message`, on the server and in the browser. A panic in the EVTX decoder keeps the
  rows read and says the file was cut. A hive decode stopped at a limit keeps the keys it read,
  and hives up to 4 GiB are accepted. A drive layout is recognised past the 20,000-entry
  inventory. Event logs past the Hayabusa hold are named on their member and counted in the engine
  summary (`notScanned`). Hayabusa is given the .evtx files inside an archive instead of the
  archive, and is not run on XML or cloud exports. PST items libpff refuses become counted error
  rows. A cut mail body, attachments past 60 and PST attachments over 60 MiB are flagged
  (`body_truncated`, `attachments_truncated`, `not_read`), and the attachment count is the real
  one. A Sigma `ProcessId` in a process creation rule reads the new process's id.
- The detection rules do what their descriptions say. Twelve of REMN's own Windows and collection
  rules were corrected and measured again: the suspicious scheduled task rule reads only the
  task's command, so it no longer matches the XML namespace every task carries; the Kerberos rules
  read the exact failure code; a new service is judged by its program's folder rather than an
  eight-character name; LSASS readers are left out by folder and by the access right that reads
  memory, never by a name; the Office rule matches parent and child by path end and drops from
  critical to high; PowerShell's encoded and hidden switches are read in every abbreviation
  PowerShell accepts (high to medium); the script block rule no longer takes administration
  cmdlets as keywords; collected autoruns and tasks in AppData are a new low lead apart from the
  high persistence rule. Four rules whose condition cannot do what their title said (PsExec,
  pass-the-hash, and two pairs of events in a window) now say what they match and are rated one
  level lower. The Sigma converter keeps a regex's case (new operator `re_cs`), writes keywords as
  the event's JSON text holds them, skips a rule with a `timeframe`, converts an IPv4 CIDR whose
  ranged octet starts at 0, and stores its warnings on each rule; 104 rules of the SigmaHQ packs
  changed. Both engines refuse a rule that sets `then`, `window`, `distinct` or `any_in_group`
  without a group, or `then_flags` on events. The browser counts distinct values as the server
  does, and the parity test compares severity, count and escalation. On the seven clean machines
  the changed own rules raise 4 high or critical findings where they raised 50.
- The priority of a finding divides by 1 + ln n when its rule raised n findings on the same host
  or for the same user, so one loud rule no longer fills the top of the queue. The first finding of
  an attack reached the top ten in 38% of EVTX-to-MITRE-Attack recordings and 76% of
  EVTX-ATTACK-SAMPLES recordings, up from 31% and 60%.
- The Graph page draws a chain at its real size rather than squeezed into the pane: labels wrap
  to the room their column leaves (a long path is cut down to its file name) and no longer run
  over nodes, other labels or the next lane, steps keep their shape instead of stretching, and
  the tie names that were printed along the lines, rotated and stacked, show when a line is
  hovered. A chain wider than the pane scrolls sideways, by drag or wheel, with the lane names
  pinned at the left, and the selected step is scrolled into view. The report's chain pictures
  use the same layout within the 1,700 pixels they had, with titles on up to three lines.
- The pages work from the keyboard and with a screen reader, and the figures they quote come from
  the committed measure. Tables take one Tab stop and move with the arrows, Home and End, open
  with Enter and select with Space; switches, the rows and tiles that open something, and the
  messages (read out in a live region) are reachable; questions are asked in the app's own dialog
  instead of the browser's; and the text colours read at 4.5:1 or more on every surface of both
  themes. The home page reads the rule totals, what the default rules detect in each library and
  the clean-machine figures from `rules/measures.json`, `rules/measures-detail.json` and the
  SigmaHQ packs when it is built, and the level picker and the home page give each level's lines
  as `tools/detection_levels.py` counts them on that measure (`tools/level_figures.py`, checked by
  `tests/backend/test_level_figures.py`); the ATT&CK Evaluations heading and the head-to-head
  comparison, which the measure does not hold, are gone. The Dashboard says when the case summary
  could not be read, a record's JSON is highlighted with every piece escaped, and the message at
  the end of a rule run counts the findings left out rather than the rules. The AI analyst holds
  every decision that would lower a severity, leave an item out of the report or dismiss it for a
  one-by-one look, names in the triage popup, a message and the ledger the items a
  90,000-character prompt cut, and records in the ledger what the analyst's question carried that
  was addressed to a model or too deep to check. The Sigma import dialog no longer names base64
  and utf16 values as skipped, and says how many rules its 300-row list leaves out.
- Fewer pages that look right while they are wrong. In the browser store, the mail histogram, the
  Timeline and the aggregate and timeline tools search mail bodies the same way as the Mails list,
  so their counts agree with it. Emptying a server-store case keeps every browser record when the
  server does not confirm that its store is gone, and says so. A running import can be cancelled
  from the jobs panel: an upload stops, a server job is stopped and waited for, and the rows
  already written are removed with the evidence entry. A hash beside a failed upload stops at
  once. A loose file of unknown kind is no longer read as mail: a mailbox file without an
  extension is recognised by its first lines, and anything else is turned away with its name.
  Indicators keep the case of a URL's path and still find the lower-case rows of older versions.
  When collection stops at 50,000 distinct values, the console and the Indicators page say which
  import it was. An imported case bundle arrives with external lookups switched off. The
  browser-direct Ollama transport refuses an address off this machine and its local network. A
  page that throws while it draws shows the error with "try again" in its place, and a database
  the browser cannot open is explained instead of "booting…" for ever. The Timeline names a part
  it could not read. The Events and Mails pages query once when they open. With local time on,
  every time ends in its offset from UTC and every time column names its zone. The Dashboard no
  longer says no EVTX is loaded when the case holds cloud events, no longer says to run rules that
  run on their own, and names the connection that did not answer.
- CSV exports quote any value holding a semicolon or a tab, and put column names through the
  same escaping, so a value from the evidence cannot start a formula in Excel builds that split
  CSV on semicolons. The HTML report carries its own content security policy (no script, no
  remote loads), and the build's source link is only ever an http(s) URL.
- The documentation says only what the repository can show. The detection figures in the README
  and `docs/detection.md` are those of the committed rule measure (`rules/measures.json` and
  `rules/measures-detail.json`), and `tests/backend/test_quoted_measures.py` fails when a page
  quotes another; figures from runs whose scripts are not in the repository are gone. The quick
  start works from a clone on Linux, macOS and Windows, the screenshots show the current
  interface, and `.env.example` lists every variable the backend reads at its default, with a test
  that fails on one it misses. A code of conduct, an issue-template config and `SECURITY.md` send
  security reports to GitHub's private vulnerability reporting. `THIRD_PARTY_NOTICES.md` is
  written from the lock files by `tools/third_party_notices.py`: every shipped Python, npm and
  Rust package with the licence it declares, the copyleft components (extract-msg, the dissect
  packages, Hayabusa in the Docker image and others) with how REMN uses each, the licence texts of
  the browser application, the bundled Tranco list, and the corpora behind the published rates
  (Phishing Pot is non-commercial). A test fails when a lock gains a package the notices do not
  list.
- Server errors and limits say what they are, and engine findings join REMN's incidents. A message
  written for the analyst, such as an export the event-log import does not recognise, is shown as
  it is instead of as a server failure with a reference. A case store whose lockdown did not take
  effect answers 503 saying so. Story, relationship and mail enrichment builds of a server case
  stop at FORENSIC_STORE_QUERY_MAX_S like the other store reads, and cancelling a rule run stops
  the rule that is running. Server case indicators keep the case of a URL's path and query, as the
  browser store does. Health gives the largest chunked upload the staging area can really take,
  and each package parse sets its staging room aside (at most half the area), so parses that run
  together are never promised the same room. A parse of event logs starts in about half the time,
  since the mail parsers load only for mail, and an error nothing caught in the parse process
  reaches the server log by type and place only. Hayabusa detections name the user, host and
  address REMN's rules name, so both engines' findings on one event share an incident. The public
  profile's Caddy image ships and serves LICENSE and THIRD_PARTY_NOTICES.md.
- Public instance limits: a chunk upload over 64 MiB is refused before it is read (by Caddy and by
  the server), unfinished uploads reserve the size they announced in the staging budget, and the
  chains and mail enrichment paths refuse a server case key in browser-only mode, as stories and
  relationships already did. A non-ASCII access token is a 401 rather than a server error.
- A server case store records its schema version and is never opened half-way by a release that
  cannot read it. A store written by an older release, or before versions were kept, is upgraded
  when it is opened, in one transaction: the store keeps a record of the step and the log says it,
  and a step that fails rolls back and leaves the store as it was. A store written by a newer
  release is refused before anything in it changes, and the store routes answer 409
  (`storeVersion`) with a message naming both versions. `tools/store_backup.py` backs up, checks
  and restores the server stores: it copies each store byte for byte, write-ahead log included,
  while it holds the store read-only, writes a manifest of digests, schema version and row counts,
  and opens the copy to check it. A store the server holds open is skipped with the reason, and
  while the tool holds a store the server answers that case with 503 (`storeBusy`). A restore
  checks the backup first and never writes over a case; with `--replace` it keeps the case it
  replaces aside. `docs/setup.md` gives the backup, upgrade and rollback steps. A store query
  (search, count, aggregate, stack, timeline, facets, pivot, a row, the summary, the indicator
  list, SQL) past `FORENSIC_STORE_QUERY_MAX_S` (60 s) is stopped and answered with 504
  (`queryStopped`) and a message naming the limit. A rule past `FORENSIC_STORE_RULE_MAX_S` (300 s)
  is stopped, listed among the run's errors, and the run goes on; the SQL view's fixed 30 s gives
  way to the store query limit. `FORENSIC_STORE_MEMORY_MB` and `FORENSIC_STORE_THREADS` set what
  each open store may use. A store unused for `FORENSIC_STORE_IDLE_S` seconds (600) is closed once
  no request or job holds it, and opens again on its next use. REMN does not encrypt stores,
  backups or the browser database, and the security model now says that a server keeping evidence
  must keep its cases folder, staging area and backups on an encrypted volume.
- Levels measured rather than inherited: 116 low rules that raise nothing on the evtx-baseline
  clean machines are now medium, and ten rules whose only findings are on those machines are now
  low (SigmaHQ rules through `rules/community/levels.json`, which a re-import keeps; REMN's own
  in their files). Detections go from 235 to 245 of 535 attack_data recordings, 109 to 112 of 279
  EVTX-to-MITRE-Attack files and 260 to 264 of 278 EVTX-ATTACK-SAMPLES files, and medium and
  higher findings on the clean machines from 2,134 to 1,684.
- The parsers are tested on files the real tools wrote, and the defects those files showed are
  fixed. Prefetch from Windows 8.1 (version 26) is read instead of failing; a Windows 7 file no
  longer gains a run in 1601; the Windows 10 1903 and Windows 11 layouts give their real run count
  and the executable's full path. An Outlook `.msg` whose 8-bit strings only its internet code
  page names (Big5, for example) is no longer mojibake. A UTF-16 log with Windows line ends is no
  longer a failed member. Velociraptor's `Windows.NTFS.MFT` rows give every time of the entry
  under its path, and the EventData columns of its `Windows.EventLogs.Kerberoasting` rows reach
  the fields the Kerberoasting rule reads. Samples from plaso and Apache Tika are committed under
  `tests/fixtures/real/`; samples that are too large, under the AGPL or that name people
  (Velociraptor, Splunk attack_data, some of Tika's) are downloaded by pinned URL and SHA-256 by
  tests marked heavy, which run nightly in CI. Expected values come from those projects' own tests
  and golden outputs, or from an independent second reading.
- The staging area is sized from its disk, and archives expand only as far as it and their own
  size allow. Outside browser-only mode `FORENSIC_TMP_MAX_GB` now defaults to 0, which lets the
  staging area use the free space of its disk less a tenth of that disk (at most 10 GiB), so a
  default install no longer refuses an upload above 4 GiB. A file the staging area can never hold
  is refused with 413 and a message naming what sets the limit, instead of being told to try again
  shortly; a file that has to wait gets 507 saying how much is held and when it frees. One package
  member may take at most half the staging area, and never more than 4 GiB, and everything a parse
  holds there at once (nested archives, an expanded 7z, a decoded cabinet) stays within what the
  area had room for when the parse began. An archive expands to at most 200 times its own size,
  and never less than 64 MiB: zip and 7z members past that are listed as skipped with the reason,
  a compressed tar stops its walk there and lists the rest as one `(rest of archive)` entry, and a
  7z is also stopped by what it actually decompresses, not only by the sizes it declares. A tar
  inside a mail attachment is walked over at most the analysis limit of decompressed data, 10,000
  headers and 10 seconds, and is flagged as partly analysed when it stops early. The folders of an
  expanded 7z and of event logs staged for Hayabusa are swept like the upload staging area, and a
  restart removes what a stopped parse left behind.
- 39 rules for techniques the default rules missed in attack_data
  (`rules/windows/technique-gaps.yaml`): directory and Kerberos abuse, PowerShell discovery and
  tooling, obfuscated command lines, registry, Python and browser-policy persistence, LSA
  protection and Defender tampering, EFI boot files, credential stores and known attacker tools.
  They add 46 attack_data detections, which does not count as held out for them, fire on none of
  the clean machines, and add no detection on the two other libraries yet.
- The address names the case, the page and the finding, story, event or mail open there
  (`/case/12-lx3k9q2a/findings?finding=314`), so a reload keeps the place, Back and Forward move
  between pages, and a link opens its place only in the browser that holds that case; a link from
  another browser or to a deleted case is refused with a message. A page that fails while drawing
  shows what failed in its place with "go back", "try again" and "reload", and the rest of the app
  stays usable; a start that cannot open the browser database, or is held back by an older tab,
  says so instead of waiting. Each page's code is fetched when it is first opened, which brings
  the first download from 1.9 MB to 0.34 MB; CI now holds the largest chunk under 600,000 bytes
  and the entry under 420,000. Opening another page moves the keyboard focus to its heading,
  dialogs keep Tab inside them and give the focus back to the button that opened them, and buttons
  that show only an icon carry a name for screen readers. Findings, Review, Settings, Stories and
  Report are now built from parts in their own files, with no change to what they show, and the
  query bar, rule loading and running, EVTX flattening, the file ledger, record keys and the mail
  HTML sanitiser have tests of their own.
- Hostile text no longer holds the server or the browser in a regular expression. Thirty-five
  patterns of the backend (HTML attachments, mail headers and display names, URLs, Office, PDF and
  archive members, EVTX XML, reg query output, M365 dates, rule thresholds) and twelve of the
  browser code (the EVTX parser's trims, host and file name trims, chain step titles, field values
  in claim checks, rule durations and thresholds, display names) took a time that grew with the
  square of a run in the text or faster, so a field or attachment of a few hundred kilobytes held
  a worker for tens of seconds. Each is now matched from the first character of a run, up to the
  next opening of the same tag, or up to the last closing bracket, with the same results on
  well-formed text. Two bundled rules (unquoted service path, renamed PsExec pipe) are rewritten
  the same way and keep their measures. `tests/backend/test_regex_timing.py` and
  `frontend/src/test/regexTiming.test.ts` time every pattern the code writes, and the `re`
  patterns of REMN's own rule packs, on hostile text built from each pattern. Seven bundled rules
  and some converted community rules can still slow the browser's rules worker on a crafted value,
  because no rewrite that RE2 also accepts keeps what they match (`docs/security.md`).
- `win-discovery-burst`: one program starting four or more different discovery commands (whoami,
  net, nltest, ipconfig and others) within ten minutes. Written from ATT&CK before any recording
  was read, so every library is held out for it: it adds two attack_data detections and raises
  one finding across the evtx-baseline clean machines.
- Each parse of uploaded evidence runs in a process of its own. Event logs and their archives,
  mail of every format including PST, packages and collections, the attachment analysis inside
  them and a single attachment dropped for analysis were read inside the web server, which holds
  the access token, the provider keys and every case store, so a memory-safety bug in libpff, the
  EVTX reader or an attachment analyser gave all of that to whoever wrote the file. The parse
  process starts without the server's environment or settings and works in a folder of its own in
  the staging area. Where the system enforces them it has a memory limit (`FORENSIC_PARSE_MAX_MB`,
  4096 MiB, 1024 in browser-only mode) and a processor-time limit (`FORENSIC_PARSE_MAX_CPU_S`, six
  hours). On Linux, where an unprivileged network namespace is allowed, it has no network. When
  the server runs as root and `FORENSIC_PARSE_UID` names an account, it runs as that account. It
  is stopped at the ingest deadline, which used to be checked only between records, at its memory
  limit and when its job is cancelled; the rows read before a stop are kept, and the stream or the
  job says what stopped it and while reading which member. A member that ran the parse out of
  memory says so on its entry. The native decoders and Hayabusa also start without the server's
  environment. Starting the process adds about 0.2 s to every file; on a 90,000-event archive the
  browser-store stream is 7% slower and the server-store ingest 25% shorter.
  `FORENSIC_PARSE_ISOLATION=0` parses in the server process again, for debugging;
  `docs/security.md` says what each system enforces and what turning it off gives up.
- Documentation: an architecture page (the parts, the two modes, where evidence goes in a diagram,
  the web and parse processes and job slots, accounts and roles, the files on disk), an API
  reference listing every route under /api/ with its method, the role it needs, whether a
  browser-only instance answers it and its main fields, a guide to writing rules (format, fields,
  operators, trying a rule, the checks and measures a shipped rule passes, importing Sigma and
  Sublime rules, the regular expression shapes that backtrack in the browser engine), and a page
  of frequently asked questions. The install starts with the clone line and gives commands that
  work on Linux, macOS and Windows PowerShell. The screenshots are new captures of the current app
  on the demo case. `tools/detection_levels.py` computes the detection-level table from the
  committed measures, and the page shows its output. Two backend tests hold the pages to the code:
  one compares the API reference with the URL configuration, the other checks the figures the
  pages quote against the measures, the packs, the rule files, the level script and the regular
  expression timing test.
- A home page. REMN opens on it until a case holds evidence, and the wordmark leads back to it
  after that. It shows what the tool reads, how the rules are measured and what the measures
  show: the rule totals, recordings and clean-host baseline read live from `rules/measures.json`
  (the server's `/api/meta` now carries how many rules were measured and how many were seen to
  detect), the head-to-head with Hayabusa and Chainsaw on EVTX-to-MITRE-Attack, the held-out
  attack_data run, the evtx-baseline false positives and the mail corpora, each dated to the
  review it comes from. New case starts a case (taking over the untouched first one) and can
  import evidence as it is created; Open demo case opens the Northstar lab. The REMN mark, a block
  wearing away into dither, replaces the R in the sidebar.
- The AI features promise less and hold back more. The Claude Code connector is off until an
  operator sets `CLAUDE_CODE_ENABLED=1`, and the settings page and `docs/ai.md` say what turning
  it on means: one sign-in on the server machine, shared by every analyst who picks it, and
  evidence excerpts leaving the machine. Its status answer says only whether it is signed in and
  usable, nothing about the account. No model name is built in any more: with none set, the server
  uses the analyst's pick, else the first model its Ollama lists, and the answer names the model
  used, so an install whose only model is the old default keeps working. A sentence or text that
  names no address, account or hash is "nothing to check" instead of verified, and the report and
  the AI panel count sentences by state. A proposal made after evidence text addressed to a model,
  or after evidence too long for that check to read whole, is never accepted by "accept all"; in
  the triage pass this holds for the whole batch, and the inbox says how many proposals wait and
  why. On an invented set the check finds 11 of 48 payloads (none encoded, 1 of 16 in other
  languages), and `docs/ai.md` says so. The triage mode that wrote decisions directly, which
  nothing called, is gone.
- Eleven rules for directory changes on a domain controller (`rules/windows/directory.yaml`):
  accounts weakened for AS-REP roasting or offline cracking, Kerberos delegation granted
  (including resource-based delegation), passwords set never to expire, permissions changed on
  the domain root, AdminSDHolder or other objects, extended rights rewritten, DCShadow server
  objects, domain policy changed by a user, the Special Groups table changed, sensitive user
  rights assigned and the Guest account enabled. They catch about 20 files of
  EVTX-to-MITRE-Attack the default rules missed and fire on none of the evtx-baseline machines.
- Stories attribute only what the records tie. Hosts of one short name in two domains
  (DC01.a.example and DC01.b.example) stay two hosts with their own sessions and stories, a record
  naming one without its domain joins neither, and each host says how it was keyed. A flag whose
  record ties it to no account or session, as SYSTEM's, a service's or a management agent's, stays
  its host's instead of joining the person seated there; the host's story links to that person's
  as one incident by time and place. A session whose logoff is not in the evidence is open only to
  its last record, not for two days, and a handle opened or a thread created (Sysmon 10, 8) is
  tied through the program that did it. An outside address a finding names pulls records into a
  story only when a high finding names it, findings of two rules do, or no one else in the case
  uses it, and each pulled step says which; an office's address flagged once ties nothing, and an
  organisation's shared egress needs two people signing in from it, not five. A story's confidence
  is high, medium or low by how many of its flagged steps a record ties, with that count shown in
  the list, the story, the report and the Attack Flow export; a snapshot saved before keeps its
  "strong" label until the story is built again. A browser case says that who is who was read from
  the rows it posted. Chain findings carry only the techniques their steps show, a flagged event
  the chain builder does not model stays as a step, and events fold into one step only when they
  agree on address, account and target. The unused chain builds (`buildChains`,
  `chains_for_store`) are gone, `/api/chains/build` refuses a store key, and a relationship edge's
  assertion class is read from a field.
- Rules for the logs of server products (`rules/windows/other-products.yaml`): SQL Server audit
  tampering, role membership, new logins, sa enabled, failed logins, options that run code and
  single-user starts; password guessing against OpenSSH; Certificate Services requests with a
  subject alternative name, CA permission, template and audit changes, CA backups and weak
  certificate mappings; DNS plugin DLLs, logging changes and wildcard or WPAD records; BitLocker
  password protectors and encryption starts. SQL Server audit records and sshd lines are now
  parsed into who, what and from where, in the server and the browser parser alike. The rules
  catch 27 files of EVTX-to-MITRE-Attack the default rules missed and fire on none of the
  evtx-baseline machines.
- A server that a small team shares can give each person an account. `backend/manage.py accounts`
  creates, lists, disables, enables and rotates accounts, revokes their tokens, changes their
  roles and sets who may open a case. The accounts live in `accounts.json` in the data directory,
  written whole and readable by the server's account only; each token is random, shown once and
  kept as a salted digest. While that file holds no account nothing changes: no token on one's own
  machine, or the one shared `FORENSIC_AUTH_TOKEN`, which stays as the single-user mode. Once it
  holds one, every request needs a personal token. An admin sees every case and the audit log, an
  analyst creates cases and works on the ones it owns or is a member of, and a viewer reads its
  cases and changes nothing. A case records its owner and members, its key alone no longer opens
  it, and the case and job listings show each account only what it may read. Every route declares
  what it needs, and a test fails on one that does not. Every change, every upload, import and
  export, every refused request and every failed sign-in is appended to `audit.log` in an HMAC
  chain under `FORENSIC_AUDIT_KEY` (or a key in `audit.key`); an admin checks the chain with
  `manage.py audit verify` or `GET /api/audit/verify`, and it does not protect against whoever
  holds the key. The page asks for the personal token, shows the account and its role, and
  disables a viewer's changes with the reason; a case's owner adds members in Settings. Findings,
  notes and decisions stay in each browser. A file added from a second browser under an evidence
  number the case already uses is refused instead of mixed with the first.
- PowerShell 4103 and 800 events now carry the command they record, rebuilt from its parameter
  bindings or taken as typed, with the user and the script, in the server and the browser parser
  alike. Twelve rules read those commands (`rules/windows/powershell-commands.yaml`):
  privileged group listing, Kerberoasting from PowerShell, SPN and trust discovery, service path
  and failure-command changes, New-Service, BITS transfers, permanent WMI subscriptions,
  PrintDemon printer ports, AMSI bypasses, named pipe shells and OpenSSH enabled. They catch 15
  files of EVTX-to-MITRE-Attack the default rules missed and fire on none of the evtx-baseline
  machines, and no other bundled rule changes its findings.
- The case report can go to a client. The Word export now carries everything the HTML report
  prints: the questions, the model's part, the story detail, the claim notes, the lead marks, the
  relationship references, how the report was produced and where it stops. The report gains the
  engagement, the scope (taken from the evidence when the analyst writes none, and saying so), a
  TLP marking and confidentiality line on every page, a conclusion with the analyst's own
  confidence, impact (the hosts and accounts the confirmed items name), containment,
  recommendations, an indicator appendix, and a table of the ATT&CK techniques of the confirmed
  findings. The cover's rating is now called completeness. The report can be written in English or
  French: dates, numbers and sizes follow the language, `<html lang>` and the Word language are
  set, and printed pages carry a running header and page numbers. It can be issued under a firm's
  name, cover line and logo (PNG or JPEG, 200 KB at most, the cap shown when refused); with
  neither set it keeps today's English look. Each Sigma rule's author is printed beside its
  findings in the HTML and Word reports, as the Detection Rule License asks. An analyst's false
  positives and escalations no longer weigh on the priority of other cases in the browser: a case
  reads its own, plus those of the other cases the analyst chooses with "past decisions" on the
  Findings page. The "How AI was used" section prints the ledger's head in full and says what its
  unkeyed hash chain shows (an entry changed, an entry removed from among later ones, a gap in the
  numbering) and what it does not (the newest entries removed, or the chain hashed again by
  whoever holds the case).
- The Events page stacks a field (least-frequency analysis): its "stack" button lists every
  value of an image, parent image, process, command line, path, service, scheduled task,
  object, file, user, workstation, address, DNS query or provider and event ID pair among
  the events the filter keeps, the rarest first (on the fewest hosts, then in the fewest
  events) or the most frequent, each with its events, "on 1 of N hosts" (naming them when
  five or fewer) and its first and last time. Paths, programs, services and accounts group
  without regard to case, and hosts count without their domain. A stack past 500 values says
  how many there are, and clicking a value filters the events to it. The browser and server
  stores give the same stack, held by the parity fixture (`stacks.json`), and the server
  answers at `POST /api/store/<key>/stack`.
- The Findings page sorts by priority, what to look at first, and says why: each finding
  weighs its severity (the review override first) times its rule's confidence, times how far
  its rule's measure says it can be believed (as the stories weigh it), times how rare its rule
  is in the case (1.5 when it fired on one host of at least three, 0.75 when on half or more),
  plus a point for each other rule on the same host or user within 24 hours and a point more
  for each other tactic among them (at most 6). An analyst's earlier decision on the same rule
  and the same entities, in this case or another case of this browser, counts too: escalated
  adds 5, false positive keeps a quarter of the score, and the reason says where and when
  ("marked false positive in case Acme on 2026-08-14"). Reviewed and false-positive findings
  sort below the rest; severity and newest remain as sorts. A decision made on the Findings page
  is now recorded as the analyst's, with its date.
- A Microsoft 365 compromise can be investigated from the exports a responder is usually given.
  Entra ID directory audits (Graph JSON, and the admin centre's JSON and CSV downloads, including
  a CSV whose first columns are in the portal's language), ID Protection risk detections and risky
  users (Graph JSON, or their properties as CSV) and the Exchange Online message trace
  (Get-MessageTrace and Get-MessageTraceV2 written with Export-Csv, and the admin centre's
  enhanced summary and extended reports) are read into the events table, each recognised by its
  content; a record of another kind in such a file is counted as not read, and its member says so.
  Every Microsoft 365 export may be written in UTF-16 or UTF-32 with a byte order mark. An
  evidence file can be read again from its detail on the Evidence page with a date order and a
  time zone set for it; the import records the setting, counts the records it applied to, and
  counts the dates it guessed and the times it read as UTC. A directory activity carries the audit
  log's name for it, so the existing rules, stories and chains find it in either export. Eight new
  rules, not yet measured, report risk detections and risky users at medium or high risk, a risk
  followed within a day by an inbox rule of the same account, passkeys and other sign-in methods
  added, devices registered, application permissions granted to a service principal, and mail the
  message trace shows leaving the organisation. A message trace export of exactly 1,000 or 5,000
  rows, and a directory audit download of 250,000 records, carries a gaps badge.
- Disk artifacts sit on the case timeline with what each of their times means, next to the
  event logs. An MFTECmd `$MFT` entry becomes a row per distinct `$STANDARD_INFORMATION` time and
  per `$FILE_NAME` time that differs from it, each saying which it is (`SI created, modified`,
  `FN created`, with the MACB mark in the summary), where it used to keep only its `$SI` creation
  time; an entry whose `$SI` creation time is earlier than its `$FN` one, or whose `$SI` times
  have no sub-second part, is marked as a possible timestomp. An MFTECmd `$J` row has its update
  time, its path and its reasons (`operation: FileCreate|Close`), where it had no time and no
  path. PECmd's earlier runs are execution rows as well as the last one. EvtxECmd's `Payload`
  goes through the EVTX parser's own mapping, so an exported 4624 or 4688 carries its logon type,
  source address and command line as a `.evtx` does. The event detail and the Timesketch and
  Timeline Explorer exports (`timestamp_desc`) say what each time is.
- A CSV or TSV export is read whole, up to the 4 GiB member ceiling, instead of stopping at
  64 MiB, which kept only the start of a volume's `$MFT` or `$J` output. JSON exports keep the
  64 MiB budget, and every member read only in part (a parse limit, a line limit, a triage
  record cap) is now also named in what the evidence cannot show.
- A drive-layout collection's `$MFT` and USN journal can be read by dissect with the new setting
  "read the $MFT and USN journal" (off by default: they run to millions of records and share
  the package's decoding time with Hayabusa).
- A case can be read as the questions an investigation has to answer. The new Questions page
  takes scenarios from DFIQ (Data Exfiltration, Suspicious DNS Query, Host Persistence Audit,
  Lateral Movement: 33 of DFIQ 1.0.1's questions, those REMN's evidence can answer, with their
  DFIQ ids) and REMN's own (dwell time, from the first to the last attacker activity, and
  business email compromise exposure for Microsoft 365 and mail: 20 questions, ids starting
  with 0). Each question says whether the case holds the evidence to answer it ("not covered:
  no browser history in this case"), read from the counts ingestion keeps, opens its searches
  on the Events or Mails page with the number of rows they find, and lists the rules whose ATT&CK
  techniques or tags relate to it with their findings. The analyst answers each question (open,
  answered, cannot be answered from this evidence) with a text and the rows and findings it
  cites; a row is cited from its detail, by its record key, so the citation follows the record
  when the evidence is added again or the case imported. The answers go with the case bundle
  and into the report, whose new Questions section prints each question with its answer and
  citations and flags the unanswered ones, and whose "Where it stops" counts them. The catalog
  is generated by `tools/dfiq_import.py` from a DFIQ release and `tools/dfiq_remn.yaml` and
  bundled; the browser database gains a table for the answers (version 8). See
  [docs/questions.md](docs/questions.md).

## 0.2.0 (2026-09-26)

- A story's score favours weight and attack order over breadth: it follows the heaviest run of
  its findings whose phases come in ATT&CK's order as time goes (after RapSheet), each finding
  weighing its severity (critical 10, high 6, medium 3, low 1) times how far its rule's measure
  says it can be believed (a lead, a rule never measured and one that fires on clean machines
  weigh less), with the other techniques adding at most 20 points, each counted once however
  many findings its rules raised, and a mail-led chain ten. An administrator's whoami, PsExec and
  scheduled task (three medium findings) no longer outrank a critical shadow-copy deletion (16
  against 24, where they scored 30 against 22), and a story is raised to high only by three
  distinct techniques in three phases whose medium findings come from rules that are neither
  leads nor noisy. The story says why (`scoreParts`, a sentence of its summary, the score's
  tooltip). Low findings add up (Splunk's risk-based alerting): a person or host whose low
  findings come from three rules of two tactics, or four rules, within seven days starts a story
  (`startKind: "accumulated"`, each step tied by "findings of 3 rules on them within 7 days"),
  with the thresholds as case settings. A step says how rare its parent and child programs, its
  logon path or its outside domain are in the case ("seen on 1 of 40 hosts", `rarity`), and a
  story past 400 steps keeps its rarest context first. On APT29's first day the stories keep
  their order and the hosts not attacked that day fall further behind the intrusion (SCRANTON
  74, pbeesly 55, NEWYORK 31, NASHUA 23, UTICA 22, where they scored 82, 64, 46, 28 and 28; with
  the community packs NASHUA, where the intruder moved, scores 62 against NEWYORK's 31); the
  lab's attacks stay critical and score 84 to 100.
- The analyst can now decide on a story instead of only annotating it, and the decisions hold
  after every rebuild and go with the case bundle. A story is decided open, reviewed, confirmed
  incident, benign or false positive, with a reason: the report's verdict (and the Review page's,
  read in the same place) counts a confirmed story as a confirmed incident, with its findings in
  the threat profile and "What happened", a benign or false positive story is not printed and
  counts with the false positives, and "reviewed items only" prints the decided stories. A step
  can be confirmed or disputed with its tie: a disputed step is struck out on the page and left
  out of the story's phases, severity and headline, and listed under its story in the report;
  its finding changes only when the analyst also marks it false positive, through the findings
  review. A step's records can be taken out of a story, a story merged into another or split at
  a step, each with a reason, as overrides applied after each build: nothing is merged into a
  story decided benign or false positive, and merging two organisations' stories is asked in the
  page. Decisions hold on to their story as notes do and to their records inside it; those a
  rebuild can no longer place are listed to attach again or delete, and the report counts them.
  A story's timeline exports as CSV and JSON through the app's export helpers (a cell a
  spreadsheet would read as a formula is neutralised) and as Markdown to paste into a report. A
  case bundle now also renumbers the finding keys in the anchors of story notes on import.
- One intrusion now reads as one story, or as a linked set of them. A flag that names no one (a
  task Windows ran, a script block, a Sysmon handle) joins the one person who was on its host
  then, whose console or RDP session was open or whose own flagged steps there are within fifteen
  minutes, with a medium tie that says so; with two people or more on the host it stays the
  host's and says who was on. Stories are linked when a hop or explicit credentials go from one
  story's person or host to another's host or account, when a program of one descends from
  another's, or when one record names both people (a password reset, an account enabled), each
  link with its basis and confidence; the stories strong and medium links join are an incident
  (`incidents` in the build, `incident` and `links` on each story), never through a finding
  marked false positive, never across organisations, twenty stories at most with the rest named.
  A host's own flags make a story only when one is critical, of a rule measured to detect and
  quiet on clean machines, of medium or more in two phases from rules not seen firing on clean
  machines, or linked to a person's story; otherwise they are listed as "a host's lone lead". The
  Stories page lists an incident's stories together and shows a story's linked stories, and the
  report prints an incident's stories under one heading. On the first day of the APT29
  evaluation the five stories (pbeesly's and four hosts', all high) are now one, hers.
- A story has a spine: the few steps, fifteen at most, that carry it from the way in to the worst
  of it, found by walking the story's own ties (its sessions, process trees, hops and where they
  came from, the attacker's address, the phishing chain) back from its worst finding to an
  initial access step and forward to its flags, each step keeping its tie (`spine` and
  `spineBasis` on each story). The Stories page opens a story on its spine, with a toggle to the
  full timeline, and the report prints each story's spine before its phases. When the ties reach
  no way in, the spine starts at the earliest flag and says the way in is not in the evidence. A
  story downloads as a MITRE CTID Attack Flow (a STIX 2.1 bundle of scope incident, an action
  per spine step with its ATT&CK technique and tactic and the confidence of its tie, its hosts,
  accounts and addresses as assets), and a campaign as a STIX 2.1 grouping (suspicious activity)
  of its stories' flows, its infrastructure and the accounts it reached.
- Stories no longer lose what matters to routine activity or to their own caps. A program a
  person ran with no finding joins their story only when it ran in the story's logon session or
  process tree, not for naming them; past 400 steps a story keeps its flags, then its
  persistence, privilege, credential and lateral steps, then its sessions and sources, cuts the
  programs run with no finding and the routine records first, and says how many steps it cut
  (`stepsTruncated`, in the story, its "where it stops" and the stats). The flags of the stories
  past the 200 a case keeps, or cut from their story, are listed among the flags in no story
  with the reason. Failed logons and mails received join the incident nearest them instead of
  chaining two: a spray's daily failures no longer make one story of two intrusions three weeks
  apart. An address most of the organisation's users sign in from (an office's NAT, a VPN's
  egress) ties nothing to a story and joins no stories into a campaign, and a campaign lists the
  accounts its sources reached within two days of its stories only. A selection past its cap,
  in a server case or a browser case, reads the tasks, services, account and group changes, log
  clears and mailbox rules first and then the records nearest a flag, instead of the earliest; a
  server case says when the names, hosts or addresses it selects by were cut, and the page says
  so; the API holds the story and step counts a caller asks for to 1,000 and 2,000.
- The Stories page and the report no longer show stories the case has moved past as current: a
  build keeps a digest of what it read (the findings with their effective severity, the
  evidence files, the settings), and after a rule run, a false positive, a severity set by hand,
  new evidence or a settings change the page builds the stories again when the last build was
  small, or says they are out of date with a button to rebuild, and the report says so. An
  analyst's note holds on to what its story is about (the account's forms or the host, and its
  findings) instead of its label and first day, so new evidence that renames a story or moves its
  start no longer hides the note from the page and the report; notes saved before are still
  read, a note whose story is gone is listed to attach again or delete, a note's claim check is
  shown again when it is opened, the page asks before a story switch throws away a note being
  typed, and two tabs saving notes keep both. The report prints where a cut build stops (the
  truncation warnings and a story with no initial access), and every cut says so: findings citing
  more than 2,000 records, undated flagged mails, high-risk mails past the 300 riskiest (now
  capped as on the server), more than 40 flag windows read as one span, and what the browser's
  shared cap left out. A browser build stays under the server's 64 MiB request limit, cutting long
  command lines and script blocks first and saying what it left out. "Ask the analyst" gives the
  story's titles and reasons to the model as evidence, not as the analyst's words, and a story
  step added to the case timeline opens at that step, or says its story is gone.
- Carrier-grade NAT's shared addresses (100.64.0.0/10, a provider's or Tailscale's) are inside
  the network for stories: an RDP logon from one is lateral movement, not initial access from
  the internet, and a finding naming one does not make it the attacker's address.
- Hops and sessions read the domain controllers' Kerberos and NTLM records, which stories used to
  treat only as routine. A service ticket (4769) with a logon's GUID is that logon's ticket
  (strong), and without it a ticket for the host's own account asked for within a minute before a
  network logon of that account is its ticket by time (medium): the hop says which service was
  asked for, holds the ticket, and comes from the ticket's client address when the logon names
  no source. Explicit credentials (4648) reach the logon of their target GUID, or of its ticket,
  instead of the next logon in time; an NTLM validation (4776) names the workstation of a
  network logon that names none (medium); a machine account's ticket, and a 4648 and a 4769 of
  one GUID, say whose address a client address is. A NewCredentials logon (4624 type 9, `runas
  /netonly`) that uses another account on the network is a lateral-movement step that names both
  accounts, so it joins both stories, and a way into the hosts that account then logged on to
  from it. A host whose clock differs from the domain controller's by more than the ties by time
  allow says so, with the median offset, and those ties allow for it. Server and browser cases
  read the domain controllers' records of the flagged accounts, hosts and addresses in the flag
  windows (at most 20,000, a cut named) though the domain controllers are not flagged. On MITRE's
  APT29 day 1, five of NASHUA's network logons that named no source now come from SCRANTON by
  their tickets, and the lateral movement from SCRANTON to NASHUA gains a hop; the same five
  stories keep their scores. See "Sessions, hops and what ran" in `docs/stories.md`.
- A record names the account its System header's SID is (the user PowerShell's script blocks
  and many operational logs name only there) when it is a user's SID, joined to the account by
  a logon of any day, so the flagged script blocks on a victim's host are steps of the victim's
  story instead of a story of the host: on MITRE's APT29 day 1, the 31 flagged script blocks of
  SCRANTON and NASHUA join pbeesly's story. A SID written where a name goes (a firewall rule's
  `ModifyingUser`) is read as a SID; a service's, an IIS application pool's, a virtual
  machine's or a group's SID is never a person, and the firewall service's no longer makes a
  story. A machine account is never a story's subject: a service an SCCM site server installs
  over `ADMIN$` is a story of its host. With no internal domain set, `CONTOSO\alice` no longer
  joins an attacker's `alice@contoso.co` because it sorts before `contoso.com`: a NetBIOS name
  that is the first label of two organisations' domains joins neither and is possibly either. A
  bare name the case writes for one account only is possibly, not surely, that account when it
  is another organisation's; one name under two SIDs of its domain (an account deleted and
  created again) is noted. A server case reads who is who over the whole case rather than the
  records selected around its flags. See "Who is who" in `docs/stories.md`.
- Host lineage no longer puts one person's activity in another's session or ties by time what it
  reports as sure. Windows hands logon ids out again after a reboot: a record after the session
  of its logon id ended, before the first logon of that id, or of another account than the
  session's is in a session of its own (marked as one whose logon is not in the evidence), where
  it used to join the last session of that id as a strong tie. A record keeps the confidence of
  its own tie into a story: a program WmiPrvSE or WinRM started, a WinRM shell or an RDP session
  manager's record placed in a session by time, and a service installed after an admin share
  with nothing but time between them (PsExec's pattern without the `svcctl` or `PSEXESVC` pipe,
  the installing logon id or the service's program written through the share) are medium, and a
  story whose flag rests on one of them is medium; they were all strong. A 4688 whose parent's
  program is named no longer takes a creation of another program under the same process id as
  its parent, and with the id alone a parent is looked for a day back instead of a week. Both
  logons of a split token are the story's session. A synthetic case of 150,000 records with 6,000
  remote executions builds its stories in 8 s instead of 40 s, and one of 300,000 with 12,000 in
  17 s instead of 133 s: the per-record lookups read the sessions of one host by time instead of
  every session, and each record's accounts are read once.
- Stories are checked on a recorded intrusion, MITRE's APT29 evaluation as OTRF's Security-Datasets
  recorded it (NXLog JSON, MIT, fetched on demand): `tools/apt29_stories.py` converts its records to
  the rows an `.evtx` of them gives (NXLog's own fields back into the record's System, its local
  time to UTC, and what it kept only in the rendered message read back), runs REMN's rules and
  builds the stories through the server path, and prints each story with its checks;
  `tests/backend/test_apt29_stories.py` runs them when `REMN_APT29` names the folder
  (`pytest -m heavy`). On day 1 no story is about a SID or a service account, and pbeesly's story
  holds the script blocks pbeesly ran and reaches NASHUA through its hops, the domain controller
  and the host left alone raise no high story, and the intrusion reads as one story.
- An .evtx file can be parsed in the browser and never uploaded: a case kept in the browser has a
  setting, "parse .evtx files in this browser", off by default. The file is read 64 KiB chunk by
  chunk by the server's own decoder, the Rust `evtx` crate, compiled to a 259 KB WebAssembly module
  (`frontend/wasm/evtx`, rebuilt byte for byte in CI from a pinned toolchain), and flattened by a
  TypeScript port of the server's flattening that makes the same rows: every row of the golden
  corpus's five event logs and all 37,364 rows of EVTX-ATTACK-SAMPLES are identical, and so is each
  file's ledger (record ranges and holes, clock steps, chunk checksums). The evidence says "parsed
  in this browser", no size cap of the server applies, the upload notice is not shown, and the
  digest of the bytes the parser read is checked against the file's SHA-256. Hayabusa does not run
  on such a file; the rules run in the browser as for any other.
- Responder exports. The Report page writes the report as a Word document (.docx) with the same
  sections, verdict and confidence as the HTML report, as headings, paragraphs and tables a team
  can edit before it goes out (the graphs stay in the HTML report). It also exports the case as a
  timeline for Timesketch (JSONL with `message`, `datetime` and `timestamp_desc` on every line) or
  Timeline Explorer (CSV): every finding except the false positives, with its severity, rule,
  ATT&CK techniques, host, user and address, and the analyst's timeline entries. A third button
  writes an ATT&CK Navigator layer (format 4.5) of the techniques the findings name, each coloured
  and scored by its worst severity, with the count of findings, how many are confirmed and which
  rules in its comment. The Events page exports its filtered rows as the same timeline.
- The Graph page is back: it left with the Chains page when Stories replaced it, while the
  report kept printing the same graphs. It lists the chains, draws one chain as a swimlane or
  all chains against the senders, domains, IPs and hosts they share, and opens a clicked step's
  rows. The graphs read better in the app and the report: nodes carry a ring and a soft shadow,
  labels sit on their own background and take turns above and below when neighbours crowd,
  only the ties to the mail are named on an edge, and the all-chains graph is three columns
  (attacker side, people, machines and IPs) instead of a circle, folding each chain's unshared
  entities into one node when a column runs long. Both carry a legend drawn with the graph's
  own shapes and colours.
- A decision on a finding raised on one row (false positive, escalated, a note, a new severity)
  follows the record, not REMN's row id: removing evidence and adding the same file again, which
  renumbers its rows, brings the finding back with its decision where it used to come back
  undecided. Every finding keeps the record key of each row it cites (the file's SHA-256 and the
  record's place in it) beside the row ids, a server case's findings included, and existing cases
  and older case bundles get theirs when they open or are restored.

- REMN's own rules raise 200 high and critical findings on the seven clean machines of
  evtx-baseline instead of 895, and detect every recording they detected before (342 recordings,
  435 rule detections, up from 340 and 433). A rule a busy machine matches over and over raises
  one finding per program per machine (TeamViewer or KeePass memory read, remote threads, LOLBin
  command lines, suspicious script blocks, Run keys). Rules whose matches split by how sure they
  are became two: a Run or RunOnce value naming a program under Program Files or Windows is a low
  rule of its own, an unsigned DLL in System32 itself is medium, a thread started at a Windows
  routine is low while one started in no module or at a loader routine stays high (Sysmon 8's
  start module and function are read), and a quiet install of a local MSI package is low. The WMI
  persistence rule no longer fires on the SCM Event Log consumer Windows registers itself, and the
  LOLBin rule no longer takes wmic's own output formats (`/format:list`) for XSL script
  processing. See `docs/reviews/2026-09-25-noise-and-held-out.md`.
- A Sysmon 8 or 10 carries the signer of its source process (`sourceSigner`): the valid signature
  Sysmon recorded on the process's own executable when it started (Sysmon 7), as long as every
  image the log shows it loading before was signed. A program signed by a vendor other than
  Microsoft reading LSASS memory is a medium finding of its own (security products' installers
  and updaters do it); an unsigned one, one signed by Microsoft, or one whose signer the log does
  not show stays high.
- Event records exported as XML are read as event logs, into the rows the same records give from
  an `.evtx`: `wevtutil qe /f:xml`, Event Viewer's "Save All Events As" XML, Get-WinEvent's
  `ToXml()` and a SIEM's XmlWinEventLog export (Splunk's one record a line), as `.xml`, `.log` or
  `.txt`, in UTF-8 or UTF-16, alone, in an archive of event logs or in a package. They used to be
  refused as an unsupported XML schema or left unread. The 50,176 records of EVTX-ATTACK-SAMPLES
  and EVTX-to-MITRE-Attack read both ways give the same rows but for line breaks, boolean text
  and control characters XML does not allow; "where the evidence stops" says an export cannot
  show records deleted before it was made.
- Host lineage reads WMI and WinRM lateral movement (a program started by WmiPrvSE or the WinRM
  plug-in host tied to the network logon before it, WinRM 91 on the target, `wmic /node:`,
  `Invoke-Command -ComputerName`, `Enter-PSSession`, `winrs -r:` and WinRM 6 on the source, WMI
  queries a remote host refused), attributes addresses to hosts from DNS answers (Sysmon 22) and
  DHCP leases with the time span of each, and places an Entra sign-in on the host of its device's
  name. The DHCP server's audit log (`DhcpSrvLog-*.log`) is read as a collection artifact, its
  local times kept without a zone.
- The rules are measured on a second library they were not written for: the 535 Windows datasets
  of Splunk attack_data (785,361 events, 226 ATT&CK techniques), which REMN reads now. By default
  REMN detects 227 of them (42%) at medium level and above, 33 of those through its own rules
  alone; a finding its technique and level do not explain is not counted. 137 rules that no
  recording showed detecting before, four of them REMN's own, have their first.
- `tools/measure_rules.py --gate rules/measures-detail.json` fails when a rule stops detecting a
  recording it detected, a SigmaHQ rule stops firing on its own sample, a recording is no longer
  read, or a high or critical rule raises more findings on a clean machine;
  `.github/workflows/measure-rules.yml` runs it weekly, on demand and on a pull request that
  changes the rules, the rule engine or the parsers. `--datasets DIR --fetch` fetches every
  dataset at its pinned version, and `--detail` writes what each rule detects, recording by
  recording (`rules/measures-detail.json`, committed with `rules/measures.json`).

- Stories replace the Chains and Relationships pages: the case reads as one story per person,
  or per host when its records name no one, and per incident, along ATT&CK's phases. A story
  starts from a finding of medium severity or more or a phishing chain; a mail received or a
  failed logon joins its person's story, or its campaign. Each step says why it belongs and how
  surely (flagged, phishing chain, same session, same way in, process tree, same source, same
  person), each finding carries its rule's measure, routine runs fold, and each story lists what
  its hosts' evidence cannot show. A phishing chain starts a story only when its recipient acted
  on the mail (the link resolved, the attachment saved, a reply). An identity resolver joins the forms an account goes by
  (address, NetBIOS form, SID, Entra object id, distinguished name, bare name) with a confidence
  per join, never across organisations, and names namesakes, renamed machine accounts and bare
  names several accounts share. Host lineage reads logon sessions, hops (RDP, admin shares and
  execution pipes, the service installed after them, explicit credentials, connections to
  remote-access ports) and process trees from Sysmon and 4688. Campaigns group the stories that
  share an attacker's addresses, sender and link domains, attachments, forwarding addresses or
  consented applications, with the other accounts the same sources reached. An analyst's note on
  a story is checked against the story's records, and the report prints the stories above its
  floor, with their notes, before the chains. Explore keeps the relationship graph and its
  link reviews, and a story step shows the links of its own records. On the synthetic lab each
  of the five planted attacks is one story holding all its planted records, and the controls stay
  out. Server cases select their rows by SQL, browser cases post them to `POST /api/stories/build`.
  See `docs/stories.md`.
- A domain whose suffix is not on the public suffix list (`.example`, `.local`, `.lan`,
  `.internal`) keeps its last two labels as its registrable domain instead of the bare suffix:
  every `.example` sender used to count as the organisation's own, reply-to and Message-ID
  mismatches between two such domains went unnoticed, and a phishing chain matched the link
  domain "example" in every host name. The lab's golden corpus is frozen again with the fix.
- A phishing chain no longer takes a visit to the recipient's own organisation (the intranet
  portal a supplier invoice links to) for a click on the mail when the case settings name no
  internal domain: the domains of the mail's own recipients are not artifacts either. On the
  lab read without internal domains, 38 chains of benign mails whose reply-to goes to a
  supplier were made of such visits.
- A report or note sentence that ends with an IP address ("…from 198.51.100.77.") has that
  address checked against the rows, as one in the middle of a sentence was.

- The AI analyst is an investigator: it plans, runs up to 40 rounds of tools on its own
  (24 by default), keeps a hypothesis board, runs seven playbooks from one click (phishing
  to compromise, password guessing, lateral movement, persistence, Microsoft 365 account
  takeover, ransomware precursors, credential theft), and answers with citations checked
  against the rows its tools returned, as chips that open them. New tools read exact
  counts, a finding with its rows, process trees, logon sessions, indicators, case notes,
  field values, the rule library, and test a draft rule on the case without saving it.
  Everything it would change (review decisions, notes and timeline entries, row marks,
  rules, the executive summary) waits in an approval inbox until the analyst accepts it,
  and an accepted proposal can be undone. Every run, tool call, proposal and decision goes
  to a hash-chained AI ledger that travels with the case, and the report says how AI was
  used. Evidence text addressed to a model is flagged before the model reads it and marks
  what the run proposes afterwards. A long investigation keeps the question and its newest
  turns, compacting older results, where the transports used to drop the newest messages.
  LM Studio, llama.cpp, vLLM and Jan work as local model servers through their
  OpenAI-compatible API, and only local addresses are accepted. A chain decision word on
  an incident ("confirmed") is now applied as its meaning (escalated) instead of
  "reviewed"; chain narratives and relationship reviews get their own prompts; a drafted
  executive summary records that a model wrote it and when; the model's regular
  expressions run off the page's thread with a time limit. See `docs/ai.md`.
- A public instance that can take real cases: bounded decompression (bz2, xz, zip members),
  message size, YAML aliases, JSON bodies and heavy requests in flight (overall, per client,
  per IPv6 /64); cleanup when a client disconnects; logs without evidence text, rotated; every
  archive member listed as read, skipped or failed; the build commit and its source link in
  health, in every parse and in the app; a notice before the first upload that says where the
  file goes and what the server keeps. See `docs/security.md` and the review in
  `docs/reviews/2026-09-22-browser-only-analysis.md`.
- Evidence read as it is: collections over 32 MiB, Velociraptor results, raw 8-bit mail
  headers, the Sysmon PE description, command lines and script blocks up to 64 KiB, artifact
  times that mean activity, Microsoft 365 IPv6 addresses, culture dates, Graph pages, Outlook
  inbox rules, MFA prompts that are not failures, and mail authentication that believes only
  the receiver (trusted ARC sealers are a case setting).
- Microsoft 365 records once and joined: a UAL record or Graph sign-in exported twice (large-set
  pages, overlapping slices, an earlier export) is added once and the repeat is counted; sign-ins
  keep their session, token, protocol, method and conditional-access fields; the messages
  MailItemsAccessed read, or a delete moved, are named and open in the mailbox evidence.
- An import cut short by a closed or crashed tab no longer leaves rows that count twice: the
  next start removes them and the evidence says the import stopped; leaving the page while an
  import runs asks first.
- A password-guessing campaign against the person a phish reached joins that person's chain,
  whichever spelling the logs use for the account, before the rules run as after: the linked
  lab reads to its five planted chains either way.
- The public profile serves the app from Caddy's own image and sends only `/api/*` to the
  parser, and an update validates the new proxy before it replaces the running one.
- Browser-store searches, counts, timelines and pivots run in query workers and stop when
  their answer is no longer wanted, so a large case no longer freezes the page.
- A file dropped before the server has answered no longer goes out without the notice: a page
  on another host asks first until it knows what an upload there means.
- A demo case: the synthetic lab as the app reads it, with its findings and five chains,
  opens from the Dashboard in the visitor's browser without uploading anything.
- A golden corpus: what the parsers make of the synthetic lab is frozen row by row, so a parser
  change that alters rows fails with the rows it changed.
- The two rule engines agree on real attack logs: the server store keeps every field the
  parser writes (65 converted rules read one it used to drop), both engines compare IPv6
  ranges by prefix, access rights are named after their codes, an older log gets its
  parent's user or image from the parent's own event, and the converted Sigma rules read
  classic `Data`, `-` placeholders and aliased empty checks as their authors meant.
- Core Windows rules that could not fire now do: four process rules read Sysmon's `image`,
  the BITS rule no longer excludes every record, credential dumping covers PowerShell and
  other script hosts, service keys are no longer Run-key persistence but a rule of their
  own, process access by a LOLBin has a rule, and the print spooler DLL tricks are caught.
- Windows detection measured and extended on EVTX-ATTACK-SAMPLES (278 logs, one attack each):
  75 new core rules for what the packs missed (Security-channel tricks, the channels no rule
  read, bursts and sequences, registry keys, DLL loads, parent-child pairs), taking the samples
  detected from 171 to 269; a CI job fails when a sample's detection stops firing or the two
  engines disagree on any sample.
- A report and a case that hold: times in UTC, a verdict over the whole case, confidence that
  falls when a file was not read in full or the rules are behind, a valid STIX export, AI
  triage that proposes rather than decides, bundles that carry their rules, and search that
  agrees with the SQL engine.

- Optional Records Continuity honeypot: isolated Unix-socket service, signed ARG
  reference trail, consented exercise, bounded private telemetry/replay and REMN
  package import with episode/exhibit relationships. Includes deployment and
  network/routing verification; see `docs/honeypot.md`.

- Native Prefetch/REGF/CAB adapters, task XML, CLIXML and text exports; nested packages
  share import limits, collection counts/hashes reconcile, and duplicate sources skip.
- Collection detection rules, explicit entity aliases, conservative process snapshot
  resolution, paginated relationship graphs, related evidence timelines and saved
  link decisions/notes included in reports and case backups.

- Mixed investigation-package ingestion in browser and server storage, with member
  hashes, explicit partial coverage and CSV/JSON host collection adapters. Folder
  imports preserve relative paths; snapshots retain their own record type and time.
- Relationships explores entities across the evidence without requiring a mail seed,
  with source references and explicit graph limits. See `docs/packages.md` for coverage.

- Browser-only mode (`FORENSIC_BROWSER_ONLY=1`) for an instance open to strangers: the
  server parses and returns rows and keeps nothing; server stores, jobs, chunked uploads,
  reputation lookups and the server-side model transports answer 403, health reports the
  mode without paths or platform details, and the interface hides what is not there. A
  per-address budget on the heavy paths (`FORENSIC_RATE_LIMIT_PER_MIN`, off by default) and
  `FORENSIC_TRUST_PROXY` for the client address behind a proxy. `docker-compose.public.yml`
  runs it behind Caddy with automatic HTTPS. Listing every server store now needs a
  configured access token; a case reaches its store by its key.
- Mail-led chains keep full recipient identities through deduplication; foreign bare aliases
  cannot bypass realm checks and duplicate account fields no longer duplicate event steps.
- Authentication campaigns can start from Windows or Entra events alone: ten failures in
  thirty minutes, medium without a later success and high with one. Event navigation and
  reports retain the seed's source. Analysis-limit warnings persist in results and reports.
- Case backups stream to disk as checksummed `.remn.ndjson`, include case-owned review,
  chain, report and AI state, verify before import, remap row references and roll back failed
  restores. Legacy browser JSON bundles remain readable. Legacy server bundles without row
  IDs are rejected explicitly because their investigation links cannot be recovered safely.
- Browser-to-server migration stages rows with original IDs, keeps findings and reviews,
  and switches storage only after transfer completes. Failed transfers retain the browser case.
- Added modern synthetic mail holdout checks for scores and rule packs, and a production
  browser upload/review/export/restore regression. Releases now require the full CI workflow.
- Settings has a "delete this case" button next to "delete all case data". The first removes
  the case itself (server store, browser records, custom rules, settings) and switches to the
  most recently updated remaining case, or a fresh one; the second empties the case and keeps it.
- Fixed: on the development server a fresh browser got two "Case 1" cases, because React
  runs the boot effect twice there and both runs saw an empty case table. The default case
  is now created inside one transaction.
- Compose takes `REMN_BIND`, `REMN_HOSTS` and `REMN_TOKEN` to publish the container on a
  network; `REMN_HOSTS='*'` switches the host check off. `docker-compose.open.yml` is the
  behind-a-proxy configuration in one file (full build, no checks, port 8300 on loopback),
  with `deploy/apache-remn.conf` as the matching virtual host.
- Fixed: a mail tied to both a malicious and a suspicious indicator was marked `suspicious`
  in server cases, because the worst verdict was the alphabetical maximum of the labels.
  Verdicts are now ranked malicious, suspicious, clean.
- Reputation lookups honour their deadline: calls still queued when it passes are cancelled
  and reported with the verdict `timeout`, instead of running on after the answer was sent.
- Fixed: Unified Audit Log records from the Graph audit log query (Microsoft-Extractor-Suite
  `Get-UALGraph`), which carry the record under `auditData`, were recognised and then gave no
  row. They are read, and a record that omits its time, operation, user, IP or workload takes
  them from the Graph envelope.
- REMN's own rules use ATT&CK v19 technique ids, as the SigmaHQ packs already did: v19 (April
  2026) revoked `T1562.x`, `T1070.001` and `T1656` for `T1685` to `T1690` and `T1684.x`, and 22
  core rules still carried the old ones. Fixed with it: the report's defense-evasion badge knew
  only the old ids, so the 137 SigmaHQ rules tagged `T1685` lit no badge.
- Fixed: the Sigma converter, used for the SigmaHQ packs and for rules imported in the Rules
  view, turned `|neq` into its opposite and ignored `|cased` and the regex flags `m` and `s`.
  They now keep their meaning. A rule with a modifier outside the Sigma 2.1 list, or with
  `fieldref`, `expand` or a time-part modifier, is skipped instead of converted without it.
  `base64`, `base64offset`, `utf16`, `utf16le`, `utf16be` and `wide` are translated into the
  strings the encoded value can appear as, and IPv6 CIDRs of one address or of a first-group
  prefix (`fe80::/10`) into text conditions. The SigmaHQ packs, re-imported at the same
  upstream commit, gain 28 rules; no existing rule changes. The `smbserver-connectivity` log
  source maps to its channel, so the one new rule on it can fire.
- Fixed: behind the public profile's Caddy, a path naming a file that is not there got the app
  page. `robots.txt` answered 200 with the page, and a missing script under `/assets/`, such as
  a chunk of an earlier build, came back as the page with a one-year immutable cache header.
  Those are 404s now; a path that names no file still gets the page. CI checks both.
- Fixed: in Relationships, an open link could turn into another link under the analyst's hands.
  Saving a review, or new findings, rebuilds the stories, and a rebuild can list a story's links
  in another order; the open panel, with its form, stayed at its place in the list and showed
  whichever link moved there. It now stays with its link.
- The report says what the evidence cannot show, first under "Where it stops": records
  missing from an event log's numbering, write times that step back where no clock change or
  restart explains it, clocks set back, chunks that fail
  the EVTX checksum (a record changed after Windows wrote it), record numbers in none of the
  files of one log, logs that start after the first finding, Unified Audit Log exports cut
  at 5,000 or 50,000 records, throttled MailItemsAccessed, and Entra sign-ins that start
  after the first finding. The parser records each file's numbering and checksums; the
  Evidence page marks a file with such a gap and lists what it cannot show.
- Fixed: an event with no TimeCreated took no time from its record header, because the
  header's time ends in " UTC", which the time parser did not read.
- Entra sign-ins exported through Azure Monitor (the diagnostic settings' Log Analytics,
  Event Hub or storage account records, the sign-in under `properties`) are read. Such a file
  was taken for an event log and failed; a record of another category, such as `AuditLogs`,
  is counted as not read.
- Fixed: SigmaHQ rules that could never fire. The 10 AppX deployment rules read a channel
  named after the provider (`appxdeployment-server`), where Windows writes
  `Microsoft-Windows-AppXDeploymentServer/Operational`; the 4 rules that compare a field with
  `true` compared it with `1`, where Windows writes "true" (Sysmon's `Signed` and
  `Initiated`, the AppX `HasFullTrust`). The 212 PowerShell rules now read PowerShell 7's
  `PowerShellCore/Operational` as well as Windows PowerShell's log, and the 6 DNS client
  rules also match the channel's display name. Each log source now maps to the channel
  SigmaHQ's own regression tests use (`tests/thor.yml`); measuring the rules on their SigmaHQ
  samples found the gaps.
- Fixed: a Unified Audit Log export whose records have their keys in alphabetical order, as
  Splunk's Microsoft 365 add-on and some exporters write them, was taken for an event log and
  failed: the format was told from the first 512 bytes, and such a record names its Operation
  past them. The first 64 KB are read, alone, in an archive or in a package. 13 of Splunk
  attack_data's Office 365 datasets were unreadable for it.
- Every event rule is measured on recorded attacks and on the logs of clean machines, and the
  pages say what the measure shows. `tools/measure_rules.py` runs the rules on the SigmaHQ
  regression samples, EVTX-ATTACK-SAMPLES and Splunk attack_data's Office 365 and Entra ID
  datasets, and on the seven Windows machines of NextronSystems' evtx-baseline, and writes
  `rules/measures.json`, which the server attaches to the rule it was taken on (a rule changed
  since is shown as changed). A rule that fires on a recording of what it looks for detects
  it; one never seen to is a lead, and its findings are marked "lead" in the findings list,
  the finding panel and the report. The Rules page has a "measured" column and filters the
  leads, the rules that miss their own SigmaHQ sample and those that fire on clean machines;
  the finding panel says what the rule's measure shows; the report's method says how many of
  the rules behind its findings detect recorded attacks. At this commit 830 of the
  2,998 event rules detect a recorded attack of what they look for (REMN's own Windows
  rules: 112 of 133), all 457 SigmaHQ rules with a regression sample fire on
  it, and 167 fire on the clean machines. See `docs/reviews/2026-09-24-measured-rules.md`.
- What the report says about rows is read back against the rows before it prints. Each
  printed finding's rows (the first 50) must still be in the case, match its rule as the
  rule is now, hold the values it names and begin at its time; a chain narrative or an
  incident note must name only addresses, accounts and hashes its own rows hold; the
  executive summary only values the evidence holds. Each rule's line in the report says "rows
  checked", "rows missing" or "rows disagree" and names its first row by its place in its own
  file (an event log's record number with its computer and channel, a mailbox's message
  number, a cloud record's id), which stays the same when evidence is removed and added again
  or the case is imported elsewhere, where REMN's row ids do not. A claim that does not hold
  is listed under "Where it stops" and on the Report page, and a new preflight check keeps
  the report a draft until they all hold or the analyst waives it. The 129 findings of the
  demo case all hold, and a tampered copy of its rows does not. The AI analyst's answers are
  read the same way: each sentence that cites rows is checked against those rows, not only
  against what the tools returned, and one that names what they do not hold is listed under
  the answer.
- `tools/head_to_head.py` scores REMN, Hayabusa and Chainsaw on a library of recorded
  attacks by the ATT&CK technique each file records, at the same level cut for all three,
  and counts their false alarms on clean machines. On EVTX-to-MITRE-Attack, which REMN's
  rules were not written against (8 of Hayabusa's rules and 2 of SigmaHQ's cite it), REMN
  detects 109 of 279 recorded attacks at medium level and above (39%, where it detects 97%
  of EVTX-ATTACK-SAMPLES), Hayabusa 86 and Chainsaw 52; on seven clean machines it raises
  about four times as many high and critical alerts as either, most from its own rules. See
  `docs/reviews/2026-09-25-head-to-head.md`.
- The critical credential-dumping rule keeps only near-certain evidence (dumping tools and
  commands, ntds.dit and SAM copies): a program reading LSASS memory is its own high rule,
  one finding per program per machine, which leaves out the query-only access that cannot
  read memory and treats SysWOW64 as System32, and an LSA package that is not signed as
  expected its own medium rule, with Windows' own packages left out. On the seven clean
  machines the critical rule went from 2,504 matches to none and REMN's critical events from
  2,589 to 85, while every attack sample the old rule identified is still found.
- Two rules close the gaps the head-to-head found: a member added to a security group other
  than the privileged ones (medium), and a logon with explicit credentials from PowerShell,
  WMIC, a script host, a LOLBin or a program outside the Windows and Program Files folders
  (high), which catches RunasCs. Neither fires on the clean machines.
- Rules are measured on EVTX-to-MITRE-Attack too: 279 recorded attacks, each labelled with
  its technique, that no rule was written against, so a rule's "detects" can rest on attacks
  it was not written for. 885 of the 3,002 event rules now detect a recorded attack (830),
  and 53 leads, five of REMN's own among them, have their first. A rule written after
  studying a dataset is not measured on it, nor scored on it by `tools/head_to_head.py`.

## 0.1.1 (2026-09-07)

- Fixed: an account with the same name in another organisation
  (`alice@other-tenant.example`, `OTHER\alice`) joined `alice@northstar.example`'s
  attack chain and could even become its label. Identities now carry the domain or
  Windows domain they were seen in, and only accounts of the recipient's organisation
  join; the synthetic lab's cross-tenant decoy is now an assertion of the validator.
- The chain builder considers at most 50,000 events inside the window; it now says so
  on the Chains page when the cap is hit instead of silently cutting the window.

- Fixed: with the built frontend served by the Python API (run.py, Docker), every upload
  failed and a failed row could not be removed. The middleware put the API's closed policy
  (`default-src 'none'; sandbox`) on script assets too, and a web worker takes its policy
  from its own script's response, so the hashing and ingest workers could neither compile
  WebAssembly nor reach the API or the browser database. Scripts now carry the page's
  policy; a test pins both. Because the files are served immutable, a browser that loaded
  the earlier build would keep the old header in its cache, so every build now gets its
  own file names and a rebuilt server reaches every browser without a cache clear.
- Fixed: served by the Python API, a request for a missing file such as `favicon.ico` got
  the page instead of a 404, which browsers showed as a blank tab icon. The app now has a
  tab icon (the sidebar's mark, generated by `frontend/tools/make_icons.py`), and a
  file-like path that does not exist is a 404.
- Docker image hardening after a scan: base images pinned by digest and bumped by
  dependabot within Python 3.13 and Node 22, Debian security updates applied at build
  time, pip removed from the runtime image (extras go in through `--build-arg EXTRA_PIP`),
  and a CI job that builds, runs and Trivy-scans the image, failing on critical or high
  findings that have a fix. The compose file takes the host port from `REMN_PORT`.
- Docker full build: Python packages are installed in a build stage with a compiler and
  copied into the runtime image, so `--build-arg EXTRA_PIP="yara-python libpff-python"`
  (or `REMN_EXTRA_PIP` with compose) gives a container with PST and YARA support.

## 0.1.0 (2026-09-07)

The first tagged state of the tool.

- Repository scaffolding: Apache-2.0 licence and third-party notices, CI on every push
  (pytest, ruff, typecheck, ESLint, Prettier, vitest, build, bundle budget), release
  workflow, ruff and ESLint/Prettier configuration with pre-commit hooks, documentation
  split into `docs/`, contributing and security policies, a Dockerfile and compose file.
- Evidence text is framed as data on every path the model reads it; the synthetic lab
  carries a prompt-injection control (S07); the tag, reason, snapshot and undo around a
  model decision are covered by tests.
- Ingestion of Windows event logs (EVTX, archives), mailboxes (PST/OST, mbox, eml, msg)
  and Microsoft 365 audit and Entra sign-in exports; SHA-256 chain of custody; browser
  (IndexedDB) and server (DuckDB) stores; chunked resumable uploads and background jobs.
- Search with facets, filter DSL, regex, time and business-hours filters, entity pages,
  pivots, timeline, indicators with opt-in reputation lookups, STIX and CSV export.
- Detection: YAML rule DSL with two engines kept in parity, community packs (SigmaHQ,
  Sublime Security), mail risk scoring calibrated on public corpora, sender baseline
  and campaign clustering, applicability checks.
- Attack chains across mail, identity, Microsoft 365 and host activity, with scoring,
  a story view and a swimlane graph.
- Review workflow: chains and incidents in order, verdicts, rescoring, notes, narratives,
  report inclusion, unlinking chain members, model proposals and an undoable AI triage.
- AI analyst over the case through tools, with three transports: browser-direct Ollama,
  server proxy, Claude Code on the server machine.
- Printed report in REMN's own look, one self-contained HTML file, print-to-PDF.
- Security model: content security policy, sandboxed previews, no external access from
  the store, shared-token remote mode.
