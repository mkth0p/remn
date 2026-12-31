# Investigation packages

Import a ZIP or TAR from Evidence and choose **Investigation package**. Members
are detected independently, so one archive can contain EVTX, Microsoft 365 exports,
mailboxes and structured host collections. The same parser feeds browser storage
and DuckDB. Browser storage still uses the API to parse files, build relationships and read stories.

**Import folder contents** and folder drag-and-drop preserve relative paths, with
one evidence item per file. Files import sequentially. Use a ZIP for one package
hash, inventory and shared manifest.

## Coverage and provenance

Open an evidence item to see **Package coverage**. Members record their path, size,
index, SHA-256 when readable, parser, row count and outcome:

- **parsed**: a recognized parser finished; this does not mean the evidence is benign.
- **metadata**: a collection manifest was read.
- **unsupported**: inventoried and hashed, without searchable records.
- **error**: reading or parsing failed; any emitted rows are explicitly partial.
- **skipped**: path, link, encryption or size restrictions prevented processing.

Rows retain their package hash, source path/hash, member/record index and parser
version. Original fields remain in `data`. Original archive bytes and unsupported
member contents are not retained by either store; keep the acquisition separately.
Case migration, export/import and deletion include normalized rows and provenance.

A delimited export (CSV, TSV) and a JSON export (an array of objects, a `records` array, an
object, or one object per line as Velociraptor writes its `results/<Artifact>.json`) are read one
record at a time and streamed to the case, so they are read to the member ceiling: MFTECmd's
`$MFT` and `$J` output and Velociraptor's event log, MFT and USN results run to gigabytes. Other
text exports are parsed under a 64 MiB budget counted while reading, not checked against the file
size. An export past its budget contributes every record read before the ceiling and is reported as
an error member with the reason, rather than contributing nothing but a hash, and the report's
"what the evidence cannot show" names every member read only in part. A JSON line that does not
parse, and a line or array item that is not an object, is passed over and counted: the records
around it are kept, and the member is an error member whose reason and `unreadable` field give the
number. A JSON record larger than 64 MiB, or a document that breaks off, ends the member with the
records before it kept.

## Triage collections

A collection laid out like a drive is read as one target by dissect rather than member by
member: KAPE's target output, Velociraptor's offline collector archive (`uploads/` with the
drive letters URL-encoded, `results/` beside it), acquire, or a plain copy of a volume with
its `Windows\System32` in place. The layout is recognised from every member name, including
those past the 20,000 entries the inventory lists, so a collection whose profile directories
come before `Windows` is still read as a drive; the archive
is handed to dissect whole, and a fixed set of its functions runs in the same bounded worker as
the native decoders: services, run keys, scheduled tasks, Defender's MPLog, quarantine,
exclusions and MpCmdRun log, Amcache, ShimCache, UserAssist, BAM, ShellBags, PowerShell
history, browser history and downloads, the activities cache and SRUM. Each function has a
record cap, gets its own row in the coverage table as `triage!/<function>`, and reports
whether it ran, was absent from this collection, or was cut short. Registry hives inside such
a collection are not walked raw, because the pass reads them for what they mean. Event logs
and prefetch files still go through the member loop, with provenance per file. The `$MFT`
and USN journal are read only when the case setting "read the $MFT and USN journal" is on
(`fileSystem` in the store ingest options, `filesystem=1` on `/api/ingest/package`): they run to
millions of records, so they run last in the pass, at most 500,000 records each, and share its
300-second allowance with Hayabusa, which runs after it and is what a large volume would
otherwise leave without time. Each MFT record is one time of one attribute (`SI created`,
`FN modified`) and each USN record its change reasons.

Exports written by other tools land in the same fields. The Zimmerman parsers are recognised
by their headers wherever the file sits (EvtxECmd rows become events, PECmd prefetch,
AmcacheParser and AppCompatCacheParser presence and execution evidence, RECmd registry values, LECmd,
JLECmd and SBECmd files and folders, MFTECmd `$MFT` entries and `$J` changes, SrumECmd network
usage), as CSV or as the one object per line of their `--json` output, so KAPE module output and
a parser run by hand need no renaming. Output of theirs whose header matches none of these (RBCmd,
SQLECmd, SrumECmd's other tables) is read only under one of the directory names below, and
reported as unsupported elsewhere.

Disk artifacts keep every time they record, each as its own row that says which time it is, so
they sit on the timeline beside the event logs (a host super-timeline):

- **MFTECmd `$MFT`** (`artifactType: mft`): one row per distinct time of the entry's
  `$STANDARD_INFORMATION`, and one per `$FILE_NAME` time that differs from the `$SI` time of the
  same kind. Times that coincide share a row. `description` says what the time is (`SI created,
  modified`, `FN created`) and the summary carries the MACB mark (`SI M..B`). An entry whose
  `$SI` creation time is earlier than its `$FN` one, or whose `$SI` times have no sub-second part
  (or that MFTECmd flags `SI<FN` or `uSecZeros`), is marked as a possible timestomp in its
  summary and in `data._timestompHints`: a lead, since archive extraction and some installers do
  the same.
- **MFTECmd `$J`** (`artifactType: usn`): the update time, the path (`ParentPath\Name`, or the
  name alone when the journal was parsed without the `$MFT`), and the update reasons as
  `operation` (`FileCreate|Close`), which rules and searches read.
- **PECmd**: the last run and each earlier run (`PreviousRun0` to `PreviousRun6`) are execution
  rows, `prefetch last run` and `prefetch earlier run`, as a raw `.pf` file gives one row per run.
- **EvtxECmd**: the `Payload` column (the record's EventData or UserData as JSON) goes through
  the native EVTX parser's own field mapping, so the command line, logon type, source address
  and the rest fill the columns they fill for a `.evtx`, and the event's category, description
  and summary are the native parser's. Velociraptor's EventData is mapped the same way, whether
  it comes with the record's `System` object as `parse_evtx()` writes it (dated by
  `TimeCreated.SystemTime`, seconds since 1970) or as the flat rows of its `Windows.EventLogs`
  artifacts (dated by `EventTime`). An artifact that keeps a few EventData fields as columns of
  the row, with no EventData object (`Windows.EventLogs.Kerberoasting`), has those columns
  mapped as the EventData.
- **Velociraptor `Windows.NTFS.MFT`** writes the same eight time columns as MFTECmd and is read
  as an MFT entry in the same way, with its `OSPath` as the path.

The event detail shows the time's meaning beside the time, and the Timesketch and Timeline
Explorer exports write it as `timestamp_desc`. Velociraptor result files are mapped by the artifact that produced them,
including its event log exports, which become events. DFIR-ORC archives are 7z, expanded once
into the staging area within the limits below, and their `GetThis`, `NTFSInfo`,
`USNInfo` and `RegInfo` CSVs are read by name. Timestamps these tools write without a zone
are taken as UTC, which is what their documentation fixes. A date written in numbers (DFIR-ORC's
`08/19/2026 01:34:26`, or a Zimmerman CSV saved again from a spreadsheet as `19/08/2026 01:34`)
is read in the order the export's own dates show, since one date with a day above 12 settles it;
DFIR-ORC's are month-first by its documentation. In an export that does not settle the order, a
date that reads both ways (`03/04/2026`) has no time on the timeline: it stays as written in
`data`, and the member's note and `undated` field give the number of such rows.

## Collection adapters

CSV (comma, semicolon or tab), TSV, JSON objects/arrays, JSON `records` arrays and
JSONL/NDJSON are supported under these directory names or matching file stems:

| Directory | Artifact |
|---|---|
| Autoruns | autorun configuration |
| Installed Programs | installed program |
| Network Connections | connection observation |
| Prefetch Files | native Prefetch and structured execution exports |
| Processes | process observation |
| Scheduled Tasks | task configuration |
| Services | service configuration |
| SMB Session | SMB observation |
| System Information | system observation |
| Temp Directories | file inventory |
| Users and Groups | account/group observation |
| WdSupportLogs | Defender text/structured exports and supported CAB members |
| Registry | native hive keys/values; service and Run/RunOnce configurations |
| Forensics Collection Summary.csv | collection summary |
| dhcp, or `DhcpSrvLog-*.log` / `DhcpV6SrvLog-*.log` | DHCP server audit log: one observation per line, the lease's address, host name and MAC; also recognised by its header when renamed |
| a `W3SVC*` folder, or `u_ex*.log` / `ex*.log` | IIS log in the W3C extended format: one event per request, in UTC; also recognised by its `#Software` or `#Fields` header when renamed |
| `access.log`, `access_log`, `localhost_access_log.*`, rotated and `.gz` copies | Apache, nginx or Tomcat access log: one event per request, in UTC; also recognised by its lines when renamed |

Column matching ignores capitalization, spaces and punctuation. Aliases include
`ComputerName`/`HostName`, `PID`/`ProcessId`/`OwningProcess`,
`ExecutablePath`/`ImagePath`, `RemoteAddress`/`DestinationIp`, and
`UserName`/`AccountName`. UTF-8, BOM-marked UTF-16 and PowerShell CSV `#TYPE`
preambles are supported. Unknown columns remain in the original record.

Additional adapters handle scheduled-task XML `Exec` actions, scalar PowerShell
CLIXML, `Field : value` command output and TCP/UDP `netstat -ano` rows. Unrecognized
text lines remain searchable observations with their original line numbers.
Event records exported as XML (`wevtutil qe /f:xml`, Event Viewer, a SIEM's XmlWinEventLog)
anywhere in a package are read as event logs ([Data sources](sources.md#windows-event-logs)).
Other XML schemas/actions produce an explicit parser error.

A DHCP audit log's lines carry the server's local date and time without its zone. They are
kept as written (`data.Date`, `data.Time`) and the observation has no time: REMN does not guess
a zone. The stories read its leases (events 10 and 11) to attribute an address to a host.

### Web server logs

An IIS log is read by the columns its last `#Fields` line names. Each request is an event at its
`date` and `time`, which IIS writes in UTC: the client address is `ipAddress`, the server's address
and port `destinationIp` and `destinationPort`, the method `operation`, the path `path`, the query
`query`, the path and query together `url`, the account `user`, the status `status` and
`subStatus`, and every column under its own name in `data` (`data.cs(User-Agent)`). IIS writes a
URI stem as it came, so a path with spaces in it has more values than the header has names: the
path is then read between the columns before it and those after it, and the member says how many
requests were read that way. The two `collection-iis-nemesiis-*` rules look for the request shape
of CVE-2026-142748 in these events. The host of the requests is the one the package names: a
proxy or load balancer in front of the site is the client every request comes from, and the
real client addresses are in its own logs. A log exported without its header is read with the
columns IIS writes by default, when its lines have that many, and the member says so.

An access log of Apache, nginx or Tomcat gives the same fields from its common or combined format,
with a virtual host in front of the line and a request time (`rt=`) or forwarded address after it
when the site logs them, and nginx's `key="value"` layout as well. Its times carry their zone and are
converted to UTC. Lines in another format are counted on the member, not guessed at.

Every web request also has, in `data`: `decodedUrl`, the address with its percent-encoding undone up to
three times, as an attacker may have encoded it; `script`, the script it names; `userAgent`,
`referer`, `bytesOut`, `durationMs` and `forwardedFor` when logged; `server`; and `timeIs`, whether
the time is when the request began (Apache, Tomcat) or ended (IIS, nginx). The rules in
`rules/collection/web-server.yaml` read these, and the [Web server page](webservers.md) ties the
requests to what the web server did on the host.

Text encoding is determined from the bytes, not from a byte order mark. Several
Windows Defender support logs are UTF-16 with nothing declaring it; read as UTF-8
some of them decode without error into text carrying a NUL after every character.
An export whose encoding cannot be identified is read as Windows-1252 rather than
discarded. The chosen encoding is reported on the member when it is not UTF-8.

A row that does not match its header no longer ends the file. Where an exporter has
quoted a run of columns as one cell, `'True','Auto'`, the cell is split back apart
when doing so reproduces the header exactly. Otherwise the row is kept as it is:
surplus values go to `_unmappedValues`, a short row is padded and marked in
`_partialRow`, and the counts appear on the member. A well-formed export is never
altered by this.

Defender engine logs above 500 lines are reduced to the lines naming a detection,
threat, quarantine, remediation, exclusion or change of protection state, each with
the four lines either side. The context is the point: in a resource-scan block it is
the neighbouring lines that carry the path of the file and the name of the process,
so a filter that kept the threat name alone would report that something was found
while discarding what it was. Files that are state dumps rather than engine logs,
such as MPRegistry, MPStateInfo and MPDetection, are kept whole however long they
are. The member records how many lines were read and how many were kept; the file
itself is inventoried and hashed in full either way.

MPLog starts each line it writes with the time, in UTC, and a line that does is an event
at that time on the timeline. A line without a time of its own, such as the rest of a
resource-scan block, stays an observation. In the other Defender logs a time at the start
of a line is used only when it states its zone (`Z` or an offset).

Collected artifacts are mapped into the fields the rules read, and a few export shapes
needed specific handling before any rule could reach them. `schtasks /fo csv` writes
its headers in the host's language and carries the command under "Task To Run", so
that column and its French form become `commandLine`, with `image` taken from the
quoted first token and the run-as account becoming `targetUser`. A prefetch entry
names its own executable among the files it references, so `image` and `path` now
carry that full path rather than the bare file name. Installed programs expose their
install location or source as `path`. A Defender log line naming a threat has it
lifted into `threatName`, whatever the surrounding text, so detections can be grouped
by name. An autoruns member that is concatenated `reg query /s` output becomes one
row per registry value, with the key in `targetObject`, the value name in `name` and
launch strings in `image`; flags and resource references get no `image`, and the
collector's own error lines are kept as messages.

A row the parser reassembled says so on the row, not only in the count on the
member, so it stays distinguishable from a clean one wherever it is read. A repair
is accepted only when a single grouped cell was split and that split alone accounts
for the whole shortfall; reaching the header width by combining several splits is a
coincidence rather than a repair.

Native decoders use Dissect for Prefetch v23/26/30/31 (including MAM compression) and
REGF registry hives. Prefetch emits each recorded execution time, run count and
referenced filenames; these filenames are not automatically resolved to host drive
letters. Version 23 (Windows 7) records one run time, versions 26 and later up to
eight. The layout of Windows 10 1903 and later keeps its run count and the executable's
full path in other places than the earlier version 30 files, and both are read from
there. Prefetch v17 (Windows XP and Server 2003) is not read: such a file is counted
as an error with that reason. These versions are checked on prefetch files Windows
wrote (`tests/fixtures/real/prefetch/`). Registry last-write times remain metadata;
no transaction-log replay or deleted-key recovery is performed. In-transaction hives
are identified in the original fields. Services and Run/RunOnce values become
configuration observations. Memory images and arbitrary collector schemas still
require exported records or additional adapters; disk images are read from the server
([Data sources](sources.md#disk-images)).

CAB supports uncompressed and MSZIP members; LZX/Quantum and duplicate-name CABs
produce explicit errors. A CAB expands to at most 256 MiB across at most 20,000
members, sized for a genuine Defender support cab rather than for record output,
and at a ratio of at most 200 to its own size: several entries may point at the
same folder data, so the expanded total counts bytes written rather than bytes
allocated and would otherwise put no limit on what a few kilobytes can produce. ZIP/TAR/CAB can nest up to three container levels, sharing
the outer package's budgets. Provenance uses `container.zip!/member` paths and
retains container hashes. A nested manifest can override inherited host/time defaults.

Collection summaries compare `Artifact,Count` against parsed **record** counts;
counts of files/bytes need a corresponding manifest field, not `Count`. A manifest
may include `expectedFiles: [{"path":"Processes/processes.csv","count":1,
"sha256":"…","size":123}]`. Coverage shows matched, missing, incomplete, mismatched
and unresolved expectations, including nested packages. A verified, completed
import with the same case, name, kind and SHA-256 is skipped on repeat; failed or
incomplete imports can be retried. Removing existing evidence allows a fresh parse.

## Context and timestamps

An optional, unique `collection-manifest.json` at the archive root supplies
defaults where rows do not identify a host or collection time:

```json
{
  "host": "WS01",
  "collectedAt": "2026-09-09T10:00:00Z",
  "collector": "Example collector"
}
```

A manifest written by a [collection script](evidence-requests.md) also has a `request`: what was asked
and the answer for each item, which the evidence keeps.

Omit the default host for multi-machine packages unless every row identifies its
own host. Duplicate or misplaced manifests are errors. Folder imports do not share
a manifest between individually uploaded files.

Collection rows have `recordKind: observation`, an `artifactType`, and `observedAt`.
No Windows event ID or historical timestamp is fabricated. The Events page labels
snapshots and offers type/artifact filters; snapshots do not create historical
timeline activity. Only timestamps with an explicit timezone are normalized;
ambiguous originals remain in `data`. Prefetch exports with explicit
`LastRunTime`/`LastExecutionTime` become timestamped activity records.

A time on the timeline is a moment of activity, so a few artifacts take a particular one or
none at all:

| Artifact | Time used | Why |
| --- | --- | --- |
| Amcache file entry | when the entry was written (first seen by Windows) | the PE link date is the compile time, set by whoever built the binary; it stays in `data` |
| ShimCache | none: an observation | the time it holds is the file's own modification time, and on Windows 10 and later an entry shows the file was present, not that it ran |
| PowerShell history | none: an observation, with `order` | the history file has no time per line; its modification time is only when the last line was written |
| LNK (LECmd) | when the link was last opened (`SourceModified`), then created | the target's own times describe the file, not the user |

Observations share the existing event record store and query interface with an
explicit record type, keeping migration, rules and deletion compatible. They are
not classified as Windows/Sysmon events. New rules can target `recordKind`,
`artifactType`, `category` (for example `collection:process`) and `data.*`.

## The host of a package

A Defender for Endpoint package has no manifest. What `systeminfo` printed in its
`System Information/SystemInformation.txt` is read as one record in any Windows language: the host
name, the Windows version, the last start and the installed updates. The rows that name no computer
then take that host name. In an archive of several packages each keeps its own, and two different
names in one package name nothing. The last start is printed in the host's date format: the record
keeps every reading the text allows (`BootTimeReadings`) with its margin in minutes. The
[Hosts page](fleet.md) compares such packages with one another.

## Relationships

Open **Stories**, then **Explore**, select the whole case or one evidence item and build
the relationship graph. The graph is exhaustive and flat: every record is a node, every
entity a record names is a node, and an edge says the record reports the entity. Explore
lists the entities by the number of their links, with a search and a type filter; picking
one shows its neighbours, the related-evidence timeline (two connections from the entity,
up to 200 source records, event time distinguished from collection time) and its links,
each with its rationale, confidence, source references and review. A story step shows the
links of its own records. The stories themselves are read from the case by the story
engine ([Stories](stories.md)), not from this graph.

The graph joins service → executable → digest ← mail attachment, and source record →
process instance → observed endpoint. Instances require a host plus a GUID or PID with
explicit start time. A PID-only connection can resolve contextually to one process when
host, package and explicit collection time all agree and process start is no later than
collection. Multiple candidates remain unresolved. Full Windows paths are host-scoped;
bare filenames do not join files. Accounts retain explicit domains/UPNs; unqualified
names are host- or record-scoped. UPN/NetBIOS and hostname aliases are not inferred here.
Enter known mappings in **Explicit host and account aliases** and rebuild; cycles are
rejected. A path may have multiple historical digests; this does not establish which
version a process executed.

High confidence means the relationship is explicitly reported, not that the source
is truthful or activity is malicious. Contextual links are weaker associations.
Shared entities do not establish causation.

**Build relationships** scans successive pages of 1,000 events and 1,000 mails,
with progress and a **Stop after this page** control. **Continue scanning** resumes
a stopped scan. Resource limits still apply and incomplete scans remain labeled.
Repeated rows from one source do not count as independent support; overlap does not
establish maliciousness. Browser queries use case/ID indexes; both stores use an
independent process context index/query so page boundaries do not prevent snapshot
matching. Process context caps at 20,000 records; exceeding it disables snapshot
inference and marks the graph partial. Each page caps at 20,000 nodes/40,000 edges; the
merged view caps at 100,000 nodes/200,000 edges, with 30 sample references per edge.
Server attachment and URL joins cap at 100,000 rows each per page. Narrow the evidence
scope when a limit is reached. A cached graph and its cursor resume on return and are
invalidated by changed evidence. Graphs above the cache budget must be rebuilt after
leaving the page; saved analyst reviews remain available. They are rebuildable
analysis, not authoritative evidence.

Save accepted or rejected links with analyst notes, from Explore or from a story step.
Check **Include accepted link in report** and save to include the relationship,
rationale, aliases and source references in the report. Decisions survive rebuilds and
case backup/restore using content provenance. Removed evidence is excluded from reports;
reviews remain archived. Existing links without member hashes fall back to database
identity and may need review again after restore.

Fourteen collection rules cover persistence launched from temporary, public, download or
AppData folders or through a script host, encoded execution, script-host connections,
remote execution service names, Defender detections, unwanted applications, exclusions and
alert text, Prefetch script/admin tool execution, executables and installed programs in
user-writable locations, and unquoted service paths. They are triage leads, not malicious
verdicts, and have the same tested behavior in the browser and SQL engines.

## Limits and synthetic verification

Packages allow 20,000 archive entries. What is read out of their archives in all is at most four
times what the staging area may hold, never less than 16 GiB and never more than 256 GiB. One
member may be at most 64 GiB and at most half what the staging area may hold (see
[security](security.md)). What a package holds in the staging area at once, the member being read
at each nesting level, an expanded 7z, a decoded cabinet and the artifacts held back below, is
at most the room set aside for the parse when it began: what the area had free that no unfinished
upload had announced and no other parse had set aside, and at most half the area. An archive may
expand to 200 times its own size, and never less than 64 MiB: a zip or 7z member past that is not
read, and a compressed tar, which has to decompress a member to pass over it, stops its walk
there and lists the rest as one `(rest of archive)` member. A 7z also counts what it decompresses to reach the members wanted,
which in a solid archive include the members before them; one that passes the allowance that way
is reported as an error with its members listed as not read. Every member these limits
leave out is listed as skipped with the reason, and the inventory is marked incomplete where the
walk stopped. Delimited and JSON exports are read to the member ceiling, one JSON record to
64 MiB, other text exports to 64 MiB, manifests to 4 MiB. Members stream to
temporary files; archive paths are never used as extraction destinations. Links,
encrypted members and traversal paths are skipped. Temporary files are cleaned up.
An inventory cut short is marked incomplete.

A package is parsed in a process of its own ([security](security.md#each-parse-in-a-process-of-its-own)),
under a memory and a processor-time limit and the request deadline; a parse stopped at one keeps
the rows it read, the inventory is marked incomplete, and the members it was still reading or
holding back are errors with the reason. Native decoders run in subprocesses of that process, so
they start without the server's environment and inherit its limits, and each is also monitored
at 50 ms intervals with 30-second, 512 MiB RSS and 64 MiB output limits; CAB output is allowed 512 MiB because it
is an archive rather than records. A prefetch file or a CAB may be 64 MiB; a registry hive is
read where its cells are rather than loaded, so it may be as large as the member ceiling. A
registry or prefetch decode stopped at one of these limits keeps the records it decoded before
it, and the member is an error member whose reason names the limit and the number of records
kept; a CAB stopped at one is not kept. These are sampled limits, not an OS sandbox.
Prefetch is decoded in groups of up to 64 artifacts per process, since a collection
carries hundreds of them and an interpreter start each cost more than the decoding.
An artifact a group does not reach is decoded on its own, so one damaged artifact
costs only itself, and only artifacts the single-artifact path would accept are held
back. A package may decode 5,000 native artifacts or spend 300 seconds decoding,
whichever comes first, counting cabinets and counting decodes that fail; past that,
members are inventoried and hashed with the reason recorded. Held-back artifacts
occupy at most 256 MiB of staging per request rather than per archive; an event log read
after that is parsed but not scanned by Hayabusa, and its member and the engine summary say so. Text exports keep their first 100,000 lines and are marked
truncated rather than discarded; registry traversal caps at 100,000 keys and depth
128. No evidence command or executable is run. Native decoder dependencies
include AGPL-licensed Dissect and LGPL-licensed cabarchive; see `THIRD_PARTY_NOTICES.md`.

Generate a synthetic package with mail, EVTX, host exports, native Prefetch, a REGF
hive, a Defender CAB, a matching attachment digest and unsupported placeholders:

```
python samples/synthetic/make_package.py --out samples/generated/investigation-package.zip
```

Backend tests cover coverage, limits, parser failures, timestamps, identity isolation
and storage parity. Worker tests cover interleaved mail/observation ingestion;
Playwright exercises package import and relationship exploration in the built app.
These fixtures are invented. Compatibility with a real acquisition from your
collector still needs a representative package; the screenshot alone cannot establish it.
