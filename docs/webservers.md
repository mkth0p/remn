# Web servers

A web server's access log says who asked for what and when. The host's own records say what the
web server's process started, wrote and connected to. Neither names the other. The Web server page
reads the two side by side: for each thing the process did, the requests that were in progress and
what ties one of them to it; for each script written to the site, who asked for it afterwards; and
what these logs cannot show.

The engine is `backend/services/analysis/webserver.py`, pure functions over plain rows. A server
case selects its rows by SQL; a browser case counts its requests and selects its rows in the
browser (`frontend/src/data/webserver.ts`) and posts them to
[`POST /api/webserver/build`](api.md). Nothing is kept on the server for a browser case.

## What to import

- The access logs: IIS (W3C format), Apache and nginx (common and combined formats, with a virtual
  host in front, a request time or a forwarded address after), Tomcat, and nginx logs written as
  `key="value"`. Rotated and compressed files (`access.log.3.gz`) are read as they are. See
  [packages](packages.md#web-server-logs) for the fields.
- From the same Windows host, Sysmon, or the Security log with process creation auditing (4688).
  Sysmon 11, object access auditing (4663), the `$MFT` or the USN journal show files written, and
  Sysmon 3 and 22 connections and lookups. The Application log shows ASP.NET errors (1309 to 1316).

An IIS log names its host only when its `s-computername` column is on, and an Apache or nginx log
never does. The page then uses the host the package names, the address the server's own Sysmon 3
records come from, or the only host in the case whose web server's process left records, and says
which of these it used. A log it cannot place is tied to nothing.

## How a request is tied to an action

The actions are the programs a web server's process started (`w3wp.exe`, `httpd.exe`, `nginx.exe`,
`php-cgi.exe`, Tomcat and a few others) with everything those programs then did, the files it wrote,
its connections and lookups, and the errors its applications logged. For each, the candidates are the
requests that had begun and not ended, give or take two seconds. IIS and nginx write a request when
it ends and Apache and Tomcat when it begins, and all in whole seconds, so the span is worked out
from the server that wrote the log and from the time taken. A log that does not record the time
taken gives each request up to 30 seconds.

| Tie | What it rests on |
| --- | --- |
| request known (strong) | the request holds what the host recorded: the command that ran, plain or in base64; the name of the file written; the address then reached; the address in the application's own error |
| likely request (medium) | it was the only request in progress that runs code and the log gives durations, or the only suspicious one: flagged by a rule, or for a script the server itself had written |
| not settled (weak) | several requests were in progress and nothing tells them apart; they are listed, the most suspicious first |
| no request | none was in progress, or the log does not cover that host or that moment, and the page says which |

A strong tie means the text matches, not that nobody else sent the same text. A request for the
file being written is never named as what wrote it, unless its method writes files (PUT, MOVE, COPY).
What a web server does in its own work, such as compiling an ASP.NET page, is set apart behind a
checkbox.

## Scripts written and pages few asked for

**Scripts written** lists the scripts the host's records show being written where a site serves them
from, with the requests for each since, the addresses they came from, and the requests that had
answered 404 before. **Pages few asked for** needs no host records: it ranks the scripts used the way
a web shell is, by one or two addresses, with request bodies, reached from no other page, in a folder
for uploads, answering 404 before they answer 200. It gives its reasons and is a list to check, not
a finding: an administration page looks the same.

## What the logs cannot show

The last tab says it for the case at hand. An access log keeps no request body and no answer, so a
command sent by POST shows only in the host's records. A status of 200 says the server answered, not
that an attack worked. The tab also names a log without durations or user agents, a proxy that hides
the clients, hours without a request in a log that is never quiet, a host without process records,
and any selection that reached its cap.

REMN does not read the HTTPERR logs of http.sys, the logs of a web application firewall, auditd or
Sysmon for Linux. For a Linux server the page therefore shows requests and suspicious pages, and
nothing of what they led to. Code that stays in the memory of the web server's process leaves none
of the records read here.

## How it was measured

`samples/synthetic/make_webserver.py` writes a break-in on a busy site as IIS and Sysmon would record
it, with the true request beside each action: an upload, a web shell used through its address, then
through request bodies, then commands run through an ordinary page of the application. Over 12 runs
(four seeds, at 10, 60 and 600 requests a minute) of a log with durations:

| Action | True request listed first | Tie |
| --- | --- | --- |
| command in the address (96) | 96 | strong |
| command in the body of a request to the shell (96) | 96 | medium |
| first request to the shell (12) | 12 | medium |
| file written by the upload (12) | 12 | medium for 6, weak for 6 |
| command run through an ordinary page (96) | 81 | medium for 20, all right; weak for 76, 61 right |

No strong or medium tie named the wrong request, with durations or without them. Without durations,
most ties by time alone become weak. These figures describe a scenario written for the purpose, with
both logs on one clock: they show how the method behaves, not how often it settles a real case. On
public recordings the ties were weak or absent: nine requests were in progress at the moment of the
WSUS break-in of the attack_data set, and the page says so.

`tests/backend/test_webserver.py` holds the ties, and `tests/backend/test_web_logs.py` holds each
rule beside the nearest request it must leave alone.
