# Microsoft 365 sessions

A thief who has a session cookie or a token does not sign in with the password: the records look
like the account's own, second factor included. What gives them away is the session itself, used
from a place and with a client it was not opened from. REMN puts the sign-in, audit and mailbox
records of a case back into the session each one states, says which sessions someone other than
the account's owner used, and lists everything done with them.

The **Sessions** page shows the result. It is read with the rules, after an import or from
**run rules**, and by **Read again** on the page. The reading is
`backend/services/analysis/sessions.py`; a server case is read in its store, a browser case posts
the fields the reading needs to `/api/sessions/build`, which keeps nothing.

## What ties a record to a session

Entra gives each sign-in session an id and each token it issues another. The logs carry them
under different names:

| Identifier | Entra sign-in (Graph) | Sign-in in the Unified Audit Log | Exchange, SharePoint and Teams records |
| --- | --- | --- | --- |
| session | `sessionId` (beta endpoint only) | `DeviceProperties`, `SessionId` | `AppAccessContext.AADSessionId`, `SessionId` |
| token | `uniqueTokenIdentifier` (beta endpoint only) | | `AppAccessContext.UniqueTokenId` |
| request | `id` | `IntraSystemId` | the token id, which is the request's GUID in base64url |
| correlation | `correlationId` | `InterSystemsId` | |

A record joins a session by the first of these it can. Every record on the page shows which one,
the field that carries it, its value, and the record that carries the same value.

| Link | Strength | Rests on |
| --- | --- | --- |
| session id | strong | the record states the session |
| token id, request id | strong | the record was made with a token of the session, or is the request that issued it |
| device id, application id | strong | the record was made by a device registered in the session, or by an application consented to in it |
| correlation id | medium | the record shares it with the sign-ins of that session and no other |
| address and time | weak | the record states no identifier; it is the same account's, from an address of the session the account does not usually work from |

## What makes a session stolen

A session is used from places: a network and an operating system. Each place is weighed against
what the account did before and against the place the session was opened from. A place is usual
when the account used that network on two earlier days, when a managed or joined device of the
account signed in from it, when three other accounts of the tenant use it, or when the case
settings name it as internal. What was done from an attacker's session is not counted as usual.

| Sign | Points | Is enough with others to say stolen |
| --- | --- | --- |
| a hosting or VPN network the account had not used | 3 | |
| another network the account had not used | 1 | |
| first use from a country | 1, or 2 from a hosting or VPN network | |
| the session moved to another network, or to another country faster than a person travels | 1, 2 | |
| the sign-in was made by a program (axios, node-fetch, python-requests ...) | 4 | yes |
| a device code was redeemed | 2 | |
| an application phishing kits ask for (OfficeHome, Authentication Broker ...) | 1 | |
| no known device, where the account usually has a managed one | 1 | |
| the same session on another operating system | 3 | yes |
| the same session in another browser | 2 | yes |
| the session's sign-ins named a device and no longer do | 2 | yes |
| the address of another attacker's session | 4 | yes |
| a device registered in an attacker's session | 6 | yes |
| Entra ID Protection reported a token detection, or the compromise was confirmed | 4 | yes |
| another Entra ID Protection detection | 2 | |
| what was done next: a rule that hides or forwards mail, forwarding, a consent, a device, security information, a role, a credential, a mailbox permission | 2 each, 4 at most | yes |

From 5 points a place is **to check**. From 6 points, and with one sign that the network alone
cannot explain, it is an **attacker**'s. So a new country or a rented server never makes a session
stolen by itself. The page lists each sign with its points and the records it was read from.

How the session was taken is read from its shape. In an adversary-in-the-middle phishing, the
sign-in itself comes from the proxy, and the session goes on elsewhere. In a replay, the owner
opened the session and someone else used it. A device code, a registered device and a plain
sign-in are told apart the same way.

## Findings and stories

A session to look at writes a finding under the rule id `session-theft`: critical or high when it
is stolen, by its certainty; medium or low when it is only to check, and its title then says so.
It cites the attacker's sign-ins, which is where a story of that account starts. What was done in
a stolen session to stay or to hide is a second finding, at the phase of its own technique. The
findings are replaced at each reading; the analyst's decisions on them are kept.

The [Mailbox exposure](exposure.md) page takes the stolen sessions from here once the analyst adds them.

## The network an address belongs to

`backend/services/reference/ip_networks.xz` is the IPtoASN table (https://iptoasn.com), in the
public domain under the PDDL 1.0, dated 2026-06-17. No address leaves the machine to be looked
up. The network a sign-in record itself states (`autonomousSystemNumber`) goes before the table.
Which networks are hosting, VPN, web gateways or Microsoft's is a list of REMN's own, in
`ip_networks.py`. `tools/build_ip_networks.py` rebuilds the table from the site's current file.

Checked against the ranges Amazon publishes, the table names a network for 84% of 8,077 IPv4
prefixes and 87% of 3,551 IPv6 prefixes. Where it does, it is Amazon's for 96% and 99% of them;
who announces the others was not looked into.

## What was measured

`samples/synthetic/make_sessions.py` writes a tenant whose records are labelled: a month of
ordinary work with what looks like theft and is not (a phone going from Wi-Fi to its carrier, a
trip, a commercial VPN, an administrator on a cloud server), and seven kinds of theft.
`tools/measure_sessions.py --seeds 3` reads three tenants of 40 accounts and 30 days, 45 attacks
in all:

| Evidence | Stolen | To check | Missed | Attacker's records found | Owner's sessions called stolen | Owner's sessions to check |
| --- | --- | --- | --- | --- | --- | --- |
| every identifier | 42 | 3 | 0 | 1,419 of 1,509 | 0 | 3 |
| sign-ins from Graph v1.0, audit log with ids | 42 | 3 | 0 | 1,419 of 1,509 | 0 | 3 |
| no session or token id anywhere | 28 | 17 | 0 | 812 of 1,509 | 0 | 3 |
| the same tenants with no attack | | | | | 0 | 3 |

None of the owners' records was counted among an attacker's. The three owners' sessions to check
are commercial VPNs with an exit abroad. **The tenants and the detection were written together**,
so these figures say that it does what it was designed for, not what it finds in a real tenant.
No real tenant's export was measured.

A build of 277,488 records takes about 20 seconds.

## What it does not see

- A thief who copies the owner's client and works from a residential address of the same country
  leaves little: such a session stays to check, or shows no sign.
- Without session and token ids, records rest on address and time. Export sign-ins from the beta
  endpoint, non-interactive ones included, or use the audit log's own sign-ins. The page says how
  many records of the case state an id, and what the evidence lacks.
- Exchange groups some mail reads and leaves the ids out of some background ones: those that
  state nothing are joined by address or stay out. The page counts them.
- Microsoft Graph activity logs are not read.
- With less than three days of evidence, little is known of what is usual for an account.
- One reading holds 400,000 records, or what fits in one request of 56 MiB for a browser case. Past that
  it takes the sign-ins first and says how many records it left out.
- The table says who announces a range, not who rents the server or where it stands, and it ages.
