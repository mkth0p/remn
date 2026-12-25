# Mailbox exposure

The Mailbox exposure page answers two questions about a compromised Microsoft 365 mailbox: which
messages the attacker reached, and what personal data those messages hold. The first is answered
from audit records and names the records behind each message. The second is a count by category,
for the notification that article 33 of the GDPR asks for. Where the records cannot answer, the
page says so and why.

## What it needs

- A Unified Audit Log export with `MailItemsAccessed` (reads and synchronisations), `Send`, `SendAs`
  and `SendOnBehalf`, the moves and deletions, `New-InboxRule`, `Set-InboxRule`, `UpdateInboxRules`
  and `Set-Mailbox`. An export limited to some operations leaves the others unknown.
- The mailbox itself (PST, or an archive of .eml or .msg files whose directories are the mail
  folders), to list what a synchronised folder held and to examine the content.
- A message trace, to name the messages delivered to the address a forward points to.

Without the mailbox the page still lists the messages the records name, and counts no personal data.

## Whose access it was

REMN does not decide who the attacker is. The Attribution tab lists each address, session and
client in the records, with how many findings name the address, and the analyst sets it as the
attacker's, the owner's or neither. An address decides before a session, and a session before an
application: a stolen session keeps its owner's session id, so only the address tells the two
apart. Networks are written as CIDR. A time window can limit the attacker's accesses.

When the [Sessions](sessions.md) page found stolen sessions, the tab lists them and the analyst adds
one, or all, as the attacker's; none is added alone. A session only the intruder used is added by its
id and its addresses. One the owner used too is added by the intruder's addresses only, and an address
that an owner used in any session is left out and named. What was already set as the owner's stays so.

What is set as neither is not counted, and the mailbox's answer says how many records are open.
Records without an address, a session or an application are the service's own; they are not listed.

## Established and possible

| How | Degree | Rests on |
| --- | --- | --- |
| opened | established | `MailItemsAccessed` of type Bind naming the message |
| sent | established | a `Send` record naming the message |
| forwarded | established | the message trace, delivered to the address of the attacker's forward |
| synchronised | possible | `MailItemsAccessed` of type Sync naming the folder; the messages are those the case's copy holds in it, dated before the synchronisation |
| moved or deleted | possible | a record naming the message, which does not say it was opened |
| received while a forward stood | possible | the dates of the rule or forward, until a record removes it |

Microsoft's [guidance](https://learn.microsoft.com/en-us/purview/audit-log-investigate-accounts) is to
treat every message of a synchronised folder as read. REMN keeps them apart as possible, because the
record does not name them, and says so beside the figure.

Each mailbox the attacker was active on gets one answer: messages reached; possibly read; unknown,
when no trace was found and the records could not have shown one; no read recorded, when they could.

## What the records cannot tell

- **Throttling.** Exchange can stop recording a mailbox's reads for 24 hours past 1,000 records in a
  day, and marks a record `IsThrottled`. REMN takes the 24 hours from each such record as unknown.
- **No record of reads** for the mailbox, or records that start after the attacker did or stop before.
- **An export cut short** at the most records one search returns.
- **Items without a message identifier**, and identifiers past the first 1,000 of a record.
- **Synchronised copies**, read offline without any record; and folders the case's copy lacks.
- **Bulk exports, changed permissions, changed audit settings** by the attacker.
- **Accesses attributed to nobody.**

A recorded access means that the server handed the message to a client. A preview is recorded like
an opening, and repeated accesses to one message within an hour are recorded once.

## Personal data

The exposed messages the case holds are read: subject, body, and the text of attached PDF, Word,
Excel, PowerPoint, OpenDocument, text, CSV and HTML files, which the server extracts at import and
keeps with the message. Evidence imported before this version has no attachment text: import it
again to count it.

Values are recognised by their form and, where they have one, their check digits: French social
security numbers, identity documents, bank accounts (IBAN, RIB), payment cards, passwords, dates of
birth, postal addresses, telephone numbers, e-mail addresses. Subjects are recognised by French and
English words: health, trade union membership, beliefs and origin, sex life, offences, pay and tax,
employment files. A subject is a lead, to confirm by reading.

Only counts are kept. Distinct values are compared by a hash held in the page's memory; no value is
shown, stored, printed or exported, and no list or profile of the people in the mail is made. The
number of correspondents is a number of addresses, not of persons.

Not read: images and scans (there is no OCR), .doc, .xls and .ppt files, encrypted files, messages
attached to messages, other languages. The counts are a minimum.

## What leaves the page

- **The report's section**, in English or French, HTML and Word: the attribution, each mailbox's
  answer, the limits, the counts, how to read them. It names no message. It prints the figures as
  last worked out, and says so when the evidence or the attribution changed since.
- **The article 33 draft** (Markdown, in the report's language): the points of article 33(3) with
  the figures filled in, mailboxes numbered instead of named, and the rest in square brackets: how
  the account was compromised, when the controller became aware, the number of persons, the contact,
  the consequences, the measures. It is not legal advice.
- **The messages as CSV**: one line per message and mailbox with its records' row ids, operations,
  addresses and sessions. It holds subjects and senders; treat it as evidence.

The attribution and the figures travel with the case bundle. Another part of REMN can hand over an
attribution with `saveAttackerInput` (`frontend/src/data/exposure/attacker.ts`).

## Measured

- **Synthetic mailbox** with a written answer (`samples/synthetic/make_exposure.py`): every list and
  every count equals the answer, in the browser store and the server store.
- **Public Unified Audit Log** of a compromised tenant
  ([Invictus Incident Response](https://github.com/invictus-ir/o365_dataset), CC BY 4.0; 5,373 distinct
  records): for three addresses, the messages REMN lists equal those a separate script reads from the
  raw records (55, 27 and 62 messages), in both stores. The set has no mailbox and no written answer
  of what was read, so this checks the reading of the records, not the conclusion.
- **Personal data** on 680 public phishing messages ([Phishing Pot](https://github.com/rf-peixoto/phishing_pot)):
  no social security number, identity document, bank account, card, birth date or password was
  reported. Postal addresses were reported in 47 messages and telephone numbers in 18; read by hand,
  the postal addresses looked real and a couple of the telephone numbers doubtful. How much it
  misses in real business mail has not been measured.

Files opened in SharePoint, OneDrive or Teams are not covered.
