# Signed report

A signed report is one HTML file for someone who was not there: a client, an insurer, a court. It
holds the report, each claim the report makes, and the records each claim rests on, all under one
signature. The reader opens it in a browser, without a network, an account or REMN, and checks
each claim against their own copy of the evidence.

## What the signature proves, and what it does not

It proves two things:

- not one character of the report, its claims or the records it quotes has changed since it was signed;
- the holder of one key signed it. Whose key it is depends on where the reader got its fingerprint.

It does not prove:

- that a conclusion is right: a mistaken one can be signed as well as a sound one;
- that the quoted records are in the evidence, until the reader opens their own copy of it;
- that the evidence was genuine or complete before the analyst received it;
- the date, which is the clock of the signer's machine, or the signer's name, which they typed;
- that nothing was left out: the file holds what the report says, not the whole case.

The file says all this to its reader, in the language of the report.

## Making one

**In the application**: Investigation, then Signed report. Create a key or import one, write who
signs, prepare the file, read what is about to leave, save it.

**From the command line** ([Command line](cli.md)):

```
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out key.pem
python backend/remn.py report results --out signed.html --sign key.pem --signer "A. Analyst, Example Ltd"
```

Then give the reader the key's fingerprint by another way than the file: a letter, a call, your
website. Without it they cannot tell your signature from anyone else's.

If the date may matter, have the SHA-256 of the file time-stamped by a trusted service or recorded
by a bailiff on the day.

### The key

A key created in the browser is made so that nothing can read it back, REMN included. It stays in
that browser, for all its cases. It is never in a signed file or a case bundle, and is never sent
to the server. It cannot be copied or restored: erase the browser's data and the next
file has another key and another fingerprint. To sign from several machines, or to keep a copy,
make the key with openssl as above and import it. An imported key is a PKCS#8 PEM on the P-256
curve, without a password. The command line reads the key file and keeps nothing of it.

### What the file gives away

Real names, and the whole of each event it quotes. A finding quotes at most 50 of its records, a
story or a chain at most 200 of its steps, and the file says how many more there are. The rules the findings
name go with it, as they were run, and only the case settings those rules read. Message bodies stay
out unless asked for ("quote message bodies", `--quote-bodies`); a claim whose rule read a body
then says that part was not checked. Read the file as its reader will before sending it.

## Checking one

Open the file. It says first whether the signature holds. If it does not, nothing else is shown.
Paste the fingerprint you were given to know whether the key is the one you expect. Then open your
copy of the evidence in the page: the files stay in it, and its policy lets it reach no address.

Each claim gets two answers.

**Does it agree with the records quoted?** For a finding, each record is tested again against the
conditions of its rule. For a sequence, each step's time, host and address are looked for in its
record. For a written text, the addresses, accounts, hashes and times it gives are looked for in the
records it cites. A decision or a conclusion is shown as a judgement: no program can confirm one.

**Are those records in your copy of the evidence?** Each file is recognised by its SHA-256, then the
quoted records are read from it again:

| Evidence | What is compared |
|---|---|
| Windows event logs (`.evtx`) | the record, decoded again, field by field |
| JSON, NDJSON, CSV and access logs | the values quoted, looked for at the place cited |
| Messages (`.eml`, `.mbox`) | the headers |
| A zip of those | the file inside, extracted and recognised by its own SHA-256 |
| Anything else (PST, MSG, disk images, encrypted or zip64 archives) | the SHA-256 of the file only; the place of each record is given, to look at with another tool |

What could not be compared is named beside the record, and beside the claim when its rule read it.

### Without trusting the page

The checker comes with the file, so whoever forged the file could have forged the checker. There are
two ways around it:

- open the file in a checker obtained elsewhere: every REMN instance serves one at `/verify.html`,
  which reads the signed content and runs nothing of the file;
- check the signature with openssl. "Check it without this page", at the end of the file, gives the
  commands: Python's standard library takes the signed content out, openssl checks it.

## The format

The page holds three base64 parts, in elements with the ids `remn-payload`, `remn-signature` and
`remn-key`:

- the payload: a JSON text, gzipped. What is signed is the exact bytes of that text;
- the signature: ECDSA on P-256 with SHA-256, in DER;
- the public key: SubjectPublicKeyInfo, in DER. Its SHA-256 is the fingerprint.

`frontend/src/data/verifiable/format.ts` describes the payload field by field. A file with a part
missing or present twice is refused, and so is a payload of over 256 MB once unpacked. The checker's source is
`frontend/src/verify/`; it tests findings with the same rule engine and texts with the same code as
the application, so a fault in either would be in both.

## Limits

- How many records a rule asks for, and within what time, is not counted again.
- The bodies and attachments of messages are not compared with the reader's copy.
- A file signed on the command line has no chain graphs: the browser draws them.
- There is no revocation. If a key is lost to someone else, tell those who hold its fingerprint.
