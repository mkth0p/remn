# REMN documentation

The README gives the short version. These pages carry the detail, each written to be read on
its own. A first-time reader takes them in this order: setup, the frequently asked questions,
architecture, storage, sources, then detection and stories for what the tool finds, interface
for how it is used, and the rest as needed.

Getting started:

- [Setup and run](setup.md): requirements, installation on Linux, macOS and Windows, the two ways to run, Docker, a public instance, remote access, accounts, backup and upgrade
- [Frequently asked questions](faq.md): what leaves the machine, what REMN reads and does not do, how findings are measured, licences
- [Architecture](architecture.md): the parts, the two modes, where evidence goes, the processes, accounts and roles, the files on disk

Using REMN:

- [Storage modes](storage.md): browser store and server store, uploads and jobs, removing evidence, the checklist before real exports
- [Data sources](sources.md): Windows event logs, mailboxes, Microsoft 365 and Entra exports, deleted mail
- [Investigation packages](packages.md): mixed archives, triage collections, adapters, coverage and limits
- [Detection](detection.md): bundled and community rules, Hayabusa, the measured rules, the detection level, mail risk scoring, sender baseline, the two engines
- [Stories](stories.md): one story per person or host incident, with who is who, sessions, hops and process trees, phases, campaigns, where a story stops
- [Investigation area](investigation.md): one story taken through eight steps, the grid of its records, the guide, how a step is added
- [Controls](controls.md): what each security control would have stopped in a story, what a verdict rests on, the list of fixes and its costs, limits
- [Attacker memory](attacker-memory.md): infrastructure and methods of earlier cases, how a match is weighed, what never leaves
- [Rival explanations](investigator.md): what could explain the records, what rules an explanation out, what would settle the rest, how often it is wrong
- [Microsoft 365 sessions](sessions.md): records put back into the sign-in session each one states, how a stolen session is told from its owner's, what each link rests on, the offline network table
- [Attack chains](chains.md): how a phishing chain is built and scored, and how it relates to findings and stories
- [Web servers](webservers.md): access logs tied to what the web server's process did on the host, planted scripts, and what the logs cannot show
- [Explore: the relationship graph](relationship-intelligence.md): identity and link semantics of the graph Explore browses
- [Hosts](fleet.md): one row per host against one vulnerability, what each status means, the report, writing a check
- [Interface](interface.md): the pages, the review workflow, the report, the tests that cover them
- [Evidence coverage](coverage.md): what was recorded for each host and account, the limits it sets, what to collect next, adding a source
- [Missing evidence](evidence-requests.md): read-only scripts for what a case cannot answer, what they do and do not do, what coming back changes
- [Investigative questions](questions.md): the case as DFIQ's investigative questions and REMN's own, what answers each, whether the case holds the evidence, the analyst's answers in the report
- [Command line and MCP server](cli.md): evidence to findings, stories and a report without the web interface; a case served to an outside agent, read-only and with pseudonyms
- [Signed report](verifiable-report.md): one file a client, an insurer or a court checks against the evidence without REMN, what its signature proves and does not, the format
- [Mailbox exposure](exposure.md): which messages an attacker read, sent, synchronised or had forwarded, by which records, what the records cannot tell, and the personal data counted for an article 33 notification
- [AI analyst](ai.md): the investigating agent, playbooks, the approval inbox and ledger, the four transports, what leaves the machine

Extending and checking:

- [Rules from a confirmed attack](attack-rules.md): what a proposed rule is made from, what never goes into it, how it is tried, turning it on
- [Writing rules](rules.md): the rule format, fields and operators, trying a rule, the checks and measures a shipped rule passes, importing Sigma and Sublime rules, patterns that backtrack
- [API reference](api.md): every route under `/api/`, the role it needs and its main fields
- [Validation and test data](validation.md): the test suites, the public corpora and the measured rates, the synthetic lab
- [Security model](security.md): where evidence lives, what leaves the machine, the hardening in place, evidence text and the model
- [Releasing](releasing.md): what a tag publishes
- [Optional archive honeypot](honeypot.md): the decoy for a public instance, with its [design](honeypot-design.md) and [narrative](ghost-archive-narrative.md)

Other files: [CONTRIBUTING](../CONTRIBUTING.md), [SECURITY](../SECURITY.md), [CHANGELOG](../CHANGELOG.md), [third-party notices](../THIRD_PARTY_NOTICES.md).

Dated studies, which describe the code and the measures of their day: [project review, September 2026](reviews/2026-09-05-project-review.md), [browser-only analysis](reviews/2026-09-22-browser-only-analysis.md), [EVTX-ATTACK-SAMPLES](reviews/2026-09-23-evtx-attack-samples.md), [REMN 2.0 plan](reviews/2026-09-24-remn-2.0-plan.md), [the tool landscape against the 2.0 plan](reviews/2026-09-24-landscape.md), [REMN's rules, measured](reviews/2026-09-24-measured-rules.md), [REMN, Hayabusa and Chainsaw head to head](reviews/2026-09-25-head-to-head.md), [less noise, a gate on the measures and a second held-out library](reviews/2026-09-25-noise-and-held-out.md), [measures across libraries](reviews/2026-09-28-measures-across-libraries.md).
