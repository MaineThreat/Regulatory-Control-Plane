# QAAPI Regulatory Control Plane: architecture

**Status: 0.1. Design plus working implementation; demo-grade, not production.**

Inside one organisation, signed decision receipts and hash-chained ledgers can prove what an autonomous system was allowed to do and what it did. The control plane takes that evidence **across the organisational boundary**:

- Companies that run autonomous operations connect to it.
- Regulators connect to the same registry.
- A regulator can query, trace and audit an operator's decisions **live and without notice**, but only within what the operator has granted.
- Every answer carries a proof that the regulator can check without trusting the control plane.

This replaces audits that have to be prepared and attended in person with continuous, verifiable, selectively disclosed access:

| Today | With the control plane |
|---|---|
| Audit announced weeks ahead; operator assembles evidence | Evidence is committed and countersigned **as it is produced**; nothing to assemble |
| The regulator sees whatever the operator chose to compile | The regulator draws a **random sample that neither side can steer**, from a frozen population |
| A paper trail of screenshots and exports | Each record is **operator-signed and chained**; each disclosure is verifiable against the operator's public key |
| All-or-nothing data sharing (or none) | **Field-level selective disclosure**: personal data is withheld, but its existence and integrity stay provable |
| The operator does not know what was looked at | Every access, released or refused, is written to a **signed transparency log** that the operator reads |
| Sensitive data copied to the auditor's or a platform's systems | **Operator-hosted mode**: the content never leaves the operator; the control plane holds only the seals |

Two custody modes are offered per operation:

- **control-plane custody** (`custody = "control_plane"`): the control plane's vault holds the salted fields and answers disclosures directly;
- **operator custody** (`custody = "operator"`): the operator keeps all content on its own **evidence node** and submits only the signed envelope (the *seal*). The control plane authorises each disclosure with a short-lived token, and the operator's node answers it. See [Operator-hosted mode](#operator-hosted-mode).

![Regulator compliance view](img/01-regulator-compliance.png)

## Parties and roles

| Party | Roles | Can |
|---|---|---|
| Control plane | `cp_admin` | register participants and their public keys, issue credentials |
| Operator | `operator_admin`, `operator_agent` | register operations; submit signed evidence (agent: submit only); sign and revoke grants; read its compliance and the access log about its evidence |
| Regulator | `regulator` | read the registry; within a grant: live query, trace, compliance, random audit; read its own access log |

Credentials are hashed API keys bound to an organisation and a role. Separately, each organisation has **Ed25519 keys** registered with the control plane (rotation, and compromise revocation with a `compromised_after` time). Operators sign evidence and grants with them. The control plane signs ingest receipts, checkpoints, audit seeds, audit reports and access-log entries with its own key.

## Evidence model

Operators submit records of the types defined in [`config/regulatory_map.toml`](../../config/regulatory_map.toml):

- `decision_receipt`
- `human_oversight`
- `model_certificate`
- `policy_version`
- `monitoring_report`
- `incident_report`
- `operational_log`

Each record has two parts:

- **fields**: the content, which can be disclosed field by field;
- a public **envelope**: who, which operation, which type, when, which earlier records it `refs`, its position in the chain, and the commitment.

### Commitment and selective disclosure (`src/qaapi/proofs.py`)

```
digest(f)     = SHA-256( C14N([salt_f, name_f, value_f]) )         128-bit random salt per field
commitment    = SHA-256( C14N(sorted(all field digests)) )
envelope      = {format, record_id, org_id, operation_id, record_type, occurred_at, refs, seq, prev, commitment}
envelope_hash = SHA-256( C14N(envelope) )            operator signs envelope_hash (Ed25519)
```

A disclosure contains:

- the envelope and the operator's signature;
- `{name: {value, salt}}` for the granted fields;
- the bare digests of the withheld fields, without their names.

The regulator recomputes the commitment. A match proves two things: the disclosed values are exactly what the operator signed when the record was made, and no field was added or removed. Withheld values and their names stay hidden; only the number of withheld fields is revealed. C14N is the platform's existing AIQF-C14N-1 ([cryptographic assurance](../assurance/cryptographic-assurance.md)).

### Two-party integrity

1. **The control plane cannot forge or alter evidence.** Every envelope is operator-signed, and every disclosure verifies against the operator's public key.
2. **The operator cannot rewrite evidence after the fact.** Each envelope names its predecessor (`seq`, `prev`). The control plane accepts only the next link, which rules out forks, gaps and rewrites. It then countersigns each ingest (`aiqf-cp-ingest/1`) and can publish signed heads (`aiqf-cp-checkpoint/1`). Once a regulator holds a countersigned head, nothing before it can change unnoticed.
3. **Insider tampering in the store is detected.** Evidence tables are append-only (SQLite triggers). If someone bypasses the triggers, `verify_operation` still recomputes every commitment from the vaulted fields, every chain link and both signatures (tested by dropping a trigger and editing a stored decision).

## Disclosure grants

A grant is an `aiqf-cp-grant/1` document **signed by the operator**. It names:

- the regulator and the operation;
- the purpose and the legal basis;
- the scope as `{record_type: [fields] | ["*"]}`;
- the data window (which records) and the validity window (when access is allowed);
- whether random audits are permitted.

Every regulator action names exactly one grant, so each access has one stated purpose and legal basis. Grant rules:

- Revocation and expiry take effect on the next request.
- A regulator cannot filter on a field it cannot see. A filter on a hidden value would let it probe that value.
- Personal-data fields are marked in the mapping, which makes them easy to leave out of scope. In the demo, the transaction id and the reviewer's rationale are withheld.

## Live query, traceability, compliance

**Live query** (`POST /v1/disclosure/query`) returns every matching record within scope. Each comes with its proof and ingest receipt, plus a fresh signed checkpoint.

**Decision pathway trace** (`GET /v1/records/{id}/trace`) walks the signed `refs` in two directions:

- *provenance* (what a decision cites): its model certificate and its locked policy;
- *consequence* (what cites it): the human review, and any incident.

Records in scope come with proofs. Records outside it appear as **signed envelopes only**: the regulator can see that a human review exists and is linked to the decision, even when the review's content is withheld.

![Query and trace](img/03-query-and-trace.png)

**Regulatory mapping and compliance alignment** (`GET /v1/operations/{id}/compliance`, catalogue at `GET /v1/mapping`) is defined in [`config/regulatory_map.toml`](../../config/regulatory_map.toml). It has five layers, all validated at load time (an unknown record type, field, rule, framework or industry is an error):

1. **25 record types**: decisions, human oversight, model certificates, policies, incidents, and the quality-system records regulated industries keep, such as validation reports, CAPA, change control, calibration, supplier evaluation, batch records, electronic signatures, impact assessments, bias audits, transparency and adverse-action notices, access reviews, security events, resilience tests, third-party registers, data lineage and software updates.
2. **43 pathway rules** over the signed records and their links. Six kinds: a record cites (or is cited by) a record of a given type; a deadline in days or hours between two fields; a field must equal a value; a field must be present. Each applies to a record type, optionally narrowed by field conditions (for example `incident_report` where `regime = "eu_ai_act_art73"` and `severity = "serious"`). Examples are PW-1 to PW-4, the incident-reporting clocks (EU AI Act Art. 73: 15 days, 10 days for a death, 2 days for a widespread infringement or critical-infrastructure incident; GDPR 72 h; NYDFS 72 h; DORA 24 h; NERC CIP 1 h; HIPAA 60 days; EU MDR 15 days, 10 for a death, 2 for a public-health threat; FDA 803 30 days; NHTSA SGO; Colorado AI Act 90 days), CAPA closure and effectiveness, change approval before deployment, calibration currency, supplier approval, batch QA release, two-part e-signatures, and bias-audit recency.
3. **47 frameworks**, each with jurisdiction, kind (regulation, standard, guidance, supervisory, draft), status and a note:
   - *AI*: EU AI Act, ISO/IEC 42001, ISO/IEC 23894, NIST AI RMF, Colorado AI Act, NYC Local Law 144;
   - *data protection*: GDPR;
   - *healthcare and medical devices*: HIPAA Security and Breach Notification Rules, ONC HTI-1, FDA 21 CFR Part 11, FDA QMSR (Part 820), FDA 803, FDA PCCP guidance, EU MDR, ISO 13485, ISO 14971, IEC 62304;
   - *finance*: SR 11-7, SOX 404, PCI DSS v4.0.1, BCBS 239, DORA, ECOA/Reg B, NYDFS Part 500, GLBA Safeguards, SEC 17a-4/FINRA, MiFID II algorithmic trading;
   - *manufacturing and pharma*: ISO 9001, IATF 16949, AS9100D, 21 CFR 211, EU GMP Annex 11, draft Annex 22 (AI), ICH Q10, ISA/IEC 62443, EU Machinery Regulation, ISO 3691-4, ISO 10218;
   - *automotive and mobility*: UNECE R155 and R156, EU ADS Regulation, NHTSA Standing General Order, ISO 26262, ISO 21448, UL 4600;
   - *energy*: NERC CIP.
4. **106 requirements**, each mapping a provision to evidence types, rules, integrity checks and, where relevant, a freshness limit (`max_age_days`, e.g. an annual bias audit or access review).
5. **10 industry profiles**: AI systems, healthcare, medical devices, finance, manufacturing, pharma and life sciences, automotive and mobility, logistics and robotics, energy and utilities, and employment. An operation registered with `industries = [...]` and no explicit framework list is assessed against its industries' frameworks.

Each requirement gets one status: `met`, `partial`, `not_met`, in a regulator's view `not_disclosed`, and for operator-hosted operations at the control plane `pending_disclosure`. Evidence outside the grant is never reported as missing.

**Grant coverage** (`GET /v1/grants/{id}/coverage`, and `OperatorConnector.preview_coverage` before signing) tells both parties what a grant lets the regulator assess: each requirement is `covered`, `partial` or `not_covered`, with the missing record types and fields. An operator can then see, before signing, that a grant omitting `incident_report.regime` would leave the incident-clock requirements unassessable.

Each rule result also carries a **basis**:

- *verified*: the regulator can recheck it from the disclosed fields;
- *attested*: the control plane evaluated it on fields withheld from the regulator.

## Unannounced random audits

`POST /v1/audits` with `{grant_id, nonce, sample_size}`:

1. The **population** is frozen: the records of the audited type in the grant's data window, identified by its hash and the current signed head.
2. The control plane signs a seed statement over {audit id, nonce, population hash, head, sample size}. Ed25519 signatures are **deterministic**, so the control plane cannot try again for a different result, and the regulator cannot predict the signature when it picks its nonce. The audit id comes from the nonce, so each nonce gives exactly one audit.
3. `seed = SHA-256(seed_signature)`. The sample is the `n` records with the smallest `SHA-256(seed:record_id)`.
4. For each sampled record, the report includes its disclosure proof, the pathway rule results and its pathway. The report also covers chain integrity and the compliance alignment. The control plane signs it, stores it, and logs it for the operator.

Anyone holding the report and the control plane's public key can re-derive the sample (`/v1/audits/{id}/verify`, or the standalone verifier). The operator cannot prepare for the audit, because its evidence was fixed when it was submitted.

![Random audit](img/02-random-audit.png)

## Operator-hosted mode

With `custody = "operator"`, the operator's content never reaches the control plane. The roles split as follows:

| Holds | Control plane | Operator evidence node (`src/qaapi/node.py`) | Regulator client (`src/qaapi/regulator.py`) |
|---|---|---|---|
| Content (fields, salts) | **nothing** | everything | only what it was shown |
| Seals (signed envelopes, commitments, chain) | yes, countersigned | yes | the seals it was sent |
| Grants | signed terms | its own copy of the signed terms, and its own revocation list | — |

**Submission.** `OperatorConnector(..., node=EvidenceNode(...))` stores the record on the node first, then submits only the envelope. If the control plane refuses it, the node discards it. The control plane rejects any hosted submission that carries fields or salts, and a test scans the control plane's database files to show that no content is in them.

**Disclosure.** A regulator's query, trace or audit at the control plane returns:

- the matching **seals**: envelope, envelope hash, operator signature and ingest countersignature, plus the record types each record cites and is cited by;
- a **disclosure token** (`aiqf-cp-disclosure-token/1`) signed by the control plane. It names the token id, the regulator and its registered key ids, the grant and the hash of its signed terms, the exact record ids, the fields per type, the query's `where` filter, the evidence endpoint and an expiry 10 minutes ahead.

The regulator client signs the token's hash with its own registered key and presents both to the operator's node (`POST /v1/disclose`). The node checks the token independently:

- control-plane signature and expiry;
- the regulator's signature against one of the key ids the token names, so a token is useless to anyone who intercepts it;
- the grant terms hash against its own signed copy, and its own revocation list;
- scope no wider than the signed grant, and the window;
- single use: a replay is refused.

It then releases selective-disclosure proofs and signs a **fulfilment receipt** (`aiqf-node-fulfilment/1`) naming what it released and what it did not. With a `where` filter, records that match get their full granted scope. Records that do not match disclose only the filter fields, which proves the non-match without releasing anything else.

The regulator client verifies every proof against the operator's registered key, against the seal the control plane countersigned, and against the token. A node that substitutes content is caught, because the commitment no longer matches the sealed envelope.

**Hosted audits.** The control plane draws the sample exactly as before and signs an audit plan with the seals and a token; its outcome is `awaiting_disclosure`. The regulator client redeems the token, evaluates the rules on verified content with the same assessment engine, signs its findings (`aiqf-regulator-audit-findings/1`), and files them with the operator's fulfilment receipt (`POST /v1/audits/{id}/findings`). The control plane checks:

- the regulator's signature;
- the fulfilment against the operator's key and the token;
- that each evaluated record matches its seal.

It adds a finding for every sampled record the operator withheld, so non-disclosure is itself evidenced by the operator's own signature. It then countersigns the closure (`aiqf-cp-audit-closure/1`).

**Compliance.** At the control plane, structural checks (links, counts, chain integrity, freshness) are complete. Content checks are `pending_disclosure`. `RegulatorClient.compliance` completes them on verified disclosures, and `EvidenceNode.self_assessment` lets the operator run the same assessment on its own premises before any regulator does. In the demo, the hosted health system's two planted gaps are invisible to the control plane and are found by both of the other parties.

The browser console holds no signing key. For hosted operations, it shows seals, tokens, coverage and pending results, and points to `qaapi regulator ...`.

![Hosted operation: compliance and grant coverage](img/05-hosted-compliance-and-coverage.png)

![Hosted audit awaiting disclosure from the operator's node](img/06-hosted-audit.png)

## Platform certification (QAAPI Certified)

An operator that connects an operation and opens it to regulators receives a **certificate** (`src/qaapi/certification.py`). It tells regulators, and anyone else, that the operation can be queried live, with selective disclosure and without notice, and how far its compliance has been verified. The program name is configurable (`QAAPI_PROGRAM`); it defaults to *QAAPI Certified*.

**Levels, per framework**

| Level | Meaning | How the platform establishes it |
|---|---|---|
| **Live-Audit Ready** | Regulators named in the certificate can query, trace and audit this framework's evidence live, with selective disclosure, without notice | the operation-wide criteria below hold, **and** an active grant to a registered regulator permits unannounced audits and covers every requirement of the framework (grant coverage) |
| **Verified Compliant** | As above, and every requirement of the framework is met on the evidence | *control-plane custody*: the control plane's assessment of the full evidence; *operator custody*: a regulator's signed compliance attestation from verified disclosures (the control plane never saw the content). In both cases: no adverse audit finding against the framework's rules in the last 90 days |

**Operation-wide criteria** (all must hold):

1. **Access commitment (the certification agreement).** The operator has signed `aiqf-cp-access-commitment/2`, with every term `true`:
   - live query, selective disclosure, decision-pathway trace and unannounced audits;
   - **continuous node availability**: its evidence node is reachable at all times;
   - **non-disclosure is a breach**.

   It also commits to sealing evidence within `evidence_latency_hours` (1 to 168) of the event.
2. **Operator key.** The operator holds an uncompromised registered signing key.
3. **Evidence integrity.** Every sealed record verifies: chain, operator signatures, control-plane countersignatures.
4. **Live evidence.** Evidence has been recorded within the last 7 days.
5. **Evidence latency.** Since the commitment, every record was sealed within the committed time of its event. This is checked from the control plane's signed ingest times.
6. **Regulator access.** A registered regulator holds an active grant permitting live query and unannounced audits.
7. **Evidence node available** (operator custody only). The node answered the control plane's latest custody challenge, and that answer is no older than `QAAPI_PROBE_MAX_AGE` (600 s by default). See below.
8. **No violations.** No unresolved violation of the certification agreement: non-disclosure of authorised evidence, or loss of custody.

**Issuing.** `POST /v1/operations/{id}/certificate` (operator). The control plane evaluates the criteria (preview: `GET /v1/operations/{id}/certification`) and refuses with 422 if the operation is not certifiable. Otherwise it signs an `aiqf-cp-certificate/1` containing:

- the operator, operation, industries, jurisdictions and custody;
- each certified framework with its level, the regulators and grants it is auditable by, and the basis for *Verified Compliant*;
- the frameworks not certified, and why;
- the criteria, the commitment hash, and the evidence head it was issued against;
- a one-year validity.

A new certificate supersedes the previous one.

**Continuous status.** A certificate is only as good as its current status. Every read re-evaluates the certificate's claims and returns a signed `aiqf-cp-certificate-status/1` bound to the certificate's hash. The same re-evaluation runs automatically when a grant is revoked, an audit is opened or closed, or an attestation is filed. Possible statuses:

| Status | When |
|---|---|
| `active` | every certified claim holds |
| `suspended` | a criterion fails, or a framework has dropped below its certified level. For example: the evidence node did not answer its latest challenge or has not answered recently; the regulator's grant was revoked; evidence went stale or was sealed late; an audit finding hit a *Verified Compliant* framework. It is reinstated automatically when the claims hold again |
| `revoked` | a **violation of the certification agreement** (below); revoked by the control plane or surrendered by the operator; or the operator withdrew its access commitment. A revoked certificate never returns |
| `superseded` | a newer certificate was issued |
| `expired` | the validity period ended |

The full status history is in the signed status. Commitments, attestations, certificates, status events, node challenges and violations are all append-only. **Only an `active` certificate is in good standing**: the verifier exits 3 for any other status, and the badge shows it.

**The certification agreement: availability and non-disclosure.**

*Availability.* For an operator-hosted operation, the company's evidence node must be reachable at all times. The control plane checks this by challenging each node on a schedule (`QAAPI_PROBE_SECONDS`; `qaapi cp serve --probe-seconds 60`; or on demand with `POST /v1/operations/{id}/probe` or `qaapi cp probe`). A challenge (`aiqf-cp-custody-challenge/1`) is signed by the control plane and names:

- randomly chosen sealed records, plus the latest one;
- a nonce;
- an issue time; it expires after two minutes.

The node (`POST /v1/custody`) must answer, under the operator's key, with an `aiqf-node-custody-proof/1`. The proof gives the envelope hash of each challenged record and the length and head of its own verified chain. No content is sent. Every challenge and its outcome is recorded (`GET /v1/operations/{id}/probes`), and the evaluation reports the node's answer rate over 30 days. Outcomes:

- **ok**: the hashes match the seals and the chain is as long as the control plane's, with the same head;
- **unreachable or invalid** (no answer, an error, a wrong key, or not an answer to this challenge): the certificate is **suspended**, and is reinstated when the node answers again. A missed or stale challenge counts the same way, so "available at all times" is checked continuously, not assumed;
- **custody failure** (the node answers but no longer holds sealed evidence, or its chain is shorter or different): this is a **violation**.

*Non-disclosure is a violation.* The following are proven by the operator's own signature:

- a sampled record withheld from an audit: the operator's signed fulfilment omits it;
- authorised records omitted from the fulfilment of a live query or trace;
- a signed refusal (`aiqf-node-refusal/1`) of a genuine token, presented by its regulator, while the grant still stood at the control plane. A node signs a refusal whenever it declines a verified token for any reason other than replay;
- a node that has lost sealed evidence.

The regulator client reports refusals and omissions automatically (`POST /v1/nondisclosures`, with the token and the operator's signed evidence). The control plane verifies the report and records the violation. Each violation:

- **revokes every current certificate** of the operation;
- appears in the violation register (`GET /v1/violations`), which regulators read and in which operators see their own entries;
- is written to the signed access log, which the operator reads;
- blocks any new certificate until the control plane resolves it after review (`POST /v1/violations/{id}/resolve`).

Some events do **not** count as a violation:

- a refusal after the operator properly revoked the grant at the control plane;
- a report that the node simply did not answer. The regulator cannot prove that alone, so the control plane challenges the node at once instead; an unreachable node is suspended, not revoked.

Tests cover each of these cases, and an end-to-end run over HTTP shows the full sequence:

1. the node is stopped, and the certificate is suspended at the next challenge;
2. the node is restarted, and the certificate is active again;
3. the node withholds a record from a live query, the regulator's client reports it, and the certificate is revoked.

**Operator custody: verification by the regulator.** For a hosted operation the control plane can certify *Live-Audit Ready* on its own, but not *Verified Compliant*, because it never sees the content. A regulator runs `RegulatorClient.attest_compliance` (`qaapi regulator attest`), which assesses every requirement from verified disclosures, signs an `aiqf-regulator-compliance-attestation/1` and files it (`POST /v1/attestations`). The control plane accepts it only if all of the following hold:

- it is signed by the regulator's registered key;
- the regulator holds an active grant on the operation;
- it is bound to a real sealed evidence head;
- it was filed within a day of the assessment;
- it does not claim *met* where the sealed structure shows otherwise.

In the demo, the hospital is *Live-Audit Ready* on four frameworks until the health regulator attests. On re-certification it becomes *Verified Compliant* on HIPAA Security and ONC HTI-1, and stays *Live-Audit Ready* on HIPAA Breach Notification and the NIST AI RMF, where its two planted gaps are.

**Public verification.** No credential is needed for:

- `GET /v1/public/certificates/{id}`: the certificate and a fresh signed status;
- `GET /v1/public/certificates/{id}/badge.svg`: a status badge for an operator's site or filings. It proves nothing by itself; the signed status behind it does;
- `GET /v1/public/keys`: the control plane's keys.

`scripts/verify_certificate.py` imports nothing from `qaapi`. It checks both signatures, that the status names this certificate and its hash, and that the status is fresh. Exit codes: 0 verified and active, 3 verified but not active, 1 forged, altered or mismatched. Regulators see the whole register at `GET /v1/certificates` and in the console's Certification tab.

![Certification register, violations and live evaluation (regulator view, after a non-disclosure)](img/10-certification-regulator.png)

## Access transparency log

Every regulator action and grant change is written as a hash-chained entry signed by the control plane, whether it was released or refused. Each entry records who acted, under which grant, and which records and fields were disclosed. Each party reads the entries that concern it. A regulator keeps the `access_receipt` returned with each answer. `GET /v1/access-log/verify?expect=<entry_hash>` shows that the entry is still in the log, which also catches truncation of the newest entries; a chain alone cannot detect that.

![Operator access log](img/04-operator-access-log.png)

## Connecting an operation

`OperatorConnector` (`src/qaapi/connector.py`) runs on the operator's side and holds the operator's signing key. It salts, commits, chains, signs and submits each record. It checks each countersigned ingest receipt before it moves its head forward.

An operator-hosted operation is registered with `custody="operator"` and an `evidence_endpoint` (HTTPS, or loopback for development), and the connector is constructed with its `EvidenceNode`. Grants signed through the connector are also installed on the node.

Any system that produces decisions can feed it: an operator maps each decision, human review, incident or quality record to a record type of the operation's schema and calls `submit`. [AI Quality Fabric](https://github.com/MaineThreat/AI-Quality-Fabric), where this control plane was first built, bridges its signed T=0 decision receipts this way.

## Running it

```bash
qaapi cp demo                              # control-plane key, demo estate, credentials and certificates
qaapi cp serve --probe-seconds 60                 # http://127.0.0.1:8100/console  ·  /docs for the OpenAPI
qaapi node serve                           # the hosted operator's evidence node, :8200
qaapi regulator audit                      # health regulator: unannounced audit of the hosted operation
qaapi regulator query --where human_review_required=true
qaapi regulator compliance                 # client-side assessment on verified disclosures
qaapi node verify                          # operator: re-check its own chain locally
qaapi regulator attest                     # health regulator: signed compliance attestation of the hosted operation
qaapi operator preview | certify           # operator: certification evaluation; issue a new certificate
qaapi operator commit --latency-hours 24   # operator: sign the access commitment (demo operators already have)
qaapi regulator certificates | verify-certificate --certificate-id qac-...
python scripts/verify_certificate.py cert.json --control-plane-key cp.pem
python scripts/verify_disclosure.py response.json --participants participants.json --control-plane-key cp.pem
```

The demo seeds three fictional operators and three fictional regulators, plus signed grants and 90 days of evidence:

- a bank (autonomous fraud interdiction; control-plane custody);
- a logistics company (an autonomous guided-vehicle fleet with ISO 9001 quality records; control-plane custody);
- a health system (sepsis early-warning alerts; **operator custody**, with its content only in its evidence node).

The demo data carries **planted defects**:

- *bank*: two decisions routed to review with no recorded human decision, and a serious incident reported after 21 days;
- *logistics company*: a CAPA closed without an effectiveness check;
- *health system*: a missing clinician review, and a breach notified after the HIPAA 60-day limit.

Tests assert that compliance (operator, regulator and regulator-client views) and audits find exactly those defects. They also assert that the hosted defects are found by the regulator client and by the operator's self-assessment, never by the control plane, which holds no content.

`scripts/verify_disclosure.py` imports nothing from `qaapi`. It re-checks query, trace and audit responses against independently obtained public keys, and exits 1 on any tampering (tested).

## Limitations (not established)

- **Confidentiality, control-plane custody:** the control plane holds full records so that it can answer live. Integrity does not rely on it, but confidentiality does. **Operator custody removes this:** the control plane holds seals only. What it still learns is metadata: record types, times, links, counts, and who queried what.
- **Operator custody availability:** live access depends on the operator's node being reachable. An unreachable node, or a withheld record, is recorded as non-disclosure and becomes an audit finding, but the content cannot be forced out.
- **"Attested" rule results** on withheld fields are the control plane's word, in control-plane custody. In operator custody, content rules are evaluated only by parties that saw the content. Zero-knowledge predicate proofs would remove the remaining need to disclose fields in order to prove a property.
- **The regulatory catalogue is broad, not exhaustive.** It covers 47 frameworks across 10 industries, but each regime has provisions it does not model. Several entries are drafts or phased in (for example EU GMP Annex 22 and the dates of the EU AI Act's high-risk obligations), and some deadlines must be confirmed against the current text and its national implementations (for example the NHTSA Standing General Order's reporting periods, which have been amended). Framework entries carry these notes.
- **Completeness:** the control plane proves that nothing submitted was changed, not that everything was submitted. Mitigations: decision receipts written before the system acts, gap detection between receipt sequences, and reconciliation against operational volumes.
- **Signed times are asserted by the signer.** There is no external timestamp authority or public transparency-log anchoring yet.
- **Infrastructure is demo-grade:** a single SQLite node, API keys instead of mutual TLS/OIDC, no HSM/KMS, and no participant onboarding or verification workflow.
- **A certificate is not a legal determination of compliance.** It states what the platform verified, on what basis and as of when. *Verified Compliant* is only as complete as the regulatory map's modelling of the framework, and in operator custody it rests on a regulator's attestation. An accredited third-party assessor role, distinct from supervisory regulators, would be a natural extension. Willingness to be audited is evidenced by the signed commitment, the grants, continuous custody challenges and the violation register. The platform cannot compel an operator's node to answer; it suspends the certificate when the node is unreachable and revokes it on proven non-disclosure. Availability is sampled at the challenge interval, not continuously; an outage shorter than the interval can go unseen. A node that refuses with a 5xx error instead of a signed refusal is treated as unavailable, not as a proven breach.
- **The regulatory mapping** consists of illustrative engineering interpretations, not legal advice. It is reviewable configuration, meant to be maintained by compliance and legal staff. Whether a grant satisfies a statutory access right is a legal question the platform records but does not decide.
