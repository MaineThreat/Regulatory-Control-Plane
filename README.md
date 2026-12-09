# QAAPI Regulatory Control Plane

[![ci](https://github.com/MaineThreat/Regulatory-Control-Plane/actions/workflows/ci.yml/badge.svg)](https://github.com/MaineThreat/Regulatory-Control-Plane/actions/workflows/ci.yml)

**A quality-assurance control plane for regulated autonomous operations.** Companies connect their AI and automated decision systems. Regulators connect to the same registry. A regulator can then **query, trace and audit an operator's decisions live and without notice**, but only within what the operator has granted. Every answer carries a proof the regulator can check without trusting the control plane.

It replaces audits that are announced weeks ahead and assembled by hand with continuous, verifiable, **selectively disclosed** access to decision receipts, evidence and logs.

![Regulator compliance view](docs/img/01-regulator-compliance.png)

## What it does

| Capability | How | Proven by (pytest) |
|---|---|---|
| **Live query** | Regulators query an operator's records in real time, scoped by a grant the operator signed | `test_live_query_discloses_scope_only_with_verifiable_proofs` |
| **Selective disclosure** | Salted field commitments (SD-JWT style): personal data is withheld, while its existence and integrity stay provable | `test_disclosure_reveals_only_allowed_fields_and_verifies` |
| **Decision-pathway trace** | Each decision is traced through its signed pathway: model, policy, human review, incident | `test_trace_shows_the_signed_pathway_and_withholds_out_of_scope_content` |
| **Unannounced random audits** | Regulators draw a sample that neither side can steer, from a frozen population, without warning | `test_random_audit_is_unannounced_reproducible_and_finds_planted_gaps` |
| **Tamper-evident evidence** | Operator-signed, hash-chained records, countersigned on ingest; storage is append-only | `test_ingest_rejects_forgery_forks_and_cross_operator_submissions` |
| **Regulatory map** | 47 frameworks and 106 requirements across 10 regulated industries (healthcare, finance, manufacturing, AI systems, medical devices, pharma, automotive, logistics, energy, employment) | `test_regulatory_map_covers_the_regulated_industries` |
| **Operator-hosted custody** | Companies keep their data in their own evidence node; the control plane holds only seals | `test_control_plane_holds_no_content_of_a_hosted_operation` |
| **Transparency log** | Every access, released or refused, goes into a signed log that the operator reads | `test_every_access_is_in_a_signed_log_the_operator_can_read` |
| **QAAPI Certification** | Signed certificates tell regulators an operation is open to live query and selective disclosure, and how far its compliance has been verified | `test_certificates_certify_exactly_what_the_evidence_supports` |
| **Certification agreement** | A certificate stays active only while the evidence node answers custody challenges; any non-disclosure revokes it | `test_an_unreachable_evidence_node_takes_the_certificate_out_of_active_status`, `test_refusing_an_authorised_token_is_a_violation` |
| **Independent verification** | Standalone verifiers that import nothing from this package | `test_standalone_verifier`, `test_api_end_to_end_and_independent_verification` |

**56 automated tests**, lint and security scanning on every commit, plus an end-to-end CI job. That job runs the control plane and an operator's evidence node over real HTTP, has a regulator run an unannounced audit, and verifies a certificate offline.

## Quickstart

```bash
pip install -e ".[dev]"
qaapi cp demo                    # control-plane key, demo estate (3 operators, 3 regulators), credentials, certificates
qaapi cp serve                   # http://127.0.0.1:8100/console  ·  /docs for the OpenAPI
qaapi node serve                 # the health system's own evidence node (operator premises), :8200
qaapi regulator audit            # health regulator: unannounced audit of the hosted operation
qaapi regulator query --where human_review_required=true
qaapi regulator trace --record-id <id>
qaapi regulator certificates     # the certification register
pytest                           # 56 tests
```

The demo seeds three fictional operators, each with fictional regulators, signed grants and 90 days of evidence:

- a bank, with autonomous fraud interdiction;
- a logistics company, with an autonomous guided-vehicle fleet;
- a health system, with sepsis early-warning alerts. Its content stays **only in its own evidence node**.

The data carries **planted defects**: a missing clinician review, a late breach notification, a CAPA closed without an effectiveness check, and more. Tests assert that compliance checks and random audits find exactly those defects and nothing else.

![Unannounced random audit](docs/img/02-random-audit.png)

## How trust works

- **Nothing to trust in the middle.** Operators sign every record (Ed25519, canonical JSON) and chain it to the previous one. The control plane accepts only the next link and countersigns it. A regulator verifies each disclosure against the operator's public key.
- **Grants are the operator's word.** Access exists only under an operator-signed grant that names the regulator, record types, fields, and whether audits are allowed. Revoking it stops access at once.
- **Operator custody.** For hosted operations, the control plane issues a short-lived, single-use disclosure token. The operator's node checks the token, releases only the granted fields, and signs a fulfilment receipt. The regulator checks the content against the seals the control plane holds.
- **Non-disclosure is evidence.** A withheld record, a refused token or an unanswered request becomes a signed finding. Under the certification agreement, it is a violation that revokes the certificate.

![Hosted query served from the operator's node, verified against seals](docs/img/07-hosted-query-seals.png)

## QAAPI Certification

An operator signs an **access commitment** to all of these terms:

- live query;
- selective disclosure;
- decision-pathway trace;
- unannounced audits;
- continuous node availability;
- treating any non-disclosure as a breach.

The control plane checks eight criteria and issues a signed certificate. Each framework is listed as either *Live-Audit Ready* or *Verified Compliant*; *Verified Compliant* needs a regulator's signed attestation for hosted data.

Certificate status is re-evaluated on every read and signed each time:

- **active**: all criteria still hold;
- **suspended**: the evidence node is unreachable or the evidence is late (reversible);
- **revoked**: a non-disclosure violation was recorded;
- **superseded**: a newer certificate replaced it;
- **expired**: the validity period ended.

A background monitor challenges each evidence node on a schedule to prove it still holds the sealed evidence. Anyone can verify a certificate offline:

```bash
python scripts/verify_certificate.py cert.json --control-plane-key cp.pem   # 0 active · 3 not active · 1 forged
```

![Certification register](docs/img/10-certification-regulator.png)

## Layout

| Path | What |
|---|---|
| `src/qaapi/service.py` | Control plane: registry, ingest, grants, query, trace, audits, access log |
| `src/qaapi/proofs.py` | Commitments, selective-disclosure proofs, signed envelopes |
| `src/qaapi/node.py` | Operator evidence node: holds content and serves disclosure tokens |
| `src/qaapi/regulator.py`, `connector.py` | Regulator client and operator connector; each verifies everything it receives |
| `src/qaapi/certification.py` | Commitments, certificates, status, custody probes, violations |
| `src/qaapi/mapping.py`, `assessment.py`, `config/regulatory_map.toml` | Regulatory map and rule engine |
| `src/qaapi/api.py`, `static/console.html` | FastAPI service and the regulator/operator console |
| `scripts/` | Standalone verifiers for disclosures and certificates |
| [`docs/architecture.md`](docs/architecture.md) | Full design, threat model and limitations |

## Limitations

This is a working, tested design at demo grade, not a production service.

- **What it proves:** that nothing submitted was changed, not that everything was submitted.
- **Signed times:** they are asserted by the signer; there is no external timestamp authority yet.
- **Regulatory catalogue:** it is broad but not exhaustive. Several entries are drafts or phased in, and some need confirming against current texts.
- **Certification:** it is a program of this platform, not a legal accreditation.

See [`docs/architecture.md`](docs/architecture.md#limitations-not-established) for the full list.

## Related projects

This control plane was first built inside [AI Quality Fabric](https://github.com/MaineThreat/AI-Quality-Fabric), where it receives that platform's signed decision receipts. Wire formats (`aiqf-cp-*/1`, AIQF-C14N-1) are shared with it.

## License

MIT
