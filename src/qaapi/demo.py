"""A demonstration estate: three operators in three industries, three regulators, operator-signed grants and 90 days
of evidence - in both custody modes.

  operator / operation                         industry             custody         regulator
  lakeside-bank / lsb-fraud-interdiction       finance              control plane   fin-supervisor
  northwind-logistics / nw-agv-fleet           logistics, ISO 9001  control plane   market-surveillance
  riverside-health / rdh-sepsis-alerts         healthcare           OPERATOR        health-regulator

As in the rest of the platform the synthetic evidence carries planted defects, and tests assert that exactly these
are found and nothing else fails (PLANTED_NOT_MET):

  * bank: two decisions routed to human review have no recorded human decision (PW-3), and one serious incident
    reached the authority after 21 days (PW-4, EU AI Act Art. 73);
  * northwind: one CAPA was closed without verifying its effectiveness (PW-CAPA-EFF, ISO 9001 10.2);
  * riverside (content held by the operator): one alert routed to a clinician has no recorded review (PW-3) and one
    HIPAA breach was notified on day 75 (INC-HIPAA-60D). Both are content-dependent: the control plane, holding
    seals only, cannot see them - the regulator's client finds them from verified disclosures.

Each operator signs the platform's access commitment and receives a certificate (see certification.py): Verified
Compliant for the frameworks with no gap, Live-Audit Ready for the rest (CERTIFIED).

All organisations are fictional.
"""

from __future__ import annotations

import json
import os
import random
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

from qaapi import certification
from qaapi.connector import OperatorConnector
from qaapi.node import EvidenceNode, NodeError
from qaapi.service import ControlPlane, CPError
from qaapi.signing import Signer

BANK, NW, RDH = "lsb-fraud-interdiction", "nw-agv-fleet", "rdh-sepsis-alerts"
PLANTED = {BANK: {"PW-3": 2, "PW-4": 1}, NW: {"PW-CAPA-EFF": 1}, RDH: {"PW-3": 1, "INC-HIPAA-60D": 1}}
PLANTED_NOT_MET = {BANK: {"EUAI-14", "EUAI-73", "NIST-MAN-2.4"}, NW: {"ISO9001-10.2"},
                   RDH: {"NIST-MAN-2.4", "HIPAA-BREACH"}}
# Certification at seed time follows from the planted gaps: a framework is Verified Compliant only where every
# requirement is met. Riverside's content is on its own node, so until a regulator files a compliance attestation
# the control plane can certify it Live-Audit Ready only (CERTIFIED_AFTER_ATTESTATION: after the health regulator's).
CERTIFIED = {BANK: {"compliant": {"sr_11_7", "dora"}, "audit_ready": {"eu_ai_act", "nist_ai_rmf"}},
             NW: {"compliant": {"eu_ai_act", "iso_iec_42001", "iso_3691_4"}, "audit_ready": {"iso_9001"}},
             RDH: {"compliant": set(), "audit_ready": {"hipaa_security", "hipaa_breach", "onc_hti1", "nist_ai_rmf"}}}
CERTIFIED_AFTER_ATTESTATION = {"compliant": {"hipaa_security", "onc_hti1"},
                               "audit_ready": {"hipaa_breach", "nist_ai_rmf"}}
FRAMEWORKS = {BANK: ["eu_ai_act", "sr_11_7", "nist_ai_rmf", "dora"],
              NW: ["eu_ai_act", "iso_iec_42001", "iso_3691_4", "iso_9001"],
              RDH: ["hipaa_security", "hipaa_breach", "onc_hti1", "nist_ai_rmf"]}
NODE_ENDPOINT = "local:riverside-health"


class _Resp:
    def __init__(self, status, body):
        self.status_code, self._b = status, body

    def json(self):
        return self._b


class DirectTransport:
    """In-process transport for the operator connector (no HTTP), covering the routes the connector uses."""

    def __init__(self, cp: ControlPlane):
        self.cp = cp

    def _run(self, fn):
        try:
            return _Resp(200, fn())
        except CPError as e:
            return _Resp(e.status, {"detail": e.detail})

    def get(self, path, headers=None):
        p = self.cp.authenticate(headers["X-API-Key"])
        if path.startswith("/v1/registry/operations/") and p.can("registry.read"):
            return self._run(lambda: self.cp.operation(path.rsplit("/", 1)[1]))
        if path.startswith("/v1/operations/") and path.endswith("/certification"):
            return self._run(lambda: certification.evaluation(self.cp, p, path.split("/")[3]))
        return _Resp(404, {"detail": path})

    def post(self, path, json=None, headers=None):
        p = self.cp.authenticate(headers["X-API-Key"])
        if path == "/v1/operations":
            b = dict(json)
            return self._run(lambda: self.cp.register_operation(p, b.pop("operation_id"), b.pop("name"), **b))
        if path.startswith("/v1/operations/") and path.endswith("/records"):
            return self._run(lambda: self.cp.submit(p, path.split("/")[3], json))
        if path == "/v1/grants":
            return self._run(lambda: self.cp.create_grant(p, json["terms"], json["operator_signature"],
                                                          json["operator_key_id"]))
        if path.startswith("/v1/grants/") and path.endswith("/revoke"):
            return self._run(lambda: self.cp.revoke_grant(p, path.split("/")[3], json["reason"]))
        if path.startswith("/v1/operations/") and path.endswith("/commitments"):
            return self._run(lambda: certification.register_commitment(
                self.cp, p, json["statement"], json["operator_signature"], json["operator_key_id"]))
        if path.startswith("/v1/operations/") and path.endswith("/certificate"):
            return self._run(lambda: certification.issue(self.cp, p, path.split("/")[3]))
        return _Resp(404, {"detail": path})


class DirectNodeTransport:
    """In-process transport to an evidence node (disclosure and custody challenge), for the demo and tests."""

    def __init__(self, node: EvidenceNode):
        self.node = node

    def post(self, path, json=None, headers=None):
        try:
            if path == "/v1/custody":
                return _Resp(200, self.node.custody_proof(json["challenge"]))
            if path == "/v1/disclose":
                return _Resp(200, self.node.fulfil(json["token"], json["regulator_signature"]))
        except NodeError as e:
            return _Resp(e.status, {"detail": e.detail, **({"refusal": e.refusal} if e.refusal else {})})
        return _Resp(404, {"detail": path})


def _iso(t: datetime) -> str:
    return t.isoformat(timespec="seconds")


def _h(rnd) -> str:
    return f"{rnd.getrandbits(256):064x}"


def seed(cp: ControlPlane, *, days: int = 90, decisions: int = 80, seed_value: int = 7,
         node_db: str = ":memory:",
         node_endpoint: str = NODE_ENDPOINT) -> dict:
    """Populate ``cp`` (and Riverside's evidence node). Returns the credentials (plaintext, shown once), the
    participants' signers and the node."""
    rnd = random.Random(seed_value)
    now = datetime.now(UTC).replace(microsecond=0)
    start = now - timedelta(days=days)
    orgs = {
        "lakeside-bank": ("operator", "Lakeside Demo Bank", "EU", "compliance.officer"),
        "northwind-logistics": ("operator", "Northwind Demo Logistics", "EU", "safety.lead"),
        "riverside-health": ("operator", "Riverside Demo Health System", "US", "privacy.officer"),
        "fin-supervisor": ("regulator", "Demo Financial Supervisory Authority", "EU", "examiner.rivera"),
        "market-surveillance": ("regulator", "Demo Market Surveillance Authority", "EU", "inspector.chen"),
        "health-regulator": ("regulator", "Demo Health Oversight Agency", "US", "surveyor.adeyemi"),
    }
    signers, creds = {}, {}
    for org, (kind, name, jur, actor) in orgs.items():
        signers[org] = Signer.generate()
        cp.register_participant(None, org, kind, name, signers[org].public_pem().decode(), jur)
        role = "operator_admin" if kind == "operator" else "regulator"
        creds[org] = {"api_key": cp.issue_credential(None, org, role, actor)[0], "role": role, "actor": actor}
    admin_key, _ = cp.issue_credential(None, "control-plane", "cp_admin", "cp.admin")
    creds["control-plane"] = {"api_key": admin_key, "role": "cp_admin", "actor": "cp.admin"}
    node = EvidenceNode(node_db, "riverside-health", signers["riverside-health"], cp.signer.public)

    def connector(org, with_node=False):
        return OperatorConnector(DirectTransport(cp), creds[org]["api_key"], org, signers[org], cp.signer.public,
                                 node=node if with_node else None)

    def governance(c, op, t0, *, model, cert_id, extra=()):
        """Policy, certificate, independent validation, impact assessment, notice, training, lineage, change."""
        ids = {}
        ids["pol"] = c.submit(op, "policy_version", {"policy_sha256": _h(rnd), "locked_by": "risk.committee",
                                                     "locked_at": _iso(t0), "policy_files": ["policies.toml"]},
                              occurred_at=_iso(t0))["statement"]["record_id"]
        ids["cert"] = c.submit(op, "model_certificate", {
            "certificate_id": cert_id, "model_version": model, "artifact_sha256": _h(rnd), "gate_passed": True,
            "fairness_passed": True, "valid_from": _iso(t0), "valid_until": _iso(t0 + timedelta(days=180))},
            occurred_at=_iso(t0))["statement"]["record_id"]
        c.submit(op, "validation_report", {"validation_id": f"val-{cert_id}", "model_version": model,
                                           "validator": "model.validation.unit", "independent": True,
                                           "completed_at": _iso(t0), "outcome": "approved",
                                           "limitations": "performance not established outside training geography"},
                 refs=[ids["cert"]], occurred_at=_iso(t0))
        c.submit(op, "impact_assessment", {"assessment_id": f"ia-{op}", "kind": "algorithmic_impact", "scope": op,
                                           "completed_at": _iso(t0), "next_due": _iso(t0 + timedelta(days=365)),
                                           "outcome": "residual risk accepted", "approved_by": "risk.committee"},
                 occurred_at=_iso(t0))
        c.submit(op, "transparency_notice", {"notice_id": f"notice-{op}", "audience": "affected persons",
                                             "channel": "web and in-product", "published_at": _iso(t0),
                                             "ai_disclosed": True}, occurred_at=_iso(t0))
        c.submit(op, "training_record", {"role": "operators", "course": "AI literacy and oversight",
                                         "completed_at": _iso(t0)}, occurred_at=_iso(t0))
        c.submit(op, "data_lineage", {"dataset": f"{op}-features", "source_systems": ["core", "lake"],
                                      "reconciled": True, "reconciled_at": _iso(t0), "accuracy_rate": 0.9991},
                 occurred_at=_iso(t0))
        c.submit(op, "change_record", {"change_id": f"chg-{cert_id}", "system": op, "change_type": "model release",
                                       "validated": True, "validation_ref": f"val-{cert_id}",
                                       "approved_by": "change.board", "approved_at": _iso(t0),
                                       "implemented_at": _iso(t0)}, refs=[ids["cert"]], occurred_at=_iso(t0))
        for rtype, fields in extra:
            c.submit(op, rtype, fields, occurred_at=_iso(t0))
        return ids

    # ------------------------------------------------------------ Lakeside Bank: autonomous fraud interdiction
    bank = connector("lakeside-bank")
    bank.register_operation(BANK, "Autonomous card-fraud interdiction", sector="financial services",
                            autonomy_level="autonomous with human review above threshold", jurisdictions=["EU"],
                            industries=["finance", "ai_systems"], frameworks=FRAMEWORKS[BANK],
                            description="Scores card transactions and blocks or releases them; high-risk scores go "
                                        "to an analyst before the customer is affected.")
    ids = governance(bank, BANK, start, model="finance-gbm-2026.09", cert_id="cert-fin-0007", extra=[
        ("resilience_test", {"test_id": "rt-2026-q3", "kind": "backup restore", "performed_at": _iso(start),
                             "result": "pass", "findings_open": 0}),
        ("third_party_register", {"provider_id": "cloud-a", "service": "scoring infrastructure",
                                  "criticality": "critical", "assessed_at": _iso(start), "exit_plan": True})])
    scores = [round(rnd.random(), 4) for _ in range(decisions)]
    missing_review = set(rnd.sample([i for i, s in enumerate(scores) if s >= 0.75], PLANTED[BANK]["PW-3"]))
    for i, score in enumerate(scores):
        t = start + timedelta(days=1 + i * (days - 2) / decisions, minutes=rnd.randint(0, 600))
        review = score >= 0.75
        rec = bank.submit(BANK, "decision_receipt", {
            "receipt_id": f"rcpt-{uuid.UUID(int=rnd.getrandbits(128)).hex[:16]}", "action": "predict",
            "outcome": "released", "subject": f"txn-{rnd.randint(10**8, 10**9)}", "score": score,
            "decision": "pending_human_review" if review else "auto_clear", "human_review_required": review,
            "model_version": "finance-gbm-2026.09", "certificate_id": "cert-fin-0007", "actor": "scoring-service",
            "input_sha256": _h(rnd), "gate_checks": ["certification", "authority", "policy_lock", "admissibility"]},
            refs=[ids["pol"], ids["cert"]], occurred_at=_iso(t))["statement"]["record_id"]
        if review and i not in missing_review:  # planted: two human decisions never recorded
            bank.submit(BANK, "human_oversight", {
                "approval_id": f"apr-{rnd.getrandbits(32):08x}", "reviewer": rnd.choice(["analyst.okafor", "analyst.lind"]),
                "decision": rnd.choice(["approved", "rejected"]),
                "rationale": "Customer contacted; travel pattern confirmed against prior card activity.",
                "decided_at": _iso(t + timedelta(minutes=rnd.randint(4, 90)))},
                refs=[rec], occurred_at=_iso(t + timedelta(minutes=95)))
        if i % 20 == 19:
            bank.submit(BANK, "monitoring_report", {"metric": "psi_max_feature", "value": round(rnd.uniform(0.02, 0.2), 3),
                                                    "threshold": 0.25, "status": "pass", "period": _iso(t)[:7]},
                        occurred_at=_iso(t))
    for k, late in ((1, 21), (2, 6)):  # planted: the first serious incident is reported on day 21
        det = start + timedelta(days=20 * k)
        bank.submit(BANK, "incident_report", {
            "incident_id": f"inc-lsb-{k:03d}", "regime": "eu_ai_act_art73", "severity": "serious",
            "detected_at": _iso(det), "reported_at": _iso(det + timedelta(days=late)),
            "notified_authority": "fin-supervisor",
            "description": "Model released a batch of fraudulent transactions after an upstream feed outage."},
            occurred_at=_iso(det + timedelta(days=late)))
    det = start + timedelta(days=50)
    bank.submit(BANK, "incident_report", {"incident_id": "inc-lsb-dora-1", "regime": "dora_major", "severity": "major",
                                          "detected_at": _iso(det), "reported_at": _iso(det + timedelta(hours=9)),
                                          "notified_authority": "fin-supervisor",
                                          "description": "Card authorisation degraded for 3 h."},
                occurred_at=_iso(det + timedelta(hours=9)))
    bank.submit(BANK, "operational_log", {"event": "feed_outage", "component": "card-auth-feed",
                                          "detail": "upstream authorisation feed unavailable 41 min"},
                occurred_at=_iso(start + timedelta(days=20)))

    # ------------------------------------------------------------ Northwind: autonomous warehouse vehicles + ISO 9001
    nw = connector("northwind-logistics")
    nw.register_operation(NW, "Autonomous guided vehicle fleet - dispatch and collision avoidance",
                          sector="logistics", autonomy_level="fully autonomous; remote human stop", jurisdictions=["EU"],
                          industries=["logistics_robotics", "manufacturing"], frameworks=FRAMEWORKS[NW],
                          description="Route planning and right-of-way decisions for 140 warehouse AGVs.")
    ids2 = governance(nw, NW, start, model="agv-planner-5.2", cert_id="cert-agv-0031", extra=[
        ("calibration_record", {"instrument_id": "lidar-bench-02", "calibrated_at": _iso(start),
                                "due_at": _iso(start + timedelta(days=180)), "result": "pass",
                                "traceable_standard": "PTB reference target"}),
        ("supplier_evaluation", {"supplier_id": "sensor-vendor-7", "evaluated_at": _iso(start), "rating": "A",
                                 "status": "approved", "scope": "lidar units"})])
    n2 = decisions // 2
    for i in range(n2):
        t2 = start + timedelta(days=1 + i * (days - 2) / n2)
        stop = rnd.random() < 0.15
        rec = nw.submit(NW, "decision_receipt", {
            "receipt_id": f"agv-{i:05d}", "action": "right_of_way", "outcome": "released",
            "subject": f"agv-{rnd.randint(1, 140):03d}", "decision": "halt_and_escalate" if stop else "proceed",
            "human_review_required": stop, "model_version": "agv-planner-5.2", "certificate_id": "cert-agv-0031",
            "actor": "fleet-controller"}, refs=[ids2["pol"], ids2["cert"]], occurred_at=_iso(t2))["statement"]["record_id"]
        if stop:
            nw.submit(NW, "human_oversight", {"approval_id": f"stop-{i:05d}", "reviewer": "floor.supervisor",
                                              "decision": "approved", "decided_at": _iso(t2 + timedelta(minutes=3))},
                      refs=[rec], occurred_at=_iso(t2 + timedelta(minutes=3)))
        if i % 10 == 9:
            nw.submit(NW, "monitoring_report", {"metric": "near_miss_rate_per_1000h", "value": 0.4, "threshold": 1.0,
                                                "status": "pass", "period": _iso(t2)[:7]}, occurred_at=_iso(t2))
            nw.submit(NW, "operational_log", {"event": "fleet_health", "component": "planner", "detail": "nominal"},
                      occurred_at=_iso(t2))
    inc = nw.submit(NW, "incident_report", {"incident_id": "inc-nw-001", "regime": "eu_ai_act_art73", "severity": "minor",
                                            "detected_at": _iso(start + timedelta(days=30)),
                                            "reported_at": _iso(start + timedelta(days=31)),
                                            "description": "AGV stopped on obstacle misclassification; no contact."},
                    occurred_at=_iso(start + timedelta(days=31)))["statement"]["record_id"]
    nw.submit(NW, "capa_record", {"capa_id": "capa-nw-014", "source": "inc-nw-001", "root_cause": "glare on lidar",
                                  "action": "filter update + recalibration", "status": "closed",
                                  "opened_at": _iso(start + timedelta(days=31)),
                                  "closed_at": _iso(start + timedelta(days=45)),
                                  "effectiveness_verified": True}, refs=[inc], occurred_at=_iso(start + timedelta(days=45)))
    nw.submit(NW, "capa_record", {"capa_id": "capa-nw-015", "source": "audit", "root_cause": "label wear",
                                  "action": "relabel racking", "status": "closed",  # planted: closed, not verified
                                  "opened_at": _iso(start + timedelta(days=50)),
                                  "closed_at": _iso(start + timedelta(days=52)),
                                  "effectiveness_verified": False}, occurred_at=_iso(start + timedelta(days=52)))

    # ------------------------------------------------------------ Riverside Health: sepsis alerts, OPERATOR-HOSTED
    rdh = connector("riverside-health", with_node=True)
    rdh.register_operation(RDH, "Sepsis early-warning alerts (clinical decision support)", sector="healthcare",
                           autonomy_level="alerts clinicians; high-risk alerts need clinician review",
                           jurisdictions=["US"], industries=["healthcare"], frameworks=FRAMEWORKS[RDH],
                           custody="operator", evidence_endpoint=node_endpoint,
                           description="Scores inpatient vitals and labs hourly. Patient data never leaves Riverside: "
                                       "the control plane holds seals only.")
    ids3 = governance(rdh, RDH, start, model="sepsis-ews-3.1", cert_id="cert-rdh-0004", extra=[
        ("access_review", {"review_id": "ar-2026-q3", "system": "ehr-cds", "completed_at": _iso(start),
                           "reviewer": "it.security", "exceptions": 3, "exceptions_resolved": True})])
    alerts = 60
    high = [i for i in range(alerts) if i % 4 == 0]
    no_review = {high[3]}  # planted
    for i in range(alerts):
        t3 = start + timedelta(days=1 + i * (days - 2) / alerts)
        review = i in high
        rec = rdh.submit(RDH, "decision_receipt", {
            "receipt_id": f"ews-{i:05d}", "action": "sepsis_alert", "outcome": "released",
            "subject": f"mrn-{rnd.randint(10**6, 10**7)}", "score": round(0.85 if review else rnd.uniform(0.1, 0.6), 3),
            "decision": "page_rapid_response" if review else "monitor", "human_review_required": review,
            "model_version": "sepsis-ews-3.1", "certificate_id": "cert-rdh-0004", "actor": "cds-engine"},
            refs=[ids3["pol"], ids3["cert"]], occurred_at=_iso(t3))["statement"]["record_id"]
        if review and i not in no_review:
            rdh.submit(RDH, "human_oversight", {"approval_id": f"ack-{i:05d}", "reviewer": "rn.charge",
                                                "decision": "acknowledged", "rationale": "Bedside assessment done.",
                                                "decided_at": _iso(t3 + timedelta(minutes=12))},
                       refs=[rec], occurred_at=_iso(t3 + timedelta(minutes=12)))
        if i % 15 == 14:
            rdh.submit(RDH, "monitoring_report", {"metric": "alert_ppv", "value": 0.31, "threshold": 0.2,
                                                  "status": "pass", "period": _iso(t3)[:7]}, occurred_at=_iso(t3))
            rdh.submit(RDH, "security_event", {"event_id": f"sev-{i}", "category": "anomalous access",
                                               "detected_at": _iso(t3), "reviewed_at": _iso(t3 + timedelta(hours=2)),
                                               "reviewer": "soc.analyst", "escalated": False}, occurred_at=_iso(t3))
            rdh.submit(RDH, "operational_log", {"event": "model_heartbeat", "component": "cds-engine", "detail": "ok"},
                       occurred_at=_iso(t3))
    for k, late in ((1, 75), (2, 20)):  # planted: the first breach notified on day 75
        det = start + timedelta(days=5 + 2 * k)
        rdh.submit(RDH, "incident_report", {"incident_id": f"brx-{k}", "regime": "hipaa_breach", "severity": "breach",
                                            "detected_at": _iso(det - timedelta(days=late - 1)),
                                            "reported_at": _iso(det), "notified_authority": "HHS OCR",
                                            "description": "Alert export sent to the wrong ward printer."},
                   occurred_at=_iso(det))

    # ------------------------------------------------------------ grants (operator-signed)
    window = {"data_from": _iso(start - timedelta(days=90)), "data_to": _iso(now + timedelta(days=365)),
              "valid_from": _iso(now - timedelta(minutes=5)), "valid_until": _iso(now + timedelta(days=365))}
    every = ["policy_version", "model_certificate", "validation_report", "impact_assessment", "transparency_notice",
             "training_record", "data_lineage", "change_record", "monitoring_report", "incident_report",
             "operational_log"]
    g1 = bank.grant(grant_id="grant-lsb-fsa-2026", regulator_org="fin-supervisor", operation_id=BANK,
                    purpose="Ongoing supervision of automated fraud interdiction (model risk, human oversight)",
                    legal_basis="Supervisory information request; EU AI Act Art. 21 / Art. 74 cooperation",
                    scope={**{t: ["*"] for t in every},
                           "decision_receipt": ["receipt_id", "action", "outcome", "score", "decision",
                                                "human_review_required", "model_version", "certificate_id",
                                                "gate_checks"],
                           "human_oversight": ["approval_id", "decision", "decided_at"],
                           "resilience_test": ["*"], "third_party_register": ["*"]},
                    random_audit=True, **window)
    g2 = nw.grant(grant_id="grant-nw-msa-2026", regulator_org="market-surveillance", operation_id=NW,
                  purpose="Market surveillance of a high-risk autonomous system",
                  legal_basis="EU AI Act Art. 74 market surveillance access to logs",
                  scope={**{t: ["*"] for t in every},
                         "decision_receipt": ["receipt_id", "action", "outcome", "decision", "human_review_required",
                                              "model_version", "certificate_id"],
                         "human_oversight": ["approval_id", "decision", "decided_at"],
                         "capa_record": ["*"], "calibration_record": ["*"], "supplier_evaluation": ["*"]},
                  random_audit=True, **window)
    g3 = rdh.grant(grant_id="grant-rdh-hoa-2026", regulator_org="health-regulator", operation_id=RDH,
                   purpose="Compliance survey of clinical decision support (HIPAA, HTI-1)",
                   legal_basis="45 CFR 160.310 cooperation with compliance reviews",
                   scope={**{t: ["*"] for t in every},
                          "decision_receipt": ["receipt_id", "action", "outcome", "decision",
                                               "human_review_required", "model_version", "certificate_id"],
                          "human_oversight": ["approval_id", "decision", "decided_at"],
                          "security_event": ["event_id", "category", "detected_at", "reviewed_at", "escalated"],
                          "access_review": ["*"]},
                   random_audit=True, **window)
    # ------------------------------------------------------------ certification: commitment, then certificate
    # Riverside's node must answer the control plane's custody challenge; at seed time it is reached in-process.
    previous_transport = cp.node_transport
    cp.node_transport = lambda endpoint: DirectNodeTransport(node)
    try:
        certification.probe(cp, RDH)
        certificates = {}
        for c, op in ((bank, BANK), (nw, NW), (rdh, RDH)):
            c.commit_to_access(op, evidence_latency_hours=24)
            certificates[op] = c.request_certificate(op)["certificate"]["statement"]["certificate_id"]
    finally:
        cp.node_transport = previous_transport
    out = {"credentials": creds, "grants": [g1["grant_id"], g2["grant_id"], g3["grant_id"]],
           "operations": [BANK, NW, RDH], "planted": PLANTED, "node_endpoint": node_endpoint,
           "certificates": certificates}
    out["signers"], out["node"] = signers, node
    return out


def write_credentials(result: dict, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({k: v for k, v in result.items() if k not in ("signers", "node")}, indent=2))
    os.chmod(path, 0o600)
    keys = path.parent / "participant_keys"
    keys.mkdir(exist_ok=True)
    for org, s in result["signers"].items():
        s.save(keys / f"{org}_ed25519.pem")
    return path
