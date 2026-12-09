"""Operator-hosted custody (the control plane holds seals only), the disclosure-token protocol, and the
multi-industry regulatory map."""

import json
import sqlite3
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from qaapi import assessment, mapping, proofs
from qaapi.api import create_controlplane_app
from qaapi.connector import ConnectorError, OperatorConnector
from qaapi.demo import FRAMEWORKS, PLANTED, PLANTED_NOT_MET, RDH, DirectTransport, seed
from qaapi.node import EvidenceNode, NodeError, create_node_app
from qaapi.regulator import RegulatorClient
from qaapi.service import CPError
from qaapi.signing import Signer

ROOT = Path(__file__).resolve().parents[1]
G = "grant-rdh-hoa-2026"
REG, OP = "health-regulator", "riverside-health"


@pytest.fixture
def hosted(tmp_path):
    signer = Signer.generate()
    app = create_controlplane_app(str(tmp_path / "cp.db"), signer)
    res = seed(app.state.cp, node_db=str(tmp_path / "node.db"))
    node: EvidenceNode = res["node"]
    with TestClient(app) as cp_http, TestClient(create_node_app(node)) as node_http:
        def client(org=REG, signer_=None):
            return RegulatorClient(cp_http, res["credentials"][org]["api_key"], signer_ or res["signers"][org],
                                   signer.public, node_transport=lambda endpoint: node_http)
        yield {"cp": app.state.cp, "http": cp_http, "node": node, "node_http": node_http, "res": res, "tmp": tmp_path,
               "client": client, "cp_signer": signer,
               "who": {o: app.state.cp.authenticate(c["api_key"]) for o, c in res["credentials"].items()}}


# ---------------------------------------------------------------- custody: the control plane holds seals only
def test_control_plane_holds_no_content_of_a_hosted_operation(hosted):
    cp = hosted["cp"]
    n = cp.operation(RDH)["records"]
    assert n > 50 and cp.verify_operation(RDH) == {"valid": True, "records": n, "head": cp.head(RDH)[1],
                                                     "content_checked": False}
    assert cp._one("SELECT count(*) c FROM vault v JOIN records r USING (record_id) WHERE operation_id=?", RDH)["c"] == 0
    for f in Path(hosted["tmp"]).glob("cp.db*"):  # no patient identifier or clinical note anywhere in its storage
        raw = f.read_bytes()
        assert b"mrn-" not in raw and b"Bedside assessment" not in raw and b"rn.charge" not in raw
    assert b"mrn-" in (hosted["tmp"] / "node.db").read_bytes()  # ... it is on the operator's node
    # an operator cannot push content for a hosted operation, and hosted custody needs an endpoint
    c = OperatorConnector(DirectTransport(cp), hosted["res"]["credentials"][OP]["api_key"], OP,
                          hosted["res"]["signers"][OP], cp.signer.public)
    with pytest.raises(ConnectorError, match="attach the EvidenceNode"):
        c.use_operation(RDH)
    with pytest.raises(CPError, match="evidence_endpoint"):
        cp.register_operation(hosted["who"][OP], "x-op", "x", custody="operator")


def test_hosted_query_is_served_by_the_operator_node_and_verified_against_seals(hosted):
    reg = hosted["client"]()
    q = reg.query(G, record_types=["decision_receipt"], where={"human_review_required": True})
    assert q["verified"] and q["custody"] == "operator" and q["count"] == 15
    for r in q["records"]:
        assert set(r["disclosed"]) <= {"receipt_id", "action", "outcome", "decision", "human_review_required",
                                       "model_version", "certificate_id"}
        assert r["disclosed"]["human_review_required"]["value"] is True and "subject" not in r["disclosed"]
    ful = q["fulfilment"]["statement"]
    assert ful["operator_org"] == OP and len(ful["disclosed"]) == 60  # every candidate is accounted for ...
    non_matches = [d for d in ful["disclosed"] if d["fields"] == ["human_review_required"]]
    assert len(non_matches) == 45  # ... but non-matches reveal only the filter field that proves the non-match
    # both logs: the control plane's (authorisation) and the operator's own node (fulfilment)
    log = hosted["cp"].access_log(hosted["who"][OP])
    assert any(e["action"] == "disclosure.authorised" and e["detail"]["token_id"] == ful["token_id"] for e in log)
    assert hosted["node"].disclosure_log()[0]["outcome"] == "released"


def test_node_cannot_substitute_content(hosted):
    db = sqlite3.connect(hosted["tmp"] / "node.db")
    rid, fields = db.execute("SELECT record_id, fields FROM node_records WHERE record_type='decision_receipt' "
                             "AND fields LIKE '%page_rapid_response%' LIMIT 1").fetchone()
    db.execute("UPDATE node_records SET fields=? WHERE record_id=?",
               (fields.replace("page_rapid_response", "monitor"), rid))
    db.commit()
    q = hosted["client"]().query(G, record_types=["decision_receipt"])
    assert not q["verified"] and any(rid in p and "commitment" in p for p in q["problems"])
    assert rid not in {r["envelope"]["record_id"] for r in q["records"]}


def test_tokens_are_bound_single_use_and_bounded_by_the_signed_grant(hosted):
    http, h = hosted["http"], {"X-API-Key": hosted["res"]["credentials"][REG]["api_key"]}
    node_http = hosted["node_http"]
    q = http.post("/v1/disclosure/query", headers=h, json={"grant_id": G, "record_types": ["decision_receipt"],
                                                           "limit": 3}).json()
    tok = q["token"]
    own = hosted["res"]["signers"][REG].sign(bytes.fromhex(tok["statement_hash"]))
    thief = Signer.generate().sign(bytes.fromhex(tok["statement_hash"]))
    assert node_http.post("/v1/disclose", json={"token": tok, "regulator_signature": thief}).status_code == 401
    forged = json.loads(json.dumps(tok))
    forged["statement"]["scope"]["decision_receipt"] = ["*"]
    assert node_http.post("/v1/disclose", json={"token": forged, "regulator_signature": own}).status_code == 401
    assert node_http.post("/v1/disclose", json={"token": tok, "regulator_signature": own}).status_code == 200
    assert node_http.post("/v1/disclose", json={"token": tok, "regulator_signature": own}).status_code == 409
    # defence in depth: even a token the control plane signs is refused beyond the scope the operator signed
    over = dict(tok["statement"], token_id="tok-over", scope={"decision_receipt": ["subject"]})
    over_tok = proofs.signed(over, hosted["cp_signer"])
    with pytest.raises(NodeError, match="exceeds the grant"):
        hosted["node"].fulfil(over_tok, hosted["res"]["signers"][REG].sign(bytes.fromhex(over_tok["statement_hash"])))
    # the operator can cut access on its own node, whatever the control plane says
    hosted["node"].revoke_grant(G)
    with pytest.raises(ConnectorError, match="revoked by the operator"):
        hosted["client"]().query(G, record_types=["decision_receipt"], limit=2)


# ---------------------------------------------------------------- compliance across custody modes
def test_content_dependent_gaps_are_found_by_the_regulator_client_not_the_control_plane(hosted):
    cp_view = hosted["cp"].compliance(hosted["who"][REG], grant_id=G)
    pending = {r["id"] for r in cp_view["requirements"] if r["status"] == "pending_disclosure"}
    assert PLANTED_NOT_MET[RDH] <= pending and "not_met" not in cp_view["summary"]
    full = hosted["client"]().compliance(G)
    assert full["view"] == "regulator_client" and not full["disclosure_problems"]
    assert {r["id"] for r in full["requirements"] if r["status"] != "met"} == PLANTED_NOT_MET[RDH]
    st = {r["id"]: r for r in full["requirements"]}
    assert len(st["HIPAA-BREACH"]["rules"]["INC-HIPAA-60D"]["failed"]) == PLANTED[RDH]["INC-HIPAA-60D"]
    own = hosted["node"].self_assessment(RDH, FRAMEWORKS[RDH])  # the operator's own QA view, same engine
    assert {r["id"] for r in own["requirements"] if r["status"] != "met"} == PLANTED_NOT_MET[RDH]


def test_hosted_random_audit_is_completed_by_the_regulator_and_closed_by_the_control_plane(hosted):
    reg = hosted["client"]()
    out = reg.audit(G, nonce="hosted-audit-nonce-1", sample_size=60)
    st = out["statement"]
    assert st["custody"] == "operator" and st["results"]["outcome"] == "awaiting_disclosure"
    assert [f["rule"] for f in out["client_findings"]] == ["PW-3"] * PLANTED[RDH]["PW-3"]
    closure = out["filing"]["closure"]
    assert proofs.verify_signed(closure, hosted["cp_signer"].public)
    assert closure["statement"]["outcome"] == "findings" and closure["statement"]["withheld_by_operator"] == []
    assert hosted["cp"].verify_audit(out, hosted["cp_signer"].public) == (True, [])  # the sample is still re-derivable
    stored = hosted["cp"].get_audit(hosted["who"][OP], st["audit_id"])  # the operator sees the closure too
    assert stored["filing"]["closure"]["statement_hash"] == closure["statement_hash"]
    with pytest.raises(CPError, match="already filed"):
        hosted["cp"].file_audit(hosted["who"][REG], st["audit_id"], out["filing"]["findings"],
                                out["filing"]["fulfilment"])


def test_operator_withholding_a_sampled_record_is_itself_a_finding(hosted):
    plan = hosted["cp"].audit(hosted["who"][REG], G, nonce="hosted-audit-nonce-2", sample_size=5)
    gone = plan["statement"]["sample"][0]
    hosted["node"].db.execute("DELETE FROM node_records WHERE record_id=?", (gone,))
    reg = hosted["client"]()
    got = reg.redeem(plan["statement"]["token"], [s["seal"] for s in plan["samples"]])
    assert got["missing"] == [gone]
    findings = proofs.signed({"format": "aiqf-regulator-audit-findings/1", "audit_id": plan["statement"]["audit_id"],
                              "report_hash": plan["statement_hash"], "findings": []}, hosted["res"]["signers"][REG])
    filing = hosted["cp"].file_audit(hosted["who"][REG], plan["statement"]["audit_id"], findings, got["fulfilment"])
    assert filing["closure"]["statement"]["withheld_by_operator"] == [gone]
    assert filing["closure"]["statement"]["outcome"] == "findings"
    # a regulator cannot file someone else's (or an unsigned) finding
    with pytest.raises(CPError):
        hosted["cp"].file_audit(hosted["who"]["fin-supervisor"], plan["statement"]["audit_id"], findings,
                                got["fulfilment"])


def test_hosted_trace_discloses_the_pathway_from_the_node(hosted):
    reg = hosted["client"]()
    rec = reg.query(G, record_types=["decision_receipt"], where={"human_review_required": True}, limit=500)["records"][0]
    t = reg.trace(G, rec["envelope"]["record_id"])
    kinds = {n["record_type"]: n for n in t["nodes"]}
    assert {"decision_receipt", "model_certificate", "policy_version", "human_oversight"} <= set(kinds)
    assert all("proof" in n for n in t["nodes"] if n["disclosed"]) and not t["problems"]
    pw3 = next(r for r in kinds["decision_receipt"]["rules"] if r["rule"] == "PW-3")
    assert pw3["result"] == "pass"


def test_standalone_verifier_accepts_hosted_disclosures(hosted):
    q = hosted["client"]().query(G, record_types=["human_oversight"], limit=5)
    tmp = hosted["tmp"]
    (tmp / "q.json").write_text(json.dumps({k: q[k] for k in ("records", "checkpoint")}))
    (tmp / "p.json").write_text(json.dumps(hosted["http"].get("/v1/registry/participants", headers={
        "X-API-Key": hosted["res"]["credentials"][REG]["api_key"]}).json()))
    (tmp / "cp.pem").write_text(hosted["cp_signer"].public_pem().decode())
    r = subprocess.run([sys.executable, "-I", str(ROOT / "scripts" / "verify_disclosure.py"), str(tmp / "q.json"),
                        "--participants", str(tmp / "p.json"), "--control-plane-key", str(tmp / "cp.pem")],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


# ---------------------------------------------------------------- grant coverage and the regulatory map
def test_grant_coverage_tells_both_parties_what_a_grant_lets_the_regulator_assess(hosted):
    cov = hosted["cp"].grant_coverage(hosted["who"][OP], G)
    assert cov["summary"] == {"covered": len(cov["requirements"])}
    narrow = OperatorConnector.preview_coverage({"decision_receipt": ["decision"]}, ["eu_ai_act"])
    st = {r["id"]: r for r in narrow["requirements"]}
    assert st["EUAI-14"]["status"] == "not_covered" and "human_oversight" in st["EUAI-14"]["missing_record_types"]
    partial = OperatorConnector.preview_coverage({"decision_receipt": ["decision"], "human_oversight": ["*"]},
                                                 ["eu_ai_act"])
    st = {r["id"]: r for r in partial["requirements"]}
    assert st["EUAI-14"]["status"] == "partial"
    assert st["EUAI-14"]["missing_fields"] == {"decision_receipt": ["human_review_required"]}
    with pytest.raises(CPError):
        hosted["cp"].grant_coverage(hosted["who"]["lakeside-bank"], G)


def test_regulatory_map_covers_the_regulated_industries():
    m = mapping.load()
    assert len(m.frameworks) >= 45 and len(m.requirements) >= 100
    expected = {"healthcare", "medical_devices", "finance", "manufacturing", "pharma_life_sciences",
                "automotive_mobility", "logistics_robotics", "energy_utilities", "employment", "ai_systems"}
    assert expected <= set(m.industries)
    for k in expected:  # every framework of every profile is backed by at least one requirement
        assert all(any(r.framework == f for r in m.requirements) for f in m.industries[k]["frameworks"]), k
    assert m.frameworks_for(["healthcare"])[:2] == ["hipaa_security", "hipaa_breach"]


@pytest.mark.parametrize("rule,fields,expected", [
    ("INC-NERC-1H", {"regime": "nerc_cip_008", "detected_at": "2026-01-01T00:00:00+00:00",
                     "reported_at": "2026-01-01T01:30:00+00:00"}, "fail"),
    ("INC-GDPR-72H", {"regime": "gdpr_art33", "detected_at": "2026-01-01T00:00:00+00:00",
                      "reported_at": "2026-01-03T23:00:00+00:00"}, "pass"),
    ("INC-MDR-THREAT", {"regime": "eu_mdr_art87", "severity": "public_health_threat",
                        "detected_at": "2026-01-01T00:00:00+00:00", "reported_at": "2026-01-04T00:00:00+00:00"}, "fail"),
    ("PW-ADV-30D", {"decided_at": "2026-01-01T00:00:00+00:00", "sent_at": "2026-01-20T00:00:00+00:00"}, "pass"),
    ("PW-CAL", {"result": "fail"}, "fail"),
    ("PW-BATCH-REVIEW", {"released": True, "reviewed_by": "qa.person"}, "fail"),
    ("PW-BATCH-REVIEW", {"released": False}, None),
])
def test_rule_kinds_across_regimes(rule, fields, expected):
    m = mapping.load()
    rtype = m.rules[rule].record_type
    got = {r["rule"]: r["result"] for r in assessment.rule_results(m, rtype, fields, [], [])}
    assert got.get(rule) == expected


def test_freshness_limits_flag_stale_evidence():
    m = mapping.load()
    old = (datetime.now(UTC) - timedelta(days=400)).isoformat()
    recs = [{"record_id": "b1", "record_type": "bias_audit", "occurred_at": old,
             "fields": {"published": True, "independent_auditor": "x"}}]
    st = {r["id"]: r for r in assessment.assess(m, recs, ["nyc_ll144"])["requirements"]}
    assert st["LL144-AUDIT"]["status"] == "not_met" and "days old" in st["LL144-AUDIT"]["problems"][0]
