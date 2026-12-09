"""Platform certification: operators who commit to live, selectively disclosed, unannounced regulatory access receive
a signed certificate - Live-Audit Ready or Verified Compliant per framework - whose status is re-evaluated
continuously, and which anyone can verify against the control plane's public key."""

import json
import sqlite3
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from qaapi import certification, proofs
from qaapi.api import create_controlplane_app
from qaapi.connector import ConnectorError, OperatorConnector
from qaapi.demo import (
    BANK,
    CERTIFIED,
    CERTIFIED_AFTER_ATTESTATION,
    NW,
    RDH,
    DirectNodeTransport,
    DirectTransport,
    seed,
)
from qaapi.node import create_node_app
from qaapi.regulator import RegulatorClient
from qaapi.service import CPError
from qaapi.signing import Signer

ROOT = Path(__file__).resolve().parents[1]
OPS = {BANK: "lakeside-bank", NW: "northwind-logistics", RDH: "riverside-health"}
REGS = {BANK: ("fin-supervisor", "grant-lsb-fsa-2026"), NW: ("market-surveillance", "grant-nw-msa-2026"),
        RDH: ("health-regulator", "grant-rdh-hoa-2026")}


@pytest.fixture
def plat(tmp_path):
    signer = Signer.generate()
    app = create_controlplane_app(str(tmp_path / "cp.db"), signer)
    cp = app.state.cp
    res = seed(cp, node_db=str(tmp_path / "node.db"))
    with TestClient(app) as http, TestClient(create_node_app(res["node"])) as node_http:
        def regulator(op):
            org = REGS[op][0]
            return RegulatorClient(http, res["credentials"][org]["api_key"], res["signers"][org], signer.public,
                                   node_transport=lambda endpoint: node_http)

        def operator(op):
            org = OPS[op]
            c = OperatorConnector(DirectTransport(cp), res["credentials"][org]["api_key"], org, res["signers"][org],
                                  signer.public, node=res["node"] if op == RDH else None)
            c.use_operation(op)
            return c

        yield {"cp": cp, "http": http, "res": res, "tmp": tmp_path, "signer": signer, "regulator": regulator,
               "operator": operator, "who": {o: cp.authenticate(c["api_key"]) for o, c in res["credentials"].items()}}


def levels(cert_statement: dict) -> dict:
    out = {"compliant": set(), "audit_ready": set()}
    for f in cert_statement["frameworks"]:
        out[f["level"]].add(f["framework"])
    return out


def status_of(plat, op) -> dict:
    return certification.status(plat["cp"], plat["res"]["certificates"][op])["statement"]


# ---------------------------------------------------------------- issuing
def test_certificates_certify_exactly_what_the_evidence_supports(plat):
    for op, cid in plat["res"]["certificates"].items():
        reg = plat["regulator"](op)
        v = reg.verify_certificate(cid)  # public endpoint, no credential, checked against the CP key
        assert v["valid"] and v["status"] == "active", v
        assert levels(v["certificate"]) == CERTIFIED[op], op
        c = v["certificate"]
        assert c["program"] == certification.PROGRAM and c["operator_org"] == OPS[op]
        assert all(f["auditable_by"] == [{"regulator_org": REGS[op][0], "grant_id": REGS[op][1]}]
                   for f in c["frameworks"])
        assert all(x["passed"] for x in c["criteria"]) and c["commitment"]["evidence_latency_hours"] == 24
    # the planted gaps are exactly why those frameworks are Live-Audit Ready rather than Verified Compliant
    bank = plat["cp"]
    ev = certification.evaluate(bank, BANK)
    reasons = {f["framework"]: " ".join(f["reasons"]) for f in ev["frameworks"]}
    assert "EUAI-14" in reasons["eu_ai_act"] and "EUAI-73" in reasons["eu_ai_act"]
    assert "NIST-MAN-2.4" in reasons["nist_ai_rmf"] and reasons["sr_11_7"] == ""


def test_regulators_see_the_register_and_the_public_needs_no_credential(plat):
    reg = plat["regulator"](BANK)
    register = reg.certificates()
    assert {c["operation_id"] for c in register} == {BANK, NW, RDH} and {c["status"] for c in register} == {"active"}
    h = plat["http"]
    cid = plat["res"]["certificates"][NW]
    assert h.get(f"/v1/public/certificates/{cid}").status_code == 200
    svg = h.get(f"/v1/public/certificates/{cid}/badge.svg")
    assert svg.headers["content-type"].startswith("image/svg+xml") and "3 verified compliant" in svg.text
    keys = h.get("/v1/public/keys").json()
    assert keys[0]["key_id"] == plat["signer"].key_id
    assert h.get("/v1/certificates").status_code == 401  # the register itself needs a credential


def test_no_certificate_without_a_signed_access_commitment(plat):
    cp, who = plat["cp"], plat["who"]
    c = plat["operator"](BANK)
    c.register_operation("lsb-new-model", "New model, not yet committed", industries=["finance"])
    with pytest.raises(CPError) as e:
        certification.issue(cp, who["lakeside-bank"], "lsb-new-model")
    assert e.value.status == 422 and "access_commitment" in e.value.detail
    good = {"format": certification.COMMITMENT_FORMAT, "commitment_id": "com-x", "operator_org": "lakeside-bank",
            "operation_id": BANK, "live_query": True, "selective_disclosure": True, "decision_pathway_trace": True,
            "unannounced_audits": False, "continuous_node_availability": True, "nondisclosure_is_breach": True,
            "evidence_latency_hours": 24, "made_at": "2026-01-01T00:00:00+00:00"}
    s = plat["res"]["signers"]["lakeside-bank"].current()
    sign = lambda st: s.sign(bytes.fromhex(proofs.sha256(proofs.canonical(st))))  # noqa: E731
    with pytest.raises(CPError, match="unannounced_audits"):  # every element of the commitment is required
        certification.register_commitment(cp, who["lakeside-bank"], good, sign(good), s.key_id)
    good["unannounced_audits"] = True
    forged = dict(good, evidence_latency_hours=1)
    with pytest.raises(CPError, match="signature"):
        certification.register_commitment(cp, who["lakeside-bank"], forged, sign(good), s.key_id)
    with pytest.raises(CPError) as e:  # nobody commits on another operator's behalf
        certification.register_commitment(cp, who["northwind-logistics"], dict(good, operator_org="northwind-logistics"),
                                          sign(good), s.key_id)
    assert e.value.status in (403, 404)
    with pytest.raises(CPError) as e:  # regulators cannot issue certificates
        certification.issue(cp, who["fin-supervisor"], BANK)
    assert e.value.status == 403


# ---------------------------------------------------------------- continuous status
def test_revoking_the_regulators_grant_suspends_and_a_new_grant_reinstates(plat):
    bank = plat["operator"](BANK)
    bank.revoke_grant("grant-lsb-fsa-2026", "Re-papering the supervisory agreement")
    s = status_of(plat, BANK)
    assert s["status"] == "suspended" and any(r.startswith("regulator_access") for r in s["reasons"])
    assert "SUSPENDED" in plat["http"].get(f"/v1/public/certificates/{plat['res']['certificates'][BANK]}/badge.svg").text
    g = plat["cp"].grant("grant-lsb-fsa-2026")["terms"]
    bank.grant(grant_id="grant-lsb-fsa-2026b", regulator_org="fin-supervisor", operation_id=BANK,
               purpose=g["purpose"], legal_basis=g["legal_basis"], scope=g["scope"], data_from=g["data_from"],
               data_to=g["data_to"], valid_from=g["valid_from"], valid_until=g["valid_until"])
    s = status_of(plat, BANK)
    assert s["status"] == "active" and [h["status"] for h in s["history"]] == ["active", "suspended", "active"]


def test_late_evidence_after_committing_suspends(plat):
    nw = plat["operator"](NW)
    nw.submit(NW, "operational_log", {"event": "agv_fault", "component": "agv-07", "detail": "lidar dropout"},
              occurred_at=(datetime.now(UTC) - timedelta(days=3)).isoformat(timespec="seconds"))
    s = status_of(plat, NW)
    assert s["status"] == "suspended" and any("evidence_latency" in r and "1 late" in r for r in s["reasons"])


def test_stale_evidence_and_expiry(plat):
    cp, cid = plat["cp"], plat["res"]["certificates"][BANK]
    later = datetime.now(UTC) + timedelta(days=30)
    s = certification.status(cp, cid, now=later)["statement"]
    assert s["status"] == "suspended" and any(r.startswith("live_evidence") for r in s["reasons"])
    s = certification.status(cp, cid, now=datetime.now(UTC) + timedelta(days=certification.VALIDITY_DAYS + 1))
    assert s["statement"]["status"] == "expired"


def test_operator_withholding_from_an_audit_is_a_violation_that_revokes(plat):
    cp, who = plat["cp"], plat["who"]
    reg = plat["regulator"](RDH)
    plan = cp.audit(who["health-regulator"], "grant-rdh-hoa-2026", nonce="withhold-cert-1", sample_size=4)
    gone = plan["statement"]["sample"][0]
    plat["res"]["node"].db.execute("DELETE FROM node_records WHERE record_id=?", (gone,))
    got = reg.redeem(plan["statement"]["token"], [x["seal"] for x in plan["samples"]])
    findings = proofs.signed({"format": "aiqf-regulator-audit-findings/1", "audit_id": plan["statement"]["audit_id"],
                              "report_hash": plan["statement_hash"], "findings": []},
                             plat["res"]["signers"]["health-regulator"])
    cp.file_audit(who["health-regulator"], plan["statement"]["audit_id"], findings, got["fulfilment"])
    s = status_of(plat, RDH)
    assert s["status"] == "revoked" and "violation of the certification agreement" in s["reasons"][0]
    assert gone in s["reasons"][0]
    v = certification.violations(cp, who["health-regulator"], RDH)
    assert len(v) == 1 and v[0]["kind"] == "nondisclosure" and v[0]["resolved_at"] is None


# ---------------------------------------------------------------- operator custody: verified by the regulator
def test_hosted_operation_becomes_verified_compliant_only_on_a_regulators_attestation(plat):
    cp, rdh = plat["cp"], plat["operator"](RDH)
    assert levels(certification._cert(cp, plat["res"]["certificates"][RDH])["statement"]) == CERTIFIED[RDH]
    filed = plat["regulator"](RDH).attest_compliance("grant-rdh-hoa-2026")
    assert filed["summary"] == {"met": 10, "not_met": 2}
    new = rdh.request_certificate(RDH)
    c = new["certificate"]["statement"]
    assert levels(c) == CERTIFIED_AFTER_ATTESTATION
    assert all(filed["attestation_id"] in f["basis"] for f in c["frameworks"] if f["level"] == "compliant")
    assert status_of(plat, RDH)["status"] == "superseded"  # the old certificate is no longer current
    assert new["status"]["statement"]["status"] == "active"


def test_attestations_are_bound_to_the_regulator_its_grant_and_the_sealed_evidence(plat):
    cp, who = plat["cp"], plat["who"]
    reg = plat["regulator"](RDH)
    res = reg.compliance("grant-rdh-hoa-2026")
    base = {"format": certification.ATTESTATION_FORMAT, "attestation_id": "att-test", "regulator_org": "health-regulator",
            "operation_id": RDH, "grant_id": "grant-rdh-hoa-2026",
            "assessed_at": datetime.now(UTC).isoformat(timespec="seconds"),
            "evidence_seq": res["integrity"]["records"], "evidence_head": res["integrity"]["head"],
            "verified_records": res["verified_records"], "disclosure_problems": 0, "not_disclosed_by_operator": 0,
            "requirements": [{"id": r["id"], "framework": r["framework"], "status": "met"} for r in res["requirements"]]}
    signer = plat["res"]["signers"]["health-regulator"]
    with pytest.raises(CPError, match="evidence_head"):
        certification.file_attestation(cp, who["health-regulator"], proofs.signed(dict(base, evidence_head="0" * 64),
                                                                                  signer))
    tampered = proofs.signed(base, signer)
    tampered["statement"] = dict(base, attestation_id="att-other")
    with pytest.raises(CPError, match="signature"):
        certification.file_attestation(cp, who["health-regulator"], tampered)
    with pytest.raises(CPError) as e:  # a regulator with no grant on the operation cannot attest it
        certification.file_attestation(cp, who["fin-supervisor"], proofs.signed(
            dict(base, regulator_org="fin-supervisor"), plat["res"]["signers"]["fin-supervisor"]))
    assert e.value.status == 403
    # a regulator cannot attest "met" where the sealed evidence structure shows otherwise (bank: control-plane view)
    bank_res = plat["regulator"](BANK).compliance("grant-lsb-fsa-2026")
    bank = dict(base, operation_id=BANK, grant_id="grant-lsb-fsa-2026", regulator_org="fin-supervisor",
                evidence_seq=bank_res["integrity"]["records"], evidence_head=bank_res["integrity"]["head"],
                requirements=[{"id": "EUAI-14", "framework": "eu_ai_act", "status": "met"}])
    with pytest.raises(CPError, match="EUAI-14"):
        certification.file_attestation(cp, who["fin-supervisor"],
                                       proofs.signed(bank, plat["res"]["signers"]["fin-supervisor"]))


# ---------------------------------------------------------------- revocation, integrity, independent verification
def test_withdrawing_the_commitment_revokes_for_good(plat):
    cp, who = plat["cp"], plat["who"]
    out = certification.withdraw_commitment(cp, who["northwind-logistics"], NW, "Leaving the platform programme")
    assert out["certificates_revoked"] == [plat["res"]["certificates"][NW]]
    nw = plat["operator"](NW)
    nw.commit_to_access(NW)  # a new commitment does not revive the revoked certificate
    s = status_of(plat, NW)
    assert s["status"] == "revoked" and "commitment withdrawn" in s["reasons"][0]
    with pytest.raises(CPError) as e:
        certification.revoke(cp, who["fin-supervisor"], plat["res"]["certificates"][BANK], "Not your certificate")
    assert e.value.status == 403
    assert certification.revoke(cp, who["control-plane"], plat["res"]["certificates"][BANK],
                                "Control plane revocation")["statement"]["status"] == "revoked"


def test_certification_records_are_append_only(plat):
    db = plat["cp"].db
    for sql in ("UPDATE certificates SET certificate='{}'", "DELETE FROM certificate_events",
                "UPDATE access_commitments SET statement='{}'", "DELETE FROM access_commitments"):
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            db.execute(sql)


def test_standalone_verifier(plat):
    tmp, cid = plat["tmp"], plat["res"]["certificates"][BANK]
    (tmp / "cp.pem").write_text(plat["signer"].public_pem().decode())
    doc = plat["http"].get(f"/v1/public/certificates/{cid}").json()

    def run(d):
        (tmp / "c.json").write_text(json.dumps(d))
        return subprocess.run([sys.executable, "-I", str(ROOT / "scripts" / "verify_certificate.py"),
                               str(tmp / "c.json"), "--control-plane-key", str(tmp / "cp.pem")],
                              capture_output=True, text=True, timeout=60)

    ok = run(doc)
    assert ok.returncode == 0 and "Verified Compliant" in ok.stdout and "SR 11-7" in ok.stdout, ok.stdout + ok.stderr
    forged = json.loads(json.dumps(doc))
    forged["certificate"]["statement"]["frameworks"][0]["level"] = "compliant"  # upgrade EU AI Act by hand
    assert run(forged).returncode == 1
    other = plat["http"].get(f"/v1/public/certificates/{plat['res']['certificates'][NW]}").json()
    assert run(dict(doc, status=other["status"])).returncode == 1  # a status for another certificate
    plat["operator"](BANK).revoke_grant("grant-lsb-fsa-2026", "Re-papering the supervisory agreement")
    suspended = run(plat["http"].get(f"/v1/public/certificates/{cid}").json())
    assert suspended.returncode == 3 and "SUSPENDED" in suspended.stdout


def test_connector_checks_the_certificate_signature(plat):
    nw = plat["operator"](NW)
    nw.cp_public = Signer.generate().public  # not the control plane
    with pytest.raises(ConnectorError, match="not signed by the control plane"):
        nw.request_certificate(NW)


# ---------------------------------------------------------------- the certification agreement: availability, non-disclosure
class _Down:
    def post(self, *a, **k):
        raise ConnectionError("connection refused")


def _attach(plat, transport):
    plat["cp"].node_transport = lambda endpoint: transport


def test_commitment_binds_continuous_availability_and_nondisclosure_as_breach(plat):
    c = certification.active_commitment(plat["cp"], RDH)["statement"]
    assert c["continuous_node_availability"] is True and c["nondisclosure_is_breach"] is True


def test_an_unreachable_evidence_node_takes_the_certificate_out_of_active_status(plat):
    cp = plat["cp"]
    _attach(plat, _Down())
    r = certification.probe(cp, RDH)
    assert r["outcome"] == "unreachable"
    s = status_of(plat, RDH)
    assert s["status"] == "suspended" and any(x.startswith("evidence_node_available") for x in s["reasons"])
    assert certification.violations(cp, plat["who"]["health-regulator"], RDH) == []  # an outage is not a breach
    _attach(plat, DirectNodeTransport(plat["res"]["node"]))
    assert certification.probe(cp, RDH)["outcome"] == "ok"
    s = status_of(plat, RDH)
    assert s["status"] == "active" and [h["status"] for h in s["history"]][-2:] == ["suspended", "active"]
    # "at all times": without a fresh answer the certificate is not active either
    later = certification.status(cp, plat["res"]["certificates"][RDH],
                                 now=datetime.now(UTC) + certification.PROBE_MAX_AGE + timedelta(minutes=1))
    assert later["statement"]["status"] == "suspended"


def test_a_node_that_lost_sealed_evidence_is_a_custody_violation(plat):
    cp, node, who = plat["cp"], plat["res"]["node"], plat["who"]
    _attach(plat, DirectNodeTransport(node))
    last = cp._one("SELECT record_id FROM records WHERE operation_id=? ORDER BY seq DESC LIMIT 1", RDH)["record_id"]
    row = node.db.execute("SELECT * FROM node_records WHERE record_id=?", (last,)).fetchone()
    node.db.execute("DELETE FROM node_records WHERE record_id=?", (last,))
    r = certification.probe(cp, RDH)
    assert r["outcome"] == "custody_failure" and last in r["detail"]["missing"] and r["violation_id"]
    assert status_of(plat, RDH)["status"] == "revoked"
    with pytest.raises(CPError) as e:  # no new certificate while the violation is open
        certification.issue(cp, who["riverside-health"], RDH)
    assert e.value.status == 422 and "no_violations" in e.value.detail
    with pytest.raises(CPError):  # only the control plane resolves violations
        certification.resolve_violation(cp, who["riverside-health"], r["violation_id"], "Restored from backup")
    node.db.execute("INSERT INTO node_records VALUES (?,?,?,?,?,?,?,?,?,?,?)", tuple(row))
    certification.resolve_violation(cp, who["control-plane"], r["violation_id"], "Restored from verified backup")
    assert certification.probe(cp, RDH)["outcome"] == "ok"
    new = certification.issue(cp, who["riverside-health"], RDH)
    assert new["status"]["statement"]["status"] == "active"
    assert status_of(plat, RDH)["status"] == "revoked"  # the revoked certificate never comes back


def test_records_missing_from_a_live_query_are_a_violation(plat):
    cp, node = plat["cp"], plat["res"]["node"]
    reg = plat["regulator"](RDH)
    q0 = cp.query(plat["who"]["health-regulator"], "grant-rdh-hoa-2026", record_types=["human_oversight"], limit=3)
    gone = q0["seals"][0]["envelope"]["record_id"]
    node.db.execute("DELETE FROM node_records WHERE record_id=?", (gone,))
    q = reg.query("grant-rdh-hoa-2026", record_types=["human_oversight"], limit=3)
    rep = q.get("nondisclosure_report") or {}
    assert q["missing"] == [gone] and rep.get("missing") == [gone] and rep.get("violation_id")
    s = status_of(plat, RDH)
    assert s["status"] == "revoked" and gone in s["reasons"][0]


def test_refusing_an_authorised_token_is_a_violation(plat):
    node = plat["res"]["node"]
    reg = plat["regulator"](RDH)
    node.revoke_grant("grant-rdh-hoa-2026")  # revoked on the node only: the grant still stands at the control plane
    with pytest.raises(ConnectorError) as e:
        reg.query("grant-rdh-hoa-2026", record_types=["incident_report"])
    assert e.value.report["authorised_at_refusal"] is True and e.value.report["violation_id"]
    assert status_of(plat, RDH)["status"] == "revoked"


def test_a_refusal_after_the_grant_was_properly_revoked_is_not_a_violation(plat):
    cp, who = plat["cp"], plat["who"]
    reg = plat["regulator"](RDH)
    q = cp.query(who["health-regulator"], "grant-rdh-hoa-2026", record_types=["incident_report"])
    plat["operator"](RDH).revoke_grant("grant-rdh-hoa-2026", "Survey closed; access ends as agreed")
    with pytest.raises(ConnectorError) as e:
        reg.redeem(q["token"], q["seals"])
    assert e.value.report["authorised_at_refusal"] is False and e.value.report["violation_id"] is None
    assert certification.violations(cp, who["health-regulator"], RDH) == []
    assert status_of(plat, RDH)["status"] == "suspended"  # no grant: not live-auditable, but no breach


def test_an_unanswered_disclosure_makes_the_control_plane_challenge_the_node(plat):
    _attach(plat, _Down())
    reg = RegulatorClient(plat["http"], plat["res"]["credentials"]["health-regulator"]["api_key"],
                          plat["res"]["signers"]["health-regulator"], plat["signer"].public,
                          node_transport=lambda endpoint: _Down())
    with pytest.raises(ConnectorError, match="did not answer") as e:
        reg.query("grant-rdh-hoa-2026", record_types=["incident_report"])
    assert e.value.report["probe"]["outcome"] == "unreachable" and e.value.report["violation_id"] is None
    assert status_of(plat, RDH)["status"] == "suspended"


def test_nondisclosure_reports_must_carry_the_operators_own_signed_evidence(plat):
    cp, who = plat["cp"], plat["who"]
    q = cp.query(who["health-regulator"], "grant-rdh-hoa-2026", record_types=["incident_report"])
    with pytest.raises(CPError) as e:  # a token issued to someone else
        certification.report_nondisclosure(cp, who["fin-supervisor"], q["token"])
    assert e.value.status == 403
    fake = proofs.signed({"format": "aiqf-node-fulfilment/1", "token_id": q["token"]["statement"]["token_id"],
                          "disclosed": [], "missing": [], "at": datetime.now(UTC).isoformat()},
                         plat["res"]["signers"]["health-regulator"])  # signed by the regulator, not the operator
    with pytest.raises(CPError):
        certification.report_nondisclosure(cp, who["health-regulator"], q["token"], fulfilment=fake)
    forged = json.loads(json.dumps(q["token"]))
    forged["statement"]["records"] = ["rec-invented"]
    with pytest.raises(CPError, match="not a disclosure token"):
        certification.report_nondisclosure(cp, who["health-regulator"], forged)
    assert certification.violations(cp, who["health-regulator"]) == []


def test_the_service_monitors_evidence_nodes_on_a_schedule(tmp_path, monkeypatch):
    import time

    monkeypatch.setenv("QAAPI_PROBE_SECONDS", "0.05")
    signer = Signer.generate()
    app = create_controlplane_app(str(tmp_path / "cp.db"), signer)
    res = seed(app.state.cp, node_db=str(tmp_path / "node.db"))
    cp = app.state.cp
    before = cp._one("SELECT count(*) AS n FROM node_probes")["n"]
    cp.node_transport = lambda endpoint: DirectNodeTransport(res["node"])
    with TestClient(app):
        deadline = time.monotonic() + 10
        while cp._one("SELECT count(*) AS n FROM node_probes")["n"] < before + 3 and time.monotonic() < deadline:
            time.sleep(0.05)
    assert cp._one("SELECT count(*) AS n FROM node_probes WHERE outcome='ok'")["n"] >= before + 3
