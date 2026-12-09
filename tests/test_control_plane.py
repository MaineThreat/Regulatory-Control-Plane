"""Regulatory control plane: selective disclosure, two-party evidence integrity, grant-bound live access,
decision-pathway traces, regulatory mapping, unbiased random audits and the access transparency log."""

import json
import os
import sqlite3
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from qaapi import mapping, proofs
from qaapi.api import create_controlplane_app
from qaapi.connector import ConnectorError, OperatorConnector
from qaapi.demo import PLANTED, PLANTED_NOT_MET, DirectTransport, seed
from qaapi.service import ControlPlane, CPError
from qaapi.signing import Signer, canonical, sha256

ROOT = Path(__file__).resolve().parents[1]
BANK, NW, FSA, MSA = "lakeside-bank", "northwind-logistics", "fin-supervisor", "market-surveillance"
G_BANK, G_NW, OP_BANK, OP_NW = "grant-lsb-fsa-2026", "grant-nw-msa-2026", "lsb-fraud-interdiction", "nw-agv-fleet"


@pytest.fixture
def estate(tmp_path):
    cp = ControlPlane(str(tmp_path / "cp.db"), Signer.generate())
    res = seed(cp)
    who = {org: cp.authenticate(c["api_key"]) for org, c in res["credentials"].items()}
    return {"cp": cp, "res": res, "who": who, "tmp": tmp_path}


def conn(e, org) -> OperatorConnector:
    return OperatorConnector(DirectTransport(e["cp"]), e["res"]["credentials"][org]["api_key"], org,
                             e["res"]["signers"][org], e["cp"].signer.public)


def iso(dt):
    return dt.isoformat(timespec="seconds")


# ---------------------------------------------------------------- selective disclosure proofs
def test_disclosure_reveals_only_allowed_fields_and_verifies():
    s = Signer.generate()
    fields = {"subject": "txn-1", "score": 0.91, "decision": "block", "checks": ["a", "b"]}
    salts, digests, c = proofs.commit(fields)
    env = proofs.make_envelope(record_id="r1", org_id="o", operation_id="op", record_type="decision_receipt",
                               occurred_at="2026-01-01T00:00:00+00:00", refs=[], seq=1, prev=proofs.GENESIS,
                               commitment=c)
    sig = s.sign(bytes.fromhex(proofs.envelope_hash(env)))
    p = proofs.disclose(env, sig, s.key_id, fields, salts, ["score", "decision"])
    assert set(p["disclosed"]) == {"score", "decision"} and len(p["withheld"]) == 2
    assert "txn-1" not in json.dumps(p) and "subject" not in json.dumps(p)  # neither value nor name leaks
    assert proofs.verify_disclosure(p, s.public) == (True, [])
    forged = json.loads(json.dumps(p))
    forged["disclosed"]["decision"]["value"] = "allow"
    assert not proofs.verify_disclosure(forged, s.public)[0]
    dropped = json.loads(json.dumps(p))
    dropped["withheld"].pop()
    assert not proofs.verify_disclosure(dropped, s.public)[0]
    assert not proofs.verify_disclosure(p, Signer.generate().public)[0]


# ---------------------------------------------------------------- two-party integrity at ingest
def test_ingest_rejects_forgery_forks_and_cross_operator_submissions(estate):
    cp, bank = estate["cp"], conn(estate, BANK)
    seq, head = bank.head(OP_BANK)
    fields = {"event": "x", "detail": "y"}
    salts, _, c = proofs.commit(fields)

    def sub(signer=None, **over):
        env = proofs.make_envelope(record_id=over.pop("record_id", "rec-new"), org_id=BANK, operation_id=OP_BANK,
                                   record_type=over.pop("record_type", "operational_log"),
                                   occurred_at="2026-11-01T00:00:00+00:00", refs=over.pop("refs", []),
                                   seq=over.pop("seq", seq + 1), prev=over.pop("prev", head),
                                   commitment=over.pop("commitment", c))
        s = signer or estate["res"]["signers"][BANK]
        return {"envelope": env, "operator_signature": s.sign(bytes.fromhex(proofs.envelope_hash(env))),
                "operator_key_id": estate["res"]["signers"][BANK].key_id, "fields": over.pop("fields", fields),
                "salts": over.pop("salts", salts)}

    p = estate["who"][BANK]
    cases = [
        (sub(signer=Signer.generate()), 400, "signature"),                  # control plane cannot forge
        (sub(seq=seq), 409, "chain conflict"),                               # rewrite an existing position
        (sub(prev="f" * 64), 409, "chain conflict"),                         # fork
        (sub(fields={"event": "x", "detail": "changed"}), 400, "commitment"),
        (sub(fields={"event": "x", "secret": 1}, salts={"event": "a", "secret": "b"}), 400, "not defined"),
        (sub(refs=[estate["cp"]._all("SELECT record_id FROM records WHERE operation_id=?", OP_NW)[0][0]]), 400, "ref"),
    ]
    for s, status, needle in cases:
        with pytest.raises(CPError) as ex:
            cp.submit(p, OP_BANK, s)
        assert ex.value.status == status and needle in ex.value.detail, ex.value.detail
    with pytest.raises(CPError) as ex:
        cp.submit(estate["who"][NW], OP_BANK, sub())
    assert ex.value.status == 403
    with pytest.raises(CPError):
        cp.submit(estate["who"][FSA], OP_BANK, sub())  # regulators never write evidence
    ack = cp.submit(p, OP_BANK, sub())
    assert proofs.verify_signed(ack, cp.signer.public) and cp.head(OP_BANK)[0] == seq + 1


def test_revoked_operator_key_cannot_submit(estate):
    cp = estate["cp"]
    kid = estate["res"]["signers"][BANK].key_id
    cp.revoke_key(estate["who"]["control-plane"], kid, iso(datetime.now(UTC) - timedelta(seconds=1)), "laptop stolen")
    with pytest.raises(ConnectorError, match="compromised"):
        conn(estate, BANK).submit(OP_BANK, "operational_log", {"event": "after revocation"})


def test_evidence_store_is_append_only_and_tampering_is_detected(estate):
    cp = estate["cp"]
    assert cp.verify_operation(OP_BANK)["valid"]
    db = sqlite3.connect(estate["tmp"] / "cp.db")
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        db.execute("UPDATE vault SET fields='{}'")
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        db.execute("DELETE FROM records")
    # an insider who bypasses the triggers still cannot make altered evidence verify
    rid = db.execute("SELECT record_id FROM records WHERE record_type='decision_receipt' LIMIT 1").fetchone()[0]
    db.execute("DROP TRIGGER vault_no_update")
    fields = json.loads(db.execute("SELECT fields FROM vault WHERE record_id=?", (rid,)).fetchone()[0])
    db.execute("UPDATE vault SET fields=? WHERE record_id=?", (canonical(fields | {"decision": "auto_clear",
                                                                                    "score": 0.01}).decode(), rid))
    db.commit()
    v = cp.verify_operation(OP_BANK)
    assert not v["valid"] and v["broken_at"] == rid and "commitment" in v["problems"][0]


# ---------------------------------------------------------------- grants
def test_grants_must_be_operator_signed_and_bind_the_named_regulator(estate):
    cp, bank = estate["cp"], estate["who"][BANK]
    terms = cp.grant(G_BANK)["terms"] | {"grant_id": "grant-forged"}
    with pytest.raises(CPError, match="signature"):
        cp.create_grant(bank, terms, Signer.generate().sign(bytes.fromhex(sha256(canonical(terms)))),
                        estate["res"]["signers"][BANK].key_id)
    with pytest.raises(ConnectorError, match="404"):  # an operator cannot grant access to someone else's evidence
        conn(estate, NW).grant(regulator_org=MSA, operation_id=OP_BANK, purpose="x", legal_basis="y",
                               scope={"decision_receipt": ["*"]}, data_from=terms["data_from"],
                               data_to=terms["data_to"], valid_from=terms["valid_from"],
                               valid_until=terms["valid_until"])
    with pytest.raises(CPError) as ex:  # the other regulator cannot use this grant
        cp.query(estate["who"][MSA], G_BANK)
    assert ex.value.status == 403
    log = cp.access_log(estate["who"][BANK])
    assert any(e["outcome"] == "refused" and e["requester_org"] == MSA for e in log)


def test_revoked_and_expired_grants_stop_access_at_once(estate):
    cp, fsa = estate["cp"], estate["who"][FSA]
    assert cp.query(fsa, G_BANK, limit=1)["count"] == 1
    cp.revoke_grant(estate["who"][BANK], G_BANK, "supervisory request withdrawn")
    with pytest.raises(CPError, match="revoked"):
        cp.query(fsa, G_BANK, limit=1)
    now = datetime.now(UTC)
    g = conn(estate, NW).grant(regulator_org=MSA, operation_id=OP_NW, purpose="closed inquiry", legal_basis="Art. 74",
                               scope={"decision_receipt": ["*"]}, data_from=iso(now - timedelta(days=400)),
                               data_to=iso(now), valid_from=iso(now - timedelta(days=30)),
                               valid_until=iso(now - timedelta(days=1)))
    with pytest.raises(CPError, match="not now"):
        cp.query(estate["who"][MSA], g["grant_id"])


# ---------------------------------------------------------------- live query
def test_live_query_discloses_scope_only_with_verifiable_proofs(estate):
    cp, fsa = estate["cp"], estate["who"][FSA]
    q = cp.query(fsa, G_BANK, record_types=["decision_receipt"], where={"human_review_required": True})
    assert q["count"] > 0
    scope = set(cp.grant(G_BANK)["terms"]["scope"]["decision_receipt"])
    for p in q["records"]:
        assert set(p["disclosed"]) <= scope and p["disclosed"]["human_review_required"]["value"] is True
        assert "subject" not in p["disclosed"] and "input_sha256" not in p["disclosed"]  # personal data withheld
        assert proofs.verify_disclosure(p, cp.public_key(p["operator_key_id"]))[0]
        assert proofs.verify_signed(p["ingest"], cp.signer.public)
    with pytest.raises(CPError, match="cannot filter on subject"):  # no probing of hidden values
        cp.query(fsa, G_BANK, record_types=["decision_receipt"], where={"subject": "txn-1"})
    with pytest.raises(CPError, match="outside grant"):
        cp.query(estate["who"][MSA], G_NW, record_types=["human_oversight", "operational_log"][:1] + ["vault"])


def test_every_access_is_in_a_signed_log_the_operator_can_read(estate):
    cp, fsa = estate["cp"], estate["who"][FSA]
    q = cp.query(fsa, G_BANK, record_types=["human_oversight"], limit=5)
    bank_view = cp.access_log(estate["who"][BANK])
    entry = next(e for e in bank_view if e["access_id"] == q["access_receipt"]["access_id"])
    assert entry["actor"] == "examiner.rivera" and entry["detail"]["grant_id"] == G_BANK
    assert [d["record_id"] for d in entry["detail"]["disclosed"]] == [r["envelope"]["record_id"] for r in q["records"]]
    assert all("rationale" not in d["fields"] for d in entry["detail"]["disclosed"])
    assert not any(e["requester_org"] == FSA for e in cp.access_log(estate["who"][NW]))  # not someone else's business
    assert cp.verify_access_log()["valid"]
    db = sqlite3.connect(estate["tmp"] / "cp.db")
    db.execute("DROP TRIGGER access_log_no_delete")
    db.execute("DELETE FROM access_log WHERE access_id=?", (entry["access_id"],))  # the newest entry
    db.commit()
    assert cp.verify_access_log()["valid"]  # truncating the tail leaves a consistent chain ...
    held = [q["access_receipt"]["entry_hash"]]
    assert cp.verify_access_log(held)["missing"] == held  # ... but not against the receipt the regulator holds
    db.execute("DELETE FROM access_log WHERE seq=1")  # removing an earlier entry breaks the chain itself
    db.commit()
    assert not cp.verify_access_log()["valid"]


# ---------------------------------------------------------------- decision pathway traceability
def test_trace_shows_the_signed_pathway_and_withholds_out_of_scope_content(estate):
    cp, msa = estate["cp"], estate["who"][MSA]
    nw = conn(estate, NW)
    now = datetime.now(UTC)
    narrow = nw.grant(regulator_org=MSA, operation_id=OP_NW, purpose="decision-only review", legal_basis="Art. 74",
                      scope={"decision_receipt": ["decision", "human_review_required"]},
                      data_from=iso(now - timedelta(days=400)), data_to=iso(now + timedelta(days=1)),
                      valid_from=iso(now - timedelta(minutes=1)), valid_until=iso(now + timedelta(days=1)))
    rec = cp.query(msa, narrow["grant_id"], where={"human_review_required": True}, limit=1)["records"][0]
    t = cp.trace(msa, narrow["grant_id"], rec["envelope"]["record_id"])
    kinds = {n["record_type"]: n for n in t["nodes"]}
    assert set(kinds) == {"decision_receipt", "model_certificate", "policy_version", "human_oversight"}
    assert kinds["decision_receipt"]["disclosed"] and not kinds["human_oversight"]["disclosed"]
    ho = kinds["human_oversight"]
    assert "proof" not in ho and ho["withheld_reason"] == "record type not in grant scope"
    assert rec["envelope"]["record_id"] in ho["envelope"]["refs"]  # the link itself is operator-signed
    pw3 = next(r for r in kinds["decision_receipt"]["rules"] if r["rule"] == "PW-3")
    assert pw3["result"] == "pass" and pw3["basis"] == "verified"
    assert {(e["from"], e["to"]) for e in t["edges"]} >= {(ho["record_id"], rec["envelope"]["record_id"])}


# ---------------------------------------------------------------- regulatory mapping and compliance alignment
def test_compliance_finds_exactly_the_planted_gaps_in_both_views(estate):
    cp = estate["cp"]
    planted = PLANTED[OP_BANK]
    for view in (cp.compliance(estate["who"][BANK], OP_BANK), cp.compliance(estate["who"][FSA], grant_id=G_BANK)):
        st = {r["id"]: r for r in view["requirements"]}
        assert {k for k, r in st.items() if r["status"] != "met"} == PLANTED_NOT_MET[OP_BANK]
        assert len(st["EUAI-14"]["rules"]["PW-3"]["failed"]) == planted["PW-3"]
        assert len(st["EUAI-73"]["rules"]["PW-4"]["failed"]) == planted["PW-4"]
    nw = cp.compliance(estate["who"][NW], OP_NW)
    assert {r["id"] for r in nw["requirements"] if r["status"] != "met"} == PLANTED_NOT_MET[OP_NW]


def test_regulator_view_reports_not_disclosed_never_missing(estate):
    cp = estate["cp"]
    now = datetime.now(UTC)
    g = conn(estate, BANK).grant(regulator_org=FSA, operation_id=OP_BANK, purpose="model validation only",
                                 legal_basis="SR 11-7 exam", scope={"model_certificate": ["*"]},
                                 data_from=iso(now - timedelta(days=400)), data_to=iso(now + timedelta(days=1)),
                                 valid_from=iso(now - timedelta(minutes=1)), valid_until=iso(now + timedelta(days=1)))
    st = {r["id"]: r for r in cp.compliance(estate["who"][FSA], grant_id=g["grant_id"])["requirements"]}
    assert st["SR117-VAL"]["status"] == "not_disclosed"  # PW-1 needs decision receipts, which are outside the grant
    assert st["EUAI-14"]["status"] == "not_disclosed" and st["EUAI-14"]["evidence"]["human_oversight"] == "not_in_grant"


def test_mapping_rejects_references_to_unknown_evidence():
    import tomllib

    doc = tomllib.loads(mapping.MAP_FILE.read_text())
    assert mapping.parse(doc).requirements
    bad = json.loads(json.dumps(doc))
    bad["requirements"][0]["evidence"] = ["telepathy_log"]
    with pytest.raises(ValueError, match="unknown"):
        mapping.parse(bad)
    bad = json.loads(json.dumps(doc))
    bad["requirements"][0]["rules"] = ["PW-99"]
    with pytest.raises(ValueError, match="unknown"):
        mapping.parse(bad)


# ---------------------------------------------------------------- random audits
def test_random_audit_is_unannounced_reproducible_and_finds_planted_gaps(estate):
    cp, fsa = estate["cp"], estate["who"][FSA]
    pop = len(cp.query(fsa, G_BANK, record_types=["decision_receipt"], limit=500)["records"])
    rep = cp.audit(fsa, G_BANK, nonce="full-population-nonce", sample_size=min(pop, 200))
    st = rep["statement"]
    assert st["notice_given"] is False and st["results"]["proofs_valid"] == st["results"]["sampled"] == pop
    assert sorted(f["rule"] for f in st["findings"]) == ["PW-3"] * PLANTED[OP_BANK]["PW-3"]
    assert cp.verify_audit(rep, cp.signer.public) == (True, [])
    # the sample cannot be hand-picked: changing it, or the population, breaks verification
    cherry = json.loads(json.dumps(rep))
    cherry["statement"]["sample"] = cherry["statement"]["population"][:pop]
    cherry["statement"]["sample"].reverse()
    assert not cp.verify_audit(cherry, cp.signer.public)[0]
    small = cp.audit(fsa, G_BANK, nonce="another-nonce-1", sample_size=5)["statement"]
    again = ControlPlane.sample(sha256(small["seed_signature"].encode()), small["population"], 5)
    assert again == small["sample"] and len(set(small["sample"])) == 5
    with pytest.raises(CPError) as ex:
        cp.audit(fsa, G_BANK, nonce="another-nonce-1", sample_size=5)
    assert ex.value.status == 409
    bank_log = cp.access_log(estate["who"][BANK])
    assert any(e["action"] == "audit" and e["detail"].get("audit_id") == small["audit_id"] for e in bank_log)
    assert cp.get_audit(estate["who"][BANK], small["audit_id"])["statement"]["audit_id"] == small["audit_id"]


def test_audit_needs_a_grant_that_permits_it(estate):
    now = datetime.now(UTC)
    g = conn(estate, NW).grant(regulator_org=MSA, operation_id=OP_NW, purpose="query only", legal_basis="consent",
                               scope={"decision_receipt": ["*"]}, data_from=iso(now - timedelta(days=400)),
                               data_to=iso(now), valid_from=iso(now - timedelta(minutes=1)),
                               valid_until=iso(now + timedelta(days=1)), random_audit=False)
    with pytest.raises(CPError, match="does not permit random audits"):
        estate["cp"].audit(estate["who"][MSA], g["grant_id"], nonce="12345678")


# ---------------------------------------------------------------- HTTP API and the independent verifier
@pytest.fixture
def api(tmp_path):
    signer = Signer.generate()
    app = create_controlplane_app(str(tmp_path / "cp.db"), signer)
    res = seed(app.state.cp)
    with TestClient(app) as c:
        yield {"c": c, "res": res, "tmp": tmp_path, "signer": signer,
               "h": {o: {"X-API-Key": v["api_key"]} for o, v in res["credentials"].items()}}


def test_api_end_to_end_and_independent_verification(api):
    c, h, tmp = api["c"], api["h"], api["tmp"]
    assert c.get("/v1/registry/operations").status_code == 401
    assert c.get("/v1/whoami", headers=h[FSA]).json()["kind"] == "regulator"
    assert {o["operation_id"] for o in c.get("/v1/registry/operations", headers=h[FSA]).json()} >= {OP_BANK, OP_NW}
    assert c.post("/v1/operations", headers=h[FSA], json={"operation_id": "x", "name": "x"}).status_code == 403
    q = c.post("/v1/disclosure/query", headers=h[FSA], json={"grant_id": G_BANK, "record_types": ["decision_receipt"],
                                                             "limit": 20})
    assert q.status_code == 200 and q.json()["count"] == 20
    rid = q.json()["records"][0]["envelope"]["record_id"]
    t = c.get(f"/v1/records/{rid}/trace", params={"grant_id": G_BANK}, headers=h[FSA])
    a = c.post("/v1/audits", headers=h[FSA], json={"grant_id": G_BANK, "nonce": "api-nonce-0001", "sample_size": 10})
    assert t.status_code == a.status_code == 200
    assert c.get(f"/v1/audits/{a.json()['statement']['audit_id']}/verify", headers=h[BANK]).json()["valid"]
    comp = c.get(f"/v1/operations/{OP_BANK}/compliance", params={"grant_id": G_BANK}, headers=h[FSA]).json()
    assert comp["view"] == "regulator" and comp["summary"]["not_met"] >= 2
    assert c.get(f"/v1/operations/{OP_BANK}/verify", headers=h[FSA]).status_code == 403
    assert c.get(f"/v1/operations/{OP_BANK}/verify", headers=h[BANK]).json()["valid"]
    assert "Regulatory control plane" in c.get("/console").text

    (tmp / "participants.json").write_text(json.dumps(c.get("/v1/registry/participants", headers=h[FSA]).json()))
    (tmp / "cp.pem").write_text(c.get("/v1/control-plane/public-key").text)
    script = ROOT / "scripts" / "verify_disclosure.py"

    def run(doc, name):
        (tmp / name).write_text(json.dumps(doc))
        return subprocess.run([sys.executable, "-I", str(script), str(tmp / name), "--participants",
                               str(tmp / "participants.json"), "--control-plane-key", str(tmp / "cp.pem")],
                              capture_output=True, text=True, env={k: v for k, v in os.environ.items()
                                                                   if k != "PYTHONPATH"})
    for doc, name in ((q.json(), "q.json"), (t.json(), "t.json"), (a.json(), "a.json")):
        r = run(doc, name)
        assert r.returncode == 0, r.stdout + r.stderr
    bad = q.json()
    bad["records"][3]["disclosed"]["outcome"]["value"] = "refused"
    r = run(bad, "bad.json")
    assert r.returncode == 1 and "commitment" in r.stdout
    bad = a.json()
    bad["statement"]["sample"] = sorted(bad["statement"]["sample"])
    assert run(bad, "bad-audit.json").returncode == 1
