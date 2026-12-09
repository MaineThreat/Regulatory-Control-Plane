"""Operator evidence node: operator-hosted custody.

In operator-hosted mode the operator keeps every field value and salt on its own infrastructure. The control plane
holds only the seals: the signed envelopes, its own ingest countersignatures and the grants. A regulator obtains
content directly from the operator's node:

    regulator --(grant_id)--> control plane: authorises under the grant, logs the access, returns
                              a signed disclosure token + the seals of the records it covers
    regulator --(token, signed with the regulator's own key)--> operator node: checks the token, the
                              grant it signed itself, scope, window, single use; returns disclosure proofs
                              and an operator-signed fulfilment receipt
    regulator: checks every proof against the seal from the control plane (so the node cannot substitute
               content) and the fulfilment receipt (so the operator cannot later deny what it disclosed)

The node enforces the grant independently of the control plane: a token for fields or records outside a grant the
operator signed is refused even if the control plane signed it. A stolen token is useless without the regulator's
private key, and a used token cannot be replayed.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import UTC, datetime

from pydantic import BaseModel, Field

from qaapi import proofs
from qaapi.service import load_pem
from qaapi.signing import canonical, sha256, verify

TOKEN_FORMAT = "aiqf-cp-disclosure-token/1"
FULFILMENT_FORMAT = "aiqf-node-fulfilment/1"
REFUSAL_FORMAT = "aiqf-node-refusal/1"
CHALLENGE_FORMAT = "aiqf-cp-custody-challenge/1"
CUSTODY_PROOF_FORMAT = "aiqf-node-custody-proof/1"
CHALLENGE_TTL_SECONDS = 120

SCHEMA = """
CREATE TABLE IF NOT EXISTS node_records (
  record_id TEXT PRIMARY KEY, operation_id TEXT NOT NULL, record_type TEXT NOT NULL, occurred_at TEXT NOT NULL,
  envelope TEXT NOT NULL, envelope_hash TEXT NOT NULL, operator_signature TEXT NOT NULL, operator_key_id TEXT NOT NULL,
  fields TEXT NOT NULL, salts TEXT NOT NULL, sealed INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS node_refs (record_id TEXT NOT NULL, ref_id TEXT NOT NULL, PRIMARY KEY (record_id, ref_id));
CREATE TABLE IF NOT EXISTS node_grants (grant_id TEXT PRIMARY KEY, terms TEXT NOT NULL, terms_hash TEXT NOT NULL,
  revoked_at TEXT);
CREATE TABLE IF NOT EXISTS used_tokens (token_id TEXT PRIMARY KEY, used_at TEXT NOT NULL, regulator_org TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS disclosures (seq INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, token_id TEXT,
  regulator_org TEXT, outcome TEXT NOT NULL, detail TEXT NOT NULL);
"""


class NodeError(Exception):
    def __init__(self, status: int, detail: str, refusal: dict | None = None):
        super().__init__(detail)
        self.status, self.detail, self.refusal = status, detail, refusal


def _now() -> datetime:
    return datetime.now(UTC)


def _t(s: str) -> datetime:
    t = datetime.fromisoformat(s)
    return t if t.tzinfo else t.replace(tzinfo=UTC)


class EvidenceNode:
    def __init__(self, db_path: str, org_id: str, signer, cp_public):
        self.org_id, self.signer, self.cp_public = org_id, signer, cp_public
        self._lock = threading.RLock()
        self.db = sqlite3.connect(db_path, check_same_thread=False, isolation_level=None, timeout=30)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)

    def _q(self, sql, *args):
        with self._lock:
            return self.db.execute(sql, args).fetchall()

    # ------------------------------------------------------------------ operator side (used by the connector)
    def store(self, envelope: dict, signature: str, kid: str, fields: dict, salts: dict) -> None:
        """Keep the content before its seal is submitted; ``mark_sealed`` once the control plane countersigned."""
        with self._lock:
            self.db.execute("INSERT INTO node_records VALUES (?,?,?,?,?,?,?,?,?,?,0)",
                            (envelope["record_id"], envelope["operation_id"], envelope["record_type"],
                             envelope["occurred_at"], canonical(envelope).decode(), proofs.envelope_hash(envelope),
                             signature, kid, canonical(fields).decode(), canonical(salts).decode()))
            self.db.executemany("INSERT INTO node_refs VALUES (?,?)",
                                [(envelope["record_id"], r) for r in envelope["refs"]])

    def mark_sealed(self, record_id: str) -> None:
        with self._lock:
            self.db.execute("UPDATE node_records SET sealed=1 WHERE record_id=?", (record_id,))

    def discard(self, record_id: str) -> None:
        """The control plane rejected the seal: the record never existed."""
        with self._lock:
            self.db.execute("DELETE FROM node_refs WHERE record_id=?", (record_id,))
            self.db.execute("DELETE FROM node_records WHERE record_id=? AND sealed=0", (record_id,))

    def add_grant(self, terms: dict) -> None:
        with self._lock:
            self.db.execute("INSERT OR REPLACE INTO node_grants VALUES (?,?,?,NULL)",
                            (terms["grant_id"], canonical(terms).decode(), sha256(canonical(terms))))

    def revoke_grant(self, grant_id: str) -> None:
        with self._lock:
            self.db.execute("UPDATE node_grants SET revoked_at=? WHERE grant_id=?", (_now().isoformat(), grant_id))

    def records(self, operation_id: str) -> list[dict]:
        """The operator's full view, for self-assessment (quality assurance on its own evidence)."""
        rows = self._q("SELECT * FROM node_records WHERE operation_id=? AND sealed=1", operation_id)
        types = {r["record_id"]: r["record_type"] for r in rows}
        out_refs: dict[str, list[str]] = {}
        in_refs: dict[str, list[str]] = {}
        for r in self._q("SELECT x.* FROM node_refs x JOIN node_records n USING (record_id) WHERE n.operation_id=?",
                         operation_id):
            if r["ref_id"] in types:
                out_refs.setdefault(r["record_id"], []).append(types[r["ref_id"]])
                in_refs.setdefault(r["ref_id"], []).append(types[r["record_id"]])
        return [{"record_id": r["record_id"], "record_type": r["record_type"], "occurred_at": r["occurred_at"],
                 "fields": json.loads(r["fields"]), "outbound_types": out_refs.get(r["record_id"], []),
                 "inbound_types": in_refs.get(r["record_id"], [])} for r in rows]

    def self_assessment(self, operation_id: str, frameworks: list[str], regmap=None) -> dict:
        from qaapi import assessment, mapping

        m = regmap or mapping.load()
        recs = self.records(operation_id)
        chain_ok = self.verify_local(operation_id)["valid"]
        out = assessment.assess(m, recs, frameworks, checks={"chain_integrity": chain_ok,
                                                             "anchored": chain_ok and bool(recs)})
        return out | {"operation_id": operation_id, "view": "operator_node"}

    def verify_local(self, operation_id: str) -> dict:
        prev, n = proofs.GENESIS, 0
        for r in self._q("SELECT * FROM node_records WHERE operation_id=? AND sealed=1 ORDER BY "
                         "json_extract(envelope, '$.seq')", operation_id):
            env = json.loads(r["envelope"])
            ok = (proofs.envelope_hash(env) == r["envelope_hash"] and env["prev"] == prev
                  and proofs.commit(json.loads(r["fields"]), json.loads(r["salts"]))[2] == env["commitment"])
            if not ok:
                return {"valid": False, "records": n, "broken_at": env["record_id"]}
            prev, n = r["envelope_hash"], n + 1
        return {"valid": True, "records": n, "head": prev}

    # ------------------------------------------------------------------ regulator side
    def _log(self, token_id, regulator, outcome, detail):
        with self._lock:
            self.db.execute("INSERT INTO disclosures (at, token_id, regulator_org, outcome, detail) VALUES (?,?,?,?,?)",
                            (_now().isoformat(), token_id, regulator, outcome, json.dumps(detail)))

    def fulfil(self, token_wrapper: dict, regulator_signature: str) -> dict:
        tok = token_wrapper.get("statement") or {}
        try:
            return self._fulfil(token_wrapper, tok, regulator_signature)
        except NodeError as e:
            self._log(tok.get("token_id"), tok.get("regulator_org"), "refused", {"reason": e.detail})
            raise

    def _fulfil(self, wrapper: dict, tok: dict, regulator_signature: str) -> dict:
        if tok.get("format") != TOKEN_FORMAT:
            raise NodeError(400, "not a disclosure token")
        if not proofs.verify_signed(wrapper, self.cp_public):
            raise NodeError(401, "token is not signed by the trusted control plane")
        if tok["operator_org"] != self.org_id:
            raise NodeError(403, "token is for another operator")
        if _now() > _t(tok["expires_at"]):
            raise NodeError(401, "token expired")
        # proof of possession: only the regulator the token was issued to can redeem it
        if not any(verify(load_pem(pem), bytes.fromhex(wrapper["statement_hash"]), regulator_signature)
                   for pem in tok["regulator_keys"]):
            raise NodeError(401, "token not presented by the regulator it was issued to")
        try:
            return self._release(wrapper, tok)
        except NodeError as e:
            if e.status == 409:  # a replayed token is the presenter's error, not a refusal by the operator
                raise
            # The token is genuine and presented by its regulator: any refusal from here on is the operator declining
            # access the control plane authorised. It is signed, so it can be shown to the control plane - under a
            # certification agreement it is a non-disclosure.
            e.refusal = proofs.signed({"format": REFUSAL_FORMAT, "token_id": tok["token_id"],
                                       "token_hash": wrapper["statement_hash"], "operator_org": self.org_id,
                                       "regulator_org": tok["regulator_org"], "grant_id": tok["grant_id"],
                                       "reason": e.detail, "at": _now().isoformat(timespec="milliseconds")},
                                      self.signer)
            raise

    def _release(self, wrapper: dict, tok: dict) -> dict:
        g = self._q("SELECT * FROM node_grants WHERE grant_id=?", tok["grant_id"])
        if not g:
            raise NodeError(403, "this node holds no grant with that id")
        g = g[0]
        if g["revoked_at"]:
            raise NodeError(403, f"grant revoked by the operator at {g['revoked_at']}")
        if g["terms_hash"] != tok["terms_hash"]:
            raise NodeError(403, "token cites terms the operator did not sign")
        terms = json.loads(g["terms"])
        if not (_t(terms["valid_from"]) <= _now() <= _t(terms["valid_until"])):
            raise NodeError(403, "grant not valid now")
        if terms["regulator_org"] != tok["regulator_org"] or terms["operation_id"] != tok["operation_id"]:
            raise NodeError(403, "token regulator/operation differs from the grant")
        for rtype, flds in tok["scope"].items():
            allowed = terms["scope"].get(rtype)
            if allowed is None or not ("*" in allowed or set(flds) <= set(allowed)):
                raise NodeError(403, f"token scope for {rtype} exceeds the grant the operator signed")
        with self._lock:
            try:
                self.db.execute("INSERT INTO used_tokens VALUES (?,?,?)",
                                (tok["token_id"], _now().isoformat(), tok["regulator_org"]))
            except sqlite3.IntegrityError:
                raise NodeError(409, "token already used") from None
        # Data minimisation with completeness: for a filtered query, records that match are disclosed within scope;
        # records that do not match disclose only the filter fields - enough to prove the non-match, so the node
        # cannot quietly omit a matching record.
        where = tok.get("where") or {}
        for f in where:
            if not all("*" in tok["scope"][t] or f in tok["scope"][t] for t in tok["scope"]):
                raise NodeError(403, f"token filters on {f}, which is outside its scope")
        out, missing = [], []
        for rid in tok["records"]:
            rows = self._q("SELECT * FROM node_records WHERE record_id=? AND sealed=1", rid)
            if not rows:
                missing.append(rid)
                continue
            r = rows[0]
            if r["operation_id"] != tok["operation_id"] or r["record_type"] not in tok["scope"] or \
                    not (_t(terms["data_from"]) <= _t(r["occurred_at"]) <= _t(terms["data_to"])):
                raise NodeError(403, f"record {rid} is outside the grant")
            fields = json.loads(r["fields"])
            match = all(fields.get(k) == v for k, v in where.items())
            allowed = tok["scope"][r["record_type"]] if match else list(where)
            out.append(proofs.disclose(json.loads(r["envelope"]), r["operator_signature"], r["operator_key_id"],
                                       fields, json.loads(r["salts"]), allowed) | {"match": match})
        fulfilment = proofs.signed({"format": FULFILMENT_FORMAT, "token_id": tok["token_id"],
                                    "grant_id": tok["grant_id"], "regulator_org": tok["regulator_org"],
                                    "operator_org": self.org_id, "purpose": tok["purpose"],
                                    "audit_id": tok.get("audit_id"), "at": _now().isoformat(timespec="milliseconds"),
                                    "disclosed": [{"record_id": p["envelope"]["record_id"],
                                                   "envelope_hash": p["envelope_hash"],
                                                   "fields": sorted(p["disclosed"])} for p in out],
                                    "missing": missing}, self.signer)
        self._log(tok["token_id"], tok["regulator_org"], "released",
                  {"records": len(out), "missing": missing, "fulfilment_hash": fulfilment["statement_hash"]})
        return {"token_id": tok["token_id"], "records": out, "missing": missing, "fulfilment": fulfilment}

    def custody_proof(self, challenge: dict) -> dict:
        """Answer the control plane's availability and custody challenge: prove, under the operator's key, that this
        node is up and still holds the challenged sealed records and the operation's full chain. No content leaves."""
        st = challenge.get("statement") or {}
        if st.get("format") != CHALLENGE_FORMAT or not proofs.verify_signed(challenge, self.cp_public):
            raise NodeError(401, "challenge is not signed by the trusted control plane")
        if st["operator_org"] != self.org_id:
            raise NodeError(403, "challenge is for another operator")
        age = (_now() - _t(st["issued_at"])).total_seconds()
        if not -30 <= age <= CHALLENGE_TTL_SECONDS:
            raise NodeError(401, "challenge expired")
        held, missing = [], []
        for rid in st["record_ids"]:
            rows = self._q("SELECT envelope_hash FROM node_records WHERE record_id=? AND operation_id=? AND sealed=1",
                           rid, st["operation_id"])
            if rows:
                held.append({"record_id": rid, "envelope_hash": rows[0]["envelope_hash"]})
            else:
                missing.append(rid)
        chain = self.verify_local(st["operation_id"])
        return proofs.signed({"format": CUSTODY_PROOF_FORMAT, "challenge_id": st["challenge_id"],
                              "challenge_hash": challenge["statement_hash"], "operator_org": self.org_id,
                              "operation_id": st["operation_id"], "held": held, "missing": missing,
                              "chain": {"valid": chain["valid"], "records": chain["records"],
                                        "head": chain.get("head")},
                              "at": _now().isoformat(timespec="milliseconds")}, self.signer)

    def disclosure_log(self) -> list[dict]:
        return [dict(r) | {"detail": json.loads(r["detail"])}
                for r in self._q("SELECT * FROM disclosures ORDER BY seq DESC")]


class DiscloseIn(BaseModel):
    token: dict
    regulator_signature: str = Field(..., max_length=200)


class ChallengeIn(BaseModel):
    challenge: dict


def create_node_app(node: EvidenceNode):
    """HTTP face of an evidence node, on operator premises: disclosure for regulators, the control plane's custody
    challenge (availability monitoring), and a health check."""
    from fastapi import FastAPI, Request
    from fastapi.responses import JSONResponse

    app = FastAPI(title=f"AIQF evidence node ({node.org_id})", version="0.2.0-dev")
    app.state.node = node

    @app.exception_handler(NodeError)
    async def err(request: Request, exc: NodeError):
        return JSONResponse({"detail": exc.detail, **({"refusal": exc.refusal} if exc.refusal else {})},
                            status_code=exc.status)

    @app.get("/health")
    def health():
        return {"status": "ok", "service": "evidence-node", "operator": node.org_id,
                "operator_key_id": node.signer.current().key_id}

    @app.post("/v1/disclose")
    def disclose(body: DiscloseIn):
        return node.fulfil(body.token, body.regulator_signature)

    @app.post("/v1/custody")
    def custody(body: ChallengeIn):
        return node.custody_proof(body.challenge)

    return app
