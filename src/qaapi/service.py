"""The regulatory control plane: registry, evidence ingest, disclosure grants, live query, traces, compliance and
random audits.

Parties
  * the control plane (this service) - custodian and notary: verifies and countersigns what operators submit,
    enforces disclosure grants, logs every access, signs audit reports;
  * operators - organisations running autonomous operations; they submit signed evidence records and grant
    regulators scoped, purpose-bound access to them;
  * regulators - query, trace and audit within the grants they hold, at any time, without notice.

Trust model (docs/controlplane/architecture.md): the control plane cannot forge or alter an operator's evidence
(every record is operator-signed and chained), and an operator cannot rewrite evidence once the control plane has
countersigned it (every ingest is countersigned and later records chain to it). A regulator can check each
disclosure against the operator's public key without trusting the control plane. Confidentiality of withheld
fields DOES rely on the control plane, which holds the full records; see the limitations in that document.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from qaapi import assessment, proofs
from qaapi import mapping as mapping_mod
from qaapi.paths import digest, new_key
from qaapi.signing import canonical, key_id, sha256, verify

CONTROL_PLANE_ORG = "control-plane"
ROLES = {
    "cp_admin": ("control_plane", {"participants.manage", "registry.read"}),
    "operator_admin": ("operator", {"registry.read", "operations.manage", "records.submit", "grants.manage",
                                    "access_log.read", "compliance.read", "certification.manage"}),
    "operator_agent": ("operator", {"registry.read", "records.submit"}),
    "regulator": ("regulator", {"registry.read", "disclosure.query", "audits.run", "access_log.read",
                                "compliance.read"}),
}
MAX_QUERY = 500
MAX_SAMPLE = 200

SCHEMA = """
CREATE TABLE IF NOT EXISTS participants (
  org_id TEXT PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL, jurisdiction TEXT, registered_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS participant_keys (
  key_id TEXT PRIMARY KEY, org_id TEXT NOT NULL, public_pem TEXT NOT NULL, activated_at TEXT NOT NULL,
  compromised_after TEXT, reason TEXT);
CREATE TABLE IF NOT EXISTS credentials (
  sha256 TEXT PRIMARY KEY, cred_id TEXT NOT NULL UNIQUE, org_id TEXT NOT NULL, role TEXT NOT NULL,
  actor TEXT NOT NULL, created_at TEXT NOT NULL, expires TEXT, revoked_at TEXT);
CREATE TABLE IF NOT EXISTS operations (
  operation_id TEXT PRIMARY KEY, org_id TEXT NOT NULL, name TEXT NOT NULL, sector TEXT, autonomy_level TEXT,
  jurisdictions TEXT NOT NULL, frameworks TEXT NOT NULL, description TEXT, registered_at TEXT NOT NULL,
  industries TEXT NOT NULL DEFAULT '[]', custody TEXT NOT NULL DEFAULT 'control_plane', evidence_endpoint TEXT);
CREATE TABLE IF NOT EXISTS records (
  gseq INTEGER PRIMARY KEY AUTOINCREMENT, record_id TEXT NOT NULL UNIQUE, org_id TEXT NOT NULL,
  operation_id TEXT NOT NULL, record_type TEXT NOT NULL, occurred_at TEXT NOT NULL, seq INTEGER NOT NULL,
  envelope TEXT NOT NULL, envelope_hash TEXT NOT NULL, operator_signature TEXT NOT NULL,
  operator_key_id TEXT NOT NULL, ingest TEXT NOT NULL, UNIQUE (operation_id, seq));
CREATE INDEX IF NOT EXISTS records_by_type ON records (operation_id, record_type, occurred_at);
CREATE TABLE IF NOT EXISTS record_refs (record_id TEXT NOT NULL, ref_id TEXT NOT NULL, PRIMARY KEY (record_id, ref_id));
CREATE INDEX IF NOT EXISTS refs_inbound ON record_refs (ref_id);
CREATE TABLE IF NOT EXISTS vault (record_id TEXT PRIMARY KEY, fields TEXT NOT NULL, salts TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS grants (
  grant_id TEXT PRIMARY KEY, operator_org TEXT NOT NULL, regulator_org TEXT NOT NULL, operation_id TEXT NOT NULL,
  terms TEXT NOT NULL, terms_hash TEXT NOT NULL, operator_signature TEXT NOT NULL, operator_key_id TEXT NOT NULL,
  registered_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS grant_revocations (
  grant_id TEXT PRIMARY KEY, revoked_at TEXT NOT NULL, revoked_by TEXT NOT NULL, reason TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS access_log (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, access_id TEXT NOT NULL UNIQUE, at TEXT NOT NULL,
  requester_org TEXT NOT NULL, operator_org TEXT, body TEXT NOT NULL, prev_hash TEXT NOT NULL,
  entry_hash TEXT NOT NULL, signature TEXT NOT NULL, key_id TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audits (
  audit_id TEXT PRIMARY KEY, regulator_org TEXT NOT NULL, operator_org TEXT NOT NULL, operation_id TEXT NOT NULL,
  opened_at TEXT NOT NULL, report TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_filings (
  audit_id TEXT PRIMARY KEY, filed_at TEXT NOT NULL, filing TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS access_commitments (
  commitment_id TEXT PRIMARY KEY, operator_org TEXT NOT NULL, operation_id TEXT NOT NULL, statement TEXT NOT NULL,
  statement_hash TEXT NOT NULL, signature TEXT NOT NULL, key_id TEXT NOT NULL, registered_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS commitment_withdrawals (
  commitment_id TEXT PRIMARY KEY, withdrawn_at TEXT NOT NULL, reason TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS compliance_attestations (
  attestation_id TEXT PRIMARY KEY, regulator_org TEXT NOT NULL, operation_id TEXT NOT NULL, grant_id TEXT NOT NULL,
  filed_at TEXT NOT NULL, attestation TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS certificates (
  certificate_id TEXT PRIMARY KEY, operation_id TEXT NOT NULL, operator_org TEXT NOT NULL, issued_at TEXT NOT NULL,
  certificate TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS node_probes (
  probe_id TEXT PRIMARY KEY, operation_id TEXT NOT NULL, at TEXT NOT NULL, outcome TEXT NOT NULL,
  latency_ms INTEGER, detail TEXT NOT NULL, proof TEXT);
CREATE INDEX IF NOT EXISTS probes_by_op ON node_probes (operation_id, at);
CREATE TABLE IF NOT EXISTS certification_violations (
  violation_id TEXT PRIMARY KEY, operation_id TEXT NOT NULL, operator_org TEXT NOT NULL, at TEXT NOT NULL,
  kind TEXT NOT NULL, detail TEXT NOT NULL, evidence TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS violation_resolutions (
  violation_id TEXT PRIMARY KEY, resolved_at TEXT NOT NULL, resolved_by TEXT NOT NULL, reason TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS certificate_events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, certificate_id TEXT NOT NULL, at TEXT NOT NULL, status TEXT NOT NULL,
  reasons TEXT NOT NULL, by TEXT NOT NULL);
"""
APPEND_ONLY = ("records", "record_refs", "vault", "grants", "grant_revocations", "access_log", "audits",
               "audit_filings", "access_commitments", "commitment_withdrawals", "compliance_attestations",
               "certificates", "certificate_events", "node_probes", "certification_violations",
               "violation_resolutions")
CUSTODY = ("control_plane", "operator")
TOKEN_TTL = timedelta(minutes=10)


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


def _t(s: str) -> datetime:
    t = datetime.fromisoformat(s)
    return t if t.tzinfo else t.replace(tzinfo=UTC)


class CPError(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status, self.detail = status, detail


@dataclass(frozen=True)
class Principal:
    org_id: str
    kind: str
    role: str
    actor: str
    cred_id: str

    def can(self, perm: str) -> bool:
        return perm in ROLES[self.role][1]


def load_pem(pem: str) -> Ed25519PublicKey:
    try:
        key = serialization.load_pem_public_key(pem.encode())
    except ValueError as exc:
        raise CPError(400, f"not a PEM public key: {exc}") from None
    if not isinstance(key, Ed25519PublicKey):
        raise CPError(400, "only Ed25519 public keys are accepted")
    return key


class ControlPlane:
    def __init__(self, db_path: str, signer, regmap: mapping_mod.Mapping | None = None, node_transport=None):
        """``node_transport(endpoint)``: how the control plane reaches operators' evidence nodes for availability and
        custody challenges (HTTP by default)."""
        self.signer = signer
        self.node_transport = node_transport
        self.map = regmap or mapping_mod.load()
        self._lock = threading.RLock()
        self.db = sqlite3.connect(db_path, check_same_thread=False, isolation_level=None, timeout=30)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA + "".join(
            f"CREATE TRIGGER IF NOT EXISTS {t}_no_update BEFORE UPDATE ON {t} "
            f"BEGIN SELECT RAISE(ABORT, '{t} is append-only'); END;"
            f"CREATE TRIGGER IF NOT EXISTS {t}_no_delete BEFORE DELETE ON {t} "
            f"BEGIN SELECT RAISE(ABORT, '{t} is append-only'); END;" for t in APPEND_ONLY))
        cols = {r[1] for r in self.db.execute("PRAGMA table_info(operations)")}
        for col, ddl in (("industries", "TEXT NOT NULL DEFAULT '[]'"),
                         ("custody", "TEXT NOT NULL DEFAULT 'control_plane'"), ("evidence_endpoint", "TEXT")):
            if col not in cols:  # stores created by 0.2-dev before operator-hosted custody
                self.db.execute(f"ALTER TABLE operations ADD COLUMN {col} {ddl}")
        with self._tx():
            if not self._one("SELECT 1 FROM participants WHERE org_id=?", CONTROL_PLANE_ORG):
                self.db.execute("INSERT INTO participants VALUES (?,?,?,?,?)",
                                (CONTROL_PLANE_ORG, "control_plane", "Regulatory control plane", None, _now()))
            self._add_key(CONTROL_PLANE_ORG, signer.public_pem().decode(), "1970-01-01T00:00:00+00:00")

    # ------------------------------------------------------------------ plumbing
    def _tx(self):
        cp = self

        class Tx:
            def __enter__(self):
                cp._lock.acquire()
                cp.db.execute("BEGIN IMMEDIATE")

            def __exit__(self, et, ev, tb):
                try:
                    cp.db.execute("ROLLBACK" if et else "COMMIT")
                finally:
                    cp._lock.release()
                return False

        return Tx()

    def _one(self, sql: str, *args):
        with self._lock:
            return self.db.execute(sql, args).fetchone()

    def _all(self, sql: str, *args):
        with self._lock:
            return self.db.execute(sql, args).fetchall()

    @staticmethod
    def _need(p: Principal, perm: str) -> None:
        if not p.can(perm):
            raise CPError(403, f"role {p.role} may not {perm}")

    # ------------------------------------------------------------------ participants, keys, credentials
    def _add_key(self, org_id: str, pem: str, at: str | None = None) -> str:
        kid = key_id(load_pem(pem))
        self.db.execute("INSERT OR IGNORE INTO participant_keys VALUES (?,?,?,?,?,?)",
                        (kid, org_id, pem, at or _now(), None, None))
        return kid

    def register_participant(self, p: Principal | None, org_id: str, kind: str, name: str, public_pem: str,
                             jurisdiction: str | None = None) -> dict:
        if p is not None:
            self._need(p, "participants.manage")
        if kind not in ("operator", "regulator"):
            raise CPError(400, "kind must be operator or regulator")
        if not org_id or not org_id.replace("-", "").replace("_", "").isalnum() or len(org_id) > 64:
            raise CPError(400, "org_id must be 1-64 letters, digits, - or _")
        with self._tx():
            if self.db.execute("SELECT 1 FROM participants WHERE org_id=?", (org_id,)).fetchone():
                raise CPError(409, f"participant {org_id} already registered")
            self.db.execute("INSERT INTO participants VALUES (?,?,?,?,?)", (org_id, kind, name, jurisdiction, _now()))
            kid = self._add_key(org_id, public_pem)
        return {"org_id": org_id, "kind": kind, "name": name, "jurisdiction": jurisdiction, "key_id": kid}

    def add_key(self, p: Principal, org_id: str, public_pem: str) -> str:
        self._need(p, "participants.manage")
        with self._tx():
            return self._add_key(org_id, public_pem)

    def revoke_key(self, p: Principal, kid: str, compromised_after: str, reason: str) -> None:
        self._need(p, "participants.manage")
        _t(compromised_after)
        with self._tx():
            if self.db.execute("UPDATE participant_keys SET compromised_after=?, reason=? WHERE key_id=?",
                               (compromised_after, reason, kid)).rowcount != 1:
                raise CPError(404, f"no key {kid}")

    def issue_credential(self, p: Principal | None, org_id: str, role: str, actor: str,
                         expires: str | None = None) -> tuple[str, dict]:
        """Returns (plaintext key, entry). Only the hash is stored. ``p`` None = bootstrap by the host operator."""
        if p is not None:
            self._need(p, "participants.manage")
        part = self._one("SELECT kind FROM participants WHERE org_id=?", org_id)
        if part is None:
            raise CPError(404, f"no participant {org_id}")
        if role not in ROLES or ROLES[role][0] != part["kind"]:
            raise CPError(400, f"role {role} is not valid for a {part['kind']}")
        key = new_key()
        cred_id = f"{role}-{uuid.uuid4().hex[:8]}"
        with self._tx():
            self.db.execute("INSERT INTO credentials VALUES (?,?,?,?,?,?,?,?)",
                            (digest(key), cred_id, org_id, role, actor, _now(), expires, None))
        return key, {"cred_id": cred_id, "org_id": org_id, "role": role, "actor": actor, "expires": expires}

    def revoke_credential(self, p: Principal, cred_id: str) -> None:
        self._need(p, "participants.manage")
        with self._tx():
            if self.db.execute("UPDATE credentials SET revoked_at=? WHERE cred_id=? AND revoked_at IS NULL",
                               (_now(), cred_id)).rowcount != 1:
                raise CPError(404, f"no active credential {cred_id}")

    def authenticate(self, presented: str) -> Principal:
        if not presented or len(presented) > 256:
            raise CPError(401, "missing or invalid credential")
        r = self._one("SELECT c.*, p.kind FROM credentials c JOIN participants p USING (org_id) WHERE sha256=?",
                      digest(presented))
        if r is None or r["revoked_at"] or (r["expires"] and r["expires"] < datetime.now(UTC).date().isoformat()):
            raise CPError(401, "missing or invalid credential")
        return Principal(r["org_id"], r["kind"], r["role"], r["actor"], r["cred_id"])

    def public_key(self, kid: str) -> Ed25519PublicKey | None:
        r = self._one("SELECT public_pem FROM participant_keys WHERE key_id=?", kid)
        return None if r is None else load_pem(r["public_pem"])

    def _key_ok(self, org_id: str, kid: str, at: str) -> Ed25519PublicKey:
        r = self._one("SELECT * FROM participant_keys WHERE key_id=?", kid)
        if r is None or r["org_id"] != org_id:
            raise CPError(400, f"key {kid} is not registered to {org_id}")
        if _t(at) < _t(r["activated_at"]):
            raise CPError(400, f"key {kid} was not yet active")
        if r["compromised_after"] and _t(at) >= _t(r["compromised_after"]):
            raise CPError(400, f"key {kid} is revoked as compromised ({r['reason']})")
        return load_pem(r["public_pem"])

    def participants(self) -> list[dict]:
        out = []
        for r in self._all("SELECT * FROM participants ORDER BY org_id"):
            keys = [dict(k) for k in self._all("SELECT key_id, public_pem, activated_at, compromised_after, reason "
                                               "FROM participant_keys WHERE org_id=?", r["org_id"])]
            out.append(dict(r) | {"keys": keys})
        return out

    # ------------------------------------------------------------------ operations registry
    def register_operation(self, p: Principal, operation_id: str, name: str, *, sector: str = "",
                           autonomy_level: str = "", jurisdictions: list[str] | None = None,
                           frameworks: list[str] | None = None, description: str = "",
                           industries: list[str] | None = None, custody: str = "control_plane",
                           evidence_endpoint: str | None = None) -> dict:
        """``custody``: "control_plane" (the control plane keeps the content in its vault) or "operator" (the
        operator keeps the content on its evidence node at ``evidence_endpoint``; the control plane keeps seals
        only). ``frameworks`` defaults to the union of the industry profiles."""
        self._need(p, "operations.manage")
        industries = industries or []
        bad = [i for i in industries if i not in self.map.industries]
        if bad:
            raise CPError(400, f"unknown industries {bad}; see /v1/mapping")
        frameworks = frameworks or self.map.frameworks_for(industries)
        unknown = [f for f in frameworks if f not in self.map.frameworks]
        if unknown:
            raise CPError(400, f"unknown frameworks {unknown}; see /v1/mapping")
        if custody not in CUSTODY:
            raise CPError(400, f"custody must be one of {CUSTODY}")
        if custody == "operator":
            if not evidence_endpoint or not evidence_endpoint.startswith(
                    ("https://", "http://127.0.0.1", "http://localhost", "local:")):
                raise CPError(400, "operator custody needs an https evidence_endpoint (the operator's evidence node)")
        elif evidence_endpoint:
            raise CPError(400, "evidence_endpoint applies to operator custody only")
        with self._tx():
            if self.db.execute("SELECT 1 FROM operations WHERE operation_id=?", (operation_id,)).fetchone():
                raise CPError(409, f"operation {operation_id} already registered")
            self.db.execute("INSERT INTO operations (operation_id, org_id, name, sector, autonomy_level, jurisdictions, "
                            "frameworks, description, registered_at, industries, custody, evidence_endpoint) "
                            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                            (operation_id, p.org_id, name, sector, autonomy_level, json.dumps(jurisdictions or []),
                             json.dumps(frameworks), description, _now(), json.dumps(industries), custody,
                             evidence_endpoint))
        return self.operation(operation_id)

    def operation(self, operation_id: str) -> dict:
        r = self._one("SELECT o.*, p.name AS operator_name FROM operations o JOIN participants p USING (org_id) "
                      "WHERE operation_id=?", operation_id)
        if r is None:
            raise CPError(404, f"no operation {operation_id}")
        d = dict(r) | {"jurisdictions": json.loads(r["jurisdictions"]), "frameworks": json.loads(r["frameworks"]),
                       "industries": json.loads(r["industries"])}
        seq, head = self.head(operation_id)
        return d | {"records": seq, "head": head}

    def registry(self) -> list[dict]:
        """The public registry: which operations are connected, by whom, under which frameworks."""
        return [self.operation(r["operation_id"]) for r in self._all("SELECT operation_id FROM operations ORDER BY 1")]

    # ------------------------------------------------------------------ evidence ingest
    def head(self, operation_id: str) -> tuple[int, str]:
        r = self._one("SELECT seq, envelope_hash FROM records WHERE operation_id=? ORDER BY seq DESC LIMIT 1",
                      operation_id)
        return (0, proofs.GENESIS) if r is None else (r["seq"], r["envelope_hash"])

    def submit(self, p: Principal, operation_id: str, sub: dict) -> dict:
        """Verify and countersign one operator-signed record. Returns the control plane's signed ingest receipt."""
        self._need(p, "records.submit")
        op = self._one("SELECT org_id, custody FROM operations WHERE operation_id=?", operation_id)
        if op is None:
            raise CPError(404, f"no operation {operation_id}")
        if op["org_id"] != p.org_id:
            raise CPError(403, "operators may only submit evidence for their own operations")
        hosted = op["custody"] == "operator"
        env, fields, salts = sub.get("envelope") or {}, sub.get("fields") or {}, sub.get("salts") or {}
        if hosted and (fields or salts):
            raise CPError(400, "this operation is operator-hosted: submit the signed envelope only, never content")
        if env.get("format") != proofs.RECORD_FORMAT or set(env) != set(proofs.ENVELOPE_KEYS):
            raise CPError(400, "envelope is not an aiqf-cp-record/1 header")
        if env["org_id"] != p.org_id or env["operation_id"] != operation_id:
            raise CPError(400, "envelope org/operation does not match the submitting operator and path")
        rtype = env["record_type"]
        if rtype not in self.map.record_types:
            raise CPError(400, f"unknown record type {rtype}")
        extra = set(fields) - set(self.map.fields_of(rtype))
        if extra:
            raise CPError(400, f"fields {sorted(extra)} are not defined for {rtype}")
        if set(salts) != set(fields):
            raise CPError(400, "every field needs exactly one salt")
        if not hosted and not fields:
            raise CPError(400, "this operation is in control-plane custody: submit fields and salts")
        try:
            _t(env["occurred_at"])
        except (TypeError, ValueError):
            raise CPError(400, "occurred_at must be an ISO-8601 time") from None
        if env["refs"] != sorted(set(env["refs"])):
            raise CPError(400, "refs must be sorted and unique")
        if not hosted and proofs.commit(fields, salts)[2] != env["commitment"]:
            raise CPError(400, "fields and salts do not reproduce the envelope's commitment")
        if hosted and not (isinstance(env["commitment"], str) and len(env["commitment"]) == 64):
            raise CPError(400, "commitment must be a SHA-256 hex digest")
        h = proofs.envelope_hash(env)
        received = _now()
        pub = self._key_ok(p.org_id, sub.get("operator_key_id", ""), received)
        if not verify(pub, bytes.fromhex(h), sub.get("operator_signature", "")):
            raise CPError(400, "operator signature over the envelope is invalid")
        with self._tx():
            seq, head = self.head(operation_id)
            if env["seq"] != seq + 1 or env["prev"] != head:
                raise CPError(409, f"chain conflict: expected seq {seq + 1} after {head[:12]}…, "
                                   f"got seq {env['seq']} after {str(env['prev'])[:12]}…")
            if self.db.execute("SELECT 1 FROM records WHERE record_id=?", (env["record_id"],)).fetchone():
                raise CPError(409, f"record {env['record_id']} already exists")
            for ref in env["refs"]:
                r = self.db.execute("SELECT operation_id FROM records WHERE record_id=?", (ref,)).fetchone()
                if r is None or r["operation_id"] != operation_id:
                    raise CPError(400, f"ref {ref} is not an earlier record of this operation")
            ingest = proofs.signed({"format": proofs.INGEST_FORMAT, "record_id": env["record_id"],
                                    "operation_id": operation_id, "seq": env["seq"], "envelope_hash": h,
                                    "ingested_at": received}, self.signer)
            self.db.execute("INSERT INTO records (record_id, org_id, operation_id, record_type, occurred_at, seq, "
                            "envelope, envelope_hash, operator_signature, operator_key_id, ingest) "
                            "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                            (env["record_id"], p.org_id, operation_id, rtype, env["occurred_at"], env["seq"],
                             canonical(env).decode(), h, sub["operator_signature"], sub["operator_key_id"],
                             json.dumps(ingest)))
            self.db.executemany("INSERT INTO record_refs VALUES (?,?)", [(env["record_id"], r) for r in env["refs"]])
            if not hosted:
                self.db.execute("INSERT INTO vault VALUES (?,?,?)",
                                (env["record_id"], canonical(fields).decode(), canonical(salts).decode()))
        return ingest

    def checkpoint(self, operation_id: str) -> dict:
        """A signed head for the operation: publish it and the operator can never rewrite anything before it."""
        self.operation(operation_id)
        seq, head = self.head(operation_id)
        return proofs.signed({"format": proofs.CHECKPOINT_FORMAT, "operation_id": operation_id, "seq": seq,
                              "head": head, "at": _now()}, self.signer)

    def verify_operation(self, operation_id: str) -> dict:
        """Recheck every record of the operation: envelope hash, chain link, operator signature, the control
        plane's ingest countersignature and - in control-plane custody - the commitment over the vaulted fields.
        In operator custody the content is checked by whoever receives a disclosure, against these seals."""
        custodial = self.operation(operation_id)["custody"] == "control_plane"
        prev, n = proofs.GENESIS, 0
        for r in self._all("SELECT r.*, v.fields, v.salts FROM records r LEFT JOIN vault v USING (record_id) "
                           "WHERE operation_id=? ORDER BY seq", operation_id):
            env = json.loads(r["envelope"])
            problems = []
            h = proofs.envelope_hash(env)
            if h != r["envelope_hash"]:
                problems.append("envelope altered")
            if env["prev"] != prev or env["seq"] != n + 1:
                problems.append("chain link broken")
            if custodial and r["fields"] is None:
                problems.append("content missing from the vault")
            elif custodial and proofs.commit(json.loads(r["fields"]), json.loads(r["salts"]))[2] != env["commitment"]:
                problems.append("stored fields do not match the signed commitment")
            pub = self.public_key(r["operator_key_id"])
            if pub is None or not verify(pub, bytes.fromhex(h), r["operator_signature"]):
                problems.append("operator signature invalid")
            ingest = json.loads(r["ingest"])
            cp_pub = self.public_key(ingest.get("key_id", ""))
            if cp_pub is None or not proofs.verify_signed(ingest, cp_pub) or ingest["statement"]["envelope_hash"] != h:
                problems.append("control-plane ingest countersignature invalid")
            if problems:
                return {"valid": False, "records": n, "broken_at": env.get("record_id"), "problems": problems}
            prev, n = h, n + 1
        return {"valid": True, "records": n, "head": prev, "content_checked": custodial}

    # ------------------------------------------------------------------ disclosure grants
    def create_grant(self, p: Principal, terms: dict, signature: str, kid: str) -> dict:
        """Register operator-signed grant terms. The grant is the legal and technical scope of a regulator's access."""
        self._need(p, "grants.manage")
        need = {"format", "grant_id", "operator_org", "regulator_org", "operation_id", "purpose", "legal_basis",
                "scope", "data_from", "data_to", "valid_from", "valid_until", "random_audit"}
        if terms.get("format") != proofs.GRANT_FORMAT or set(terms) != need:
            raise CPError(400, f"grant terms must be an {proofs.GRANT_FORMAT} document with exactly {sorted(need)}")
        if terms["operator_org"] != p.org_id:
            raise CPError(403, "an operator may only grant access to its own evidence")
        op = self._one("SELECT org_id FROM operations WHERE operation_id=?", terms["operation_id"])
        if op is None or op["org_id"] != p.org_id:
            raise CPError(404, f"no operation {terms['operation_id']} of yours")
        reg = self._one("SELECT kind FROM participants WHERE org_id=?", terms["regulator_org"])
        if reg is None or reg["kind"] != "regulator":
            raise CPError(400, f"{terms['regulator_org']} is not a registered regulator")
        scope = terms["scope"]
        if not isinstance(scope, dict) or not scope:
            raise CPError(400, "scope must map record types to field lists")
        for rtype, flds in scope.items():
            if rtype not in self.map.record_types:
                raise CPError(400, f"unknown record type {rtype} in scope")
            if not isinstance(flds, list) or not flds or any(f != "*" and f not in self.map.fields_of(rtype) for f in flds):
                raise CPError(400, f"scope for {rtype} must be a list of its fields or ['*']")
        for k in ("data_from", "data_to", "valid_from", "valid_until"):
            try:
                _t(terms[k])
            except (TypeError, ValueError):
                raise CPError(400, f"{k} must be an ISO-8601 time") from None
        if _t(terms["valid_until"]) <= _t(terms["valid_from"]) or _t(terms["data_to"]) < _t(terms["data_from"]):
            raise CPError(400, "grant periods must not be empty")
        if not isinstance(terms["random_audit"], bool):
            raise CPError(400, "random_audit must be true or false")
        h = sha256(canonical(terms))
        pub = self._key_ok(p.org_id, kid, _now())
        if not verify(pub, bytes.fromhex(h), signature):
            raise CPError(400, "operator signature over the grant terms is invalid")
        with self._tx():
            if self.db.execute("SELECT 1 FROM grants WHERE grant_id=?", (terms["grant_id"],)).fetchone():
                raise CPError(409, f"grant {terms['grant_id']} already exists")
            self.db.execute("INSERT INTO grants VALUES (?,?,?,?,?,?,?,?,?)",
                            (terms["grant_id"], p.org_id, terms["regulator_org"], terms["operation_id"],
                             canonical(terms).decode(), h, signature, kid, _now()))
        self._log(p, "grant.created", "released", operator_org=p.org_id,
                  detail={"grant_id": terms["grant_id"], "regulator_org": terms["regulator_org"], "terms_hash": h})
        return self.grant(terms["grant_id"])

    def revoke_grant(self, p: Principal, grant_id: str, reason: str) -> dict:
        self._need(p, "grants.manage")
        g = self.grant(grant_id)
        if g["operator_org"] != p.org_id:
            raise CPError(403, "only the granting operator may revoke a grant")
        with self._tx():
            if self.db.execute("SELECT 1 FROM grant_revocations WHERE grant_id=?", (grant_id,)).fetchone():
                raise CPError(409, "grant already revoked")
            self.db.execute("INSERT INTO grant_revocations VALUES (?,?,?,?)", (grant_id, _now(), p.actor, reason))
        self._log(p, "grant.revoked", "released", operator_org=p.org_id, detail={"grant_id": grant_id, "reason": reason})
        self._certification_changed(g["operation_id"])
        return self.grant(grant_id)

    def grant(self, grant_id: str) -> dict:
        r = self._one("SELECT g.*, r.revoked_at, r.reason AS revocation_reason FROM grants g "
                      "LEFT JOIN grant_revocations r USING (grant_id) WHERE grant_id=?", grant_id)
        if r is None:
            raise CPError(404, f"no grant {grant_id}")
        return {"grant_id": r["grant_id"], "operator_org": r["operator_org"], "regulator_org": r["regulator_org"],
                "operation_id": r["operation_id"], "terms": json.loads(r["terms"]), "terms_hash": r["terms_hash"],
                "operator_signature": r["operator_signature"], "operator_key_id": r["operator_key_id"],
                "registered_at": r["registered_at"], "revoked_at": r["revoked_at"],
                "revocation_reason": r["revocation_reason"]}

    def grants(self, p: Principal) -> list[dict]:
        col = {"operator": "operator_org", "regulator": "regulator_org"}.get(p.kind)
        if col is None:
            raise CPError(403, "grants are visible to their operator and regulator only")
        return [self.grant(r["grant_id"]) for r in self._all(f"SELECT grant_id FROM grants WHERE {col}=? "  # nosec B608
                                                             "ORDER BY registered_at", p.org_id)]

    def _use_grant(self, p: Principal, grant_id: str, action: str, perm: str) -> dict:
        """Authorise one regulator action under one grant; a refusal is itself written to the access log."""
        try:
            self._need(p, perm)
            g = self.grant(grant_id)
            if g["regulator_org"] != p.org_id:
                raise CPError(403, "this grant was not issued to your organisation")
            if g["revoked_at"]:
                raise CPError(403, f"grant revoked at {g['revoked_at']}: {g['revocation_reason']}")
            now, t = datetime.now(UTC), g["terms"]
            if not (_t(t["valid_from"]) <= now <= _t(t["valid_until"])):
                raise CPError(403, f"grant valid {t['valid_from']} .. {t['valid_until']}, not now")
            return g
        except CPError as e:
            owner = self._one("SELECT operator_org FROM grants WHERE grant_id=?", grant_id)
            self._log(p, action, "refused", operator_org=owner["operator_org"] if owner else None,
                      detail={"grant_id": grant_id, "reason": e.detail})
            raise

    # ------------------------------------------------------------------ disclosure
    def _record(self, record_id: str) -> sqlite3.Row:
        r = self._one("SELECT r.*, v.fields, v.salts, o.custody FROM records r JOIN operations o USING (operation_id) "
                      "LEFT JOIN vault v USING (record_id) WHERE record_id=?", record_id)
        if r is None:
            raise CPError(404, f"no record {record_id}")
        return r

    def _in_window(self, g: dict, occurred_at: str) -> bool:
        t = g["terms"]
        return _t(t["data_from"]) <= _t(occurred_at) <= _t(t["data_to"])

    @staticmethod
    def _seal(r: sqlite3.Row) -> dict:
        env = json.loads(r["envelope"])
        return {"envelope": env, "envelope_hash": r["envelope_hash"], "operator_signature": r["operator_signature"],
                "operator_key_id": r["operator_key_id"], "ingest": json.loads(r["ingest"])}

    def _proof(self, r: sqlite3.Row, allowed) -> dict:
        env = json.loads(r["envelope"])
        proof = proofs.disclose(env, r["operator_signature"], r["operator_key_id"], json.loads(r["fields"]),
                                json.loads(r["salts"]), allowed)
        return proof | {"ingest": json.loads(r["ingest"])}

    def _token(self, p: Principal, g: dict, purpose: str, record_rows, audit_id: str | None = None,
               where: dict | None = None) -> dict:
        """A signed, short-lived, single-use disclosure token for an operator-hosted operation. Bound to the
        regulator's registered keys (proof of possession) and to the exact grant terms the operator signed."""
        types = sorted({r["record_type"] for r in record_rows})
        keys = [k["public_pem"] for k in self._all("SELECT public_pem FROM participant_keys WHERE org_id=? AND "
                                                   "compromised_after IS NULL", p.org_id)]
        if not keys:
            raise CPError(403, "your organisation has no active signing key to redeem disclosure tokens")
        now = datetime.now(UTC)
        op = self.operation(g["operation_id"])
        return proofs.signed({"format": "aiqf-cp-disclosure-token/1", "token_id": f"tok-{uuid.uuid4().hex}",
                              "grant_id": g["grant_id"], "terms_hash": g["terms_hash"], "regulator_org": p.org_id,
                              "actor": p.actor, "regulator_keys": keys, "operator_org": g["operator_org"],
                              "operation_id": g["operation_id"], "evidence_endpoint": op["evidence_endpoint"],
                              "purpose": purpose, "audit_id": audit_id, "where": where or {},
                              "records": [r["record_id"] for r in record_rows],
                              "scope": {t: g["terms"]["scope"][t] for t in types},
                              "issued_at": now.isoformat(timespec="seconds"),
                              "expires_at": (now + TOKEN_TTL).isoformat(timespec="seconds")}, self.signer)

    def query(self, p: Principal, grant_id: str, *, record_types: list[str] | None = None,
              occurred_from: str | None = None, occurred_to: str | None = None, where: dict | None = None,
              limit: int = 100) -> dict:
        """Live query within one grant. Control-plane custody: every matching record, disclosed within scope, each
        with its proof. Operator custody: the seals of the records in scope and a token to redeem at the operator's
        evidence node; the regulator's client verifies each disclosure against its seal and applies ``where``."""
        g = self._use_grant(p, grant_id, "disclosure.query", "disclosure.query")
        scope = g["terms"]["scope"]
        types = record_types or list(scope)
        try:
            outside = [t for t in types if t not in scope]
            if outside:
                raise CPError(403, f"record types {outside} are outside grant {grant_id}")
            for f in where or {}:
                if not all("*" in scope[t] or f in scope[t] for t in types):
                    raise CPError(403, f"cannot filter on {f}: it is not disclosed to you for every queried type")
            if not 1 <= limit <= MAX_QUERY:
                raise CPError(400, f"limit must be 1..{MAX_QUERY}")
        except CPError as e:
            self._log(p, "disclosure.query", "refused", operator_org=g["operator_org"],
                      detail={"grant_id": grant_id, "reason": e.detail})
            raise
        t = g["terms"]
        lo = max(_t(t["data_from"]), _t(occurred_from)) if occurred_from else _t(t["data_from"])
        hi = min(_t(t["data_to"]), _t(occurred_to)) if occurred_to else _t(t["data_to"])
        rows = self._all("SELECT r.*, v.fields, v.salts FROM records r LEFT JOIN vault v USING (record_id) "
                         f"WHERE operation_id=? AND record_type IN ({','.join('?' * len(types))}) ORDER BY seq",  # nosec B608
                         g["operation_id"], *types)
        rows = [r for r in rows if lo <= _t(r["occurred_at"]) <= hi]
        custody = self.operation(g["operation_id"])["custody"]
        base = {"grant_id": grant_id, "operation_id": g["operation_id"], "custody": custody,
                "checkpoint": self.checkpoint(g["operation_id"])}
        if custody == "operator":
            rows = rows[:limit]
            token = self._token(p, g, "query", rows, where=where)
            receipt = self._log(p, "disclosure.authorised", "released", operator_org=g["operator_org"], detail={
                "grant_id": grant_id, "token_id": token["statement"]["token_id"], "record_types": types,
                "where": where or {}, "window": [lo.isoformat(), hi.isoformat()],
                "authorised": [{"record_id": r["record_id"], "fields": sorted(scope[r["record_type"]])} for r in rows]})
            seals = []
            for r in rows:
                outbound, inbound = self._neighbours(r["record_id"])
                seals.append(self._seal(r) | {"outbound_types": [x["record_type"] for x in outbound],
                                              "inbound_types": [x["record_type"] for x in inbound]})
            return base | {"count": len(rows), "seals": seals, "token": token,
                           "where": where or {}, "access_receipt": receipt}
        out = []
        for r in rows:
            fields = json.loads(r["fields"])
            if any(fields.get(k) != v for k, v in (where or {}).items()):
                continue
            out.append(self._proof(r, scope[r["record_type"]]))
            if len(out) >= limit:
                break
        receipt = self._log(p, "disclosure.query", "released", operator_org=g["operator_org"], detail={
            "grant_id": grant_id, "operation_id": g["operation_id"], "record_types": types, "where": where or {},
            "window": [lo.isoformat(), hi.isoformat()],
            "disclosed": [{"record_id": x["envelope"]["record_id"], "fields": sorted(x["disclosed"])} for x in out]})
        return base | {"count": len(out), "records": out, "access_receipt": receipt}

    # ------------------------------------------------------------------ decision pathway traceability
    def _neighbours(self, record_id: str) -> tuple[list[sqlite3.Row], list[sqlite3.Row]]:
        outbound = self._all("SELECT r.record_id, r.record_type FROM record_refs x JOIN records r "
                             "ON r.record_id = x.ref_id WHERE x.record_id=?", record_id)
        inbound = self._all("SELECT r.record_id, r.record_type FROM record_refs x JOIN records r "
                            "ON r.record_id = x.record_id WHERE x.ref_id=?", record_id)
        return outbound, inbound

    def evaluate_rules(self, record_type: str, record_id: str, fields: dict | None,
                       scope: dict | None = None) -> list[dict]:
        """Pathway rules for one record (shared engine: qaapi.assessment). ``fields`` None = seals
        only (operator custody): rules that need content are returned as pending_disclosure."""
        outbound, inbound = self._neighbours(record_id)
        visible = None if scope is None else scope.get(record_type, [])
        return assessment.rule_results(self.map, record_type, fields, [r["record_type"] for r in outbound],
                                       [r["record_type"] for r in inbound], visible)

    @staticmethod
    def _fields(r: sqlite3.Row) -> dict | None:
        return None if r["fields"] is None else json.loads(r["fields"])

    def trace(self, p: Principal, grant_id: str, record_id: str, depth: int = 2) -> dict:
        """The decision pathway around one record: the records it cites (model certificate, policy, ...) and the
        records that cite it (human oversight, incidents, ...). Records within scope are disclosed with proofs
        (control-plane custody) or authorised by a token (operator custody); the others appear as signed envelopes
        only - the pathway is visible even where its content is not."""
        g = self._use_grant(p, grant_id, "trace", "disclosure.query")
        scope = g["terms"]["scope"]
        root = self._record(record_id)
        if root["operation_id"] != g["operation_id"] or root["record_type"] not in scope or \
                not self._in_window(g, root["occurred_at"]):
            self._log(p, "trace", "refused", operator_org=g["operator_org"],
                      detail={"grant_id": grant_id, "record_id": record_id, "reason": "record outside grant"})
            raise CPError(403, f"record {record_id} is outside grant {grant_id}")
        hosted = root["custody"] == "operator"
        # Directional walk: provenance follows citations backwards (decision -> certificate -> ...), consequences
        # follow them forwards (decision <- human review <- incident). Never sideways through a shared certificate.
        nodes, edges, frontier, seen, in_scope = {}, [], [(record_id, "both")], {record_id}, []
        for level in range(depth + 1):
            nxt = []
            for rid, direction in frontier:
                r = self._record(rid)
                disclosed = r["record_type"] in scope and self._in_window(g, r["occurred_at"])
                node = {"record_id": rid, "record_type": r["record_type"], "occurred_at": r["occurred_at"],
                        "depth": level, "relation": {"both": "root", "out": "provenance", "in": "consequence"}[direction],
                        "disclosed": disclosed}
                if disclosed and not hosted:
                    node["proof"] = self._proof(r, scope[r["record_type"]])
                else:
                    node |= {"envelope": json.loads(r["envelope"]), "operator_signature": r["operator_signature"],
                             "operator_key_id": r["operator_key_id"]}
                    if disclosed:
                        node |= {"envelope_hash": r["envelope_hash"], "ingest": json.loads(r["ingest"])}
                        in_scope.append(r)
                    else:
                        node["withheld_reason"] = ("record type not in grant scope" if r["record_type"] not in scope
                                                   else "outside the grant's data window")
                node["rules"] = self.evaluate_rules(r["record_type"], rid, self._fields(r), scope)
                nodes[rid] = node
                if level == depth:
                    continue
                outbound, inbound = self._neighbours(rid)
                steps = ([(n, "out") for n in outbound] if direction in ("both", "out") else []) + \
                        ([(n, "in") for n in inbound] if direction in ("both", "in") else [])
                for n, d in steps:
                    edges.append({"from": rid, "to": n["record_id"], "relation": "cites"} if d == "out" else
                                 {"from": n["record_id"], "to": rid, "relation": "cites"})
                    if n["record_id"] not in seen:
                        seen.add(n["record_id"])
                        nxt.append((n["record_id"], d))
            frontier = nxt
        edges = [dict(e) for e in {(e["from"], e["to"]): e for e in edges}.values()]
        out = {"root": record_id, "custody": root["custody"], "nodes": list(nodes.values()), "edges": edges}
        if hosted:
            out["token"] = self._token(p, g, "trace", in_scope)
        out["access_receipt"] = self._log(p, "trace", "released", operator_org=g["operator_org"], detail={
            "grant_id": grant_id, "record_id": record_id,
            ("authorised" if hosted else "disclosed"): [
                {"record_id": k, "fields": sorted(scope[v["record_type"]])} for k, v in nodes.items() if v["disclosed"]],
            "envelopes_only": [k for k, v in nodes.items() if not v["disclosed"]],
            **({"token_id": out["token"]["statement"]["token_id"]} if hosted else {})})
        return out

    # ------------------------------------------------------------------ compliance alignment
    def assessment_records(self, operation_id: str, g: dict | None = None) -> list[dict]:
        """Records in the shape the shared assessment engine takes. Content only in control-plane custody."""
        rows = self._all("SELECT r.record_id, r.record_type, r.occurred_at, v.fields FROM records r "
                         "LEFT JOIN vault v USING (record_id) WHERE operation_id=? ORDER BY seq", operation_id)
        refs = self._all("SELECT x.record_id, x.ref_id, a.record_type AS src, b.record_type AS dst FROM record_refs x "
                         "JOIN records a ON a.record_id = x.record_id JOIN records b ON b.record_id = x.ref_id "
                         "WHERE a.operation_id=?", operation_id)
        out_t: dict[str, list[str]] = {}
        in_t: dict[str, list[str]] = {}
        for x in refs:
            out_t.setdefault(x["record_id"], []).append(x["dst"])
            in_t.setdefault(x["ref_id"], []).append(x["src"])
        return [{"record_id": r["record_id"], "record_type": r["record_type"], "occurred_at": r["occurred_at"],
                 "fields": self._fields(r), "outbound_types": out_t.get(r["record_id"], []),
                 "inbound_types": in_t.get(r["record_id"], [])}
                for r in rows if g is None or self._in_window(g, r["occurred_at"])]

    def compliance(self, p: Principal, operation_id: str | None = None, *, grant_id: str | None = None,
                   framework: str | None = None) -> dict:
        """Requirement-by-requirement alignment from evidence. Operators see their full estate; a regulator sees
        it through one grant, where evidence outside the grant is reported as not_disclosed (never as missing).
        In operator custody the control plane evaluates structure and seals only; content-dependent rules are
        pending_disclosure until the regulator's client (or the operator's own node) completes them."""
        self._need(p, "compliance.read")
        scope, g = None, None
        if p.kind == "regulator":
            if not grant_id:
                raise CPError(400, "regulators assess compliance through a grant: pass grant_id")
            g = self._use_grant(p, grant_id, "compliance", "compliance.read")
            operation_id, scope = g["operation_id"], g["terms"]["scope"]
        op = self.operation(operation_id or "")
        if p.kind == "operator" and op["org_id"] != p.org_id:
            raise CPError(403, "operators see compliance for their own operations only")
        frameworks = [framework] if framework else (op["frameworks"] or list(self.map.frameworks))
        if any(f not in self.map.frameworks for f in frameworks):
            raise CPError(400, f"unknown framework {framework}")
        integrity = self.verify_operation(op["operation_id"])
        records = self.assessment_records(op["operation_id"], g)
        res = assessment.assess(self.map, records, frameworks, scope=scope,
                                checks={"chain_integrity": integrity["valid"],
                                        "anchored": integrity["valid"] and integrity["records"] > 0})
        result = {"operation_id": op["operation_id"], "custody": op["custody"], "industries": op["industries"],
                  "view": "regulator" if scope is not None else "operator",
                  "grant_id": grant_id if scope is not None else None, "assessed_at": _now(), **res,
                  "integrity": integrity, "disclaimer": self.map.public()["disclaimer"]}
        if g:
            result["access_receipt"] = self._log(p, "compliance", "released", operator_org=g["operator_org"],
                                                 detail={"grant_id": grant_id, "frameworks": frameworks,
                                                         "summary": res["summary"]})
        return result

    def grant_coverage(self, p: Principal, grant_id: str, frameworks: list[str] | None = None) -> dict:
        """Is this grant enough for the regulator to assess the operation's frameworks? For both parties."""
        g = self.grant(grant_id)
        if p.org_id not in (g["operator_org"], g["regulator_org"]):
            raise CPError(404, f"no grant {grant_id}")
        fw = frameworks or self.operation(g["operation_id"])["frameworks"]
        return {"grant_id": grant_id, **assessment.coverage(self.map, g["terms"]["scope"], fw)}

    # ------------------------------------------------------------------ random audits
    @staticmethod
    def sample(seed: str, population: list[str], n: int) -> list[str]:
        """Deterministic, verifiable sample: rank by SHA-256(seed || record_id), take the first n."""
        return sorted(population, key=lambda rid: sha256(f"{seed}:{rid}".encode()))[:n]

    def audit(self, p: Principal, grant_id: str, *, nonce: str, sample_size: int = 10,
              record_type: str = "decision_receipt") -> dict:
        """An unannounced audit. The sample is fixed by the regulator's nonce and the control plane's deterministic
        Ed25519 signature over the frozen population, so neither side can steer it and anyone can recompute it.
        Operator custody: the report is a signed audit plan (sample, seals, token, structural results); the
        regulator's client redeems the token at the operator's node and files its findings (``file_audit``)."""
        g = self._use_grant(p, grant_id, "audit", "audits.run")
        t, scope = g["terms"], g["terms"]["scope"]
        try:
            if not t["random_audit"]:
                raise CPError(403, f"grant {grant_id} does not permit random audits")
            if record_type not in scope:
                raise CPError(403, f"{record_type} is outside grant {grant_id}")
            if not (8 <= len(nonce) <= 128):
                raise CPError(400, "nonce must be 8-128 characters of the regulator's own randomness")
            if not 1 <= sample_size <= MAX_SAMPLE:
                raise CPError(400, f"sample_size must be 1..{MAX_SAMPLE}")
        except CPError as e:
            self._log(p, "audit", "refused", operator_org=g["operator_org"], detail={"grant_id": grant_id,
                                                                                    "reason": e.detail})
            raise
        audit_id = "aud-" + sha256(canonical({"regulator": p.org_id, "grant": grant_id, "nonce": nonce}))[:16]
        if self._one("SELECT 1 FROM audits WHERE audit_id=?", audit_id):
            raise CPError(409, f"audit {audit_id} already exists: use a fresh nonce")
        rows = [r for r in self._all("SELECT record_id, occurred_at FROM records WHERE operation_id=? AND "
                                     "record_type=? ORDER BY seq", g["operation_id"], record_type)
                if self._in_window(g, r["occurred_at"])]
        population = [r["record_id"] for r in rows]
        checkpoint = self.checkpoint(g["operation_id"])
        seed_statement = {"format": "aiqf-cp-audit-seed/1", "audit_id": audit_id, "grant_id": grant_id,
                          "operation_id": g["operation_id"], "record_type": record_type, "nonce": nonce,
                          "sample_size": sample_size, "population_size": len(population),
                          "population_hash": sha256(canonical(population)),
                          "head": checkpoint["statement"]["head"], "head_seq": checkpoint["statement"]["seq"]}
        seed_signature = self.signer.current().sign(bytes.fromhex(sha256(canonical(seed_statement))))
        seed = sha256(seed_signature.encode())
        chosen = self.sample(seed, population, sample_size)
        custody = self.operation(g["operation_id"])["custody"]
        samples, findings, chosen_rows = [], [], []
        for rid in chosen:
            r = self._record(rid)
            chosen_rows.append(r)
            rules = self.evaluate_rules(record_type, rid, self._fields(r), scope)
            outbound, inbound = self._neighbours(rid)
            for x in rules:
                if x["result"] == "fail":
                    findings.append({"record_id": rid, "rule": x["rule"], "title": x["title"], "detail": x["detail"],
                                     "basis": x["basis"]})
            entry = {"record_id": rid, "rules": rules,
                     "pathway": {"cites": [dict(x) for x in outbound], "cited_by": [dict(x) for x in inbound]}}
            if custody == "operator":
                entry["seal"] = self._seal(r)
            else:
                proof = self._proof(r, scope[record_type])
                ok, probs = proofs.verify_disclosure(proof, self.public_key(r["operator_key_id"]))
                if not ok:
                    findings.append({"record_id": rid, "rule": "PROOF", "title": "disclosure proof failed",
                                     "detail": "; ".join(probs), "basis": "verified"})
                entry |= {"proof": proof, "proof_valid": ok}
            samples.append(entry)
        integrity = self.verify_operation(g["operation_id"])
        if not integrity["valid"]:
            findings.append({"record_id": integrity.get("broken_at"), "rule": "INTEGRITY",
                             "title": "evidence chain integrity", "detail": "; ".join(integrity["problems"]),
                             "basis": "attested"})
        compliance = self.compliance(p, grant_id=grant_id)
        pending = sum(x["result"] == "pending_disclosure" for s_ in samples for x in s_["rules"])
        outcome = "findings" if findings else ("awaiting_disclosure" if custody == "operator" else "no_findings")
        report = {"format": "aiqf-cp-audit-report/1", "audit_id": audit_id, "regulator_org": p.org_id,
                  "auditor": p.actor, "operator_org": g["operator_org"], "operation_id": g["operation_id"],
                  "grant_id": grant_id, "custody": custody, "opened_at": _now(), "notice_given": False,
                  "seed_statement": seed_statement, "seed_signature": seed_signature, "population": population,
                  "sample": chosen, "checkpoint": checkpoint, "integrity": integrity,
                  "results": {"sampled": len(chosen),
                              "proofs_valid": None if custody == "operator" else sum(s_["proof_valid"] for s_ in samples),
                              "rules_pending_disclosure": pending, "findings": len(findings), "outcome": outcome},
                  "findings": findings, "compliance_summary": compliance["summary"],
                  "compliance": [{k: r[k] for k in ("id", "framework", "ref", "status", "problems")}
                                 for r in compliance["requirements"]]}
        if custody == "operator":
            report["token"] = self._token(p, g, "audit", chosen_rows, audit_id)
        signed_report = proofs.signed(report, self.signer)
        with self._tx():
            self.db.execute("INSERT INTO audits VALUES (?,?,?,?,?,?)",
                            (audit_id, p.org_id, g["operator_org"], g["operation_id"], report["opened_at"],
                             json.dumps(signed_report)))
        self._log(p, "audit", "released", operator_org=g["operator_org"], detail={
            "grant_id": grant_id, "audit_id": audit_id, "sample": chosen, "findings": len(findings),
            "report_hash": signed_report["statement_hash"], "custody": custody})
        self._certification_changed(g["operation_id"])
        return signed_report | {"samples": samples}

    def file_audit(self, p: Principal, audit_id: str, findings: dict, fulfilment: dict) -> dict:
        """Close an operator-custody audit: the regulator files its signed findings together with the operator's
        signed fulfilment receipt. The control plane checks both signatures, that the fulfilment answers this
        audit's token and covers exactly its sample with the sealed envelopes, records any record the operator
        did not disclose as a finding, and countersigns the closure. No content reaches the control plane."""
        self._need(p, "audits.run")
        r = self._one("SELECT * FROM audits WHERE audit_id=?", audit_id)
        if r is None or r["regulator_org"] != p.org_id:
            raise CPError(404, f"no audit {audit_id} of yours")
        rep = json.loads(r["report"])
        st = rep["statement"]
        if st["custody"] != "operator":
            raise CPError(400, "only operator-custody audits are completed by filing")
        if self._one("SELECT 1 FROM audit_filings WHERE audit_id=?", audit_id):
            raise CPError(409, "findings already filed for this audit")
        fs = findings.get("statement") or {}
        if fs.get("format") != "aiqf-regulator-audit-findings/1" or fs.get("audit_id") != audit_id or \
                fs.get("report_hash") != rep["statement_hash"]:
            raise CPError(400, "findings must be an aiqf-regulator-audit-findings/1 statement for this report")
        pub = self._key_ok(p.org_id, findings.get("key_id", ""), _now())
        if not proofs.verify_signed(findings, pub):
            raise CPError(400, "regulator signature over the findings is invalid")
        ful = fulfilment.get("statement") or {}
        opk = self._key_ok(st["operator_org"], fulfilment.get("key_id", ""), ful.get("at") or _now())
        if not proofs.verify_signed(fulfilment, opk) or ful.get("token_id") != st["token"]["statement"]["token_id"]:
            raise CPError(400, "fulfilment receipt is not the operator's signed answer to this audit's token")
        seals = {x["record_id"]: x["envelope_hash"]
                 for x in self._all(f"SELECT record_id, envelope_hash FROM records WHERE record_id IN "  # nosec B608
                                    f"({','.join('?' * len(st['sample']))})", *st["sample"])} if st["sample"] else {}
        wrong = [d["record_id"] for d in ful["disclosed"] if seals.get(d["record_id"]) != d["envelope_hash"]]
        if wrong:
            raise CPError(400, f"fulfilment discloses records that do not match their seals: {wrong}")
        disclosed = {d["record_id"] for d in ful["disclosed"]}
        withheld = [rid for rid in st["sample"] if rid not in disclosed]
        cp_findings = [{"record_id": rid, "rule": "NONDISCLOSURE", "title": "sampled record not disclosed by operator",
                        "detail": "absent from the operator's signed fulfilment", "basis": "verified"}
                       for rid in withheld]
        all_findings = st["findings"] + fs.get("findings", []) + cp_findings
        closure = proofs.signed({"format": "aiqf-cp-audit-closure/1", "audit_id": audit_id,
                                 "report_hash": rep["statement_hash"], "findings_hash": findings["statement_hash"],
                                 "fulfilment_hash": fulfilment["statement_hash"], "filed_by": p.actor,
                                 "filed_at": _now(), "withheld_by_operator": withheld,
                                 "findings": len(all_findings),
                                 "outcome": "findings" if all_findings else "no_findings"}, self.signer)
        filing = {"findings": findings, "fulfilment": fulfilment, "closure": closure}
        with self._tx():
            self.db.execute("INSERT INTO audit_filings VALUES (?,?,?)", (audit_id, _now(), json.dumps(filing)))
        self._log(p, "audit.filed", "released", operator_org=st["operator_org"], detail={
            "audit_id": audit_id, "findings": len(all_findings), "withheld_by_operator": withheld,
            "closure_hash": closure["statement_hash"]})
        if withheld:
            self._certification_violation(st["operation_id"], st["operator_org"], "nondisclosure",
                                          f"withheld from audit {audit_id}: {', '.join(withheld)}",
                                          {"audit_report_hash": rep["statement_hash"], "fulfilment": fulfilment,
                                           "closure": closure})
        self._certification_changed(st["operation_id"])
        return filing

    def get_audit(self, p: Principal, audit_id: str) -> dict:
        r = self._one("SELECT * FROM audits WHERE audit_id=?", audit_id)
        if r is None or p.org_id not in (r["regulator_org"], r["operator_org"]):
            raise CPError(404, f"no audit {audit_id}")
        rep = json.loads(r["report"])
        f = self._one("SELECT filing FROM audit_filings WHERE audit_id=?", audit_id)
        return rep | ({"filing": json.loads(f["filing"])} if f else {})

    def audits(self, p: Principal) -> list[dict]:
        return [{k: r[k] for k in ("audit_id", "regulator_org", "operator_org", "operation_id", "opened_at")} |
                {"outcome": self.get_audit(p, r["audit_id"]).get("filing", {}).get("closure", {}).get(
                    "statement", {}).get("outcome") or json.loads(r["report"])["statement"]["results"]["outcome"]}
                for r in self._all("SELECT * FROM audits WHERE regulator_org=? OR operator_org=? ORDER BY opened_at",
                                   p.org_id, p.org_id)]

    @staticmethod
    def verify_audit(signed_report: dict, cp_public) -> tuple[bool, list[str]]:
        """Re-derive an audit's sample from its signed statements: proves the sample was not chosen by hand."""
        problems = []
        if not proofs.verify_signed(signed_report, cp_public):
            problems.append("audit report signature invalid")
        rep = signed_report["statement"]
        seed_st = rep["seed_statement"]
        if not verify(cp_public, bytes.fromhex(sha256(canonical(seed_st))), rep["seed_signature"]):
            problems.append("seed signature invalid")
        if sha256(canonical(rep["population"])) != seed_st["population_hash"]:
            problems.append("population does not match the frozen population hash")
        expect = ControlPlane.sample(sha256(rep["seed_signature"].encode()), rep["population"], seed_st["sample_size"])
        if expect != rep["sample"]:
            problems.append("sample is not the one the seed determines")
        return not problems, problems

    def _certification_violation(self, operation_id: str, operator_org: str, kind: str, detail: str,
                                 evidence: dict) -> None:
        from qaapi import certification

        certification.record_violation(self, operation_id, operator_org, kind, detail, evidence)

    def _certification_changed(self, operation_id: str) -> None:
        """Re-evaluate the operation's current certificates after an event certification depends on."""
        from qaapi import certification

        certification.recheck(self, operation_id)

    # ------------------------------------------------------------------ access transparency log
    def _log(self, p: Principal, action: str, outcome: str, *, operator_org: str | None = None,
             detail: dict | None = None) -> dict:
        """Every access attempt - released or refused - is signed and chained. Operators read the entries about
        their evidence, so they see exactly what was disclosed, to whom, when and under which grant."""
        with self._tx():
            row = self.db.execute("SELECT entry_hash FROM access_log ORDER BY seq DESC LIMIT 1").fetchone()
            prev = row[0] if row else proofs.GENESIS
            body = {"access_id": f"acc-{uuid.uuid4().hex[:16]}", "at": _now(), "requester_org": p.org_id,
                    "actor": p.actor, "role": p.role, "credential": p.cred_id, "action": action, "outcome": outcome,
                    "operator_org": operator_org, "detail": detail or {}, "prev_hash": prev}
            h = sha256(prev.encode() + canonical(body))
            s = self.signer.current()
            sig = s.sign(bytes.fromhex(h))
            self.db.execute("INSERT INTO access_log (access_id, at, requester_org, operator_org, body, prev_hash, "
                            "entry_hash, signature, key_id) VALUES (?,?,?,?,?,?,?,?,?)",
                            (body["access_id"], body["at"], p.org_id, operator_org, canonical(body).decode(), prev, h,
                             sig, s.key_id))
        return body | {"entry_hash": h, "signature": sig, "key_id": s.key_id}

    def access_log(self, p: Principal, limit: int = 200) -> list[dict]:
        self._need(p, "access_log.read")
        rows = self._all("SELECT * FROM access_log WHERE requester_org=? OR operator_org=? ORDER BY seq DESC LIMIT ?",
                         p.org_id, p.org_id, limit)
        return [json.loads(r["body"]) | {"entry_hash": r["entry_hash"], "signature": r["signature"],
                                          "key_id": r["key_id"]} for r in rows]

    def verify_access_log(self, expect: list[str] | None = None) -> dict:
        """Verify the chain. ``expect``: entry hashes from access receipts the caller holds - each must still be in
        the log, which also catches truncation of the newest entries (a chain alone cannot)."""
        prev, n, seen = proofs.GENESIS, 0, set()
        for r in self._all("SELECT * FROM access_log ORDER BY seq"):
            body = json.loads(r["body"])
            h = sha256(r["prev_hash"].encode() + canonical(body))
            pub = self.public_key(r["key_id"])
            if r["prev_hash"] != prev or body["prev_hash"] != prev or h != r["entry_hash"] or pub is None or \
                    not verify(pub, bytes.fromhex(h), r["signature"]):
                return {"valid": False, "entries": n, "broken_at": r["access_id"]}
            prev, n = h, n + 1
            seen.add(h)
        missing = [x for x in expect or [] if x not in seen]
        if missing:
            return {"valid": False, "entries": n, "head": prev, "missing": missing}
        return {"valid": True, "entries": n, "head": prev}
