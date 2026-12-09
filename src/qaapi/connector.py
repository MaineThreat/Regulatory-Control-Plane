"""Operator-side connector: how an autonomous operation connects to the control plane.

The connector holds the operator's signing key (the control plane never sees it). For each piece of evidence it
salts and commits every field, builds the chained envelope, signs it, submits it, and checks the control plane's
countersigned ingest receipt before moving its head forward.

Transport is any object with ``post(path, json=..., headers=...)`` and ``get(path, headers=...)`` returning a
response with ``status_code`` and ``json()``: an httpx/requests client, FastAPI's TestClient, or ``HttpTransport``.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
import uuid
from datetime import UTC, datetime

from qaapi import proofs
from qaapi.signing import canonical, sha256


class ConnectorError(RuntimeError):
    pass


class _Response:
    def __init__(self, status: int, body: bytes):
        self.status_code, self._body = status, body

    def json(self):
        return json.loads(self._body or b"null")


class HttpTransport:
    """Dependency-free HTTP client for the connector (standard library only)."""

    def __init__(self, base_url: str, timeout: float = 30):
        if not base_url.startswith(("https://", "http://127.0.0.1", "http://localhost")):
            raise ConnectorError("the control plane must be reached over HTTPS (plain HTTP only on loopback)")
        self.base, self.timeout = base_url.rstrip("/"), timeout

    def _send(self, method: str, path: str, body=None, headers=None) -> _Response:
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(self.base + path, data=data, method=method,  # noqa: S310 - scheme checked above
                                     headers={"Content-Type": "application/json", **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:  # nosec B310 - scheme checked in __init__
                return _Response(r.status, r.read())
        except urllib.error.HTTPError as e:
            return _Response(e.code, e.read())

    def post(self, path, json=None, headers=None):
        return self._send("POST", path, json, headers)

    def get(self, path, headers=None):
        return self._send("GET", path, None, headers)


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


class OperatorConnector:
    def __init__(self, transport, api_key: str, org_id: str, signer, cp_public=None, node=None):
        """``node``: the operator's EvidenceNode for operator-hosted operations. Content then stays on the node
        and only the signed envelope (the seal) goes to the control plane."""
        self.t, self.org_id, self.signer, self.cp_public, self.node = transport, org_id, signer, cp_public, node
        self.hosted: set[str] = set()  # operations in operator custody
        self.h = {"X-API-Key": api_key}
        self._heads: dict[str, tuple[int, str]] = {}

    def _call(self, method: str, path: str, body=None):
        r = self.t.post(path, json=body, headers=self.h) if method == "POST" else self.t.get(path, headers=self.h)
        if r.status_code >= 400:
            raise ConnectorError(f"{method} {path} -> {r.status_code}: {r.json()}")
        return r.json()

    def head(self, operation_id: str) -> tuple[int, str]:
        if operation_id not in self._heads:
            op = self._call("GET", f"/v1/registry/operations/{operation_id}")
            self._heads[operation_id] = (op["records"], op["head"])
        return self._heads[operation_id]

    def register_operation(self, operation_id: str, name: str, **kw) -> dict:
        if kw.get("custody") == "operator" and self.node is None:
            raise ConnectorError("operator custody needs an EvidenceNode on this connector")
        op = self._call("POST", "/v1/operations", {"operation_id": operation_id, "name": name, **kw})
        if op.get("custody") == "operator":
            self.hosted.add(operation_id)
        return op

    def use_operation(self, operation_id: str) -> dict:
        """Resume work on an operation registered earlier (learns its head and custody)."""
        op = self._call("GET", f"/v1/registry/operations/{operation_id}")
        self._heads[operation_id] = (op["records"], op["head"])
        if op.get("custody") == "operator":
            if self.node is None:
                raise ConnectorError(f"{operation_id} is operator-hosted: attach the EvidenceNode")
            self.hosted.add(operation_id)
        return op

    @staticmethod
    def preview_coverage(scope: dict, frameworks: list[str]) -> dict:
        """Before signing a grant: which requirements could the regulator assess under this scope?"""
        from qaapi import assessment, mapping

        return assessment.coverage(mapping.load(), scope, frameworks)

    def submit(self, operation_id: str, record_type: str, fields: dict, *, refs: list[str] | None = None,
               occurred_at: str | None = None, record_id: str | None = None) -> dict:
        """Commit, sign and submit one record; returns the control plane's verified ingest receipt."""
        seq, prev = self.head(operation_id)
        salts, _, commitment = proofs.commit(fields)
        env = proofs.make_envelope(record_id=record_id or f"rec-{uuid.uuid4().hex[:16]}", org_id=self.org_id,
                                   operation_id=operation_id, record_type=record_type,
                                   occurred_at=occurred_at or _now(), refs=refs or [], seq=seq + 1, prev=prev,
                                   commitment=commitment)
        h = proofs.envelope_hash(env)
        s = self.signer.current()
        sig = s.sign(bytes.fromhex(h))
        hosted = self.node is not None and operation_id in self.hosted
        if hosted:
            self.node.store(env, sig, s.key_id, fields, salts)  # content first, on the operator's own premises
        try:
            ingest = self._call("POST", f"/v1/operations/{operation_id}/records", {
                "envelope": env, "operator_signature": sig, "operator_key_id": s.key_id,
                **({} if hosted else {"fields": fields, "salts": salts})})
        except ConnectorError:
            if hosted:
                self.node.discard(env["record_id"])
            raise
        st = ingest["statement"]
        if st["envelope_hash"] != h or st["record_id"] != env["record_id"]:
            raise ConnectorError("control plane acknowledged a different record than the one submitted")
        if self.cp_public is not None and not proofs.verify_signed(ingest, self.cp_public):
            raise ConnectorError("control plane ingest receipt signature is invalid")
        if hosted:
            self.node.mark_sealed(env["record_id"])
        self._heads[operation_id] = (seq + 1, h)
        return ingest

    def grant(self, *, grant_id: str | None = None, regulator_org: str, operation_id: str, purpose: str,
              legal_basis: str, scope: dict, data_from: str, data_to: str, valid_from: str, valid_until: str,
              random_audit: bool = True) -> dict:
        """Sign and register disclosure terms for a regulator."""
        terms = {"format": proofs.GRANT_FORMAT, "grant_id": grant_id or f"grant-{uuid.uuid4().hex[:12]}",
                 "operator_org": self.org_id, "regulator_org": regulator_org, "operation_id": operation_id,
                 "purpose": purpose, "legal_basis": legal_basis, "scope": scope, "data_from": data_from,
                 "data_to": data_to, "valid_from": valid_from, "valid_until": valid_until, "random_audit": random_audit}
        s = self.signer.current()
        g = self._call("POST", "/v1/grants", {"terms": terms, "operator_signature": s.sign(
            bytes.fromhex(sha256(canonical(terms)))), "operator_key_id": s.key_id})
        if self.node is not None:
            self.node.add_grant(terms)  # the node enforces the grant independently of the control plane
        return g

    def revoke_grant(self, grant_id: str, reason: str) -> dict:
        if self.node is not None:
            self.node.revoke_grant(grant_id)
        return self._call("POST", f"/v1/grants/{grant_id}/revoke", {"reason": reason})

    # ------------------------------------------------------------------ certification
    def commit_to_access(self, operation_id: str, evidence_latency_hours: int = 24,
                         commitment_id: str | None = None) -> dict:
        """Sign the certification agreement: live query, selective disclosure, decision-pathway trace and unannounced
        audits; an evidence node reachable at all times (operator custody); non-disclosure of authorised evidence is
        a breach; evidence sealed within ``evidence_latency_hours`` of the event."""
        statement = {"format": "aiqf-cp-access-commitment/2",
                     "commitment_id": commitment_id or f"com-{uuid.uuid4().hex[:12]}", "operator_org": self.org_id,
                     "operation_id": operation_id, "live_query": True, "selective_disclosure": True,
                     "decision_pathway_trace": True, "unannounced_audits": True,
                     "continuous_node_availability": True, "nondisclosure_is_breach": True,
                     "evidence_latency_hours": evidence_latency_hours, "made_at": _now()}
        s = self.signer.current()
        return self._call("POST", f"/v1/operations/{operation_id}/commitments", {
            "statement": statement, "operator_signature": s.sign(bytes.fromhex(sha256(canonical(statement)))),
            "operator_key_id": s.key_id})

    def certification_preview(self, operation_id: str) -> dict:
        return self._call("GET", f"/v1/operations/{operation_id}/certification")

    def request_certificate(self, operation_id: str) -> dict:
        cert = self._call("POST", f"/v1/operations/{operation_id}/certificate")
        if self.cp_public is not None and not proofs.verify_signed(cert["certificate"], self.cp_public):
            raise ConnectorError("certificate is not signed by the control plane")
        return cert
