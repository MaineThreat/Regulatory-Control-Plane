"""HTTP API of the regulatory control plane (a separate service from the operator's governed model API).

    Registry          GET  /v1/registry/operations[/{id}] · GET /v1/registry/participants · GET /v1/mapping
    Operators         POST /v1/operations · POST /v1/operations/{id}/records · GET /v1/operations/{id}/checkpoint
                      POST /v1/grants · POST /v1/grants/{id}/revoke · GET /v1/grants/{id}/coverage
    Regulators        POST /v1/disclosure/query · GET /v1/records/{id}/trace · POST /v1/audits
                      POST /v1/audits/{id}/findings (operator-hosted audits: signed findings + operator fulfilment)
    Both              GET  /v1/grants · GET /v1/operations/{id}/compliance · GET /v1/audits[/{id}] · GET /v1/access-log
    Administration    POST /v1/participants · POST /v1/participants/{org}/credentials
    Certification     POST /v1/operations/{id}/commitments[/withdraw] · GET /v1/operations/{id}/certification
                      POST /v1/operations/{id}/certificate · POST /v1/attestations (regulators)
                      GET  /v1/certificates · POST /v1/certificates/{id}/revoke
                      POST /v1/nondisclosures (regulators) · GET /v1/violations · POST /v1/violations/{id}/resolve
                      GET  /v1/operations/{id}/probes · POST /v1/operations/{id}/probe (evidence-node monitoring)
    Public            GET  /v1/public/certificates/{id}[/badge.svg] · GET /v1/public/keys   (no credential)
    Verification      GET  /v1/control-plane/public-key · GET /v1/access-log/verify · GET /v1/operations/{id}/verify

Every regulator action is authorised by one named grant and written to the signed access log, released or refused.
With QAAPI_PROBE_SECONDS > 0 the service challenges every operator-hosted evidence node on that interval.
"""

from __future__ import annotations

import logging
import os
import threading
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, Header, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
from pydantic import BaseModel, Field

from qaapi import certification
from qaapi.paths import ROOT
from qaapi.service import ControlPlane, CPError, Principal
from qaapi.signing import FileSigner

STATIC = Path(__file__).parent / "static"


class ParticipantIn(BaseModel):
    org_id: str = Field(..., min_length=1, max_length=64)
    kind: str
    name: str = Field(..., min_length=1, max_length=200)
    public_pem: str = Field(..., max_length=2000)
    jurisdiction: str | None = Field(None, max_length=100)


class CredentialIn(BaseModel):
    role: str
    actor: str = Field(..., min_length=1, max_length=200)
    expires: str | None = None


class OperationIn(BaseModel):
    operation_id: str = Field(..., min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    name: str = Field(..., min_length=1, max_length=200)
    sector: str = Field("", max_length=100)
    autonomy_level: str = Field("", max_length=100)
    jurisdictions: list[str] = Field(default_factory=list, max_length=50)
    frameworks: list[str] = Field(default_factory=list, max_length=20)
    description: str = Field("", max_length=2000)
    industries: list[str] = Field(default_factory=list, max_length=20)
    custody: str = "control_plane"
    evidence_endpoint: str | None = Field(None, max_length=500)


class SubmissionIn(BaseModel):
    envelope: dict
    operator_signature: str = Field(..., max_length=200)
    operator_key_id: str = Field(..., max_length=64)
    fields: dict = Field(default_factory=dict)  # empty for operator-hosted operations: seal only
    salts: dict = Field(default_factory=dict)


class FilingIn(BaseModel):
    findings: dict
    fulfilment: dict


class GrantIn(BaseModel):
    terms: dict
    operator_signature: str = Field(..., max_length=200)
    operator_key_id: str = Field(..., max_length=64)


class RevokeIn(BaseModel):
    reason: str = Field(..., min_length=10, max_length=2000)


class CommitmentIn(BaseModel):
    statement: dict
    operator_signature: str = Field(..., max_length=200)
    operator_key_id: str = Field(..., max_length=64)


class AttestationIn(BaseModel):
    attestation: dict


class NondisclosureIn(BaseModel):
    token: dict
    fulfilment: dict | None = None
    refusal: dict | None = None


class QueryIn(BaseModel):
    grant_id: str
    record_types: list[str] | None = None
    occurred_from: str | None = None
    occurred_to: str | None = None
    where: dict | None = None
    limit: int = Field(100, ge=1, le=500)


class AuditIn(BaseModel):
    grant_id: str
    nonce: str = Field(..., min_length=8, max_length=128)
    sample_size: int = Field(10, ge=1, le=200)
    record_type: str = "decision_receipt"


def create_controlplane_app(db_path: str | None = None, signer=None) -> FastAPI:
    db_path = db_path or os.getenv("QAAPI_DB", str(ROOT / "artifacts" / "controlplane.db"))
    if signer is None:
        key = Path(os.getenv("QAAPI_KEY", ROOT / "secrets" / "controlplane" / "controlplane_ed25519.pem"))
        if not key.exists():
            raise RuntimeError(f"No control-plane signing key at {key}: run `qaapi cp init`")
        signer = FileSigner(key)
    if db_path != ":memory:":
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    cp = ControlPlane(db_path, signer)
    interval = float(os.getenv("QAAPI_PROBE_SECONDS", "0"))

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        stop = threading.Event()

        def monitor():
            log = logging.getLogger("qaapi.monitor")
            while not stop.wait(interval):
                try:
                    for r in certification.probe_all(cp):
                        if r["outcome"] != "ok":
                            log.warning("evidence node of %s: %s %s", r["operation_id"], r["outcome"], r["detail"])
                except Exception:  # noqa: BLE001 - the monitor must outlive a bad round
                    log.exception("evidence-node monitoring round failed")

        t = threading.Thread(target=monitor, name="evidence-node-monitor", daemon=True) if interval > 0 else None
        if t:
            t.start()
        yield
        stop.set()

    app = FastAPI(title="AIQF Regulatory Control Plane", version="0.2.0-dev", lifespan=lifespan,
                  description="Live, selectively disclosed, verifiable access to the evidence of autonomous operations.")
    app.state.cp = cp

    @app.exception_handler(CPError)
    async def cp_error(request: Request, exc: CPError):
        return JSONResponse({"detail": exc.detail}, status_code=exc.status)

    def principal(x_api_key: str = Header(default="")) -> Principal:
        return cp.authenticate(x_api_key)

    def need(perm: str):
        def dep(p: Principal = Depends(principal)) -> Principal:
            if not p.can(perm):
                raise CPError(403, f"role {p.role} may not {perm}")
            return p
        return dep

    @app.get("/health")
    def health():
        return {"status": "ok", "service": "regulatory-control-plane", "control_plane_key_id": signer.key_id}

    @app.get("/v1/control-plane/public-key", response_class=PlainTextResponse)
    def public_key():
        return signer.public_pem().decode()

    # ---------------------------------------------------------------- registry
    @app.get("/v1/registry/operations", tags=["registry"])
    def registry(_: Principal = Depends(need("registry.read"))):
        return cp.registry()

    @app.get("/v1/registry/operations/{operation_id}", tags=["registry"])
    def registry_one(operation_id: str, _: Principal = Depends(need("registry.read"))):
        return cp.operation(operation_id)

    @app.get("/v1/registry/participants", tags=["registry"])
    def participants(_: Principal = Depends(need("registry.read"))):
        return cp.participants()

    @app.get("/v1/mapping", tags=["registry"])
    def mapping(_: Principal = Depends(principal)):
        return cp.map.public()

    @app.get("/v1/whoami", tags=["registry"])
    def whoami(p: Principal = Depends(principal)):
        return p.__dict__

    # ---------------------------------------------------------------- administration
    @app.post("/v1/participants", tags=["administration"])
    def add_participant(body: ParticipantIn, p: Principal = Depends(principal)):
        return cp.register_participant(p, body.org_id, body.kind, body.name, body.public_pem, body.jurisdiction)

    @app.post("/v1/participants/{org_id}/credentials", tags=["administration"])
    def add_credential(org_id: str, body: CredentialIn, p: Principal = Depends(principal)):
        key, entry = cp.issue_credential(p, org_id, body.role, body.actor, body.expires)
        return entry | {"api_key": key, "note": "shown once; only its hash is stored"}

    # ---------------------------------------------------------------- operators
    @app.post("/v1/operations", tags=["operators"])
    def add_operation(body: OperationIn, p: Principal = Depends(principal)):
        return cp.register_operation(p, body.operation_id, body.name, sector=body.sector,
                                     autonomy_level=body.autonomy_level, jurisdictions=body.jurisdictions,
                                     frameworks=body.frameworks, description=body.description,
                                     industries=body.industries, custody=body.custody,
                                     evidence_endpoint=body.evidence_endpoint)

    @app.post("/v1/operations/{operation_id}/records", tags=["operators"])
    def submit(operation_id: str, body: SubmissionIn, p: Principal = Depends(principal)):
        return cp.submit(p, operation_id, body.model_dump())

    @app.get("/v1/operations/{operation_id}/checkpoint", tags=["verification"])
    def checkpoint(operation_id: str, _: Principal = Depends(need("registry.read"))):
        return cp.checkpoint(operation_id)

    @app.get("/v1/operations/{operation_id}/verify", tags=["verification"])
    def verify_operation(operation_id: str, p: Principal = Depends(principal)):
        op = cp.operation(operation_id)
        if p.org_id != op["org_id"] and p.kind != "control_plane":
            raise CPError(403, "regulators verify through disclosures and audits; operators verify their own")
        return cp.verify_operation(operation_id)

    @app.post("/v1/grants", tags=["grants"])
    def add_grant(body: GrantIn, p: Principal = Depends(principal)):
        return cp.create_grant(p, body.terms, body.operator_signature, body.operator_key_id)

    @app.post("/v1/grants/{grant_id}/revoke", tags=["grants"])
    def revoke_grant(grant_id: str, body: RevokeIn, p: Principal = Depends(principal)):
        return cp.revoke_grant(p, grant_id, body.reason)

    @app.get("/v1/grants", tags=["grants"])
    def grants(p: Principal = Depends(principal)):
        return cp.grants(p)

    @app.get("/v1/grants/{grant_id}/coverage", tags=["grants"])
    def grant_coverage(grant_id: str, framework: list[str] = Query(default=[], max_length=60),
                       p: Principal = Depends(principal)):
        return cp.grant_coverage(p, grant_id, framework or None)

    # ---------------------------------------------------------------- regulators
    @app.post("/v1/disclosure/query", tags=["regulators"])
    def query(body: QueryIn, p: Principal = Depends(principal)):
        return cp.query(p, body.grant_id, record_types=body.record_types, occurred_from=body.occurred_from,
                        occurred_to=body.occurred_to, where=body.where, limit=body.limit)

    @app.get("/v1/records/{record_id}/trace", tags=["regulators"])
    def trace(record_id: str, grant_id: str, depth: int = Query(2, ge=0, le=4), p: Principal = Depends(principal)):
        return cp.trace(p, grant_id, record_id, depth)

    @app.get("/v1/operations/{operation_id}/compliance", tags=["compliance"])
    def compliance(operation_id: str, grant_id: str | None = None, framework: str | None = None,
                   p: Principal = Depends(principal)):
        if p.kind == "regulator" and grant_id and cp.grant(grant_id)["operation_id"] != operation_id:
            raise CPError(400, "grant does not cover this operation")
        return cp.compliance(p, operation_id, grant_id=grant_id, framework=framework)

    @app.post("/v1/audits", tags=["audits"])
    def audit(body: AuditIn, p: Principal = Depends(principal)):
        return cp.audit(p, body.grant_id, nonce=body.nonce, sample_size=body.sample_size, record_type=body.record_type)

    @app.post("/v1/audits/{audit_id}/findings", tags=["audits"])
    def file_audit(audit_id: str, body: FilingIn, p: Principal = Depends(principal)):
        return cp.file_audit(p, audit_id, body.findings, body.fulfilment)

    @app.get("/v1/audits", tags=["audits"])
    def audits(p: Principal = Depends(principal)):
        return cp.audits(p)

    @app.get("/v1/audits/{audit_id}", tags=["audits"])
    def get_audit(audit_id: str, p: Principal = Depends(principal)):
        return cp.get_audit(p, audit_id)

    @app.get("/v1/audits/{audit_id}/verify", tags=["audits"])
    def verify_audit(audit_id: str, p: Principal = Depends(principal)):
        rep = cp.get_audit(p, audit_id)
        ok, problems = cp.verify_audit(rep, cp.public_key(rep["key_id"]))
        return {"audit_id": audit_id, "valid": ok, "problems": problems}

    # ---------------------------------------------------------------- certification
    @app.post("/v1/operations/{operation_id}/commitments", tags=["certification"])
    def commit(operation_id: str, body: CommitmentIn, p: Principal = Depends(principal)):
        if body.statement.get("operation_id") != operation_id:
            raise CPError(400, "commitment is for another operation")
        return certification.register_commitment(cp, p, body.statement, body.operator_signature,
                                                 body.operator_key_id)

    @app.post("/v1/operations/{operation_id}/commitments/withdraw", tags=["certification"])
    def withdraw(operation_id: str, body: RevokeIn, p: Principal = Depends(principal)):
        return certification.withdraw_commitment(cp, p, operation_id, body.reason)

    @app.get("/v1/operations/{operation_id}/certification", tags=["certification"])
    def evaluation(operation_id: str, p: Principal = Depends(principal)):
        return certification.evaluation(cp, p, operation_id)

    @app.post("/v1/operations/{operation_id}/certificate", tags=["certification"])
    def issue(operation_id: str, p: Principal = Depends(principal)):
        return certification.issue(cp, p, operation_id)

    @app.post("/v1/attestations", tags=["certification"])
    def attest(body: AttestationIn, p: Principal = Depends(principal)):
        return certification.file_attestation(cp, p, body.attestation)

    @app.get("/v1/certificates", tags=["certification"])
    def certificates(include_superseded: bool = False, p: Principal = Depends(principal)):
        return certification.certificates(cp, p, current_only=not include_superseded)

    @app.post("/v1/certificates/{certificate_id}/revoke", tags=["certification"])
    def revoke_certificate(certificate_id: str, body: RevokeIn, p: Principal = Depends(principal)):
        return certification.revoke(cp, p, certificate_id, body.reason)

    @app.post("/v1/nondisclosures", tags=["certification"])
    def nondisclosure(body: NondisclosureIn, p: Principal = Depends(principal)):
        return certification.report_nondisclosure(cp, p, body.token, fulfilment=body.fulfilment,
                                                  refusal=body.refusal)

    @app.get("/v1/violations", tags=["certification"])
    def violations(operation_id: str | None = None, p: Principal = Depends(principal)):
        return certification.violations(cp, p, operation_id)

    @app.post("/v1/violations/{violation_id}/resolve", tags=["certification"])
    def resolve(violation_id: str, body: RevokeIn, p: Principal = Depends(principal)):
        return certification.resolve_violation(cp, p, violation_id, body.reason)

    @app.get("/v1/operations/{operation_id}/probes", tags=["certification"])
    def probes(operation_id: str, limit: int = Query(100, ge=1, le=1000), p: Principal = Depends(principal)):
        return certification.probes(cp, p, operation_id, limit)

    @app.post("/v1/operations/{operation_id}/probe", tags=["certification"])
    def probe(operation_id: str, p: Principal = Depends(principal)):
        if not (p.can("participants.manage") or (p.can("certification.manage") and
                                                 cp.operation(operation_id)["org_id"] == p.org_id)):
            raise CPError(403, "the control plane or the operation's operator may trigger a custody challenge")
        return certification.probe(cp, operation_id)

    @app.get("/v1/public/certificates/{certificate_id}", tags=["public"])
    def public_certificate(certificate_id: str):
        return certification.public(cp, certificate_id)

    @app.get("/v1/public/certificates/{certificate_id}/badge.svg", tags=["public"])
    def badge(certificate_id: str):
        return Response(certification.badge_svg(cp, certificate_id), media_type="image/svg+xml",
                        headers={"Cache-Control": "no-cache"})

    @app.get("/v1/public/keys", tags=["public"])
    def public_keys():
        return certification.public_keys(cp)

    # ---------------------------------------------------------------- transparency
    @app.get("/v1/access-log", tags=["transparency"])
    def access_log(limit: int = Query(200, ge=1, le=1000), p: Principal = Depends(principal)):
        return cp.access_log(p, limit)

    @app.get("/v1/access-log/verify", tags=["transparency"])
    def access_log_verify(expect: list[str] = Query(default=[], max_length=100), _: Principal = Depends(principal)):
        return cp.verify_access_log(expect)

    @app.get("/console", response_class=HTMLResponse, include_in_schema=False)
    def console():
        return (STATIC / "console.html").read_text()

    return app
