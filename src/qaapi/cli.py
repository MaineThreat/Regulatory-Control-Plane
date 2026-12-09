"""Command line entry point: ``qaapi <command>``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from qaapi.paths import ROOT


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="qaapi", description="QAAPI Regulatory Control Plane")
    sub = ap.add_subparsers(dest="cmd", required=True)
    cpp = sub.add_parser("cp", help="regulatory control plane: init, demo estate, serve, admin credentials")
    cpp.add_argument("action", choices=["init", "demo", "serve", "credential", "probe"])
    cpp.add_argument("--db", default=str(ROOT / "artifacts" / "controlplane.db"))
    cpp.add_argument("--key", default=str(ROOT / "secrets" / "controlplane" / "controlplane_ed25519.pem"))
    cpp.add_argument("--out", default=str(ROOT / "secrets" / "controlplane" / "demo_credentials.json"))
    cpp.add_argument("--org", help="credential: organisation")
    cpp.add_argument("--role", help="credential: role")
    cpp.add_argument("--actor", help="credential: person or service")
    cpp.add_argument("--port", type=int, default=8100)
    cpp.add_argument("--host", default="127.0.0.1")
    cpp.add_argument("--probe-seconds", type=float, default=60,
                     help="serve: challenge every operator-hosted evidence node this often (0 = off)")
    cpp.add_argument("--node-port", type=int, default=8200,
                     help="demo: port the operator-hosted evidence node will be served on (qaapi node serve)")
    nd = sub.add_parser("node", help="operator evidence node: keeps hosted content on operator premises")
    nd.add_argument("action", choices=["serve", "verify"])
    nd.add_argument("--db", default=str(ROOT / "artifacts" / "riverside-health.node.db"))
    nd.add_argument("--org", default="riverside-health")
    nd.add_argument("--key", help="operator signing key (default: demo participant_keys/<org>_ed25519.pem)")
    nd.add_argument("--cp-key", default=str(ROOT / "secrets" / "controlplane" / "controlplane_ed25519.pem"),
                    help="control-plane key file (only its public half is used)")
    nd.add_argument("--operation", default="rdh-sepsis-alerts", help="verify: operation id")
    nd.add_argument("--port", type=int, default=8200)
    nd.add_argument("--host", default="127.0.0.1")
    rg = sub.add_parser("regulator", help="regulator client: verified live query, compliance and random audit")
    rg.add_argument("action", choices=["query", "compliance", "audit", "trace", "attest", "certificates",
                                       "verify-certificate"])
    rg.add_argument("--cp", default="http://127.0.0.1:8100", help="control-plane base URL")
    rg.add_argument("--org", default="health-regulator")
    rg.add_argument("--grant", default="grant-rdh-hoa-2026")
    rg.add_argument("--credentials", default=str(ROOT / "secrets" / "controlplane" / "demo_credentials.json"))
    rg.add_argument("--key", help="regulator signing key (default: demo participant_keys/<org>_ed25519.pem)")
    rg.add_argument("--cp-key", default=str(ROOT / "secrets" / "controlplane" / "controlplane_ed25519.pem"))
    rg.add_argument("--record-type", default="decision_receipt")
    rg.add_argument("--where", action="append", default=[], help="query: field=value filter (repeatable)")
    rg.add_argument("--limit", type=int, default=20)
    rg.add_argument("--record-id", help="trace: record to trace")
    rg.add_argument("--framework", help="compliance: one framework only")
    rg.add_argument("--sample-size", type=int, default=10)
    rg.add_argument("--nonce", help="audit: nonce (default: random)")
    rg.add_argument("--certificate-id", help="verify-certificate: certificate to verify")
    oc = sub.add_parser("operator", help="operator: platform certification (commit, preview, certify)")
    oc.add_argument("action", choices=["commit", "preview", "certify"])
    oc.add_argument("--cp", default="http://127.0.0.1:8100", help="control-plane base URL")
    oc.add_argument("--org", default="riverside-health")
    oc.add_argument("--operation", default="rdh-sepsis-alerts")
    oc.add_argument("--credentials", default=str(ROOT / "secrets" / "controlplane" / "demo_credentials.json"))
    oc.add_argument("--key", help="operator signing key (default: demo participant_keys/<org>_ed25519.pem)")
    oc.add_argument("--cp-key", default=str(ROOT / "secrets" / "controlplane" / "controlplane_ed25519.pem"))
    oc.add_argument("--latency-hours", type=int, default=24, help="commit: evidence sealed within this many hours")
    a = ap.parse_args(argv)
    return {"cp": _controlplane, "node": _node, "regulator": _regulator, "operator": _operator}[a.cmd](a)


def _controlplane(a) -> int:
    import os

    from qaapi.service import CONTROL_PLANE_ORG, ControlPlane
    from qaapi.signing import FileSigner, Signer

    key = Path(a.key)
    Path(a.db).parent.mkdir(parents=True, exist_ok=True)
    if a.action == "init":
        Signer.load(key, create=True)
        cp = ControlPlane(a.db, FileSigner(key))
        api_key, entry = cp.issue_credential(None, CONTROL_PLANE_ORG, "cp_admin", "cp.admin")
        print(json.dumps(entry | {"api_key": api_key, "note": "shown once; only its hash is stored"}, indent=2))
        print(f"control-plane key id {cp.signer.key_id}; database {a.db}")
        return 0
    if a.action == "demo":
        Signer.load(key, create=True)  # the demo needs no separate init step
    if not key.exists():
        print(f"no control-plane key at {key}: run `qaapi cp init` first", file=sys.stderr)
        return 2
    if a.action == "demo":
        from qaapi.demo import seed, write_credentials

        if Path(a.db).exists():
            print(f"{a.db} already exists; the demo seeds a fresh control plane (pass --db elsewhere)", file=sys.stderr)
            return 2
        node_db = str(Path(a.db).with_name("riverside-health.node.db"))
        if Path(node_db).exists():
            print(f"{node_db} already exists; remove it or pass --db elsewhere", file=sys.stderr)
            return 2
        res = seed(ControlPlane(a.db, FileSigner(key)), node_db=node_db,
                   node_endpoint=f"http://127.0.0.1:{a.node_port}")
        path = write_credentials(res, Path(a.out))
        print(f"demo estate seeded in {a.db}: operations {res['operations']}, grants {res['grants']}")
        print(f"riverside-health keeps its content in its own evidence node: {node_db} "
              f"(the control plane holds seals only)")
        print(f"credentials (plaintext, shown once) and operator keys: {path}  (mode 600)")
        for op, cid in res["certificates"].items():
            print(f"certificate {cid} issued for {op}: GET /v1/public/certificates/{cid}")
        print(f"next: qaapi cp serve --db {a.db}   then open http://127.0.0.1:{a.port}/console")
        print(f"      qaapi node serve --db {node_db} --port {a.node_port}   (operator premises)")
        print("      qaapi regulator audit   (health regulator: unannounced audit of the hosted operation)")
        return 0
    if a.action == "credential":
        if not (a.org and a.role and a.actor):
            print("credential needs --org, --role and --actor", file=sys.stderr)
            return 2
        api_key, entry = ControlPlane(a.db, FileSigner(key)).issue_credential(None, a.org, a.role, a.actor)
        print(json.dumps(entry | {"api_key": api_key}, indent=2))
        return 0
    if a.action == "probe":
        from qaapi import certification

        out = certification.probe_all(ControlPlane(a.db, FileSigner(key)))
        print(json.dumps(out, indent=2))
        return 0 if all(r["outcome"] == "ok" for r in out) else 1
    import uvicorn

    os.environ["QAAPI_DB"], os.environ["QAAPI_KEY"] = a.db, str(key)
    os.environ["QAAPI_PROBE_SECONDS"] = str(a.probe_seconds)
    uvicorn.run("qaapi.api:create_controlplane_app", factory=True, host=a.host, port=a.port)
    return 0


def _demo_key(arg: str | None, org: str) -> Path:
    return Path(arg) if arg else ROOT / "secrets" / "controlplane" / "participant_keys" / f"{org}_ed25519.pem"


def _node(a) -> int:
    from qaapi.node import EvidenceNode, create_node_app
    from qaapi.signing import FileSigner, Signer

    key, cp_key = _demo_key(a.key, a.org), Path(a.cp_key)
    for f in (key, cp_key):
        if not f.exists():
            print(f"missing key file {f} (run `qaapi cp init` and `qaapi cp demo` first)", file=sys.stderr)
            return 2
    node = EvidenceNode(a.db, a.org, FileSigner(key), Signer.load(cp_key).public)
    if a.action == "verify":
        out = node.verify_local(a.operation)
        print(json.dumps(out, indent=2))
        return 0 if out.get("valid") else 1
    import uvicorn

    uvicorn.run(create_node_app(node), host=a.host, port=a.port)
    return 0


def _regulator(a) -> int:
    import secrets

    from qaapi.connector import HttpTransport
    from qaapi.regulator import RegulatorClient
    from qaapi.signing import FileSigner, Signer

    creds = json.loads(Path(a.credentials).read_text())["credentials"]
    if a.org not in creds:
        print(f"no credential for {a.org} in {a.credentials}", file=sys.stderr)
        return 2
    client = RegulatorClient(HttpTransport(a.cp), creds[a.org]["api_key"], FileSigner(_demo_key(a.key, a.org)),
                             Signer.load(Path(a.cp_key)).public)
    if a.action == "query":
        where = {}
        for w in a.where:
            k, _, v = w.partition("=")
            where[k] = json.loads(v) if v in ("true", "false", "null") or v.lstrip("-").isdigit() else v
        out = client.query(a.grant, record_types=[a.record_type], where=where or None, limit=a.limit)
    elif a.action == "trace":
        if not a.record_id:
            print("trace needs --record-id", file=sys.stderr)
            return 2
        out = client.trace(a.grant, a.record_id)
    elif a.action == "compliance":
        out = client.compliance(a.grant, a.framework)
    elif a.action == "attest":
        out = client.attest_compliance(a.grant)
        out["assessment"] = {"summary": out["assessment"]["summary"], "not_met": [
            r["id"] for r in out["assessment"]["requirements"] if r["status"] != "met"]}
    elif a.action == "certificates":
        out = client.certificates()
    elif a.action == "verify-certificate":
        if not a.certificate_id:
            print("verify-certificate needs --certificate-id", file=sys.stderr)
            return 2
        out = client.verify_certificate(a.certificate_id)
        print(json.dumps(out, indent=2, default=str))
        return 0 if out["valid"] and out["status"] == "active" else (1 if not out["valid"] else 3)
    else:
        out = client.audit(a.grant, a.nonce or secrets.token_hex(8), a.sample_size, a.record_type)
    print(json.dumps(out, indent=2, default=str))
    return 0


def _operator(a) -> int:
    from qaapi.connector import ConnectorError, HttpTransport, OperatorConnector
    from qaapi.signing import FileSigner, Signer

    creds = json.loads(Path(a.credentials).read_text())["credentials"]
    if a.org not in creds:
        print(f"no credential for {a.org} in {a.credentials}", file=sys.stderr)
        return 2
    c = OperatorConnector(HttpTransport(a.cp), creds[a.org]["api_key"], a.org, FileSigner(_demo_key(a.key, a.org)),
                          Signer.load(Path(a.cp_key)).public)
    try:
        if a.action == "commit":
            out = c.commit_to_access(a.operation, evidence_latency_hours=a.latency_hours)
        elif a.action == "preview":
            out = c.certification_preview(a.operation)
        else:
            out = c.request_certificate(a.operation)
    except ConnectorError as e:
        print(str(e), file=sys.stderr)
        return 1
    print(json.dumps(out, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
