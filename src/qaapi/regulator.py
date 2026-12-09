"""Regulator client: live access to both custody modes, with independent verification.

The client holds the regulator's API key for the control plane and the regulator's own Ed25519 key (registered in
the participant registry). It never trusts what it receives:

  * every disclosure proof is checked against the operator's public key from the registry;
  * in operator custody, every proof must also match the seal the control plane countersigned at ingest, so the
    operator's node cannot substitute content, and the node's signed fulfilment receipt is checked;
  * content-dependent pathway rules (e.g. "routed to review -> human decision recorded") are evaluated here, on the
    disclosed fields, with the same engine the control plane uses (qaapi.assessment).

``node_transport(endpoint)`` returns a transport for an operator's evidence node; ``HttpTransport`` by default.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from qaapi import assessment, mapping, proofs
from qaapi.connector import ConnectorError, HttpTransport
from qaapi.service import load_pem


class RegulatorClient:
    def __init__(self, transport, api_key: str, signer, cp_public, node_transport=None, regmap=None):
        self.t, self.signer, self.cp_public = transport, signer, cp_public
        self.h = {"X-API-Key": api_key}
        self.node_transport = node_transport or (lambda endpoint: HttpTransport(endpoint))
        self.map = regmap or mapping.load()
        self._keys: dict | None = None

    def _call(self, method: str, path: str, body=None, transport=None, headers=None):
        t = transport or self.t
        h = self.h if headers is None else headers
        r = t.post(path, json=body, headers=h) if method == "POST" else t.get(path, headers=h)
        if r.status_code >= 400:
            raise ConnectorError(f"{method} {path} -> {r.status_code}: {r.json()}")
        return r.json()

    def operator_keys(self) -> dict:
        if self._keys is None:
            self._keys = {k["key_id"]: (p["org_id"], load_pem(k["public_pem"]))
                          for p in self._call("GET", "/v1/registry/participants") for k in p["keys"]}
        return self._keys

    def _pub(self, kid: str, org: str):
        owner, pub = self.operator_keys().get(kid, (None, None))
        return pub if owner == org else None

    # ------------------------------------------------------------------ verification
    def verify_proof(self, proof: dict, seal: dict | None = None) -> list[str]:
        env = proof["envelope"]
        pub = self._pub(proof["operator_key_id"], env["org_id"])
        if pub is None:
            return [f"{env['record_id']}: operator key not in the registry"]
        ok, problems = proofs.verify_disclosure(proof, pub)
        problems = [f"{env['record_id']}: {p}" for p in problems]
        ingest = (seal or proof).get("ingest")
        if ingest is None or not proofs.verify_signed(ingest, self.cp_public) or \
                ingest["statement"]["envelope_hash"] != proof["envelope_hash"]:
            problems.append(f"{env['record_id']}: no valid control-plane ingest countersignature for this envelope")
        if seal is not None and seal["envelope_hash"] != proof["envelope_hash"]:
            problems.append(f"{env['record_id']}: disclosed record differs from the sealed record")
        return problems

    def report_nondisclosure(self, token: dict, *, fulfilment: dict | None = None,
                             refusal: dict | None = None) -> dict:
        """Report an authorised disclosure that did not happen. Under a certification agreement a proven
        non-disclosure (the operator's own signed fulfilment or refusal) revokes the operator's certificate."""
        body = {"token": token, **({"fulfilment": fulfilment} if fulfilment else {}),
                **({"refusal": refusal} if refusal else {})}
        return self._call("POST", "/v1/nondisclosures", body)

    def redeem(self, token: dict, seals: list[dict], report: bool = True) -> dict:
        """Redeem a disclosure token at the operator's evidence node and verify everything it returns. With
        ``report``, a refusal, an unanswered request or (outside audits, which are closed by filing) authorised
        records missing from the fulfilment are reported to the control plane as non-disclosure."""
        st = token["statement"]
        if not proofs.verify_signed(token, self.cp_public):
            raise ConnectorError("token is not signed by the control plane")
        sig = self.signer.current().sign(bytes.fromhex(token["statement_hash"]))
        try:
            r = self.node_transport(st["evidence_endpoint"]).post(
                "/v1/disclose", json={"token": token, "regulator_signature": sig}, headers={})
        except Exception as e:  # noqa: BLE001 - the node did not answer: the control plane challenges it at once
            err = ConnectorError(f"evidence node did not answer: {type(e).__name__}: {e}")
            if report:
                err.report = self.report_nondisclosure(token)
            raise err from e
        if r.status_code >= 400:
            body = r.json() or {}
            err = ConnectorError(f"POST /v1/disclose -> {r.status_code}: {body}")
            if report and body.get("refusal"):  # the operator's signed refusal of a genuine token
                err.report = self.report_nondisclosure(token, refusal=body["refusal"])
            raise err
        out = r.json()
        by_id = {s["envelope"]["record_id"]: s for s in seals}
        problems, verified = [], {}
        ful = out["fulfilment"]
        fpub = self._pub(ful.get("key_id", ""), st["operator_org"])
        if fpub is None or not proofs.verify_signed(ful, fpub) or ful["statement"]["token_id"] != st["token_id"]:
            problems.append("operator fulfilment receipt is not validly signed for this token")
        for p in out["records"]:
            rid = p["envelope"]["record_id"]
            if rid not in by_id:
                problems.append(f"{rid}: disclosed but not authorised by the token")
                continue
            errs = self.verify_proof(p, by_id[rid])
            problems += errs
            if not errs:
                verified[rid] = p | {"ingest": by_id[rid]["ingest"]}
        missing = [rid for rid in st["records"] if rid not in verified and rid not in
                   {x.split(":")[0] for x in problems}]
        result = {"records": verified, "missing": sorted(set(missing) | set(out.get("missing", []))),
                  "problems": problems, "fulfilment": ful}
        if report and st["purpose"] != "audit" and set(st["records"]) - {d["record_id"] for d in
                                                                         ful["statement"].get("disclosed", [])}:
            result["nondisclosure_report"] = self.report_nondisclosure(token, fulfilment=ful)
        return result

    # ------------------------------------------------------------------ live access
    def query(self, grant_id: str, **kw) -> dict:
        res = self._call("POST", "/v1/disclosure/query", {"grant_id": grant_id, **kw})
        if res["custody"] != "operator":
            problems = [x for p in res["records"] for x in self.verify_proof(p)]
            return res | {"problems": problems, "verified": not problems}
        got = self.redeem(res["token"], res["seals"])
        where = res.get("where") or {}
        records = [got["records"][s["envelope"]["record_id"]] | {"outbound_types": s["outbound_types"],
                                                                  "inbound_types": s["inbound_types"]}
                   for s in res["seals"] if s["envelope"]["record_id"] in got["records"]]
        problems = list(got["problems"])
        matched = []
        for r in records:
            hit = all(k in r["disclosed"] and r["disclosed"][k]["value"] == v for k, v in where.items())
            if hit and not r.get("match", True):
                problems.append(f"{r['envelope']['record_id']}: node withheld the fields of a matching record")
            elif hit:
                matched.append(r)
            elif not all(k in r["disclosed"] for k in where):
                problems.append(f"{r['envelope']['record_id']}: non-match not proven (filter fields withheld)")
        records = matched
        return {k: v for k, v in res.items() if k not in ("seals", "token")} | {
            "count": len(records), "records": records, "missing": got["missing"], "problems": problems,
            "fulfilment": got["fulfilment"], "verified": not problems and not got["missing"],
            **{k: got[k] for k in ("nondisclosure_report",) if k in got}}

    def trace(self, grant_id: str, record_id: str, depth: int = 2) -> dict:
        res = self._call("GET", f"/v1/records/{record_id}/trace?grant_id={grant_id}&depth={depth}")
        if res["custody"] != "operator":
            return res
        seals = [n for n in res["nodes"] if n["disclosed"]]
        got = self.redeem(res["token"], seals)
        for n in res["nodes"]:
            p = got["records"].get(n["record_id"])
            if p is not None:
                n["proof"] = p
                fields = {k: v["value"] for k, v in p["disclosed"].items()}
                n["rules"] = self._rules_for(n, fields, res)
        return res | {"missing": got["missing"], "problems": got["problems"], "fulfilment": got["fulfilment"],
                      **{k: got[k] for k in ("nondisclosure_report",) if k in got}}

    def _rules_for(self, node: dict, fields: dict, trace: dict) -> list[dict]:
        kinds = {n["record_id"]: n["record_type"] for n in trace["nodes"]}
        out_t = [kinds[e["to"]] for e in trace["edges"] if e["from"] == node["record_id"] and e["to"] in kinds]
        in_t = [kinds[e["from"]] for e in trace["edges"] if e["to"] == node["record_id"] and e["from"] in kinds]
        return assessment.rule_results(self.map, node["record_type"], fields, out_t, in_t, disclosed_only=True)

    def compliance(self, grant_id: str, framework: str | None = None) -> dict:
        """Full regulator-side assessment. Operator custody: the control plane's structural assessment is
        completed here from verified disclosures of every record in the grant (up to 500 per record type)."""
        q = f"?grant_id={grant_id}" + (f"&framework={framework}" if framework else "")
        g = next(x for x in self._call("GET", "/v1/grants") if x["grant_id"] == grant_id)
        cp_view = self._call("GET", f"/v1/operations/{g['operation_id']}/compliance{q}")
        if cp_view["custody"] != "operator":
            return cp_view
        scope = g["terms"]["scope"]
        records, problems, missing = [], [], []
        for rtype in scope:
            res = self.query(grant_id, record_types=[rtype], limit=500)
            problems += res["problems"]
            missing += res["missing"]
            records += [{"record_id": r["envelope"]["record_id"], "record_type": rtype,
                         "occurred_at": r["envelope"]["occurred_at"],
                         "fields": {k: v["value"] for k, v in r["disclosed"].items()},
                         "outbound_types": r["outbound_types"], "inbound_types": r["inbound_types"]}
                        for r in res["records"]]
        integrity = cp_view["integrity"]
        res = assessment.assess(self.map, records, cp_view["frameworks"], scope=scope, disclosed_only=True,
                                checks={"chain_integrity": integrity["valid"],
                                        "anchored": integrity["valid"] and integrity["records"] > 0})
        return cp_view | res | {"view": "regulator_client", "verified_records": len(records),
                                "disclosure_problems": problems,
                                "not_disclosed_by_operator": missing}

    def attest_compliance(self, grant_id: str) -> dict:
        """Assess the operation from verified disclosures and file a signed compliance attestation. In operator
        custody this is what lets content-dependent requirements count as verified for certification."""
        res = self.compliance(grant_id)
        integrity = res["integrity"]
        statement = {"format": "aiqf-regulator-compliance-attestation/1",
                     "attestation_id": f"att-{uuid.uuid4().hex[:16]}", "regulator_org": self.org_id(),
                     "operation_id": res["operation_id"], "grant_id": grant_id,
                     "assessed_at": datetime.now(UTC).isoformat(timespec="milliseconds"),
                     "evidence_seq": integrity["records"], "evidence_head": integrity["head"],
                     "verified_records": res.get("verified_records", 0),
                     "disclosure_problems": len(res.get("disclosure_problems", [])),
                     "not_disclosed_by_operator": len(res.get("not_disclosed_by_operator", [])),
                     "requirements": [{"id": r["id"], "framework": r["framework"], "status": r["status"]}
                                      for r in res["requirements"]]}
        filed = self._call("POST", "/v1/attestations", {"attestation": proofs.signed(statement, self.signer)})
        return filed | {"assessment": res}

    def org_id(self) -> str:
        return self._call("GET", "/v1/whoami")["org_id"]

    def certificates(self) -> list[dict]:
        return self._call("GET", "/v1/certificates")

    def verify_certificate(self, certificate_id: str, max_age: timedelta = timedelta(minutes=10)) -> dict:
        """Fetch a certificate and its status from the public endpoint and check both against the control plane's
        key: signatures, that the status is about this certificate, and that it is fresh."""
        doc = self._call("GET", f"/v1/public/certificates/{certificate_id}", headers={})
        cert, st = doc["certificate"], doc["status"]
        problems = []
        if not proofs.verify_signed(cert, self.cp_public):
            problems.append("certificate signature invalid")
        if not proofs.verify_signed(st, self.cp_public):
            problems.append("status signature invalid")
        if st["statement"]["certificate_hash"] != cert["statement_hash"] or \
                st["statement"]["certificate_id"] != certificate_id:
            problems.append("status is not about this certificate")
        if datetime.now(UTC) - datetime.fromisoformat(st["statement"]["checked_at"]) > max_age:
            problems.append("status is stale")
        return {"certificate_id": certificate_id, "valid": not problems, "problems": problems,
                "status": st["statement"]["status"], "reasons": st["statement"]["reasons"],
                "frameworks": {f["framework"]: f["level"] for f in cert["statement"]["frameworks"]},
                "certificate": cert["statement"]}

    def audit(self, grant_id: str, nonce: str, sample_size: int = 10, record_type: str = "decision_receipt") -> dict:
        """Run an unannounced audit. Operator custody: redeem the audit token, evaluate the sample on verified
        disclosures, sign the findings and file them; the control plane countersigns the closure."""
        rep = self._call("POST", "/v1/audits", {"grant_id": grant_id, "nonce": nonce, "sample_size": sample_size,
                                                "record_type": record_type})
        st = rep["statement"]
        if st["custody"] != "operator":
            problems = [x for s in rep["samples"] for x in self.verify_proof(s["proof"])]
            return rep | {"client_problems": problems}
        got = self.redeem(st["token"], [s["seal"] for s in rep["samples"]])
        findings, results = [], []
        for s in rep["samples"]:
            p = got["records"].get(s["record_id"])
            if p is None:
                continue  # the control plane records non-disclosure from the operator's own fulfilment receipt
            fields = {k: v["value"] for k, v in p["disclosed"].items()}
            rules = assessment.rule_results(self.map, record_type, fields,
                                            [x["record_type"] for x in s["pathway"]["cites"]],
                                            [x["record_type"] for x in s["pathway"]["cited_by"]], disclosed_only=True)
            results.append({"record_id": s["record_id"], "envelope_hash": p["envelope_hash"], "rules": rules})
            findings += [{"record_id": s["record_id"], "rule": r["rule"], "title": r["title"], "detail": r["detail"],
                          "basis": "verified"} for r in rules if r["result"] == "fail"]
        findings += [{"record_id": x.split(":")[0], "rule": "PROOF", "title": "disclosure did not verify",
                      "detail": x, "basis": "verified"} for x in got["problems"]]
        statement = {"format": "aiqf-regulator-audit-findings/1", "audit_id": st["audit_id"],
                     "report_hash": rep["statement_hash"], "evaluated": results, "findings": findings,
                     "verified_records": len(got["records"]), "missing": got["missing"]}
        filing = self._call("POST", f"/v1/audits/{st['audit_id']}/findings",
                            {"findings": proofs.signed(statement, self.signer), "fulfilment": got["fulfilment"]})
        return rep | {"filing": filing, "client_findings": findings, "disclosed": got["records"]}
