#!/usr/bin/env python3
"""Independent verifier for what a regulator receives from the AIQF regulatory control plane.

    python scripts/verify_disclosure.py RESPONSE.json --participants PARTICIPANTS.json --control-plane-key CP.pem

RESPONSE.json is a saved response of POST /v1/disclosure/query, GET /v1/records/{id}/trace or POST /v1/audits.
PARTICIPANTS.json is GET /v1/registry/participants (operators' public keys); CP.pem is the control plane's public key.
Obtain both trust anchors independently of the response you are checking - for example from the published registry.

Deliberately standalone: it imports NOTHING from the qaapi package, only the standard library and `cryptography`,
and re-implements the commitment scheme from docs/controlplane/architecture.md. Checks:

  1. every disclosed record: the disclosed values and salts plus the withheld digests reproduce the commitment in
     the envelope, the envelope hashes to envelope_hash, and the OPERATOR's Ed25519 signature over it is valid;
  2. every record's ingest receipt is signed by the control plane and names the same envelope hash;
  3. every envelope-only node of a trace carries a valid operator signature;
  4. an audit report: the report signature, the seed signature, the frozen population hash, and that the sample is
     exactly the one the signed seed determines (nobody picked it by hand);
  5. the checkpoint, if present, is signed by the control plane.
Exit status: 0 = everything verifies, 1 = a check failed, 2 = usage error.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

RECORD_FORMAT = "aiqf-cp-record/1"


def c14n(obj) -> bytes:
    """AIQF-C14N-1: sorted keys, no whitespace, ASCII-escaped, shortest round-trip floats, no NaN/Infinity."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()


def h(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def key_id(pub: Ed25519PublicKey) -> str:
    return h(pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))[:16]


def load_pem(pem: str) -> Ed25519PublicKey:
    k = serialization.load_pem_public_key(pem.encode())
    if not isinstance(k, Ed25519PublicKey):
        raise ValueError("not an Ed25519 key")
    return k


def sig_ok(pub, hex_hash: str, sig_b64: str) -> bool:
    try:
        pub.verify(base64.b64decode(sig_b64), bytes.fromhex(hex_hash))
        return True
    except (InvalidSignature, ValueError):
        return False


def statement_ok(wrapper: dict, cp: Ed25519PublicKey) -> bool:
    sh = h(c14n(wrapper["statement"]))
    return sh == wrapper["statement_hash"] and sig_ok(cp, sh, wrapper["signature"])


class Verifier:
    def __init__(self, operator_keys: dict, cp: Ed25519PublicKey):
        self.keys, self.cp, self.problems, self.checked = operator_keys, cp, [], 0

    def fail(self, where: str, why: str) -> None:
        self.problems.append(f"{where}: {why}")

    def envelope(self, env: dict, sig: str, kid: str) -> str | None:
        where = env.get("record_id", "?")
        if env.get("format") != RECORD_FORMAT:
            self.fail(where, "not an aiqf-cp-record/1 envelope")
            return None
        eh = h(c14n(env))
        owner, pub = self.keys.get(kid, (None, None))
        if pub is None:
            self.fail(where, f"operator key {kid} is not in the trusted participant registry")
        elif owner != env["org_id"]:
            self.fail(where, f"key {kid} belongs to {owner}, not to {env['org_id']}")
        elif not sig_ok(pub, eh, sig):
            self.fail(where, "operator signature over the envelope is invalid")
        return eh

    def proof(self, p: dict) -> None:
        env = p["envelope"]
        eh = self.envelope(env, p["operator_signature"], p["operator_key_id"])
        where = env.get("record_id", "?")
        if eh and eh != p.get("envelope_hash"):
            self.fail(where, "envelope_hash does not match the envelope")
        digests = [h(c14n([d["salt"], name, d["value"]])) for name, d in p["disclosed"].items()] + list(p["withheld"])
        if h(c14n(sorted(digests))) != env["commitment"]:
            self.fail(where, "disclosed values + withheld digests do not reproduce the signed commitment")
        ing = p.get("ingest")
        if ing is not None and (not statement_ok(ing, self.cp) or ing["statement"]["envelope_hash"] != eh):
            self.fail(where, "control-plane ingest receipt invalid or for another envelope")
        self.checked += 1

    def audit(self, rep: dict) -> None:
        if not statement_ok(rep, self.cp):
            self.fail("audit", "report signature invalid")
        st = rep["statement"]
        seed_st = st["seed_statement"]
        if not sig_ok(self.cp, h(c14n(seed_st)), st["seed_signature"]):
            self.fail("audit", "seed signature invalid")
        if h(c14n(st["population"])) != seed_st["population_hash"]:
            self.fail("audit", "population differs from the frozen population hash")
        seed = h(st["seed_signature"].encode())
        expect = sorted(st["population"], key=lambda r: h(f"{seed}:{r}".encode()))[:seed_st["sample_size"]]
        if expect != st["sample"]:
            self.fail("audit", "sample is not the one the signed seed determines")
        if not statement_ok(st["checkpoint"], self.cp):
            self.fail("audit", "checkpoint signature invalid")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("response")
    ap.add_argument("--participants", required=True, help="trusted copy of GET /v1/registry/participants")
    ap.add_argument("--control-plane-key", required=True, help="trusted control-plane public key (PEM)")
    a = ap.parse_args(argv)
    try:
        doc = json.loads(Path(a.response).read_text())
        keys = {}
        for part in json.loads(Path(a.participants).read_text()):
            for k in part["keys"]:
                pub = load_pem(k["public_pem"])
                if key_id(pub) != k["key_id"]:
                    raise ValueError(f"registry key {k['key_id']} does not match its public key")
                keys[k["key_id"]] = (part["org_id"], pub)
        cp = load_pem(Path(a.control_plane_key).read_text())
    except (OSError, ValueError, KeyError) as exc:
        print(f"cannot read inputs: {exc}", file=sys.stderr)
        return 2
    v = Verifier(keys, cp)
    if "records" in doc:                           # query
        for p in doc["records"]:
            v.proof(p)
        if doc.get("checkpoint") and not statement_ok(doc["checkpoint"], cp):
            v.fail("checkpoint", "signature invalid")
    elif "nodes" in doc:                           # trace
        for n in doc["nodes"]:
            if n["disclosed"]:
                v.proof(n["proof"])
            else:
                v.envelope(n["envelope"], n["operator_signature"], n["operator_key_id"])
                v.checked += 1
    elif "statement" in doc and doc["statement"].get("format") == "aiqf-cp-audit-report/1":
        v.audit(doc)
        for s in doc.get("samples", []):
            v.proof(s["proof"])
    else:
        print("unrecognised response document", file=sys.stderr)
        return 2
    for p in v.problems:
        print(f"FAIL  {p}")
    print(f"{'VALID' if not v.problems else 'INVALID'}: {v.checked} record(s) checked, {len(v.problems)} problem(s)")
    return 0 if not v.problems else 1


if __name__ == "__main__":
    raise SystemExit(main())
