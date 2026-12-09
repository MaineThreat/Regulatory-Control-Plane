#!/usr/bin/env python3
"""Independent verifier for a platform certificate (QAAPI Certified) and its live status.

    python scripts/verify_certificate.py CERT.json --control-plane-key CP.pem [--max-age-minutes 60]

CERT.json is the response of the public endpoint GET /v1/public/certificates/{id}: the signed certificate and a
signed status the control plane produced when it re-evaluated the certificate's claims. CP.pem is the control
plane's public key, obtained independently of the response (for example from the published registry).

Deliberately standalone: it imports nothing from the qaapi package, only the standard library and `cryptography`.
Checks:
  1. the certificate statement hashes to its statement_hash and is signed by the control-plane key;
  2. the status is signed by the same key, names this certificate and its exact hash;
  3. the status is fresh (checked within --max-age-minutes) and the certificate is within its validity period.
Exit status: 0 = verified and active; 1 = a check failed (forged, altered, mismatched or stale); 2 = usage error;
3 = verified, but the certificate is not active (suspended, revoked, superseded or expired).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def c14n(obj) -> bytes:
    """AIQF-C14N-1: sorted keys, no whitespace, ASCII-escaped, shortest round-trip floats, no NaN/Infinity."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()


def h(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def key_id(pub: Ed25519PublicKey) -> str:
    return h(pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))[:16]


def signed_ok(wrapper: dict, pub: Ed25519PublicKey) -> bool:
    try:
        sh = h(c14n(wrapper["statement"]))
        if sh != wrapper["statement_hash"] or wrapper.get("key_id") != key_id(pub):
            return False
        pub.verify(base64.b64decode(wrapper["signature"]), bytes.fromhex(sh))
        return True
    except (InvalidSignature, ValueError, KeyError, TypeError):
        return False


def check(doc: dict, pub: Ed25519PublicKey, max_age: timedelta, now: datetime) -> tuple[list[str], dict, dict]:
    problems = []
    cert, status = doc.get("certificate") or {}, doc.get("status") or {}
    c, s = cert.get("statement") or {}, status.get("statement") or {}
    if c.get("format") != "aiqf-cp-certificate/1" or not signed_ok(cert, pub):
        problems.append("certificate: not a valid control-plane-signed aiqf-cp-certificate/1")
    if s.get("format") != "aiqf-cp-certificate-status/1" or not signed_ok(status, pub):
        problems.append("status: not a valid control-plane-signed aiqf-cp-certificate-status/1")
    if s.get("certificate_id") != c.get("certificate_id") or s.get("certificate_hash") != cert.get("statement_hash"):
        problems.append("status: does not refer to this certificate (id or hash differs)")
    try:
        if now - datetime.fromisoformat(s["checked_at"]) > max_age:
            problems.append(f"status: stale, checked {s['checked_at']}")
        if now > datetime.fromisoformat(c["valid_until"]) and s.get("status") != "expired":
            problems.append("status: certificate is past valid_until but not reported expired")
    except (KeyError, ValueError, TypeError):
        problems.append("status or certificate: missing or malformed times")
    return problems, c, s


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("certificate")
    ap.add_argument("--control-plane-key", required=True)
    ap.add_argument("--max-age-minutes", type=float, default=60)
    a = ap.parse_args(argv)
    try:
        doc = json.loads(Path(a.certificate).read_text())
        pub = serialization.load_pem_public_key(Path(a.control_plane_key).read_bytes())
        if not isinstance(pub, Ed25519PublicKey):
            raise ValueError("control-plane key is not Ed25519")
    except (OSError, ValueError) as e:
        print(f"usage error: {e}", file=sys.stderr)
        return 2
    problems, c, s = check(doc, pub, timedelta(minutes=a.max_age_minutes), datetime.now(UTC))
    if problems:
        print("NOT VERIFIED")
        for p in problems:
            print(f"  - {p}")
        return 1
    print(f"verified: {c['program']} certificate {c['certificate_id']} (control-plane key {key_id(pub)})")
    print(f"  {c['operator_name']} - {c['operation_name']} [{c['custody']} custody]")
    for f in c["frameworks"]:
        who = ", ".join(x["regulator_org"] for x in f["auditable_by"])
        print(f"  {f['level_title']:<19} {f['title']}  (auditable live by {who})")
    for f in c["not_certified"]:
        print(f"  {'not certified':<19} {f['title']}")
    print(f"  status {s['status'].upper()} as of {s['checked_at']}; issued {c['issued_at']}, "
          f"valid until {c['valid_until']}")
    for r in s["reasons"]:
        print(f"    reason: {r}")
    return 0 if s["status"] == "active" else 3


if __name__ == "__main__":
    raise SystemExit(main())
