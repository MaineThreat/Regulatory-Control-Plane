"""Selective-disclosure commitments and their verification.

The cryptographic core of the regulatory control plane. It depends on nothing but the canonical form and Ed25519,
so the same code can run in an operator's connector, inside the control plane and in a regulator's own tooling.

Commitment (salted per-field digests, in the style of SD-JWT):

    digest(f)   = SHA-256( C14N([salt_f, name_f, value_f]) )        one per field, 128-bit random salt each
    commitment  = SHA-256( C14N(sorted([digest(f) for every field])) )

Envelope (what the operator signs; the record's public, always-verifiable header):

    {"format": "aiqf-cp-record/1", "record_id", "org_id", "operation_id", "record_type", "occurred_at",
     "refs": [record_id, ...], "seq": n, "prev": envelope_hash(n-1) | GENESIS, "commitment"}
    envelope_hash      = SHA-256( C14N(envelope) )
    operator_signature = Ed25519_operator( envelope_hash bytes )

Disclosure (what a regulator receives): the envelope and its signature, ``disclosed`` = {name: {value, salt}} for
the fields the grant allows, and ``withheld`` = the digests of every other field, with no names. The regulator
recomputes the disclosed digests, merges the withheld ones, recomputes the commitment and checks the operator's
signature. A match proves that the disclosed values are exactly what the operator signed at the time, and that
nothing was added or removed. Withheld values stay hidden; only how many fields were withheld is revealed.

Because each envelope names its predecessor, an operation's records form a chain the operator cannot rewrite once
the control plane has countersigned a later head (see ``checkpoint``).
"""

from __future__ import annotations

import secrets

from qaapi.signing import canonical, sha256, verify

GENESIS = "0" * 64
RECORD_FORMAT = "aiqf-cp-record/1"
INGEST_FORMAT = "aiqf-cp-ingest/1"
CHECKPOINT_FORMAT = "aiqf-cp-checkpoint/1"
GRANT_FORMAT = "aiqf-cp-grant/1"
ENVELOPE_KEYS = ("format", "record_id", "org_id", "operation_id", "record_type", "occurred_at", "refs", "seq", "prev",
                 "commitment")


def new_salt() -> str:
    return secrets.token_hex(16)


def field_digest(salt: str, name: str, value) -> str:
    return sha256(canonical([salt, name, value]))


def commitment_of(digests) -> str:
    return sha256(canonical(sorted(digests)))


def commit(fields: dict, salts: dict | None = None) -> tuple[dict, dict, str]:
    """-> (salts, digests, commitment). Salts are generated for any field that has none."""
    if not isinstance(fields, dict) or not fields:
        raise ValueError("a record needs at least one field")
    salts = dict(salts or {})
    for name in fields:
        if not isinstance(name, str) or not name:
            raise ValueError("field names must be non-empty strings")
        salts.setdefault(name, new_salt())
    digests = {n: field_digest(salts[n], n, v) for n, v in fields.items()}
    return salts, digests, commitment_of(digests.values())


def envelope_hash(envelope: dict) -> str:
    return sha256(canonical(envelope))


def make_envelope(*, record_id: str, org_id: str, operation_id: str, record_type: str, occurred_at: str,
                  refs: list[str], seq: int, prev: str, commitment: str) -> dict:
    return {"format": RECORD_FORMAT, "record_id": record_id, "org_id": org_id, "operation_id": operation_id,
            "record_type": record_type, "occurred_at": occurred_at, "refs": sorted(set(refs)), "seq": seq,
            "prev": prev, "commitment": commitment}


def disclose(envelope: dict, signature: str, key_id: str, fields: dict, salts: dict, allowed) -> dict:
    """Build a disclosure proof revealing only the fields in ``allowed`` ("*" = all)."""
    allow_all = "*" in allowed
    disclosed, withheld = {}, []
    for name, value in fields.items():
        if allow_all or name in allowed:
            disclosed[name] = {"value": value, "salt": salts[name]}
        else:
            withheld.append(field_digest(salts[name], name, value))
    return {"envelope": envelope, "envelope_hash": envelope_hash(envelope), "operator_signature": signature,
            "operator_key_id": key_id, "disclosed": disclosed, "withheld": sorted(withheld)}


def verify_disclosure(proof: dict, operator_public) -> tuple[bool, list[str]]:
    """Check a disclosure proof using only the operator's public key. Returns (ok, problems)."""
    problems = []
    env = proof.get("envelope") or {}
    if env.get("format") != RECORD_FORMAT or set(env) != set(ENVELOPE_KEYS):
        return False, ["envelope is not an aiqf-cp-record/1 header"]
    h = envelope_hash(env)
    if h != proof.get("envelope_hash"):
        problems.append("envelope hash does not match the envelope")
    digests = [field_digest(d["salt"], n, d["value"]) for n, d in (proof.get("disclosed") or {}).items()]
    digests += list(proof.get("withheld") or [])
    if commitment_of(digests) != env["commitment"]:
        problems.append("disclosed values and withheld digests do not reproduce the signed commitment")
    if not verify(operator_public, bytes.fromhex(h), proof.get("operator_signature", "")):
        problems.append("operator signature over the envelope is invalid")
    return not problems, problems


def signed(doc: dict, signer) -> dict:
    """Wrap a control-plane statement with its hash and Ed25519 signature."""
    s = signer.current()
    h = sha256(canonical(doc))
    return {"statement": doc, "statement_hash": h, "signature": s.sign(bytes.fromhex(h)), "key_id": s.key_id}


def verify_signed(wrapper: dict, public) -> bool:
    h = sha256(canonical(wrapper.get("statement")))
    return h == wrapper.get("statement_hash") and verify(public, bytes.fromhex(h), wrapper.get("signature", ""))
