"""Ed25519 signing for certificates and decision receipts.

Two separate keys, two separate authorities:
  * certification key - used at build/CI time to certify released models (the private key need not exist at runtime)
  * receipt key       - used by the running service to sign decision receipts
Verification only ever needs the public keys, so evidence can be checked by a party that cannot create it.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from datetime import date, datetime
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def _jsonable(o):
    """The only non-JSON types allowed into signed content, each with ONE fixed representation."""
    if isinstance(o, datetime | date):
        return o.isoformat()
    if isinstance(o, Path):
        return str(o)
    if hasattr(o, "item") and callable(o.item):  # numpy scalar -> exact Python int/float/bool
        return o.item()
    raise TypeError(f"{type(o).__name__} is not allowed in canonical (signed) content")


def canonical(obj) -> bytes:
    """AIQF-C14N-1 canonical JSON bytes: the only form that is ever hashed or signed.

    UTF-8 JSON, object keys sorted by code point, no insignificant whitespace, non-ASCII escaped as \\uXXXX,
    floats in shortest round-trip form, NaN/Infinity rejected, and no implicit stringification of unknown types
    (a set or arbitrary object raises instead of producing an order-dependent string).
    Specified in docs/assurance/cryptographic-assurance.md; re-implemented independently in
    scripts/verify_receipts.py. Invariant: canonical(json.loads(canonical(x))) == canonical(x)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False,
                      default=_jsonable).encode()


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def key_id(public: Ed25519PublicKey) -> str:
    raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return sha256(raw)[:16]


class Signer:
    def __init__(self, private: Ed25519PrivateKey):
        self._private = private
        self.public = private.public_key()
        self.key_id = key_id(self.public)

    @classmethod
    def generate(cls) -> Signer:
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def load(cls, path: str | Path, create: bool = False) -> Signer:
        path = Path(path)
        if not path.exists():
            if not create:
                raise FileNotFoundError(path)
            signer = cls.generate()
            signer.save(path)
            return signer
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError(f"{path} is not an Ed25519 private key")
        return cls(key)

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(self._private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                     serialization.NoEncryption()))
        os.chmod(path, 0o600)

    def current(self) -> Signer:
        return self

    def public_pem(self) -> bytes:
        return self.public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

    def sign(self, data: bytes) -> str:
        return base64.b64encode(self._private.sign(data)).decode()


class FileSigner:
    """A signer bound to a key file: picks up a rotated key on the next signature, without a restart.

    ``current()`` returns an immutable Signer snapshot (one reference swap), so a caller that takes the snapshot
    once and uses its key_id and sign() together can never pair one key's id with another key's signature."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._mtime = self.path.stat().st_mtime_ns
        self._snap = Signer.load(self.path)

    def current(self) -> Signer:
        try:
            mtime = self.path.stat().st_mtime_ns
        except FileNotFoundError:
            raise RuntimeError(f"receipt signing key {self.path} disappeared") from None
        if mtime != self._mtime:
            self._snap, self._mtime = Signer.load(self.path), mtime
        return self._snap

    @property
    def key_id(self) -> str:
        return self.current().key_id

    @property
    def public(self) -> Ed25519PublicKey:
        return self.current().public

    def public_pem(self) -> bytes:
        return self.current().public_pem()

    def sign(self, data: bytes) -> str:
        return self.current().sign(data)


def load_public(path: str | Path) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(Path(path).read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError(f"{path} is not an Ed25519 public key")
    return key


def verify(public: Ed25519PublicKey, data: bytes, signature_b64: str) -> bool:
    try:
        public.verify(base64.b64decode(signature_b64), data)
        return True
    except (InvalidSignature, ValueError):
        return False
