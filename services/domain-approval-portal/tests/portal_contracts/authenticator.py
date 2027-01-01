"""Synthetic passkey client shared by source tests and the offline portal trial."""

import hashlib
import os
import struct
from typing import Protocol, cast
from uuid import UUID

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from domain_approvals import canonical
from domain_approvals.client import Message
from fido2.cose import ES256
from fido2.utils import websafe_encode
from fido2.webauthn import AttestedCredentialData


class KeyFormat(Protocol):
    def from_cryptography_key(self, public_key: ec.EllipticCurvePublicKey) -> ES256: ...


class Authenticator:
    def __init__(self, host: str, user: UUID):
        if host != "localhost" and not host.endswith(".test"):
            raise ValueError("Unexpected trial host")
        self.rp = host
        self.user = user
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.identifier = os.urandom(32)
        codec: KeyFormat = ES256
        self.credential = AttestedCredentialData.create(
            bytes(16), self.identifier, codec.from_cryptography_key(self.key.public_key())
        )

    def answer(
        self,
        options: Message,
        *,
        origin: str | None = None,
        flags: int = 5,
        cross: bool = False,
        user: UUID | None = None,
        wrong_key: bool = False,
    ) -> Message:
        params = cast(Message, cast(Message, options["options"])["publicKey"])
        if params["rpId"] != self.rp or params["userVerification"] != "required":
            raise ValueError("Trial ceremony refused")
        raw = canonical(
            {
                "type": "webauthn.get",
                "origin": f"https://{self.rp}:24443" if origin is None else origin,
                "challenge": params["challenge"],
                "crossOrigin": cross,
            }
        ).encode()
        auth = hashlib.sha256(self.rp.encode("ascii")).digest() + struct.pack(">BI", flags, 0)
        signer = ec.generate_private_key(ec.SECP256R1()) if wrong_key else self.key
        signature = signer.sign(auth + hashlib.sha256(raw).digest(), ec.ECDSA(hashes.SHA256()))
        cid = websafe_encode(self.identifier)
        return {
            "token": options["token"],
            "assertion": {
                "id": cid,
                "type": "public-key",
                "rawId": cid,
                "response": {
                    "clientDataJSON": websafe_encode(raw),
                    "authenticatorData": websafe_encode(auth),
                    "signature": websafe_encode(signature),
                    "userHandle": websafe_encode((self.user if user is None else user).bytes),
                },
            },
        }
