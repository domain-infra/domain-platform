"""The private System boundary and one canonical WebAuthn relying party."""

import base64
import hashlib
import json
import os
import re
import socket
import stat
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, cast
from urllib.parse import urlsplit
from uuid import UUID

from domain_approvals.client import Message, fields
from fido2.server import Fido2Server, reject_cross_origin
from fido2.webauthn import (
    AttestedCredentialData,
    AuthenticationResponse,
    AuthenticatorData,
    CredentialCreationOptions,
    CredentialRequestOptions,
    PublicKeyCredentialRpEntity,
    PublicKeyCredentialUserEntity,
    RegistrationResponse,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

MAX_OPEN = 32
VERIFICATION = 60
SOCKET = Path("/run/domain-identity.sock")
LIMIT = 65536
UV = UserVerificationRequirement.REQUIRED
type Exchange = Callable[[Message], Message]


def require(valid: bool) -> None:
    if not valid:
        raise ValueError("Verification unavailable")


def mapping(value: object) -> Message:
    if type(value) is not dict:
        raise ValueError
    return cast(Message, value)


def digest(value: object) -> str:
    if type(value) is not str or not re.fullmatch("[0-9a-f]{64}", value):
        raise ValueError
    return value


def system(request: Message) -> Message:
    """One fixed privileged operation. Never retry an ambiguous response."""
    raw = json.dumps(request, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    info = SOCKET.lstat()
    require(
        len(raw) <= LIMIT
        and SOCKET.resolve(strict=True) == SOCKET
        and info.st_uid == 0
        and info.st_gid == os.getegid() != 0
        and info.st_mode == stat.S_IFSOCK | 0o660
        and info.st_nlink == 1
    )
    with socket.socket(socket.AF_UNIX) as stream:
        stream.settimeout(60)
        stream.connect(str(SOCKET))
        require(os.path.samestat(info, SOCKET.lstat()))
        stream.sendall(raw)
        stream.shutdown(socket.SHUT_WR)
        with stream.makefile("rb") as reader:
            response = reader.read(LIMIT + 1)
    require(0 < len(response) <= LIMIT and os.path.samestat(info, SOCKET.lstat()))
    result = mapping(json.loads(response.decode("ascii"), object_pairs_hook=fields))
    require(
        result.keys() == {"version", "subject", "result"}
        and type(result["version"]) is int
        and result["version"] == 1
        and result["subject"] == request["subject"]
    )
    return mapping(result["result"])


def handle(credential: AttestedCredentialData) -> str:
    require(0 < len(credential.credential_id) <= 1023 and len(credential) <= 4096)
    return hashlib.sha256(credential.credential_id).hexdigest()


def keys(data: Message) -> list[AttestedCredentialData]:
    result: list[AttestedCredentialData] = []
    for identifier, raw in mapping(data["credentials"]).items():
        if type(raw) is not str:
            raise ValueError
        entry = AttestedCredentialData(base64.b64decode(raw, validate=True))
        require(handle(entry) == identifier)
        result.append(entry)
    return result


class Verifier(Protocol):
    """Keep the library's private ceremony state opaque."""

    def register_begin(
        self,
        user: PublicKeyCredentialUserEntity,
        *,
        credentials: list[AttestedCredentialData],
        resident_key_requirement: ResidentKeyRequirement,
        user_verification: UserVerificationRequirement,
    ) -> tuple[CredentialCreationOptions, object]: ...

    def register_complete(
        self, state: object, response: RegistrationResponse
    ) -> AuthenticatorData: ...

    def authenticate_begin(
        self,
        credentials: list[AttestedCredentialData] | None,
        *,
        user_verification: UserVerificationRequirement,
    ) -> tuple[CredentialRequestOptions, object]: ...

    def authenticate_complete(
        self,
        state: object,
        credentials: list[AttestedCredentialData],
        response: AuthenticationResponse,
    ) -> AttestedCredentialData: ...


@dataclass(frozen=True)
class Party:
    origin: str

    def __post_init__(self) -> None:
        origin = urlsplit(self.origin)
        name = origin.hostname
        if not name or origin.scheme != "https" or origin.port == 0:
            raise ValueError
        require(
            name == "localhost"
            or (
                "." in name
                and len(name) <= 253
                and not name.split(".")[-1].isdigit()
                and all(
                    re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part) is not None
                    for part in name.split(".")
                )
            )
        )
        suffix = f":{origin.port}" if origin.port not in (None, 443) else ""
        require(self.origin == f"https://{name}{suffix}")

    def verifier(self) -> Verifier:
        return Fido2Server(
            PublicKeyCredentialRpEntity(
                name="Domain approvals", id=urlsplit(self.origin).hostname
            ),
            verify_origin=lambda origin: origin == self.origin,
            verify_top_origin=reject_cross_origin,
            timeout=VERIFICATION * 1000,
        )


def assertion(data: object, subject: UUID) -> AuthenticationResponse:
    packet = mapping(data)
    require(packet.get("type") == "public-key")
    result = AuthenticationResponse.from_dict(packet)
    require(result.response.user_handle in (None, subject.bytes))
    return result
