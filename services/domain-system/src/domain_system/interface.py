"""Current Domain System version and the active identity of a local caller."""

import json
import pwd
from pathlib import Path
from typing import TypedDict

from domain_system.accounts import unique_fields, validate_identity

VERSION = 1
IDENTITIES = Path("/etc/domain-identities.json")


class Identity(TypedDict):
    identity: str
    name: str
    groups: dict[str, str]


def identity_for(uid: int) -> Identity:
    """Only the System's published active directory can associate a UID with a domain user."""
    account = pwd.getpwuid(uid)
    public: dict[str, Identity] = json.loads(
        IDENTITIES.read_bytes(), object_pairs_hook=unique_fields
    )
    identity = public[str(uid)]
    if (
        set(identity) != {"identity", "name", "groups"}
        or account.pw_uid != uid
        or identity["name"] != account.pw_name
        or type(identity["groups"]) is not dict
    ):
        raise ValueError
    validate_identity(identity["identity"], identity["name"])
    for name, stable in identity["groups"].items():
        validate_identity(stable, name)
    return identity
