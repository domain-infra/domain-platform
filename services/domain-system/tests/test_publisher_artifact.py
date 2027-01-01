"""The installer checks the bytes a participant actually sent, before touching a unit."""

import base64
import hashlib
import io
import json
import zipfile
from uuid import UUID

import pytest
from domain_delegation import encode

from domain_system.placement import Request

OWNER = str(UUID(int=1))
GENERATION = str(UUID(int=2))
RELEASE = {"revision": "a" * 40, "owner": OWNER, "generation": GENERATION}


def archive(
    manifest: bytes,
    modules: tuple[str, ...] = ("__main__.py",),
    compression: int = zipfile.ZIP_STORED,
) -> bytes:
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as output:
        for name in modules:
            output.writestr(
                zipfile.ZipInfo(name), b"raise SystemExit\n", compress_type=compression
            )
        output.writestr(zipfile.ZipInfo("release.json"), manifest)
    return data.getvalue()


def read(program: bytes) -> Request:
    return Request.read(
        encode(
            {
                "version": 1,
                "action": "deploy",
                "owner": OWNER,
                "generation": GENERATION,
                "previous": None,
                "digest": hashlib.sha256(program).hexdigest(),
                "artifact": base64.b64encode(program).decode("ascii"),
            },
            128 * 1024,
        )
    )


def manifest(**values: str) -> bytes:
    return json.dumps(RELEASE | values, sort_keys=True).encode()


@pytest.mark.parametrize("width", [40, 64])
def test_complete_release(width: int):
    raw = archive(manifest(revision="a" * width), ("__main__.py", "service/relay.py"))
    assert read(raw).artifact == raw


@pytest.mark.parametrize(
    "metadata",
    [
        manifest(owner=str(UUID(int=3))),
        manifest(generation=str(UUID(int=4))),
        manifest(revision="a" * 39),
        manifest(revision="g" * 40),
        manifest(extra="surprise"),
        b'{"owner":"other",' + manifest()[1:],
        b"{}",
    ],
)
def test_matching_digest_does_not_authorize_another_release(metadata: bytes):
    with pytest.raises(ValueError):
        read(archive(metadata))


@pytest.mark.parametrize(
    "program",
    [
        b"not an archive",
        archive(manifest()) + b"extra",
        archive(manifest(), ("main.py",)),
        archive(manifest(), ("__main__.py", "other/../file.py")),
        archive(manifest(), compression=zipfile.ZIP_DEFLATED),
    ],
)
def test_reject_ambiguous_or_unsupported_archives(program: bytes):
    with pytest.raises(ValueError):
        read(program)


def test_duplicate_entrypoint():
    with pytest.warns(UserWarning, match="Duplicate name"):
        program = archive(manifest(), ("__main__.py", "__main__.py"))
    with pytest.raises(ValueError):
        read(program)
