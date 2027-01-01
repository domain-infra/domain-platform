"""Synthetic binary batches only. Test actual peer permissions in a disposable System."""

import io
import json
import os
import stat
from pathlib import Path

import pytest

from domain_system import inputs


def header(*sizes: int) -> bytes:
    return json.dumps({"version": 1, "sizes": sizes}).encode() + b"\n"


@pytest.mark.parametrize(
    "line",
    [
        b'{"version":true,"sizes":[1]}\n',
        b'{"version":1,"sizes":[1],"user":"other"}\n',
        b'{"version":1,"sizes":[1],"path":"/tmp/file"}\n',
        b'{"version":1,"version":1,"sizes":[1]}\n',
        b'{"version":2,"sizes":[1]}\n',
        b'{"version":1,"sizes":[true]}\n',
        b'{"version":1,"sizes":[0.0]}\n',
        b'{"version":1,"sizes":[1]}',
        header(),
        header(-1),
        header(*([0] * 17)),
        header(inputs.MAX_BYTES, 1),
        b" " * 512 + header(1),
    ],
)
def test_refuse_unknown_targets_and_out_of_bounds_batches(line: bytes):
    with pytest.raises(ValueError):
        inputs.lengths(line)


def test_original_bytes_private_modes_and_removal(tmp_path: Path):
    raw = b"\x00\xff\xfe\n"
    stream = io.BytesIO(header(0, len(raw)) + raw)
    with inputs.staged(stream, tmp_path, "a" * 32, os.getgid()) as root:
        assert (root / "0").read_bytes() == b""
        assert (root / "1").read_bytes() == raw
        assert root.stat().st_mode & 0o777 == 0o710
        assert (root / "1").stat().st_mode & 0o777 == 0o440
    assert not list(tmp_path.iterdir())


def test_short_body_interruption_and_wrong_group_remove_all_files(tmp_path: Path):
    for data, gid in ((header(1, 2) + b"ab", os.getgid()), (header(1) + b"x", os.getgid() + 1)):
        with pytest.raises(ValueError), inputs.staged(io.BytesIO(data), tmp_path, "a" * 32, gid):
            pytest.fail("Admitted an incomplete batch")
        assert not list(tmp_path.iterdir())
    with (
        pytest.raises(InterruptedError),
        inputs.staged(io.BytesIO(header(0)), tmp_path, "a" * 32, os.getgid()),
    ):
        raise InterruptedError
    assert not list(tmp_path.iterdir())


def test_cleanup_scoped_to_service_invocation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    root = tmp_path / "00000000-0000-4000-8000-000000000001"
    root.mkdir()
    stale = root / ("1" * 32)
    live = root / ("2" * 32)
    stale.mkdir()
    live.mkdir()
    (stale / "data").symlink_to(live)
    monkeypatch.setenv("INVOCATION_ID", "1" * 32)
    monkeypatch.setattr(inputs, "ROOT", tmp_path)
    inputs.cleanup()
    assert live.is_dir() and not stale.exists()
    inputs.cleanup()
    monkeypatch.setenv("INVOCATION_ID", "..")
    with pytest.raises(ValueError):
        inputs.cleanup()
    assert live.is_dir()


def test_private_primary_group_and_owner_required():
    def directory(mode: int) -> os.stat_result:
        return os.stat_result((stat.S_IFDIR | mode, 0, 0, 1, 900, 1500, 0, 0, 0, 0))

    inputs.check_directory(directory(0o2710), 900, 1500)
    for mode, owner, group in (
        (0o2710, 901, 1500),
        (0o2710, 900, 1501),
        (0o710, 900, 1500),
        (0o2711, 900, 1500),
    ):
        with pytest.raises(ValueError):
            inputs.check_directory(directory(mode), owner, group)


def test_no_privileged_worker_or_permanent_storage():
    for line in (
        "User=domain-input",
        "CapabilityBoundingSet=",
        "NoNewPrivileges=yes",
        "RuntimeMaxSec=150",
        "Slice=inputs.slice",
    ):
        assert line in inputs.HANDLER.splitlines()
    assert "MaxConnections=16" in inputs.LISTENER.splitlines()
    assert "MemoryMax=256M" in inputs.ALLOCATION.splitlines()
    assert inputs.ROOT.parent == Path("/run")
