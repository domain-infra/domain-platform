"""Synthetic, independent workspace archive records for host and service checks."""

from uuid import UUID, uuid4

from domain_archive import Description, Receipt, Record
from domain_archive.s3 import Target, Version

from domain_development_workspaces.archive import Archive


def proof(generation: UUID, *, created: int = 100, days: int = 90) -> Archive:
    info = Description(uuid4(), "workspace", str(generation), created, created + days * 86400)
    data = Record(info, Receipt(8192, "be" * 32))
    target = Target("workspaces", "test-workspaces", "saved/" + info.archive.hex, data.receipt)
    return Archive(data, Version(target, "immutable-version"), "cd" * 32)
