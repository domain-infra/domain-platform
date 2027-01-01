"""Owner evidence for durable project data. No storage authority crosses the channel."""

from dataclasses import dataclass
from hashlib import sha256
from uuid import UUID

from domain_archive import Record
from domain_archive.s3 import Version
from domain_config.statements import canonical

from .project import digest
from .scheduler import require


@dataclass(frozen=True, repr=False)
class Archive:
    """The reader and writer must agree on this entire record, including the inventory."""

    record: Record
    version: Version
    inventory: str

    def __post_init__(self) -> None:
        digest(self.inventory)
        info = self.record.description
        target = self.version.target
        require(info.kind == "workspace" and info.retain_until is not None)
        require(
            target.pin == self.record.receipt and target.key.split("/")[-1] == info.archive.hex
        )

    def check(self, generation: UUID, now: int, retention: int) -> None:
        info = self.record.description
        require(info.identity == str(generation) and info.archive != generation)
        require(info.retain_until == info.created + retention)
        require(info.created <= now < info.created + retention)

    def fingerprint(self) -> str:
        target = self.version.target
        return sha256(
            self.record.encode()
            + canonical(
                {
                    "store": target.store,
                    "bucket": target.bucket,
                    "key": target.key,
                    "version": self.version.version_id,
                    "inventory": self.inventory,
                }
            )
        ).hexdigest()
