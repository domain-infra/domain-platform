"""Page caller-visible operations against one authenticated enrollment snapshot."""

import hashlib
import time
from concurrent.futures import ThreadPoolExecutor
from uuid import UUID

from domain_cli.interface import refuse
from domain_delegation import Caller, Indeterminate
from domain_delegation.enrollment import Enrollment, parse
from domain_delegation.schema import Message, mapping, sequence
from domain_delegation.transport import Publisher, exchange

# Even the largest legal operation summaries fit in one 64 KiB CLI response.
PAGE_SIZE = 12
WORKERS = 4
PAGE_SECONDS = 3.0
OWNER_SECONDS = 0.8


def page(enrollment: Enrollment, actor: UUID, cursor: str | None) -> Message:
    record = enrollment.read_record()
    entries = parse(record)
    names = sorted(entries)
    revision = hashlib.sha256(actor.bytes + record).hexdigest()
    start = 0
    if cursor is not None:
        expected, _, after = cursor.partition(".")
        if expected != revision or after not in entries:
            refuse("catalog_changed")
        start = names.index(after) + 1
    batch = names[start : start + PAGE_SIZE]
    deadline = time.monotonic() + PAGE_SECONDS
    groups: dict[UUID, list[Publisher]] = {}
    for target in batch:
        entry = entries[target]
        groups.setdefault(entry.route.owner, []).append(entry)

    def describe(entry: Publisher, until: float) -> Message | None:
        def current() -> Publisher:
            if enrollment.read_record() != record:
                raise ValueError
            return entry

        description = entry.route.envelope()
        try:
            if time.monotonic() >= until:
                raise TimeoutError
            response = exchange(
                current,
                Caller(entry.route, actor).query(),
                root=enrollment.root,
                administrator=enrollment.administrator,
                deadline=until,
            )
            offers = [mapping(item) for item in sequence(response["result"], 32)]
        except OSError:
            description["availability"] = "unavailable"
        except (Indeterminate, KeyError, TypeError, ValueError, RecursionError):
            description["availability"] = "unverified"
        else:
            if not offers:
                return None
            description["availability"] = "available"
            description["operations"] = [
                {"operation": offer["operation"], "eligibility": offer["eligibility"]}
                for offer in sorted(offers, key=lambda item: str(item["operation"]))
            ]
        return description

    def inspect_owner(items: list[Publisher]) -> list[Message]:
        until = min(deadline, time.monotonic() + OWNER_SECONDS)
        return [row for item in items if (row := describe(item, until)) is not None]

    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        rows = [row for group in pool.map(inspect_owner, groups.values()) for row in group]
    if enrollment.read_record() != record:
        refuse("catalog_changed")
    result: Message = {"targets": sorted(rows, key=lambda item: str(item["target"]))}
    if any(item["availability"] != "available" for item in rows):
        result["incomplete"] = True
    if start + len(batch) < len(names):
        result["next"] = revision + "." + batch[-1]
    return result
