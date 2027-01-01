"""Allocation checks must reject missing limits even on a quota-enabled mount."""

from dataclasses import replace

import pytest

from domain_system.storage import Allocation

LIMITS = Allocation(user_kib=32768, user_inodes=2048, total_kib=1048576, total_inodes=65536)
REPORT = """Disk quotas for user #1402 (uid 1402):
     Filesystem  blocks   quota   limit   grace   files   quota   limit   grace
     /dev/loop0      52       0   32768       0      24       0    2048       0
"""


def test_storage_envelope():
    LIMITS.check_capacity(990000, 65536)
    LIMITS.check_user(REPORT, uid=1402, status=0)
    for kib, inodes in ((0, 65536), (990000, 0), (1048577, 65536), (990000, 65537)):
        with pytest.raises(ValueError):
            LIMITS.check_capacity(kib, inodes)
    with pytest.raises(ValueError):
        replace(LIMITS, user_kib=0)
    with pytest.raises(ValueError):
        replace(LIMITS, user_inodes=True)
    with pytest.raises(ValueError):
        replace(LIMITS, user_kib=LIMITS.total_kib + 1)


@pytest.mark.parametrize(
    "report",
    [
        "",
        REPORT.replace("2048", "0"),
        REPORT.replace("32768", "0"),
        REPORT.replace("32768", "65536"),
        REPORT.replace("limit", "usage"),
        REPORT + REPORT,
        REPORT.replace("0   32768", "32768   0"),
        REPORT.replace("0    2048", "2048    0"),
    ],
)
def test_quota_absent_wrong_or_ambiguous(report: str):
    with pytest.raises(ValueError):
        LIMITS.check_user(report, uid=1402, status=0)


@pytest.mark.parametrize(
    ("blocks", "inodes"), [("32768*", "24"), ("52", "2048*"), ("32768*", "2048*")]
)
def test_full_home_preserves_valid_allocation(blocks: str, inodes: str):
    report = REPORT.replace("52 ", blocks + " ").replace("24 ", inodes + " ")
    LIMITS.check_user(report, uid=1402, status=1)
    for status in (0, 2, -1):
        with pytest.raises(ValueError):
            LIMITS.check_user(report, uid=1402, status=status)
    with pytest.raises(ValueError):
        LIMITS.check_user(report, uid=1403, status=1)
    with pytest.raises(ValueError):
        LIMITS.check_user(report.replace(" 32768 ", " 0 "), uid=1402, status=1)


@pytest.mark.parametrize(
    "report",
    [
        REPORT,
        REPORT.replace("52 ", "52* "),
        REPORT.replace("24 ", "2048 "),
        REPORT.replace("52 ", "32768* ").replace("24 ", "bad "),
        REPORT.replace("52 ", "32768* ").replace("0   32768", "2   32768"),
        REPORT.replace("24 ", "2048* ") + REPORT,
    ],
)
def test_exit_one_requires_a_complete_report_with_actual_exhaustion(report: str):
    with pytest.raises(ValueError):
        LIMITS.check_user(report, uid=1402, status=1)
