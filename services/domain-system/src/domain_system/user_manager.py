"""Check user service availability across logouts without changing policy."""

import os
import subprocess


class LingerRequired(Exception):
    """The current login cannot confirm a persistent user manager."""


def require_linger() -> None:
    """Read the caller's current logind policy without changing it."""
    try:
        result = subprocess.run(
            ["/usr/bin/loginctl", "show-user", str(os.getuid()), "-p", "Linger", "--value"],
            env={"LC_ALL": "C"},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise LingerRequired from exc
    if result.stdout != b"yes\n":
        raise LingerRequired
