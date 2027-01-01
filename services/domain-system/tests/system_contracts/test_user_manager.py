"""Only a positive answer for the signed-in UID permits persistent services."""

import os
import subprocess
from unittest.mock import patch

import pytest

from domain_system import user_manager


def test_linger_uses_only_the_callers_current_policy():
    with patch.object(subprocess, "run") as run:
        run.return_value.stdout = b"yes\n"
        user_manager.require_linger()
        assert run.call_args.args[0] == [
            "/usr/bin/loginctl",
            "show-user",
            str(os.getuid()),
            "-p",
            "Linger",
            "--value",
        ]
        assert run.call_args.kwargs["check"] and run.call_args.kwargs["timeout"] == 5
        for answer in (b"no\n", b"", b"yes\nno\n"):
            run.return_value.stdout = answer
            with pytest.raises(user_manager.LingerRequired):
                user_manager.require_linger()
        for failure in (
            OSError(),
            subprocess.TimeoutExpired("loginctl", 5),
            subprocess.CalledProcessError(1, "loginctl"),
        ):
            run.side_effect = failure
            with pytest.raises(user_manager.LingerRequired):
                user_manager.require_linger()
