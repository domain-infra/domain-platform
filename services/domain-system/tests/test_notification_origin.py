"""Exercise the service contract without any deployment or private repository."""

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from domain_system.contact_setup import notification_origin
from domain_system.contacts import Refused


class TestNotificationOrigin(TestCase):
    def test_only_protected_https_origins(self):
        with TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            origin = root / "notification-origin"
            with self.assertRaises(FileNotFoundError):
                notification_origin(origin)
            for name in ("one.example.org", "device-2.example.net"):
                server = "https://" + name
                origin.write_text(server + "\n")
                self.assertEqual(notification_origin(origin), server)
            link = root / "alias"
            link.symlink_to(origin)
            with self.assertRaises(Refused):
                notification_origin(link)
            for invalid in (
                "http://a.example",
                "https://name@a.example",
                "https://a.example:443",
                "https://a.example/",
                "https://a..example",
                "https://a.example?token",
                "https://a.example#ref",
                "https://-a.example",
                "https://127.0.0.1",
                "https://a.example\nhttps://b.example",
                "https://localhost",
                "https://" + "a" * 64 + ".example",
            ):
                with self.subTest(invalid=invalid), self.assertRaises(Refused):
                    origin.write_text(invalid + "\n")
                    notification_origin(origin)
