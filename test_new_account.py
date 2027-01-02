import tempfile
import unittest
from pathlib import Path

import event_fuse


def incidents(message):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder, "auth.log")
        path.write_text(f"2026-01-02T10:00:00Z h useradd[9]: {message}\n", encoding="utf-8")
        report = event_fuse.correlate(event_fuse.read_events(path))
    return [(i["kind"], i.get("user")) for i in report["incidents"]]


class NewAccountTests(unittest.TestCase):
    def test_person_or_second_root(self):
        self.assertEqual(incidents("new user: name=eve, UID=1002, GID=1002, home=/home/eve, shell=/bin/bash"),
                         [("account-created", "eve")])
        self.assertEqual(incidents("new user: name=toor, UID=0, GID=0, home=/root, shell=/bin/sh"),
                         [("account-created", "toor")])

    def test_service_account_is_left_out(self):
        self.assertEqual(incidents("new user: name=nginx, UID=110, GID=115, home=/nonexistent, shell=/bin/false"), [])


if __name__ == "__main__":
    unittest.main()
