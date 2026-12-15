import json
import tempfile
import unittest
from pathlib import Path

import event_fuse


class EventFuseTests(unittest.TestCase):
    def test_repeated_auth_source(self):
        events = [
            {"type": "ssh_failed", "severity": "medium", "source": "203.0.113.10"}
            for _ in range(5)
        ]
        report = event_fuse.correlate(events)
        self.assertTrue(any(item["kind"] == "repeated-auth-source" for item in report["incidents"]))

    def test_privilege_auth_correlation(self):
        events = [
            {"type": "ssh_failed", "severity": "medium", "user": "alice"},
            {"type": "sudo", "severity": "high", "user": "alice"},
        ]
        report = event_fuse.correlate(events)
        self.assertTrue(any(item["kind"] == "privilege-and-auth-correlation" for item in report["incidents"]))

    def test_clean_events(self):
        report = event_fuse.correlate([
            {"type": "ssh_accepted", "severity": "info", "user": "alice"},
        ])
        assert report["incidents"] == []


if __name__ == "__main__":
    unittest.main()
