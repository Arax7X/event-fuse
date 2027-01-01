import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

import event_fuse


def run(data):
    """Exit status, report and warnings for a file holding these bytes."""
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "events"
        path.write_bytes(data)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = event_fuse.main([str(path), "--json"])
    return status, json.loads(out.getvalue()) if out.getvalue() else None, err.getvalue()


def entry(number, program, message):
    return json.dumps({"__REALTIME_TIMESTAMP": str(1790000000000000 + number * 1000000), "_HOSTNAME": "h",
                       "SYSLOG_IDENTIFIER": program, "_PID": str(number), "MESSAGE": message}) + "\n"


class JournalTests(unittest.TestCase):
    def test_logins_in_journal_json_are_found(self):
        message = "Failed password for root from 203.0.113.5 port 22 ssh2"
        data = "".join(entry(n, "sshd-session", message) for n in range(1, 4))
        report = run(data.encode())[1]
        self.assertEqual(report["type_counts"], {"ssh_failed": 3})
        self.assertEqual(report["incidents"][0]["source"], "203.0.113.5")

    def test_bytes_and_other_programs(self):
        message = list(b"Accepted publickey for al from 192.0.2.1 port 22 ssh2")
        data = entry(1, "sshd", message) + entry(2, "app", "Failed password for x from 1.2.3.4 port 1 ssh2")
        self.assertEqual(run(data.encode())[1]["type_counts"], {"ssh_accepted": 1})


if __name__ == "__main__":
    unittest.main()
