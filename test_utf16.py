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


class Utf16Tests(unittest.TestCase):
    def test_events_saved_by_powershell_are_read(self):
        data = ('{"type": "ssh_failed", "source": "203.0.113.5"}\r\n' * 3).encode("utf-16")
        report = run(data)[1]
        self.assertEqual([i["kind"] for i in report["incidents"]], ["repeated-auth-source"])


if __name__ == "__main__":
    unittest.main()
