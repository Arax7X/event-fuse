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


class UnknownEventTests(unittest.TestCase):
    def test_a_file_of_other_events_says_so(self):
        self.assertIn("warning", run(b'{"Records": [{"eventName": "ConsoleLogin"}]}\n')[2])

    def test_known_events_give_no_warning(self):
        self.assertEqual(run(b'{"type": "sudo", "user": "al"}\n')[2], "")


if __name__ == "__main__":
    unittest.main()
