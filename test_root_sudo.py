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


class RootSudoTests(unittest.TestCase):
    def test_guesses_at_root_and_root_using_sudo_are_not_linked(self):
        events = [{"type": "ssh_failed", "user": "root", "source": "203.0.113.5"}] * 4
        events.append({"type": "sudo", "user": "root"})
        kinds = [i["kind"] for i in event_fuse.correlate(events)["incidents"]]
        self.assertEqual(kinds, ["repeated-auth-source"])


if __name__ == "__main__":
    unittest.main()
