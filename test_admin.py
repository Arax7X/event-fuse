import unittest

import event_fuse


def kinds(*lines):
    return [i["kind"] for i in event_fuse.correlate(event_fuse.normalize(event_fuse.auth_log(list(lines))))["incidents"]]


class AdminTests(unittest.TestCase):
    def test_added_to_sudo(self):
        for line in ("Jan  1 10:00:00 h usermod[5]: add 'eve' to group 'sudo'",
                     "Jan  1 10:00:00 h gpasswd[5]: user eve added by root to group wheel"):
            self.assertEqual(kinds(line), ["admin-rights-granted"], line)

    def test_other_groups(self):
        self.assertEqual(kinds("Jan  1 10:00:00 h usermod[5]: add 'eve' to group 'audio'"), [])


if __name__ == "__main__":
    unittest.main()
