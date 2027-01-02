import unittest

import event_fuse


class MemberNameTests(unittest.TestCase):
    def test_new_administrators_without_a_name_are_told_apart(self):
        events = [{"EventID": 4732, "TargetSid": "S-1-5-32-544", "MemberName": "-", "MemberSid": sid}
                  for sid in ("S-1-5-21-1-1001", "S-1-5-21-1-1002")]
        found = event_fuse.correlate(events)["incidents"]
        self.assertEqual(sorted(i["user"] for i in found), ["S-1-5-21-1-1001", "S-1-5-21-1-1002"])


if __name__ == "__main__":
    unittest.main()
