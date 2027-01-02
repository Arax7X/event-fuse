import unittest

import event_fuse


def kinds(status):
    events = [{"EventID": 4771, "TargetUserName": f"user{n}", "Status": status, "IpAddress": "::ffff:203.0.113.9"}
              for n in range(6)]
    report = event_fuse.correlate(events)
    return [(i["kind"], i.get("source")) for i in report["incidents"]]


class KerberosTests(unittest.TestCase):
    def test_spraying_at_a_domain_controller(self):
        self.assertIn(("password-spraying", "203.0.113.9"), kinds("0x18"))

    def test_other_failures_are_not_wrong_passwords(self):
        self.assertEqual(kinds("0x25"), [])


if __name__ == "__main__":
    unittest.main()
