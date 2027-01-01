import unittest

import event_fuse


def kinds(*events):
    return [i["kind"] for i in event_fuse.correlate(event_fuse.normalize(events))["incidents"]]


def logon(number, **more):
    return {"EventID": number, "TargetUserName": "ann", "IpAddress": "203.0.113.5", **more}


class WindowsTest(unittest.TestCase):
    def test_guessed_password(self):
        events = [logon(4625)] * 4 + [logon(4624, LogonType=10)]
        self.assertIn("success-after-failures", kinds(*events))

    def test_admin_group_and_cleared_log(self):
        added = {"EventID": 4732, "TargetSid": "S-1-5-32-544", "MemberSid": "S-1-5-21-1"}
        self.assertEqual(kinds(added), ["admin-rights-granted"])
        self.assertEqual(kinds({"EventID": 1102, "SubjectUserName": "ann"}), ["security-log-cleared"])

    def test_new_account(self):
        self.assertEqual(kinds({"EventID": 4720, "TargetUserName": "eve"}), ["account-created"])

    def test_locked_account(self):
        self.assertEqual(kinds({"EventID": 4740, "TargetUserName": "ann"}), ["account-locked-out"])

    def test_domain_admins(self):
        added = {"EventID": 4728, "TargetSid": "S-1-5-21-1-2-3-512", "MemberName": "CN=eve"}
        self.assertEqual(kinds(added), ["admin-rights-granted"])
        self.assertEqual(kinds({**added, "TargetSid": "S-1-5-21-1-2-3-513"}), [])

    def test_service_logons_are_left_out(self):
        self.assertEqual(kinds(logon(4624, LogonType=5)), [])


if __name__ == "__main__":
    unittest.main()
