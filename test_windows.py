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

    def test_service_logons_are_left_out(self):
        self.assertEqual(kinds(logon(4624, LogonType=5)), [])


if __name__ == "__main__":
    unittest.main()
