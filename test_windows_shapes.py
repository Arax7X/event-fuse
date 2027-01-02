import unittest

import event_fuse

DATA = {"TargetUserName": "al", "IpAddress": "203.0.113.7", "LogonType": "3"}


def check(events):
    report = event_fuse.correlate(events, window=600)
    return report["type_counts"], [(i["kind"], i["source"]) for i in report["incidents"]]


class WindowsShapeTests(unittest.TestCase):
    expected = ({"auth_failed": 3}, [("repeated-auth-source", "203.0.113.7")])

    def test_winlogbeat(self):
        events = [{"@timestamp": "2027-01-01T10:00:0%dZ" % n, "source": {"domain": "x"},
                   "winlog": {"event_id": "4625", "event_data": DATA}} for n in range(3)]
        self.assertEqual(check(events), self.expected)

    def test_evtx_dump(self):
        events = [{"Event": {"System": {"EventID": 4625, "TimeCreated": {"#attributes": {
            "SystemTime": "2027-01-01T10:00:0%d.000000Z" % n}}}, "EventData": DATA}} for n in range(3)]
        self.assertEqual(check(events), self.expected)


if __name__ == "__main__":
    unittest.main()
