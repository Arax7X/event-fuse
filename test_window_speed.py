import time
import unittest

import event_fuse


class WindowSpeedTest(unittest.TestCase):
    def test_a_busy_source_in_a_wide_window_is_counted_quickly(self):
        events = [{"type": "ssh_failed", "source": "203.0.113.9", "user": "u%d" % (number % 7), "timestamp": number}
                  for number in range(1, 40001)]
        started = time.time()
        found = {item["kind"]: item for item in event_fuse.correlate(events, window=86400)["incidents"]}
        self.assertLess(time.time() - started, 5)
        self.assertEqual(found["repeated-auth-source"]["failed_auth"], 40000)
        self.assertEqual(found["password-spraying"]["accounts"], 7)

    def test_accounts_outside_the_window_are_not_counted(self):
        events = [{"type": "ssh_failed", "source": "203.0.113.9", "user": "u%d" % number, "timestamp": number * 100}
                  for number in range(1, 8)]
        kinds = [item["kind"] for item in event_fuse.correlate(events, window=300)["incidents"]]
        self.assertNotIn("password-spraying", kinds)


if __name__ == "__main__":
    unittest.main()
