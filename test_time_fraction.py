import unittest

import event_fuse


class TimeFractionTest(unittest.TestCase):
    def test_any_number_of_digits_is_read(self):
        whole = event_fuse.event_time({"timestamp": "2027-01-01T10:00:00Z"})
        for text in ("2027-01-01T10:00:00.5+0000", "2027-01-01T10:00:00.1234567Z",
                     "2027-01-01T10:00:00.123456789+00:00"):
            read = event_fuse.event_time({"timestamp": text})
            self.assertIsNotNone(read, text)
            self.assertTrue(0 < read - whole < 1, text)


if __name__ == "__main__":
    unittest.main()
