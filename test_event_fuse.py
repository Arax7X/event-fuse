import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

import event_fuse


class EventFuseTests(unittest.TestCase):
    def test_repeated_auth_source(self):
        events = [
            {"type": "ssh_failed", "severity": "medium", "source": "203.0.113.10"}
            for _ in range(5)
        ]
        report = event_fuse.correlate(events)
        self.assertTrue(any(item["kind"] == "repeated-auth-source" for item in report["incidents"]))

    def test_privilege_auth_correlation(self):
        events = [
            {"type": "ssh_failed", "severity": "medium", "user": "alice"},
            {"type": "sudo", "severity": "high", "user": "alice"},
        ]
        report = event_fuse.correlate(events)
        self.assertTrue(any(item["kind"] == "privilege-and-auth-correlation" for item in report["incidents"]))

    def test_clean_events(self):
        report = event_fuse.correlate([
            {"type": "ssh_accepted", "severity": "info", "user": "alice"},
        ])
        assert report["incidents"] == []

class Regressions(unittest.TestCase):
    def test_windows_byte_order_mark_is_accepted(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "e.jsonl"
            path.write_text('{"type": "sudo"}\n', encoding="utf-8-sig")
            self.assertEqual(event_fuse.read_events(path), [{"type": "sudo"}])

    def test_failed_logins_do_not_hide_network_activity(self):
        events = [{"type": kind, "source": "h"}
                  for kind in ["auth_failed"] * 3 + ["dns_query"] * 20]
        kinds = {i["kind"] for i in event_fuse.correlate(events)["incidents"]}
        self.assertEqual(kinds, {"repeated-auth-source", "source-network-burst"})

    def test_text_report_names_the_source(self):
        import sys
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "e.jsonl"
            path.write_text('{"type": "auth_failed", "source": "10.2.2.2"}\n' * 3, encoding="utf-8")
            old, sys.argv = sys.argv, ["event_fuse", str(path)]
            try:
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    event_fuse.main()
            finally:
                sys.argv = old
        self.assertIn("(10.2.2.2)", out.getvalue())

    def test_null_fields(self):
        report = event_fuse.correlate([{"type": None, "severity": None}])
        self.assertEqual(report["type_counts"], {"unknown": 1})
        self.assertEqual(report["severity_counts"], {"info": 1})

class Spraying(unittest.TestCase):
    def test_rule(self):
        events = [{"type": "login_failed", "source": "1.2.3.4", "user": f"u{n}"} for n in range(5)]
        kinds = [i["kind"] for i in event_fuse.correlate(events)["incidents"]]
        self.assertIn("password-spraying", kinds)

class Guessed(unittest.TestCase):
    def test_rule(self):
        events = [{"type": "login_failed", "source": "a"}] * 3 + [{"type": "login_success", "source": "a"}]
        kinds = [i["kind"] for i in event_fuse.correlate(events)["incidents"]]
        self.assertIn("success-after-failures", kinds)

class FailOn(unittest.TestCase):
    def test_option_is_checked(self):
        import contextlib, io
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            event_fuse.main(["--fail-on", "sometimes", "x"])

class Allow(unittest.TestCase):
    def test_trusted_network(self):
        import ipaddress
        networks = [ipaddress.ip_network("10.0.0.0/8")]
        self.assertTrue(event_fuse.trusted("10.2.3.4", networks))
        self.assertFalse(event_fuse.trusted("11.0.0.1", networks))
        self.assertFalse(event_fuse.trusted("build-server", networks))

class AllowedScore(unittest.TestCase):
    def test_allowed_source_does_not_lower_the_score(self):
        import contextlib, io, json, tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "e.jsonl"
            path.write_text('{"type": "login_failed", "source": "10.0.0.5"}\n' * 3)
            with contextlib.redirect_stdout(io.StringIO()) as out:
                event_fuse.main([str(path), "--allow", "10.0.0.0/8", "--json"])
        self.assertEqual(json.loads(out.getvalue())["score"], 100)

class DeeplyNested(unittest.TestCase):
    def test_no_crash(self):
        import contextlib, io, sys, tempfile, event_fuse
        from pathlib import Path
        from unittest import mock
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stderr(io.StringIO()):
            path = Path(folder) / "e.jsonl"
            path.write_text("[" * 100000)
            self.assertEqual(event_fuse.main([str(path)]), 2)


class LineSeparator(unittest.TestCase):
    def test_a_separator_inside_a_value_is_not_a_new_line(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "e.jsonl"
            path.write_text('{"type":"auth_failed","user":"a\u2028b"}\r\n', encoding="utf-8")
            self.assertEqual([e["user"] for e in event_fuse.read_events(path)], ["a\u2028b"])


class TimeOrder(unittest.TestCase):
    def events(self):
        success = [{"type": "auth_success", "source": "h", "timestamp": "2026-12-01T10:05:00Z"}]
        failures = [{"type": "auth_failed", "source": "h", "timestamp": f"2026-12-01T10:0{n}:00Z"} for n in range(3)]
        return success + failures

    def test_success_listed_first_is_still_after_the_failures(self):
        kinds = [i["kind"] for i in event_fuse.correlate(self.events())["incidents"]]
        self.assertIn("success-after-failures", kinds)

    def test_events_without_times_keep_their_order(self):
        events = [{"type": "auth_success", "source": "h"}] + [{"type": "auth_failed", "source": "h"}] * 3
        kinds = [i["kind"] for i in event_fuse.correlate(events)["incidents"]]
        self.assertNotIn("success-after-failures", kinds)


class OneTypo(unittest.TestCase):
    def severity(self, failures):
        events = [{"type": "ssh_failed", "user": "al"}] * failures + [{"type": "sudo", "user": "al"}]
        found = event_fuse.correlate(events)["incidents"]
        return [i["severity"] for i in found if i["kind"] == "privilege-and-auth-correlation"]

    def test_one_typo_is_not_high(self):
        self.assertEqual(self.severity(1), ["medium"])
        self.assertEqual(self.severity(3), ["high"])


class FewLookups(unittest.TestCase):
    def test_a_few_dns_queries_are_not_a_burst(self):
        events = [{"type": "dns_query", "source": "h"}] * 3
        self.assertEqual(event_fuse.correlate(events)["incidents"], [])
        self.assertEqual(len(event_fuse.correlate(events, 3)["incidents"]), 1)

class Milliseconds(unittest.TestCase):
    def test_milliseconds_sort_with_written_times(self):
        events = [{"type": "auth_failed", "source": "h", "timestamp": 1798538400000 + n} for n in range(3)]
        events.append({"type": "auth_success", "source": "h", "timestamp": "2026-12-29T23:00:00Z"})
        kinds = [i["kind"] for i in event_fuse.correlate(events)["incidents"]]
        self.assertIn("success-after-failures", kinds)
class ArrayExport(unittest.TestCase):
    def read(self, text):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "events.json")
            path.write_text(text)
            return event_fuse.read_events(path)

    def test_a_json_array_is_read(self):
        events = [{"type": "auth_failed"}] * 2
        self.assertEqual(self.read(json.dumps(events, indent=2)), events)
        for text in ("[1, 2]", "[{}", '[{}]\n[{}]'):
            with self.assertRaises(ValueError):
                self.read(text)
class MappedAddress(unittest.TestCase):
    def test_allow_covers_ipv4_written_as_ipv6(self):
        import ipaddress
        self.assertTrue(event_fuse.trusted("::ffff:10.1.2.3", [ipaddress.ip_network("10.0.0.0/8")]))
class FieldNames(unittest.TestCase):
    def spraying(self, make):
        events = [{"type": "auth_failed", **make(n)} for n in range(6)]
        found = event_fuse.correlate(events)["incidents"]
        return [(i["source"], i["accounts"]) for i in found if i["kind"] == "password-spraying"]

    def test_nested_objects_and_other_names(self):
        for make in (lambda n: {"source": {"ip": "203.0.113.9", "port": n}, "user": {"name": f"u{n}"}},
                     lambda n: {"src_ip": "203.0.113.9", "username": f"u{n}"},
                     lambda n: {"source.ip": "203.0.113.9", "user.name": f"u{n}"}):
            self.assertEqual(self.spraying(make), [("203.0.113.9", 6)])


class MarkdownTests(unittest.TestCase):
    def test_header_and_rows(self):
        import contextlib, io, tempfile
        from pathlib import Path
        import event_fuse
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "e.jsonl"
            path.write_text('{"timestamp":"2026-01-01T00:00:00Z","type":"auth_failed","source":"203.0.113.9","user":"root"}\n{"timestamp":"2026-01-01T00:00:01Z","type":"auth_failed","source":"203.0.113.9","user":"root"}\n{"timestamp":"2026-01-01T00:00:02Z","type":"auth_failed","source":"203.0.113.9","user":"root"}\n{"timestamp":"2026-01-01T00:00:03Z","type":"auth_failed","source":"203.0.113.9","user":"root"}\n{"timestamp":"2026-01-01T00:00:04Z","type":"auth_failed","source":"203.0.113.9","user":"root"}\n{"timestamp":"2026-01-01T00:00:05Z","type":"auth_failed","source":"203.0.113.9","user":"root"}\n{"timestamp":"2026-01-01T00:00:06Z","type":"auth_failed","source":"203.0.113.9","user":"root"}\n{"timestamp":"2026-01-01T00:00:07Z","type":"auth_failed","source":"203.0.113.9","user":"root"}\n{"timestamp":"2026-01-01T00:00:08Z","type":"auth_failed","source":"203.0.113.9","user":"root"}\n', encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                event_fuse.main([str(path), "--markdown"])
        lines = out.getvalue().splitlines()
        self.assertTrue(lines[0].startswith('| Severity |'), lines)
        self.assertGreater(len(lines), 1)


class CsvTests(unittest.TestCase):
    def test_header_and_rows(self):
        import contextlib, io, tempfile
        from pathlib import Path
        import event_fuse
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "e.jsonl"
            path.write_text('{"timestamp":"2026-01-01T00:00:00Z","type":"auth_failed","source":"203.0.113.9","user":"root"}\n{"timestamp":"2026-01-01T00:00:01Z","type":"auth_failed","source":"203.0.113.9","user":"root"}\n{"timestamp":"2026-01-01T00:00:02Z","type":"auth_failed","source":"203.0.113.9","user":"root"}\n{"timestamp":"2026-01-01T00:00:03Z","type":"auth_failed","source":"203.0.113.9","user":"root"}\n{"timestamp":"2026-01-01T00:00:04Z","type":"auth_failed","source":"203.0.113.9","user":"root"}\n{"timestamp":"2026-01-01T00:00:05Z","type":"auth_failed","source":"203.0.113.9","user":"root"}\n{"timestamp":"2026-01-01T00:00:06Z","type":"auth_failed","source":"203.0.113.9","user":"root"}\n{"timestamp":"2026-01-01T00:00:07Z","type":"auth_failed","source":"203.0.113.9","user":"root"}\n{"timestamp":"2026-01-01T00:00:08Z","type":"auth_failed","source":"203.0.113.9","user":"root"}\n', encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                event_fuse.main([str(path), "--csv"])
        lines = out.getvalue().splitlines()
        self.assertTrue(lines[0].startswith('severity,'), lines)
        self.assertGreater(len(lines), 1)


class CsvTestsFormulas(unittest.TestCase):
    def test_formulas_are_quoted(self):
        import event_fuse
        self.assertEqual(event_fuse.safe_cell("=1+1"), "'=1+1")
        self.assertEqual(event_fuse.safe_cell("-12.50"), "-12.50")
        self.assertEqual(event_fuse.safe_cell(None), "")


class TyposOverTime(unittest.TestCase):
    def events(self, *steps):
        return [{"type": kind, "source": "10.0.0.5", "user": user} for kind, user in steps]

    def kinds(self, events):
        return [i["kind"] for i in event_fuse.correlate(events)["incidents"]]

    def test_one_typo_before_each_login_is_not_a_guessed_password(self):
        events = self.events(*[("login_failed", "ann"), ("login_success", "ann")] * 3)
        self.assertNotIn("success-after-failures", self.kinds(events))

    def test_failures_on_other_accounts_still_count(self):
        events = self.events(("login_failed", "a"), ("login_failed", "b"), ("login_success", "me"),
                             ("login_failed", "c"), ("login_success", "d"))
        self.assertIn("success-after-failures", self.kinds(events))


class EpochAsText(unittest.TestCase):
    def test_seconds_written_as_text_are_sorted(self):
        events = [{"type": "auth_success", "source": "x", "timestamp": "1700000100"}]
        events += [{"type": "auth_failed", "source": "x", "timestamp": str(1700000000 + n)} for n in range(3)]
        events += [{"type": "dns_query", "source": "y", "timestamp": "1700000050123"}]
        self.assertIn("success-after-failures", [i["kind"] for i in event_fuse.correlate(events)["incidents"]])


class AuthLog(unittest.TestCase):
    def read(self, text):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "auth.log"
            path.write_text(text, encoding="utf-8")
            return event_fuse.read_events(path)

    def test_ssh_and_sudo_lines(self):
        events = self.read(
            "Jan  5 10:00:00 web CRON[1]: pam_unix(cron:session): session opened\n"
            "Jan  5 10:00:01 web sshd[9]: Failed password for invalid user x from 6.6.6.6 port 1 "
            "from 203.0.113.9 port 5000 ssh2\n"
            "Jan  5 10:00:02 web sshd[9]: message repeated 2 times: [ Failed password for root "
            "from 203.0.113.9 port 5001 ssh2]\n"
            "2026-01-05T10:00:03+01:00 web sshd-session[9]: Accepted publickey for root from "
            "203.0.113.9 port 5002 ssh2: ED25519 SHA256:abc\n"
            "Jan  5 10:00:04 web sudo:    root : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls\n"
            "Jan  5 10:00:05 web sudo:    bob : 3 incorrect password attempts ; TTY=pts/1 ; "
            "COMMAND=/bin/su\n"
            "Jan  5 10:00:06 web sudo:    eve : user NOT in sudoers ; TTY=pts/2 ; COMMAND=/bin/su\n")
        self.assertEqual([e["type"] for e in events],
                         ["ssh_failed"] * 3 + ["ssh_accepted", "sudo"] + ["auth_failed"] * 3 + ["sudo_refused"])
        self.assertEqual((events[0]["source"], events[0]["user"]),
                         ("203.0.113.9", "x from 6.6.6.6 port 1"))
        self.assertIsNotNone(event_fuse.event_time(events[0]))
        kinds = [i["kind"] for i in event_fuse.correlate(events)["incidents"]]
        self.assertIn("repeated-auth-source", kinds)

    def test_bad_json_is_still_an_error(self):
        for text in ('{"type": "x"}\nJan  5 10:00:00 h sshd: x\n', "not json\n"):
            with self.assertRaises(ValueError):
                self.read(text)


class Window(unittest.TestCase):
    def kinds(self, events, **kwargs):
        return [i["kind"] for i in event_fuse.correlate(events, **kwargs)["incidents"]]

    def test_failures_spread_over_days_are_not_an_attack(self):
        def failed(day, second, user):
            return {"type": "ssh_failed", "source": "198.51.100.7", "user": user,
                    "timestamp": f"2026-01-0{day}T10:00:0{second}Z"}

        slow = [failed(day, 0, f"u{day}") for day in range(1, 7)]
        slow.append({"type": "ssh_accepted", "source": "198.51.100.7", "user": "u9",
                     "timestamp": "2026-01-08T10:00:00Z"})
        self.assertEqual(len(self.kinds(slow)), 3)
        self.assertEqual(self.kinds(slow, window=600), [])
        fast = [failed(1, second, f"u{second}") for second in range(6)]
        fast.append(dict(failed(1, 9, "u9"), type="ssh_accepted"))
        self.assertEqual(self.kinds(fast, window=600), self.kinds(fast))
        with self.assertRaises(ValueError):
            event_fuse.correlate([{"type": "ssh_failed"}], window=600)


class ZoneWithoutColonTests(unittest.TestCase):
    def test_journalctl_short_iso_times_are_read(self):
        self.assertEqual(event_fuse.event_time({"timestamp": "2026-12-30T10:00:00+0100"}),
                         event_fuse.event_time({"timestamp": "2026-12-30T09:00:00Z"}))


class GzipTests(unittest.TestCase):
    def test_a_rotated_log_is_read_without_unpacking(self):
        import gzip
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder) / "auth.log.2.gz"
            log.write_bytes(gzip.compress(b"{\"type\": \"ssh_failed\"}\n"))
            self.assertEqual(event_fuse.read_events(log), [{"type": "ssh_failed"}])
            log.write_bytes(gzip.compress(b"{}\n")[:-4])
            with self.assertRaises(ValueError):
                event_fuse.read_events(log)


class RefusedSudoTests(unittest.TestCase):
    def test_a_user_who_may_not_use_sudo_is_reported(self):
        line = ("Dec 30 11:00:00 web sudo:     bob : user NOT in sudoers ; TTY=pts/0 ; "
                "PWD=/home/bob ; USER=root ; COMMAND=/bin/bash")
        report = event_fuse.correlate(event_fuse.auth_log_events(line))
        self.assertEqual([(i["kind"], i["user"]) for i in report["incidents"]], [("sudo-not-allowed", "bob")])


class KeyOnlyTests(unittest.TestCase):
    def test_attempts_without_a_password_line_are_counted_once(self):
        lines = []
        for n in range(3):
            lines.append(f"Dec 30 10:00:0{n} web sshd[1{n}]: Invalid user a{n} from 203.0.113.9 port 4000")
            lines.append(f"Dec 30 10:00:0{n} web sshd[1{n}]: Connection closed by invalid user a{n} "
                         "203.0.113.9 port 4000 [preauth]")
        lines.append("Dec 30 10:00:04 web sshd[20]: Connection closed by authenticating user root "
                     "203.0.113.9 port 4001 [preauth]")
        lines.append("Dec 30 10:00:05 web sshd[21]: Invalid user bo from 203.0.113.9 port 4002")
        lines.append("Dec 30 10:00:06 web sshd[21]: Failed password for invalid user bo from 203.0.113.9 port 4002 ssh2")
        events = event_fuse.auth_log(lines)
        self.assertEqual([e["user"] for e in events], ["a0", "a1", "a2", "root", "bo"])
        self.assertEqual({e["type"] for e in events}, {"ssh_failed"})


class WrongKindOfFileTests(unittest.TestCase):
    def test_the_error_says_what_to_give_instead(self):
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder) / "access.log"
            log.write_text("203.0.113.9 - - [30/Dec/2026:10:00:00 +0100] \"GET / HTTP/1.1\" 200 1\n")
            with self.assertRaisesRegex(ValueError, "not an SSH or sudo log and not JSON"):
                event_fuse.read_events(log)


class OfferedKeyTests(unittest.TestCase):
    def test_keys_tried_before_the_right_one_are_not_failures(self):
        line = "Dec 30 10:00:00 web sshd[{}]: {} publickey for alice from 203.0.113.9 port 4000 ssh2"
        events = event_fuse.auth_log([line.format(7, "Failed")] * 3 + [line.format(7, "Accepted")])
        self.assertEqual([e["type"] for e in events], ["ssh_accepted"])
        events = event_fuse.auth_log([line.format(8, "Failed")] * 3)
        self.assertEqual([e["type"] for e in events], ["ssh_failed"] * 3)


class DirectRoot(unittest.TestCase):
    def kinds(self, user, kind="ssh_accepted"):
        report = event_fuse.correlate([{"type": kind, "user": user, "source": "10.0.0.9"}])
        return [incident["kind"] for incident in report["incidents"]]

    def test_only_a_successful_root_login_counts(self):
        self.assertIn("root-login", self.kinds("root"))
        self.assertNotIn("root-login", self.kinds("alice"))
        self.assertNotIn("root-login", self.kinds("root", "ssh_failed"))


if __name__ == "__main__":
    unittest.main()
