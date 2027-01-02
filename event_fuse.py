#!/usr/bin/env python3
import argparse
import ipaddress
import json
import re
import csv
import gzip
import os
import sys
import zlib
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Optional


# "Jan  5 10:00:00 host program[12]: message", or the same with an ISO 8601 time.
SYSLOG = re.compile(r"(?P<time>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) \S+ "
                    r"(?P<program>[^\s:\[]+)(?:\[\d+\])?: +(?P<message>.*)")
# The user name is typed by the visitor, so the address is taken from the end of the line.
SSH_LOGIN = re.compile(r"(?P<result>Failed|Accepted) (?:password|publickey|keyboard-interactive/pam) for "
                       r"(?:invalid user )?(?P<user>.*) from (?P<source>\S+) port \d+(?: ssh2.*)?")


def syslog_time(text: str) -> str:
    if text[0].isdigit():
        return text
    # The old format has no year: the latest one that does not put the line in the future.
    now = datetime.now()
    for year in range(now.year, now.year - 9, -1):
        try:
            moment = datetime.strptime(f"{year} {text}", "%Y %b %d %H:%M:%S")
        except ValueError:
            continue
        if (moment - now).days < 2:
            return moment.isoformat()
    return text


# With password logins switched off, a refused attempt logs only one of these.
SSH_UNKNOWN_USER = re.compile(r"Invalid user (?P<user>.*) from (?P<source>\S+) port \d+")
SSH_GAVE_UP = re.compile(r"(?:Connection (?:closed|reset) by|Disconnected from) authenticating user "
                         r"(?P<user>.*) (?P<source>[0-9a-fA-F:.]+) port \d+ \[preauth\]")


def auth_log(lines: List[str]) -> List[dict]:
    """The events of a whole log. An attempt that writes several lines counts once."""
    def connection(found):
        return re.search(r"\[(\d+)\]: ", found.string[:found.start("message")])

    parsed = [found for found in map(SYSLOG.match, lines) if found and found["program"] in ("sshd", "sshd-session")]
    # A connection with a "Failed ..." or "Accepted ..." line is counted by that line.
    counted = {connection(f)[1] for f in parsed if connection(f) and SSH_LOGIN.fullmatch(f["message"].rstrip())}
    # With verbose logging an SSH agent writes "Failed publickey" for each key it offers
    # before the right one. A connection that then logs in with a key was not guessing.
    key_logins = {connection(f)[1] for f in parsed
                  if connection(f) and f["message"].startswith("Accepted publickey ")}
    events = []
    for line in lines:
        found = SYSLOG.match(line)
        ssh = bool(found) and found["program"] in ("sshd", "sshd-session")
        if (ssh and found["message"].startswith("Failed publickey ")
                and connection(found) and connection(found)[1] in key_logins):
            continue
        events.extend(auth_log_events(line))
        if not ssh:
            continue
        message = found["message"].rstrip()
        attempt = SSH_UNKNOWN_USER.fullmatch(message) or SSH_GAVE_UP.fullmatch(message)
        number = connection(found)
        if attempt and number and number[1] not in counted:
            counted.add(number[1])
            events.append({"timestamp": syslog_time(found["time"]), "type": "ssh_failed",
                           "user": attempt["user"], "source": attempt["source"]})
    return events


def journal_line(entry: dict) -> str:
    """One entry of "journalctl -o json" as the syslog line it stands for."""
    def text(key):
        value = entry.get(key)
        # journalctl writes text that is not UTF-8 as a list of byte values.
        if isinstance(value, list) and all(isinstance(byte, int) and 0 <= byte < 256 for byte in value):
            value = bytes(value).decode("utf-8", errors="replace")
        # One entry stays one line, whatever a visitor typed as a name.
        return value.replace("\r", " ").replace("\n", " ") if isinstance(value, str) else ""

    try:
        moment = datetime.fromtimestamp(int(text("__REALTIME_TIMESTAMP")) / 1_000_000, timezone.utc)
    except (ValueError, OverflowError, OSError):
        return ""
    program = text("SYSLOG_IDENTIFIER") or text("_COMM")
    pid = text("_PID")
    tag = f"{program}[{pid}]" if pid.isdigit() else program
    return f"{moment.isoformat()} {text('_HOSTNAME') or 'host'} {tag}: {text('MESSAGE')}"


def auth_log_events(line: str) -> List[dict]:
    """SSH logins and sudo use in one line of auth.log or secure; other lines give nothing."""
    found = SYSLOG.match(line)
    if not found:
        return []
    program, message = found["program"], found["message"].rstrip()
    repeated = re.fullmatch(r"message repeated (\d+) times: \[ *(.*?) *\]", message)
    count, message = (min(int(repeated[1]), 1000), repeated[2]) if repeated else (1, message)
    event = {"timestamp": syslog_time(found["time"])}
    if program in ("sshd", "sshd-session"):
        login = SSH_LOGIN.fullmatch(message)
        if not login:
            return []
        event.update(type="ssh_failed" if login["result"] == "Failed" else "ssh_accepted",
                     user=login["user"], source=login["source"])
    elif program == "sudo":
        used = re.match(r"(?P<user>\S+) : (?P<rest>.*COMMAND=.*)", message)
        if not used:
            return []
        if re.match(r"(?:user NOT in sudoers|user NOT authorized on host|command not allowed) ;", used["rest"]):
            return [dict(event, type="sudo_refused", user=used["user"])]
        wrong = re.match(r"(\d+) incorrect password attempt", used["rest"])
        # A refused command was not run, so it is not privilege use.
        if not wrong and not used["rest"].startswith(("TTY=", "PWD=")):
            return []
        event.update(type="auth_failed" if wrong else "sudo", user=used["user"])
        count *= min(int(wrong[1]), 1000) if wrong else 1
    elif program == "useradd" and message.startswith("new user:"):
        new = re.match(r"new user: name=(?P<name>[^,]+), UID=(?P<uid>\d+),", message)
        # Installing a package makes service accounts below 1000; number 0 is a second root.
        if not new or 0 < int(new["uid"]) < 1000:
            return []
        event.update(type="account_created", user=new["name"])
    elif program in ("useradd", "usermod", "gpasswd"):
        added = re.match(r"(?:add \x27(?P<one>[^\x27]+)\x27 to group \x27(?:sudo|wheel)\x27"
                         r"|user (?P<two>\S+) added by \S+ to group (?:sudo|wheel))$", message)
        if not added:
            return []
        event.update(type="admin_granted", user=added["one"] or added["two"])
    else:
        return []
    return [dict(event) for _ in range(count)]


def read_events(path: Path) -> List[dict]:
    """One JSON event per line, a JSON array, or an SSH and sudo log in syslog form."""
    events = []
    data = path.read_bytes()
    if data.startswith(b"\x1f\x8b"):
        try:
            data = gzip.decompress(data)
        except (EOFError, zlib.error) as error:
            raise ValueError(f"{path}: damaged gzip file: {error}") from None
    # Windows PowerShell writes UTF-16 when output is sent to a file.
    encoding = "utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
    text = data.decode(encoding, errors="replace")
    if text.lstrip().startswith("["):
        try:
            events = json.loads(text)
        except (json.JSONDecodeError, RecursionError) as error:
            raise ValueError(f"{path}: invalid JSON: {error}") from error
        if not isinstance(events, list) or not all(isinstance(event, dict) for event in events):
            raise ValueError(f"{path}: every event must be a JSON object")
        return events
    lines = text.split("\n")
    first = next((line.lstrip() for line in lines if line.strip()), "")
    if not first.startswith("{") and any(SYSLOG.match(line) for line in lines):
        return auth_log([line.rstrip("\r") for line in lines])
    if first and not first.startswith("{"):
        raise ValueError(f"{path}: not an SSH or sudo log and not JSON. Give a login log such as "
                         "/var/log/auth.log, or one JSON event per line.")
    for line_number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except (json.JSONDecodeError, RecursionError) as error:
            raise ValueError(f"{path}:{line_number}: invalid JSON: {error}") from error
        if not isinstance(event, dict):
            raise ValueError(f"{path}:{line_number}: event must be a JSON object")
        events.append(event)
    if events and all("__REALTIME_TIMESTAMP" in event for event in events):
        return auth_log([journal_line(event) for event in events])
    return events


# The event types that any finding is built from.
KNOWN_TYPES = {"ssh_failed", "auth_failed", "login_failed", "ssh_accepted", "auth_success", "login_success",
               "sudo", "privilege_change", "sudo_refused", "admin_granted", "account_created", "account_locked", "log_cleared", "dns_query", "network_connection",
               "socket_connection"}


def named(event: dict, field: str, inner: tuple, others: tuple):
    """The source or user, also as nested objects and under other common names."""
    for value in [event.get(field), *map(event.get, others)]:
        if isinstance(value, dict):
            value = next((value[key] for key in inner if value.get(key)), None)
        if value:
            return value
    return None


WINDOWS_TYPES = {"4624": "auth_success", "4625": "auth_failed"}


def flat_windows(item: dict) -> dict:
    """The event data of a Winlogbeat or evtx_dump record, moved to the top level."""
    winlog, event = item.get("winlog"), item.get("Event")
    if isinstance(winlog, dict) and "event_id" in winlog:
        number, data, when = winlog["event_id"], winlog.get("event_data"), item.get("@timestamp")
    elif isinstance(event, dict) and isinstance(event.get("System"), dict):
        system = event["System"]
        number, data, when = system.get("EventID"), event.get("EventData"), system.get("TimeCreated")
        if isinstance(number, dict):
            number = number.get("#text")
        if isinstance(when, dict) and isinstance(when.get("#attributes"), dict):
            when = when["#attributes"].get("SystemTime")
    else:
        return item
    flat = dict(item, **(data if isinstance(data, dict) else {}), EventID=number)
    flat.setdefault("timestamp", when)
    return flat


def from_windows(item: dict) -> dict:
    """A Windows security event exported with EventID, TargetUserName and IpAddress."""
    number = str(item.get("EventID", item.get("event_id", "")))
    # S-1-5-32-544 is the local Administrators group, whatever language Windows uses.
    # 512 and 519 are the Domain Admins and Enterprise Admins groups.
    domain_admins = number in {"4728", "4756"} and str(item.get("TargetSid")).endswith(("-512", "-519"))
    local_admins = number == "4732" and str(item.get("TargetSid")) == "S-1-5-32-544"
    if (domain_admins or local_admins) and "type" not in item:
        # For local accounts Windows writes "-" as the name and gives only the SID.
        name = item.get("MemberName")
        item.update(type="admin_granted", user=name if name and name != "-" else item.get("MemberSid"))
        return item
    if number == "4720" and "type" not in item:
        item.update(type="account_created", user=item.get("TargetUserName"))
        return item
    if number == "4740" and "type" not in item:
        item.update(type="account_locked", user=item.get("TargetUserName"))
        return item
    if number == "1102" and "type" not in item:
        item.update(type="log_cleared", user=item.get("SubjectUserName"))
        return item
    # A domain controller logs a wrong password as a failed Kerberos pre-authentication (0x18).
    if number == "4771" and "type" not in item and str(item.get("Status", "")).lower() == "0x18":
        item.update(type="auth_failed", user=item.get("TargetUserName"))
        address = str(item.get("IpAddress", "")).removeprefix("::ffff:")
        if address and address != "-":
            item["source"] = address
        item.setdefault("timestamp", item.get("TimeCreated"))
        return item
    if "type" in item or number not in WINDOWS_TYPES:
        return item
    # Services and the machine itself log in all the time; only people over the network count.
    if number == "4624" and str(item.get("LogonType", "")) not in {"3", "10"}:
        return item
    item.update(type=WINDOWS_TYPES[number], user=item.get("TargetUserName") or item.get("user"))
    address = item.get("IpAddress")
    if address and address != "-":
        item["source"] = address
    item.setdefault("timestamp", item.get("TimeCreated"))
    return item


def normalize(events: Iterable[dict]) -> List[dict]:
    normalized = []
    for event in events:
        item = from_windows(flat_windows(dict(event)))
        item["type"] = str(item.get("type") or "unknown").lower()
        item["severity"] = str(item.get("severity") or "info").lower()
        item["source"] = named(item, "source", ("ip", "address"), ("src_ip", "source_ip", "source.ip"))
        item["user"] = named(item, "user", ("name", "id"), ("username", "user.name"))
        normalized.append(item)
    return normalized


def event_time(event: dict) -> Optional[float]:
    value = event.get("timestamp", event.get("time", event.get("@timestamp")))
    if isinstance(value, str) and re.fullmatch(r"\d{9,}(\.\d+)?", value.strip()):
        # Some tools write the seconds since 1970 as text.
        value = float(value)
    if isinstance(value, (int, float)):
        # Many tools write milliseconds; no log is from the year 5000 in seconds.
        return value / 1000 if value > 1e11 else float(value)
    try:
        # Python before 3.11 reads a fraction of a second only when it has six digits; Windows writes seven.
        text = re.sub(r"(:\d\d)\.(\d+)", lambda m: m.group(1) + "." + m.group(2)[:6].ljust(6, "0"), str(value))
        moment = datetime.fromisoformat(re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", text.replace("Z", "+00:00")))
    except ValueError:
        return None
    # A time without a zone is read as UTC.
    return (moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)).timestamp()


def in_time_order(events: List[dict]) -> List[dict]:
    """Sorted by time when every event has one, otherwise as given."""
    times = [event_time(event) for event in events]
    if None in times:
        return events
    return [event for _, event in sorted(zip(times, events), key=lambda pair: pair[0])]


def busiest(events: List[dict], window: Optional[float], key=None) -> int:
    """The most of these events that fall within the window, or of the different values key gives them."""
    if window is None:
        return len(events) if key is None else len({key(event) for event in events})
    best, start = 0, 0
    times = [event_time(event) for event in events]
    keys = None if key is None else [key(event) for event in events]
    # The values now in the window, counted as it moves, so that each event is handled twice at most.
    inside = Counter()
    for end, moment in enumerate(times):
        if keys:
            inside[keys[end]] += 1
        while moment - times[start] > window:
            if keys:
                inside[keys[start]] -= 1
                if not inside[keys[start]]:
                    del inside[keys[start]]
            start += 1
        best = max(best, end - start + 1 if keys is None else len(inside))
    return best


def correlate(events: List[dict], network_threshold: int = 20, window: Optional[float] = None) -> dict:
    """With a window, in seconds, only what happens that close together counts for a source."""
    events = in_time_order(normalize(events))
    if window is not None and any(event_time(event) is None for event in events):
        raise ValueError("a time window needs a time on every event")
    by_source: Dict[str, List[dict]] = defaultdict(list)
    by_user: Dict[str, List[dict]] = defaultdict(list)
    type_counts = Counter()
    severity_counts = Counter()
    incidents = []

    for event in events:
        event_type = event["type"]
        severity = event["severity"]
        type_counts[event_type] += 1
        severity_counts[severity] += 1
        source = event.get("source")
        user = event.get("user")
        if source:
            by_source[str(source)].append(event)
        if user:
            by_user[str(user)].append(event)

    for source, source_events in by_source.items():
        failures_here = [event for event in source_events
                         if event["type"] in {"ssh_failed", "auth_failed", "login_failed"}]
        failed_auth = busiest(failures_here, window)
        dns_or_network = busiest(
            [event for event in source_events
             if event["type"] in {"dns_query", "network_connection", "socket_connection"}], window)
        if failed_auth >= 3:
            incidents.append({
                "kind": "repeated-auth-source",
                "severity": "high" if failed_auth >= 10 else "medium",
                "source": source,
                "failed_auth": failed_auth,
                "related_events": len(source_events),
                "recommendation": "Review authentication throttling, source reputation, and access controls.",
            })
        tried = busiest([event for event in failures_here if event.get("user")], window,
                        lambda event: str(event["user"]))
        if tried >= 5:
            incidents.append({
                "kind": "password-spraying",
                "severity": "high",
                "source": source,
                "accounts": tried,
                "related_events": len(source_events),
                "recommendation": "Block the source and check those accounts for successful logins.",
            })
        failed_users = []
        for event in source_events:
            if event["type"] in {"ssh_failed", "auth_failed", "login_failed"}:
                failed_users.append((event.get("user"), event_time(event)))
            elif event["type"] in {"ssh_accepted", "auth_success", "login_success"}:
                if window is not None:
                    since = event_time(event) - window
                    failed_users = [(user, when) for user, when in failed_users if when >= since]
                failed_first = len(failed_users)
                if failed_first < 3:
                    # A typo or two before getting in: forget those, keep other accounts' failures.
                    failed_users = [(user, when) for user, when in failed_users if user != event.get("user")]
                    continue
                incidents.append({
                    "kind": "success-after-failures",
                    "severity": "high",
                    "source": source,
                    "failed_auth": failed_first,
                    "related_events": len(source_events),
                    "recommendation": "Check this login now: it may be a guessed password.",
                })
                break
        if dns_or_network >= network_threshold:
            incidents.append({
                "kind": "source-network-burst",
                "severity": "medium",
                "source": source,
                "network_events": dns_or_network,
                "related_events": len(source_events),
                "recommendation": "Review the source in the context of authorized DNS and network activity.",
            })

    for source, source_events in by_source.items():
        logins = sum(event["type"] in {"ssh_accepted", "auth_success", "login_success"}
                     and str(event.get("user")) == "root" for event in source_events)
        if logins:
            incidents.append({
                "kind": "root-login",
                "severity": "medium",
                "source": source,
                "logins": logins,
                "recommendation": "Log in with a named account and use sudo; turn direct root login off.",
            })

    cleared = sum(event["type"] == "log_cleared" for event in events)
    if cleared:
        incidents.append({
            "kind": "security-log-cleared",
            "severity": "high",
            "cleared": cleared,
            "recommendation": "Find out who cleared the log; attackers do this to hide their steps.",
        })

    for user, user_events in by_user.items():
        if any(event["type"] == "account_locked" for event in user_events):
            incidents.append({
                "kind": "account-locked-out",
                "severity": "medium",
                "user": user,
                "recommendation": "Find where the wrong passwords come from before unlocking the account.",
            })
        if any(event["type"] == "account_created" for event in user_events):
            incidents.append({
                "kind": "account-created",
                "severity": "medium",
                "user": user,
                "recommendation": "Confirm that this new account was expected.",
            })
        if any(event["type"] == "admin_granted" for event in user_events):
            incidents.append({
                "kind": "admin-rights-granted",
                "severity": "high",
                "user": user,
                "recommendation": "Confirm that this person should be an administrator.",
            })
        refused = sum(event["type"] == "sudo_refused" for event in user_events)
        if refused:
            incidents.append({
                "kind": "sudo-not-allowed",
                "severity": "medium",
                "user": user,
                "refused": refused,
                "recommendation": "Check why this account tried to run a command it may not run.",
            })
        sudo_events = sum(event["type"] in {"sudo", "privilege_change"} for event in user_events)
        failures = sum(
            event["type"] in {"auth_failed", "ssh_failed", "login_failed"}
            for event in user_events
        )
        # Every server on the internet gets guesses at root, and root has no privilege to gain.
        if sudo_events and failures and user != "root":
            incidents.append({
                "kind": "privilege-and-auth-correlation",
                # One mistyped password before using sudo is everyday work.
                "severity": "high" if failures >= 3 else "medium",
                "user": user,
                "sudo_events": sudo_events,
                "failures": failures,
                "recommendation": "Review privilege usage and authentication failures in the same account timeline.",
            })

    incidents.sort(
        key=lambda incident: (
            {"high": 0, "medium": 1, "low": 2, "info": 3}[incident["severity"]],
            incident["kind"],
        )
    )
    score = 100
    score -= sum({"high": 15, "medium": 8, "low": 3, "info": 0}[item["severity"]] for item in incidents)
    score = max(score, 0)

    return {
        "events": len(events),
        "type_counts": dict(type_counts),
        "severity_counts": dict(severity_counts),
        "score": score,
        "incidents": incidents,
    }


def trusted(source, networks) -> bool:
    try:
        address = ipaddress.ip_address(str(source))
    except ValueError:
        return False
    # A server listening on IPv6 writes IPv4 clients as ::ffff:10.0.0.1.
    address = getattr(address, "ipv4_mapped", None) or address
    return any(address in network for network in networks)


def markdown_table(header, rows):
    # A user name is typed by whoever connects, and must not become a picture, link or tag.
    cell = lambda value: re.sub(r"([\\|\[\]<`])", r"\\\1", str(value)).replace("\r", " ").replace("\n", " ")
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(map(cell, row)) + " |" for row in rows]
    return "\n".join(lines)


def table_rows(report):
    return [[f["severity"], f["kind"], f.get("source") or "", f.get("user") or "", f["recommendation"]]
            for f in report["incidents"]]


def safe_cell(value):
    """Excel runs a cell that starts with = + - or @ as a formula, so text is quoted."""
    text = "" if value is None else str(value)
    if text[:1] in ("=", "+", "-", "@", "\t", "\r") and not re.fullmatch(r"-?\d+(\.\d+)?", text):
        return "'" + text
    return text


def write_csv(header, rows):
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(header)
    writer.writerows([safe_cell(value) for value in row] for row in rows)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Offline defensive JSON Lines event correlator.")
    parser.add_argument("inputs", nargs="+")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true", dest="as_json")
    output.add_argument("--markdown", action="store_true", help="a table for tickets and reports")
    output.add_argument("--csv", action="store_true", help="for spreadsheets")
    parser.add_argument("--fail-on", choices=["high", "medium", "low", "never"], default="high",
                        help="lowest severity that gives exit status 1")
    parser.add_argument("--allow", action="append", default=[], metavar="CIDR", type=ipaddress.ip_network,
                        help="trusted network whose findings are left out (repeatable)")
    parser.add_argument("--network-threshold", type=int, default=20, metavar="N",
                        help="DNS or network events from one source that count as a burst (default 20)")
    parser.add_argument("--window", type=float, metavar="MINUTES",
                        help="count only what one source does within this much time")
    args = parser.parse_args(argv)
    if args.window is not None and not args.window > 0:
        parser.error("--window must be above 0")
    if args.network_threshold < 1:
        parser.error("--network-threshold must be at least 1")

    events = []
    try:
        for input_name in args.inputs:
            events.extend(read_events(Path(input_name)))
    except (OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2

    try:
        report = correlate(events, args.network_threshold,
                           None if args.window is None else args.window * 60)
    except ValueError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2
    if report["events"] and not KNOWN_TYPES & set(report["type_counts"]):
        print("warning: no event has a type this tool knows, so the score says nothing. "
              "Events need a \"type\" such as ssh_failed, sudo or dns_query.", file=sys.stderr)
    report["incidents"] = [i for i in report["incidents"] if not trusted(i.get("source"), args.allow)]
    report["score"] = max(0, 100 - sum({"high": 15, "medium": 8, "low": 3, "info": 0}[i["severity"]]
                                       for i in report["incidents"]))
    if args.as_json:
        print(json.dumps(report, indent=2))
    elif args.csv:
        write_csv(["severity", "finding", "source", "user", "action"], table_rows(report))
    elif args.markdown:
        print(markdown_table(["Severity", "Finding", "Source", "User", "What to do"], table_rows(report)))
    else:
        print(f"Events: {report['events']}")
        print(f"Score: {report['score']}/100")
        if not report["incidents"]:
            print("No correlated incidents found")
        else:
            for incident in report["incidents"]:
                who = incident.get("source") or incident.get("user")
                print(
                    f"[{incident['severity']}] {incident['kind']} ({who}) — "
                    f"{incident['recommendation']}"
                )
    levels = {"high": {"high"}, "medium": {"high", "medium"},
              "low": {"high", "medium", "low"}, "never": set()}[args.fail_on]
    return 1 if any(item["severity"] in levels for item in report["incidents"]) else 0


def run():
    """main(), but quiet when the reader of a pipe stops early, as `head` does."""
    # Redirected output on Windows cannot hold every letter that a name can.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    try:
        code = main()
        sys.stdout.flush()
        return code
    except BrokenPipeError:
        # Send what is still buffered nowhere, so that exiting stays quiet too.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 141


if __name__ == "__main__":
    raise SystemExit(run())
