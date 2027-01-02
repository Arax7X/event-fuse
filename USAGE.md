# EventFuse

EventFuse is an offline defensive JSON Lines correlator for authentication, privilege, DNS, process, and network events.

It identifies:

- Repeated authentication failures by source
- Privilege activity combined with authentication failures
- Repeated source network or DNS activity
- Severity and event-type summaries

It does not execute commands or send data to external services.

## Usage

```bash
python3 event_fuse.py events.jsonl
python3 event_fuse.py ssh.jsonl sudo.jsonl dns.jsonl --json
```

## Event example

```json
{"type":"ssh_failed","severity":"medium","source":"203.0.113.10","user":"root"}
```

A file holding one JSON array of events works too.

## Windows security events

Events exported with `EventID`, `TargetUserName` and `IpAddress` are understood: 4624 and 4625 (sign-ins), 4771 (wrong password at a domain controller), 4732 (added to Administrators) and 1102 (security log cleared). Winlogbeat records and `evtx_dump -o jsonl` output can be given as they are.

The source may also be given as `src_ip`, `source_ip` or a nested `source.ip`, and the user as `username` or a nested `user.name`.

## Development

```bash
python3 -m unittest test_event_fuse.py
python3 -m py_compile event_fuse.py
```

## Newer incidents

Also reports password spraying and a successful login after repeated failures. The second needs events in time order.

## SSH and sudo logs

```sh
event-fuse /var/log/auth.log
```

`auth.log` and `secure` files are read as they are: SSH logins that failed or worked, sudo use and
wrong sudo passwords. Other lines are skipped. The old syslog time has no year or time zone, so
the latest possible year and UTC are assumed; that matters only when mixing it with other files.

The output of `journalctl -o json` is read the same way:

```sh
journalctl -u ssh -u sshd -o json > journal.jsonl
event-fuse journal.jsonl
```

## Time window

`--window 10` reports a source only when its failures, tried accounts or network events happen
within 10 minutes of each other. Useful for logs covering days or weeks. Every event then needs a
time.

## In pipelines

```sh
event-fuse events.jsonl --fail-on medium
```

`--fail-on` sets the lowest severity that gives exit status 1: high (default), medium, low or never.

## Trusted networks

`--allow 10.0.0.0/8` leaves out findings that come from that network, such as your own scanner. Repeat it for more than one. The counts still include that traffic.

## Time order

When every event has a `timestamp`, `time` or `@timestamp` field (ISO 8601 or seconds), events are sorted before they are compared. Otherwise they are read in the order given.

## Network bursts

A source needs 20 DNS or network events to be reported. Change this with `--network-threshold N`.

## Markdown report

`--markdown` prints the findings as a table for a ticket or an incident note.

## Spreadsheet export

`--csv > findings.csv` opens in Excel. Text that Excel would run as a formula is quoted.

## Install as a command

```sh
pipx install git+https://github.com/Arax7X/event-fuse
event-fuse --help
```

`pip install` works too, inside a virtual environment.
