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

The source may also be given as `src_ip`, `source_ip` or a nested `source.ip`, and the user as `username` or a nested `user.name`.

## Development

```bash
python3 -m unittest test_event_fuse.py
python3 -m py_compile event_fuse.py
```

## Newer incidents

Also reports password spraying and a successful login after repeated failures. The second needs events in time order.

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
