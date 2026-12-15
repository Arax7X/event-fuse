# EventFuse

![Python CI](https://github.com/Arax7X/event-fuse/actions/workflows/check.yml/badge.svg)
![Release](https://img.shields.io/github/v/release/Arax7X/event-fuse)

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

## Development

```bash
python3 -m unittest test_event_fuse.py
python3 -m py_compile event_fuse.py
```
