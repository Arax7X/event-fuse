# Changelog

## Unreleased

- Wrong passwords that a domain controller logs as event 4771 count as failed sign-ins, so spraying through Kerberos is seen.
- New accounts in SSH and sudo logs are reported. Service accounts that packages make are left out.
- Times with seven or other numbers of decimals, as Windows writes, are now read on Python 3.9 and 3.10.
- Names in the Markdown table can no longer add pictures, links or HTML to it.
- `--window` no longer takes minutes when one source has very many events.
- Reads Windows events as exported by Winlogbeat and `evtx_dump`.
- A new administrator that Windows names only by SID is reported under that SID, not as `-`.
- Redirected output on Windows no longer crashes on names with letters outside its codepage.
- Cutting the output short, as with `| head`, no longer ends in an error.
- New Domain and Enterprise Admins are reported.
- Locked-out Windows accounts are reported.
- New Windows accounts are reported.
- Usage covers Windows security events.
- New local administrators and a cleared security log are reported.
- Windows sign-in events 4624 and 4625 are understood.
- Accounts added to sudo or wheel are reported.
- Guesses at the root password are no longer linked to root's own `sudo` use.
- A warning says so when no event has a type the tool knows, instead of a clean score on its own.
- Reads SSH and sudo entries from `journalctl -o json`.
- Reads UTF-16 files, which Windows PowerShell writes.
- A successful login straight to root is reported.
- With verbose SSH logging, keys offered before the right one are no longer counted as failed logins.
- A file that is neither a login log nor JSON now gets a message saying what to give instead.
- Attempts on a server with password logins switched off are counted, so a key-only server under attack is no longer reported as quiet.
- An account that tries sudo without being allowed to is reported.
- Rotated logs such as `auth.log.2.gz` are read without unpacking them.
- Times such as `2026-12-30T10:00:00+0100`, from `journalctl -o short-iso`, work on Python 3.9 and 3.10.
- `--window MINUTES` counts only what one source does within that time, so a few failures spread over weeks are not reported as an attack.
- SSH and sudo logs such as `/var/log/auth.log` or `/var/log/secure` can be read directly.
- A time written as text holding the seconds since 1970 is understood, so such events are put in order.
- Mistyping a password now and then, each time followed by a successful login, is no longer reported as a guessed password.
- Can be installed with pipx or pip, which adds a `event-fuse` command.
- `--csv` exports findings for spreadsheets.
- `--markdown` prints a table of findings.
- The source and user are also read from nested objects (`source.ip`, `user.name`) and from `src_ip`, `source_ip` and `username`. Such events used to report nothing.
- `--allow` with an IPv4 network also covers the same address written as `::ffff:10.0.0.1`.
- A file holding one JSON array of events can be read, not only JSON Lines.
- Times given in milliseconds are no longer sorted thousands of years after times written as text.
- A network burst now needs 20 events from one source instead of 3; `--network-threshold` changes it.
- One or two failed logins plus sudo use is now medium, so it no longer fails a run by default.
- Events that carry a time are put in order first, so several files or newest-first exports work.
- A Unicode line separator inside a value no longer makes the whole file unreadable.
- Very deeply nested input is reported as invalid instead of crashing.
- `--allow` no longer counts hidden findings in the score.
- `--allow CIDR` leaves out findings from trusted networks.
- Reports a successful login after repeated failures.
- Finds password spraying: one source, many accounts.
- A null type or severity counts as missing, not as the word "none"
- The text report says which source or user each incident is about

## 0.1.0

- Initial JSON Lines event correlator
- Source authentication and privilege correlation
- Text and JSON reports
