# authlog-audit

An offline SSH auth log auditor. It uses only the Python standard library.

It reads an sshd-style auth log and reports:

- **brute-force** (high): many failed logins from one IP inside a short window
- **password-spraying** (high): one IP tries many different usernames
- **possible-compromise** (critical): a successful login right after failures from the same IP and user
- **username-enumeration** (medium): many invalid usernames from one IP

It works on authorized logs only. It makes no network connections and changes no files.

## Requirements

- Python 3.9 or newer
- No third-party packages (see `requirements.txt`)

## Install

```bash
git clone https://github.com/mehulpatel23b-pixel/authlog-audit.git
cd authlog-audit
python3 authlog_audit.py --help
```

## Usage

```bash
# Text report
python3 authlog_audit.py /var/log/auth.log

# JSON report
python3 authlog_audit.py /var/log/auth.log --json

# Try the sample log
python3 authlog_audit.py examples/sample_auth.log

# Read from stdin
journalctl -u ssh --no-pager | python3 authlog_audit.py -

# Use in a script: exit 1 when something is found
python3 authlog_audit.py examples/sample_auth.log --fail-on-findings
```

### Options

| Option | Default | Meaning |
| --- | --- | --- |
| `--json` | off | Print the report as JSON |
| `--threshold N` | 10 | Failed logins in one window that count as brute force |
| `--window M` | 10 | Window length in minutes |
| `--spray-users N` | 5 | Different usernames from one IP that count as spraying |
| `--compromise-minutes M` | 15 | Time between a failure and a success that counts as suspicious |
| `--year YYYY` | current year | Year for syslog timestamps that have no year |
| `--limit N` | 20 | Findings to show in text output |
| `--fail-on-findings` | off | Exit with code 1 when a finding exists |

Exit codes: `0` = clean (or findings without `--fail-on-findings`), `1` = findings with `--fail-on-findings`, `2` = usage or file error.

## Sample output

```text
authlog-audit report
Log: examples/sample_auth.log
Lines: 26 total, 26 parsed, 0 ignored
Findings: 4

[CRITICAL] possible-compromise  203.0.113.45
  Successful login for 'root' after 12 failed attempt(s) within 15 min.
  Users: root
  Evidence:
    - 2026-12-17T06:12:40+05:30 server01 sshd[1202]: Failed password for root from 203.0.113.45 port 40001 ssh2
    - 2026-12-17T06:12:52+05:30 server01 sshd[1203]: Failed password for root from 203.0.113.45 port 40002 ssh2
    - 2026-12-17T06:13:01+05:30 server01 sshd[1204]: Failed password for root from 203.0.113.45 port 40003 ssh2

[HIGH] brute-force  203.0.113.45
  ...
```

Supported log lines: `Accepted password|publickey|keyboard-interactive/pam for USER from IP`, `Failed password|publickey|none for [invalid user] USER from IP`, and `Invalid user USER from IP`. Lines that do not match are skipped and counted as ignored.

## Limits

- It checks only the lines and thresholds you give it. A clean report does not prove the host is safe.
- It does not know your normal login pattern, so treat findings as leads to check, not proof.
- Timestamps in classic syslog format (`Dec 17 06:12:40`) have no year. Set `--year` when you audit an old log around New Year.

## Legal and ethical use

Use this tool only on logs and systems you own or are allowed to audit. Do not use it to plan or hide attacks. Findings can contain usernames and IP addresses. Keep reports private.
