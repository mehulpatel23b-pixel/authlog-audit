#!/usr/bin/env python3
"""
authlog-audit - offline SSH authentication log auditor (zero dependencies).

Reads an sshd-style auth log and reports:
  - brute-force sources (many failed logins from one IP)
  - password spraying (one IP, many usernames, few tries each)
  - possible compromise (successful login after failures from same IP and user)
  - username enumeration (many invalid usernames from one IP)

It only reads the file you give it. It does not touch the network.
"""

import argparse
import json
import re
import sys
from collections import defaultdict
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta

ISO_RE = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})")
BSD_RE = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})")
ACCEPT_RE = re.compile(
    r"Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S+) "
    r"from (?P<ip>[0-9a-fA-F:.]+)",
    re.IGNORECASE,
)
FAILED_RE = re.compile(
    r"Failed (?:password|publickey|none) for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>[0-9a-fA-F:.]+)",
    re.IGNORECASE,
)
INVALID_RE = re.compile(
    r"Invalid user (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)",
    re.IGNORECASE,
)

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass
class Event:
    kind: str  # "failed", "accepted", "invalid"
    user: str
    ip: str
    timestamp: object = None  # datetime or None
    raw: str = ""


@dataclass
class Finding:
    severity: str
    rule: str
    ip: str
    summary: str
    users: list = field(default_factory=list)
    count: int = 0
    evidence: list = field(default_factory=list)


def parse_timestamp(line, year):
    m = ISO_RE.match(line)
    if m:
        raw = m.group("ts").replace(" ", "T")
        try:
            return datetime.fromisoformat(raw)
        except ValueError:
            return None
    m = BSD_RE.match(line)
    if m:
        try:
            return datetime.strptime("%d %s" % (year, m.group("ts")), "%Y %b %d %H:%M:%S")
        except ValueError:
            return None
    return None


def parse_line(line, year):
    ts = parse_timestamp(line, year)
    for kind, regex in (("accepted", ACCEPT_RE), ("failed", FAILED_RE), ("invalid", INVALID_RE)):
        m = regex.search(line)
        if m:
            return Event(kind=kind, user=m.group("user"), ip=m.group("ip"),
                         timestamp=ts, raw=line.strip())
    return None


def max_in_window(times, window):
    """Largest number of timestamped events inside any sliding window."""
    times = sorted(t for t in times if t is not None)
    best = 0
    start = 0
    for end in range(len(times)):
        while times[end] - times[start] > window:
            start += 1
        best = max(best, end - start + 1)
    return best


def _evidence(events, limit=3):
    return [e.raw[:200] for e in events[:limit]]


def audit(events, threshold, window_minutes, spray_users, compromise_minutes):
    findings = []
    window = timedelta(minutes=window_minutes)
    compromise_window = timedelta(minutes=compromise_minutes)

    failed = defaultdict(list)
    accepted = defaultdict(list)
    invalid = defaultdict(list)
    for ev in events:
        if ev.kind == "failed":
            failed[ev.ip].append(ev)
        elif ev.kind == "accepted":
            accepted[(ev.ip, ev.user)].append(ev)
        elif ev.kind == "invalid":
            invalid[ev.ip].append(ev)

    for ip, evs in sorted(failed.items()):
        users = sorted({e.user for e in evs})
        peak = max_in_window([e.timestamp for e in evs], window)
        if peak >= threshold:
            findings.append(Finding(
                severity="high",
                rule="brute-force",
                ip=ip,
                summary="%d failed logins from this IP, %d inside one %d-minute window."
                        % (len(evs), peak, window_minutes),
                users=users,
                count=len(evs),
                evidence=_evidence(evs),
            ))
        if len(users) >= spray_users:
            findings.append(Finding(
                severity="high",
                rule="password-spraying",
                ip=ip,
                summary="Logins tried for %d different usernames from this IP (%d failures)."
                        % (len(users), len(evs)),
                users=users,
                count=len(evs),
                evidence=_evidence(evs),
            ))

    for (ip, user), succs in sorted(accepted.items()):
        fails = [e for e in failed.get(ip, []) if e.user == user and e.timestamp is not None]
        for s in sorted(succs, key=lambda e: e.timestamp or datetime.min):
            if s.timestamp is None:
                continue
            prior = [f for f in fails
                     if f.timestamp <= s.timestamp
                     and s.timestamp - f.timestamp <= compromise_window]
            if prior:
                findings.append(Finding(
                    severity="critical",
                    rule="possible-compromise",
                    ip=ip,
                    summary="Successful login for '%s' after %d failed attempt(s) within %d min."
                            % (user, len(prior), compromise_minutes),
                    users=[user],
                    count=len(prior),
                    evidence=_evidence(prior + [s]),
                ))
                break

    for ip, evs in sorted(invalid.items()):
        users = sorted({e.user for e in evs})
        if len(users) >= spray_users:
            findings.append(Finding(
                severity="medium",
                rule="username-enumeration",
                ip=ip,
                summary="%d invalid usernames tried from this IP." % len(users),
                users=users,
                count=len(evs),
                evidence=_evidence(evs),
            ))

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.ip, f.rule))
    return findings


def format_text(log_path, total_lines, parsed, ignored, findings, limit):
    out = []
    out.append("authlog-audit report")
    out.append("Log: %s" % log_path)
    out.append("Lines: %d total, %d parsed, %d ignored" % (total_lines, parsed, ignored))
    out.append("Findings: %d" % len(findings))
    out.append("")
    if not findings:
        out.append("No findings for the current thresholds.")
        return "\n".join(out)
    for f in findings[:limit]:
        out.append("[%s] %s  %s" % (f.severity.upper(), f.rule, f.ip))
        out.append("  %s" % f.summary)
        if f.users:
            out.append("  Users: %s" % ", ".join(f.users[:10]) + (" ..." if len(f.users) > 10 else ""))
        if f.evidence:
            out.append("  Evidence:")
            for line in f.evidence:
                out.append("    - %s" % line)
        out.append("")
    if len(findings) > limit:
        out.append("... %d more findings not shown (use --limit)." % (len(findings) - limit))
    return "\n".join(out).rstrip()


def parse_args(argv):
    p = argparse.ArgumentParser(
        description="Offline SSH auth log auditor: brute force, spraying, compromise and enumeration checks."
    )
    p.add_argument("logfile", help="Path to an sshd-style auth log, or '-' to read from stdin.")
    p.add_argument("--json", action="store_true", help="Print findings as JSON.")
    p.add_argument("--threshold", type=int, default=10,
                   help="Failed logins in one window that count as brute force (default: 10).")
    p.add_argument("--window", type=int, default=10,
                   help="Window length in minutes for brute-force counting (default: 10).")
    p.add_argument("--spray-users", type=int, default=5,
                   help="Usernames from one IP that count as spraying/enumeration (default: 5).")
    p.add_argument("--compromise-minutes", type=int, default=15,
                   help="Minutes between a failure and a success that count as suspicious (default: 15).")
    p.add_argument("--year", type=int, default=datetime.now().year,
                   help="Year to use for classic syslog timestamps without a year (default: current year).")
    p.add_argument("--limit", type=int, default=20, help="Findings to show in text output (default: 20).")
    p.add_argument("--fail-on-findings", action="store_true",
                   help="Exit with code 1 when at least one finding is found.")
    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(argv if argv is not None else sys.argv[1:])
    if args.threshold < 1 or args.spray_users < 1 or args.window < 1 or args.compromise_minutes < 1:
        print("Error: numeric options must be 1 or more.", file=sys.stderr)
        return 2

    try:
        if args.logfile == "-":
            lines = sys.stdin.read().splitlines()
        else:
            with open(args.logfile, "r", encoding="utf-8", errors="replace") as fh:
                lines = fh.read().splitlines()
    except OSError as exc:
        print("Error: cannot read log file: %s" % exc, file=sys.stderr)
        return 2

    events = []
    ignored = 0
    for line in lines:
        if not line.strip():
            continue
        ev = parse_line(line, args.year)
        if ev is None:
            ignored += 1
        else:
            events.append(ev)

    findings = audit(events, args.threshold, args.window, args.spray_users, args.compromise_minutes)

    if args.json:
        payload = {
            "log": args.logfile,
            "lines_total": len(lines),
            "lines_parsed": len(events),
            "lines_ignored": ignored,
            "findings": [asdict(f) for f in findings],
        }
        print(json.dumps(payload, indent=2))
    else:
        print(format_text(args.logfile, len(lines), len(events), ignored, findings, args.limit))

    if args.fail_on_findings and findings:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
