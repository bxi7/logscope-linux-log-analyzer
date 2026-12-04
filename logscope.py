#!/usr/bin/env python3
"""LogScope: a small, local Linux authentication log summarizer."""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any


MONTHS = {
    name: number
    for number, name in enumerate(
        ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"),
        start=1,
    )
}
SYSLOG_PREFIX = re.compile(r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<message>.*)$")
FAILED = re.compile(r"Failed password for (?:(?:invalid user) )?(?P<user>\S+) from (?P<ip>[\da-fA-F:.]+)")
INVALID = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[\da-fA-F:.]+)")
ACCEPTED = re.compile(r"Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from (?P<ip>[\da-fA-F:.]+)")
SUDO = re.compile(r"sudo:\s+(?P<actor>\S+)\s*:\s*TTY=.*?;\s*PWD=(?P<pwd>.*?);\s*USER=(?P<target>\S+)\s*;\s*COMMAND=(?P<command>.*)$")


def parse_line(line: str, line_number: int) -> dict[str, Any] | None:
    """Return a normalized event for recognized auth/syslog lines."""
    prefix = SYSLOG_PREFIX.match(line.rstrip("\n"))
    message = prefix.group("message") if prefix else line.rstrip("\n")
    timestamp = None
    host = None
    if prefix:
        host = prefix.group("host")
        try:
            # Syslog usually omits the year; use the current year for display only.
            timestamp = datetime.strptime(
                f"{datetime.now().year} {MONTHS[prefix.group('month')]} {int(prefix.group('day'))} {prefix.group('time')}",
                "%Y %m %d %H:%M:%S",
            ).isoformat(sep=" ")
        except (ValueError, KeyError):
            timestamp = None

    for event_type, pattern in (("ssh_failed", FAILED), ("ssh_invalid_user", INVALID), ("ssh_accepted", ACCEPTED)):
        match = pattern.search(message)
        if match:
            return {
                "line": line_number,
                "timestamp": timestamp,
                "host": host,
                "event": event_type,
                "user": match.group("user"),
                "ip": match.group("ip"),
                "details": message,
            }

    match = SUDO.search(message)
    if match:
        return {
            "line": line_number,
            "timestamp": timestamp,
            "host": host,
            "event": "sudo_command",
            "user": match.group("actor"),
            "ip": None,
            "details": f"target={match.group('target')} command={match.group('command')}",
        }
    return None


def analyze(path: Path) -> dict[str, Any]:
    events: list[dict[str, Any]] = []
    try:
        with path.open("r", encoding="utf-8", errors="replace") as log_file:
            for number, line in enumerate(log_file, start=1):
                event = parse_line(line, number)
                if event:
                    events.append(event)
    except OSError as exc:
        raise RuntimeError(f"Cannot read {path}: {exc}") from exc

    event_counts = Counter(event["event"] for event in events)
    failed_ips = Counter(event["ip"] for event in events if event["event"] in {"ssh_failed", "ssh_invalid_user"} and event["ip"])
    failed_users = Counter(event["user"] for event in events if event["event"] in {"ssh_failed", "ssh_invalid_user"})
    return {
        "source": str(path),
        "total_lines_scanned": sum(1 for _ in path.open("r", encoding="utf-8", errors="replace")),
        "recognized_events": len(events),
        "event_counts": dict(sorted(event_counts.items())),
        "top_failed_source_ips": [{"ip": ip, "attempts": count} for ip, count in failed_ips.most_common(10)],
        "top_targeted_users": [{"user": user, "attempts": count} for user, count in failed_users.most_common(10)],
        "events": events,
    }


def write_csv(report: dict[str, Any], destination: Path) -> None:
    columns = ("line", "timestamp", "host", "event", "user", "ip", "details")
    with destination.open("w", encoding="utf-8-sig", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=columns)
        writer.writeheader()
        writer.writerows(report["events"])


def print_report(report: dict[str, Any]) -> None:
    print(f"LogScope report for: {report['source']}")
    print(f"Lines scanned: {report['total_lines_scanned']}")
    print(f"Recognized events: {report['recognized_events']}")
    print("\nEvent counts:")
    if report["event_counts"]:
        for event, count in report["event_counts"].items():
            print(f"  {event}: {count}")
    else:
        print("  No supported events found.")
    print("\nMost frequent source IPs in failed SSH events:")
    if report["top_failed_source_ips"]:
        for item in report["top_failed_source_ips"]:
            print(f"  {item['ip']}: {item['attempts']}")
    else:
        print("  None")
    print("\nRecent recognized events:")
    for event in report["events"][-10:]:
        stamp = f"{event['timestamp']} " if event["timestamp"] else ""
        print(f"  line {event['line']}: {stamp}{event['event']} user={event['user']} ip={event['ip'] or '-'}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Summarize SSH login and sudo events in a Linux text log.")
    parser.add_argument("logfile", type=Path, help="Path to a readable auth.log, secure, or journal text export")
    parser.add_argument("--json-out", type=Path, help="Write the full report as JSON")
    parser.add_argument("--csv-out", type=Path, help="Write recognized events as CSV")
    args = parser.parse_args()

    try:
        report = analyze(args.logfile)
        print_report(report)
        if args.json_out:
            args.json_out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        if args.csv_out:
            write_csv(report, args.csv_out)
    except (RuntimeError, OSError) as exc:
        print(f"logscope: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
