#!/usr/bin/env python3
"""
Mid-level cybersecurity project:
Analyze Linux auth logs for brute-force behavior and suspicious access.
"""

from __future__ import annotations

import argparse
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path


MONTH_MAP = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}

FAILED_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2}).*"
    r"Failed password for (invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)
SUCCESS_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2}).*"
    r"Accepted \S+ for (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)


@dataclass
class LoginEvent:
    timestamp: datetime
    ip: str
    user: str


def parse_timestamp(month: str, day: str, time_text: str, year: int) -> datetime:
    return datetime(year, MONTH_MAP[month], int(day), *map(int, time_text.split(":")))


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Analyze Linux auth logs for suspicious SSH activity."
    )
    parser.add_argument("logfile", type=Path, help="Path to auth.log or a similar SSH log file")
    parser.add_argument(
        "--year",
        type=int,
        default=datetime.now().year,
        help="Year to assign to log entries. Default: current year",
    )
    parser.add_argument(
        "--failure-threshold",
        type=int,
        default=5,
        help="Minimum failed logins from one IP to flag it. Default: 5",
    )
    parser.add_argument(
        "--offhours-start",
        type=int,
        default=20,
        help="Hour that begins off-hours access. Default: 20",
    )
    parser.add_argument(
        "--offhours-end",
        type=int,
        default=6,
        help="Hour that ends off-hours access. Default: 6",
    )
    return parser.parse_args()


def is_offhours(hour: int, start: int, end: int) -> bool:
    if start < end:
        return start <= hour < end
    return hour >= start or hour < end


def analyze_log(
    logfile: Path,
    year: int,
    failure_threshold: int,
    offhours_start: int,
    offhours_end: int,
) -> None:
    failures_by_ip: Counter[str] = Counter()
    failures_by_user: Counter[str] = Counter()
    recent_failed_by_ip: defaultdict[str, int] = defaultdict(int)
    suspicious_successes: list[LoginEvent] = []
    offhours_logins: list[LoginEvent] = []

    with logfile.open("r", encoding="utf-8", errors="replace") as handle:
        for raw_line in handle:
            line = raw_line.strip()

            failed_match = FAILED_RE.search(line)
            if failed_match:
                event = LoginEvent(
                    timestamp=parse_timestamp(
                        failed_match["month"],
                        failed_match["day"],
                        failed_match["time"],
                        year,
                    ),
                    ip=failed_match["ip"],
                    user=failed_match["user"],
                )
                failures_by_ip[event.ip] += 1
                failures_by_user[event.user] += 1
                recent_failed_by_ip[event.ip] += 1
                continue

            success_match = SUCCESS_RE.search(line)
            if success_match:
                event = LoginEvent(
                    timestamp=parse_timestamp(
                        success_match["month"],
                        success_match["day"],
                        success_match["time"],
                        year,
                    ),
                    ip=success_match["ip"],
                    user=success_match["user"],
                )
                if recent_failed_by_ip[event.ip] >= failure_threshold:
                    suspicious_successes.append(event)
                if is_offhours(event.timestamp.hour, offhours_start, offhours_end):
                    offhours_logins.append(event)
                recent_failed_by_ip[event.ip] = 0

    print("\nAuth Log Analyzer")
    print("-" * 17)
    print(f"Log file: {logfile}")
    print(f"Failure threshold: {failure_threshold}")
    print(f"Off-hours window: {offhours_start}:00 to {offhours_end}:00")

    print("\nTop failed-login source IPs:")
    noisy_ips = [(ip, count) for ip, count in failures_by_ip.most_common() if count >= failure_threshold]
    if noisy_ips:
        for ip, count in noisy_ips:
            print(f"- {ip}: {count} failures")
    else:
        print("- No IP exceeded the failure threshold.")

    print("\nMost targeted usernames:")
    if failures_by_user:
        for user, count in failures_by_user.most_common(5):
            print(f"- {user}: {count} failed attempts")
    else:
        print("- No failed login attempts found.")

    print("\nSuccessful logins after repeated failures:")
    if suspicious_successes:
        for event in suspicious_successes:
            print(f"- {event.timestamp} | user={event.user} | ip={event.ip}")
    else:
        print("- None detected.")

    print("\nOff-hours successful logins:")
    if offhours_logins:
        for event in offhours_logins:
            print(f"- {event.timestamp} | user={event.user} | ip={event.ip}")
    else:
        print("- None detected.")


def main() -> None:
    args = parse_args()
    if not args.logfile.exists():
        print(f"Error: file not found: {args.logfile}")
        return

    try:
        analyze_log(
            logfile=args.logfile,
            year=args.year,
            failure_threshold=args.failure_threshold,
            offhours_start=args.offhours_start,
            offhours_end=args.offhours_end,
        )
    except OSError as error:
        print(f"Error reading log file: {error}")
    except ValueError as error:
        print(f"Error parsing log data: {error}")


if __name__ == "__main__":
    main()
