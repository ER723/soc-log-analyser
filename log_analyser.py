#!/usr/bin/env python3
"""
SOC Log Analyser (Tier 1) — free, lightweight, dependency-free (stdlib only).

Ingests:
  - Linux auth logs (/var/log/auth.log or /var/log/secure) — SSH brute force,
    invalid users, successful logins, sudo usage.
  - OSSEC alerts (alerts.json, one JSON object per line — OSSEC's jsonout_output).

Correlates events by source IP and flags brute-force / anomalous activity.
Outputs a color-coded terminal triage summary and an optional CSV export.

Usage:
  python3 log_analyser.py --auth /var/log/auth.log --ossec /var/ossec/logs/alerts/alerts.json
  python3 log_analyser.py --auth /var/log/auth.log --watch
  python3 log_analyser.py --auth /var/log/auth.log --csv report.csv

No third-party dependencies. No network access required. Designed to run on
low-RAM VMs (tested target: 8GB VirtualBox Kali).
"""

import argparse
import csv
import json
import os
import re
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta


# ---------- Terminal colors (no deps) ----------
class C:
    RED = "\033[91m"
    YEL = "\033[93m"
    GRN = "\033[92m"
    CYN = "\033[96m"
    BLD = "\033[1m"
    END = "\033[0m"

def sev_color(level):
    if level >= 12:
        return C.RED
    if level >= 7:
        return C.YEL
    return C.GRN

# ---------- Untrusted-input hardening ----------
# Usernames, sudo commands and OSSEC text all originate from attacker-influenced
# log lines, so they must never reach an analyst's terminal or spreadsheet raw.
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

def clean(value):
    """Replace control chars (incl. ANSI ESC) so log text can't spoof terminal output."""
    return _CTRL_RE.sub("?", str(value))

def csv_safe(value):
    """Neutralise spreadsheet formula injection (CWE-1236) in a CSV cell."""
    if not isinstance(value, str):
        return value
    if value.startswith(_FORMULA_PREFIXES) and value != "-":
        return "'" + value
    return value

# ---------- File path hardening ----------
# Paths come from the command line. Resolve symlinks/.. up front and refuse
# anything that is not a plain file (directories, devices such as /dev/zero,
# FIFOs that would block forever, embedded NUL bytes).
def _input_file(path):
    """Return the resolved path of a log file to read, or None if unsafe."""
    try:
        real = os.path.realpath(path)
    except ValueError:
        print(f"{C.YEL}[!] invalid path: {clean(path)!r}{C.END}", file=sys.stderr)
        return None
    if os.path.exists(real) and not os.path.isfile(real):
        print(f"{C.YEL}[!] not a regular file: {clean(path)}{C.END}", file=sys.stderr)
        return None
    return real  # a missing file is reported by the caller's open()

def _output_file(path):
    """Return the resolved path to write a report to, or None if unsafe."""
    try:
        real = os.path.realpath(path)
    except ValueError:
        print(f"{C.YEL}[!] invalid path: {clean(path)!r}{C.END}", file=sys.stderr)
        return None
    if (os.path.exists(real) and not os.path.isfile(real)) or \
            not os.path.isdir(os.path.dirname(real)):
        print(f"{C.YEL}[!] cannot write report to: {clean(path)}{C.END}", file=sys.stderr)
        return None
    return real

# ---------- Auth log parsing ----------
# Source address: IPv4 or IPv6 (sshd logs both).
_IP = r"(?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]*:[0-9a-fA-F:.]+)"
FAILED_PW_RE = re.compile(
    r"Failed password for (invalid user )?(?P<user>\S+) from " + _IP + r"(?: port (?P<port>\d+))?"
)
INVALID_USER_RE = re.compile(
    r"Invalid user (?P<user>\S+) from " + _IP + r"(?: port (?P<port>\d+))?"
)
ACCEPTED_RE = re.compile(
    r"Accepted (?P<method>\S+) for (?P<user>\S+) from " + _IP + r"(?: port (?P<port>\d+))?"
)
SUDO_RE = re.compile(
    r"sudo:\s+(?P<user>\S+) : .*COMMAND=(?P<cmd>.+)"
)
SYSLOG_TS_RE = re.compile(r"^(?P<ts>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})")
ISO_TS_RE = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})")

def parse_syslog_ts(line, year=None):
    # Modern rsyslog (default on current Kali) writes ISO8601 timestamps.
    m = ISO_TS_RE.match(line)
    if m:
        try:
            return datetime.strptime(m.group("ts"), "%Y-%m-%dT%H:%M:%S")
        except ValueError:
            pass
    # Fall back to classic BSD syslog format ("Sep 15 18:41:22").
    m = SYSLOG_TS_RE.match(line)
    if not m:
        return None
    # Classic syslog has no year. Assume the current one, but a timestamp that
    # would land in the future means the line is from last year (e.g. a log
    # read on 1 Jan still holds 31 Dec). Also lets "Feb 29" resolve to the
    # most recent leap year instead of being dropped.
    now = datetime.now()
    start = year or now.year
    for y in range(start, start - 5, -1):
        try:
            ts = datetime.strptime(f"{y} {m.group('ts')}", "%Y %b %d %H:%M:%S")
        except ValueError:
            continue
        if year is None and ts > now + timedelta(days=1):
            continue
        return ts
    return None

def parse_auth_log(path):
    """Yields normalized event dicts from an auth.log/secure file."""
    events = []
    real = _input_file(path)
    if real is None:
        return events
    try:
        with open(real, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                ts = parse_syslog_ts(line)
                m = FAILED_PW_RE.search(line)
                if m:
                    events.append({"ts": ts, "type": "failed_login",
                                    "user": m.group("user"), "ip": m.group("ip"),
                                    "port": m.group("port"),
                                    "raw": line.strip()})
                    continue
                m = INVALID_USER_RE.search(line)
                if m:
                    events.append({"ts": ts, "type": "invalid_user",
                                    "user": m.group("user"), "ip": m.group("ip"),
                                    "port": m.group("port"),
                                    "raw": line.strip()})
                    continue
                m = ACCEPTED_RE.search(line)
                if m:
                    events.append({"ts": ts, "type": "accepted_login",
                                    "user": m.group("user"), "ip": m.group("ip"),
                                    "port": m.group("port"),
                                    "raw": line.strip()})
                    continue
                m = SUDO_RE.search(line)
                if m:
                    events.append({"ts": ts, "type": "sudo",
                                    "user": m.group("user"), "ip": None,
                                    "cmd": m.group("cmd"), "raw": line.strip()})
                    continue
    except FileNotFoundError:
        print(f"{C.YEL}[!] auth log not found: {path}{C.END}", file=sys.stderr)
    return events

# ---------- OSSEC alert parsing ----------
def parse_ossec_alerts(path):
    """OSSEC jsonout_output alerts.json — one JSON object per line."""
    events = []
    real = _input_file(path)
    if real is None:
        return events
    try:
        with open(real, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(obj, dict):
                    # Valid JSON but not an alert object (e.g. a bare
                    # number, string, or list) — not a real OSSEC alert.
                    continue
                rule = obj.get("rule", {})
                if not isinstance(rule, dict):
                    rule = {}
                events.append({
                    "type": "ossec_alert",
                    "level": rule.get("level", 0),
                    "description": rule.get("description", ""),
                    "ip": obj.get("srcip"),
                    "full_log": obj.get("full_log", "")[:200],
                })
    except FileNotFoundError:
        print(f"{C.YEL}[!] OSSEC alerts file not found: {path}{C.END}", file=sys.stderr)
    return events

# ---------- Correlation / triage logic ----------
BRUTE_FORCE_THRESHOLD = 5     # failed logins
BRUTE_FORCE_WINDOW_MIN = 10   # within N minutes

def _attempts(events):
    """Failed-login attempts per source IP, one entry per real attempt.

    sshd logs BOTH "Invalid user X from IP port N" and "Failed password for
    invalid user X from IP port N" for a single attempt by a non-existent
    user. Counting both would flag a brute force after just 3 attempts, so an
    invalid_user line is dropped when a failed_login for the same
    (ip, user, port) connection exists.
    """
    failed_conns = {(e["ip"], e["user"], e.get("port")) for e in events
                    if e["type"] == "failed_login" and e.get("port")}
    by_ip = defaultdict(list)
    for e in events:
        if e["type"] not in ("failed_login", "invalid_user") or not e["ip"]:
            continue
        if (e["type"] == "invalid_user" and e.get("port")
                and (e["ip"], e["user"], e["port"]) in failed_conns):
            continue
        by_ip[e["ip"]].append(e)
    return by_ip

def correlate(auth_events):
    """Group failed logins by source IP and flag brute-force patterns."""
    window = timedelta(minutes=BRUTE_FORCE_WINDOW_MIN)
    flags = []
    for ip, evs in _attempts(auth_events).items():
        if len(evs) < BRUTE_FORCE_THRESHOLD:
            continue
        stamps = sorted(e["ts"] for e in evs if e["ts"])
        # Sliding window, O(n log n): does any run of THRESHOLD attempts fit
        # inside the window?
        triggered = any(
            stamps[i + BRUTE_FORCE_THRESHOLD - 1] - stamps[i] <= window
            for i in range(len(stamps) - BRUTE_FORCE_THRESHOLD + 1)
        )
        if triggered or not stamps:  # no timestamps parsed -> flag on raw count
            flags.append({
                "ip": ip, "count": len(evs),
                "users": sorted({e["user"] for e in evs}),
                "severity": "HIGH" if len(evs) >= 15 else "MEDIUM",
                "first_ts": stamps[0] if stamps else None,
            })
    return flags

def check_successful_after_bruteforce(auth_events, brute_ips):
    """Flag accepted logins from a brute-forcing IP that happen AFTER it began.

    brute_ips maps ip -> first failed-attempt time (a plain set of IPs is also
    accepted). A login that precedes the failures is a normal session, not a
    compromise. If either timestamp is unknown we flag it (fail safe).
    """
    first = brute_ips if isinstance(brute_ips, dict) else dict.fromkeys(brute_ips)
    hits = []
    for e in auth_events:
        if e["type"] != "accepted_login" or e["ip"] not in first:
            continue
        start = first[e["ip"]]
        if start is not None and e["ts"] is not None and e["ts"] < start:
            continue
        hits.append(e)
    return hits

# ---------- Reporting ----------
def print_report(auth_events, ossec_events, brute_flags, compromised_hits):
    print(f"\n{C.BLD}{C.CYN}==== SOC Tier 1 Log Analyser — Triage Summary ===={C.END}")
    print(f"Generated: {datetime.now().isoformat(timespec='seconds')}\n")

    print(f"{C.BLD}Auth events parsed:{C.END} {len(auth_events)}")
    print(f"{C.BLD}OSSEC alerts parsed:{C.END} {len(ossec_events)}\n")

    if brute_flags:
        print(f"{C.RED}{C.BLD}[!] Possible brute-force activity ({len(brute_flags)} source IP(s)):{C.END}")
        for f in sorted(brute_flags, key=lambda x: -x["count"]):
            col = C.RED if f["severity"] == "HIGH" else C.YEL
            print(f"  {col}{f['severity']:<6}{C.END} {f['ip']:<16} "
                  f"{f['count']} failed attempts, users tried: {clean(', '.join(f['users'][:5]))}")
    else:
        print(f"{C.GRN}[+] No brute-force patterns detected in auth log.{C.END}")

    if compromised_hits:
        print(f"\n{C.RED}{C.BLD}[!!] CRITICAL — successful login from a brute-forcing IP:{C.END}")
        for h in compromised_hits:
            print(f"  {C.RED}{h['ip']} -> user '{clean(h['user'])}' — POSSIBLE COMPROMISE{C.END}")
            print(f"      {clean(h['raw'])}")

    sudo_events = [e for e in auth_events if e["type"] == "sudo"]
    if sudo_events:
        print(f"\n{C.BLD}Sudo command usage ({len(sudo_events)} events):{C.END}")
        top_users = Counter(e["user"] for e in sudo_events).most_common(5)
        for user, cnt in top_users:
            print(f"  {clean(user)}: {cnt} commands")

    if ossec_events:
        levels = Counter(e["level"] for e in ossec_events)
        print(f"\n{C.BLD}OSSEC alerts by level:{C.END}")
        for lvl in sorted(levels, reverse=True):
            col = sev_color(lvl)
            print(f"  {col}Level {lvl:>2}{C.END}: {levels[lvl]} alert(s)")
        high = [e for e in ossec_events if e["level"] >= 12]
        if high:
            print(f"\n{C.RED}{C.BLD}[!] High-severity OSSEC alerts (level >= 12):{C.END}")
            for e in high[:10]:
                print(f"  L{e['level']} {clean(e['description'])} (src: {clean(e.get('ip'))})")

    print(f"\n{C.BLD}{C.CYN}==== End of summary ===={C.END}\n")

def write_csv(path, auth_events, ossec_events, brute_flags):
    real = _output_file(path)
    if real is None:
        return
    with open(real, "w", newline="", encoding="utf-8") as f:
        # Every cell goes through csv_safe() (stdlib-only by design, no defusedcsv)
        w = csv.writer(f)  # nosemgrep
        w.writerow(["source", "type", "severity", "ip", "user_or_desc", "detail"])
        for fl in brute_flags:
            w.writerow([csv_safe(c) for c in
                        ["auth", "brute_force", fl["severity"], fl["ip"],
                         ",".join(fl["users"]), f"{fl['count']} failed attempts"]])
        for e in auth_events:
            if e["type"] in ("accepted_login", "sudo"):
                w.writerow([csv_safe(c) for c in
                            ["auth", e["type"], "-", e.get("ip") or "", e.get("user", ""),
                             e.get("cmd", e.get("raw", ""))[:150]]])
        for e in ossec_events:
            w.writerow([csv_safe(c) for c in
                        ["ossec", "alert", e["level"], e.get("ip") or "",
                         e["description"], e.get("full_log", "")]])
    print(f"{C.GRN}[+] CSV report written to {path}{C.END}")

# ---------- Main ----------
def run_once(args):
    auth_events = parse_auth_log(args.auth) if args.auth else []
    ossec_events = parse_ossec_alerts(args.ossec) if args.ossec else []
    brute_flags = correlate(auth_events)
    brute_ips = {f["ip"]: f["first_ts"] for f in brute_flags}
    compromised_hits = check_successful_after_bruteforce(auth_events, brute_ips)
    print_report(auth_events, ossec_events, brute_flags, compromised_hits)
    if args.csv:
        write_csv(args.csv, auth_events, ossec_events, brute_flags)

def main():
    p = argparse.ArgumentParser(description="Free, lightweight Tier 1 SOC log analyser.")
    p.add_argument("--auth", help="Path to auth.log / secure log file")
    p.add_argument("--ossec", help="Path to OSSEC alerts.json (jsonout_output)")
    p.add_argument("--csv", help="Write a CSV report to this path")
    p.add_argument("--watch", action="store_true",
                    help="Re-run every --interval seconds (Ctrl+C to stop)")
    p.add_argument("--interval", type=int, default=60,
                    help="Seconds between runs in --watch mode (default 60)")
    args = p.parse_args()

    if not args.auth and not args.ossec:
        p.error("Provide at least one of --auth or --ossec")

    if args.watch:
        try:
            while True:
                run_once(args)
                print(f"{C.CYN}(watching — next check in {args.interval}s, Ctrl+C to stop){C.END}")
                time.sleep(args.interval)
        except KeyboardInterrupt:
            print("\nStopped.")
    else:
        run_once(args)

if __name__ == "__main__":
    main()
