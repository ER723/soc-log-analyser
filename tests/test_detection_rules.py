#!/usr/bin/env python3
"""
Detection-rule tests: each case describes a real-world log scenario and the
verdict a Tier 1 analyst would expect. Stdlib unittest only.
"""

import os
import sys
import tempfile
import time
import unittest
from datetime import datetime

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import log_analyser as la  # noqa: E402


def parse_lines(lines):
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "auth.log")
        with open(p, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        return la.parse_auth_log(p)


def analyse(lines):
    ev = parse_lines(lines)
    flags = la.correlate(ev)
    first = {f["ip"]: f["first_ts"] for f in flags}
    return ev, flags, la.check_successful_after_bruteforce(ev, first)


def sshd_invalid_attempt(ts, user, ip, port):
    """sshd writes BOTH lines for one login attempt by a non-existent user."""
    return [
        f"{ts} h sshd[1]: Invalid user {user} from {ip} port {port}",
        f"{ts} h sshd[1]: Failed password for invalid user {user} from {ip} port {port} ssh2",
    ]


class TestNoFalsePositives(unittest.TestCase):
    def test_three_invalid_user_attempts_are_not_a_brute_force(self):
        lines = []
        for i in range(3):  # 3 attempts = 6 log lines, below the 5-attempt threshold
            lines += sshd_invalid_attempt(f"Dec 28 10:00:0{i}", "bob", "198.51.100.7", 4000 + i)
        _, flags, _ = analyse(lines)
        self.assertEqual(flags, [])

    def test_login_before_failures_is_not_compromise(self):
        lines = ["Dec 28 09:00:00 h sshd[1]: Accepted publickey for alice from 198.51.100.7 port 1 ssh2"]
        lines += [f"Dec 28 10:00:0{i} h sshd[1]: Failed password for alice from 198.51.100.7 port {i} ssh2"
                  for i in range(6)]
        _, flags, hits = analyse(lines)
        self.assertEqual(len(flags), 1)
        self.assertEqual(hits, [])


class TestNoFalseNegatives(unittest.TestCase):
    def test_login_after_failures_is_compromise(self):
        lines = [f"Dec 28 10:00:0{i} h sshd[1]: Failed password for root from 198.51.100.7 port {i} ssh2"
                 for i in range(6)]
        lines.append("Dec 28 10:05:00 h sshd[1]: Accepted password for root from 198.51.100.7 port 9 ssh2")
        _, _, hits = analyse(lines)
        self.assertEqual(len(hits), 1)

    def test_ipv6_brute_force_detected(self):
        lines = [f"Dec 28 10:00:0{i} h sshd[1]: Failed password for root from 2001:db8::1 port {i} ssh2"
                 for i in range(6)]
        _, flags, _ = analyse(lines)
        self.assertEqual([f["ip"] for f in flags], ["2001:db8::1"])

    def test_keyboard_interactive_login_is_parsed(self):
        ev = parse_lines(["Dec 28 10:00:00 h sshd[1]: Accepted keyboard-interactive/pam for bob "
                          "from 198.51.100.7 port 1 ssh2"])
        self.assertEqual([e["type"] for e in ev], ["accepted_login"])

    def test_burst_spanning_new_year_is_detected(self):
        # Log read on 1 Jan: the Dec 31 lines belong to the previous year.
        lines = [f"Dec 31 23:58:{i:02d} h sshd[1]: Failed password for root from 198.51.100.7 port {i} ssh2"
                 for i in range(3)]
        lines += [f"Jan  1 00:00:0{i} h sshd[1]: Failed password for root from 198.51.100.7 port {i} ssh2"
                  for i in range(3)]
        real = la.datetime

        class FakeDT(real):
            @classmethod
            def now(cls, tz=None):
                return real(2027, 1, 1, 0, 5, 0)

        la.datetime = FakeDT
        try:
            _, flags, _ = analyse(lines)
        finally:
            la.datetime = real
        self.assertEqual(len(flags), 1)

    def test_old_burst_outside_window_not_flagged(self):
        lines = [f"Dec 28 1{i}:00:00 h sshd[1]: Failed password for root from 198.51.100.7 port {i} ssh2"
                 for i in range(6)]  # one attempt per hour
        _, flags, _ = analyse(lines)
        self.assertEqual(flags, [])


class TestPerformance(unittest.TestCase):
    def test_large_log_correlates_quickly(self):
        # Worst case: a slow scan (1 attempt/hour) that never trips the window,
        # so every event has to be examined.
        from datetime import timedelta
        base = datetime(2020, 1, 1)
        ev = [{"ts": base + timedelta(hours=i), "type": "failed_login", "user": "x",
               "ip": "198.51.100.7", "port": str(i), "raw": ""} for i in range(20000)]
        t = time.time()
        flags = la.correlate(ev)
        self.assertLess(time.time() - t, 2.0)
        self.assertEqual(flags, [])

if __name__ == "__main__":
    unittest.main()
