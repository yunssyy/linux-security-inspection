#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ssh_bruteforce.py 的单元测试（仅用标准库）。

检测逻辑的输入是**我们自己产出的事件格式**，用合成 events 即可。
运行：python3 tests/test_ssh_bruteforce.py
"""
import importlib.util
import json
import os
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
MODULE_PATH = os.path.join(HERE, os.pardir, "src", "detect", "ssh_bruteforce.py")

_spec = importlib.util.spec_from_file_location("ssh_bruteforce", MODULE_PATH)
ssh_bruteforce = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ssh_bruteforce)

BASE = 1796826000.0


def ev(ip, user, result, offset, method="password", message=None):
    return {
        "timestamp": "2026-12-09T22:00:00+08:00",
        "host": "host",
        "pid": 1,
        "user": user,
        "source_ip": ip,
        "port": 12345,
        "method": method,
        "result": result,
        "message": message or ("Failed password for %s" % user),
        "epoch": BASE + offset,
    }


def burst(ip, n, step=1, user="baduser", result="failed"):
    return [ev(ip, user, result, i * step) for i in range(n)]


class SlidingMaxTest(unittest.TestCase):
    def test_basic(self):
        self.assertEqual(ssh_bruteforce.sliding_max([0, 1, 2, 100, 101], 5)[0], 3)

    def test_empty(self):
        self.assertEqual(ssh_bruteforce.sliding_max([], 5)[0], 0)


class DetectTest(unittest.TestCase):
    def test_medium(self):
        findings = ssh_bruteforce.detect_bruteforce(burst("1.2.3.4", 6))
        self.assertEqual(findings[0]["risk"], "medium")
        self.assertTrue(findings[0]["reasons"])

    def test_high_reason_mentions_threshold(self):
        findings = ssh_bruteforce.detect_bruteforce(burst("1.2.3.4", 12))
        self.assertEqual(findings[0]["risk"], "high")
        self.assertTrue(any("high" in r for r in findings[0]["reasons"]))

    def test_below_threshold_no_finding(self):
        self.assertEqual(ssh_bruteforce.detect_bruteforce(burst("1.2.3.4", 2)), [])

    def test_spread_out_no_finding(self):
        events = burst("1.2.3.4", 6, step=3600)
        self.assertEqual(ssh_bruteforce.detect_bruteforce(events, window_seconds=300), [])

    def test_success_after_failures_is_critical(self):
        events = burst("1.2.3.4", 4) + [ev("1.2.3.4", "yun", "accepted", 5)]
        findings = ssh_bruteforce.detect_bruteforce(events)
        self.assertEqual(findings[0]["risk"], "critical")
        after = findings[0]["evidence"]["successful_logins_after_failure"]
        self.assertEqual(len(after), 1)
        self.assertEqual(after[0]["user"], "yun")

    def test_success_before_failures_is_not_critical(self):
        # 成功(offset 0)早于所有失败(offset>=10)
        events = [ev("1.2.3.4", "yun", "accepted", 0)] + \
                 [ev("1.2.3.4", "baduser", "failed", 10 + i) for i in range(4)]
        findings = ssh_bruteforce.detect_bruteforce(events)
        self.assertEqual(findings[0]["risk"], "low")  # 4 次失败 < medium
        self.assertEqual(findings[0]["evidence"]["successful_logins_after_failure"], [])

    def test_invalid_user_not_double_counted(self):
        events = burst("1.2.3.4", 3) + [
            ev("1.2.3.4", "baduser", "invalid_user", 0.5, method=None, message="Invalid user x"),
            ev("1.2.3.4", "baduser", "invalid_user", 1.5, method=None, message="Invalid user x"),
        ]
        findings = ssh_bruteforce.detect_bruteforce(events)
        self.assertEqual(findings[0]["evidence"]["max_failures_in_window"], 3)  # 不是 5
        self.assertEqual(findings[0]["evidence"]["invalid_user_count"], 2)


class ValidateParamsTest(unittest.TestCase):
    def test_window_must_be_positive(self):
        with self.assertRaises(ValueError):
            ssh_bruteforce.validate_params(0, {"low": 3, "medium": 5, "high": 10})

    def test_order_must_hold(self):
        with self.assertRaises(ValueError):
            ssh_bruteforce.validate_params(300, {"low": 5, "medium": 5, "high": 10})

    def test_thresholds_must_be_positive_int(self):
        with self.assertRaises(ValueError):
            ssh_bruteforce.validate_params(300, {"low": 0, "medium": 5, "high": 10})
        with self.assertRaises(ValueError):
            ssh_bruteforce.validate_params(300, {"low": 1.5, "medium": 5, "high": 10})

    def test_ok(self):
        ssh_bruteforce.validate_params(300, {"low": 3, "medium": 5, "high": 10})  # 不抛异常


class CollectTest(unittest.TestCase):
    def _write_json(self, obj):
        fd, path = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(obj if isinstance(obj, str) else json.dumps(obj))
        return path

    def test_collect_produces_finding(self):
        path = self._write_json({"events": burst("9.9.9.9", 6)})
        try:
            data = ssh_bruteforce.collect(input_path=path)
        finally:
            os.remove(path)
        json.dumps(data)
        self.assertEqual(data["summary"]["flagged_ips"], 1)
        self.assertEqual(data["summary"]["highest_risk"], "medium")
        self.assertEqual(data["data_quality"], {"total_events": 6, "valid_events": 6, "invalid_events": 0})

    def test_missing_input_degrades(self):
        data = ssh_bruteforce.collect(input_path="/nonexistent/ssh_log.json")
        self.assertEqual(data["collection_status"], "partial")
        self.assertTrue(data["warnings"])

    def test_invalid_events_counted_and_warned(self):
        raw = {"events": [
            ev("1.2.3.4", "baduser", "failed", 0),   # 合法
            "not-a-dict",                             # 非法
            {"source_ip": "bad_ip", "result": "failed", "epoch": 1.0},   # IP 非法
            {"source_ip": "1.2.3.4", "result": "weird", "epoch": 2.0},   # result 非法
            {"source_ip": "1.2.3.4", "result": "failed", "epoch": "x"},  # epoch 非法
        ]}
        path = self._write_json(raw)
        try:
            data = ssh_bruteforce.collect(input_path=path)
        finally:
            os.remove(path)
        self.assertEqual(data["data_quality"], {"total_events": 5, "valid_events": 1, "invalid_events": 4})
        self.assertEqual(data["collection_status"], "partial")
        self.assertTrue(data["warnings"])

    def test_invalid_root_degrades(self):
        path = self._write_json("[1, 2, 3]")
        try:
            data = ssh_bruteforce.collect(input_path=path)
        finally:
            os.remove(path)
        self.assertEqual(data["collection_status"], "partial")
        self.assertEqual(data["findings"], [])

    def test_collect_rejects_bad_params(self):
        with self.assertRaises(ValueError):
            ssh_bruteforce.collect(input_path="/x", window_seconds=0)


if __name__ == "__main__":
    unittest.main()
