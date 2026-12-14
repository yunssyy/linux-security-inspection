#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""lynis_runner.py 的单元测试（仅用标准库，任意平台都能跑）。

样本按**真实报告文件格式**构造：
- 版本是 report_version_major / report_version_minor 两行；
- warning[]/suggestion[] 是 `测试ID|说明|补充|…|-|`。
运行：python3 tests/test_lynis_runner.py
"""
import importlib.util
import json
import os
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
MODULE_PATH = os.path.join(HERE, os.pardir, "src", "audit", "lynis_runner.py")

_spec = importlib.util.spec_from_file_location("lynis_runner", MODULE_PATH)
lynis_runner = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(lynis_runner)

SAMPLE_REPORT = """\
# Lynis report sample（按真实格式）
lynis_version=3.0.9
report_version_major=1
report_version_minor=0
hardening_index=59
plugins_enabled=1
warning[]=PKGS-7392|Found one or more vulnerable packages.|-|-|
warning[]=FIRE-4512|iptables module(s) loaded, but no rules active|-|-|
suggestion[]=DEB-0880|Install fail2ban to automatically ban hosts that commit multiple authentication errors|-|-|
suggestion[]=SSH-7408|Consider hardening SSH configuration|MaxAuthTries (set 6 to 3)|-|
"""


def _write_temp(content):
    fd, path = tempfile.mkstemp(suffix=".dat")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(content)
    return path


class SplitFindingTest(unittest.TestCase):
    def test_testid_message_details(self):
        got = lynis_runner._split_finding("PKGS-7392|Found one or more vulnerable packages.|-")
        self.assertEqual(got, {"test_id": "PKGS-7392",
                               "message": "Found one or more vulnerable packages.",
                               "details": None})

    def test_four_segments_with_trailing_dash(self):
        got = lynis_runner._split_finding("LYNIS|message text|-|-|")
        self.assertEqual(got["test_id"], "LYNIS")
        self.assertEqual(got["message"], "message text")
        self.assertIsNone(got["details"])

    def test_details_present(self):
        got = lynis_runner._split_finding("SSH-7408|Consider hardening SSH configuration|MaxAuthTries (set 6 to 3)|-|")
        self.assertEqual(got["test_id"], "SSH-7408")
        self.assertEqual(got["details"], "MaxAuthTries (set 6 to 3)")

    def test_bare_message(self):
        got = lynis_runner._split_finding("just a message")
        self.assertEqual(got, {"test_id": None, "message": "just a message", "details": None})


class ReadReportTest(unittest.TestCase):
    def test_missing(self):
        self.assertEqual(lynis_runner.read_report("/no/such/lynis.dat"), ("missing", ""))

    def test_empty(self):
        path = _write_temp("")
        try:
            self.assertEqual(lynis_runner.read_report(path)[0], "empty")
        finally:
            os.remove(path)

    def test_unreadable(self):
        directory = tempfile.mkdtemp()
        try:
            self.assertEqual(lynis_runner.read_report(directory)[0], "unreadable")
        finally:
            os.rmdir(directory)

    def test_ok(self):
        path = _write_temp("hardening_index=59\n")
        try:
            status, text = lynis_runner.read_report(path)
            self.assertEqual(status, "ok")
            self.assertIn("hardening_index=59", text)
        finally:
            os.remove(path)


class ParseReportTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.info = lynis_runner.parse_report(SAMPLE_REPORT)

    def test_scalar_fields(self):
        self.assertEqual(self.info["lynis_version"], "3.0.9")
        self.assertEqual(self.info["hardening_index"], 59)
        self.assertEqual(self.info["plugins_enabled"], 1)

    def test_report_version_composed_from_major_minor(self):
        self.assertEqual(self.info["report_version"], "1.0")

    def test_counts(self):
        self.assertEqual(len(self.info["warnings"]), 2)
        self.assertEqual(len(self.info["suggestions"]), 2)

    def test_structured_finding(self):
        w = self.info["warnings"][0]
        self.assertEqual(w["test_id"], "PKGS-7392")
        self.assertEqual(w["message"], "Found one or more vulnerable packages.")
        self.assertIsNone(w["details"])

    def test_details_present(self):
        s = self.info["suggestions"][1]
        self.assertEqual(s["test_id"], "SSH-7408")
        self.assertEqual(s["details"], "MaxAuthTries (set 6 to 3)")


class CollectTest(unittest.TestCase):
    def setUp(self):
        self._orig_run = lynis_runner.run_lynis
        self.path = _write_temp(SAMPLE_REPORT)

    def tearDown(self):
        lynis_runner.run_lynis = self._orig_run
        if os.path.exists(self.path):
            os.remove(self.path)

    def _patch_run(self, result, rewrite=None):
        def fake(warnings):
            if rewrite is not None:
                with open(self.path, "w", encoding="utf-8") as fh:
                    fh.write(rewrite)
                now = os.path.getmtime(self.path)
                os.utime(self.path, (now + 5, now + 5))  # 让 mtime 推进
            return result
        lynis_runner.run_lynis = fake

    def test_missing_report_degrades_gracefully(self):
        data = lynis_runner.collect(report_path="/nonexistent/lynis-report.dat")
        json.dumps(data)  # 可序列化
        self.assertEqual(data["collection_status"], "partial")
        self.assertEqual(data["run_status"], "skipped")
        self.assertEqual(data["report_status"], "missing")
        self.assertEqual(data["finding_counts"], {"warnings": 0, "suggestions": 0})

    def test_parses_sample_without_run(self):
        data = lynis_runner.collect(report_path=self.path)
        self.assertEqual(data["collection_status"], "ok")
        self.assertEqual(data["run_status"], "skipped")
        self.assertEqual(data["report_status"], "ok")
        self.assertEqual(data["hardening_index"], 59)
        self.assertEqual(data["report_version"], "1.0")
        self.assertEqual(data["finding_counts"], {"warnings": 2, "suggestions": 2})

    def test_run_failed_ignores_leftover_report(self):
        self._patch_run("failed")
        data = lynis_runner.collect(report_path=self.path, run_first=True)
        self.assertEqual(data["run_status"], "failed")
        self.assertEqual(data["report_status"], "stale")
        self.assertEqual(data["finding_counts"], {"warnings": 0, "suggestions": 0})
        self.assertIsNone(data["hardening_index"])

    def test_run_success_but_report_not_updated_is_stale(self):
        self._patch_run("success")  # 成功，但没重写文件 → mtime 未推进
        data = lynis_runner.collect(report_path=self.path, run_first=True)
        self.assertEqual(data["run_status"], "success")
        self.assertEqual(data["report_status"], "stale")
        self.assertEqual(data["finding_counts"], {"warnings": 0, "suggestions": 0})

    def test_run_success_and_report_updated_is_usable(self):
        updated = SAMPLE_REPORT.replace("hardening_index=59", "hardening_index=70")
        self._patch_run("success", rewrite=updated)
        data = lynis_runner.collect(report_path=self.path, run_first=True)
        self.assertEqual(data["run_status"], "success")
        self.assertEqual(data["report_status"], "ok")
        self.assertEqual(data["hardening_index"], 70)


if __name__ == "__main__":
    unittest.main()
