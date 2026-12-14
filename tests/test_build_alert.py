#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""build_alert.py 的单元测试（仅用标准库）。

组装逻辑的输入是我们自己产出的 JSON 结构，用合成输入即可。
运行：python3 tests/test_build_alert.py
"""
import importlib.util
import json
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
MODULE_PATH = os.path.join(HERE, os.pardir, "src", "alert", "build_alert.py")

_spec = importlib.util.spec_from_file_location("build_alert", MODULE_PATH)
build_alert = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(build_alert)

BRUTEFORCE = {
    "collected_at": "2026-12-09T22:45:38+08:00",
    "findings": [{
        "source_ip": "192.168.31.128",
        "risk": "medium",
        "evidence": {"max_failures_in_window": 8, "invalid_user_count": 8,
                     "successful_logins_after_failure": []},
        "reasons": ["窗口 300 秒内失败 8 次"],
    }],
}
HOST_INFO = {
    "host": {"hostname": "yun-VMware-Virtual-Platform"},
    "os": {"pretty_name": "Ubuntu 24.04.4 LTS"},
    "kernel": "7.0.0-44-generic",
    "network": [{"name": "lo", "ipv4": ["127.0.0.1/8"]},
                {"name": "ens33", "ipv4": ["192.168.31.128/24"]}],
}
LYNIS = {"hardening_index": 59, "finding_counts": {"warnings": 2, "suggestions": 49}}
NMAP = {"hosts": [{"open_ports": [{"port": 22, "protocol": "tcp", "service": "ssh",
                                  "product": "OpenSSH", "version": "9.6p1"}]}]}
ALL_OK = {n: {"file": f, "status": "ok"} for n, f in build_alert.INPUT_FILES.items()}


class AssembleTest(unittest.TestCase):
    def test_empty_inputs_is_info(self):
        doc = build_alert.assemble({}, [], ALL_OK)
        self.assertEqual(doc["overall_risk"], "info")
        self.assertEqual(doc["counts"]["total"], 0)
        self.assertEqual(doc["alerts"], [])
        self.assertEqual(doc["assessment_status"], "complete")

    def test_bruteforce_alert(self):
        doc = build_alert.assemble({"bruteforce": BRUTEFORCE}, [], ALL_OK)
        self.assertEqual(doc["overall_risk"], "medium")
        self.assertEqual(doc["counts"],
                         {"total": 1, "critical": 0, "high": 0, "medium": 1, "low": 0, "unknown": 0})
        alert = doc["alerts"][0]
        self.assertEqual(alert["severity"], "medium")
        self.assertFalse(alert["indicators"]["success_after_failure"])
        self.assertTrue(alert["recommended_actions"])
        self.assertTrue(alert["fingerprint"])

    def test_overall_is_highest(self):
        bf = {"findings": [
            {"source_ip": "1.1.1.1", "risk": "medium", "evidence": {}, "reasons": []},
            {"source_ip": "2.2.2.2", "risk": "critical", "evidence": {}, "reasons": []},
        ]}
        doc = build_alert.assemble({"bruteforce": bf}, [], ALL_OK)
        self.assertEqual(doc["overall_risk"], "critical")
        self.assertEqual(doc["counts"]["critical"], 1)

    def test_unknown_severity_not_treated_as_info(self):
        bf = {"findings": [{"source_ip": "3.3.3.3", "risk": "spooky", "evidence": {}, "reasons": []}]}
        doc = build_alert.assemble({"bruteforce": bf}, [], ALL_OK)
        self.assertEqual(doc["alerts"][0]["severity"], "unknown")
        self.assertEqual(doc["counts"]["unknown"], 1)
        self.assertEqual(doc["overall_risk"], "info")     # 未知等级不参与 overall
        self.assertTrue(doc["warnings"])
        self.assertEqual(doc["assessment_status"], "partial")

    def test_invalid_findings_skipped(self):
        bf = {"findings": [
            "not-a-dict",
            {"risk": "high"},                       # 缺 source_ip
            {"source_ip": "4.4.4.4", "risk": "high", "evidence": {}, "reasons": []},
        ]}
        doc = build_alert.assemble({"bruteforce": bf}, [], ALL_OK)
        self.assertEqual(doc["data_quality"]["invalid_findings"], 2)
        self.assertEqual(len(doc["alerts"]), 1)
        self.assertEqual(doc["assessment_status"], "partial")

    def test_fingerprint_stable(self):
        a1, _ = build_alert.build_alerts(BRUTEFORCE, [])
        a2, _ = build_alert.build_alerts(BRUTEFORCE, [])
        self.assertEqual(a1[0]["fingerprint"], a2[0]["fingerprint"])
        other = {"findings": [{"source_ip": "5.5.5.5", "risk": "low", "evidence": {}, "reasons": []}]}
        b, _ = build_alert.build_alerts(other, [])
        self.assertNotEqual(a1[0]["fingerprint"], b[0]["fingerprint"])

    def test_assessment_partial_on_missing_input(self):
        status = dict(ALL_OK)
        status["nmap"] = {"file": "nmap_result.json", "status": "missing"}
        doc = build_alert.assemble({"bruteforce": BRUTEFORCE}, [], status)
        self.assertEqual(doc["assessment_status"], "partial")
        self.assertEqual(doc["input_status"]["nmap"]["status"], "missing")

    def test_overall_scope_present(self):
        doc = build_alert.assemble({}, [], ALL_OK)
        self.assertIn("ssh_bruteforce", doc["overall_risk_scope"])

    def test_context_and_host(self):
        doc = build_alert.assemble(
            {"host_info": HOST_INFO, "lynis": LYNIS, "nmap": NMAP}, [], ALL_OK)
        self.assertEqual(doc["host"]["hostname"], "yun-VMware-Virtual-Platform")
        self.assertEqual(doc["host"]["ipv4"], ["192.168.31.128/24"])   # 回环被过滤
        self.assertEqual(doc["context"]["baseline"]["lynis_hardening_index"], 59)
        self.assertEqual(doc["context"]["exposure"]["open_ports"][0]["port"], 22)

    def test_serializable(self):
        json.dumps(build_alert.assemble({"bruteforce": BRUTEFORCE}, [], ALL_OK))


class CollectTest(unittest.TestCase):
    def test_missing_dir_degrades(self):
        doc = build_alert.collect(base_dir="/nonexistent/dir")
        self.assertEqual(doc["overall_risk"], "info")
        self.assertEqual(doc["assessment_status"], "partial")
        self.assertEqual(len(doc["input_status"]), len(build_alert.INPUT_FILES))
        self.assertTrue(all(v["status"] == "missing" for v in doc["input_status"].values()))
        self.assertTrue(doc["warnings"])


if __name__ == "__main__":
    unittest.main()
