#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""render_report.py 的单元测试（仅用标准库）。

渲染逻辑输入是告警文档结构（我们自己定义），用合成文档即可。
运行：python3 tests/test_render_report.py
"""
import importlib.util
import json
import os
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
MODULE_PATH = os.path.join(HERE, os.pardir, "src", "report", "render_report.py")

_spec = importlib.util.spec_from_file_location("render_report", MODULE_PATH)
render_report = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(render_report)


def base_doc():
    return {
        "generated_at": "2026-12-09T22:55:32+08:00",
        "assessment_status": "complete",
        "overall_risk": "medium",
        "overall_risk_scope": "仅基于检测类告警",
        "host": {"hostname": "yun-VMware-Virtual-Platform", "os": "Ubuntu 24.04.4 LTS",
                 "kernel": "7.0.0-44-generic", "ipv4": ["192.168.31.128/24"]},
        "counts": {"total": 1, "critical": 0, "high": 0, "medium": 1, "low": 0, "unknown": 0},
        "alerts": [{
            "id": "ssh_bruteforce:192.168.31.128",
            "fingerprint": "22d95307840a",
            "type": "ssh_bruteforce",
            "severity": "medium",
            "title": "SSH 暴力破解嫌疑（来源 192.168.31.128）",
            "detected_at": "2026-12-09T22:45:38+08:00",
            "source_ip": "192.168.31.128",
            "reasons": ["窗口 300 秒内失败 8 次"],
            "evidence": {"max_failures_in_window": 8},
            "indicators": {"failed_in_window": 8, "invalid_user": 8, "success_after_failure": False},
            "recommended_actions": ["人工核对来源 IP 是否可信"],
        }],
        "context": {
            "baseline": {"lynis_hardening_index": 59, "lynis_warnings": 2, "lynis_suggestions": 49},
            "exposure": {"open_ports": [{"port": 22, "protocol": "tcp", "service": "ssh",
                                         "product": "OpenSSH", "version": "9.6p1"}]},
            "host_state": {"user_count": 50, "listening_count": 12, "process_count": 304},
        },
        "input_status": {"nmap": {"file": "nmap_result.json", "status": "ok"},
                         "lynis": {"file": "lynis_result.json", "status": "ok"}},
        "data_quality": {"invalid_findings": 0},
        "warnings": [],
    }


class LoadAlertTest(unittest.TestCase):
    def test_missing(self):
        self.assertEqual(render_report.load_alert("/no/such/alert.json"), (None, "missing"))

    def test_empty(self):
        fd, path = tempfile.mkstemp()
        os.close(fd)
        try:
            self.assertEqual(render_report.load_alert(path)[1], "empty")
        finally:
            os.remove(path)

    def test_invalid_structure(self):
        fd, path = tempfile.mkstemp()
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("[1, 2, 3]")
        try:
            self.assertEqual(render_report.load_alert(path)[1], "invalid_structure")
        finally:
            os.remove(path)


class StatusOfTest(unittest.TestCase):
    def test_dict_and_string_forms(self):
        self.assertEqual(render_report._status_of({"status": "ok"}), "ok")
        self.assertEqual(render_report._status_of("missing"), "missing")
        self.assertIsNone(render_report._status_of(None))


class RenderTest(unittest.TestCase):
    def test_markdown_sections(self):
        md, _ = render_report.render(base_doc())
        self.assertIn("Linux 主机安全巡检报告", md)
        self.assertIn("yun-VMware-Virtual-Platform", md)
        self.assertIn("综合风险", md)
        self.assertIn("人工核对来源 IP 是否可信", md)
        # 总览含 info 与 unknown 行
        self.assertIn("信息 (info)", md)
        self.assertIn("未知 (unknown)", md)

    def test_html_severity_class_and_escape(self):
        doc = base_doc()
        doc["host"] = dict(doc["host"], hostname="<script>alert(1)</script>")
        _, html_text = render_report.render(doc)
        self.assertIn("sev-medium", html_text)
        self.assertNotIn("<script>alert(1)</script>", html_text)
        self.assertIn("&lt;script&gt;", html_text)

    def test_no_alerts_complete(self):
        doc = base_doc()
        doc["alerts"] = []
        doc["counts"] = {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}
        md, _ = render_report.render(doc)
        self.assertIn("未发现需要处置的告警", md)

    def test_no_alerts_partial_warns(self):
        doc = base_doc()
        doc["alerts"] = []
        doc["assessment_status"] = "partial"
        md, html_text = render_report.render(doc)
        self.assertIn("部分评估", md)
        self.assertIn("不能据此判断", md)
        self.assertIn("部分评估", html_text)

    def test_nmap_missing_not_say_no_ports(self):
        doc = base_doc()
        doc["input_status"] = {"nmap": "missing"}     # 字符串形态
        doc["context"]["exposure"] = {"open_ports": []}
        md, _ = render_report.render(doc)
        self.assertIn("无法判断暴露面", md)
        self.assertNotIn("未发现开放端口", md)

    def test_nmap_ok_no_ports(self):
        doc = base_doc()
        doc["input_status"] = {"nmap": {"status": "ok"}}
        doc["context"]["exposure"] = {"open_ports": []}
        md, _ = render_report.render(doc)
        self.assertIn("未发现开放端口", md)

    def test_markdown_escapes_reason(self):
        doc = base_doc()
        doc["alerts"][0]["reasons"] = ["含反引号 ` 和竖线 | 的文本"]
        md, _ = render_report.render(doc)
        self.assertIn("\\`", md)          # 反引号被转义
        self.assertIn("\\|", md)          # 竖线被转义

    def test_code_fence_grows_for_backticks(self):
        doc = base_doc()
        doc["alerts"][0]["evidence"] = {"raw": "```"}
        md, _ = render_report.render(doc)
        self.assertIn("````json", md)     # 围栏加长到 4 个反引号

    def test_invalid_alert_entry_skipped(self):
        doc = base_doc()
        doc["alerts"] = ["not-a-dict", base_doc()["alerts"][0]]
        md, html_text = render_report.render(doc)   # 不崩
        self.assertIn("SSH 暴力破解嫌疑", md)

    def test_empty_doc_ok(self):
        md, html_text = render_report.render({})
        self.assertIn("不能据此判断", md)   # 无 assessment_status → 非 complete
        self.assertIn("<html", html_text)


if __name__ == "__main__":
    unittest.main()
