#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ssh_log.py 的单元测试（仅用标准库，任意平台都能跑）。

样本是**用户 VM 上的真实 auth.log 行**（原样拷贝），确保正则对真实格式有效。
运行：python3 tests/test_ssh_log.py
"""
import importlib.util
import json
import os
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
MODULE_PATH = os.path.join(HERE, os.pardir, "src", "loganalysis", "ssh_log.py")

_spec = importlib.util.spec_from_file_location("ssh_log", MODULE_PATH)
ssh_log = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ssh_log)

# 真实 auth.log 行（含干扰行：Server listening / Connection reset / sudo）
SAMPLE_LOG = """\
2026-12-09T19:54:38.931182+08:00 yun-VMware-Virtual-Platform sshd[4119]: Server listening on 0.0.0.0 port 22.
2026-12-09T19:57:44.495824+08:00 yun-VMware-Virtual-Platform sshd[4151]: Connection reset by authenticating user yun 192.168.31.1 port 56540 [preauth]
2026-12-09T22:25:05.672500+08:00 yun-VMware-Virtual-Platform sshd[101328]: Invalid user baduser from 127.0.0.1 port 57326
2026-12-09T22:25:32.726794+08:00 yun-VMware-Virtual-Platform sshd[101328]: Failed password for invalid user baduser from 127.0.0.1 port 57326 ssh2
2026-12-09T22:25:44.572682+08:00 yun-VMware-Virtual-Platform sshd[101328]: Failed password for invalid user baduser from 127.0.0.1 port 57326 ssh2
2026-12-09T22:26:04.790907+08:00 yun-VMware-Virtual-Platform sshd[101333]: Accepted password for yun from 127.0.0.1 port 58882 ssh2
2026-12-09T22:24:56.506365+08:00 yun-VMware-Virtual-Platform sudo:     yun : TTY=pts/0 ; PWD=/mnt/hgfs/proj1 ; USER=root ; COMMAND=/usr/bin/grep -a sshd /var/log/auth.log
"""


def _write_temp(content):
    fd, path = tempfile.mkstemp(suffix=".log")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(content)
    return path


class ParseLineTest(unittest.TestCase):
    def test_failed_invalid_user(self):
        line = ("2026-12-09T22:25:32.726794+08:00 host sshd[101328]: "
                "Failed password for invalid user baduser from 127.0.0.1 port 57326 ssh2")
        ev = ssh_log.parse_line(line)
        self.assertEqual(ev["result"], "failed")
        self.assertEqual(ev["method"], "password")
        self.assertEqual(ev["user"], "baduser")
        self.assertEqual(ev["source_ip"], "127.0.0.1")
        self.assertEqual(ev["port"], 57326)
        self.assertEqual(ev["host"], "host")
        self.assertIsNotNone(ev["epoch"])

    def test_failed_normal_user(self):
        line = ("2026-12-09T22:25:32+08:00 host sshd[1]: "
                "Failed password for yun from 192.168.31.1 port 40000 ssh2")
        ev = ssh_log.parse_line(line)
        self.assertEqual(ev["result"], "failed")
        self.assertEqual(ev["user"], "yun")

    def test_accepted(self):
        line = ("2026-12-09T22:26:04.790907+08:00 host sshd[101333]: "
                "Accepted password for yun from 127.0.0.1 port 58882 ssh2")
        ev = ssh_log.parse_line(line)
        self.assertEqual(ev["result"], "accepted")
        self.assertEqual(ev["user"], "yun")
        self.assertEqual(ev["method"], "password")

    def test_invalid_user(self):
        line = ("2026-12-09T22:25:05.672500+08:00 host sshd[101328]: "
                "Invalid user baduser from 127.0.0.1 port 57326")
        ev = ssh_log.parse_line(line)
        self.assertEqual(ev["result"], "invalid_user")
        self.assertEqual(ev["user"], "baduser")

    def test_ignores_non_sshd(self):
        line = ("2026-12-09T22:24:56+08:00 host sudo:     yun : TTY=pts/0 ; USER=root")
        self.assertIsNone(ssh_log.parse_line(line))

    def test_ignores_non_login_sshd_line(self):
        line = ("2026-12-09T19:54:38.931182+08:00 host sshd[4119]: "
                "Server listening on 0.0.0.0 port 22.")
        self.assertIsNone(ssh_log.parse_line(line))


class CollectTest(unittest.TestCase):
    def setUp(self):
        self.path = _write_temp(SAMPLE_LOG)

    def tearDown(self):
        if os.path.exists(self.path):
            os.remove(self.path)

    def test_summary_counts(self):
        data = ssh_log.collect(files=[self.path])
        json.dumps(data)
        s = data["summary"]
        self.assertEqual(s["total_events"], 4)          # 干扰行被忽略
        self.assertEqual(s["failed"], 2)
        self.assertEqual(s["accepted"], 1)
        self.assertEqual(s["invalid_user"], 1)
        self.assertEqual(s["failed_by_ip"], {"127.0.0.1": 2})
        self.assertEqual(s["failed_by_user"], {"baduser": 2})
        self.assertEqual(s["accepted_by_user"], {"yun": 1})

    def test_events_sorted(self):
        data = ssh_log.collect(files=[self.path])
        timestamps = [e["timestamp"] for e in data["events"]]
        self.assertEqual(timestamps, sorted(timestamps))

    def test_missing_file_degrades(self):
        data = ssh_log.collect(files=["/nonexistent/auth.log"])
        self.assertEqual(data["collection_status"], "partial")
        self.assertEqual(data["summary"]["total_events"], 0)
        self.assertTrue(data["warnings"])


if __name__ == "__main__":
    unittest.main()
