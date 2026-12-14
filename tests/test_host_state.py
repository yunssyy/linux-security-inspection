#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""host_state.py 的结构自检测试（仅用标准库 unittest，任意平台都能跑）。

只校验结构与类型，不校验 Linux 专属取值（那要在目标主机上才有意义）。
运行：python3 tests/test_host_state.py
"""
import importlib.util
import json
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
MODULE_PATH = os.path.join(HERE, os.pardir, "src", "collect", "host_state.py")

_spec = importlib.util.spec_from_file_location("host_state", MODULE_PATH)
host_state = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(host_state)


class HostStateStructureTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = host_state.collect()

    def test_result_is_json_serializable(self):
        json.dumps(self.data)

    def test_top_level_keys(self):
        expected = {
            "schema_version", "collected_at", "collection_status",
            "collection_context", "summary",
            "users", "groups", "sessions", "processes",
            "listening", "connections", "warnings",
        }
        self.assertTrue(expected.issubset(self.data.keys()),
                        "缺少字段: %s" % (expected - set(self.data)))

    def test_collection_status_value(self):
        self.assertIn(self.data["collection_status"], ("ok", "partial"))

    def test_sections_are_lists(self):
        for key in ("users", "groups", "sessions", "processes",
                    "listening", "connections", "warnings"):
            self.assertIsInstance(self.data[key], list, "%s 应为列表" % key)

    def test_user_item_shape(self):
        for user in self.data["users"]:
            for field in ("name", "uid", "gid", "home", "shell",
                          "is_root", "is_system", "shell_login_allowed"):
                self.assertIn(field, user)

    def test_listening_item_shape(self):
        for item in self.data["listening"]:
            for field in ("proto", "address", "port", "pid", "process"):
                self.assertIn(field, item)

    def test_collection_context_shape(self):
        ctx = self.data["collection_context"]
        for field in ("user", "euid", "is_root", "permission_limited"):
            self.assertIn(field, ctx)
        self.assertIsInstance(ctx["permission_limited"], list)

    def test_summary_shape(self):
        summary = self.data["summary"]
        for field in ("user_count", "uid_min", "shell_login_allowed_users",
                      "privileged_group_members", "process_count",
                      "listening_count", "connection_count"):
            self.assertIn(field, summary)


class MaskCommandTest(unittest.TestCase):
    """脱敏逻辑的单元测试（不依赖运行环境）。"""

    def test_mask_long_flag_with_equals(self):
        self.assertEqual(
            host_state.mask_command("mysql -u root --password=secret123 db"),
            "mysql -u root --password=*** db",
        )

    def test_mask_long_flag_with_space(self):
        self.assertEqual(
            host_state.mask_command("pythonscript --api-key abcd1234 --port 8080"),
            "pythonscript --api-key *** --port 8080",
        )

    def test_mask_env_assignment(self):
        self.assertEqual(
            host_state.mask_command("env TOKEN=xyz CMD run"),
            "env TOKEN=*** CMD run",
        )

    def test_keep_normal_command(self):
        self.assertEqual(
            host_state.mask_command("/usr/sbin/sshd -D"),
            "/usr/sbin/sshd -D",
        )


class PrivilegedMembersTest(unittest.TestCase):
    """特权组成员合并（附加成员 + 主组）的单元测试。"""

    def test_union_of_extra_and_primary(self):
        groups = [
            {"name": "sudo", "gid": 27, "members": ["alice"], "is_privileged": True},
            {"name": "docker", "gid": 999, "members": [], "is_privileged": True},
        ]
        users = [
            {"name": "alice", "gid": 1000},
            {"name": "bob", "gid": 999},   # bob 以 docker 为主组，应被补进来
        ]
        result = host_state.effective_privileged_members(groups, users)
        self.assertEqual(result["sudo"], ["alice"])
        self.assertEqual(result["docker"], ["bob"])


if __name__ == "__main__":
    unittest.main()
