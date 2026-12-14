#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""host_info.py 的结构自检测试（仅用标准库 unittest，任意平台都能跑）。

它不校验 Linux 专属的取值（那要在目标 Ubuntu 主机上才有意义），只保证：
collect() 不抛异常、返回可 JSON 序列化的字典、关键字段齐全、类型正确。

运行：python3 tests/test_host_info.py
"""
import importlib.util
import json
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
MODULE_PATH = os.path.join(HERE, os.pardir, "src", "collect", "host_info.py")

_spec = importlib.util.spec_from_file_location("host_info", MODULE_PATH)
host_info = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(host_info)


class HostInfoStructureTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = host_info.collect()

    def test_result_is_json_serializable(self):
        json.dumps(self.data)  # 无法序列化会直接抛异常

    def test_top_level_keys(self):
        expected = {
            "schema_version", "collected_at", "collection_status",
            "host", "os", "kernel", "architecture",
            "cpu", "memory", "network", "disks", "warnings",
        }
        self.assertTrue(expected.issubset(self.data.keys()),
                        "缺少字段: %s" % (expected - set(self.data)))

    def test_collection_status_value(self):
        self.assertIn(self.data["collection_status"], ("ok", "partial"))

    def test_warnings_is_list_of_dicts(self):
        self.assertIsInstance(self.data["warnings"], list)
        for item in self.data["warnings"]:
            self.assertIn("module", item)
            self.assertIn("message", item)

    def test_cpu_fields(self):
        cpu = self.data["cpu"]
        self.assertIsInstance(cpu["logical_processors"], int)
        self.assertGreaterEqual(cpu["logical_processors"], 1)

    def test_memory_and_disks_types(self):
        self.assertIsInstance(self.data["memory"], dict)
        self.assertIsInstance(self.data["disks"], list)

    def test_network_type(self):
        network = self.data["network"]
        self.assertTrue(network is None or isinstance(network, list))


if __name__ == "__main__":
    unittest.main()
