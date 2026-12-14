#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""nmap_runner.py 的单元测试（仅用标准库，任意平台都能跑）。

样本是**真实 Nmap 7.94SVN XML**的裁剪版（保留 `<port 22>` 那一行原样，
只把巨大的 services/ports 属性截短，解析器不使用它们）。
运行：python3 tests/test_nmap_runner.py
"""
import importlib.util
import json
import os
import tempfile
import unittest
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
MODULE_PATH = os.path.join(HERE, os.pardir, "src", "scan", "nmap_runner.py")

_spec = importlib.util.spec_from_file_location("nmap_runner", MODULE_PATH)
nmap_runner = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(nmap_runner)

SAMPLE_XML = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<?xml-stylesheet href="file:///usr/bin/../share/nmap/nmap.xsl" type="text/xsl"?>
<nmaprun scanner="nmap" args="nmap -sV -Pn -oX output/nmap_scan.xml -oN - 192.168.31.128" start="1796825942" startstr="Wed Dec  9 22:19:02 2026" version="7.94SVN" xmloutputversion="1.05">
<scaninfo type="syn" protocol="tcp" numservices="1000" services="22,631"/>
<verbose level="0"/>
<debugging level="0"/>
<host starttime="1796825942" endtime="1796825942"><status state="up" reason="user-set" reason_ttl="0"/>
<address addr="192.168.31.128" addrtype="ipv4"/>
<hostnames>
<hostname name="yun-VMware-Virtual-Platform" type="PTR"/>
</hostnames>
<ports><extraports state="closed" count="999">
<extrareasons reason="reset" count="999" proto="tcp" ports="1,2,3"/>
</extraports>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack" reason_ttl="64"/><service name="ssh" product="OpenSSH" version="9.6p1 Ubuntu 3ubuntu13.20" extrainfo="Ubuntu Linux; protocol 2.0" ostype="Linux" method="probed" conf="10"><cpe>cpe:/a:openbsd:openssh:9.6p1</cpe><cpe>cpe:/o:linux:linux_kernel</cpe></service></port>
</ports>
<times srtt="6" rttvar="0" to="100000"/>
</host>
<runstats><finished time="1796825942" timestr="Wed Dec  9 22:19:02 2026" summary="Nmap done" elapsed="0.35" exit="success"/><hosts up="1" down="0" total="1"/></runstats>
</nmaprun>
"""


def _write_temp(content):
    fd, path = tempfile.mkstemp(suffix=".xml")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(content)
    return path


class ParseNmapXmlTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.info = nmap_runner.parse_nmap_xml(SAMPLE_XML)

    def test_scalars(self):
        self.assertEqual(self.info["nmap_version"], "7.94SVN")
        self.assertEqual(self.info["scan_start"], "Wed Dec  9 22:19:02 2026")

    def test_host_fields(self):
        self.assertEqual(len(self.info["hosts"]), 1)
        host = self.info["hosts"][0]
        self.assertEqual(host["address"], "192.168.31.128")
        self.assertEqual(host["hostname"], "yun-VMware-Virtual-Platform")
        self.assertEqual(host["status"], "up")

    def test_open_port(self):
        host = self.info["hosts"][0]
        self.assertEqual(host["open_port_count"], 1)
        port = host["open_ports"][0]
        self.assertEqual(port["port"], 22)
        self.assertEqual(port["protocol"], "tcp")
        self.assertEqual(port["state"], "open")
        self.assertEqual(port["service"], "ssh")
        self.assertEqual(port["product"], "OpenSSH")
        self.assertEqual(port["version"], "9.6p1 Ubuntu 3ubuntu13.20")
        self.assertIn("cpe:/a:openbsd:openssh:9.6p1", port["cpe"])

    def test_runstats_summary(self):
        self.assertEqual(self.info["summary"]["hosts_up"], 1)
        self.assertEqual(self.info["summary"]["hosts_total"], 1)
        self.assertEqual(self.info["summary"]["exit"], "success")

    def test_bad_xml_raises(self):
        with self.assertRaises(ET.ParseError):
            nmap_runner.parse_nmap_xml("<nmaprun><host>")


class ReadXmlTest(unittest.TestCase):
    def test_missing(self):
        self.assertEqual(nmap_runner.read_xml("/no/such/scan.xml"), ("missing", ""))

    def test_empty(self):
        path = _write_temp("")
        try:
            self.assertEqual(nmap_runner.read_xml(path)[0], "empty")
        finally:
            os.remove(path)

    def test_unreadable(self):
        directory = tempfile.mkdtemp()
        try:
            self.assertEqual(nmap_runner.read_xml(directory)[0], "unreadable")
        finally:
            os.rmdir(directory)

    def test_ok(self):
        path = _write_temp(SAMPLE_XML)
        try:
            self.assertEqual(nmap_runner.read_xml(path)[0], "ok")
        finally:
            os.remove(path)


class CollectTest(unittest.TestCase):
    def setUp(self):
        self._orig_run = nmap_runner.run_nmap
        self.path = _write_temp(SAMPLE_XML)

    def tearDown(self):
        nmap_runner.run_nmap = self._orig_run
        if os.path.exists(self.path):
            os.remove(self.path)

    def _patch_run(self, result, rewrite=None):
        def fake(target, out_xml, warnings):
            if rewrite is not None:
                with open(self.path, "w", encoding="utf-8") as fh:
                    fh.write(rewrite)
                now = os.path.getmtime(self.path)
                os.utime(self.path, (now + 5, now + 5))
            return result
        nmap_runner.run_nmap = fake

    def test_missing_xml_degrades(self):
        data = nmap_runner.collect(xml_path="/nonexistent/scan.xml")
        json.dumps(data)
        self.assertEqual(data["collection_status"], "partial")
        self.assertEqual(data["run_status"], "skipped")
        self.assertEqual(data["xml_status"], "missing")
        self.assertEqual(data["host_count"], 0)

    def test_parses_sample_without_run(self):
        data = nmap_runner.collect(xml_path=self.path)
        self.assertEqual(data["collection_status"], "ok")
        self.assertEqual(data["xml_status"], "ok")
        self.assertEqual(data["nmap_version"], "7.94SVN")
        self.assertEqual(data["host_count"], 1)
        self.assertEqual(data["open_port_total"], 1)

    def test_parse_error_status(self):
        bad = _write_temp("<nmaprun><host>")  # 不完整
        try:
            data = nmap_runner.collect(xml_path=bad)
        finally:
            os.remove(bad)
        self.assertEqual(data["xml_status"], "parse_error")
        self.assertEqual(data["host_count"], 0)

    def test_run_failed_ignores_leftover(self):
        self._patch_run("failed")
        data = nmap_runner.collect(xml_path=self.path, run_first=True)
        self.assertEqual(data["run_status"], "failed")
        self.assertEqual(data["xml_status"], "stale")
        self.assertEqual(data["host_count"], 0)

    def test_run_success_but_not_updated_is_stale(self):
        self._patch_run("success")
        data = nmap_runner.collect(xml_path=self.path, run_first=True)
        self.assertEqual(data["xml_status"], "stale")
        self.assertEqual(data["host_count"], 0)

    def test_run_success_and_updated_is_usable(self):
        self._patch_run("success", rewrite=SAMPLE_XML)
        data = nmap_runner.collect(xml_path=self.path, run_first=True)
        self.assertEqual(data["run_status"], "success")
        self.assertEqual(data["xml_status"], "ok")
        self.assertEqual(data["host_count"], 1)


if __name__ == "__main__":
    unittest.main()
