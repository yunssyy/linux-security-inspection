#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""阶段 4：运行 / 解析 Nmap 端口扫描结果，输出结构化 JSON。

策略：**不解析 Nmap 的文本界面**，只解析它的 XML 输出（`-oX`）——
XML 是给机器读的，结构稳定。用标准库 xml.etree 解析，不引入第三方包。

授权：只扫描自有实验环境（默认 127.0.0.1）。**不要扫描任何未授权目标。**

用法：
    sudo python3 nmap_runner.py                      # 解析已有 XML（output/nmap_scan.xml）
    sudo python3 nmap_runner.py --run                # 先扫描（默认 127.0.0.1）再解析
    sudo python3 nmap_runner.py --run --target 192.168.31.128 output
    python3 nmap_runner.py --xml output/nmap_scan.xml output

关键设计（与 lynis_runner 一致）：
- run_status : skipped / success / failed。
- xml_status : ok / stale / missing / unreadable / empty / parse_error。
- --run 时只有"运行成功且 XML 被更新（mtime 推进）"才认为结果有效。
"""
import argparse
import json
import os
import shutil
import sys
import xml.etree.ElementTree as ET
from datetime import datetime

# 让本文件既能被直接运行，也能被测试按路径加载。
_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from src.common.util import add_warning, run_command  # noqa: E402

SCHEMA_VERSION = "1.0"
DEFAULT_XML = os.path.join("output", "nmap_scan.xml")
DEFAULT_TARGET = "127.0.0.1"


def find_nmap():
    path = shutil.which("nmap")
    if path:
        return path
    for candidate in ("/usr/bin/nmap", "/usr/local/bin/nmap", "/usr/sbin/nmap"):
        if os.path.exists(candidate):
            return candidate
    return None


def run_nmap(target, out_xml, warnings):
    """运行 `nmap -sV -Pn -oX <out_xml> <target>`。返回 'success' 或 'failed'。"""
    exe = find_nmap()
    if not exe:
        add_warning(warnings, "nmap", "未找到 nmap 可执行文件（是否已安装？）")
        return "failed"
    outdir = os.path.dirname(out_xml)
    if outdir:
        try:
            os.makedirs(outdir, exist_ok=True)
        except OSError as exc:
            add_warning(warnings, "nmap", "无法创建输出目录 %s：%s" % (outdir, exc))
            return "failed"
    cmd = [exe, "-sV", "-Pn", "-oX", out_xml, target]
    rc, out, err = run_command(cmd, warnings, "nmap", timeout=600)
    if rc is None:
        return "failed"
    if rc != 0:
        add_warning(warnings, "nmap", "nmap 返回码 %s：%s" % (rc, (err or "").strip()[-200:]))
        return "failed"
    return "success"


def read_xml(path):
    """读取 XML 文件，返回 (status, text)。status ∈ ok / missing / unreadable / empty。"""
    if not os.path.exists(path):
        return "missing", ""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return "unreadable", ""
    if not text.strip():
        return "empty", ""
    return "ok", text


def _empty_info():
    return {"nmap_version": None, "args": None, "scan_start": None,
            "hosts": [], "summary": {}}


def _parse_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def parse_nmap_xml(text):
    """把 Nmap XML 文本解析成结构化字典（纯函数，解析失败抛 ET.ParseError）。"""
    root = ET.fromstring(text)
    info = _empty_info()
    info["nmap_version"] = root.get("version")
    info["args"] = root.get("args")
    info["scan_start"] = root.get("startstr")

    for host in root.findall("host"):
        addresses = []
        primary = None
        for addr in host.findall("address"):
            addrtype = addr.get("addrtype")
            addresses.append({"addr": addr.get("addr"), "addrtype": addrtype})
            if addrtype in ("ipv4", "ipv6") and primary is None:
                primary = addr.get("addr")

        status_el = host.find("status")
        hostnames = [h.get("name") for h in host.findall("hostnames/hostname")]

        ports = []
        for port_el in host.findall("ports/port"):
            state_el = port_el.find("state")
            svc = port_el.find("service")
            ports.append({
                "protocol": port_el.get("protocol"),
                "port": _parse_int(port_el.get("portid")),
                "state": state_el.get("state") if state_el is not None else None,
                "service": svc.get("name") if svc is not None else None,
                "product": svc.get("product") if svc is not None else None,
                "version": svc.get("version") if svc is not None else None,
                "extrainfo": svc.get("extrainfo") if svc is not None else None,
                "cpe": [c.text for c in svc.findall("cpe")] if svc is not None else [],
            })
        open_ports = [p for p in ports if p["state"] == "open"]

        info["hosts"].append({
            "address": primary,
            "addresses": addresses,
            "hostname": hostnames[0] if hostnames else None,
            "hostnames": hostnames,
            "status": status_el.get("state") if status_el is not None else None,
            "ports": ports,
            "open_ports": open_ports,
            "open_port_count": len(open_ports),
        })

    runstats = root.find("runstats")
    if runstats is not None:
        hosts_el = runstats.find("hosts")
        finished = runstats.find("finished")
        info["summary"] = {
            "hosts_up": _parse_int(hosts_el.get("up")) if hosts_el is not None else None,
            "hosts_down": _parse_int(hosts_el.get("down")) if hosts_el is not None else None,
            "hosts_total": _parse_int(hosts_el.get("total")) if hosts_el is not None else None,
            "elapsed": finished.get("elapsed") if finished is not None else None,
            "exit": finished.get("exit") if finished is not None else None,
        }
    return info


def collect(xml_path=DEFAULT_XML, run_first=False, target=DEFAULT_TARGET):
    """返回可直接 json.dumps 的结果字典。"""
    warnings = []
    run_status = "skipped"

    path_existed = os.path.exists(xml_path)
    mtime_before = os.path.getmtime(xml_path) if path_existed else None

    if run_first:
        run_status = run_nmap(target, xml_path, warnings)

    status, text = read_xml(xml_path)
    xml_status = status
    usable = status == "ok"

    if run_first:
        if run_status == "failed":
            usable = False
            if status == "ok":
                xml_status = "stale"
                add_warning(warnings, "nmap", "本次扫描未成功，已忽略可能残留的旧 XML")
        elif run_status == "success" and status == "ok":
            mtime_after = os.path.getmtime(xml_path)
            if mtime_before is not None and mtime_after <= mtime_before:
                usable = False
                xml_status = "stale"
                add_warning(warnings, "nmap", "本次扫描后 XML 未更新（mtime 未推进），忽略旧结果")

    if status == "missing":
        add_warning(warnings, "nmap", "XML 文件不存在：%s" % xml_path)
    elif status == "unreadable":
        add_warning(warnings, "nmap", "XML 文件无法读取：%s" % xml_path)
    elif status == "empty":
        add_warning(warnings, "nmap", "XML 文件为空：%s" % xml_path)

    info = _empty_info()
    if usable:
        try:
            info = parse_nmap_xml(text)
        except ET.ParseError as exc:
            xml_status = "parse_error"
            add_warning(warnings, "nmap", "解析 XML 失败：%s" % exc)

    now = datetime.now().astimezone()
    open_total = sum(h["open_port_count"] for h in info["hosts"])

    return {
        "schema_version": SCHEMA_VERSION,
        "collected_at": now.isoformat(timespec="seconds"),
        "collection_status": "partial" if warnings else "ok",
        "tool": "nmap",
        "target": target,
        "xml_file": xml_path,
        "run_status": run_status,
        "xml_status": xml_status,
        "nmap_version": info["nmap_version"],
        "args": info["args"],
        "scan_start": info["scan_start"],
        "summary": info["summary"],
        "host_count": len(info["hosts"]),
        "open_port_total": open_total,
        "hosts": info["hosts"],
        "warnings": warnings,
    }


def main():
    parser = argparse.ArgumentParser(
        description="运行 / 解析 Nmap 端口扫描，输出结构化 JSON")
    parser.add_argument("outdir", nargs="?",
                        help="可选：输出目录（写入 <outdir>/nmap_result.json）")
    parser.add_argument("--run", action="store_true",
                        help="先运行 nmap 扫描，再解析 XML")
    parser.add_argument("--target", default=DEFAULT_TARGET,
                        help="扫描目标（默认 %s；只扫描自有环境）" % DEFAULT_TARGET)
    parser.add_argument("--xml", default=DEFAULT_XML,
                        help="XML 文件路径（默认 %s）" % DEFAULT_XML)
    args = parser.parse_args()

    data = collect(xml_path=args.xml, run_first=args.run, target=args.target)
    text = json.dumps(data, ensure_ascii=False, indent=2)

    if args.outdir:
        try:
            os.makedirs(args.outdir, exist_ok=True)
            path = os.path.join(args.outdir, "nmap_result.json")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text + "\n")
            print("[+] 已写入 %s" % path, file=sys.stderr)
        except OSError as exc:
            print("[!] 写入失败：%s" % exc, file=sys.stderr)

    print(text)


if __name__ == "__main__":
    main()
