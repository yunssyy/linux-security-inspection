#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""阶段 5：解析 SSH 登录日志（auth.log），提取登录事件并统计。

数据源：/var/log/auth.log（可加 --file 追加轮转文件如 auth.log.1）。

关键发现（Ubuntu 24.04 真实格式）：时间戳是 **ISO-8601 带年份和时区**，
例如 `2026-12-09T19:54:38.931182+08:00`（不是经典 syslog 的 `Dec  9 19:54`）。
整行形如：`<时间戳> <主机名> sshd[<pid>]: <消息>`。
所以无需推断年份，直接 datetime.fromisoformat 解析。

识别的消息（来自真实日志）：
- `Failed password for [invalid user] <user> from <ip> port <port>`   → result=failed
- `Accepted <method> for <user> from <ip> port <port>`                → result=accepted
- `Invalid user <user> from <ip> port <port>`                         → result=invalid_user

用法：
    sudo python3 ssh_log.py                 # 解析 /var/log/auth.log
    sudo python3 ssh_log.py output           # 同时写入 output/ssh_log.json
    sudo python3 ssh_log.py --file /var/log/auth.log --file /var/log/auth.log.1 output
"""
import argparse
import json
import os
import re
import sys
from collections import Counter
from datetime import datetime

# 让本文件既能被直接运行，也能被测试按路径加载。
_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from src.common.util import add_warning  # noqa: E402

SCHEMA_VERSION = "1.0"
DEFAULT_LOG = "/var/log/auth.log"

# 整行：时间戳 主机名 程序[pid]: 消息
HEAD_RE = re.compile(r"^(\S+)\s+(\S+)\s+([\w./-]+)(?:\[(\d+)\])?:\s?(.*)$")
# 消息体（真实日志里核实过的写法）
FAIL_RE = re.compile(r"^Failed (\S+) for (?:invalid user )?(\S+) from (\S+) port (\d+)")
ACCEPT_RE = re.compile(r"^Accepted (\S+) for (\S+) from (\S+) port (\d+)")
INVALID_RE = re.compile(r"^Invalid user (\S+) from (\S+) port (\d+)")


def read_log(path):
    """读取日志文件，返回 (status, text)。status ∈ ok / missing / unreadable / empty。"""
    if not os.path.exists(path):
        return "missing", ""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return "unreadable", ""
    if not text:
        return "empty", ""
    return "ok", text


def parse_line(line):
    """解析一行日志；不是 sshd 登录事件就返回 None。"""
    head = HEAD_RE.match(line)
    if not head:
        return None
    timestamp, host, program, pid, message = head.groups()
    if not program.startswith("sshd"):
        return None

    result = method = None
    user = source_ip = port = None

    m = FAIL_RE.match(message)
    if m:
        result = "failed"
        method, user, source_ip, port = m.group(1), m.group(2), m.group(3), m.group(4)
    else:
        m = ACCEPT_RE.match(message)
        if m:
            result = "accepted"
            method, user, source_ip, port = m.group(1), m.group(2), m.group(3), m.group(4)
        else:
            m = INVALID_RE.match(message)
            if m:
                result = "invalid_user"
                user, source_ip, port = m.group(1), m.group(2), m.group(3)

    if result is None:
        return None

    event = {
        "timestamp": timestamp,
        "host": host,
        "pid": int(pid) if pid else None,
        "user": user,
        "source_ip": source_ip,
        "port": int(port) if port else None,
        "method": method,
        "result": result,
        "message": message,
    }
    try:
        event["epoch"] = datetime.fromisoformat(timestamp).timestamp()
    except ValueError:
        event["epoch"] = None
    return event


def _counts(events, key):
    return Counter(e[key] for e in events if e.get(key))


def collect(files=None):
    """返回可直接 json.dumps 的结果字典。"""
    if not files:
        files = [DEFAULT_LOG]
    warnings = []
    events = []
    file_statuses = []

    for path in files:
        status, text = read_log(path)
        file_statuses.append({"file": path, "status": status})
        if status == "ok":
            for line in text.splitlines():
                event = parse_line(line)
                if event:
                    events.append(event)
        else:
            add_warning(warnings, "ssh_log", "无法读取日志 %s（%s）" % (path, status))

    events.sort(key=lambda e: e["timestamp"])
    failed = [e for e in events if e["result"] == "failed"]
    accepted = [e for e in events if e["result"] == "accepted"]
    invalid = [e for e in events if e["result"] == "invalid_user"]

    now = datetime.now().astimezone()
    return {
        "schema_version": SCHEMA_VERSION,
        "collected_at": now.isoformat(timespec="seconds"),
        "collection_status": "partial" if warnings else "ok",
        "tool": "ssh_log",
        "files": file_statuses,
        "summary": {
            "total_events": len(events),
            "failed": len(failed),
            "accepted": len(accepted),
            "invalid_user": len(invalid),
            "failed_by_ip": dict(_counts(failed, "source_ip").most_common()),
            "accepted_by_ip": dict(_counts(accepted, "source_ip").most_common()),
            "failed_by_user": dict(_counts(failed, "user").most_common()),
            "accepted_by_user": dict(_counts(accepted, "user").most_common()),
            "first_event": events[0]["timestamp"] if events else None,
            "last_event": events[-1]["timestamp"] if events else None,
        },
        "events": events,
        "warnings": warnings,
    }


def main():
    parser = argparse.ArgumentParser(description="解析 SSH 登录日志，输出结构化 JSON")
    parser.add_argument("outdir", nargs="?", help="可选：输出目录（写入 <outdir>/ssh_log.json）")
    parser.add_argument("--file", action="append", dest="files",
                        help="日志文件（可重复；默认 %s）" % DEFAULT_LOG)
    args = parser.parse_args()

    data = collect(files=args.files)
    text = json.dumps(data, ensure_ascii=False, indent=2)

    if args.outdir:
        try:
            os.makedirs(args.outdir, exist_ok=True)
            path = os.path.join(args.outdir, "ssh_log.json")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text + "\n")
            print("[+] 已写入 %s" % path, file=sys.stderr)
        except OSError as exc:
            print("[!] 写入失败：%s" % exc, file=sys.stderr)

    print(text)


if __name__ == "__main__":
    main()
