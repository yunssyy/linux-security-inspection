#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""阶段 1：采集本机（Linux）基础信息，输出结构化 JSON。

设计原则：
- 以 Python 标准库为主；CPU/内存/磁盘等直接读 /proc、/etc 下的文件。
- 唯一的外部命令是网络采集用到的 `ip`（iproute2 自带），缺失时降级并记录告警。
- 任一模块采集失败都不抛异常、也不影响其它模块，统一记入 warnings，避免静默失败。

用法：
    python3 host_info.py                # 把 JSON 打印到标准输出
    python3 host_info.py <输出目录>      # 同时写入 <输出目录>/host_info.json
"""
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
from datetime import datetime, timedelta

# 让本文件既能被直接运行，也能被测试按路径加载：先把项目根目录放进 sys.path，
# 这样才能 import src.common.util。
_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from src.common.util import read_text, add_warning  # noqa: E402

SCHEMA_VERSION = "1.1"

# 伪文件系统 / 内存文件系统，不是真实磁盘，统计磁盘时跳过
PSEUDO_FS = {
    "proc", "sysfs", "tmpfs", "devtmpfs", "devpts", "overlay", "squashfs",
    "ramfs", "cgroup", "cgroup2", "mqueue", "hugetlbfs", "debugfs", "tracefs",
    "securityfs", "pstore", "bpf", "autofs", "fusectl", "configfs",
    "efivarfs", "binfmt_misc", "nsfs", "fuse.portal",
}


def unescape_mount(path):
    """/proc/mounts 用八进制转义路径里的特殊字符。

    例如空格写成 \\040、制表符 \\011、换行 \\012、反斜杠 \\134。
    不反转义的话，带空格的挂载点会找不到目录、磁盘统计失败。
    """
    if "\\" not in path:
        return path
    result = []
    i, n = 0, len(path)
    while i < n:
        if path[i] == "\\" and i + 3 < n and path[i + 1:i + 4].isdigit():
            try:
                result.append(chr(int(path[i + 1:i + 4], 8)))
                i += 4
                continue
            except ValueError:
                pass
        result.append(path[i])
        i += 1
    return "".join(result)


def get_os_release(warnings):
    """/etc/os-release 是 Linux 标准的发行版信息文件。"""
    info = {}
    for line in read_text("/etc/os-release").splitlines():
        if "=" in line and not line.startswith("#"):
            key, _, value = line.partition("=")
            info[key.strip()] = value.strip().strip('"')
    if not info:
        add_warning(warnings, "os", "未能读取 /etc/os-release")
    return info


def get_boot_time():
    """/proc/stat 里的 btime 是本次开机的 Unix 时间戳。"""
    for line in read_text("/proc/stat").splitlines():
        if line.startswith("btime"):
            return int(line.split()[1])
    return None


def get_uptime(warnings):
    """/proc/uptime 第一列是自开机以来的秒数。"""
    parts = read_text("/proc/uptime").split()
    if not parts:
        add_warning(warnings, "uptime", "未能读取 /proc/uptime")
        return {"seconds": None, "human": None}
    seconds = int(float(parts[0]))
    return {"seconds": seconds, "human": str(timedelta(seconds=seconds))}


def get_cpu(warnings):
    """从 /proc/cpuinfo 提取 CPU 型号，并统计逻辑 / 物理核心数。

    虚拟机的 /proc/cpuinfo 常常缺少 physical id / core id，此时物理核心数无法确定，
    一律返回 null，绝不用逻辑核心数冒充。
    """
    model = ""
    cores = set()
    phys_id = None
    saw_core_id = False
    for line in read_text("/proc/cpuinfo").splitlines():
        if line.startswith("model name") and not model:
            model = line.split(":", 1)[1].strip()
        elif line.startswith("physical id"):
            phys_id = line.split(":", 1)[1].strip()
        elif line.startswith("core id"):
            core_id = line.split(":", 1)[1].strip()
            saw_core_id = True
            # 没有 physical id 时按单一插槽（"0"）归并，避免重复计数
            cores.add((phys_id if phys_id is not None else "0", core_id))
    if not model:
        add_warning(warnings, "cpu", "未能从 /proc/cpuinfo 读取 CPU 型号")
    return {
        "model": model or None,
        "logical_processors": os.cpu_count() or 0,
        "physical_cores": len(cores) if saw_core_id else None,
    }


def get_memory(warnings):
    """/proc/meminfo 里的数值单位是 kB，换算成字节并给出 GB。"""
    mem = {}
    for line in read_text("/proc/meminfo").splitlines():
        key, _, value = line.partition(":")
        parts = value.strip().split()
        if parts:
            try:
                mem[key.strip()] = int(parts[0]) * 1024  # kB -> bytes
            except ValueError:
                pass
    total = mem.get("MemTotal")
    avail = mem.get("MemAvailable")
    if total is None:
        add_warning(warnings, "memory", "未能从 /proc/meminfo 读取内存信息")
    return {
        "total_bytes": total,
        "available_bytes": avail,
        "total_gb": round(total / 1024 ** 3, 2) if total else None,
        "available_gb": round(avail / 1024 ** 3, 2) if avail else None,
    }


def get_network(warnings):
    """用 `ip -j addr show` 采集网卡名称、状态、MAC 和 IPv4 / IPv6 地址。

    `ip` 属 iproute2 自带（Ubuntu 默认都有）。缺失或输出异常时降级返回 None 并记告警，
    不硬依赖。`-j` 让 ip 直接输出 JSON，避免解析易碎的文本格式。
    """
    try:
        proc = subprocess.run(
            ["ip", "-j", "addr", "show"],
            capture_output=True, text=True, timeout=10,
        )
    except FileNotFoundError:
        add_warning(warnings, "network", "未找到 ip 命令（iproute2），跳过网络采集")
        return None
    except (OSError, subprocess.SubprocessError) as exc:
        add_warning(warnings, "network", "执行 ip 命令失败：%s" % exc)
        return None

    if proc.returncode != 0:
        add_warning(
            warnings, "network",
            "ip 命令返回码 %s：%s" % (proc.returncode, (proc.stderr or "").strip()),
        )
        return None

    try:
        raw = json.loads(proc.stdout or "[]")
    except json.JSONDecodeError as exc:
        add_warning(warnings, "network", "解析 ip 输出失败：%s" % exc)
        return None

    interfaces = []
    for iface in raw:
        ipv4, ipv6 = [], []
        for addr in iface.get("addr_info", []):
            local = addr.get("local")
            if not local:
                continue
            prefix = addr.get("prefixlen")
            cidr = "%s/%s" % (local, prefix) if prefix is not None else local
            if addr.get("family") == "inet":
                ipv4.append(cidr)
            elif addr.get("family") == "inet6":
                ipv6.append(cidr)
        interfaces.append({
            "name": iface.get("ifname"),
            "state": iface.get("operstate"),
            "mac": iface.get("address"),
            "ipv4": ipv4,
            "ipv6": ipv6,
        })
    return interfaces


def get_disks(warnings):
    """遍历 /proc/mounts，对真实磁盘分区统计容量。

    路径先做八进制反转义；伪文件系统、非设备挂载一律跳过；
    单个挂载点统计失败只记告警、不中断其它分区。
    """
    disks = []
    seen = set()
    for line in read_text("/proc/mounts").splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        device, raw_mount, fstype = parts[0], parts[1], parts[2]
        mount = unescape_mount(raw_mount)
        if fstype in PSEUDO_FS or not device.startswith("/") or mount in seen:
            continue
        seen.add(mount)
        try:
            usage = shutil.disk_usage(mount)
        except OSError as exc:
            add_warning(warnings, "disks", "无法统计挂载点 %s：%s" % (mount, exc))
            continue
        disks.append({
            "device": device,
            "mount": mount,
            "fstype": fstype,
            "total_gb": round(usage.total / 1024 ** 3, 2),
            "used_gb": round(usage.used / 1024 ** 3, 2),
            "free_gb": round(usage.free / 1024 ** 3, 2),
            "used_percent": round(usage.used / usage.total * 100, 1) if usage.total else None,
        })
    return disks


def collect():
    """汇总所有采集结果，返回一个可直接 json.dumps 的字典。"""
    warnings = []
    osrel = get_os_release(warnings)
    cpu = get_cpu(warnings)
    memory = get_memory(warnings)
    network = get_network(warnings)
    uptime = get_uptime(warnings)
    disks = get_disks(warnings)
    now = datetime.now().astimezone()

    return {
        "schema_version": SCHEMA_VERSION,
        "collected_at": now.isoformat(timespec="seconds"),
        "collection_status": "partial" if warnings else "ok",
        "host": {
            "hostname": socket.gethostname(),
            "fqdn": socket.getfqdn(),
            "boot_time_epoch": get_boot_time(),
            "uptime": uptime,
            "timezone": str(now.tzinfo),
        },
        "os": {
            "id": osrel.get("ID"),
            "name": osrel.get("NAME"),
            "version": osrel.get("VERSION"),
            "version_id": osrel.get("VERSION_ID"),
            "pretty_name": osrel.get("PRETTY_NAME"),
        },
        "kernel": platform.release(),
        "architecture": platform.machine(),
        "cpu": cpu,
        "memory": memory,
        "network": network,
        "disks": disks,
        "warnings": warnings,
    }


def main():
    data = collect()
    text = json.dumps(data, ensure_ascii=False, indent=2)

    if len(sys.argv) > 1:
        outdir = sys.argv[1]
        os.makedirs(outdir, exist_ok=True)
        path = os.path.join(outdir, "host_info.json")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        print("[+] 已写入 %s" % path, file=sys.stderr)

    print(text)


if __name__ == "__main__":
    main()
