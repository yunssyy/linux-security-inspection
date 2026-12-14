#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""阶段 2：采集系统用户 / 组 / 登录会话 / 进程 / 监听端口 / 网络连接，输出结构化 JSON。

数据来源：
- 用户、组：直接读 /etc/passwd、/etc/group（纯文件，最稳）。
- 登录会话：`who`（util-linux 自带）。
- 进程：`ps -eo ...`（procps 自带），用 etimes（运行秒数）避免解析日期字符串。
- 端口与连接：`ss -H -tulpn` / `ss -H -tnp`（iproute2 自带）。
外部命令缺失都会降级并记入 warnings，不中断其它部分。

避免误判的重要说明：
- users[].shell_login_allowed 只表示"该账户的 shell 允许交互式登录"，
  不代表账户没有被锁定 / 密码没过期 / 账户没过期（那些要读 /etc/shadow，需要 root）。
- 以普通用户运行 ss 时，其它用户进程的 pid/process 不可见 —— 这会体现在
  collection_context.permission_limited 里（这是权限限制，不是采集失败）。
- processes[].cmd 经过 best-effort 脱敏：常见敏感参数的值会被替换成 ***，
  但不保证覆盖所有写法（如需原始命令行，另加开关）。

用法：
    python3 host_state.py                # 打印 JSON
    python3 host_state.py <输出目录>      # 同时写入 <输出目录>/host_state.json
"""
import getpass
import json
import os
import re
import sys
from datetime import datetime

# 让本文件既能被直接运行，也能被测试按路径加载：先把项目根目录放进 sys.path。
_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from src.common.util import read_text, add_warning, run_command  # noqa: E402

SCHEMA_VERSION = "1.1"

# 这些 shell 表示账户不能交互式登录
NOLOGIN_SHELLS = {"/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false", ""}
# 这些组通常意味着较高权限（docker 组尤其敏感：控制 docker 约等于 root）
PRIV_GROUPS = {"sudo", "adm", "wheel", "docker"}
DEFAULT_UID_MIN = 1000
NOBODY_UID = 65534

# 命令行脱敏：这些关键字对应的参数值会被替换成 ***
_SENSITIVE_KEYS = (
    "password", "passwd", "pwd", "token", "secret",
    "api_key", "apikey", "api-key", "access_key", "access-key", "credential",
)
_MASK = "***"


def get_uid_min():
    """/etc/login.defs 里的 UID_MIN 决定普通用户起始 UID（Ubuntu 默认 1000）。"""
    for line in read_text("/etc/login.defs").splitlines():
        stripped = line.strip()
        if stripped.startswith("UID_MIN"):
            parts = stripped.split()
            if len(parts) >= 2 and parts[1].isdigit():
                return int(parts[1])
    return DEFAULT_UID_MIN


def mask_command(cmd):
    """best-effort 把命令行里常见敏感参数的值替换成 ***。

    覆盖 --key=value、--key value、KEY=value 三种写法；不保证覆盖所有形式
    （例如短选项 -p 有歧义，不予处理）。
    """
    tokens = cmd.split()
    out = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok.startswith("-"):
            name = tok.lstrip("-").split("=", 1)[0].lower()
            if any(k in name for k in _SENSITIVE_KEYS):
                if "=" in tok:
                    out.append(tok.split("=", 1)[0] + "=" + _MASK)
                    i += 1
                    continue
                out.append(tok)
                if i + 1 < len(tokens) and not tokens[i + 1].startswith("-"):
                    out.append(_MASK)
                    i += 2
                    continue
                i += 1
                continue
        elif "=" in tok:
            key = tok.split("=", 1)[0].lower()
            if any(k in key for k in _SENSITIVE_KEYS):
                out.append(tok.split("=", 1)[0] + "=" + _MASK)
                i += 1
                continue
        out.append(tok)
        i += 1
    return " ".join(out)


def get_users(warnings):
    """解析 /etc/passwd，区分系统账户与普通账户。返回 (用户列表, uid_min)。"""
    users = []
    uid_min = get_uid_min()
    text = read_text("/etc/passwd")
    if not text:
        add_warning(warnings, "users", "未能读取 /etc/passwd")
        return users, uid_min
    for line in text.splitlines():
        parts = line.split(":")
        if len(parts) < 7:
            continue
        name, _, uid, gid, _, home, shell = parts[:7]
        try:
            uid_i, gid_i = int(uid), int(gid)
        except ValueError:
            continue
        # 系统账户：UID 小于 UID_MIN（root 单独标记），或 nobody（65534）
        is_system = (uid_i != 0 and uid_i < uid_min) or uid_i == NOBODY_UID
        users.append({
            "name": name,
            "uid": uid_i,
            "gid": gid_i,
            "home": home,
            "shell": shell,
            "is_root": uid_i == 0,
            "is_system": is_system,
            # 仅表示 shell 允许交互式登录，不代表账户实际可登录（锁/过期需 root 读 shadow）
            "shell_login_allowed": shell not in NOLOGIN_SHELLS,
        })
    return users, uid_min


def get_groups(warnings):
    """解析 /etc/group，标出特权组（sudo/adm/wheel/docker）。"""
    groups = []
    text = read_text("/etc/group")
    if not text:
        add_warning(warnings, "groups", "未能读取 /etc/group")
        return groups
    for line in text.splitlines():
        parts = line.split(":")
        if len(parts) < 4:
            continue
        name, gid, members = parts[0], parts[2], parts[3]
        groups.append({
            "name": name,
            "gid": int(gid) if gid.isdigit() else None,
            "members": [m for m in members.split(",") if m],
            "is_privileged": name in PRIV_GROUPS,
        })
    return groups


def effective_privileged_members(groups, users):
    """/etc/group 只列"附加成员"，不含以该组为主组的用户；这里把两部分合并。"""
    result = {}
    for grp in groups:
        if not grp["is_privileged"]:
            continue
        members = set(grp["members"])
        for user in users:
            if user["gid"] == grp["gid"]:
                members.add(user["name"])
        if members:
            result[grp["name"]] = sorted(members)
    return result


def get_sessions(warnings):
    """用 who 采集当前登录会话。"""
    rc, out, err = run_command(["who"], warnings, "sessions", timeout=10)
    if rc is None:
        return []
    if rc != 0:
        add_warning(warnings, "sessions", "who 返回码 %s：%s" % (rc, err.strip()))
        return []
    sessions = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        sessions.append({
            "user": parts[0],
            "tty": parts[1],
            "login_time": " ".join(parts[2:4]),
            "from": parts[4] if len(parts) >= 5 else "",
        })
    return sessions


def get_processes(warnings):
    """用 ps 采集进程快照；命令行做脱敏。"""
    fmt = "pid=,ppid=,user=,stat=,pcpu=,pmem=,etimes=,args="
    rc, out, err = run_command(["ps", "-eo", fmt], warnings, "processes", timeout=15)
    if rc is None:
        return []
    if rc != 0:
        add_warning(warnings, "processes", "ps 返回码 %s：%s" % (rc, err.strip()))
        return []
    processes = []
    for line in out.splitlines():
        parts = line.split(None, 7)
        if len(parts) < 8:
            continue
        pid, ppid, user, stat, pcpu, pmem, etimes, args = parts
        try:
            processes.append({
                "pid": int(pid),
                "ppid": int(ppid),
                "user": user,
                "state": stat,
                "cpu_percent": float(pcpu),
                "mem_percent": float(pmem),
                "elapsed_seconds": int(etimes),
                "cmd": mask_command(args),
            })
        except ValueError:
            continue
    return processes


def _parse_ss_line(line):
    """解析一行 `ss` 输出。tcp / udp 两种行格式字段位置一致。"""
    parts = line.split(None, 6)
    if len(parts) < 5:
        return None
    proto, state, local = parts[0], parts[1], parts[4]
    peer = parts[5] if len(parts) > 5 else ""
    proc = parts[6] if len(parts) > 6 else ""
    pid = None
    name = None
    m = re.search(r"pid=(\d+)", proc)
    if m:
        pid = int(m.group(1))
    m = re.search(r'\("([^"]+)"', proc)
    if m:
        name = m.group(1)
    address, _, port = local.rpartition(":")
    return {
        "proto": proto,
        "state": state,
        "address": address.strip("[]"),
        "port": int(port) if port.isdigit() else port,
        "peer": peer,
        "pid": pid,
        "process": name,
    }


def _parse_ss_output(out):
    items = []
    for line in out.splitlines():
        parsed = _parse_ss_line(line)
        if parsed:
            items.append(parsed)
    return items


def get_listening(warnings):
    """采集监听中的端口（TCP / UDP）。"""
    rc, out, err = run_command(["ss", "-H", "-tulpn"], warnings, "listening", timeout=10)
    if rc is None:
        return []
    if rc != 0:
        add_warning(warnings, "listening", "ss 返回码 %s：%s" % (rc, err.strip()))
        return []
    return _parse_ss_output(out)


def get_connections(warnings):
    """采集已建立的 TCP 连接。"""
    rc, out, err = run_command(["ss", "-H", "-tnp"], warnings, "connections", timeout=10)
    if rc is None:
        return []
    if rc != 0:
        add_warning(warnings, "connections", "ss 返回码 %s：%s" % (rc, err.strip()))
        return []
    return _parse_ss_output(out)


def get_context():
    """记录运行身份，便于区分"采集能力不足"与"真正的异常"。"""
    euid = os.geteuid() if hasattr(os, "geteuid") else None
    try:
        user = getpass.getuser()
    except Exception:
        user = os.environ.get("USER") or os.environ.get("USERNAME") or "unknown"
    return {"user": user, "euid": euid, "is_root": euid == 0}


def collect():
    """汇总所有采集结果。"""
    warnings = []
    context = get_context()
    users, uid_min = get_users(warnings)
    groups = get_groups(warnings)
    sessions = get_sessions(warnings)
    processes = get_processes(warnings)
    listening = get_listening(warnings)
    connections = get_connections(warnings)
    now = datetime.now().astimezone()

    # 非 root 时 ss 看不到他人进程的 pid/process：这是权限限制，不是失败
    failed_modules = {w["module"] for w in warnings}
    context["permission_limited"] = [
        m for m in ("listening", "connections")
        if not context["is_root"] and m not in failed_modules
    ]

    return {
        "schema_version": SCHEMA_VERSION,
        "collected_at": now.isoformat(timespec="seconds"),
        "collection_status": "partial" if warnings else "ok",
        "collection_context": context,
        "summary": {
            "user_count": len(users),
            "uid_min": uid_min,
            "shell_login_allowed_users": [u["name"] for u in users if u["shell_login_allowed"]],
            "privileged_group_members": effective_privileged_members(groups, users),
            "process_count": len(processes),
            "listening_count": len(listening),
            "connection_count": len(connections),
        },
        "users": users,
        "groups": groups,
        "sessions": sessions,
        "processes": processes,
        "listening": listening,
        "connections": connections,
        "warnings": warnings,
    }


def main():
    data = collect()
    text = json.dumps(data, ensure_ascii=False, indent=2)

    if len(sys.argv) > 1:
        outdir = sys.argv[1]
        os.makedirs(outdir, exist_ok=True)
        path = os.path.join(outdir, "host_state.json")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        print("[+] 已写入 %s" % path, file=sys.stderr)

    print(text)


if __name__ == "__main__":
    main()
