#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""阶段 6：SSH 暴力破解异常检测与风险判断。

输入：阶段 5 产出的 ssh_log.json（events 列表）。两者的事件字段约定见下方"事件契约"。

核心逻辑：
1. 只对 result == "failed" 的事件做失败统计（invalid_user 单独计数，**不**并入失败，避免重复计数）；
2. 按来源 IP，用滑动窗口（双指针）统计窗口内最大失败次数；
3. 按阈值分级 low / medium / high；
4. 若该 IP 在**失败之后**出现成功登录 → 升为 critical（高危**线索**，不等于账号已被破解）；
5. 每条结论给出 reasons（判断依据）。

事件契约（阶段 5 产出的每个 event）：
    source_ip : str   来源 IP（合法 IPv4/IPv6）
    result    : str   取值 failed / accepted / invalid_user
    epoch     : number 事件时间（Unix 秒，必需，用于排序与时间窗口）
    user      : str|None 用户名
    timestamp : str   ISO-8601 原文
    method    : str|None password/publickey/...；invalid_user 为 None
    message   : str   原始消息文本

用法：
    python3 ssh_bruteforce.py
    python3 ssh_bruteforce.py output
    python3 ssh_bruteforce.py --input output/ssh_log.json --window 300 output
    python3 ssh_bruteforce.py --low 3 --medium 5 --high 10 output
"""
import argparse
import ipaddress
import json
import os
import sys
from collections import defaultdict
from datetime import datetime

# 让本文件既能被直接运行，也能被测试按路径加载。
_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from src.common.util import add_warning  # noqa: E402

SCHEMA_VERSION = "1.1"
DEFAULT_INPUT = os.path.join("output", "ssh_log.json")
DEFAULT_WINDOW = 300
DEFAULT_THRESHOLDS = {"low": 3, "medium": 5, "high": 10}
RISK_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}
VALID_RESULTS = ("failed", "accepted", "invalid_user")


# ---------------------------------------------------------------- 参数 / 数据校验

def validate_params(window_seconds, thresholds):
    """参数非法时抛 ValueError（调用方据此明确报错、不继续检测）。"""
    if isinstance(window_seconds, bool) or not isinstance(window_seconds, int) or window_seconds <= 0:
        raise ValueError("window_seconds 必须为正整数，当前：%r" % (window_seconds,))
    for key in ("low", "medium", "high"):
        value = thresholds.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError("阈值 %s 必须为正整数，当前：%r" % (key, value))
    if not (thresholds["low"] < thresholds["medium"] < thresholds["high"]):
        raise ValueError("阈值必须满足 low < medium < high，当前：%r" % (thresholds,))


def _is_valid_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _is_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def validate_events(raw_events):
    """校验并筛出合法事件，返回 (valid_events, invalid_count)。"""
    valid = []
    invalid = 0
    for item in raw_events:
        if not isinstance(item, dict):
            invalid += 1
            continue
        ip = item.get("source_ip")
        result = item.get("result")
        epoch = item.get("epoch")
        if not (isinstance(ip, str) and _is_valid_ip(ip)
                and result in VALID_RESULTS
                and _is_number(epoch)):
            invalid += 1
            continue
        valid.append(item)
    return valid, invalid


def load_events(path):
    """读取 ssh_log.json，返回 (events, status)。

    status ∈ ok / missing / unreadable / empty / invalid_json / invalid_root / invalid_events。
    """
    if not os.path.exists(path):
        return None, "missing"
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return None, "unreadable"
    if not text.strip():
        return None, "empty"
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return None, "invalid_json"
    if not isinstance(data, dict):
        return None, "invalid_root"
    events = data.get("events")
    if not isinstance(events, list):
        return None, "invalid_events"
    return events, "ok"


# ---------------------------------------------------------------- 检测

def sliding_max(epochs, window):
    """在已排序的 epochs 里，找任意 window 秒内最多包含多少个点。

    双指针算法。返回 (最大数量, 窗口起点, 窗口终点)。
    """
    best = 0
    best_start = best_end = None
    j = 0
    for i in range(len(epochs)):
        while epochs[i] - epochs[j] > window:
            j += 1
        count = i - j + 1
        if count > best:
            best = count
            best_start, best_end = epochs[j], epochs[i]
    return best, best_start, best_end


def _iso(epoch):
    if epoch is None:
        return None
    try:
        return datetime.fromtimestamp(epoch).astimezone().isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def detect_bruteforce(events, window_seconds=DEFAULT_WINDOW, thresholds=None):
    """核心检测：返回 findings 列表（按风险从高到低）。events 应为已校验事件。"""
    th = thresholds or DEFAULT_THRESHOLDS
    fails_by_ip = defaultdict(list)
    accepted_by_ip = defaultdict(list)
    invalid_by_ip = defaultdict(int)
    users_by_ip = defaultdict(set)

    for event in events:
        ip = event.get("source_ip")
        result = event.get("result")
        if result == "failed":
            fails_by_ip[ip].append(event)
            if event.get("user"):
                users_by_ip[ip].add(event["user"])
        elif result == "accepted":
            accepted_by_ip[ip].append(event)
        elif result == "invalid_user":
            invalid_by_ip[ip] += 1

    findings = []
    for ip, fails in fails_by_ip.items():
        epochs = sorted(e["epoch"] for e in fails if _is_number(e.get("epoch")))
        if not epochs:
            continue
        max_in_window, win_start, win_end = sliding_max(epochs, window_seconds)
        total = len(fails)
        first_fail = epochs[0]
        invalid_count = invalid_by_ip.get(ip, 0)
        users = sorted(users_by_ip.get(ip, set()))
        accepted = accepted_by_ip.get(ip, [])
        # 只在"失败之后"出现的成功，才算高危线索
        post_successes = [e for e in accepted
                          if _is_number(e.get("epoch")) and e["epoch"] > first_fail]

        if post_successes and max_in_window >= th["low"]:
            risk = "critical"
        elif max_in_window >= th["high"]:
            risk = "high"
        elif max_in_window >= th["medium"]:
            risk = "medium"
        elif max_in_window >= th["low"]:
            risk = "low"
        else:
            continue

        reasons = ["窗口 %d 秒内同一来源 %s 失败 %d 次（累计失败 %d 次）"
                   % (window_seconds, ip, max_in_window, total)]
        if risk == "critical":
            reasons.append("判定为 critical：失败之后出现成功登录，这是高危线索——"
                           "但不能据此断定账号已被破解，需人工核对该登录是否合法")
        else:
            reasons.append("达到 %s 阈值（窗口内最大失败 %d 次 ≥ %d）"
                           % (risk, max_in_window, th[risk]))
        if invalid_count > 0:
            reasons.append("另含 %d 次 invalid user（尝试了不存在的用户名）" % invalid_count)
        if len(users) > 1:
            reasons.append("尝试了多个用户名：%s" % ", ".join(users))
        if post_successes:
            reasons.append("失败后的成功登录：%s"
                           % ", ".join("%s(%s)" % (s.get("user"), s.get("timestamp"))
                                       for s in post_successes))

        findings.append({
            "source_ip": ip,
            "risk": risk,
            "evidence": {
                "total_failures": total,
                "max_failures_in_window": max_in_window,
                "window_seconds": window_seconds,
                "window_start": _iso(win_start),
                "window_end": _iso(win_end),
                "first_failure": _iso(epochs[0]),
                "last_failure": _iso(epochs[-1]),
                "distinct_users": users,
                "invalid_user_count": invalid_count,
                "successful_logins": len(accepted),
                "successful_logins_after_failure": [
                    {"timestamp": s.get("timestamp"), "user": s.get("user")}
                    for s in post_successes
                ],
            },
            "reasons": reasons,
        })

    findings.sort(key=lambda f: (RISK_ORDER[f["risk"]],
                                 f["evidence"]["max_failures_in_window"]),
                  reverse=True)
    return findings


def collect(input_path=DEFAULT_INPUT, window_seconds=DEFAULT_WINDOW, thresholds=None):
    """返回可直接 json.dumps 的结果字典。参数非法抛 ValueError。"""
    thresholds = dict(thresholds or DEFAULT_THRESHOLDS)
    validate_params(window_seconds, thresholds)

    warnings = []
    raw_events, status = load_events(input_path)
    if status != "ok":
        add_warning(warnings, "ssh_bruteforce", "无法读取输入 %s（%s）" % (input_path, status))
        raw_events = raw_events or []

    valid_events, invalid_count = validate_events(raw_events)
    if invalid_count:
        add_warning(warnings, "ssh_bruteforce",
                    "有 %d 条事件格式不合法，已跳过" % invalid_count)

    findings = detect_bruteforce(valid_events, window_seconds, thresholds)
    highest = None
    if findings:
        highest = max(findings, key=lambda f: RISK_ORDER[f["risk"]])["risk"]

    now = datetime.now().astimezone()
    return {
        "schema_version": SCHEMA_VERSION,
        "collected_at": now.isoformat(timespec="seconds"),
        "collection_status": "partial" if warnings else "ok",
        "tool": "ssh_bruteforce",
        "input_file": input_path,
        "config": {"window_seconds": window_seconds, "thresholds": thresholds},
        "data_quality": {
            "total_events": len(raw_events),
            "valid_events": len(valid_events),
            "invalid_events": invalid_count,
        },
        "summary": {
            "total_events": len(valid_events),
            "total_failed": sum(1 for e in valid_events if e.get("result") == "failed"),
            "total_accepted": sum(1 for e in valid_events if e.get("result") == "accepted"),
            "total_invalid_user": sum(1 for e in valid_events if e.get("result") == "invalid_user"),
            "flagged_ips": len(findings),
            "highest_risk": highest,
        },
        "findings": findings,
        "warnings": warnings,
    }


def main():
    parser = argparse.ArgumentParser(description="SSH 暴力破解异常检测与风险判断")
    parser.add_argument("outdir", nargs="?", help="可选：输出目录（写入 <outdir>/bruteforce.json）")
    parser.add_argument("--input", default=DEFAULT_INPUT, help="输入 ssh_log.json（默认 %s）" % DEFAULT_INPUT)
    parser.add_argument("--window", type=int, default=DEFAULT_WINDOW, help="滑动窗口秒数（默认 %d）" % DEFAULT_WINDOW)
    parser.add_argument("--low", type=int, default=DEFAULT_THRESHOLDS["low"])
    parser.add_argument("--medium", type=int, default=DEFAULT_THRESHOLDS["medium"])
    parser.add_argument("--high", type=int, default=DEFAULT_THRESHOLDS["high"])
    args = parser.parse_args()

    thresholds = {"low": args.low, "medium": args.medium, "high": args.high}
    try:
        data = collect(input_path=args.input, window_seconds=args.window, thresholds=thresholds)
    except ValueError as exc:
        parser.error(str(exc))  # 打印用法与原因，退出码 2，不继续执行

    text = json.dumps(data, ensure_ascii=False, indent=2)

    if args.outdir:
        try:
            os.makedirs(args.outdir, exist_ok=True)
            path = os.path.join(args.outdir, "bruteforce.json")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text + "\n")
            print("[+] 已写入 %s" % path, file=sys.stderr)
        except OSError as exc:
            print("[!] 写入失败：%s" % exc, file=sys.stderr)

    print(text)


if __name__ == "__main__":
    main()
