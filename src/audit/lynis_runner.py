#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""阶段 3：运行 / 解析 Lynis 基线审计结果，输出结构化 JSON。

策略：**不解析 Lynis 的屏幕输出**（格式随版本变化、带颜色和进度），
只解析它写出的报告文件 /var/log/lynis-report.dat —— 那里是稳定的
`key=value` 与 `warning[]=` / `suggestion[]=` 结构。

用法：
    sudo python3 lynis_runner.py                 # 只解析已有报告文件
    sudo python3 lynis_runner.py --run           # 先跑一次审计再解析
    sudo python3 lynis_runner.py --run <输出目录> # 再写入 <输出目录>/lynis_result.json

关键设计：
- run_status : skipped / success / failed —— 本次是否运行了 Lynis、结果如何。
- report_status : ok / stale / missing / unreadable / empty —— 报告文件是否可用。
- 使用 --run 时，只有"本次运行成功且报告文件确实被更新（mtime 推进）"才认为报告有效；
  否则一律视为 stale（旧报告），findings 置空，避免把残留旧数据当成本次审计结果。
- 读 /var/log/lynis-report.dat 通常需要 root。
- warning[] / suggestion[] 的字段顺序是 `测试ID|说明|补充`（补充可能为 '-'）；只有一段时按说明处理。
"""
import argparse
import json
import os
import shutil
import sys
from datetime import datetime

# 让本文件既能被直接运行，也能被测试按路径加载：先把项目根目录放进 sys.path。
_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from src.common.util import add_warning, run_command  # noqa: E402

SCHEMA_VERSION = "1.1"
DEFAULT_REPORT = "/var/log/lynis-report.dat"

# 报告不可用时的空结构，保证输出字段始终齐全
_EMPTY_INFO = {
    "lynis_version": None, "report_version": None,
    "hardening_index": None, "tests_performed": None, "plugins_enabled": None,
    "warnings": [], "suggestions": [],
}


def find_lynis():
    """定位 lynis 可执行文件。"""
    path = shutil.which("lynis")
    if path:
        return path
    for candidate in ("/usr/sbin/lynis", "/usr/local/sbin/lynis", "/usr/bin/lynis"):
        if os.path.exists(candidate):
            return candidate
    return None


def is_root():
    return hasattr(os, "geteuid") and os.geteuid() == 0


def run_lynis(warnings):
    """运行一次 `lynis audit system --quick`。返回 'success' 或 'failed'。"""
    exe = find_lynis()
    if not exe:
        add_warning(warnings, "lynis", "未找到 lynis 可执行文件（是否已安装？）")
        return "failed"
    if not is_root():
        add_warning(warnings, "lynis", "运行 lynis 需要 root 权限，请用 sudo")
        return "failed"
    rc, out, err = run_command([exe, "audit", "system", "--quick"],
                               warnings, "lynis", timeout=900)
    if rc is None:
        return "failed"
    if rc != 0:
        tail = (err or "").strip()[-200:]
        add_warning(warnings, "lynis", "lynis 返回码 %s：%s" % (rc, tail))
        return "failed"
    return "success"


def read_report(path):
    """读取报告文件，返回 (status, text)。status ∈ ok / missing / unreadable / empty。"""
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


def _split_finding(value):
    """把一条 warning[]/suggestion[] 的值拆成 test_id / message / details。

    报告文件里的字段顺序是 `测试ID|说明|补充`，例如
    `PKGS-7392|Found one or more vulnerable packages.|-`；补充为 '-' 表示无。
    只有一段时按说明（message）处理。
    """
    parts = [p.strip() for p in value.split("|")]
    if len(parts) >= 2:
        test_id = parts[0] or None
        message = parts[1]
        details = parts[2] if len(parts) > 2 else ""
    else:
        test_id = None
        message = parts[0] if parts else ""
        details = ""
    if details == "-":
        details = ""
    return {"test_id": test_id, "message": message, "details": details or None}


def parse_report(text):
    """从报告文本解析出结构化信息（纯函数，不读文件、不抛异常）。"""
    info = dict(_EMPTY_INFO)
    info["warnings"] = []
    info["suggestions"] = []
    rv_major = rv_minor = None
    int_keys = {"hardening_index", "tests_performed", "plugins_enabled"}
    for line in text.splitlines():
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip()
        if key == "warning[]":
            info["warnings"].append(_split_finding(value))
        elif key == "suggestion[]":
            info["suggestions"].append(_split_finding(value))
        elif key in int_keys:
            try:
                info[key] = int(value)
            except ValueError:
                info[key] = value
        elif key in ("lynis_version", "report_version"):
            info[key] = value
        elif key == "report_version_major":
            rv_major = value
        elif key == "report_version_minor":
            rv_minor = value
    # 报告文件把版本拆成 major/minor 两行，这里合成 "1.0"
    if info["report_version"] is None and rv_major is not None:
        info["report_version"] = "%s.%s" % (rv_major, rv_minor if rv_minor is not None else "0")
    return info


def collect(report_path=DEFAULT_REPORT, run_first=False):
    """返回可直接 json.dumps 的结果字典。"""
    warnings = []
    run_status = "skipped"

    path_existed = os.path.exists(report_path)
    mtime_before = os.path.getmtime(report_path) if path_existed else None

    if run_first:
        run_status = run_lynis(warnings)

    status, text = read_report(report_path)
    report_status = status
    usable = status == "ok"

    if run_first:
        if run_status == "failed":
            # 本次没成功 → 不把残留旧报告当作本次结果
            usable = False
            if status == "ok":
                report_status = "stale"
                add_warning(warnings, "lynis", "本次审计未成功，已忽略可能残留的旧报告")
        elif run_status == "success" and status == "ok":
            # 运行成功也要确认报告确实被更新，而不是旧文件
            mtime_after = os.path.getmtime(report_path)
            if mtime_before is not None and mtime_after <= mtime_before:
                usable = False
                report_status = "stale"
                add_warning(warnings, "lynis", "本次运行后报告未更新（mtime 未推进），忽略旧报告")

    if status == "missing":
        add_warning(warnings, "lynis", "报告文件不存在：%s" % report_path)
    elif status == "unreadable":
        add_warning(warnings, "lynis", "报告文件无法读取（权限？）：%s" % report_path)
    elif status == "empty":
        add_warning(warnings, "lynis", "报告文件为空：%s" % report_path)

    info = parse_report(text) if usable else dict(
        _EMPTY_INFO, warnings=[], suggestions=[]
    )
    now = datetime.now().astimezone()

    return {
        "schema_version": SCHEMA_VERSION,
        "collected_at": now.isoformat(timespec="seconds"),
        "collection_status": "partial" if warnings else "ok",
        "tool": "lynis",
        "report_file": report_path,
        "run_status": run_status,
        "report_status": report_status,
        "lynis_version": info["lynis_version"],
        "report_version": info["report_version"],
        "hardening_index": info["hardening_index"],
        "tests_performed": info["tests_performed"],
        "plugins_enabled": info["plugins_enabled"],
        "finding_counts": {
            "warnings": len(info["warnings"]),
            "suggestions": len(info["suggestions"]),
        },
        "findings": {
            "warnings": info["warnings"],
            "suggestions": info["suggestions"],
        },
        "warnings": warnings,
    }


def main():
    parser = argparse.ArgumentParser(
        description="运行 / 解析 Lynis 基线审计，输出结构化 JSON")
    parser.add_argument("outdir", nargs="?",
                        help="可选：输出目录（写入 <outdir>/lynis_result.json）")
    parser.add_argument("--run", action="store_true",
                        help="先运行 lynis audit system --quick，再解析报告")
    args = parser.parse_args()

    data = collect(run_first=args.run)
    text = json.dumps(data, ensure_ascii=False, indent=2)

    if args.outdir:
        try:
            os.makedirs(args.outdir, exist_ok=True)
            path = os.path.join(args.outdir, "lynis_result.json")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text + "\n")
            print("[+] 已写入 %s" % path, file=sys.stderr)
        except OSError as exc:
            print("[!] 写入失败：%s" % exc, file=sys.stderr)

    print(text)


if __name__ == "__main__":
    main()
