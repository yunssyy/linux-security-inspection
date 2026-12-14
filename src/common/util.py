#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""公共工具：供各采集/分析模块复用的小函数。

集中放这里，避免每个模块各写一份 read_text / add_warning / run_command。
"""
import subprocess


def read_text(path, default=""):
    """读取文本文件；失败（不存在、无权限等）返回默认值。"""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return default


def add_warning(warnings, module, message):
    """向告警列表追加一条记录。warnings 是一路的收集列表。"""
    warnings.append({"module": module, "message": message})


def run_command(cmd, warnings=None, module=None, timeout=15):
    """运行外部命令，返回 (returncode, stdout, stderr)。

    命令不存在或执行失败时返回 (None, "", 错误说明)；若同时给了 warnings 和 module，
    也会记一条告警。这样调用方不必重复写 try/except。
    """
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        msg = "未找到命令 %s" % cmd[0]
        if warnings is not None and module:
            add_warning(warnings, module, msg)
        return None, "", msg
    except (OSError, subprocess.SubprocessError) as exc:
        msg = "执行 %s 失败：%s" % (cmd[0], exc)
        if warnings is not None and module:
            add_warning(warnings, module, msg)
        return None, "", msg
    return proc.returncode, proc.stdout, proc.stderr
