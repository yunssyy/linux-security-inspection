#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""阶段 8：把告警文档渲染成人看的报告（Markdown + HTML）。

输入：output/alert.json（阶段 7 产物）。纯字符串模板，不引入第三方库。
输出：<outdir>/report.md、<outdir>/report.html。

职责边界：本模块**只负责渲染**，不重新做风险判断。

健壮性要点：
- 区分输入文件的缺失/不可读/空/非法 JSON/结构非法；
- 兼容 input_status 的两种形态（{"host_info":"ok"} 或 {"host_info":{"status":"ok"}}）；
- 对 alerts/ports/reasons/... 做类型校验，单条坏数据跳过并提示，不崩；
- Markdown 动态文本转义、代码围栏长度自适应；HTML 用 html.escape。

用法：
    python3 render_report.py
    python3 render_report.py --input output/alert.json output
"""
import argparse
import html
import json
import os
import sys

# 让本文件既能被直接运行，也能被测试按路径加载。
_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

SCHEMA_VERSION = "1.1"
DEFAULT_INPUT = os.path.join("output", "alert.json")

RISK_LABEL = {
    "critical": "严重 (critical)",
    "high": "高 (high)",
    "medium": "中 (medium)",
    "low": "低 (low)",
    "info": "信息 (info)",
    "unknown": "未知 (unknown)",
}
# 总览里逐行展示的顺序（含 info 与 unknown，不静默忽略）
OVERVIEW_ORDER = ("critical", "high", "medium", "low", "info", "unknown")


def _label(sev):
    return RISK_LABEL.get(sev, str(sev))


# ------------------------------------------------------------------ 转义 / 取值

def _status_of(entry):
    """兼容 {"status":"ok"} 与纯字符串 "ok" 两种 input_status 形态。"""
    if isinstance(entry, dict):
        return entry.get("status")
    if isinstance(entry, str):
        return entry
    return None


def _md_inline(text):
    """Markdown 行内转义：反斜杠/反引号/竖线/尖括号，避免日志内容破坏格式。

    说明：不转义 * 与 _，否则会破坏 invalid_user、ssh_bruteforce 这类可读标识。
    竖线在表格里会断列，在列表里转义也安全，故统一转义。
    """
    value = "-" if text is None else str(text)
    value = value.replace("\\", "\\\\").replace("`", "\\`").replace("|", "\\|")
    return value.replace("<", "&lt;").replace(">", "&gt;")


def _cell(value):
    """Markdown 表格单元格：行内转义 + 去换行。"""
    return _md_inline(value).replace("\n", " ")


def _md_code_fence(text):
    """选择比内容里最长连续反引号更长的围栏，避免内容里的 ``` 破坏代码块。"""
    longest = current = 0
    for ch in text:
        if ch == "`":
            current += 1
            longest = max(longest, current)
        else:
            current = 0
    return "`" * max(3, longest + 1)


def _str_list(value):
    """把值规范成 list[str]；非列表→[]。"""
    if not isinstance(value, list):
        return []
    return [str(item) for item in value]


def _as_dict(value):
    return value if isinstance(value, dict) else {}


# ------------------------------------------------------------------ 读取

def load_alert(path):
    """读取告警 JSON，返回 (data, status)。

    status ∈ ok / missing / unreadable / empty / invalid_json / invalid_structure。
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
        return None, "invalid_structure"
    return data, "ok"


# ------------------------------------------------------------------ Markdown

def render_markdown(doc):
    doc = _as_dict(doc)
    host = _as_dict(doc.get("host"))
    counts = _as_dict(doc.get("counts"))
    context = _as_dict(doc.get("context"))
    input_status = _as_dict(doc.get("input_status"))
    notes = []  # 渲染期间的提示（坏数据等）

    alerts = doc.get("alerts")
    if not isinstance(alerts, list):
        notes.append("alerts 字段不是列表，已按空处理")
        alerts = []
    alerts = [a for a in alerts if isinstance(a, dict)]

    lines = []
    lines.append("# Linux 主机安全巡检报告\n")
    lines.append("| 项目 | 内容 |")
    lines.append("|---|---|")
    lines.append("| 主机名 | %s |" % _cell(host.get("hostname")))
    lines.append("| 操作系统 | %s |" % _cell(host.get("os")))
    lines.append("| 内核 | %s |" % _cell(host.get("kernel")))
    lines.append("| IP | %s |" % _cell(", ".join(_str_list(host.get("ipv4")))))
    lines.append("| 生成时间 | %s |" % _cell(doc.get("generated_at")))
    lines.append("| 评估状态 | %s |" % _cell(doc.get("assessment_status")))
    lines.append("| **综合风险** | **%s** |" % _label(doc.get("overall_risk")))
    lines.append("")
    if doc.get("overall_risk_scope"):
        lines.append("> 说明：%s\n" % _md_inline(doc["overall_risk_scope"]))

    lines.append("## 一、风险总览\n")
    lines.append("| 等级 | 数量 |")
    lines.append("|---|---|")
    lines.append("| 合计 | %s |" % _cell(counts.get("total")))
    for sev in OVERVIEW_ORDER:
        lines.append("| %s | %s |" % (_label(sev), _cell(counts.get(sev, 0))))
    lines.append("")

    lines.append("## 二、告警详情\n")
    if not alerts:
        if doc.get("assessment_status") == "complete":
            lines.append("未发现需要处置的告警。\n")
        else:
            lines.append("**本次为部分评估（assessment_status=%s）：部分输入缺失或异常，"
                         "不能据此判断主机安全。** 请先补齐数据后重跑。\n"
                         % _md_inline(doc.get("assessment_status")))
    for index, alert in enumerate(alerts, 1):
        title = _md_inline(alert.get("title"))
        severity = alert.get("severity")
        lines.append("### %d. [%s] %s\n" % (index, _label(severity).upper(), title))
        lines.append("- 类型：`%s` ｜ 指纹：`%s`"
                     % (_md_inline(alert.get("type")), _md_inline(alert.get("fingerprint"))))
        lines.append("- 来源 IP：%s" % _cell(alert.get("source_ip")))
        lines.append("- 检出时间：%s" % _cell(alert.get("detected_at")))
        indicators = _as_dict(alert.get("indicators"))
        lines.append("- 关键指标：窗口内失败 %s 次；invalid user %s 次；失败后有成功登录：%s"
                     % (_cell(indicators.get("failed_in_window")),
                        _cell(indicators.get("invalid_user")),
                        "是" if indicators.get("success_after_failure") else "否"))
        lines.append("- 判断依据：")
        for reason in _str_list(alert.get("reasons")):
            lines.append("  - %s" % _md_inline(reason))
        lines.append("- 处置建议：")
        for action in _str_list(alert.get("recommended_actions")):
            lines.append("  - %s" % _md_inline(action))
        lines.append("")
        evidence = json.dumps(_as_dict(alert.get("evidence")), ensure_ascii=False, indent=2)
        fence = _md_code_fence(evidence)
        lines.append("<details><summary>原始证据（evidence）</summary>\n")
        lines.append(fence + "json")
        lines.append(evidence)
        lines.append(fence)
        lines.append("</details>\n")

    baseline = _as_dict(context.get("baseline"))
    lines.append("## 三、主机基线（旁证）\n")
    lynis_status = _status_of(input_status.get("lynis"))
    if lynis_status and lynis_status != "ok":
        lines.append("- Lynis 结果不可用（input_status.lynis=%s），本轮无法给出基线。\n"
                     % _md_inline(lynis_status))
    else:
        lines.append("- Lynis 加固指数：%s（warning %s / suggestion %s）"
                     % (_cell(baseline.get("lynis_hardening_index")),
                        _cell(baseline.get("lynis_warnings")),
                        _cell(baseline.get("lynis_suggestions"))))
    lines.append("")

    exposure = _as_dict(context.get("exposure"))
    raw_ports = exposure.get("open_ports")
    ports = [p for p in raw_ports if isinstance(p, dict)] if isinstance(raw_ports, list) else []
    nmap_status = _status_of(input_status.get("nmap"))
    lines.append("## 四、暴露面（开放端口）\n")
    if nmap_status and nmap_status != "ok":
        lines.append("- Nmap 扫描结果不可用（input_status.nmap=%s），**无法判断暴露面**"
                     "（这不等于没有开放端口）。\n" % _md_inline(nmap_status))
    elif not ports:
        lines.append("- Nmap 扫描正常，未发现开放端口。\n")
    else:
        lines.append("| 端口 | 协议 | 服务 | 产品/版本 |")
        lines.append("|---|---|---|---|")
        for port in ports:
            product = "%s %s" % (port.get("product") or "", port.get("version") or "")
            lines.append("| %s | %s | %s | %s |" % (
                _cell(port.get("port")), _cell(port.get("protocol")),
                _cell(port.get("service")), _cell(product.strip())))
        lines.append("")

    state = _as_dict(context.get("host_state"))
    lines.append("## 五、主机运行态（旁证）\n")
    lines.append("- 账户数：%s ｜ 监听端口数：%s ｜ 进程数：%s"
                 % (_cell(state.get("user_count")), _cell(state.get("listening_count")),
                    _cell(state.get("process_count"))))
    lines.append("")

    warnings = _str_list(doc.get("warnings"))
    lines.append("## 附：数据质量与告警\n")
    if isinstance(input_status, dict):
        lines.append("- 输入文件状态：%s"
                     % ", ".join("%s=%s" % (_md_inline(k), _md_inline(_status_of(v)))
                                 for k, v in input_status.items()))
    else:
        lines.append("- 输入文件状态：-")
    lines.append("- 无效 finding：%s" % _cell(_as_dict(doc.get("data_quality")).get("invalid_findings")))
    if warnings:
        lines.append("- 生成告警：")
        for warning in warnings:
            lines.append("  - %s" % _md_inline(warning))
    else:
        lines.append("- 生成告警：无")
    if notes:
        lines.append("- 渲染提示：")
        for note in notes:
            lines.append("  - %s" % _md_inline(note))
    lines.append("")
    return "\n".join(lines)


# ------------------------------------------------------------------ HTML

_HTML_CSS = """\
body{font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;
     margin:2rem auto;max-width:900px;line-height:1.5;color:#222}
table{border-collapse:collapse;width:100%;margin:.6rem 0}
th,td{border:1px solid #ccc;padding:.4rem .6rem;text-align:left;vertical-align:top}
th{background:#f4f4f4}
code{background:#f0f0f0;padding:.05rem .3rem;border-radius:3px}
.sev{font-weight:700;padding:.1rem .45rem;border-radius:4px;color:#fff}
.sev-critical{background:#b00020}.sev-high{background:#d9480f}
.sev-medium{background:#e8a000}.sev-low{background:#3b7a57}
.sev-info{background:#6c757d}.sev-unknown{background:#6c757d}
details{margin:.4rem 0}pre{background:#f6f8fa;padding:.6rem;overflow:auto}
h1,h2{border-bottom:1px solid #eee;padding-bottom:.2rem}
.notice{background:#fff3cd;border:1px solid #ffe08a;padding:.5rem .7rem;border-radius:4px}
"""


def _esc(value):
    return html.escape("-" if value is None else str(value))


def _sev_class(sev):
    return "sev-" + (sev if sev in RISK_LABEL else "unknown")


def render_html(doc):
    doc = _as_dict(doc)
    host = _as_dict(doc.get("host"))
    counts = _as_dict(doc.get("counts"))
    context = _as_dict(doc.get("context"))
    input_status = _as_dict(doc.get("input_status"))

    alerts = doc.get("alerts")
    alerts = [a for a in alerts if isinstance(a, dict)] if isinstance(alerts, list) else []

    parts = ["<!DOCTYPE html>", '<html lang="zh"><head><meta charset="utf-8">',
             "<title>Linux 主机安全巡检报告</title>",
             "<style>%s</style></head><body>" % _HTML_CSS]
    parts.append("<h1>Linux 主机安全巡检报告</h1>")
    parts.append("<table><tr><th>项目</th><th>内容</th></tr>")
    rows = [
        ("主机名", host.get("hostname")), ("操作系统", host.get("os")),
        ("内核", host.get("kernel")), ("IP", ", ".join(_str_list(host.get("ipv4")))),
        ("生成时间", doc.get("generated_at")), ("评估状态", doc.get("assessment_status")),
    ]
    for key, value in rows:
        parts.append("<tr><td>%s</td><td>%s</td></tr>" % (_esc(key), _esc(value)))
    overall = doc.get("overall_risk")
    parts.append('<tr><td><b>综合风险</b></td><td><span class="sev %s">%s</span></td></tr>'
                 % (_sev_class(overall), _esc(_label(overall))))
    parts.append("</table>")
    if doc.get("overall_risk_scope"):
        parts.append("<p><em>说明：%s</em></p>" % _esc(doc["overall_risk_scope"]))

    parts.append("<h2>一、风险总览</h2><table><tr><th>等级</th><th>数量</th></tr>")
    parts.append("<tr><td>合计</td><td>%s</td></tr>" % _esc(counts.get("total")))
    for sev in OVERVIEW_ORDER:
        parts.append("<tr><td>%s</td><td>%s</td></tr>" % (_esc(_label(sev)), _esc(counts.get(sev, 0))))
    parts.append("</table>")

    parts.append("<h2>二、告警详情</h2>")
    if not alerts:
        if doc.get("assessment_status") == "complete":
            parts.append("<p>未发现需要处置的告警。</p>")
        else:
            parts.append('<p class="notice"><b>本次为部分评估（assessment_status=%s）：'
                         "部分输入缺失或异常，不能据此判断主机安全。</b> 请先补齐数据后重跑。</p>"
                         % _esc(doc.get("assessment_status")))
    for index, alert in enumerate(alerts, 1):
        sev = alert.get("severity")
        parts.append("<h3>%d. <span class='sev %s'>%s</span> %s</h3>"
                     % (index, _sev_class(sev), _esc(_label(sev)), _esc(alert.get("title"))))
        parts.append("<ul>")
        parts.append("<li>类型：<code>%s</code> ｜ 指纹：<code>%s</code></li>"
                     % (_esc(alert.get("type")), _esc(alert.get("fingerprint"))))
        parts.append("<li>来源 IP：%s ｜ 检出时间：%s</li>"
                     % (_esc(alert.get("source_ip")), _esc(alert.get("detected_at"))))
        indicators = _as_dict(alert.get("indicators"))
        parts.append("<li>关键指标：窗口内失败 %s 次；invalid user %s 次；失败后有成功登录：%s</li>"
                     % (_esc(indicators.get("failed_in_window")),
                        _esc(indicators.get("invalid_user")),
                        "是" if indicators.get("success_after_failure") else "否"))
        parts.append("<li>判断依据：<ul>")
        for reason in _str_list(alert.get("reasons")):
            parts.append("<li>%s</li>" % _esc(reason))
        parts.append("</ul></li><li>处置建议：<ul>")
        for action in _str_list(alert.get("recommended_actions")):
            parts.append("<li>%s</li>" % _esc(action))
        parts.append("</ul></li></ul>")
        parts.append("<details><summary>原始证据（evidence）</summary><pre>%s</pre></details>"
                     % _esc(json.dumps(_as_dict(alert.get("evidence")), ensure_ascii=False, indent=2)))

    baseline = _as_dict(context.get("baseline"))
    lynis_status = _status_of(input_status.get("lynis"))
    parts.append("<h2>三、主机基线（旁证）</h2>")
    if lynis_status and lynis_status != "ok":
        parts.append('<p class="notice">Lynis 结果不可用（input_status.lynis=%s），本轮无法给出基线。</p>'
                     % _esc(lynis_status))
    else:
        parts.append("<ul><li>Lynis 加固指数：%s（warning %s / suggestion %s）</li></ul>"
                     % (_esc(baseline.get("lynis_hardening_index")),
                        _esc(baseline.get("lynis_warnings")), _esc(baseline.get("lynis_suggestions"))))

    exposure = _as_dict(context.get("exposure"))
    raw_ports = exposure.get("open_ports")
    ports = [p for p in raw_ports if isinstance(p, dict)] if isinstance(raw_ports, list) else []
    nmap_status = _status_of(input_status.get("nmap"))
    parts.append("<h2>四、暴露面（开放端口）</h2>")
    if nmap_status and nmap_status != "ok":
        parts.append('<p class="notice">Nmap 扫描结果不可用（input_status.nmap=%s），'
                     "<b>无法判断暴露面</b>（这不等于没有开放端口）。</p>" % _esc(nmap_status))
    elif not ports:
        parts.append("<p>Nmap 扫描正常，未发现开放端口。</p>")
    else:
        parts.append("<table><tr><th>端口</th><th>协议</th><th>服务</th><th>产品/版本</th></tr>")
        for port in ports:
            product = ("%s %s" % (port.get("product") or "", port.get("version") or "")).strip()
            parts.append("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
                         % (_esc(port.get("port")), _esc(port.get("protocol")),
                            _esc(port.get("service")), _esc(product)))
        parts.append("</table>")

    state = _as_dict(context.get("host_state"))
    parts.append("<h2>五、主机运行态（旁证）</h2><ul>"
                 "<li>账户数：%s ｜ 监听端口数：%s ｜ 进程数：%s</li></ul>"
                 % (_esc(state.get("user_count")), _esc(state.get("listening_count")),
                    _esc(state.get("process_count"))))

    warnings = _str_list(doc.get("warnings"))
    parts.append("<h2>附：数据质量与告警</h2><ul>")
    if isinstance(input_status, dict):
        parts.append("<li>输入文件状态：%s</li>"
                     % _esc(", ".join("%s=%s" % (k, _status_of(v)) for k, v in input_status.items())))
    else:
        parts.append("<li>输入文件状态：-</li>")
    parts.append("<li>无效 finding：%s</li>" % _esc(_as_dict(doc.get("data_quality")).get("invalid_findings")))
    if warnings:
        parts.append("<li>生成告警：<ul>%s</ul></li>"
                     % "".join("<li>%s</li>" % _esc(w) for w in warnings))
    else:
        parts.append("<li>生成告警：无</li>")
    parts.append("</ul></body></html>")
    return "\n".join(parts)


def render(doc):
    """返回 (markdown, html)。"""
    return render_markdown(doc), render_html(doc)


def main():
    parser = argparse.ArgumentParser(description="渲染巡检报告（Markdown + HTML）")
    parser.add_argument("outdir", nargs="?", help="可选：输出目录（默认与输入同目录）")
    parser.add_argument("--input", default=DEFAULT_INPUT, help="告警 JSON（默认 %s）" % DEFAULT_INPUT)
    args = parser.parse_args()

    doc, status = load_alert(args.input)
    if status != "ok":
        print("[!] 无法读取 %s（%s）" % (args.input, status), file=sys.stderr)
        sys.exit(1)

    markdown, html_text = render(doc)
    outdir = args.outdir or os.path.dirname(args.input) or "."

    written = []
    failed = []
    for name, content in (("report.md", markdown), ("report.html", html_text)):
        path = os.path.join(outdir, name)
        try:
            os.makedirs(outdir, exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(content + "\n")
            written.append(path)
        except OSError as exc:
            failed.append((path, exc))

    for path in written:
        print("[+] 已写入 %s" % path, file=sys.stderr)
    for path, exc in failed:
        print("[!] 写入失败 %s：%s" % (path, exc), file=sys.stderr)
    if failed:
        if written:
            print("[!] 部分输出已完成（成功 %d / 共 %d）" % (len(written), len(written) + len(failed)),
                  file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
