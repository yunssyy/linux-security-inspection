#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""阶段 7：把各阶段结论归一化成规范的 JSON 告警文档（供项目二读取）。

输入（默认在 output/ 下，缺哪个都降级不崩）：
    host_info.json  host_state.json  lynis_result.json
    nmap_result.json  ssh_log.json   bruteforce.json

输出：<outdir>/alert.json，结构见 docs/告警接口.md。

设计原则：
- 字段固定、语义清晰，可被程序直接消费（项目二的输入契约）；
- recommended_actions 只给"建议"，**不自动处置**；
- context 携带旁证（Lynis 加固指数、开放端口等）供综合研判，**不参与** overall_risk。

关于 overall_risk 的覆盖范围：
    目前只由"检测类告警"计算（当前仅 ssh_bruteforce）。Lynis/Nmap/主机状态属 context，
    尚未转成正式告警，因此 info **不代表**主机整体安全，只代表"当前检测类告警里没有命中"。
    该范围记录在输出的 overall_risk_scope 字段；后续新增告警类型时统一并入 alerts 计算。

用法：
    python3 build_alert.py                 # 读 output/*.json，写 output/alert.json
    python3 build_alert.py --dir output output
"""
import argparse
import hashlib
import ipaddress
import json
import os
import sys
import uuid
from datetime import datetime

# 让本文件既能被直接运行，也能被测试按路径加载。
_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from src.common.util import add_warning  # noqa: E402

SCHEMA_VERSION = "1.1"
DEFAULT_DIR = "output"

INPUT_FILES = {
    "host_info": "host_info.json",
    "host_state": "host_state.json",
    "lynis": "lynis_result.json",
    "nmap": "nmap_result.json",
    "ssh_log": "ssh_log.json",
    "bruteforce": "bruteforce.json",
}

# 告警 severity 的合法取值（未知值不归入 info，而是标为 unknown）
VALID_SEVERITIES = ("critical", "high", "medium", "low", "info")
SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
OVERALL_SCOPE = ("仅基于检测类告警（当前：ssh_bruteforce）；"
                 "context（Lynis/Nmap/主机状态）仅供研判，不计入 overall_risk")


def load_json(path):
    """读取 JSON 文件，返回 (data, status)。

    status ∈ ok / missing / empty / unreadable / invalid_json / invalid_structure。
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


def _norm_severity(value):
    """返回 (severity, 是否合法)。非法值映射为 'unknown'。"""
    if value in VALID_SEVERITIES:
        return value, True
    return "unknown", False


def _fingerprint(alert_type, source_ip):
    """稳定指纹：同一 (type, source_ip) 跨次巡检一致，便于识别同一告警。"""
    raw = "%s|%s" % (alert_type, source_ip)
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:12]


def recommended_actions(alert_type, severity):
    """按告警类型与等级给出处置建议（仅为建议，人工确认后执行）。"""
    if alert_type == "ssh_bruteforce":
        actions = []
        if severity == "critical":
            actions.append("立即核查相关账户是否被非法登录，必要时锁定账户并强制改密")
        actions += [
            "人工核对来源 IP 是否可信，确认是否存在未授权的成功登录",
            "在受控/授权范围内考虑部署 fail2ban，自动封禁多次认证失败的来源",
            "加固 sshd：降低 MaxAuthTries、禁用密码登录改用密钥、禁止 root 直接登录",
            "如需封禁来源 IP，请人工确认后再操作（防火墙变更须在授权范围内）",
        ]
        return actions
    return ["请人工评估该事件并采取相应处置"]


def build_alerts(bruteforce, warnings):
    """从暴力破解结果产出告警列表。

    返回 (alerts, invalid_findings)。单条非法 finding 跳过并计数，不崩溃。
    """
    alerts = []
    invalid_findings = 0
    if not bruteforce or not isinstance(bruteforce, dict):
        return alerts, invalid_findings

    findings = bruteforce.get("findings")
    if not isinstance(findings, list):
        add_warning(warnings, "build_alert", "bruteforce.findings 不是列表，已跳过")
        return alerts, invalid_findings

    for index, finding in enumerate(findings):
        if not isinstance(finding, dict):
            invalid_findings += 1
            add_warning(warnings, "build_alert", "第 %d 条 finding 不是对象，已跳过" % index)
            continue
        source_ip = finding.get("source_ip")
        if not isinstance(source_ip, str) or not source_ip:
            invalid_findings += 1
            add_warning(warnings, "build_alert", "第 %d 条 finding 缺少有效 source_ip，已跳过" % index)
            continue

        severity, ok = _norm_severity(finding.get("risk"))
        if not ok:
            add_warning(warnings, "build_alert",
                        "来源 %s 的风险等级未知：%r（记作 unknown）" % (source_ip, finding.get("risk")))
        evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
        reasons = finding.get("reasons") if isinstance(finding.get("reasons"), list) else []

        alerts.append({
            "id": "ssh_bruteforce:%s" % source_ip,
            "fingerprint": _fingerprint("ssh_bruteforce", source_ip),
            "type": "ssh_bruteforce",
            "category": "authentication",
            "severity": severity,
            "title": "SSH 暴力破解嫌疑（来源 %s）" % source_ip,
            "detected_at": bruteforce.get("collected_at"),
            "source_ip": source_ip,
            "reasons": reasons,
            "evidence": evidence,
            "indicators": {
                "failed_in_window": evidence.get("max_failures_in_window"),
                "invalid_user": evidence.get("invalid_user_count"),
                "success_after_failure": bool(evidence.get("successful_logins_after_failure")),
            },
            "recommended_actions": recommended_actions("ssh_bruteforce", severity),
        })
    return alerts, invalid_findings


def _is_loopback(cidr):
    try:
        return ipaddress.ip_address(str(cidr).split("/")[0]).is_loopback
    except ValueError:
        return False


def _host_block(host_info):
    host = (host_info or {}).get("host") or {}
    osrel = (host_info or {}).get("os") or {}
    ipv4 = []
    for iface in (host_info or {}).get("network") or []:
        for addr in iface.get("ipv4") or []:
            if not _is_loopback(addr):      # 过滤回环地址（127.0.0.0/8、::1）
                ipv4.append(addr)
    return {
        "hostname": host.get("hostname"),
        "os": osrel.get("pretty_name"),
        "kernel": (host_info or {}).get("kernel"),
        "ipv4": ipv4,
    }


def _context(inputs):
    lynis = inputs.get("lynis") or {}
    nmap = inputs.get("nmap") or {}
    host_state = inputs.get("host_state") or {}
    counts = lynis.get("finding_counts") or {}

    open_ports = []
    for host in nmap.get("hosts") or []:
        for port in host.get("open_ports") or []:
            open_ports.append({
                "port": port.get("port"),
                "protocol": port.get("protocol"),
                "service": port.get("service"),
                "product": port.get("product"),
                "version": port.get("version"),
            })
    summary = host_state.get("summary") or {}
    return {
        "baseline": {
            "lynis_hardening_index": lynis.get("hardening_index"),
            "lynis_warnings": counts.get("warnings"),
            "lynis_suggestions": counts.get("suggestions"),
        },
        "exposure": {"open_ports": open_ports},
        "host_state": {
            "user_count": summary.get("user_count"),
            "listening_count": summary.get("listening_count"),
            "process_count": summary.get("process_count"),
        },
    }


def assemble(inputs, warnings, input_status=None):
    """把已加载的各阶段结果组装成告警文档（纯函数，便于测试）。"""
    input_status = input_status or {}
    bruteforce = inputs.get("bruteforce")
    alerts, invalid_findings = build_alerts(bruteforce, warnings)

    counts = {"total": len(alerts), "critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}
    for alert in alerts:
        severity = alert["severity"]
        counts[severity if severity in counts else "unknown"] += 1

    overall = "info"
    for alert in alerts:
        severity = alert["severity"]
        if severity in SEV_ORDER and SEV_ORDER[severity] > SEV_ORDER[overall]:
            overall = severity

    has_issue = (invalid_findings > 0
                 or counts["unknown"] > 0
                 or any(v.get("status") != "ok" for v in input_status.values()))
    assessment_status = "partial" if has_issue else "complete"

    now = datetime.now().astimezone()
    host = _host_block(inputs.get("host_info"))
    return {
        "schema_version": SCHEMA_VERSION,
        "alert_id": str(uuid.uuid4()),
        "generated_at": now.isoformat(timespec="seconds"),
        "source": {"system": "linux-security-inspection", "host": host.get("hostname")},
        "host": host,
        "assessment_status": assessment_status,
        "input_status": input_status,
        "data_quality": {"invalid_findings": invalid_findings},
        "overall_risk": overall,
        "overall_risk_scope": OVERALL_SCOPE,
        "counts": counts,
        "alerts": alerts,
        "context": _context(inputs),
        "warnings": warnings,
    }


def collect(base_dir=DEFAULT_DIR):
    """从 base_dir 读取各阶段 JSON 并组装告警文档。"""
    warnings = []
    inputs = {}
    input_status = {}
    for name, filename in INPUT_FILES.items():
        data, status = load_json(os.path.join(base_dir, filename))
        input_status[name] = {"file": filename, "status": status}
        if status != "ok":
            add_warning(warnings, "build_alert", "输入 %s 状态：%s" % (filename, status))
        inputs[name] = data
    return assemble(inputs, warnings, input_status)


def main():
    parser = argparse.ArgumentParser(description="生成规范 JSON 告警文档")
    parser.add_argument("outdir", nargs="?", help="可选：输出目录（写入 <outdir>/alert.json）")
    parser.add_argument("--dir", default=DEFAULT_DIR, help="输入目录（默认 %s）" % DEFAULT_DIR)
    args = parser.parse_args()

    data = collect(base_dir=args.dir)
    text = json.dumps(data, ensure_ascii=False, indent=2)

    outdir = args.outdir or args.dir
    try:
        os.makedirs(outdir, exist_ok=True)
        path = os.path.join(outdir, "alert.json")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        print("[+] 已写入 %s" % path, file=sys.stderr)
    except OSError as exc:
        print("[!] 写入失败：%s" % exc, file=sys.stderr)
        sys.exit(1)   # 明确以失败退出，避免上层误以为成功

    print(text)


if __name__ == "__main__":
    main()
