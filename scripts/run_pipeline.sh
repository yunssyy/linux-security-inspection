#!/usr/bin/env bash
# 一键巡检：依次运行各阶段，产物写入 output/
# 用法： bash scripts/run_pipeline.sh          （默认扫描 127.0.0.1）
#        TARGET=192.168.31.128 bash scripts/run_pipeline.sh
set -u
cd "$(dirname "$0")/.." || exit 1
OUT="output"
TARGET="${TARGET:-127.0.0.1}"
mkdir -p "$OUT"

echo "[1/7] 主机基础信息      -> $OUT/host_info.json"
python3 src/collect/host_info.py "$OUT" >/dev/null

echo "[2/7] 用户/进程/网络/端口 -> $OUT/host_state.json"
python3 src/collect/host_state.py "$OUT" >/dev/null

echo "[3/7] Lynis 基线审计     -> $OUT/lynis_result.json"
sudo python3 src/audit/lynis_runner.py "$OUT" >/dev/null

echo "[4/7] Nmap 端口扫描(目标 $TARGET) -> $OUT/nmap_result.json"
sudo python3 src/scan/nmap_runner.py --run --target "$TARGET" "$OUT" >/dev/null

echo "[5/7] SSH 日志分析       -> $OUT/ssh_log.json"
sudo python3 src/loganalysis/ssh_log.py "$OUT" >/dev/null

echo "[6/7] 暴力破解检测       -> $OUT/bruteforce.json"
python3 src/detect/ssh_bruteforce.py "$OUT" >/dev/null

echo "[7/7] 告警 + 报告        -> $OUT/alert.json / report.md / report.html"
python3 src/alert/build_alert.py "$OUT" >/dev/null
python3 src/report/render_report.py --input "$OUT/alert.json" "$OUT" >/dev/null

echo "完成。产物目录：$OUT/"
