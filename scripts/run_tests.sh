#!/usr/bin/env bash
# 跑全部单元测试。用法： bash scripts/run_tests.sh
# 失败会以非 0 退出码结束（供自动化使用）。
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

# 选一个真正可用的解释器（本机 python3 可能是商店空壳）
PY=""
for cand in python3 python; do
    if "$cand" --version >/dev/null 2>&1; then PY="$cand"; break; fi
done
if [ -z "$PY" ]; then
    echo "未找到可用的 python（python3 / python）" >&2
    exit 1
fi
echo "使用解释器：$PY"

fail=0
for t in tests/test_*.py; do
    echo "== $t =="
    # pipefail 保证这里的管道状态反映 python 的退出码
    if ! "$PY" "$t" 2>&1 | tail -4; then
        echo "!! FAILED: $t" >&2
        fail=1
    fi
done

if [ "$fail" -eq 0 ]; then
    echo "ALL TESTS PASSED"
else
    echo "SOME TESTS FAILED" >&2
fi
exit "$fail"
