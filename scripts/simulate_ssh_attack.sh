#!/usr/bin/env bash
# 模拟 SSH 暴力破解（仅限自有实验环境！不要对任何未授权目标使用）。
# 用法： bash scripts/simulate_ssh_attack.sh [次数] [目标IP] [用户名]
#   默认：8 次、目标 127.0.0.1、用户名 baduser
set -u
COUNT="${1:-8}"
TARGET="${2:-127.0.0.1}"
USERNAME="${3:-baduser}"

if ! command -v sshpass >/dev/null 2>&1; then
    echo "需要 sshpass，请先执行： sudo apt install -y sshpass" >&2
    exit 1
fi

echo "对 $TARGET 以用户 $USERNAME 制造 $COUNT 次失败登录（演示用，仅限自有环境）"
for _ in $(seq 1 "$COUNT"); do
    sshpass -p 'wrongpw' ssh \
        -o StrictHostKeyChecking=no \
        -o PubkeyAuthentication=no \
        -o PreferredAuthentications=password \
        -o NumberOfPasswordPrompts=1 \
        "$USERNAME@$TARGET" >/dev/null 2>&1
done
echo "完成。"
