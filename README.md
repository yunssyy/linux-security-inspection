# 基于 Linux 的主机安全巡检与应急排查系统

个人实践项目：对 Linux 主机做安全巡检，并围绕具体安全事件打通一条完整链条：

**发现 → 采集 → 分析 → 风险判断 → 处置建议 → 人工处置 → 验证 → 报告**

演示场景：**SSH 暴力破解风险排查**（所有测试仅限自己的虚拟机 / 授权实验环境）。

## 亮点

- **一条命令跑完整巡检**：`bash scripts/run_pipeline.sh`
- 基础采集用成熟工具（**Lynis / Nmap / auth.log**），Python 负责数据整理、异常检测、风险判断与报告
- 全链路**结构化 JSON**：`output/alert.json` 是给"项目二（LangGraph 安全告警研判 Agent）"的**输入契约**（见 `docs/告警接口.md`）
- 输出 **Markdown + HTML** 巡检报告
- 完成**端到端应急演练**（真实 fail2ban 处置 + 效果验证），见 `docs/演练记录.md`
- 只输出**建议**、**不自动处置**（安全/合规考虑）

## 运行环境

- 宿主：Windows 11 + VMware Workstation Pro 17.6.1
- 被巡检主机：Ubuntu 24.04.4 LTS 虚拟机（2 vCPU / 4 GB / NAT）
- 开发语言：Python 3（**标准库为主，无第三方运行依赖**）
- 代码通道：VMware 共享文件夹（Windows `D:\proj1` ⇄ VM `/mnt/hgfs/proj1`）

## 目录结构

```
config/              配置（预留）
src/common/          公共：读文件 / 告警 / 跑命令
src/collect/         阶段 1-2：主机信息、用户 / 进程 / 网络 / 端口
src/audit/           阶段 3：Lynis 封装与解析
src/scan/            阶段 4：Nmap 封装与解析
src/loganalysis/     阶段 5：auth.log 解析
src/detect/          阶段 6：暴力破解检测与风险判断
src/alert/           阶段 7：结构化告警接口（给项目二）
src/report/          阶段 8：Markdown / HTML 报告
scripts/             一键巡检、攻击模拟、跑测试
data/                原始 / 中间数据（预留）
output/              生成结果：alert.json、report.md、report.html
docs/                规划、告警接口契约、演练记录
tests/               各模块单元测试
```

## 快速开始（在 VM 内）

```bash
cd /mnt/hgfs/proj1

# 一键巡检（会调用 lynis / nmap，需 sudo 密码）
TARGET=127.0.0.1 bash scripts/run_pipeline.sh

# 跑全部单元测试
bash scripts/run_tests.sh
```

产物在 `output/`：

| 文件 | 说明 |
|---|---|
| `alert.json` | 结构化告警（综合风险、告警列表、证据、处置建议、context） |
| `report.md` / `report.html` | 给人看的巡检报告 |

## 各阶段与产物

| 阶段 | 模块 | 产物 |
|---|---|---|
| 1 主机基础信息 | `src/collect/host_info.py` | `host_info.json` |
| 2 用户/进程/网络/端口 | `src/collect/host_state.py` | `host_state.json` |
| 3 Lynis 基线审计 | `src/audit/lynis_runner.py` | `lynis_result.json` |
| 4 Nmap 端口扫描 | `src/scan/nmap_runner.py` | `nmap_scan.xml` / `nmap_result.json` |
| 5 SSH 日志分析 | `src/loganalysis/ssh_log.py` | `ssh_log.json` |
| 6 暴力破解检测 | `src/detect/ssh_bruteforce.py` | `bruteforce.json` |
| 7 结构化告警 | `src/alert/build_alert.py` | `alert.json` |
| 8 报告 | `src/report/render_report.py` | `report.md` / `report.html` |

> `output/` 是**生成目录**：中间产物可由 `scripts/run_pipeline.sh` 随时重建。

## 已验证结果（示例）

- Lynis 加固指数 **59**（2 warning / 49 suggestion）
- 开放端口：**22/tcp ssh（OpenSSH 9.6p1）**
- SSH 爆破检测：来源 `192.168.31.128` → **medium**；人工处置（fail2ban）后新攻击被**网络层阻断**、失败 0 增长

## 本系统不做什么（刻意的边界）

- **不自动封禁 IP、不自动改防火墙**：只给建议，由人工确认后执行
- 不使用 Docker / K8s / Redis / 数据库 / 不必要的微服务

## 文档

- `docs/项目规划.md` —— 阶段规划与验收结论
- `docs/告警接口.md` —— 给项目二的 JSON 契约
- `docs/演练记录.md` —— SSH 爆破端到端演练（含处置与验证）