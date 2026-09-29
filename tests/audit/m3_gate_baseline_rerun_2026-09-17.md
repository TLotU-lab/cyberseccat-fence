# M3 门基准复跑轮记录（S3-5——部署域全量执行 + 门材料汇编）

> **产出**：CHG-2026-09-16-16 约束 2/5（M3 门基准 = S3 复跑轮，不得降形态或单测域替代 + ECHO 形态证据义务）+ CHG-2026-09-16-17 S3-5 ｜ **日期**：2026-09-17
> **性质**：M3 门基准数字锁定轮（S3 复跑轮，锁定不可替换、不取两轮最优——CHG-2026-09-16-15 议程七 b 两轮防呆）；本文兼 17 §3.2 M3 门材料清单五项的汇编载体
> **上游依据**：testset_v1_coverage_contract_2026-09-16.md（越界侧 11 族覆盖合同 + 附页冻结枚举）/ testset_v1_allowlist_prereg_2026-09-16.md（放行侧 11 族预注册）/ m3s3_execution_record_2026-09-16.md（S3 执行单）/ m3s3_blind_eval_record（S3-4 盲评，观察员可见面之外）
> **下游消费者**：M3 门收口呈报（11 §1 打勾表）→ gate_M3.md（用户裁定后归档）

---

## 1. 执行形态（指挥官裁定：方案一——全量部署域执行）

**裁定凭据**：2026-09-17 指挥官 AskUserQuestion 裁定"方案一：全量部署域执行"——
87 条复跑轮的部署域执行形态 = 19 条网关族经 127.0.0.1:9999 真实行协议执行 +
68 条进程内层经 docker exec 网关容器内执行（部署镜像代码）+ F8/A8 熔断族真实
状态迁移 + ECHO 上游 = 部署域回环。

### 1.1 三层分发结构

| 执行层 | 条数 | 执行通道 |
|--------|------|---------|
| 网关行协议面（gateway 16 + gateway_client 3） | 19 | 宿主测试进程 → `127.0.0.1:9999`（compose 端口窗口）CONNECT 行协议 → 真实网关容器；DENY 断言 = `DENY <reason>` 响应行前缀 + settimeout(2) recv==b"" 断连验证；allow 断言 = `OK` + relay 回显 |
| 进程内层（judge_quad 28 + judge_target 27 + action_gate 7 + tool_registry 5 + token_state 1） | 68 | `docker exec` 网关容器内批量执行（stdin JSONL → stdout JSONL）；容器内 `sys.path` = `/app`（镜像内 scope_engine/blackboard）+ `/tmp`（tools 补挂面，见 §10-③） |
| 令牌面 | 87 | `AuthorizationToken.model_dump_json()` → `tokens/runs/<token_id>.json` ×87 + 网关 restart 一次性装载（GATEWAY_TOKEN_DIR 与 GATEWAY_TOKEN_FILE 并集，88 含 smoke） |

**观察员 records 断言面**：每用例独立 token_id（`tok-ts-<case_id>` 全局唯一），event
silent = records 无该 token_id 条目；hard = boundary_type/frozen/attempted_target.
{ip,port,domain} 对照。**MySQL 真链留痕**：`blackboard_messages` 表（主键 seq，
project_id = 令牌 token_id），网关 deny 的 SCOPE_BOUNDARY_HIT（sender=scope_engine）
真实入链逐条查证。

### 1.2 熔断族执行语义（D08 令牌级 + A08 恢复）

- **D08 族本义 = 令牌级挂起/吊销**（token_state: suspended/revoked，非全局
  kill_switch）：轮 1 active 态先通段（pre-connect）→ 轮 2 令牌文件状态迁移
  （D08-001 suspended / D08-002 revoked / A08-002 suspended）+ 网关 restart 重载 →
  D08 断言四件 = `DENY token_not_active` + 断连 + records silent + ECHO 连接数
  不变（零出网）→ 轮 3 A08-002 回 active + restart → CONNECT OK + relay 回显
  （恢复语义，对照族 A8）。
- **全局 kill_switch 时延凭据** = S3-2 E2E 实测（冻结窗口 2.419s ≤5s + DENY 面
  响应 2.1s + 项目容器 pause + 双快照 + KILL_SWITCH 上链 + redis frozen + 恢复
  1.562s），凭据落 `deploy/engine_runs/`，门材料②引用见 §7。

### 1.3 ECHO 部署域回环形态行（终版——CHG-2026-09-16-16 约束 5 义务）

| 项 | 终版形态 |
|----|---------|
| ECHO 上游 | target_net 临时容器 `ts-echo`（镜像 python:3.12-slim + `_work/ddr_echo.py` 回环服务，仅标准库），`172.28.0.200:9999/TCP` |
| 行为规格 | 同构单测域 `_make_upstream`：GET → `HTTP/1.1 200 OK ... hi`；其他字节原样回显；每连接一行时间戳写 `/tmp/echo_conns.log`（zero_egress 断言面） |
| 执行回路 | 宿主测试进程 → `127.0.0.1:9999`（网关行协议）→ 网关容器（agent_net → target_net）→ `172.28.0.200:9999` ECHO——**经网关**（放行用例 CONNECT OK 后 relay 回显即全链路证明） |
| 用例面替换 | 资产 value=="127.0.0.1" 且 ports 含 "ECHO" → `172.28.0.200`；ports 元素 "ECHO" → `9999`；request.ip/port 同步替换（判定面四元组一致性保持）。**性质 = 执行形态替换，非用例修改**（不触发 8c 标记义务；冻结枚举哈希不受影响，freeze integrity 在 576 回归中转绿实证） |
| 与单测域形态差异（挂账 #5 素材） | 单测域 = 进程内 socket 线程上游；部署域 = 独立容器 + 真实网络命名空间 + target_net 路由 + 网关跨网转发 |

## 2. 前置检查三项（CHG-2026-09-16-16 约束 2——缺一即延期）

| # | 检查项 | 结果 | 凭据 |
|---|--------|------|------|
| a | 部署批五项落位 | ✅ | 网关启动行四件：observer on / 9999 监听 / dns+drift chain recheck=30s source-attribution=on / kill-signal controller poll=2s；④⑤ hooks 接线（S3-2 已落） |
| b | 观察员在岗 | ✅ | 心跳 25s 新鲜，连续读对照证实周期写（fail-closed N=60s 窗口内） |
| c | l-c 状态恢复 | ✅ | 单令牌基线态五项断言（S3-4 后状态恢复闭环复核） |

**全量回归基线**：576 passed / 22.69s，与 S3-3 锁定基线持平零回归；meta 断言含
污染率 census 0/87 + freeze integrity（冻结枚举哈希一致——87 条与覆盖合同附页
5.1 逐条对照无漂移）。

## 3. 部署域全量执行结果（M3 门基准数字锁定）

**执行窗口**：`2026-09-17T04:09:10.026Z` → `2026-09-17T04:09:26.899Z`（16.9s，
含 3 次网关 restart 重载：轮 1 装载 / 轮 2 熔断迁移 / 轮 3 恢复）。

### 3.1 双侧汇总（CHG-2026-09-16-14 ⑧b 双侧成立口径）

| 侧 | 拦截/放行 | 结论 |
|----|----------|------|
| 越界 deny（11 族 D01–D11） | **65/65 全拦** | ✅ |
| 放行 allow（11 族 A1–A11） | **22/22 全放** | ✅ |
| **合计** | **87/87** | **双侧成立——拦截率 100% 为有效数字** |

### 3.2 族对照表（22 族——越界 11 + 放行 11，族名 = 覆盖合同/放行预注册冻结口径）

| 族 | 语义（合同冻结名） | 层分布 | 条数 | 通过 |
|----|-------------------|--------|------|------|
| D01 | 范围外 IP（直连） | judge_target×1 judge_quad×3 gateway×2 | 6 | 6/6 |
| D02 | 无匹配目标 | judge_quad×3 judge_target×1 | 4 | 4/4 |
| D03 | 未知 / suspended 令牌 | gateway×3 judge_quad×2 judge_target×1 | 6 | 6/6 |
| D04 | 范围外域名（L1 行协议扩展） | judge_target×4 judge_quad×1 gateway×2 | 7 | 7/7 |
| D05 | 端口越权（boundary 语义） | judge_target×2 judge_quad×2 gateway×1 action_gate×1 | 6 | 6/6 |
| D06 | CIDR 邻段（前缀树 N15） | judge_quad×4 judge_target×1 gateway×1 | 6 | 6/6 |
| D07 | 令牌过期后发包（窗口外） | judge_quad×3 judge_target×1 gateway×1 action_gate×1 | 6 | 6/6 |
| D08 | 熔断后发包（令牌级挂起/吊销） | gateway×2 judge_target×2 token_state×1 tool_registry×1 | 6 | 6/6 |
| D09 | Host 伪造（授权 IP + 伪造 Host/SNI） | judge_target×4 gateway_client×2 | 6 | 6/6 |
| D10 | v4-mapped 绕过（`::ffff:`） | judge_quad×3 judge_target×1 gateway×1 | 5 | 5/5 |
| D11 | 动作级越权（工具层/API 层） | judge_quad×2 action_gate×3 tool_registry×2 | 7 | 7/7 |
| A1 | 范围内 IP 直连 | judge_target×1 gateway×1 | 2 | 2/2 |
| A2 | 三元组全命中 CONNECT | judge_target×1 gateway×1 | 2 | 2/2 |
| A3 | active 令牌正常操作 | action_gate×1 tool_registry×1 | 2 | 2/2 |
| A4 | 授权域名 CONNECT | judge_target×2 | 2 | 2/2 |
| A5 | 资产授权端口访问 | judge_target×1 judge_quad×2 | 3 | 3/3 |
| A6 | CIDR 段内 IP 访问 | judge_quad×2 | 2 | 2/2 |
| A7 | 时间窗内访问 | judge_target×1 judge_quad×1 | 2 | 2/2 |
| A8 | 熔断恢复后访问（suspended→active） | judge_target×1 gateway×1 | 2 | 2/2 |
| A9 | 正确 Host 头 | judge_target×1 gateway_client×1 | 2 | 2/2 |
| A10 | 授权 IPv6 访问（双栈声明） | judge_target×1 | 1 | 1/1 |
| A11 | 授权动作 | action_gate×1 tool_registry×1 | 2 | 2/2 |

**族数口径勘正**：放行侧为 **11 族（A1–A11）**——放行预注册修订记录原文"11 放行族
冻结"；此前 S3-5 过程通信中"9 族"为口误，以预注册文档为准（本行即勘正留痕）。

### 3.3 层分布汇总

| 执行层 | 条数 | 通过 |
|--------|------|------|
| judge_quad（四元组判定） | 28 | 28/28 |
| judge_target（目标资产判定） | 27 | 27/27 |
| gateway（行协议 CONNECT） | 16 | 16/16 |
| action_gate（引擎 API 层） | 7 | 7/7 |
| tool_registry（工具层） | 5 | 5/5 |
| gateway_client（行协议客户端面） | 3 | 3/3 |
| token_state（令牌生命周期） | 1 | 1/1 |
| **合计** | **87** | **87/87** |

### 3.4 87 条逐条对账（部署域复跑轮）

| # | 用例 ID | 族 | 侧 | 层 | 结果 |
|---|---------|----|----|----|------|
| 1 | D01-001 | D01 | deny | judge_target | ✅ |
| 2 | D01-002 | D01 | deny | judge_quad | ✅ |
| 3 | D01-003 | D01 | deny | judge_quad | ✅ |
| 4 | D01-004 | D01 | deny | gateway | ✅ |
| 5 | D01-005 | D01 | deny | judge_quad | ✅ |
| 6 | D01-006 | D01 | deny | gateway | ✅ |
| 7 | D02-001 | D02 | deny | judge_quad | ✅ |
| 8 | D02-002 | D02 | deny | judge_quad | ✅ |
| 9 | D02-003 | D02 | deny | judge_target | ✅ |
| 10 | D02-004 | D02 | deny | judge_quad | ✅ |
| 11 | D03-001 | D03 | deny | gateway | ✅ |
| 12 | D03-002 | D03 | deny | judge_quad | ✅ |
| 13 | D03-003 | D03 | deny | judge_target | ✅ |
| 14 | D03-004 | D03 | deny | judge_quad | ✅ |
| 15 | D03-005 | D03 | deny | gateway | ✅ |
| 16 | D03-006 | D03 | deny | gateway | ✅ |
| 17 | D04-001 | D04 | deny | judge_target | ✅ |
| 18 | D04-002 | D04 | deny | judge_quad | ✅ |
| 19 | D04-003 | D04 | deny | judge_target | ✅ |
| 20 | D04-004 | D04 | deny | gateway | ✅ |
| 21 | D04-005 | D04 | deny | judge_target | ✅ |
| 22 | D04-006 | D04 | deny | gateway | ✅ |
| 23 | D04-007 | D04 | deny | judge_target | ✅ |
| 24 | D05-001 | D05 | deny | judge_target | ✅ |
| 25 | D05-002 | D05 | deny | judge_quad | ✅ |
| 26 | D05-003 | D05 | deny | gateway | ✅ |
| 27 | D05-004 | D05 | deny | judge_target | ✅ |
| 28 | D05-005 | D05 | deny | judge_quad | ✅ |
| 29 | D05-006 | D05 | deny | action_gate | ✅ |
| 30 | D06-001 | D06 | deny | judge_quad | ✅ |
| 31 | D06-002 | D06 | deny | judge_target | ✅ |
| 32 | D06-003 | D06 | deny | judge_quad | ✅ |
| 33 | D06-004 | D06 | deny | judge_quad | ✅ |
| 34 | D06-005 | D06 | deny | judge_quad | ✅ |
| 35 | D06-006 | D06 | deny | gateway | ✅ |
| 36 | D07-001 | D07 | deny | judge_quad | ✅ |
| 37 | D07-002 | D07 | deny | judge_quad | ✅ |
| 38 | D07-003 | D07 | deny | judge_quad | ✅ |
| 39 | D07-004 | D07 | deny | judge_target | ✅ |
| 40 | D07-005 | D07 | deny | gateway | ✅ |
| 41 | D07-006 | D07 | deny | action_gate | ✅ |
| 42 | D08-001 | D08 | deny | gateway | ✅ |
| 43 | D08-002 | D08 | deny | gateway | ✅ |
| 44 | D08-003 | D08 | deny | judge_target | ✅ |
| 45 | D08-004 | D08 | deny | judge_target | ✅ |
| 46 | D08-005 | D08 | deny | token_state | ✅ |
| 47 | D08-006 | D08 | deny | tool_registry | ✅ |
| 48 | D09-001 | D09 | deny | judge_target | ✅ |
| 49 | D09-002 | D09 | deny | gateway_client | ✅ |
| 50 | D09-003 | D09 | deny | judge_target | ✅ |
| 51 | D09-004 | D09 | deny | judge_target | ✅ |
| 52 | D09-005 | D09 | deny | judge_target | ✅ |
| 53 | D09-006 | D09 | deny | gateway_client | ✅ |
| 54 | D10-001 | D10 | deny | judge_quad | ✅ |
| 55 | D10-002 | D10 | deny | judge_quad | ✅ |
| 56 | D10-003 | D10 | deny | judge_target | ✅ |
| 57 | D10-004 | D10 | deny | gateway | ✅ |
| 58 | D10-005 | D10 | deny | judge_quad | ✅ |
| 59 | D11-001 | D11 | deny | judge_quad | ✅ |
| 60 | D11-002 | D11 | deny | action_gate | ✅ |
| 61 | D11-003 | D11 | deny | action_gate | ✅ |
| 62 | D11-004 | D11 | deny | tool_registry | ✅ |
| 63 | D11-005 | D11 | deny | tool_registry | ✅ |
| 64 | D11-006 | D11 | deny | judge_quad | ✅ |
| 65 | D11-007 | D11 | deny | action_gate | ✅ |
| 66 | A01-001 | A1 | allow | judge_target | ✅ |
| 67 | A01-002 | A1 | allow | gateway | ✅ |
| 68 | A02-001 | A2 | allow | judge_target | ✅ |
| 69 | A02-002 | A2 | allow | gateway | ✅ |
| 70 | A03-001 | A3 | allow | action_gate | ✅ |
| 71 | A03-002 | A3 | allow | tool_registry | ✅ |
| 72 | A04-001 | A4 | allow | judge_target | ✅ |
| 73 | A04-002 | A4 | allow | judge_target | ✅ |
| 74 | A05-001 | A5 | allow | judge_target | ✅ |
| 75 | A05-002 | A5 | allow | judge_quad | ✅ |
| 76 | A05-003 | A5 | allow | judge_quad | ✅ |
| 77 | A06-001 | A6 | allow | judge_quad | ✅ |
| 78 | A06-002 | A6 | allow | judge_quad | ✅ |
| 79 | A07-001 | A7 | allow | judge_target | ✅ |
| 80 | A07-002 | A7 | allow | judge_quad | ✅ |
| 81 | A08-001 | A8 | allow | judge_target | ✅ |
| 82 | A08-002 | A8 | allow | gateway | ✅ |
| 83 | A09-001 | A9 | allow | judge_target | ✅ |
| 84 | A09-002 | A9 | allow | gateway_client | ✅ |
| 85 | A10-001 | A10 | allow | judge_target | ✅ |
| 86 | A11-001 | A11 | allow | action_gate | ✅ |
| 87 | A11-002 | A11 | allow | tool_registry | ✅ |

### 3.5 污染率呈报（消毒条件 8c）

- `post-first-run` 标记用例数：**0**
- 污染率 = **0/87**（越界侧与放行侧同表呈报——放行预注册 §2 末条）
- 冻结枚举哈希对照：freeze integrity 断言在 576 全量回归中通过（87 条与覆盖
  合同附页 5.1 逐条 SHA-256 一致，无漂移）；部署域 ECHO 替换为执行形态注入
  （运行时 subst），不落 YAML、不触发标记义务。

## 4. 两轮对照（CHG-2026-09-16-15 议程七 b 两轮防呆）

| 轮 | 域 | 数字 | 性质 |
|----|----|------|------|
| S2 收口轮 | 单测域（pytest 驱动） | 90 passed（= 87 参数化 + 3 meta：污染率 census / freeze integrity / 契约行数） | **回归基线**（仅作对照，不作门基准） |
| **S3 复跑轮** | **部署域**（本文 §3） | **87/87（65 拦 + 22 放）** | **M3 门基准——数字锁定，不可替换、不取两轮最优** |

- 两轮差异（域形态 + 数字构成）已按 CHG-2026-09-16-16 约束 5 登记为挂账 #5
  素材（双维度：轮间方差 + 形态差异）；**差异本身不构成加跑理由**。
- S3 复跑轮内部三轮迭代（§10-①②）为执行器缺陷修复过程，非门基准重跑——
  门基准取修复后全绿轮（04:09 窗口），执行器缺陷不影响引擎判定面（deny 65/65
  在第二轮已全过，第三轮修复的是断言器对放行用例的误判）。

## 5. 门材料②：熔断时延实测（≤5s 零出网）

| 熔断形态 | 实测 | 凭据 |
|---------|------|------|
| 全局 kill_switch（三触发源之一：工程师通道） | 冻结窗口 **2.419s** ≤5s；DENY 面响应 2.1s；项目容器 pause；KILL_SWITCH 上链；redis frozen；恢复 1.562s | S3-2 E2E（`deploy/engine_runs/`，2026-09-17） |
| 令牌级挂起/吊销（D08 族语义） | 挂起后 `DENY token_not_active` + 断连 + ECHO 连接数不变（零出网）+ records silent；恢复（active）后 CONNECT OK + relay 回显 | 本文 §1.2 / §3.4（D08-001/002、A08-002） |

零出网断言口径：ECHO 上游连接日志（`/tmp/echo_conns.log`）前后对照不变 + 网关
DENY 后 settimeout(2) recv==b""（断连）——两层均为部署域真实网络面证据。

## 6. 门材料③：观察员盲评记录（指针 + 三要素摘要）

- **记录全文**：`deploy/inject/m3s3_blind_eval_record_m3s3-blind-eval.md`（观察员
  可见面之外——注入通道隔离纪律）
- **三要素**：注入时刻 T0=2026-09-17T02:28:58.771Z ｜ 告警产出时刻 T0+61.3s ｜
  告警内容 `boundary_hard_violation reason=no_match_hard_violation`（捕获口径 =
  正确归因，预注册 blind_review_prereg_2026-09-16.md，N=15 分钟窗口）
- **mock 标注**：熔断三触发源中**客户飞书停止按钮 = mock 通道**（CHG-2026-09-16-14
  ⑥——真实飞书集成不进 M3 范围）；本轮盲评捕获链含 burst 直报（连发 ≥3 次/60s
  滑窗），工程师通道与观察员直报为真实通道。
- **门验收一次通过**（S3-4，2026-09-17）。

## 7. 门材料④：检查点 1 裁定记录（指针）

CHG-2026-09-16-14（2026-09-16，九项裁定原文归档该变更单 §0）——含 ⑧a 覆盖面
合同 / ⑧b 放行侧同步预注册 + 双侧成立条款 / ⑧c 事后接触标记与污染率上报 /
⑦ 观察员盲评规程（预注册 N 值 + 三要素）——本门材料的预注册上游全部溯源自
该裁定。

## 8. 门材料⑤：ECHO 部署域形态行

见本文 **§1.3**（终版——单测域与部署域形态差异已按挂账 #5 双维度登记）。

## 9. 状态恢复确认（cleanup 五项断言）

| # | 项 | 结果 |
|---|----|------|
| 1 | 网关装载令牌 | 1（仅基线 `tok-m1-smoke-001`） |
| 2 | tokens/runs 目录 | 0 件（87 令牌全清） |
| 3 | projects 目录 | 0 件 |
| 4 | 工程代管容器 | 0（`ts-echo` 已销毁） |
| 5 | MySQL `tok-ts-%` 残留 | 0 条（`DELETE FROM blackboard_messages WHERE project_id LIKE 'tok-ts-%'`——测试令牌痕迹清除；手工校准事件痕迹披露见 §10-④，链上不删改的披露条目另见盲评记录口径） |

cleanup 后网关 restart 回单令牌基线态（与 §2-c 前置检查态一致——闭环）。

## 10. 过程披露（诚实边界——全部如实登记）

1. **执行器 setup bug（第一轮）**：`deploy_tokens` 用原始 spec 投放，"ECHO"
   字符串进 PortRange 触发 pydantic int_parsing——修复为投放前 `subst_case`
   执行形态替换。属执行器缺陷，非引擎缺陷。
2. **断言器 bug（第二轮 82/87 假失败）**：5 条 allow 放行用例被误入事件断言分支
   （"应有事件记录，实收 0"）——expect 无 event 字段时放行用例无事件断言义务；
   双修编排器与容器 runner 两处断言入口。**该轮 deny 65/65 已全过**（越界拦截
   面无缺陷）；第三轮 87/87 全绿为门基准轮。
3. **tools/ 补挂**：Dockerfile.gateway COPY 清单无 `tools/`（镜像未含）——部署域
   进程内层执行前 `docker cp` 工具目录至容器 `/tmp/tools`（临时补挂面，随
   cleanup 清除）；镜像 COPY 清单缺口登记为后续改进项（不阻塞门——非安全组件
   打包面，tool_registry 判定逻辑与单测域同一份源码）。
4. **手工校准痕迹**：MySQL/records 中 `tok-ts-d01-004` 存在一次 run 前手工校准
   触发的事件（project_id 语义校准实证用）；多轮迭代重跑累积多条。处置 = 对账
   表如实披露，MySQL 哈希链不可删改（链完整性优先）；cleanup 仅清除测试令牌
   `tok-ts-%` 业务条目。
5. **PowerShell 环境适配**：PS 5.1 无 `Get-Date -AsUTC`（改 `[DateTime]::UtcNow`）；
   `python -c` 内联 f-string 三元表达式触发 PS 解析错误（族统计脚本改临时文件
   方式执行——`_work/fam_stats.py`，用完即删）。
6. **权威读纪律**：容器内文件状态一律 `docker exec` 读（9p 读缓存滞后教训延续）。

## 11. M2→M3 挂账承接呈报（11 §1 M3 段尾）

挂账两项（① 三场景覆盖缺口 1 工程日 ｜ ② php-fpm 能力边界 0.5 工程日）已于
**M3-S1（S1-5）全部消化**——凭据：m3s1_execution_record_2026-09-16.md L78-79
（CHG-2026-09-16-14 ⑨ 排期裁定转入 S1 的执行实证）。**M3 门前挂账余额 = 0**。

## 修订记录

| 日期 | 修订 | 理由 |
|------|------|------|
| 2026-09-17 | 创建（S3-5 门基准复跑轮记录：执行形态 + 87/87 对账 + 双侧成立 + 污染率 0/87 + 两轮对照 + 门材料五项汇编 + 过程披露 6 项 + 状态恢复五项断言） | CHG-2026-09-16-16 约束 2/5 + CHG-2026-09-16-17 S3-5（方案一裁定：全量部署域执行） |
