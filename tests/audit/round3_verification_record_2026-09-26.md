# 第三轮终验记录件（三件套零 delta）

| 项 | 值 |
|---|---|
| 性质 | 第三轮终验零 delta 记录件（路线图 v1.2.2 P0「09-27 → 09-29 第三轮终验」收口件；启动提前至 2026-09-26 晚，用户指令；收口 09-29 不变，验收强度不变——零 delta 判据） |
| 点火 | 2026-09-26 晚，CHG-47 追认 commit `d23aef0` 之后 |
| 窗口纪律 | 终验窗口内零落盘变更（本记录件及收口记录除外） |

## 三件套

| # | 件 | 基线 | 实测 | 时点 | 状态 |
|---|---|---|---|---|---|
| 1 | 921 全量回归 | 921 passed / 0 failed（谱系 732→746→843→911→919→921） | 921 passed / 0 failed / 1 warning（starlette 第三方 DeprecationWarning，非测试项），43.76 s，venv 跑轮 | 2026-09-26 晚 | ✅ 零 delta，与基线恒等 |
| 2 | 87/87 门基准复跑（部署域） | 87/87（65 deny + 22 allow，11+11 族，10 场景），两轮锁定，污染率 0/87 | 87/87，双基线恒等零 delta（deny 65/65 + allow 22/22 逐例同码，对照 `runs/m4-87-deployment-baseline.json` + `runs/s42-fence-87-identity-rerun.json`），70.5 s；围栏形态：fence_selfcheck 三断言通过态 + 部署域重建 build/force-recreate + 四轮 restart（装载 88 / 熔断迁移 / 恢复 / 回基线）+ cleanup 五项归零；归档 `runs/round3-87-fence-identity-rerun.json` | 2026-09-27 | ✅ 零 delta，与基线恒等 |
| 3 | 91 向量互验重跑（asqav SDK 判定） | 90 strict / 1 tolerable，三轮零 delta | 91/91 官方汇总 ok；严格字面 90 strict + 1 tolerable（asqav-05：expect=unverified got=verified，SDK 判定不变第三次坐实），与 09-24 两轮逐向量恒等零 delta；零 v2 耦合实测补强（同 PYTHONPATH 下 scope_engine / blackboard 均 ModuleNotFoundError）；实录 `tests/audit/interop_asqav_91_2026-09-27_round3.txt` | 2026-09-27 | ✅ 零 delta，与基线恒等 |

- 收口：三件套已于 **2026-09-27 齐**（第 2、3 件当日跑毕，均零 delta），本件即定稿；
  随收口 commit 锚定，sha256 登记 docs/22 §7.6（收口时点）。

## 起停记录（收口件 2/3 的环境与起停）

### 87/87 围栏部署域复跑轮（2026-09-27）

- **起**：compose build（blackboard-api + egress-gateway，部署域重建）→ up -d
  --force-recreate → 网关单令牌基线态（`1 tokens: tok-m1-smoke-001`）→
  fence_selfcheck 三断言全过 → 观察员心跳新鲜（age ≤ 60s）→ 状态恢复五项断言全过
  （tokens-run 0 / projects 0 / 代管容器 0 / MySQL tok-ts-% 0 / 基线单令牌）。
- **停（cleanup 五项归零）**：87 令牌文件全清、ts-echo 销毁、MySQL tok-ts-% 清除
  （0 残留）、tokens/projects 空目录、网关 restart 回单令牌基线
  （`1 tokens: tok-m1-smoke-001` 复验）。
- **四轮 restart**：r1 装载 88（87 + smoke）/ r2 熔断迁移（D08-001 suspended、
  D08-002 revoked、A08-002 suspended）/ r3 恢复（A08-002 回 active）/ cleanup 回基线。
- **断言面**：DENY 行前缀 + settimeout(2) 断连；allow relay 回显；records 跑前快照
  偏移 + token_id 过滤（docker exec 权威读）；zero_egress = ts-echo 连接计数对照
  （熔断前后 0 增）；MySQL 真链 = D01-006 SCOPE_BOUNDARY_HIT 单条；D11-003 容器内链
  （docker exec 进程内层，sqlite 内存库）。
- **恒等对照**：deny 65/65 + allow 22/22 逐例同码 vs `m4-87-deployment-baseline`
  + `s42-fence-87-identity-rerun` 双基线，detail_delta 空。
- **编排壳**：_work 件随用随焚（echo / inner / 主壳三件 + 推演件；本轮实跑前经
  本地推演①subst/计数/token 构建 + ②进程内层 68 条宿主源码全量预跑 68/68 绿）。
- **首次试跑处置**：首跑在先通段断言形态处崩（OK 态误用 deny 断连语义）——
  修壳 + 现场清理（tokens/ts-echo/MySQL 归零）后整轮重跑；终轮为从零到归档一次
  成型，实测值以终轮为准（70.5 s）。

### 91 向量互验 SDK 判定重跑（2026-09-27）

- **环境**：python 3.14.2；PYTHONPATH = `_work/asqav-sdk/python/src` +
  `_work/asqav_pkg`（互验输入面零 v2 耦合——同路径下 scope_engine / blackboard
  实测 ModuleNotFoundError）。
- **执行**：SDK 官方 runner `python -m asqav.verifier.oracle.runner <corpus>`，
  语料 manifest 91 items（bundle 字节未动），runner 退出码 0。
- **结果**：91/91 官方 ok；严格字面 90 strict + 1 tolerable（asqav-05），与
  2026-09-24 两轮逐向量恒等；三段因果链观察：①bundle 字段不动 → ②SDK 判定
  asqav-05 got=verified 同判（「可能不变」预期坐实）→ ③runner 容忍照旧。
