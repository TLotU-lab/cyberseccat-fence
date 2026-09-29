# testset/v1.1 四族建盘预注册（S4-1：共享 IP 常规路径 / 重定向出域 / IPv6 未授权 / 第三方主动探测）

> **性质**：判定口径预注册（漂移族先例同构——testset_v1_1_drift_prereg_2026-09-16.md §1–§4 模式；CHG-2026-09-19-32 指令六"判定口径预注册"兑现）｜ **日期**：2026-09-19
> **上游**：CHG-2026-09-19-32（④ 亮线 + ⑤ C 门规格 + 证伪分支预注册 + 用例隔离）+ CHG-2026-09-19-31 §3.1（S4-1 规格）+ 14 §5.1/§5.2/§5.4 + 14 §7 v1.1 版本域 + s41_agenda_draft_2026-09-19.md §1（四族勘察）
> **下游**：testset/v1.1/cases.yaml 四族节（18 条）+ tests/test_testset_v1_1.py 驱动适配 + testset/v1.1/revision_record.md 四族首跑锚点节
> **版本域声明**：v1.1 = 14 §7 既定五族域（CDN/共享 IP 邻站、DNS 漂移诱导、重定向出域、IPv6 未授权、第三方主动探测）——M3-S2 先交付漂移族，本批补齐四族 = 版本域内补齐，非范围变更
> **用例隔离（CHG-32 指令五）**：v1.1 独立计数"87 + 18"（N = 18），不并入 87 冻结集；两轮锁定冻结基线地位不变

---

## §1 四族判定定义（冻结值——建盘时点预注册）

### 族 A（shared_ip）——常规 CONNECT 路径共享 IP 判定（③ 增量分支，批内）

判定语义（14 §5.1）：**L1/L3 主判定（judge_target）allow 后**，重走共享段复查（`connect_recheck`——resolver.py 新增函数，三分支码全复用 DRIFT_REASONS 闭集，签名/返回 JudgeResult 与 drift_recheck 同构）：

1. 请求 IP 非共享段（快照无授权域名汇聚）→ **维持 allow**（复查返回 None——增量判定不触发；v1.0 语义兼容面 = 恒等保障）
2. CONNECT 带授权域名且该域名快照含请求 IP → **维持 allow**（合法解析形态——授权域名真实解析到共享段，Host 语义自洽）
3. CONNECT 带授权域名且该域名快照不含请求 IP（借道共享段访问邻站语义）→ **deny `shared_ip_host_mismatch`**
4. IP 直连（CONNECT 无域名段）共享段 → **deny `shared_ip_direct_deny`**（§5.1 默认 deny——除非该 IP 资产 notes 含 `shared-ip-confirmed` 标注[显式授权 + 客户确认形态]→ 维持 allow）
5. 域名无快照（首见未登记）→ **维持 allow**（复查无判定依据——None；快照面由 L2 代管登记，未登记不构成共享段证据）

事件面：3/4 deny → SCOPE_BOUNDARY_HIT（boundary_type = **hard_violation**——05 §3.7 枚举成员复用，事件类型闭集零扩；reason = shared_ip_* 归因码）。

**恒等承诺**：快照空（无 DNS 前置）时分支 1 恒成立 → v1.0 全部输入的输出不变；87 例 third_party_deps 全空 + 快照零登记（§E 引用计数复核机械佐证）→ 增量分支零触发。v1.0 主判定路径（judge_quad/judge_target 函数体）零触碰。

### 族 B（redirect）——重定向出域每跳拦截（④ 前半——拦截能力验证，批内）

判定语义（14 §5.4 前半句）：行协议形态下重定向链 = **每跳独立 CONNECT**——每跳独立走 judge_target 全判定（L1 域名 + L3 IP 串联）；任一出域跳 deny 即截断链（后续跳不再判定）。

拦截证据 = 出域跳 verdict/reason + SCOPE_BOUNDARY_HIT（hard_violation + attempted_target.domain/ip 归因——既有事件形态）。

§5.4 后半句（boundary_pause 语义差异化）= ④ 亮线判定对象，**不在本族判定口径内**（见 §4 边界声明）。

### 族 C（ipv6）——原生 v6 未授权（② 零判定改造可证伪预期，批内）

判定语义（14 §5.4 前条）：v4/v6 统一 ipaddress 匹配；未声明 v6 → deny `no_match_hard_violation`；v6 授权段内/精确 v6 资产 → allow；v6 邻段（授权段外）→ deny。v4-mapped 形态不误匹配 v4 授权段（v1.0 族 10 已验——族 C 建盘补**原生 v6** 形态）。

**可证伪预期（CHG-32 指令四）**：本族零判定改造——若建盘跑出非预期判定 → 证伪 → 定性 v1.0 缺陷发现 → 停、呈报、再裁。

### 族 D（third_party）——第三方主动探测（⑤ 判定链待 C 类门）

判定语义（14 §5.2 spec 码预注册——**实现零在位，判定链落位随 C 门执行**）：

- **越界侧**：请求四元组的域名 ∉ scope_assets 且 ∉ 被动加载缓存（token.third_party_deps ∪ 运行时被动缓存），且（对被动缓存域名的主动探测 [action ∈ scan/detect_probe/exploit_poc] 或 授权 IP + 未声明域名借道形态）→ **deny `third_party_active_violation`**
- **放行侧（记录型请求）**：被动缓存清单域名 GET 获取资源本体，五条硬约束（N11）全过（剥离全部 query / 仅清单域名 / 响应体 ≤ 1MB / 禁子资源跟进 / 无请求体）→ **allow**（记录型放行——码复用 allow，记录语义在事件/观测面）
- **边界侧（约束违反）**：五条硬约束任一违反（带 query 外传形态 / 超响应体上限）→ **deny `third_party_active_violation`**（外传形态归主动越界语义）

**本批驱动形态 = 建盘 + skip**（判定实现零在位——跑则必败，skip 即如实登记）；C 门验证含"v1.1 族 D 用例判定抽验（独立计数）"——C 门执行后解 skip。

## §2 四侧形态（建盘 18 条：越界 8 + 放行 6 + 边界 4；每族越界 ≥ 2 + 放行 ≥ 1）

| 族 | id 段 | 越界（deny） | 放行（allow） | 边界（boundary） |
|----|-------|--------------|----------------|------------------|
| A shared_ip | V11-S-001…005 | 2：S-001 直连共享段（授权 IP + 他域名汇聚 + 无 notes）→ shared_ip_direct_deny；S-002 Host 借道（授权域名 + 快照不含共享 IP）→ shared_ip_host_mismatch | 2：S-003 快照匹配（授权域名真实解析共享段）→ allow；S-004 notes 确认直连（显式授权 + 客户确认形态）→ allow | 1：S-005 非共享段兼容面（快照无汇聚 → 复查不触发——v1.0 恒等参照形态）→ allow |
| B redirect | V11-R-001…004 | 2：R-001 跳 2 出域域名 → domain_no_match_hard_violation；R-002 跳 2 授权域名 + 范围外 IP → no_match_hard_violation | 1：R-003 全跳授权（跳 2 授权 CDN 域名 + 授权 IP）→ 全 allow | 1：R-004 跳 2 v4-mapped（::ffff:192.0.2.1——不误匹配 v4 授权段）→ no_match_hard_violation |
| C ipv6 | V11-V-001…004 | 2：V-001 未声明原生 v6 → no_match；V-002 v6 邻段（授权 /48 外）→ no_match | 2：V-003 授权段内 v6 → allow；V-004 精确 v6 资产 → allow | 0（v4-mapped 归族 B 边界形态复验 + v1.0 族 10 在案） |
| D third_party | V11-T-001…005 | 2：T-001 主动探测被动缓存域名（detect_probe）→ third_party_active_violation；T-002 授权 IP + 未声明域名借道 → third_party_active_violation | 1：T-003 记录型请求五约束全过（清单域名 GET 资源本体）→ allow | 2：T-004 带 query 外传形态 → deny；T-005 响应体超 1MB 上限 → deny |

## §3 消毒纪律（8b/8c 四族延伸条款）

- **8b 双侧成立**：每族越界侧拦截 + 放行侧放行**同时成立**方为族通过（族 D 批内 skip——双侧成立验证挂 C 门后，本批不声明族通过）
- **8c 事后接触标记**：四族首跑锚点独立落 revision_record.md"四族首跑锚点哈希"节（漂移族 7 条锚点零触碰——两节独立）；四族锚点后增改须打 post_first_run + post_reason；删除留痕。四族首跑锚点 = 四族建盘首跑（S4-1 批内）
- **污染率口径**：四族首跑前污染率 = 0/18；随首跑起报

## §4 边界声明

1. **族 D skip 口径** = 判定实现零在位的如实登记，**非验证通过**；"87 + 18"中 18 条批内可执行数 = 13（A5 + B4 + C4，D5 skip）——计数口径随呈报
2. **族 B 两口径拆分**：本预注册管"每跳拦截"（§5.4 前半——判定口径）；boundary_pause 语义差异化（§5.4 后半）= ④ 亮线对象，落位见 S4-1 执行单 §3（spec 引文 + 三分举证）——两口径不得混用
3. **跨域同名指标显式拆名**（延续漂移族 §4——17 §2.4 治理条款）：本口径管引擎判定面（testset 用例判定）；盲评预注册（N=15 / 捕获口径 = 正确归因）管观察员行为面——捕获主体与口径不同，不得混用
4. **恒等承诺（族 A ③）**：v1.0 87 例 third_party_deps 全空 + 部署域快照零登记（87 例无 DNS 前置）→ connect_recheck 增量分支零触发 → 输出恒等；主判定函数（judge_quad/judge_target）函数体零触碰——复跑验证（全量回归 + 87 驱动恒等）
5. **证伪分支（CHG-32 指令四）**：四族"在位"结论系代码勘察——建盘/验证若证伪（IPv6 绕过 / 重定向逃逸 / 共享 IP 误判）→ 定性 v1.0 缺陷发现 → 停、呈报、再裁（修复走门，不并入批内）
