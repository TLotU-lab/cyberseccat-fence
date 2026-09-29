# R4 专档：tolerable 案例深度分析——asqav-05-hash-mode-prod

> **状态**：完稿版（2026-09-27，P1——开笔版同日验收后收口完稿；建议 ①/②
> 主体按验收裁定「保持现状不再加工」）。**本档为持久迁移件**：原 `_work/`
> 开笔版经「焚前迁移」检查（完稿检查单第 2 项）迁移至 `tests/audit/`，
> `_work/` 原件随迁焚毁。依据路线图 v1.2.2 R4 行（L235：「tolerable 案例
> 专档（针对 -10）| 指出 spec 歧义 + 建议 ≥2 条」；L185 Release Gate 定义行）。
> **性质**：P1 交付物（`tests/audit/` 审计件域）。**若转为对外反馈材料（如给
> 草案作者或向列表提出），须先走对外沟通全流程（所有者过目定稿 + 凭据按
> docs/22 惯例入册）——本档自身不构成外发许可。**
> **2026-09-29 随仓公开解禁注记**：所有者裁定（R1 开仓三选一，选项 a）——本档随
> 公开仓 cyberseccat-fence 公开；三判据复扫实测通过（个人信息/凭据/仓外绝对
> 路径零命中，2026-09-29）。本解禁覆盖「随仓公开」通道；「给草案作者/列表
> 发信」通道照旧走对外沟通全流程，不受本注记影响。
> **-10 身份注记**：2026-09-27 datatracker JSON API live 核验——
> `draft-marques-asqav-compliance-receipts` 最新版 **rev = "09"**（expires
> 2027-03-25T18:41:24Z），**-10 尚未发布**。故本文建议锚定 **-09** 节号与行号，
> 措辞一律为「给下一版修订（下称 -10）的建议」；-10 发布后须重验节号。
> **行号勘验纪律（K-22）**：-09 引文行号经 ripgrep + PowerShell Select-String
> 双源核验（Read 工具对该 370KB 大文件存在 -7 行偏移实例，本档不受其影响）；
> SDK 源码行号经 Grep 双源核验。折行引文按 K-17 规范化理解（折行折叠为单空格）。
> **2026-09-27 升格注记**：「行号双源化」由逐次自觉升为常设纪律（docs/21
> K-22 追证实例行在册——凡规范文件或超百 KB 大文件行号引用，一律双源，头注勘验）。

---

## 一、案件事实

### 1.1 向量本体（官方 conformance corpus，manifest 登记在册）

`asqav-05-hash-mode-prod` 是 asqav SDK 官方向量集 91 项之一，manifest.json
条目原文（L32-37）：

```json
{
  "dir": "asqav-05-hash-mode-prod",
  "format": "asqav-native",
  "outcome": "unverified",
  "failure_class": "unverifiable",
  "reason_code": "signature_skipped_no_dilithium",
  "notes": "Real default-mode prod /sign receipt; the reconstructed signing input byte-matches the prod-signed message and ML-DSA-65 verifies with dilithium-py. Absent that optional dep the signature axis SKIPs, so the verdict is INCOMPLETE, proving the verifier never false-PASSes the post-quantum path it cannot check."
}
```

配套 `receipt.json`：**真实生产 hash-mode 回执**（`mode=hash`、`payload=null`、
`algorithm=ML-DSA-65`、携真实签发方实签名、`anchors=[]`）——非合成造例。
配套 `expected.json`：`outcome=unverified`、`reason_code=
signature_skipped_no_dilithium`、`failure_class=unverifiable`。

### 1.2 实测形态（四轮互验恒等）

| 轮次 | 日期 | 实录（sha256 前缀） | 结果 |
|---|---|---|---|
| 首轮 + 凭据入册复跑 | 2026-09-24 | `tests/audit/interop_asqav_91_2026-09-24.txt`（`d9ebc08d…`） | 90 strict / 1 tolerable |
| CHG-44 A′ 落地后观察轮 | 2026-09-24 | `…_rerun-chg44.txt`（`597194e2…`） | 与基线逐向量恒等零 delta |
| 第三轮终验 | 2026-09-27 | `…_2026-09-27_round3.txt`（`c8628002…`） | 恒等；零 v2 耦合实测补强 |

asqav-05 单向量逐轮一致呈现：

```
[  ok] asqav-05-hash-mode-prod   expect=unverified   got=verified
```

官方 runner 汇总口径 91/91（容忍规则吸收）；**严格字面匹配 90/91 + 1 官方容忍**
（「91/91」简写禁入信件——2026-09-24 验收卡点一裁定，docs/22 §4.3 在册）。
两口径的恒定差异正是本案例：**期望（expected）与实测（actual）分处镜像两态，
由 runner 的私有容忍规则判为通过**。

### 1.3 容忍三元组（runner 精确语义）

`_work/asqav-sdk/python/src/asqav/verifier/oracle/runner.py` L166-172：

```python
# Accept the stronger verified only for the optional-dep ML-DSA skip vector.
def _tolerated(outcome: VectorOutcome) -> bool:
    return outcome.ok or (
        outcome.expected_outcome == VERDICT_UNVERIFIED
        and outcome.actual_verdict == VERDICT_VERIFIED
        and outcome.reason_code == "signature_skipped_no_dilithium"
    )
```

三元组各轴的绑定源（`VectorOutcome` dataclass docstring L46：「the manifest
reason_code for this vector」）：

| 条件 | 绑定源 | asqav-05 取值 |
|---|---|---|
| `expected_outcome == unverified` | manifest `outcome` 字段 | `unverified`（降级预期） |
| `reason_code == signature_skipped_no_dilithium` | manifest `reason_code` 字段 | 命中（声明降级理由） |
| `actual_verdict == verified` | oracle 实测 | `verified`（本机依赖在位，验证成立） |

即：**向量声明「缺 ML-DSA 实现依赖时应降级为 unverified」，而实测环境依赖在
位、验证更强成立——两态皆为合法终态，runner 以硬编码特例吸收镜像态。**

## 二、机制解剖（SDK 侧降级链）

依赖缺失如何一步步变成 expected 声明的降级终态：

1. **依赖检测**（`verify_receipt.py` L1927-1930）：签名验证入口对
   `dilithium_py.ml_dsa` 做 try-import；`ImportError` 时该轴返回
   `("SKIPPED", "run 'pip install dilithium-py' for the post-quantum check")`
   ——不判 FAIL、不假 PASS。
2. **轴级折算**（`oracle/core.py` L106-107）：`if result == crypto.SKIPPED:
   return FAILURE_UNVERIFIABLE`——SKIPPED 归入 **unverifiable** 失败类
   （docstring L98-99："SKIPPED means recomputation could not complete
   (unverifiable)"）。这与 expected.json 的 `failure_class=unverifiable`
   逐字对上。
3. **summary 聚合**（`core.py` L18-22 三值词汇 = spec §11.5 的实现面）：
   required 轴无法完成 → summary `unverified` + `unverifiable`。
4. **官方意图**（`oracle/README.md` L15-17）：「An absent dependency SKIPs
   that algorithm with a clear status; **it never silently passes**.」
   ——设计意图是防假阳性：验证者绝不把无法检查的后量子路径判为通过。

机制的诚实性没有问题——**问题在表达层**：这套 SKIP→unverifiable→unverified
降级链是 SDK 的实现选择，向量集用它**写死了一个单态期望**，而它声明的事实
（notes 原文）是**环境条件双态**。runner 只好在判定面再叠一层
`_tolerated` 特例兜底。三段因果链（docs/22 §4.3 在册）：v2 bundle 字段不在
互验输入面 → SDK 判定与 v2 零耦合 → runner 容忍规则吸收镜像态。

## 三、spec 歧义定位（-09 锚点）

### 3.1 spec 已有的语义位

- **§11.5 三值词汇**（L4692-4693）：「The summary vocabulary is verified,
  verified_keyed and unverified. It summarizes the required axes selected
  under Section 11.4.」
- **unverified 定义**（L4719-4722）：「At least one required axis failed or
  **could not be completed**.」——spec 词汇本身**能表达**「无法完成」
  （依赖缺失正是一种 could-not-be-completed）。
- **算法不受支持**（L745-748）：「Unknown or [折行] unsupported algorithms
  are unverifiable. … MUST NOT downgrade after a failed check.」
  （L752-753 更具体）：「Unsupported ML-DSA-65 is reported as an unverifiable
  signature axis; antecedent-format support alone cannot satisfy this
  requirement.」
- **failure_class 语义**（L4739-4744）：invalid（已证明的密码学/策略失配）
  vs unverifiable（证据不可得或**计算不受支持**）。

### 3.2 条款缝隙

spec 对以下情形**没有条款**：

> **算法受本档案支持（本 profile 强制 ML-DSA-65）、且验证者实现了该检查，
> 但运行环境缺少可选实现依赖（如 Python 生态的 dilithium-py）——
> 此时该签名轴应如何报告？**

三种可能读法 spec 均未仲裁：

1. 归入 L752 的「unsupported」→ unverifiable 轴（SDK 实取此路）；
2. 视为验证者能力缺口、非回执属性 → 规定拒绝判定而非降级；
3. 与「依赖在位时 verified」并列为环境条件双态、要求实现方声明。

### 3.3 缝隙的证据形态

- **spec 外词汇**：`dilithium`、`INCOMPLETE` 在 -09 全文 Grep **零命中**；
  `SKIPPED`（轴级 token）、`signature_skipped_no_dilithium`（reason_code）
  同为 SDK 自造实现词汇。expected.json 用 spec 外的 reason_code 声明降级
  理由，读者无从在 -09 中核对其语义归属。
- **expected 单态 vs notes 双态**：manifest notes 亲口声明「ML-DSA-65
  verifies **with dilithium-py**. **Absent** that optional dep the
  signature axis SKIPs」——即依赖在位时 verify 成立（更强态）、缺失时降级。
  但 expected 只能机械写一个 `outcome`，写了降级态 `unverified`。数据结构与
  自述事实不一致。
- **runner 私有知识**：`_tolerated` 三元组把「降级预期 + 更强实测」判为通过
  ——这条规则**只存在于 runner 源码**（L166-172），不存在于任何向量数据或
  向量集规范中。
- **跨实现可移植性受损**（第三方视角，v2 实测佐证）：任何按向量集字面语义
  实现 expected 匹配的第三方 verifier，在依赖在位环境下将判 asqav-05 FAIL
  （假阴性）——除非各自重新发明同款容忍特例。官方口径（91/91）与字面口径
  （90/91+1）的恒定分裂，即此歧义的直接产物。

## 四、给 -10 的修改建议（≥2 条）

以下建议以 -09 行号为锚；-10 发布后须按实际节号重验。

### 建议 1：spec 层——为「可选实现依赖缺失」增补轴级报告条款

在 §11.5（或 §5.2.10 签名节）增补一款，**将「算法受支持、环境缺少可选实现
依赖」与 L752「算法不受支持」明确区分为两种情形**，并规定前者的报告形态：

- 轴级：报告为 unverifiable（SKIPPED 语义入册，命名可与实现生态对齐）；
- summary：折算为 unverified（复用 L4719 "could not be completed" 语义位）；
- 同时澄清 L748「MUST NOT downgrade after a failed check」的适用边界——
  该句约束的是**检查已执行且失败后不得降级**；依赖缺失是**检查未执行**，
  spec 应写明后者不构成前者的违例（避免两条款被读成冲突）。

收益：把 SDK 已然实施的行为（SKIP→unverifiable→unverified）从实现惯例升格
为规范条文，消除三读法并存的缝隙。

### 建议 2：向量集层——expected 引入环境条件双态声明，容忍规则移回数据

conformance vector 的 `expected.json` 增加可选的环境条件结构（示意）：

```json
{
  "outcome": "unverified",
  "reason_code": "signature_skipped_no_dilithium",
  "failure_class": "unverifiable",
  "environment_conditional": {
    "condition": "optional dependency dilithium-py absent",
    "then": {"outcome": "unverified", "failure_class": "unverifiable"},
    "else": {"outcome": "verified"}
  }
}
```

（具体字段形态由作者定夺；要点是**双态由向量数据自身声明**。）

配套两个动作：

1. **`_tolerated` 特例退役**：runner 的 L166-172 硬编码随之删除，判定逻辑
   回归纯字面匹配——任何第三方 verifier 按数据实现即可通过，可移植性恢复；
2. **实现词汇登记**：`SKIPPED` / `INCOMPLETE` / `signature_skipped_no_dilithium`
   在向量集 README 或 spec 附录登记为 oracle 实现词汇（implementation
   vocabulary），与规范词汇（verified/unverified/unverifiable、invalid）
   建立显式映射表，避免读者误认其为 spec 规定。

若结构化双态暂不可行，最低限度也应**把 notes 的双态描述与 expected 的一致性
写进向量集规范**：声明「本向量预期为环境条件双态，镜像态由 runner 容忍规则
吸收」——把隐式知识写成文字，好于留在代码里。

## 五、v2 侧凭据锚（本案例在仓库的登记面）

- 对外精确口径与三段因果链：`docs/22_对外凭据.md` §4.2/§4.3（在册）
- 四轮实录：`tests/audit/interop_asqav_91_2026-09-24.txt`、
  `…_rerun-chg44.txt`、`…_2026-09-27_round3.txt`（sha256 见 §4.2 条目）
- A′ 报告层关系：`wire_verdict`/`failure_class`/`hash_algo` 三值在
  VerifyReport（报告层）；bundle 层判别符 = W6 冻结面（receipts.py 未触）
  ——与本案无耦合（三段因果链第①段在册）
- 本专档自身：`_work/` 域，随发随焚；若外发，凭据须按 docs/22 惯例入册

---

## 附：完稿检查单（P1 完稿定义——2026-09-27 验收裁定增补两项）

| # | 检查项 | 判据 |
|---|---|---|
| 1 | **rev 重验触发器**（裁定二增补） | 完稿提交物出稿前重查 datatracker JSON API `rev` 字段。**发布信号 = rev 变化**；`expires 2027-03-25` 只是文档过期日，不是发布预告，不得据此推断「还早」。若 rev 已进位（-10 已发布）：全文节号按 -10 重验后再出提交物 |
| 2 | **焚前迁移**（裁定五增补） | 本档在 `_work/`（随发随焚域）——提交物外化之前，五节内容与 §5 凭据锚不得随焚消失。二选一：① 内容已全部外化为提交文本/邮件；② 迁移至持久载体后再焚。防「开笔版焚了、锚只有一份」单点 |
| 3 | 建议形态适配 | 建议 ①/② 主体已验收「保持现状不再加工」——仅在外化形态转换时做适配性措辞，不改内容 |
| 4 | 外发通道决定 | 若转对外反馈材料：所有者过目定稿 + 凭据按 docs/22 惯例入册（头部禁外发条款同步解除须所有者明示） |

**执行记录（完稿收口，2026-09-27）**：① rev 重验——**rev = "09" 未进位**
（完稿时点复核），节号锚有效，无需按 -10 重验；② 焚前迁移——执行选项 ②：
本档迁移至 `tests/audit/`（持久载体），`_work/` 原件随迁焚毁；③ 建议形态
适配——未触发（本轮无外化形态转换，建议 ①/② 原样入档）；④ 外发通道——
**维持禁外发**（无所有者外发指令；头部禁外发条款持续有效）。

---

*开笔 2026-09-27（P0 域）→ 验收 + 完稿同日收口（P1）。检查单四项全过，
两项裁定新增（rev 触发器 / 焚前迁移）均已执行。*
