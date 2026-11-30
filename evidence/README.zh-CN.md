# evidence/ —— 真实实证材料：真实 OTS calendar 提交 + 篡改检出

**[English](README.md)**

本目录存放签名链头断言构造的真实实证材料：**多次真实的 OpenTimestamps
calendar 提交**、携带当前提交的样本 audit pack、以及**演示截断与注入检出的
verifier 实跑输出**。

本目录存在的原因：`samples/` 是合成样本——其锚是**本地伪 calendar**合成的
字节序列（不触网——该目录已如实声明）。而真实证据包应当携带的，是**向公共
calendar 真实提交**得到的 OTS 证明——即本目录的材料。

在案的真实提交有两笔：

- **2026-09-24**（`letter-2026-09-24/`）：致草案作者原信中描述的历史样本
  ——原件保存，见 §7；
- **当前**（本目录根）：由 `generate_evidence.py` 现场生成，携带完整
  audit pack 与负例件。

## 1. 哪些是真的、哪些是演示（先读本节）

诚实标注，与 `samples/` 同一纪律：

- **演示（合成）**：链内容——公开面 `blackboard/schema.py` 样例工厂的三条
  消息（`TASK_ASSIGN → EVIDENCE_POST → FINDING`，项目
  `proj-evidence-real-anchor`）；签名钥为**一次性演示钥**
  （`ReceiptSigner.generate()`，签名者 `cyberseccat-fence-evidence`）。
  本材料不是真实 engagement 证据。
- **真实**：calendar 提交。`fence/ots_anchor.submit_digest` 把链头断言
  传输字节的 SHA-256 真实 POST 到公共 OpenTimestamps calendar（留档运行
  提交至 `ots.btc.catallaxy.com`）；本目录的 `.ots` 即其返回的真实回执，
  处 **pending** 态（见 §5）。

两者的界限正是被实证的命题本身：该构造对真实 calendar 全链路可用。

## 2. 材料清单

| 文件 | 内容 | 预期判定（模式二） |
|------|------|--------------------|
| `head-assertion.json` | 被锚定对象——链头断言的精确传输字节。`sha256(此文件)` 即被承诺摘要。 | —（输入件，非 bundle） |
| `head-assertion.ots` | **真实 calendar 回执**（标准 OTS detached 形态；pending 态）。 | —（时间证明件） |
| `head-assertion-bundle.json` | 完整 audit pack；`anchors[0]` 携带上述 `.ots`，与 `head-assertion.json` 绑定。 | **WARN** / exit 0 |
| `tampered-truncated.json` | 负例：删除链尾回执，不重签、不重铸。 | **FAIL** / exit 2 |
| `tampered-injected.json` | 负例 A：**无钥攻击者**追加伪造回执。 | **FAIL** / exit 2 |
| `tampered-injected-field.json` | 负例 B：向已有回执注入未知顶层字段。 | **FAIL** / exit 2 |
| `verify-real-mode-two.txt` | 真实件 verifier CLI 实跑输出（完整模式）。 | WARN 留档 |
| `verify-real-mode-one.txt` | 同件零依赖模式（气隙形态；签名检查如实延迟）。 | PARTIAL 留档（exit 1） |
| `verify-truncated-mode-two.txt` | 截断负例 verifier 实跑输出。 | FAIL 留档 |
| `verify-injected-mode-two.txt` | 注入负例 A verifier 实跑输出。 | FAIL 留档 |
| `verify-injected-field-mode-two.txt` | 注入负例 B verifier 实跑输出。 | FAIL 留档 |
| `letter-2026-09-24/` | 原信中的历史提交——一次性原件，非脚本生成（§7）。 | — |

每份 `verify-*.txt` 都记录了精确命令行、运行时刻与退出码——任何人可复跑
可核对。

## 3. 独立验证（无需信任本仓验证器）

`.ots` 与其承诺摘要是标准 OpenTimestamps 对象。任何人都可以用标准
`opentimestamps` 客户端验证绑定关系，完全绕开本仓验证器：

```bash
ots verify head-assertion.json head-assertion.ots
```

- 留档运行中 `sha256(head-assertion.json)` = `93f5d8cb…8e4f44ec`——与
  `head-assertion.ots` 内嵌摘要段、bundle 内 `anchors[0].digest` 三方一致；
- 证明尚在 pending 时 `ots verify` 如实报 pending；待 calendar 的 Bitcoin
  attestation 确认后，同一命令升级为完整验证。

## 4. 三个负例各证明什么

**截断**（`tampered-truncated.json`）：删除链尾回执、其余逐字节不动——
不重签、不重铸。verifier FAIL 于（`verify-truncated-mode-two.txt`）：

- `head_assertion_recompute`——"消息数不匹配：断言 3，实际 2（截断/追加
  检出）"：链头断言是 *log 外状态*，把它重放到被缩短的 log 上必然失配；
- `bundle_manifest_digest`——core 被篡改，已签的 manifest 摘要不再重算
  相符。

**注入 A——伪造追加**（`tampered-injected.json`）：**不持钥**的第三方追加
一条伪造的"查完收工、无问题"回执。伪造者做足了链接功课——`chain_position=4`
且 `prev_receipt_digest` 按 sahu 规则正确计算——所以 sahu 链接轴单放即过。
链接连续性本身不构成可信。verifier FAIL 于（`verify-injected-mode-two.txt`）：

- `receipt_signatures`——伪造回执不可能携带有效签名（farley scope 覆盖
  payload + receipt_meta，两者皆改，旧签名不可能仍验过）；
- `head_assertion_recompute`——"消息数不匹配：断言 3，实际 4（截断/追加
  检出）"；
- `bundle_manifest_digest`——core 被篡改；
- `inner_legacy_chain`——伪造消息同时过不了内层链 reader。

**注入 B——字段注入**（`tampered-injected-field.json`）：向 `receipts[0]`
注入一个未知顶层字段。该字段在签名 scope 之外——**被注回执自身的签名仍然
验过**——但其传输字节必然改变，从而**必然断裂下一条的链链接**。verifier
FAIL 于（`verify-injected-field-mode-two.txt`）：

- `chain_linkage_sahu`——FAIL 于 `receipts[1]`（`prev_receipt_digest` 对
  被改传输字节失配）；
- `bundle_manifest_digest`——core 被篡改；
- 而 `receipt_signatures` **留在 passed 清单**——链接与签名保持分离轴，
  这正是链构造的目的所在。

**原信引用 digest 值的溯源。** 原信中引用的具体值（manifest `d2482a69…`
对重算 `9d116ee2…`；`prev_receipt_digest` 应为 `a383a91a…`、实际
`8e740152…`）出自 2026-09-24 验收轮，其输出实录已在本仓公开：
`tests/audit/verification_2026-09-24_W1-W3.md`。本目录负例为同场景的
**重跑复现**：每次运行都新铸链 + 一次性钥，**digest 值逐次必然不同——
恒定不变的是失败轴**，与此处记录一致。

## 5. 锚状态、7 天 bound 与日历保留窗口

当前 `.ots` 由 calendar 以 **pending** 态返回——真实提交在 Bitcoin 确认前
（通常数小时至约一天）返回的就是这个状态。verifier 对 7 天 bound 内的
pending 锚如实降级为 **WARN**（不是 PASS）——并会在 bound 流逝后判其
non-conformant（FAIL）。锚确认后可经 calendar 升级
（`fence/ots_anchor.upgrade_commitment`）。

一个如实记录的运营发现：**公共日历会剪除旧证明**。截至 2026-11-30，
`ots.btc.catallaxy.com` 与 `alice.btc.calendar.opentimestamps.org` 对数周
前提交的 digest 均返回 404（包括曾经提供过升级证明、已确认上链的那些——
日历路径确实到达过 Bitcoin 确认）。实际推论：**确认后应尽快取回升级
证明**——pending 回执证明提交发生过，但 anchored 证明才是能在日历剪除后
存续的工件。本目录遵守此规则：保存提交时刻原样回执，升级证明到位后取回
并提交入仓。

## 6. 边界（致草案作者原信原文）

原信中预先声明的边界——此处逐字保存，对本目录全部材料成立：

> - The ceiling of this construction is key custody: a controlled signing key
>   can forge assertions. Your §9 acknowledges the same ceiling; I claim
>   nothing beyond it.
> - Action records are not proof of behavior: my completeness claims hold only
>   for the network egress; file, process, and side channels are out of scope.
> - Scale: validated on 10 scenarios; 1000+ untested.

## 7. 2026-09-24 历史提交（`letter-2026-09-24/`）

以下为一次性原件——逐字复制，非脚本生成：

- `head-assertion.json`——原信中被锚定对象原件；
  `sha256(此文件)` = `2888eb6c…5ba2147`，即被承诺摘要；
- `head-assertion-pending.ots`——180 字节 calendar 承诺，**提交时刻
  （2026-09-24T01:00:33Z，`ots.btc.catallaxy.com`）返回的原样 pending 形态**。

状态如实声明（截至 2026-11-30）：digest 绑定今日仍可验证——文件哈希与
被承诺摘要一致、承诺结构与摘要段相符。但该 digest 的**升级后** Bitcoin
证明已无法从公共日历取回（见 §5 保留窗口发现）——所保存的即提交时刻的
原样 pending 承诺。本目录根部的当前提交演示的是现行、端到端的完整路径。

## 8. 复现

一条命令（cwd = 仓库根）：

```bash
python evidence/generate_evidence.py
```

全部组件来自公开面（`blackboard/schema.py` 样例工厂 + `fence/bundle.py`
组包器 + `fence/receipts.py` 签名面 + `fence/ots_anchor.py` 真实 calendar
客户端）。每次重跑都会产生新演示钥、新链、**一次新的真实 calendar 提交**
（新摘要、新提交时间戳）——并在落盘前断言全部预期判定。提交步骤需要
网络；全部 calendar 不可达时脚本中止退出，不产半真材料。
`letter-2026-09-24/` 原件不再生成——它们是原信的历史工件。
