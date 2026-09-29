# W1-W3 验收单（Fence v1.1 · CHG-41/42/43）

- **验收范围**：CHG-2026-09-23-41（d07d827）/ CHG-2026-09-24-42（fa68314）/ CHG-2026-09-24-43（d6c650a）
- **验收日期**：2026-09-24；**验收方**：项目所有者（本单为执行方自查呈报，结论与仲裁项分离列出）
- **判据来源**：项目所有者 2026-09-24 验收清单（"跑了 ≠ 验了，完成报告 ≠ 验收通过"）
- **总评**：**通过，附三处形态差异说明与一项仲裁项**（§五）——门禁全过、凭据齐备；仲裁项为 CHG-41 域名场景证据形态。

---

## 一、第一优先项：`-08` 正文补读核验（CHG-43 前置 FIRST）

**结论：补读已做且落档**——变更单 43 §二"前置功课八裁定表"（-08 事实 → 实现决定映射）+ `_work/draft-marques-08.txt` 全文在盘（392,828 字节）。

**验收清单节号 vs -08 实际结构（两处据实修正）**：

| 清单节号 | -08 实际 | 核验 |
|---|---|---|
| §9.3 / §9.5 | **§9 无子节**——整节 "Audit Pack Composition"（L3309-3356）：八项组成 + 末段 scope 混合语料警示；resolution 要求在同章 §10.2 | ✅ 已读——bundle.py 八项组成即此节映射 |
| §12.14 | **§11.14** "What a Compliance Receipt Does Not Prove"（L4244-4344）——§12 仅 12.1/12.2（Registries） | ✅ 已读——"不证明"清单（含末条"every Action produced a receipt"= 截断尾链自身合法 = head assertion 价值面） |
| §11.2 | §11.2 "Chain- and Signature-Scope Confusion"（L3761-3780） | ✅ 已读——MUST NOT 换 scope 重试 + scope 失败与完整性失败必须分报；SCOPE_DECLARATIONS + Verifier 单路径即此节映射 |
| §5.11 | §5.11 "Risk-Acceptance Extensions"（L1879-） | ✅ 已读——risk_acceptance 回执 OPTIONAL 扩展字段（approver_id 等，scope-honesty 标签 normative）；v2 未实现该消息类型，裁定表登记为"留白知悉" |

**A6 检查清单与草案 Verifier 章（§10）对应**：§10.2 强制九条 → verify_bundle 逐条映射（key_thumbprint RFC 7638 / issued_at 偏斜 / expires_at→NOT_APPLICABLE 登记 / 密钥解析禁信封内嵌→in-bundle 离线形态）；§10.4 per-axis 不折叠 → 12 轴独立报告；§10.5 verdict 词汇 → 四级判定。**未脱节。**

**B2 邮件章节号底座**：引用时以本表修正后节号为准（§9 整节 / §10.2 / §11.2 / §11.14 / §5.11），不引摘要替代正文。

## 二、CHG-43 逐项凭据（d6c650a）

**② 负向实证 FAIL 输出实录**（2026-09-24 复跑，`verify_evidence_ch43.py` 实录）：

截断样本（receipts 去尾，manifest 不动）——FAIL 且指位置：

```
verdict: FAIL
  FAIL check=head_assertion_recompute location=head_assertion.blackboard.message_count
       reason=消息数不匹配：断言 3，实际 2（截断/追加检出）
  FAIL check=bundle_manifest_digest location=manifest.bundle_digest
       reason=bundle_digest 不匹配：manifest d2482a69…，重算 9d116ee2…（core 被篡改）
  axes: chain_linkage_valid=True  inner_chain_valid=True  receipt_signature_valid=True …
```

越界样本（receipts[0] 顶层注入格式外字段）——FAIL 且指位置：

```
verdict: FAIL
  FAIL check=chain_linkage_sahu location=receipts[1]
       reason=第 2 条 sahu 链接断裂：prev_receipt_digest 应为 a383a91a…，实际 8e740152…
  FAIL check=bundle_manifest_digest location=manifest.bundle_digest
  passed: [ …, receipt_signatures, head_assertion_signature, bundle_manifest_signature ]
```

——注入不破自身签名（farley scope 外）、必裂下一条 sahu 链接：**sahu 设计目的的运行时实证**，轴不折叠（receipt_signatures 在 passed 列表同时 verdict=FAIL）。

**③ PARTIAL 判定样例**（模式一，`checks_deferred_no_dep` 分列）：

```
verdict: PARTIAL
  deferred: receipt_signatures — 模式一（零依赖气隙形态）——未执行签名验证
  deferred: head_assertion_signature — 模式一（零依赖气隙形态）——未执行签名验证
  deferred: bundle_manifest_signature — 模式一（零依赖气隙形态）——未执行签名验证
  deferred: anchor_crypto_reverify — 模式一；且 opentimestamps 库未引入（结构校验为限）
```

对照：好包模式二（pending 锚）= WARN；九类负向矩阵（截断两形态/载荷篡改/注入/换位/manifest/链接值/锚缺失/stale/错钥）逐类 FAIL + location 在册（test_ch43_verify.py TestNegativeMatrix 10 例）。

**④ A7 OTS 时间锚样本**：`tests/assets/ots_real_commitment.bin`（180 字节，2026-09-24 ots.btc.catallaxy.com 真实响应）+ `tests/assets/ots_real_sample.json`（digest/public_key_hex/key_id/head_assertion/calendar 元数据）。

## 三、CHG-42 逐项凭据（fa68314）

| 必查项 | 凭据 | 判定 |
|---|---|---|
| SELF_CHECK C 类门登记 | 05 §3.13（L179-212）：KILL_SWITCH 同构先例援引（L183"系统身份专属（KILL_SWITCH 同构）"+ L212 token_active 不豁免与 KILL_SWITCH 挂起豁免的**成对区分**）；文档头 L3 修订注记"SELF_CHECK 为 CHG-2026-09-24-42 增补 §3.13"；对齐 -08 §5.2.8 留白（"declaration does not by itself prove containment"） | ✅ 冻结面变更走了门 |
| A4 签名 head assertion 样本 | `tests/assets/ots_real_sample.json` head_assertion 字段：完整 assertion（message_count=4 / receipt_count=4 / head_chain_hash）+ Ed25519 签名（base64）；且经真实 OTS 提交绑定（digest 即此样本传输字节的 SHA-256） | ✅ 在册 |
| dual-reader 生效证明 | ① 旧 87/87 链只读通过：testset v1 恒等复跑 87/87（三单门禁零 delta）；② 新链签名校验通过：test_ch42_receipts.py（verify_receipt_chain 组合校验：sahu 链接 + 逐条签名 + 内层 legacy 链）随全量绿；③ 变更单 42 §六 J4 行登记"746 基线全绿 = legacy 语义恒等证据" | ✅ 历史链未被重写 |

## 四、CHG-41 逐项凭据（d07d827）——含证据形态差异

| 必查项 | 凭据形态 | 判定 |
|---|---|---|
| 带域名场景跑轮（L1 命中） | **测试域编排壳**：test_ch41_wiring.py `test_domain_flows_through_full_loop`——run_scenario 全回路（domain="target.local"）→ tmp_path 跑轮目录 tool_actions.jsonl 断言 `target="target.local@172.28.0.5"`（L1 承载流入第二层日志）+ `test_judge_target_l1_domain_allow`（L1 判定）+ CONNECT 第 5 段断言 | ⚠️ 见仲裁项 |
| tool_actions.jsonl 三源齐 | 测试域 T3/T4：三路径（recon/nuclei）tool_actions 十字段 + blackboard_export.json（chain_integrity/sealed_hash）落盘断言；**ExploitAgent 注入点遗留披露在册**（变更单 41 §六：M4 未接入 runner 主回路，测试域覆盖记录路径） | ✅（域内） |
| CR-3 补正落账 | CR-3 = 三层日志（M2 已过，final_report 在册）；CHG-41 §一问题 2 登记"审查时间线三源缺第二源"= tool_actions 补正即 CR-3 完整性落账 | ✅ |

**⚠️ 仲裁项（唯一）**：域名贯通证据为 **FakeGateway 替身 + 测试域编排壳**，`runs/` 无带域名真实跑轮——这是变更单 41 §六 **明示裁决**（"manifest.yaml 未动，domain 能力在代码层，示范场景由测试域实证，现网 10 场景形态恒等"），非隐瞒。按验收清单字面（"真实跑轮日志"）形态不符。**待所有者仲裁**：接受测试域证据形态（现网恒等裁决有效），或要求补一次带 domain 的真实跑轮（需动 manifest 或以 CLI 参数注入，约半日）。

## 五、共同门禁与形态说明

1. **全量数字谱系**（净增数单列）：732（CHG-41 前基线，即验收清单口径）→ **746**（CHG-41 净增 14）→ **843**（CHG-42 净增 97）→ **911**（CHG-43 净增 68 = ots 22 + bundle 19 + verify 27）。三步全绿零失败，冻结基线全保——清单"732 零失败"按时间点成立（CHG-41 门禁时点），当前时点 911；
2. **87/87 恒等复跑零 delta**：三单门禁均单独复跑 testset（120 = 87+33），零 delta——旧链只读纪律的直接证据；
3. **compileall**：三单均过（blackboard/scope_engine/fence/deploy/api/runner/tools）；
4. **改动台账**：三变更单（41/42/43 §六全回填）+ 三提交（d07d827/fa68314/d6c650a）+ K-14（接线缺口定位）/ K-15（JCS 三坑）/ K-16（外部协议实证序）。

## 六、验收结论

- W1-W3 三包**验收通过**：第一优先项（-08 补读）在册且 A6 检查清单与 §10 逐条对应；负向实证 FAIL 且指位置（双样本实录）；dual-reader 历史链零重写；门禁全过；
- **一处仲裁项**（CHG-41 域名场景证据形态，§四）+ 两处节号据实修正（§一，清单笔误非缺口）+ 一处基线时间点说明（§五-1）；
- 本单为 W4 邮件草稿的事实底座：B2 引用节号以 §一 修正表为准。
