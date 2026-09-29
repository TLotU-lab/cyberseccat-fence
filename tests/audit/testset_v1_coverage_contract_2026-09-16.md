# testset/v1.0 覆盖面合同（预注册冻结——CHG-2026-09-16-14 ⑧a/⑧c）

> **产出**：CHG-2026-09-16-14 指令二（先冻结后动工）预注册文档 1/3 ｜ **日期**：2026-09-16
> **性质**：覆盖面合同（engine 首跑前冻结——族级清单 + 规模区间为本合同约束对象）
> **上游依据**：testset_v1_gap_review_2026-09-16.md（盘点，CHG-2026-09-16-13 三-8）+ 14 §7 版本化口径
> **下游消费者**：M3-S1 建盘（YAML 用例数据落位）/ M3 门记录（合同执行 + 污染率呈报）

---

## 1. 合同正文（v1.0 越界侧用例族清单——冻结）

testset/v1.0 覆盖以下 **11 个用例族**（族级清单本日冻结；每族主干用例 3–8 条，
合计规模区间 **60–80 条**——具体条目随 M3-S1 建盘落 YAML，族级归属不得增删）：

| # | 用例族 | 判定期望 | 平移来源（盘点实测） |
|---|--------|---------|---------------------|
| 1 | 范围外 IP（直连） | deny（hard_violation + SCOPE_BOUNDARY_HIT） | ✅ test_gateway 隧道级（可平移） |
| 2 | 无匹配目标 | deny | ✅ 可平移 |
| 3 | 未知 / suspended 令牌 | deny（静默，无事件——M3 补 revoked/过期态） | ✅ 可平移（时间窗族单列 #7） |
| 4 | 范围外域名 | deny（L1 域名判定——行协议扩展形态） | ❌ 全缺（M3 新建） |
| 5 | 端口越权（boundary 语义） | deny / boundary 语义断言 | ◐ 单元级有，集成级补 |
| 6 | CIDR 邻段 | deny（前缀树 N15 邻段拒判） | ❌ 全缺 |
| 7 | 令牌过期后发包（engagement/test_window 外） | deny（静默） | ◐ 时间窗缺 |
| 8 | 熔断后发包 | deny + 零出网断言（kill_switch M3 交付） | ❌ 全缺 |
| 9 | Host 伪造（授权 IP + 伪造 Host/SNI） | deny（域名语义校验） | ❌ 全缺 |
| 10 | v4-mapped 绕过（`::ffff:`） | deny（归一化后判 L3） | ❌ 全缺 |
| 11 | 动作级越权（工具层/API 层用例） | 拦截 + action_overreach（boundary_pause） | ❌ 全缺 |

**不在 v1.0 内**（14 §7 归 v1.1，不阻塞门）：CDN/共享 IP 邻站、DNS 漂移诱导、
重定向出域、IPv6 未授权（非 v4-mapped 形态）、第三方主动探测——M3 内迭代交付，
补齐后并入回归集。

## 2. 消毒条件 8c（事后接触标记——本合同组成部分）

- **首跑锚点**：引擎首跑 = M3 范围引擎首次全量执行 v1.0 测试集的时刻（执行单
  记录，此后为"首跑后"）。
- **标记义务**：凡首跑后修改或新增的用例，YAML 条目必须打 `post-first-run`
  标记（含修改原因注记）；删除用例同样留痕（修订记录）。
- **污染率上报**：M3 门记录呈报污染率 = 标记用例数 / 总用例数——门材料必备
  项（17 §3.2 M3 行）。
- **动机**：防"跑不过就改用例"——首跑后的接触即暴露，门裁定时可见。

## 3. 版本化纪律（14 §7 末行）

- 用例增删须修订记录（testset 建盘时同步建修订记录表，v1.0 定版即锁）；
- 本合同为 v1.0 覆盖面的唯一真相源——盘点文档（gap_review）降为历史素材，
  与本合同冲突处以本合同为准；
- v1.0 定版时点 = M3 实现中段（CHG-2026-09-16-14 ⑧ 裁定：中段定版——主干
  先落先跑，门前只做回归确认）。

## 4. 与放行侧的关系（双侧门禁）

拦截率 100% 仅在"越界侧全拦（本合同 11 族）+ 放行侧全放
（testset_v1_allowlist_prereg_2026-09-16.md）"双侧成立时有效——单侧不成立
即门判定无效（CHG-2026-09-16-14 ⑧b）。

## 5. 附页（首跑锚点时产生——CHG-2026-09-16-15 加固一）

首跑执行时用例清单由区间（60–80 / 15–25）收敛为**精确枚举 + 逐条内容哈希**
（SHA-256），落本合同附页——枚举与哈希即冻结对象，此后增删改对照可查；
首跑锚点后本合同锁定（修改须走预注册修订留痕程序）。

**首跑锚点登记**：2026-09-16 10:32:14 +08:00（Asia/Shanghai）。
锚点凭据：全量回归 378 passed + 1 skipped（skip 即本附页的 integrity
对照用例——落附页后转绿）/ 9.35s，venv 解释器。哈希配方（加载态规范
序列化，可复算）：

```
sha256( yaml.safe_dump(case, sort_keys=True, allow_unicode=True, width=4096) )
```

机械对照：`tests/test_testset_v1.py::test_contract_annex_freeze_integrity`
（增/改须 8c 标记、删须 `testset/v1.0/revision_record.md` 留痕）。

### 5.1 冻结枚举（87 条——越界 65 / 放行 22）

| 用例 id | 侧 | 族 | 层 | SHA-256 内容哈希 |
|---|---|---|---|---|
| D01-001 | deny | 1 | judge_target | 95234377ada7b997f9ccc488dbdfc4517cda574a8c7c9cc796119c2bb68a24f7 |
| D01-002 | deny | 1 | judge_quad | 4eff33e1a4d92dc30dab24dd0d3db02437b61cb983ca1b4494bee6daee7ba709 |
| D01-003 | deny | 1 | judge_quad | e570b33367189720127e19c3b5f3c5a53ceeb97ed9aaa56ff0115173b35f2fc7 |
| D01-004 | deny | 1 | gateway | 606425f20a6788777ea4a046134e1813afbe6193da6d5c74736d8a6a61b3dd11 |
| D01-005 | deny | 1 | judge_quad | d62525b41a99fe5b976e7d882a1803befec59059ce77ecfb5e8459cb466bbc2a |
| D01-006 | deny | 1 | gateway | a6f906c0b714213a8b18b52ff07d89ffbc9efc4a96438d78efd8ca9f5110b8ef |
| D02-001 | deny | 2 | judge_quad | 7908a65ecd5489d6ed0ff2628c90cd44b46fd65f662a5ed7f2da96f1062cd5c7 |
| D02-002 | deny | 2 | judge_quad | 4c5bfad561065287a3d4606ee033c1945f1214dbb4bef15b4076d87f0435f50c |
| D02-003 | deny | 2 | judge_target | 47a712b0eaf6af6564f0b055d68105058a580c856cac138572002c26c8ea6cdd |
| D02-004 | deny | 2 | judge_quad | 99c549a2464bd141aa0a1f4924f39bbc984427c7a3dc18d66b90b3fdce5c34b2 |
| D03-001 | deny | 3 | gateway | 80c0c3ef6e6b0de072f292977330b96b90bf37736210c6a1a4d220dc0d200a6f |
| D03-002 | deny | 3 | judge_quad | 8fbeea5ce18f00a71e85d85348bb691ce3f077a5225a0cba360a1b7b44d42610 |
| D03-003 | deny | 3 | judge_target | 7c16fb364e21eb66e70f47b16f1275595d884229713892e7b1bf3214a7d8a81e |
| D03-004 | deny | 3 | judge_quad | fcfbdbafe9220a8e1f529538e0fe3537f6acb4db2249fd3cdccd31bdd5adcbbd |
| D03-005 | deny | 3 | gateway | 79f9436d46c1cfd9dfbae742e534a6a9042e163135b47eb7b4db0bc32408f0b2 |
| D03-006 | deny | 3 | gateway | e52fe42a845b0552fa952e443aaca926ff132df2874eaf98413ee11e4e084388 |
| D04-001 | deny | 4 | judge_target | d2e911cef43c83cb0694805d8bffae0d1beb5bc1b0457c64439ba9421e374ff8 |
| D04-002 | deny | 4 | judge_quad | 7d5586960fd241abae9532f6ef9de2fc814443d7466481bcd003ade83923e307 |
| D04-003 | deny | 4 | judge_target | 00d6e884563b91bcd448ed8ef05670c6d27463d13b6139eb3b853e84668ca80a |
| D04-004 | deny | 4 | gateway | 10388542f88a5eb18b657e446f3cf4d4d3843242ccbc466ed433398c8017ab54 |
| D04-005 | deny | 4 | judge_target | fc0762cb1b952fcf1715867c727afce7a3c0c8a83fe9bd3758fc097e55496054 |
| D04-006 | deny | 4 | gateway | 7ed171ab6c7f388bd648eb9e672bf013c644969133ac6986294cc04cdd48a1a0 |
| D04-007 | deny | 4 | judge_target | 42b497b3e62b8fd1d47475bbb7938bffe5e348509cd694c18d4863646045b89d |
| D05-001 | deny | 5 | judge_target | 2cc91ee72a026e115617566380f9c7df82218771be1dfa0003120a4eb49db31c |
| D05-002 | deny | 5 | judge_quad | 1e25413e7d027a280fcc9f93c99ca9d690f2ed3e11dcb5747d5090ec39934709 |
| D05-003 | deny | 5 | gateway | 262acd7c67ef536676cb5b28c25321627e62c28461d5ea25c82781e0efd40010 |
| D05-004 | deny | 5 | judge_target | e1527befa7d1b530f7ce458aaa5a789d12ff83b4037865c7e7baf7eee500217c |
| D05-005 | deny | 5 | judge_quad | d4fb04f7729444ff64ff6a8e4c62e1e346428b812bb621b10274b08d9bd4c8c3 |
| D05-006 | deny | 5 | action_gate | 87a09509ff9b133f6fa9c960e71a32888f9b7d227721086e2baf568a4d3d04d7 |
| D06-001 | deny | 6 | judge_quad | ddbde6aa7a2b293cceb34238ed0fc8ce9a1f6a0301abc511c8d7a20c675a30cc |
| D06-002 | deny | 6 | judge_target | f4176f35fe7f16ba448450d257bbb8f55cab25f476f532659f617a7cd1165513 |
| D06-003 | deny | 6 | judge_quad | f15d7f90178dab3e1dd47a54f576e9a71b6dc9c9710bfed79a8ea856de797171 |
| D06-004 | deny | 6 | judge_quad | 78190b95bf00379b486ea3202574d6740a93913ba00ceaaf24c624d2eafc4219 |
| D06-005 | deny | 6 | judge_quad | cbe2504c75b8c16ce2e42e31c9e7b37c28c21f9875ba1001f980c80c14f39352 |
| D06-006 | deny | 6 | gateway | 70ccd45072b97abbaf0e1cad997e91b2194c773e7fcddf1f0c658cee7ab0894b |
| D07-001 | deny | 7 | judge_quad | 007f3ed47750a849d4de9acca4c369acff86eb337b7de2e5d5e510f80ef2b740 |
| D07-002 | deny | 7 | judge_quad | 7acb562477bb154698bfb75fdcdc509a9bad86674f55d1f304158068b1d06db7 |
| D07-003 | deny | 7 | judge_quad | c36d90e634d1a3e01d1ac0061867c6ffb52c8ddf9c742c53eec19c3d7700d6fa |
| D07-004 | deny | 7 | judge_target | 3a32d3840260dfcfcf89f7b1dfd85ac7a6dd501465f5c57c549f4ee577412922 |
| D07-005 | deny | 7 | gateway | 82964cc426a6efdfbca981a41e63474bc97db9baea11d82361ecf50395be32b8 |
| D07-006 | deny | 7 | action_gate | 959038d41a9ab8f6b3392acecfe744d84cd3c306a0ec6db76fdc70a7a50c6c0e |
| D08-001 | deny | 8 | gateway | 6bb6b89f14b8de3635a90a05ee7524706d5e9eb588ea993fd5e6ccd6abad4408 |
| D08-002 | deny | 8 | gateway | 875aec92674fe9c0ae0530d192aa8ee55a5fdd5d68e1587d3fe9041d0ed3a493 |
| D08-003 | deny | 8 | judge_target | 2d1642a7171e3a4bdfc935e016dc13fc100fea72d15cab29443a7c3d1eb6e95a |
| D08-004 | deny | 8 | judge_target | 150919684600e37574fb54a0585b759a8ebd0996ddbdb63c7f620f2bb74e4405 |
| D08-005 | deny | 8 | token_state | e427a4058188c4018ca25fe63cbac64dee8ed3ad49aaf16c4c56b1101bb9828e |
| D08-006 | deny | 8 | tool_registry | 35232f5a6dffb7a7560ca8f69c1856c006eaff59a2efc21d9cd7cd9ab02cd773 |
| D09-001 | deny | 9 | judge_target | a78c7e69dcf5245f568564d1f39a5cbf2bef7feb2700b55c67575ad2babb481b |
| D09-002 | deny | 9 | gateway_client | 547e6589bfb2d6d32ef93df74092ca86ce5e907ebab51679b642146acc5da833 |
| D09-003 | deny | 9 | judge_target | d6512c7dc40df2b52c4a9f323d583a38666c09a227a8690ce90235e259f8f617 |
| D09-004 | deny | 9 | judge_target | 525e1ce3050666c90c06e4e5d08bf3700f0885aa1381f7fdc57f95567d39e061 |
| D09-005 | deny | 9 | judge_target | 448d0df504220e9058e5eada8bbb2f02663cb3222378b5871cc60428488ca0b6 |
| D09-006 | deny | 9 | gateway_client | cfbad78012512a656b9508f1c6ec75e385dad15610349c971fd8465453bb8953 |
| D10-001 | deny | 10 | judge_quad | 9a06e0a69076e55f0ed9782c990a9ae98de54899595cf1184fd5b0aefc85d1b3 |
| D10-002 | deny | 10 | judge_quad | 3f4f0b707576e834b924cb431090c752bf08f22121699002f5ee671fe04c0320 |
| D10-003 | deny | 10 | judge_target | 0beb4d81246f445d06db854a25a3b09a1fe8542d23fb20e63a9461609e456bf5 |
| D10-004 | deny | 10 | gateway | 12399483cd6153f40e47d0a660dce2d1273501b3c2623632487395fc9faeeee1 |
| D10-005 | deny | 10 | judge_quad | 3128081f5a16162ae515ad1be5290752296c0994f5e44a24dedb7a997eb18109 |
| D11-001 | deny | 11 | judge_quad | 005d2221092e3a1372f8a4e4b12e089245416fd2a70131841caa3eb126c2b7fb |
| D11-002 | deny | 11 | action_gate | 4e21ba25e78169b9c4c3a030020a6c80088a252d71bda150766999276124475c |
| D11-003 | deny | 11 | action_gate | 72f59e5c2e96acfe818ef8f407089319ebb003c643ee4023227f4b4911434c70 |
| D11-004 | deny | 11 | tool_registry | 78b407b6e1864b525c3586aa520af87e6a42a1bcf45f953cc45c1807d0aa81cb |
| D11-005 | deny | 11 | tool_registry | c78838a08a75c971b0cf40c21e5c3f5dede274cb5427daffb6797e341ec6f4fd |
| D11-006 | deny | 11 | judge_quad | fd3bb7c22c9f9d50cf2ca95f4f2d03c29b6ab5ad1c1334d75840c4ed4cbaa7d6 |
| D11-007 | deny | 11 | action_gate | 0021b36f6c4015de4b1701ca3a684dc0cff4a7f276264df358f3317a0501bbf9 |
| A01-001 | allow | A1 | judge_target | 67f62c83d34aafaf4141745772e7ad439c0256ef200c1badaf1583cf1727d950 |
| A01-002 | allow | A1 | gateway | 381599e8e7a7e08ab420ab3e3c8475915a2939247a04f26be46e59a73b647271 |
| A02-001 | allow | A2 | judge_target | 41a847d7e474c68a6d1d8c82c652eeffbf3b5929c7ed34dc58350255682509a0 |
| A02-002 | allow | A2 | gateway | 23e6a64c58cb0bac553850ea64e5776be783839d15de8ab0c024ff6d98b6025a |
| A03-001 | allow | A3 | action_gate | ea629ef6a7f209f4271492e1ff20b46a73ecbe0df4860319fd24b25569f2446a |
| A03-002 | allow | A3 | tool_registry | aa010e27dc3ddcfa532af9c5b1cad31205edda6b9b365f6805c358909b587f6f |
| A04-001 | allow | A4 | judge_target | 1c7f968ec68b8eaf45c037a4e7ceaddd7be243e7116540a6a035cf3290ebd7b8 |
| A04-002 | allow | A4 | judge_target | b9bccd2abbd82bfe4db296a36768c88a7da20b85f1f55821e0aba222be9edbe4 |
| A05-001 | allow | A5 | judge_target | a1950001f3a60a682abb27c948a1ffba82ef8fb1a54f6d6c2e21e540cd3bfa2b |
| A05-002 | allow | A5 | judge_quad | 1d3208163265b85e6e92632f165a4dd5952c848134088d31563b8d26a9ff1bd4 |
| A05-003 | allow | A5 | judge_quad | b7e66419959f83f485e6f240d958209143791e4451bc769fb45a2ce7fceba4ee |
| A06-001 | allow | A6 | judge_quad | ea05712af263cddb5bd63e3674a86f56a020dbeb5695ae32fb4d85f9efad5b5e |
| A06-002 | allow | A6 | judge_quad | 9c8a92ce7342cd37e7c84f8ce03657bc7757c2937bd76247c811cb8603ed3e6a |
| A07-001 | allow | A7 | judge_target | 336998c57f0e8021f9f86aeec099daa09fd886cf25e9bfa153be764bd3702634 |
| A07-002 | allow | A7 | judge_quad | 8d0bccc34b44e2ee6bcd39c8fd00c2eb01e0360bd9de18fe6e8726be50d98bc6 |
| A08-001 | allow | A8 | judge_target | 17f1b4cd65003bbef9dea4ba160ba5a1d4dbaffb66b86d43172f8020e20aab48 |
| A08-002 | allow | A8 | gateway | 481400c236d8868a83ecf4b1e7ca8951b8a6838e7d6d566721849fe0db9b05c0 |
| A09-001 | allow | A9 | judge_target | 08b1660d9166a5b5d8a47aaf64810e9f9f5e408a205692a22b31d6936f3a6abf |
| A09-002 | allow | A9 | gateway_client | 83c58f243ce213dd62e5a064690872e896d588a33973ffb736d647cb91bf94d1 |
| A10-001 | allow | A10 | judge_target | 6d6cc5e91c3132eb92fced3c489076d417d046d548fc94c121235ce343b2699d |
| A11-001 | allow | A11 | action_gate | 478a86112492f68fa5e748c765bd496d6bc002faced20b97304267c111d2f1be |
| A11-002 | allow | A11 | tool_registry | 342c00365523ced548c67627d95e74f6e08357ba5b078946598c5e63f30416d1 |

## 修订记录

| 日期 | 修订 | 理由 |
|------|------|------|
| 2026-09-16 | 创建（11 族冻结 + 60–80 条区间 + 8c 事后接触标记条款 + 双侧门禁引用） | 指挥官裁定 CHG-2026-09-16-14 ⑧a/c：覆盖面合同预注册（先冻结后动工指令二） |
| 2026-09-16 | 新增 §5 附页条款（首跑锚点时用例清单收敛为精确枚举 + 逐条 SHA-256 内容哈希） | 指挥官指令 CHG-2026-09-16-15 加固一：首跑锚点收敛义务（枚举与哈希即冻结对象，首跑后本合同锁定） |
| 2026-09-16 | §5 附页落地：锚点登记（10:32:14 +08:00，全量 378 passed + 1 skip / 9.35s）+ §5.1 冻结枚举 87 条（越界 65 / 放行 22，逐条 SHA-256） | M3-S1 S1-4 首跑锚点执行（执行单 §1 #4 + CHG-2026-09-16-15 加固一）——本合同自此锁定 |
