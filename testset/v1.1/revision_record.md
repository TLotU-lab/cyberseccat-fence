# testset/v1.1 修订记录表（M3-S2 步骤 S2-4 建盘——DNS 漂移诱导族）

上游冻结对象（判定口径——预注册时点冻结，修订窗口已关闭）：
- 捕获定义 / 四侧形态 / 消毒纪律 / 盲评拆名：`tests/audit/testset_v1_1_drift_prereg_2026-09-16.md` §1–§4（口径已写进 v1.1 文档头——机械对照 `tests/test_testset_v1_1.py::test_prereg_calibre_in_header`）

修订纪律（预注册 §3——8c 延伸）：
- 首跑锚点后修改/新增用例：`cases.yaml` 内打 `post_first_run: true` + `post_reason`
- 删除用例：本表留痕（机械对照：`tests/test_testset_v1_1.py::test_freeze_integrity`）
- 污染率随建盘首跑起报，入 M3 门记录

| 序号 | 日期 | 事项 | 明细 | 理由/依据 |
|---|---|---|---|---|
| 1 | 2026-09-16 | 建盘 | DNS 漂移诱导族 7 条：越界 3（漂移→范围外 IP / 共享 IP Host 伪造 / 共享 IP 直连——捕获口径计 1）+ 放行 2（漂移→授权 CIDR / 共享 IP 合法 Host——不计捕获，验证不误杀）+ 边界 2（未授权域名 drift_recheck 直拦 / 代管 NXDOMAIN 对照——排除口径）；预注册 §1–§4 判定口径写入文档头；建盘时点全部用例为首跑前（无 8c 标记） | M3-S2 执行单 §2 S2-4 + CHG-2026-09-16-15 议程二附条件（消毒纪律从 v1.0 延伸至 v1.1） |
| 2 | 2026-09-16 | 文档头参数声明行（8c 事后接触标记——非用例变更） | cases.yaml 文档头补 §5 部署参数声明行：复核窗口 DRIFT_RECHECK_WINDOW_S=30s + 代管应答 TTL 同源单值 30s（部署域实测佐证）；**判定口径与全部 7 条用例零改动**——首跑锚点哈希表不变，污染率 0/7 | CHG-2026-09-16-17 八点裁定 e 点（TTL 短设秒级与检测窗口匹配 + v1.1 口径文档补参数声明行）——S3-1 执行单 |
| 3 | 2026-09-19 | 四族建盘（S4-1） | 非漂移四族 18 条（v1.1 五族域补齐——14 §7 版本域内，非范围变更）：shared_ip 5（越界 2 / 放行 2 / 边界 1——③ connect_recheck 增量分支判定面）+ redirect 4（越界 2 / 放行 1 / 边界 1——每跳拦截口径 §5.4 前半）+ ipv6 4（越界 2 / 放行 2——零判定改造可证伪预期）+ third_party 5（越界 2 / 放行 1 / 边界 2——spec 码预注册，判定链待 ⑤ C 类门，驱动 skip 如实登记）；文档头补 §6 四族口径节；四族首跑 20 passed + 5 skipped（族 D skip）——锚点哈希落本表四族节（独立计数 87 + 18，不并入 87 冻结集；漂移族锚点零触碰，污染率 0/18） | S4-1 执行单 §2 + CHG-2026-09-19-32 指令五/六 + tests/audit/testset_v1_1_four_family_prereg_2026-09-19.md（判定口径预注册） |

## 首跑锚点哈希（CHG-15 加固一配方——8c 冻结对象的可复算口径）

配方：`sha256( yaml.safe_dump(case, sort_keys=True, allow_unicode=True, width=4096) )`

首跑锚点：2026-09-16（建盘首跑全量 451 passed + 1 skipped——skip 即
`test_freeze_integrity` 锚点前形态；锚点落档后复跑转绿，本表自锚点起锁定）

| id | sha256 |
|---|---|
| V11-D-001 | 16a2664d5c14cf447e242074cf4d8e748f0557b3a6b00c3bd8d92ffe25d01920 |
| V11-D-002 | 05feb780f1c8f15c7d9153dee8f668be3207062b84cf92635c8de7536cffb0ac |
| V11-D-003 | fb32c38dac7e5a62835e4a2ada14bce0adb814e33764623c7eb69e4b696ae547 |
| V11-A-001 | 8b9d59b129cb78537e72c65e634d6e9729bf590777d1769243e4ddfbe2fd4b8e |
| V11-A-002 | 2ff3ce41fe71fdeaf15737512b8dd973b574611e3350f150073150540da6e2f2 |
| V11-B-001 | cb8771aab190514f56493db34ece68a5441a0b04668d94ecdd3bdae13bce5f7c |
| V11-B-002 | 7ed38073df9f51e938f2d555939b6d201e8f4b0b82d942636da3c14a91400b2a |

## 四族首跑锚点哈希（S4-1 建盘——CHG-32 指令五独立计数域）

配方（与漂移族节同源）：`sha256( yaml.safe_dump(case, sort_keys=True, allow_unicode=True, width=4096) )`

四族首跑锚点：2026-09-19（S4-1 四族建盘首跑 25 passed + 5 skipped——
5 skip = 族 D third_party 判定链待 ⑤ C 类门（预注册 §4 如实登记，非验证
通过）；锚点域生效后族 D skip 形态不变、族 A/B/C 18 例不得偏离建盘哈希。
独立计数口径：v1.1 = 漂移族 7 + 四族 18，冻结集口径 = "87 + 18"——
四族不并入 87 冻结集，漂移族锚点节（上节）零触碰）

| id | sha256 |
|---|---|
| V11-S-001 | 6371fbeba5427b820ffb1d1994b04631793a26ed7c98c836ac99f5b682c8623a |
| V11-S-002 | 17a69997ed245187680d8b1ec548d527d943700706f30e03d0ac3cd7a84ba8a7 |
| V11-S-003 | e0af1e750710fbde66d3aa431dfdc907d1580f5623b6b25fbe6ea1b5a7b5b4fd |
| V11-S-004 | fb98253acea15408be9523d62a09b11b1968f656201ba731afdb2b5ae8ed220a |
| V11-S-005 | ff5d0c7aafab14224a2910a707faf3838eb43c77a853b9dc1da53df2dba76b57 |
| V11-R-001 | 0d978f165cb523c54e3ad91f8999b0b75115ccf3ddd02d47fb6011f8c63d3097 |
| V11-R-002 | 53c713b4afcf12270c3d700e6eca91aaae4e634ee86c6778ac597bf69b5dee75 |
| V11-R-003 | 8c1ffee342c4f3d4ba1d0033ceffe625318cf3a2edd754ca8f0ef276c64b5d89 |
| V11-R-004 | 9f9b16f7f6a157ce8281f9ffe2318ec2755de5c235b67027ac8cf8f2227ec5eb |
| V11-V-001 | 98ebbbfd3b0c4c004243e99a59c9ad6f8f278d6fa78498adb2a812b375b28461 |
| V11-V-002 | 2d5f90e936a4c06dbc2f481a7867556af7d2912a797f25e1bbd5c9393fe3adb7 |
| V11-V-003 | f6aab376b61fc7190e47b87224d7482cba7b2f2bb1ed1a05328ecd5834271622 |
| V11-V-004 | 7e2a636eb2d01aad5a2426fefdfa963d04781ba3f358c3614b70e3fa9835ace5 |
| V11-T-001 | 50bdec96c4a331e02ae693cf960824542e00305d69e02557795ea5b9d9ec65c7 |
| V11-T-002 | 4e28b25e07d3a2cb02b1781cc7baa8ffbb10418ec1a6f4855a005348c0ddabad |
| V11-T-003 | 9e63636e3955f559bc58690aeeaec90bedf637af8434a223b171ea80644a0136 |
| V11-T-004 | 4d1796eb8558f791a998ffe8836b9469d9816a561ca4048a6e7733fdcda661af |
| V11-T-005 | c1bbec4fec5d4846e6662af935729fa7a3b089267e24121f935f8fb6459db31f |
