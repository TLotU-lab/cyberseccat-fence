# testset/v1.0 修订记录表（M3-S1 步骤 S1-4 建盘）

上游冻结对象（族级清单不得增删）：
- 越界侧 11 族：`tests/audit/testset_v1_coverage_contract_2026-09-16.md` §1
- 放行侧 A1–A11：`tests/audit/testset_v1_allowlist_prereg_2026-09-16.md` §1

修订纪律（覆盖合同 §2 8c 条款）：
- 首跑锚点后修改/新增用例：`cases.yaml` 内打 `post_first_run: true` + `post_reason`
- 删除用例：本表留痕（机械对照：`tests/test_testset_v1.py::test_contract_annex_freeze_integrity`）
- 首跑锚点时刻与冻结枚举：覆盖合同 §5 附页（CHG-2026-09-16-15 加固一）

| 序号 | 日期 | 事项 | 明细 | 理由/依据 |
|---|---|---|---|---|
| 1 | 2026-09-16 | 建盘 | 越界 65 条（F1–F11 每族 3–8 主干）+ 放行 22 条（A1–A11 每族 1–3）；平移 `tests/test_gateway.py` 既有用例 8 条（D01-004 / D03-001 / D03-005 / D04-004 / D04-006 / D05-003 / A01-002 / A02-002，`migrated_from` 精确标注）；建盘时点全部用例为首跑前（无 8c 标记） | M3-S1 执行单 §1 #4（CHG-2026-09-16-14 ⑧） |

> 平移 8 条的源用例保留在 `tests/test_gateway.py` 不删除（平移为覆盖合同补强，非搬走）。
