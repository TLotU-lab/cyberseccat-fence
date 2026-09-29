"""Fence 标准适配层（CHG-2026-09-24-42 起；CHG-2026-09-24-43 扩三模块）。

定位（《CyberSecCat Fence · 最终版 v1.1》§0/§7）：
- 对齐 IETF signed-receipt 草案家族的**适配视图**——不发明格式、不改本实现判定语义；
- 本实现自有 schema（blackboard）→ 逐条签名回执（receipts）→ 链头断言（head assertion）；
- 存证外化三件（CHG-43，对齐 draft-marques -08 §9/§10/§5.4）：Audit Pack 生成器
  + 独立 Verifier（双模式：零依赖非签名检查 / 签名校验——唯一第三方依赖 =
  cryptography）+ OpenTimestamps 时间锚。

模块地图：
- jcs.py            A2：RFC 8785 JCS 规范化（只管被签字节——legacy `_canon` 零变更）
- receipts.py       A1+A4：Ed25519 逐条签名 + sahu 传输字节链链接 + chain head assertion
- ots_anchor.py     A7：OpenTimestamps 时间锚（真实 calendar 提交 + 结构校验 + 7 天 bound）
- bundle.py         A5：Audit Pack 生成器（-08 §9 八项组成 + manifest 签名 + SELF_CHECK 接线）
- verify_bundle.py  A6：独立 Verifier（双模式 + 判定四级 PASS/WARN/PARTIAL/FAIL + per-axis 不折叠）
"""
