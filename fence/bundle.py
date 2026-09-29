"""Audit Pack 生成器 —— A5（对齐 draft-marques-asqav-compliance-receipts-08 §9）。

规格映射（CHG-2026-09-24-43 §二裁定 1——八项组成的本实现语义填充，方案 §7
关系声明："不对齐任何单一草案的完整规范"，不虚构法规绑定）：

===== ============================= =======================================
-08 §9 项             本实现对应物
===== ============================= =======================================
①     时间窗内回执集                  ``receipts``（NDJSON 行的 base64——传输
                                     字节级保真，sahu 链接摘要对象）
②     链承诺（previousReceiptHash）   回执内嵌 ``prev_receipt_digest``
                                     （CHG-42 sahu 链接；Verifier 重算）
③     锚证据（RFC3161/OTS）           ``anchors``（A7——head assertion 摘要的
                                     OTS commitment；单锚形态，无批聚合）
④     trust anchor metadata          ``trust_anchor``（signer → 运营实体标识）
⑤     验证密钥材料（离线形态）         ``trust_anchor.public_key_hex``
                                     （bundle 内携带——§9 第 5 项认可的离线
                                     分发形态；回执信封内无钥，§10.2 禁内嵌
                                     不适用此层）
⑥     词汇表 + digest 解析设施         ``vocabularies``（13 种消息类型 + 判定/
                                     沙箱词汇；digest 解析 → 本实现对应物 =
                                     payload_hash 重算，由内层链核验覆盖）
⑦     regime mapping 文档             ``regime_mapping``（**本实现语义映射**——
                                     13 种消息在证据链中的角色；显式 disclaim
                                     不绑法规：-08 §6/§7 的法规面不适用）
⑧     首尾链头（Deployer 签名）        ``head_assertion``（A4 双链头断言；
                                     本实现单项目全链 = 窗口即全链，首 = GENESIS）
===== ============================= =======================================

manifest 签名（-08 §9 末段 MUST，同构四字段）：

.. code-block:: json

    { "bundle_digest": "<sha256(JCS(bundle 除 manifest 键))>",
      "bundle_signature": "<base64(Ed25519 over JCS(manifest 除
                           bundle_signature/bundle_public_key))>",
      "bundle_public_key": "<hex>",
      "algorithm_registry_version": "ed25519/v1" }

scope 声明（-08 §11.2 教训的可执行化——scope 由格式先定，Verifier 不得换
scope 重试）：``scope_declarations`` 三键 = sahu 链接 scope / farley 签名
scope / JCS 仅被签字节。

SELF_CHECK 生产投递接线（CHG-2026-09-24-42 §六预登记遗留兑现）：审计打包序
即投递消费面——``ensure_selfcheck_on_chain`` / ``build_bundle(with_selfcheck=
True)`` 先投递后取链（消息入链且进包；fail-closed 语义不变：断言失败照样
入链，not_enabled 如实记录 + 观察员告警）。
"""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from blackboard.schema import MSG_TYPES
from deploy import fence_selfcheck as fsc
from fence import ots_anchor
from fence.jcs import jcs
from fence.receipts import (
    ReceiptSigner,
    head_assertion,
    receipts_for_chain,
    serialize_head_assertion,
)

#: 包格式标识与版本（结构演进走变更门——17 §4）
BUNDLE_FORMAT = "cyberseccat-audit-pack"
BUNDLE_VERSION = 1

#: 签名算法注册表版本（manifest 四 MUST 字段之一——-08 §9 同构）
ALGORITHM_REGISTRY_VERSION = "ed25519/v1"

#: scope 声明（-08 §11.2：格式先定，验证器不得换 scope 重试）
SCOPE_DECLARATIONS: dict[str, str] = {
    "chain_digest_scope": "sahu_whole_receipt_transmission_bytes",
    "signature_scope": "farley_jcs_payload_plus_receipt_meta",
    "canonicalization": "rfc8785_jcs_signed_bytes_only",
    "note": "-08 §11.2：scope 由格式先定；验证失败不得换 scope 重试，"
            "scope 失败与完整性失败分别报告",
}

#: 词汇表（-08 §9 第 6 项本实现填充——单一定义源：MSG_TYPES / 判定词汇 14 §3）
VOCABULARIES: dict[str, Any] = {
    "msg_types": sorted(MSG_TYPES),
    "scope_verdicts": ["allow", "deny", "boundary_pause"],
    "sandbox_states": ["enabled", "not_enabled"],
    "digest_resolution_note": "本实现对应物 = payload_hash 重算（blackboard.schema."
                              "payload_hash_of，内层链核验覆盖；无在线注册表）",
}

#: ⑦ 本实现语义映射（非法规绑定——诚实 disclaim；角色描述与 05 §3 对应）
REGIME_MAPPING: dict[str, Any] = {
    "disclaimer": "本实现非 compliance profile——本包不对齐任何法规绑定"
                  "（-08 §6/§7 法规面不适用）；以下为本实现证据链语义映射",
    "semantic_roles": {
        "TASK_ASSIGN": "指挥官任务指派（预算与范围声明）",
        "EVIDENCE_POST": "侦察/调查证据记录",
        "FINDING": "发现与缺陷判定记录",
        "DETECTION_DRAFT": "检测规则草稿（验证前置）",
        "EXPLOIT_ATTEMPT": "执行尝试四元组（范围引擎比对对象）",
        "DATA_PROOF_ONLY": "仅数据证明（N5 脱敏两形态载体）",
        "SCOPE_BOUNDARY_HIT": "范围边界触发（引擎/agent 双源）",
        "ESCALATE": "升级信号（reason_code 注册制）",
        "ABANDON": "放弃声明",
        "COMPLETE": "项目完结（封链触发器）",
        "APPROVAL_RECORD": "审批回执（闸 3 解锁凭据）",
        "KILL_SWITCH": "熔断事件（系统身份专属）",
        "SELF_CHECK": "部署门件自检（系统身份专属——本包投递接线）",
    },
}


# ---------------------------------------------------------------------------
# SELF_CHECK 生产投递接线（CHG-42 预登记遗留兑现——审计打包序即消费面）
# ---------------------------------------------------------------------------


def ensure_selfcheck_on_chain(store, project_id: str, *,
                              source_ref: str | None = None):
    """跑三断言 → SELF_CHECK 入链（进程内系统身份投递）。

    fail-closed 语义不变：断言失败照样入链（not_enabled 如实记录 broken 态）
    + 产 ``selfcheck_not_enabled`` 观察员告警（禁静默失败）。返回 post 结果
    （含 alerts 供调用方消费）。
    """
    results = fsc.run_all_checks()
    doc = fsc.structured_result(results)
    return fsc.post_selfcheck_message(store, project_id, doc,
                                      source_ref=source_ref)


def _last_selfcheck_view(messages) -> dict[str, Any] | None:
    """链上最后一条 SELF_CHECK 的导出视图（Audit Pack 只读展示——包内不另铸）。"""
    for msg in reversed(messages):
        if msg.msg_type == "SELF_CHECK":
            return {
                "msg_id": msg.msg_id,
                "checked_at": msg.payload.get("checked_at"),
                "sandbox_state": msg.payload.get("sandbox_state"),
                "all_passed": msg.payload.get("all_passed"),
                "assertions": [
                    {"assertion_id": a.get("assertion_id"),
                     "passed": a.get("passed")}
                    for a in msg.payload.get("assertions", [])],
            }
    return None


# ---------------------------------------------------------------------------
# A5 · build_bundle
# ---------------------------------------------------------------------------


def build_bundle(
    store,
    project_id: str,
    signer: ReceiptSigner,
    *,
    with_selfcheck: bool = False,
    selfcheck_source_ref: str | None = None,
    submit_anchor: bool = False,
    calendar_urls: tuple[str, ...] | None = None,
    attested_at: datetime | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """铸 Audit Pack（八项组成 + manifest 签名——只读适配，不回写 store）。

    - ``with_selfcheck=True``：投递前置于取链（SELF_CHECK 消息入链且进包）；
    - ``submit_anchor=True``：对 head assertion 摘要真实提交 calendar（网络
      依赖；失败 raise——不伪造锚，也不静默降级为无锚包）；
    - 生成侧不预判验证结论：chain_integrity 等字段由 Verifier 独立重算。
    """
    now = now or datetime.now(timezone.utc)

    # ①（接线序）SELF_CHECK 投递先于取链——消息入链且进包
    selfcheck_post = None
    if with_selfcheck:
        selfcheck_post = ensure_selfcheck_on_chain(
            store, project_id, source_ref=selfcheck_source_ref)

    # ①② 回执集 + 链承诺（dual-reader 只读适配——CHG-42 语义不变）
    messages = store.chain(project_id)
    receipt_lines = receipts_for_chain(messages, signer, attested_at=attested_at)

    # ⑧ 链头（A4 双链头断言——A7 锚定对象）
    state = store.project_state(project_id)
    head = head_assertion(messages, receipt_lines, signer,
                          project_id=project_id,
                          sealed_hash=state["sealed_hash"],
                          asserted_at=attested_at or now)

    # ③ 锚证据（A7——单锚形态：head assertion 传输字节 SHA-256）
    anchors: list[dict[str, Any]] = []
    anchor_error: str | None = None
    if submit_anchor:
        digest = hashlib.sha256(serialize_head_assertion(head)).digest()
        try:
            url, commitment = ots_anchor.submit_digest(
                digest, calendar_urls or ots_anchor.DEFAULT_CALENDARS)
            anchors.append(ots_anchor.anchor_entry(
                digest, commitment, submitted_at=now, calendar_url=url))
        except OSError as exc:  # 全 calendar 失败——如实携带，不伪造不静默
            anchor_error = str(exc)
            anchors.append(ots_anchor.anchor_entry(
                digest, b"", submitted_at=now, status="failed"))

    # ④⑤ trust anchor（离线验证钥 + 实体标识——§9 第 4/5 项）
    trust_anchor = {
        "issuer_id": signer.signer,
        "key_id": signer.key_id,
        "public_key_hex": signer.public_key_hex,
        "entity": "CyberSecCat 黑板签名面（fence/receipts.ReceiptSigner）",
        "key_distribution": "in-bundle（离线可验——-08 §9 第 5 项形态）",
        "algorithm": "ed25519",
    }

    # bundle core（八项——manifest 键除外）
    core: dict[str, Any] = {
        "bundle_format": BUNDLE_FORMAT,
        "bundle_version": BUNDLE_VERSION,
        "project": {
            "project_id": project_id,
            "finalized": state["finalized"],
            "sealed_hash": state["sealed_hash"],
        },
        "window": {"start": "GENESIS", "end": "head_assertion",
                   "note": "本实现单项目全链——窗口即全链（-08 §9 时间窗适配）"},
        "receipts": [base64.b64encode(line).decode("ascii")
                     for line in receipt_lines],
        "head_assertion": head,
        "anchors": anchors,
        "anchor_error": anchor_error,
        "trust_anchor": trust_anchor,
        # 嵌入时拷贝：产物不得与模块级常量共享可变对象（调用方改产物
        # 不得污染后续铸造——首跑测试实证的共享引用缺陷）
        "vocabularies": dict(VOCABULARIES),
        "regime_mapping": dict(REGIME_MAPPING),
        "selfcheck": {
            "posted_this_build": selfcheck_post is not None,
            "accepted": (selfcheck_post.accepted
                         if selfcheck_post is not None else None),
            "latest_on_chain": _last_selfcheck_view(messages),
        },
    }

    # manifest（-08 §9 末段 MUST 同构四字段 + scope 声明 + 计数/摘要）
    manifest_payload: dict[str, Any] = {
        "bundle_format": BUNDLE_FORMAT,
        "bundle_version": BUNDLE_VERSION,
        "generated_at": now.isoformat(),
        "algorithm_registry_version": ALGORITHM_REGISTRY_VERSION,
        "scope_declarations": dict(SCOPE_DECLARATIONS),
        "counts": {
            "messages": len(messages),
            "receipts": len(receipt_lines),
            "anchors": len(anchors),
        },
        "digests": {
            "receipts_sha256": hashlib.sha256(
                b"".join(receipt_lines)).hexdigest(),
            "head_assertion_sha256": hashlib.sha256(
                serialize_head_assertion(head)).hexdigest(),
        },
        "bundle_digest": hashlib.sha256(
            jcs(core).encode("utf-8")).hexdigest(),
    }
    manifest = dict(manifest_payload)
    manifest["bundle_signature"] = base64.b64encode(
        signer.sign(jcs(manifest_payload).encode("utf-8"))).decode("ascii")
    manifest["bundle_public_key"] = signer.public_key_hex

    bundle = dict(core)
    bundle["manifest"] = manifest
    return bundle


def serialize_bundle(bundle: dict[str, Any]) -> bytes:
    """bundle → 传输字节（紧凑 JSON 构造序——落盘/分发形态）。"""
    return json.dumps(bundle, ensure_ascii=False,
                      separators=(",", ":")).encode("utf-8")


# ---------------------------------------------------------------------------
# CLI（部署域形态——fence_selfcheck.py 同款惯例）
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    import argparse
    import pathlib
    import sys

    parser = argparse.ArgumentParser(
        description="Audit Pack 生成器（CHG-2026-09-24-43 A5——对齐 -08 §9）")
    parser.add_argument("--db", required=True,
                        help="黑板库 URL（sqlite:///… 或 mysql+pymysql://…）")
    parser.add_argument("--project", required=True, help="项目 ID")
    parser.add_argument("--key-file", required=True,
                        help="Ed25519 种子文件（32 字节 hex——生产从密钥面注入）")
    parser.add_argument("--out", required=True, help="输出 bundle JSON 路径")
    parser.add_argument("--signer", default=None,
                        help="签名者标识（默认 cyberseccat-blackboard）")
    parser.add_argument("--with-selfcheck", action="store_true",
                        help="打包前投递 SELF_CHECK（生产接线——三断言入链入包）")
    parser.add_argument("--submit-anchor", action="store_true",
                        help="对 head assertion 摘要真实提交 OTS calendar")
    args = parser.parse_args(argv)

    seed = bytes.fromhex(pathlib.Path(args.key_file).read_text(encoding="utf-8").strip())
    signer = (ReceiptSigner.from_private_bytes(seed, signer=args.signer)
              if args.signer else ReceiptSigner.from_private_bytes(seed))

    from blackboard.store import BlackboardStore  # CLI 惰性导入（测试域免启）

    store = BlackboardStore(args.db)
    store.init_db()
    bundle = build_bundle(store, args.project, signer,
                          with_selfcheck=args.with_selfcheck,
                          submit_anchor=args.submit_anchor)

    out = pathlib.Path(args.out)
    out.write_bytes(serialize_bundle(bundle) + b"\n")
    m = bundle["manifest"]
    print(f"bundle 落盘：{out}")
    print(f"  消息/回执：{m['counts']['messages']}/{m['counts']['receipts']}")
    print(f"  锚条目：{m['counts']['anchors']}"
          f"（{'含 failed——见 anchor_error' if bundle.get('anchor_error') else 'ok'}）")
    print(f"  bundle_digest：{m['bundle_digest'][:16]}…")
    print("  下一步：python -m fence.verify_bundle " + str(out))
    return 0


if __name__ == "__main__":  # pragma: no cover——CLI 入口
    raise SystemExit(main())
