"""独立 Verifier —— A6（双模式 + 判定四级 + per-axis 报告）。

规格来源（draft-marques-asqav-compliance-receipts-08，CHG-2026-09-24-43 §二）：
- §10.1 独立性：验证不依赖发行平台配合——纯本地文件验证，零网络、零账户；
- §10.2 强制检查九条的本实现逐条映射（见 CHECKS 表）；
- §10.4 per-axis 报告：轴独立，消费方显示前**不得折叠单布尔**；
- §11.2 scope 混淆：按 bundle 的 scope_declarations 验证，**失败不得换
  scope 重试**（实现层即单路径——无任何"换算法再试"分支）；
- §5.4 锚：pending 未超 7 天 bound → WARN（非 FAIL）；超 bound → FAIL；
  status 元数据不推导有效性（结构校验仅 magic bytes；密码学重验条件 =
  anchored 态，需 opentimestamps 库——依赖未引入，deferred 登记）。

判定四级（方案 §4.3 关键决定）：
- **FAIL**：任一已执行检查失败；
- **PARTIAL**：无失败但有未执行检查项（模式一的三项签名；或依赖缺失降级）；
- **WARN**：无失败无未执行，有非致命注意项（pending 锚未超 bound）；
- **PASS**：全部执行且全过（含锚已 anchored 且密码学重验通过——升级路径）。

模式语义：
- 模式一（``verify_signatures=False``）：零第三方依赖可跑（气隙环境）——
  全过 → **PARTIAL**（不报 PASS——三项签名 + 锚密码学重验未执行）；
- 模式二（默认）：逐条 Ed25519 + head assertion 签名 + bundle manifest 签名
  （cryptography——Verifier 唯一第三方依赖）；cryptography 缺失时自动降级
  为 deferred（→ PARTIAL，不假装验过）。

-08 §10.2 有、本实现无形态的检查项 → ``NOT_APPLICABLE`` 显式登记（不静默跳过）。

同源注记（单一定义源纪律的例外登记）：sahu 链接重算 / 内层链 / 签名 scope
的核验循环在本模块内联自含（模式一需要"只链不签"半边——fence.receipts
的组合形态不提供该粒度，且 receipts.py 为 CHG-42 冻结交付面不修改）；
测试域以"同一材料两法同判"交叉对照防漂移（test_ch43_verify）。
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from blackboard.schema import verify_chain
from fence.jcs import jcs
from fence.ots_anchor import check_structure, is_stale_pending
from fence.receipts import dict_as_message, serialize_head_assertion

#: 未来时间戳容忍（NTP 偏移量级；超出 = 可疑铸造）
SKEW_TOLERANCE = timedelta(minutes=5)

#: -08 §10.2 有、本实现无形态——显式登记（报告随附，不静默跳过）
NOT_APPLICABLE: dict[str, str] = {
    "expires_at_replay": "本实现载荷无 expires_at 字段（-08 §5.8 扩展不适用）",
    "external_registry_crosscheck": "-08 §10.3 可选项；本实现无 issuer_id 外部注册表形态",
    "anchor_rfc3161": "本实现未接入 RFC 3161 TSA（OTS 单锚形态）",
}

#: 检查项登记（名字即报告键；顺序 = 报告顺序）
CHECK_STRUCT = "bundle_structure"
CHECK_SCOPE = "scope_declarations"
CHECK_CHAIN_LINKAGE = "chain_linkage_sahu"
CHECK_INNER_CHAIN = "inner_legacy_chain"
CHECK_HEAD_RECOMPUTE = "head_assertion_recompute"
CHECK_MANIFEST_DIGEST = "bundle_manifest_digest"
CHECK_ANCHOR_STRUCT = "anchor_structure"
CHECK_ANCHOR_BOUND = "anchor_pending_bound"
CHECK_KEY_CONSISTENCY = "key_id_consistency"
CHECK_TIMESTAMP_SKEW = "timestamp_skew"
# 模式二
CHECK_RECEIPT_SIG = "receipt_signatures"
CHECK_HEAD_SIG = "head_assertion_signature"
CHECK_BUNDLE_SIG = "bundle_manifest_signature"
# 依赖受限
CHECK_ANCHOR_CRYPTO = "anchor_crypto_reverify"

_IN_SCOPE_KEYS = {
    "chain_digest_scope", "signature_scope", "canonicalization",
}


# ---------------------------------------------------------------------------
# 结果类型
# ---------------------------------------------------------------------------


@dataclass
class CheckFailure:
    """已执行检查的失败（含定位——负向实证的断言面）。"""

    check: str
    reason: str
    location: str | None = None


@dataclass
class VerifyReport:
    """验证报告（-08 §10.4 同构：轴独立不折叠 + 四列检查清单）。"""

    verdict: str  # PASS / WARN / PARTIAL / FAIL（display 词汇）
    # A′（CHG-2026-09-24-44 F1）：-08 §10.5 线上判定词汇——报告层增列，纯增量
    wire_verdict: str = ""  # 三值：verified / verified_keyed / unverified
    failure_class: str | None = None  # 独立轴双值：invalid / unverifiable（verified 时 None）
    hash_algo: str = ""  # 判别符：sha256（unkeyed）/ hmac-sha256（keyed）/ absent
    checks_passed: list[str] = field(default_factory=list)
    checks_failed: list[CheckFailure] = field(default_factory=list)
    checks_deferred_no_dep: list[dict[str, str]] = field(default_factory=list)
    checks_warned: list[dict[str, str]] = field(default_factory=list)
    axes: dict[str, bool | None] = field(default_factory=dict)
    not_applicable: dict[str, str] = field(default_factory=lambda: dict(NOT_APPLICABLE))
    counts: dict[str, int] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["checks_failed"] = [asdict(f) for f in self.checks_failed]
        return d

    def _finalize(self) -> "VerifyReport":
        if self.checks_failed:
            self.verdict = "FAIL"
        elif self.checks_deferred_no_dep:
            self.verdict = "PARTIAL"
        elif self.checks_warned:
            self.verdict = "WARN"
        else:
            self.verdict = "PASS"
        return self


def _derive_wire_fields(rep: VerifyReport, bundle: dict[str, Any]) -> None:
    """A′（CHG-2026-09-24-44 F1）：-08 §10.5 线上判定词汇报告层推导。

    硬约束（CHG-44 §2）：不触 receipts.py（bundle 层判别符 = W6 冻结面）；
    不改 _finalize 优先级；四级 display 词汇原样保留——§10.5 "the three-value
    verdict is authoritative wherever it conflicts with a display refinement"，
    故两套并报，冲突时以 wire 为准。

    映射（failure_class → wire verdict 对照表）：
    - FAIL → unverified / invalid；PARTIAL、WARN → unverified / unverifiable；
      PASS → verified（failure_class=None）
    - verified_keyed 在本实现形态下不可达：writer 全程 unkeyed sha256，无
      hmac-sha256 生产路径——非折叠，是无生产路径（§10.5 词汇表照登）。

    hash_algo 缺省（硬约束 4）：manifest.digests.receipts_sha256 在位
    （本仓 writer 单一定义源形态——bundle.py 铸造，字段名即 unkeyed sha256
    声明，可证明）→ sha256；外来 bundle 无此形态 → absent——不替别人
    假设算法。
    """
    mapping = {
        "FAIL": ("unverified", "invalid"),
        "PARTIAL": ("unverified", "unverifiable"),
        "WARN": ("unverified", "unverifiable"),
        "PASS": ("verified", None),
    }
    rep.wire_verdict, rep.failure_class = mapping.get(
        rep.verdict, ("unverified", "unverifiable"))
    digests = ((bundle.get("manifest") or {}).get("digests")) or {}
    rep.hash_algo = "sha256" if "receipts_sha256" in digests else "absent"


def _finalize_aprime(rep: VerifyReport, bundle: dict[str, Any]) -> VerifyReport:
    """判定收口 + A′ 增列（CHG-2026-09-24-44 F1）。

    _finalize 本体不动（硬约束 2）；三值词汇/判别符在其后推导。
    """
    rep._finalize()
    _derive_wire_fields(rep, bundle)
    return rep


# ---------------------------------------------------------------------------
# 模式一半边（零依赖）——与 fence.receipts 同源内联（防漂移：测试交叉对照）
# ---------------------------------------------------------------------------


def _sahu_linkage_only(receipt_lines: list[bytes]) -> CheckFailure | None:
    """sahu 链接重算（不验签——签名半边属模式二）。

    与 fence.receipts.verify_receipt_chain 的链接段同源：传输字节原样摘要、
    chain_position 连续性、链首 prev_receipt_digest 须 null。
    """
    prev: bytes | None = None
    for i, line in enumerate(receipt_lines, start=1):
        try:
            receipt = json.loads(line)
        except (ValueError, UnicodeDecodeError) as exc:
            return CheckFailure(CHECK_CHAIN_LINKAGE, f"第 {i} 条非合法 JSON：{exc}",
                                f"receipts[{i - 1}]")
        meta = (receipt.get("receipt_meta") or {}) if isinstance(receipt, dict) else {}
        if meta.get("chain_position") != i:
            return CheckFailure(
                CHECK_CHAIN_LINKAGE,
                f"第 {i} 条 chain_position={meta.get('chain_position')!r}（应为 {i}）",
                f"receipts[{i - 1}]")
        expect = (hashlib.sha256(prev).hexdigest() if prev is not None else None)
        if meta.get("prev_receipt_digest") != expect:
            detail = "null（链首）" if expect is None else expect
            return CheckFailure(
                CHECK_CHAIN_LINKAGE,
                f"第 {i} 条 sahu 链接断裂：prev_receipt_digest 应为 {detail}，"
                f"实际 {meta.get('prev_receipt_digest')!r}",
                f"receipts[{i - 1}]")
        prev = line
    return None


def _head_recompute_only(messages: list, receipt_lines: list[bytes],
                         head_doc: dict) -> CheckFailure | None:
    """head assertion 重算比对（不验签——fence.receipts.verify_head_assertion
    第③层同源：消息数/链头 msg_id/链完整声明/回执数/链头摘要）。"""
    try:
        bb = head_doc["assertion"]["blackboard"]
        rc = head_doc["assertion"]["receipt_chain"]
    except (KeyError, TypeError) as exc:
        return CheckFailure(CHECK_HEAD_RECOMPUTE, f"断言结构缺陷：{exc}",
                            "head_assertion")
    head_msg = messages[-1] if messages else None
    if bb.get("message_count") != len(messages):
        return CheckFailure(
            CHECK_HEAD_RECOMPUTE,
            f"消息数不匹配：断言 {bb.get('message_count')}，实际 {len(messages)}"
            "（截断/追加检出）", "head_assertion.blackboard.message_count")
    if (bb.get("head_msg_id") or None) != (head_msg.msg_id if head_msg else None):
        return CheckFailure(CHECK_HEAD_RECOMPUTE, "链头 msg_id 不匹配（截断/替换检出）",
                            "head_assertion.blackboard.head_msg_id")
    if bb.get("chain_integrity") and not verify_chain(messages):
        return CheckFailure(CHECK_HEAD_RECOMPUTE,
                            "断言声称链完整而实际内层链核验失败",
                            "head_assertion.blackboard.chain_integrity")
    if rc.get("receipt_count") != len(receipt_lines):
        return CheckFailure(
            CHECK_HEAD_RECOMPUTE,
            f"回执数不匹配：断言 {rc.get('receipt_count')}，"
            f"实际 {len(receipt_lines)}（截断/追加检出）",
            "head_assertion.receipt_chain.receipt_count")
    digest = (hashlib.sha256(receipt_lines[-1]).hexdigest()
              if receipt_lines else None)
    if rc.get("head_receipt_digest") != digest:
        return CheckFailure(CHECK_HEAD_RECOMPUTE,
                            "回执链头摘要不匹配（截断/替换检出）",
                            "head_assertion.receipt_chain.head_receipt_digest")
    return None


def _try_ed25519():
    """cryptography 可用性探测（模式二降级判据——缺失时 deferred，不假装验过）。"""
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        return Ed25519PublicKey
    except ImportError:  # pragma: no cover——venv 已装，覆盖路径在 monkeypatch 域
        return None


def _verify_one_sig_ed25519(receipt: dict, public_key) -> str | None:
    """单条回执签名核验（farley scope——与 receipts._verify_one_signature 同源）。"""
    meta = receipt.get("receipt_meta") or {}
    if meta.get("algorithm") != "ed25519":
        return f"不支持算法：{meta.get('algorithm')!r}"
    try:
        sig = base64.b64decode(receipt["signature"], validate=True)
        scope = jcs({"payload": receipt["payload"],
                     "receipt_meta": receipt["receipt_meta"]})
    except (KeyError, ValueError, TypeError) as exc:
        return f"回执结构/编码缺陷：{exc}"
    try:
        public_key.verify(sig, scope.encode("utf-8"))
    except Exception:  # noqa: BLE001——InvalidSignature 等形态统一归签名失败
        return "签名验证失败（载荷或元数据被篡改 / 密钥不符）"
    return None


# ---------------------------------------------------------------------------
# 主入口
# ---------------------------------------------------------------------------


def verify_bundle(bundle: dict[str, Any], *,
                  verify_signatures: bool = True,
                  now: datetime | None = None) -> VerifyReport:
    """验证 Audit Pack。``verify_signatures=False`` = 模式一（零依赖气隙形态）。

    单路径验证纪律（-08 §11.2）：按 scope_declarations 声明的 sahu/farley
    语义验证，失败即报——**不存在换 scope/换算法重试分支**。
    """
    now = now or datetime.now(timezone.utc)
    rep = VerifyReport(verdict="")

    def _fail(check: str, reason: str, location: str | None = None) -> None:
        rep.checks_failed.append(CheckFailure(check, reason, location))

    # -- 结构（-08 §10.2 第 3 条：REQUIRED 字段齐备）------------------------
    required = ("bundle_format", "bundle_version", "project", "window",
                "receipts", "head_assertion", "anchors", "trust_anchor",
                "vocabularies", "regime_mapping", "selfcheck", "manifest")
    missing = [k for k in required if k not in bundle]
    if missing:
        _fail(CHECK_STRUCT, f"缺 REQUIRED 项：{missing}（-08 §9 八项组成）")
        return _finalize_aprime(rep, bundle)
    if bundle["bundle_format"] != "cyberseccat-audit-pack" or \
            bundle["bundle_version"] != 1:
        _fail(CHECK_STRUCT,
              f"包格式/版本不识别：{bundle['bundle_format']!r}/"
              f"{bundle['bundle_version']!r}")
        return _finalize_aprime(rep, bundle)
    if not bundle["receipts"]:
        _fail(CHECK_STRUCT, "回执集为空（时间窗内至少一条——-08 §9 第 1 项）")
        return _finalize_aprime(rep, bundle)
    rep.checks_passed.append(CHECK_STRUCT)

    # -- scope 声明（-08 §11.2：格式先定，验证器照办不重试）-------------------
    scope = (bundle["manifest"] or {}).get("scope_declarations") or {}
    if set(scope) < _IN_SCOPE_KEYS or \
            scope.get("chain_digest_scope") != "sahu_whole_receipt_transmission_bytes" \
            or scope.get("signature_scope") != "farley_jcs_payload_plus_receipt_meta":
        _fail(CHECK_SCOPE, f"scope 声明缺失/不识别：{scope}（验证按声明单路径执行）",
              "manifest.scope_declarations")
        return _finalize_aprime(rep, bundle)
    rep.checks_passed.append(CHECK_SCOPE)

    # -- 材料重建（base64 行 → 传输字节 → 消息对象）---------------------------
    try:
        receipt_lines = [base64.b64decode(r) for r in bundle["receipts"]]
        receipts = [json.loads(line) for line in receipt_lines]
        messages = [dict_as_message(r["payload"]) for r in receipts]
    except (ValueError, KeyError, TypeError, UnicodeDecodeError) as exc:
        _fail(CHECK_STRUCT, f"回执行解码/解析失败：{exc}")
        return _finalize_aprime(rep, bundle)
    rep.counts = {"receipts": len(receipt_lines),
                  "messages": len(messages),
                  "anchors": len(bundle.get("anchors") or [])}

    # -- sahu 链接重算（模式一能力——-08 §10.2 第 4 条）-----------------------
    failure = _sahu_linkage_only(receipt_lines)
    if failure:
        rep.checks_failed.append(failure)
    else:
        rep.checks_passed.append(CHECK_CHAIN_LINKAGE)
    rep.axes["chain_linkage_valid"] = failure is None

    # -- 内层 legacy 链（dual-reader 组合——旧 reader 半边）--------------------
    if messages and not verify_chain(messages):
        _fail(CHECK_INNER_CHAIN, "内层 legacy 哈希链核验失败（旧 reader）")
    else:
        rep.checks_passed.append(CHECK_INNER_CHAIN)
    rep.axes["inner_chain_valid"] = not (messages and not verify_chain(messages))

    # -- head assertion 重算比对（答案二核心——-08 §10.3 链头比对升为强制）------
    failure = _head_recompute_only(messages, receipt_lines,
                                   bundle["head_assertion"])
    if failure:
        rep.checks_failed.append(failure)
    else:
        rep.checks_passed.append(CHECK_HEAD_RECOMPUTE)
    rep.axes["head_recompute_valid"] = failure is None

    # -- manifest digest 重算（-08 §9 manifest MUST 字段之一）------------------
    manifest = bundle["manifest"]
    core = {k: v for k, v in bundle.items() if k != "manifest"}
    recomputed = hashlib.sha256(jcs(core).encode("utf-8")).hexdigest()
    if manifest.get("bundle_digest") != recomputed:
        _fail(CHECK_MANIFEST_DIGEST,
              f"bundle_digest 不匹配：manifest {str(manifest.get('bundle_digest'))[:16]}…，"
              f"重算 {recomputed[:16]}…（core 被篡改）", "manifest.bundle_digest")
    else:
        rep.checks_passed.append(CHECK_MANIFEST_DIGEST)
    rep.axes["manifest_digest_valid"] = manifest.get("bundle_digest") == recomputed

    # -- 锚（-08 §5.4/§9 第 3 项）---------------------------------------------
    anchors = bundle.get("anchors") or []
    head_bytes = serialize_head_assertion(bundle["head_assertion"])
    head_digest_bytes = hashlib.sha256(head_bytes).digest()
    expect_digest = f"sha256:{head_digest_bytes.hex()}"
    if not anchors:
        _fail(CHECK_ANCHOR_STRUCT,
              "锚证据缺失（-08 §9 第 3 项八项组成之一；submit_anchor=True 重铸）")
    else:
        for i, entry in enumerate(anchors):
            loc = f"anchors[{i}]"
            if entry.get("type") != "opentimestamps":
                _fail(CHECK_ANCHOR_STRUCT, f"锚类型不识别：{entry.get('type')!r}", loc)
                continue
            if entry.get("digest") != expect_digest:
                _fail(CHECK_ANCHOR_STRUCT,
                      f"锚摘要与被盖对象不绑定：{entry.get('digest')!r} ≠ 头断言摘要",
                      loc)
                continue
            try:
                value = base64.b64decode(entry["value"], validate=True)
            except (KeyError, ValueError, TypeError):
                _fail(CHECK_ANCHOR_STRUCT, "锚 value 非 base64", loc)
                continue
            bad = check_structure(value, expected_digest=head_digest_bytes)
            if bad is not None:
                _fail(CHECK_ANCHOR_STRUCT,
                      f"锚 value 结构缺陷：{bad}", loc)
                continue
            if entry.get("status") not in ("pending", "anchored", "failed"):
                _fail(CHECK_ANCHOR_STRUCT, f"锚状态不识别：{entry.get('status')!r}", loc)
                continue
            if entry.get("status") == "failed":
                _fail(CHECK_ANCHOR_STRUCT, "锚提交 failed（anchor_error 携带原因）", loc)
    if all(c.check != CHECK_ANCHOR_STRUCT for c in rep.checks_failed) and anchors:
        rep.checks_passed.append(CHECK_ANCHOR_STRUCT)
    rep.axes["anchor_structure_valid"] = not any(
        c.check == CHECK_ANCHOR_STRUCT for c in rep.checks_failed)

    # 锚 pending bound（7 天——超时 non-conformant；未超 = WARN）
    stale = [i for i, e in enumerate(anchors) if is_stale_pending(e, now=now)]
    if stale:
        _fail(CHECK_ANCHOR_BOUND,
              f"pending 超 7 天 bound（-08 §5.4 non-conformant）：锚位 {stale}",
              f"anchors[{stale[0]}]")
    else:
        pending = [i for i, e in enumerate(anchors)
                   if e.get("status") == "pending"]
        if pending and all(c.check != CHECK_ANCHOR_STRUCT for c in rep.checks_failed):
            rep.checks_warned.append({
                "check": CHECK_ANCHOR_BOUND,
                "reason": f"锚 pending（未超 7 天 bound，位 {pending}）——"
                          "外部 Bitcoin attestation 尚未就位，如实降级 WARN"})
        rep.checks_passed.append(CHECK_ANCHOR_BOUND)
    rep.axes["anchor_pending_bound_ok"] = not stale

    # -- key_id 一致性（-08 §10.2 第 2/9 条本实现对应：离线钥解析 + thumbprint 重算）
    trust = bundle["trust_anchor"]
    key_ids = {r["receipt_meta"]["key_id"] for r in receipts}
    key_ids.add(bundle["head_assertion"]["assertion"].get("key_id", ""))
    key_ids.add(trust.get("key_id", ""))
    pubkey_hex = trust.get("public_key_hex", "")
    thumbprint_ok = False
    try:
        pubkey_bytes = bytes.fromhex(pubkey_hex)
        thumbprint_ok = (hashlib.sha256(pubkey_bytes).hexdigest()[:16]
                         == trust.get("key_id"))
    except ValueError:
        pass
    if len(key_ids) != 1 or not thumbprint_ok or \
            manifest.get("bundle_public_key") != pubkey_hex:
        _fail(CHECK_KEY_CONSISTENCY,
              f"密钥一致性破裂：key_id 集 {sorted(key_ids)}，"
              f"thumbprint 重算 {'过' if thumbprint_ok else '败'}，"
              f"manifest 钥 {'一致' if manifest.get('bundle_public_key') == pubkey_hex else '不一致'}",
              "trust_anchor")
    else:
        rep.checks_passed.append(CHECK_KEY_CONSISTENCY)
    rep.axes["key_consistency_valid"] = (len(key_ids) == 1 and thumbprint_ok
                                         and manifest.get("bundle_public_key") == pubkey_hex)

    # -- 时间偏斜（-08 §10.2 第 6 条：issued_at 未来偏斜的本实现全域版）----------
    stamps: list[tuple[str, str]] = [("manifest.generated_at",
                                      manifest.get("generated_at", ""))]
    stamps += [(f"receipts[{i}].attested_at",
                r["receipt_meta"].get("attested_at", ""))
               for i, r in enumerate(receipts)]
    stamps.append(("head_assertion.asserted_at",
                   bundle["head_assertion"]["assertion"].get("asserted_at", "")))
    future = []
    for loc, raw in stamps:
        try:
            ts = datetime.fromisoformat(raw)
        except (ValueError, TypeError):
            future.append((loc, f"不可解析：{raw!r}"))
            continue
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        if ts > now + SKEW_TOLERANCE:
            future.append((loc, raw))
    if future:
        _fail(CHECK_TIMESTAMP_SKEW,
              f"时间戳晚于 now+容忍窗（未来铸造可疑）：{future[:3]}",
              future[0][0])
    else:
        rep.checks_passed.append(CHECK_TIMESTAMP_SKEW)
    rep.axes["timestamp_skew_ok"] = not future

    # -- 模式二：签名三轴（cryptography——唯一第三方依赖）----------------------
    Ed25519PublicKey = _try_ed25519() if verify_signatures else None
    if not verify_signatures:
        for check, why in (
            (CHECK_RECEIPT_SIG, "模式一（零依赖气隙形态）——未执行签名验证"),
            (CHECK_HEAD_SIG, "模式一（零依赖气隙形态）——未执行签名验证"),
            (CHECK_BUNDLE_SIG, "模式一（零依赖气隙形态）——未执行签名验证"),
            (CHECK_ANCHOR_CRYPTO, "模式一；且 opentimestamps 库未引入（结构校验为限）"),
        ):
            rep.checks_deferred_no_dep.append({"check": check, "reason": why})
        for k in ("receipt_signature_valid", "head_signature_valid",
                  "bundle_signature_valid", "anchor_crypto_valid"):
            rep.axes[k] = None
    elif Ed25519PublicKey is None:
        for check, why in (
            (CHECK_RECEIPT_SIG, "cryptography 未安装——签名验证不可执行（不假装验过）"),
            (CHECK_HEAD_SIG, "cryptography 未安装——签名验证不可执行"),
            (CHECK_BUNDLE_SIG, "cryptography 未安装——签名验证不可执行"),
            (CHECK_ANCHOR_CRYPTO, "opentimestamps 库未引入（结构校验为限）"),
        ):
            rep.checks_deferred_no_dep.append({"check": check, "reason": why})
        for k in ("receipt_signature_valid", "head_signature_valid",
                  "bundle_signature_valid", "anchor_crypto_valid"):
            rep.axes[k] = None
    else:
        try:
            public_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pubkey_hex))
        except ValueError:
            public_key = None

        # 逐条回执签名（farley scope——单路径，失败不换 scope）
        first_bad: CheckFailure | None = None
        if public_key is None:
            rep.checks_deferred_no_dep.append(
                {"check": CHECK_RECEIPT_SIG, "reason": "公钥不可构造（hex 非法）"})
            rep.axes["receipt_signature_valid"] = None
        else:
            for i, r in enumerate(receipts):
                reason = _verify_one_sig_ed25519(r, public_key)
                if reason:
                    first_bad = CheckFailure(CHECK_RECEIPT_SIG,
                                             f"第 {i + 1} 条 {reason}",
                                             f"receipts[{i}]")
                    break
            if first_bad:
                rep.checks_failed.append(first_bad)
            else:
                rep.checks_passed.append(CHECK_RECEIPT_SIG)
            rep.axes["receipt_signature_valid"] = first_bad is None

        # head assertion 签名（独立于重算比对——轴分离）
        if public_key is None:
            rep.checks_deferred_no_dep.append(
                {"check": CHECK_HEAD_SIG, "reason": "公钥不可构造（hex 非法）"})
            rep.axes["head_signature_valid"] = None
        else:
            head_doc = bundle["head_assertion"]
            try:
                sig = base64.b64decode(head_doc["signature"], validate=True)
                public_key.verify(sig, jcs(head_doc["assertion"]).encode("utf-8"))
                head_sig_bad = None
            except Exception as exc:  # noqa: BLE001
                head_sig_bad = CheckFailure(CHECK_HEAD_SIG,
                                            f"断言签名验证失败：{exc}",
                                            "head_assertion.signature")
            if head_sig_bad:
                rep.checks_failed.append(head_sig_bad)
            else:
                rep.checks_passed.append(CHECK_HEAD_SIG)
            rep.axes["head_signature_valid"] = head_sig_bad is None

        # bundle manifest 签名（scope = manifest 除两签名字段）
        if public_key is None:
            rep.checks_deferred_no_dep.append(
                {"check": CHECK_BUNDLE_SIG, "reason": "公钥不可构造（hex 非法）"})
            rep.axes["bundle_signature_valid"] = None
        else:
            m_payload = {k: v for k, v in manifest.items()
                         if k not in ("bundle_signature", "bundle_public_key")}
            try:
                sig = base64.b64decode(manifest["bundle_signature"], validate=True)
                public_key.verify(sig, jcs(m_payload).encode("utf-8"))
                bundle_sig_bad = None
            except Exception as exc:  # noqa: BLE001
                bundle_sig_bad = CheckFailure(CHECK_BUNDLE_SIG,
                                              f"bundle 签名验证失败：{exc}",
                                              "manifest.bundle_signature")
            if bundle_sig_bad:
                rep.checks_failed.append(bundle_sig_bad)
            else:
                rep.checks_passed.append(CHECK_BUNDLE_SIG)
            rep.axes["bundle_signature_valid"] = bundle_sig_bad is None

        # 锚密码学重验（anchored 态才存在可重验对象；pending 态 = 对象不存在，
        # 如实记 False——WARN 已由 bound 检查给出，不因"对象不存在"记 deferred：
        # deferred 语义 = 可执行而因依赖缺失未执行）
        anchored = any(e.get("status") == "anchored" for e in anchors)
        if anchored:
            rep.checks_deferred_no_dep.append({
                "check": CHECK_ANCHOR_CRYPTO,
                "reason": "锚已 anchored 但 opentimestamps 库未引入——"
                          "Bitcoin 块头 Merkle 重验不可执行（W5+ 评估项）"})
            rep.axes["anchor_crypto_valid"] = None
        else:
            # pending/failed：外部时间证明尚未到手——anchor_crypto_valid=False
            # （如实；WARN（pending 未超 bound）已由 CHECK_ANCHOR_BOUND 给出）
            rep.axes["anchor_crypto_valid"] = False

    return _finalize_aprime(rep, bundle)


# ---------------------------------------------------------------------------
# CLI（python -m fence.verify_bundle <bundle.json> [--mode one]）
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    import argparse
    import pathlib

    parser = argparse.ArgumentParser(
        description="Audit Pack 独立验证器（CHG-2026-09-24-43 A6——对齐 -08 §10）")
    parser.add_argument("bundle", help="bundle JSON 文件路径")
    parser.add_argument("--mode", choices=("one", "two"), default="two",
                        help="one = 零依赖气隙形态（不验签）；two = 签名校验（默认）")
    args = parser.parse_args(argv)

    bundle = json.loads(pathlib.Path(args.bundle).read_text(encoding="utf-8"))
    report = verify_bundle(bundle, verify_signatures=(args.mode == "two"))
    print(json.dumps(report.as_dict(), ensure_ascii=False, indent=2))
    return {"PASS": 0, "WARN": 0, "PARTIAL": 1, "FAIL": 2}[report.verdict]


if __name__ == "__main__":  # pragma: no cover——CLI 入口
    raise SystemExit(main())
