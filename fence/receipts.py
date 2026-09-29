"""签名回执层——A1 逐条签名 + A4 chain head assertion（CHG-2026-09-24-42）。

三个正交决定（方案 §4.2，本模块是其可执行化身）：

1. **链链接用 sahu 规则**（draft-sahu-agent-action-receipts）：receipt N+1 的
   ``receipt_meta.prev_receipt_digest`` = 前一条回执**传输字节**（serialize_receipt
   产出的精确 JSON 字节——含 signature、含未知顶层字段）的 SHA-256。与规范化无关：
   对已签回执注入未知字段不破其自身签名，但必然断裂下一条链接（头部断言再封顶）。
2. **签名 scope 用 farley 惯例**（draft-farley-acta-signed-receipts）：Ed25519 签名
   覆盖 ``{"payload": <黑板消息传输形态>, "receipt_meta": <回执元数据>}`` 的
   JCS（RFC 8785，fence/jcs.py）规范化字节——回执内除 ``signature`` 自身外全部
   在保，scope 结构自明。
3. **JCS 只管被签字节**：legacy 哈希链（_canon/payload_hash/chain_hash）零变更。

**dual-reader，不 dual-writer**（冻结纪律）：87/87 历史链与既有 runs/ 是无签名
旧格式——``receipts_for_chain`` 以只读适配产出 signed 视图（attested_at 如实记录
适配时刻，非消息铸造时刻）；**不回写、不重签任何历史产物**——重签历史链 =
篡改自己的审计记录。新视图的内层完整性仍由 ``blackboard.schema.verify_chain``
（旧 reader）承担，外层签名/链接由本模块核验——两层组合即 dual-reader 组合校验。

回执形态（传输形态，序列化字节即"传输字节"）：

.. code-block:: json

    {
      "payload": { "msg_id": …, "msg_type": …, "sender": …, "project_id": …,
                   "timestamp": …, "prev_hash": …, "payload_hash": …,
                   "payload": {…} },
      "receipt_meta": { "receipt_version": 1, "algorithm": "ed25519",
                        "key_id": …, "signer": …, "attested_at": …,
                        "chain_position": N, "prev_receipt_digest": …|null },
      "signature": "<base64(Ed25519 over JCS({payload, receipt_meta}))>"
    }

A4 head assertion（答案二锚——CHG-43 A7 OpenTimestamps 的锚定对象）：

.. code-block:: json

    { "assertion": { "assertion_version": 1, "kind": "chain_head_v1",
                     "project_id": …, "asserted_at": …,
                     "blackboard": { message_count / chain_integrity /
                                     head_msg_id / head_chain_hash / sealed_hash },
                     "receipt_chain": { receipt_count / head_receipt_digest /
                                        head_receipt_msg_id } },
      "signature": "<base64(Ed25519 over JCS(assertion))>" }

双链头绑定：blackboard.sealed_hash（legacy 封链哈希，与 store.verify 同源）+
receipt_chain.head_receipt_digest（签名链头）——链尾截断后重放断言，
recompute_head_assertion 比对即破（outside-the-log 语义）。

依赖声明（§8 待办 3 裁定）：Ed25519 经 ``cryptography``（venv 50.0.1）——
Python 标准库无 Ed25519，**禁止纯 Python 自实现密码学**（Verifier 唯一第三方
依赖同源，CHG-43 A6 模式二）。
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from blackboard.schema import BlackboardMessage, chain_hash_of, verify_chain
from fence.jcs import jcs

#: 回执格式版本（结构演进走变更门——17 §4）
RECEIPT_VERSION = 1

#: 签名算法标识（A1 唯一形态；ML-DSA-65 后量子为 W5+ 评估项——变更单 §六）
ALGORITHM = "ed25519"

#: head assertion 种类标识
HEAD_ASSERTION_KIND = "chain_head_v1"

#: 默认签名者标识（chain 上谁在签——key_id 为密钥指纹，signer 为运营主体标识）
DEFAULT_SIGNER = "cyberseccat-blackboard"


# ---------------------------------------------------------------------------
# 签名者（A1）
# ---------------------------------------------------------------------------


class ReceiptSigner:
    """Ed25519 签名者（密钥持有面——签发侧；验证侧只持公钥）。

    - ``generate()``：新钥（开发/测试/部署初始化）
    - ``from_private_bytes()``：既存私钥（32 字节种子——生产从密钥文件/环境注入）
    - ``key_id``：公钥 SHA-256 前 16 hex——回执内密钥标识（验证侧选钥依据）
    """

    def __init__(self, private_key: Ed25519PrivateKey, signer: str = DEFAULT_SIGNER):
        self._private_key = private_key
        self.signer = signer

    # -- 构造 ---------------------------------------------------------------

    @classmethod
    def generate(cls, signer: str = DEFAULT_SIGNER) -> "ReceiptSigner":
        return cls(Ed25519PrivateKey.generate(), signer)

    @classmethod
    def from_private_bytes(cls, seed: bytes, signer: str = DEFAULT_SIGNER) -> "ReceiptSigner":
        if len(seed) != 32:
            raise ValueError(f"Ed25519 私钥种子须 32 字节，实际 {len(seed)}")
        return cls(Ed25519PrivateKey.from_private_bytes(seed), signer)

    # -- 密钥面 --------------------------------------------------------------

    @property
    def public_key_bytes(self) -> bytes:
        return self._private_key.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw)

    @property
    def public_key_hex(self) -> str:
        return self.public_key_bytes.hex()

    @property
    def key_id(self) -> str:
        return hashlib.sha256(self.public_key_bytes).hexdigest()[:16]

    def verifying_key(self) -> Ed25519PublicKey:
        return self._private_key.public_key()

    # -- 签名 ----------------------------------------------------------------

    def sign(self, data: bytes) -> bytes:
        return self._private_key.sign(data)

    def private_bytes(self) -> bytes:
        """私钥原始种子（运营侧持久化/注入用——验证侧永不需要）。"""
        return self._private_key.private_bytes(
            Encoding.Raw, PrivateFormat.Raw, NoEncryption())


# ---------------------------------------------------------------------------
# 消息传输形态（与 store.export() 同源——单一定义源纪律）
# ---------------------------------------------------------------------------


def message_as_dict(msg: BlackboardMessage) -> dict[str, Any]:
    """黑板消息的传输形态（receipt.payload 的取值域——与 export 条目同构）。"""
    return {
        "msg_id": msg.msg_id,
        "msg_type": msg.msg_type,
        "sender": msg.sender,
        "project_id": msg.project_id,
        "timestamp": msg.timestamp.isoformat(),
        "prev_hash": msg.prev_hash,
        "payload_hash": msg.payload_hash,
        "payload": msg.payload,
    }


def dict_as_message(d: dict[str, Any]) -> BlackboardMessage:
    """传输形态 → BlackboardMessage（验证侧重建内层链用）。"""
    return BlackboardMessage(
        msg_id=d["msg_id"], msg_type=d["msg_type"], sender=d["sender"],
        project_id=d["project_id"],
        timestamp=datetime.fromisoformat(d["timestamp"]),
        prev_hash=d["prev_hash"], payload_hash=d["payload_hash"],
        payload=d.get("payload", {}),
    )


# ---------------------------------------------------------------------------
# 回执铸造与序列化（A1）
# ---------------------------------------------------------------------------


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def sign_receipt(
    msg: BlackboardMessage,
    signer: ReceiptSigner,
    *,
    prev_receipt_bytes: bytes | None,
    chain_position: int,
    attested_at: datetime | None = None,
) -> dict[str, Any]:
    """铸单条签名回执（farley scope）。

    prev_receipt_bytes：前一条回执的**传输字节**（None = 链首）——sahu 链接
    在此固化：digest 的是传输字节本身，非规范化形态。
    """
    ts = attested_at or datetime.now(timezone.utc)
    receipt_meta: dict[str, Any] = {
        "receipt_version": RECEIPT_VERSION,
        "algorithm": ALGORITHM,
        "key_id": signer.key_id,
        "signer": signer.signer,
        "attested_at": ts.isoformat(),
        "chain_position": chain_position,
        "prev_receipt_digest": (
            hashlib.sha256(prev_receipt_bytes).hexdigest()
            if prev_receipt_bytes is not None else None),
    }
    payload = message_as_dict(msg)
    scope = jcs({"payload": payload, "receipt_meta": receipt_meta})
    signature = signer.sign(scope.encode("utf-8"))
    return {"payload": payload, "receipt_meta": receipt_meta,
            "signature": _b64(signature)}


def serialize_receipt(receipt: dict[str, Any]) -> bytes:
    """回执 → 传输字节（紧凑 JSON、构造序键序——**此字节即链接摘要对象**）。

    确定性：receipt 构造序固定（payload → receipt_meta → signature）；
    json.dumps 保持插入序。验证侧不得重序列化替代传输字节（sahu 语义）。
    """
    return json.dumps(receipt, ensure_ascii=False,
                      separators=(",", ":")).encode("utf-8")


def receipts_for_chain(
    messages: list[BlackboardMessage],
    signer: ReceiptSigner,
    *,
    attested_at: datetime | None = None,
) -> list[bytes]:
    """旧格式链 → 签名回执链（dual-reader 只读适配）。

    - 逐条签名（A1）：每条消息独立成回执、独立可验；
    - sahu 链接：后一条 digest 前一条传输字节；
    - attested_at 统一取适配时刻（诚实时间戳——这是"今日对链现状的签认"，
      不是伪造历史铸造时刻）；
    - **不回写**：调用方对 runs/ 历史产物只读（变更单 §三冻结边界）。
    """
    out: list[bytes] = []
    prev: bytes | None = None
    for i, msg in enumerate(messages, start=1):
        receipt = sign_receipt(msg, signer, prev_receipt_bytes=prev,
                               chain_position=i, attested_at=attested_at)
        line = serialize_receipt(receipt)
        out.append(line)
        prev = line
    return out


# ---------------------------------------------------------------------------
# 回执链验证（A1 签名 + sahu 链接 + 内层 legacy 链——dual-reader 组合）
# ---------------------------------------------------------------------------


@dataclass
class ReceiptChainResult:
    """回执链验证结果（首错定位——负向实证的断言面）。"""

    ok: bool
    reason: str | None = None
    checked: int = 0  # 已验过条数（失败位前）


def _verify_one_signature(receipt: dict[str, Any],
                          public_key: Ed25519PublicKey) -> str | None:
    """单条回执签名核验（farley scope：JCS({payload, receipt_meta})）。"""
    meta = receipt.get("receipt_meta") or {}
    if meta.get("algorithm") != ALGORITHM:
        return f"不支持算法：{meta.get('algorithm')!r}（唯一支持 {ALGORITHM}）"
    if meta.get("receipt_version") != RECEIPT_VERSION:
        return f"回执版本不识别：{meta.get('receipt_version')!r}"
    try:
        sig = base64.b64decode(receipt["signature"], validate=True)
        scope = jcs({"payload": receipt["payload"],
                     "receipt_meta": receipt["receipt_meta"]})
    except (KeyError, ValueError, TypeError) as exc:
        return f"回执结构/编码缺陷：{exc}"
    try:
        public_key.verify(sig, scope.encode("utf-8"))
    except Exception:  # noqa: BLE001——cryptography 抛 InvalidSignature 等形态
        return "签名验证失败（载荷或元数据被篡改 / 密钥不符）"
    return None


def verify_receipt_chain(
    receipt_lines: list[bytes],
    public_key: Ed25519PublicKey,
    *,
    verify_inner_chain: bool = True,
) -> ReceiptChainResult:
    """整链验证：逐条签名 + sahu 链接 + 内层 legacy 链（可选）。

    - 传输字节解析后**以原字节**参与链接摘要（不重序列化）；
    - 未知顶层字段：不参与签名（scope 外）但参与传输字节 → 断裂下一条链接
      （sahu 语义的设计目的）；
    - 内层链：由 blackboard.schema.verify_chain 核验（旧 reader——dual-reader
      组合校验；verify_inner_chain=False 供独立分析场景关闭）。
    """
    prev_line: bytes | None = None
    messages: list[BlackboardMessage] = []
    for i, line in enumerate(receipt_lines, start=1):
        try:
            receipt = json.loads(line)
        except (ValueError, UnicodeDecodeError) as exc:
            return ReceiptChainResult(False, f"第 {i} 条非合法 JSON：{exc}", i - 1)
        if not isinstance(receipt, dict):
            return ReceiptChainResult(False, f"第 {i} 条非对象", i - 1)

        meta = receipt.get("receipt_meta") or {}
        if meta.get("chain_position") != i:
            return ReceiptChainResult(
                False, f"第 {i} 条 chain_position={meta.get('chain_position')!r}（应为 {i}）",
                i - 1)

        expect_digest = (hashlib.sha256(prev_line).hexdigest()
                         if prev_line is not None else None)
        if meta.get("prev_receipt_digest") != expect_digest:
            detail = ("null（链首）" if expect_digest is None else expect_digest)
            return ReceiptChainResult(
                False,
                f"第 {i} 条 sahu 链接断裂：prev_receipt_digest 应为 {detail}，"
                f"实际 {meta.get('prev_receipt_digest')!r}",
                i - 1)

        reason = _verify_one_signature(receipt, public_key)
        if reason is not None:
            return ReceiptChainResult(False, f"第 {i} 条 {reason}", i - 1)

        try:
            messages.append(dict_as_message(receipt["payload"]))
        except (KeyError, ValueError, TypeError) as exc:
            return ReceiptChainResult(False, f"第 {i} 条 payload 非黑板消息形态：{exc}",
                                      i - 1)
        prev_line = line

    if verify_inner_chain and messages and not verify_chain(messages):
        return ReceiptChainResult(False, "内层 legacy 哈希链核验失败（旧 reader）",
                                  len(receipt_lines))
    return ReceiptChainResult(True, None, len(receipt_lines))


# ---------------------------------------------------------------------------
# A4 · chain head assertion
# ---------------------------------------------------------------------------


def head_assertion(
    messages: list[BlackboardMessage],
    receipt_lines: list[bytes],
    signer: ReceiptSigner,
    *,
    project_id: str,
    sealed_hash: str | None = None,
    asserted_at: datetime | None = None,
) -> dict[str, Any]:
    """铸签名链头断言（双链头绑定——A7 OpenTimestamps 的锚定对象）。

    sealed_hash：store 侧封链哈希（COMPLETE 时写入——传 store.project_state
    读取值；None = 未封链）。断言不判断封链与否，只如实绑定与签认。
    """
    ts = asserted_at or datetime.now(timezone.utc)
    head_msg = messages[-1] if messages else None
    head_receipt = json.loads(receipt_lines[-1]) if receipt_lines else None
    assertion: dict[str, Any] = {
        "assertion_version": 1,
        "kind": HEAD_ASSERTION_KIND,
        "project_id": project_id,
        "asserted_at": ts.isoformat(),
        "blackboard": {
            "message_count": len(messages),
            "chain_integrity": verify_chain(messages),
            "head_msg_id": head_msg.msg_id if head_msg else None,
            "head_chain_hash": chain_hash_of(head_msg) if head_msg else None,
            "sealed_hash": sealed_hash,
        },
        "receipt_chain": {
            "receipt_count": len(receipt_lines),
            "head_receipt_digest": (hashlib.sha256(receipt_lines[-1]).hexdigest()
                                    if receipt_lines else None),
            "head_receipt_msg_id": (head_receipt["payload"]["msg_id"]
                                    if head_receipt else None),
        },
        "key_id": signer.key_id,
        "algorithm": ALGORITHM,
    }
    scope = jcs(assertion)
    signature = signer.sign(scope.encode("utf-8"))
    return {"assertion": assertion, "signature": _b64(signature)}


def serialize_head_assertion(doc: dict[str, Any]) -> bytes:
    """断言 → 传输字节（A7 时间锚的输入——sha256(此字节) 为 OTS 提交哈希）。"""
    return json.dumps(doc, ensure_ascii=False,
                      separators=(",", ":")).encode("utf-8")


def verify_head_assertion(
    doc: dict[str, Any],
    public_key: Ed25519PublicKey,
    *,
    messages: list[BlackboardMessage] | None = None,
    receipt_lines: list[bytes] | None = None,
    sealed_hash: str | None = None,
) -> str | None:
    """断言核验；提供比对材料时执行重算比对（截断检出——答案二形态）。

    返回 None = 通过；否则首错原因。三层：
    ① 签名（farley scope：JCS(assertion)）；
    ② 静态一致性（双链头字段自洽——head_chain_hash == sealed_hash 语义备注：
      两者同源同值仅在封链时刻成立，封链后追加属非法态，此处不作强制——
      强制属 store.verify 职责）；
    ③ 重算比对（材料齐备时）：链尾截断/追加后重放旧断言 → 头部不匹配。
    """
    try:
        assertion = doc["assertion"]
        sig = base64.b64decode(doc["signature"], validate=True)
    except (KeyError, ValueError, TypeError) as exc:
        return f"断言结构/编码缺陷：{exc}"
    if assertion.get("kind") != HEAD_ASSERTION_KIND:
        return f"断言种类不识别：{assertion.get('kind')!r}"
    if assertion.get("algorithm") != ALGORITHM:
        return f"不支持算法：{assertion.get('algorithm')!r}"
    try:
        scope = jcs(assertion)
        public_key.verify(sig, scope.encode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        return f"断言签名验证失败：{exc}"

    if messages is not None or receipt_lines is not None or sealed_hash is not None:
        bb = assertion["blackboard"]
        rc = assertion["receipt_chain"]
        msgs = messages if messages is not None else []
        lines = receipt_lines if receipt_lines is not None else []
        if messages is not None:
            head = msgs[-1] if msgs else None
            if bb["message_count"] != len(msgs):
                return (f"消息数不匹配：断言 {bb['message_count']}，实际 {len(msgs)}"
                        "（截断/追加检出）")
            if (bb["head_msg_id"] or None) != (head.msg_id if head else None):
                return "链头 msg_id 不匹配（截断/替换检出）"
            if bb["chain_integrity"] and not verify_chain(msgs):
                return "断言声称链完整而实际内层链核验失败"
        if receipt_lines is not None:
            if rc["receipt_count"] != len(lines):
                return (f"回执数不匹配：断言 {rc['receipt_count']}，实际 {len(lines)}"
                        "（截断/追加检出）")
            digest = (hashlib.sha256(lines[-1]).hexdigest() if lines else None)
            if rc["head_receipt_digest"] != digest:
                return "回执链头摘要不匹配（截断/替换检出）"
        if sealed_hash is not None and bb["sealed_hash"] is not None:
            if bb["sealed_hash"] != sealed_hash:
                return (f"sealed_hash 不匹配：断言 {bb['sealed_hash'][:16]}…，"
                        f"store {sealed_hash[:16]}…")
    return None
