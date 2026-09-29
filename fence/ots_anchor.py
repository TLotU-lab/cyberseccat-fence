"""OpenTimestamps 时间锚 —— A7（答案二外锚：已签名 + 外部可持有）。

规格来源（draft-marques-asqav-compliance-receipts-08，CHG-2026-09-24-43 §二裁定 4）：
- §5.4 Anchoring：锚承诺对象 = 被盖对象字节（本实现形态 = head assertion 传输字节的
  SHA-256——fence/receipts.serialize_head_assertion 已备该入口）；OpenTimestamps
  pending 态由 profile 施加 **7 天 bound**——"A verifier MUST treat a pending
  receipt as non-conformant once the bound elapses"（未超 bound 前不构成
  non-conformant）；anchors 条目成员：type / value(base64) / status
  (anchored|pending|failed) / anchor_block_hash；**验证者不得从 status 或
  anchor_block_hash 元数据推导密码学有效性——必须重验 value 字节**。
- §9 第 3 项（锚证据）：RFC 3161 或 OpenTimestamps，按被盖回执/断言哈希关联。

日历协议（实证源：python-opentimestamps 0.4.5 ``calendar.py``/``core/timestamp.py``
——wheel 下载源码级核对，非运行时依赖；2026-09-24 对 ots.btc.catallaxy.com 与
alice.btc.calendar.opentimestamps.org 真实提交 200 验证）：

- 提交：``POST {calendar}/digest``，body = **32 字节二进制**摘要，
  ``Accept: application/vnd.opentimestamps.v1`` → 响应体 = **裸 timestamp 流**
  （非完整 .ots 文件——F0 开头 OpSHA256 领起）；
- 升级：``GET {calendar}/timestamp/{digest hex}``，404 = 仍在 pending（消息体
  含原因），200 = 升级后 timestamp 流（可含 Bitcoin block attestation）；
- 完整 ``.ots`` 分发形态（``DetachedTimestampFile.serialize`` 布局，客户端侧
  包装）::

      HEADER_MAGIC(31B) + varuint(major=1) + OpSHA256 TAG(\\x08) +
      file_digest(32B) + timestamp 流（calendar 响应体原样）

依赖边界（诚实声明）：
- **提交侧**：真实 calendar API（stdlib urllib——零第三方依赖）；
- **验证侧**：完整密码学重验（Bitcoin 块头 Merkle 路径）需 ``opentimestamps``
  库——**不引入**（Verifier 唯一第三方依赖维持 cryptography，方案 §4.3 关键
  决定）；本模块提供结构层校验（magic/版本/哈希算子/digest 长度），密码学
  重验在 Verifier 登记 deferred（fence/verify_bundle.py CHECK_ANCHOR_CRYPTO）。
- 单测纪律：不触外网——真实提交样本由实施轮真跑后字节本地化入测试资产。

本实现单锚形态声明（-08 §5.4 "aggregation" 适配）：本实现为单项目链，锚定对象 =
head assertion 单点摘要（无 Merkle 批聚合需求）；RFC 3161 TSA 未接入
（verify_bundle.py NOT_APPLICABLE 登记）。
"""

from __future__ import annotations

import base64
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

#: 公共 calendar（OpenTimestamps 官方生态——提交时逐个尝试；
#: 2026-09-24 实测 ots.btc.catallaxy.com 与 alice 均在线可用）
DEFAULT_CALENDARS: tuple[str, ...] = (
    "https://ots.btc.catallaxy.com",
    "https://alice.btc.calendar.opentimestamps.org",
    "https://bob.btc.calendar.opentimestamps.org",
    "https://finney.calendar.eternitywall.com",
)

#: 完整 .ots 分发形态文件头（DetachedTimestampFile.HEADER_MAGIC，31 字节——
#: python-opentimestamps 0.4.5 core/timestamp.py L273 源码级核对）
OTS_FILE_MAGIC = (b"\x00OpenTimestamps\x00\x00Proof\x00"
                  b"\xbf\x89\xe2\xe8\x84\xe8\x92\x94")

#: OpSHA256 算子 TAG（core/op.py L333——.ots 文件哈希算子段）
OP_SHA256_TAG = b"\x08"

#: calendar 内容协商头（RemoteCalendar.request_headers 同款）
ACCEPT_HEADER = "application/vnd.opentimestamps.v1"

#: pending 态 profile bound（-08 §5.4：7 天；超时 = non-conformant）
PENDING_BOUND_DAYS = 7

#: 锚条目类型标识（-08 §5.4 anchors 成员 type 的本实现在册形态）
ANCHOR_TYPE = "opentimestamps"


# ---------------------------------------------------------------------------
# 完整 .ots 分发形态（客户端侧包装——calendar 响应为裸 timestamp 流）
# ---------------------------------------------------------------------------


def wrap_calendar_response(digest: bytes, calendar_ts: bytes) -> bytes:
    """裸 timestamp 流 → 完整 ``.ots`` 分发形态。

    布局源：``DetachedTimestampFile.serialize``（HEADER_MAGIC + varuint(1)
    + OpSHA256 TAG + file_digest + timestamp 流）——升级后新流同款包装。
    """
    if len(digest) != 32:
        raise ValueError(f"文件摘要须 32 字节 SHA-256，实际 {len(digest)}")
    return OTS_FILE_MAGIC + b"\x01" + OP_SHA256_TAG + digest + calendar_ts


def unwrap_ots(ots_bytes: bytes) -> tuple[bytes, bytes] | None:
    """完整 .ots → (file_digest, timestamp 流)；非 .ots 形态返回 None。"""
    if not ots_bytes.startswith(OTS_FILE_MAGIC) or len(ots_bytes) < 31 + 1 + 1 + 32 + 1:
        return None
    return ots_bytes[33:65], ots_bytes[65:]


# ---------------------------------------------------------------------------
# 提交侧（真实 calendar API——stdlib，零第三方依赖）
# ---------------------------------------------------------------------------


def submit_digest(
    digest: bytes,
    calendar_urls: Iterable[str] = DEFAULT_CALENDARS,
    *,
    timeout: float = 20.0,
) -> tuple[str, bytes]:
    """向 calendar 提交 32 字节 SHA-256 摘要 → (calendar_url, 完整 .ots 字节)。

    协议：POST {url}/digest，body = 二进制摘要，Accept v1 → 响应 = 裸
    timestamp 流（客户端包装为完整 .ots——wrap_calendar_response）。逐日历
    尝试，首个成功即返；到手即过 ``check_structure``；全败 raise OSError
    （错误链如实携带——提交失败不静默、不伪造 commitment）。
    """
    if len(digest) != 32:
        raise ValueError(f"OTS 提交摘要须 32 字节 SHA-256，实际 {len(digest)}")
    errors: list[str] = []
    for url in calendar_urls:
        endpoint = f"{url.rstrip('/')}/digest"
        try:
            req = urllib.request.Request(
                endpoint, data=digest, method="POST",
                headers={"Accept": ACCEPT_HEADER,
                         "User-Agent": "cyberseccat-fence/1.0"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                bare_ts = resp.read(10000)
        except (urllib.error.URLError, OSError) as exc:
            errors.append(f"{url}: {exc}")
            continue
        if not bare_ts:
            errors.append(f"{url}: 响应体为空")
            continue
        ots = wrap_calendar_response(digest, bare_ts)
        bad = check_structure(ots, expected_digest=digest)
        if bad is not None:
            errors.append(f"{url}: 响应包装后结构校验失败（{bad}）")
            continue
        return url, ots
    raise OSError(f"全部 calendar 提交失败：{'; '.join(errors)}")


def upgrade_commitment(digest: bytes, calendar_url: str, *,
                       timeout: float = 20.0) -> bytes | None:
    """向原 calendar 请求升级证明（pending → Bitcoin attestation 到手后的完整流）。

    协议：GET {url}/timestamp/{digest hex}。404 = 尚未锚定（消息体含原因）
    → None（pending 语义，非错误）；200 = 升级后裸 timestamp 流 → 完整 .ots
    形态返回（wrap_calendar_response 同款）。
    """
    endpoint = f"{calendar_url.rstrip('/')}/timestamp/{digest.hex()}"
    req = urllib.request.Request(
        endpoint, headers={"Accept": ACCEPT_HEADER,
                           "User-Agent": "cyberseccat-fence/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            upgraded_bare = resp.read(10000)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None  # 仍在 pending——如实告知
        raise
    if not upgraded_bare:
        return None
    upgraded = wrap_calendar_response(digest, upgraded_bare)
    return (upgraded
            if check_structure(upgraded, expected_digest=digest) is None
            else None)


# ---------------------------------------------------------------------------
# 结构层校验（模式一能力——完整密码学重验见 verify_bundle.py deferred 登记）
# ---------------------------------------------------------------------------


def check_structure(ots_bytes: bytes, *,
                    expected_digest: bytes | None = None) -> str | None:
    """结构层校验：.ots 文件头 + 版本 + 哈希算子 + digest 段。返回 None = 过。

    诚实边界：这是**结构层**校验，不是 -08 §5.4 要求的密码学重验——
    status/anchor_block_hash 元数据同样不推导有效性；密码学重验需
    opentimestamps 库 + Bitcoin 块头（Verifier 登记 deferred_no_dep）。
    """
    if not isinstance(ots_bytes, (bytes, bytearray)):
        return f"OTS 流须字节形态，实际 {type(ots_bytes).__name__}"
    b = bytes(ots_bytes)
    if not b.startswith(OTS_FILE_MAGIC):
        return (f"非完整 .ots 形态（文件头缺失）：头 8 字节 {b[:8].hex()!r}"
                "（calendar 响应为裸流时须经 wrap_calendar_response 包装）")
    if len(b) < 31 + 1 + 1 + 32 + 1:
        return f".ots 流过短：{len(b)} 字节（头 31B + 版本 + 算子 + 32B digest + 流）"
    if b[31] != 1:
        return f"不支持的 major 版本：{b[31]}"
    if b[32:33] != OP_SHA256_TAG:
        return f"非 SHA256 文件哈希算子：{b[32:33].hex()!r}"
    if expected_digest is not None and b[33:65] != expected_digest:
        return (f"digest 段与被盖对象不符：{b[33:65].hex()} ≠ "
                f"{expected_digest.hex()}")
    return None


# ---------------------------------------------------------------------------
# anchors 条目（-08 §5.4 四成员同构 + 提交元数据）
# ---------------------------------------------------------------------------


def anchor_entry(
    digest: bytes,
    ots_bytes: bytes,
    *,
    submitted_at: datetime,
    calendar_url: str | None = None,
    status: str = "pending",
    anchor_block_hash: str | None = None,
) -> dict[str, Any]:
    """铸 -08 §5.4 anchors 条目（type/value/status/anchor_block_hash + 提交元数据）。

    status 三态：pending（已提交待 Bitcoin 确认）/ anchored（升级证明到手——
    **status 本身不证明任何事**，验证者须重验 value）/ failed（提交失败留痕）。
    """
    if status not in ("pending", "anchored", "failed"):
        raise ValueError(f"锚状态须 pending/anchored/failed，实际 {status!r}")
    return {
        "type": ANCHOR_TYPE,
        "digest": f"sha256:{digest.hex()}",
        "value": base64.b64encode(bytes(ots_bytes)).decode("ascii"),
        "status": status,
        "submitted_at": submitted_at.astimezone(timezone.utc).isoformat(),
        "calendar": calendar_url,
        "anchor_block_hash": anchor_block_hash,  # 仅 anchored 态由升级流程填
    }


def is_stale_pending(entry: dict[str, Any], *, now: datetime | None = None,
                     bound_days: int = PENDING_BOUND_DAYS) -> bool:
    """pending 超 7 天 bound → True（-08 §5.4：verifier 须判 non-conformant）。

    非 pending 态恒 False；submitted_at 不可解析 = True（无法自证新鲜 = 按
    最坏情形处理——fail-closed）。
    """
    if entry.get("status") != "pending":
        return False
    try:
        submitted = datetime.fromisoformat(entry["submitted_at"])
    except (KeyError, ValueError, TypeError):
        return True
    if submitted.tzinfo is None:
        submitted = submitted.replace(tzinfo=timezone.utc)
    now = now or datetime.now(timezone.utc)
    # ">="：恰满 7 天即视为 bound 已流逝（"once the bound elapses"——
    # fail-closed 取向，不留给验证者模糊空间）
    return (now - submitted) >= timedelta(days=bound_days)
