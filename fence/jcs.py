"""RFC 8785 JSON Canonicalization Scheme（JCS）——A2（CHG-2026-09-24-42）。

地位：**只管被签字节**（方案 §4.2 关键决定之三——三者正交）：
- legacy 哈希链的 `_canon()`（blackboard/schema.py）**零变更**——87/87 冻结集与
  既有 runs/ 的 payload_hash / chain_hash 语义不受本模块影响（dual-reader 纪律）；
- 本模块仅供 fence/receipts.py 计算签名 scope 的规范化字节。

实现范围（RFC 8785 §3.2）：
- §3.2.1 基础类型：true/false/null 按字面；
- §3.2.2 字符串：ECMAScript JSON.stringify 转义（最小转义：\\" \\\\ 与控制字符
  \\b \\t \\n \\f \\r / \\u00XX 小写十六进制；非 ASCII 原样 UTF-8；** lone surrogate
  必须 \\uD800 形态转义**——ensure_ascii=False 直写会在 UTF-8 编码时抛错）；
- §3.2.2.3 数字：ECMAScript Number::toString 序列化——本实现 = Python repr
  最短往返位数 + ES 定位规则（十进制区间 (-6 < n ≤ 21) 位置记法，区间外科学
  记法 e+/e- 无前导零指数）；NaN/Infinity **拒绝**（I-JSON 纪律——JCS 输入域
  不含非有限数）；-0 序列化为 "0"；
- §3.2.3 键排序：按 UTF-16 码元序列升序（非 Python 码点序——BMP 外字符
  两者不同，UTF-16BE 字节序比较即码元序）。

诚实边界（变更单 §六 预登记）：浮点实现采用"repr 最短往返位数 + ES 定位规则"——
与 ES Number::toString 在 I-JSON 值域（pydantic 校验后载荷：有界置信度/耗时等）
一致；已知 RFC 向量全过（tests/test_ch42_jcs.py），不宣称超域一致性。
大整数（|n| > 2^53）超出 I-JSON 精确域——按字面序列化并依赖载荷域不出现
（黑板载荷整数 = 计数/步数/token 数，天然有界）。
"""

from __future__ import annotations

from decimal import Decimal
from typing import Any

__all__ = ["jcs", "JcsError"]


class JcsError(ValueError):
    """JCS 序列化拒绝（NaN/Infinity / 非法类型 / lone surrogate 编码失败）。"""


# ---------------------------------------------------------------------------
# §3.2.2.3 数字：ECMAScript Number::toString
# ---------------------------------------------------------------------------


def _es_number_str(x: float) -> str:
    """float → ECMAScript 序列化（RFC 8785 §3.2.2.3）。

    步骤：repr 最短往返位数 → Decimal 解出 (digits, n) → ES 定位规则：
    - k ≤ n ≤ 21        → digits + (n-k) 个零
    - 0 < n < k（n≤21） → d1..dn "." dn+1..dk
    - -6 < n ≤ 0        → "0." + (-n) 零 + digits
    - 其余（k==1）      → d1 "e" sign (|n-1|)
    - 其余              → d1 "." d2..dk "e" sign (|n-1|)
    """
    if x != x:  # NaN
        raise JcsError("JCS 拒绝 NaN（I-JSON 纪律，RFC 8785 §3.2.2.3）")
    if x in (float("inf"), float("-inf")):
        raise JcsError("JCS 拒绝 Infinity（I-JSON 纪律，RFC 8785 §3.2.2.3）")
    if x == 0.0:  # 含 -0.0（ES String(-0) === "0"）
        return "0"

    d = Decimal(repr(x))  # repr = 最短往返位数（与 ES 同源算法目标）
    sign, raw_digits, exp = d.as_tuple()
    digits = "".join(map(str, raw_digits))
    # 归一：剥前导零（Decimal("0.5") digits=5, exp=-1）；剥尾零保持最短
    digits = digits.lstrip("0") or "0"
    if len(digits) > 1:
        stripped = digits.rstrip("0")
        if stripped:
            digits = stripped
    # n = 十进制指数（值 = 0.digits × 10^n —— ES 规格记法）
    n = exp + len(raw_digits)
    k = len(digits)
    if k == 1 and digits == "0":  # 理论不可达（x != 0 已滤）；防御
        return "0"

    if k <= n <= 21:
        s = digits + "0" * (n - k)
    elif 0 < n <= 21:
        s = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        s = "0." + "0" * (-n) + digits
    elif k == 1:
        s = digits + "e" + _es_exp(n - 1)
    else:
        s = digits[0] + "." + digits[1:] + "e" + _es_exp(n - 1)
    return ("-" + s) if sign else s


def _es_exp(e: int) -> str:
    """ES 指数部（不含 e）：+N / -N 无前导零（String(1e21) = "1e+21"）。"""
    return f"+{e}" if e >= 0 else f"{e}"


# ---------------------------------------------------------------------------
# §3.2.2 字符串：ECMAScript JSON.stringify 转义
# ---------------------------------------------------------------------------

_ESCAPES = {
    0x08: "\\b", 0x09: "\\t", 0x0A: "\\n",
    0x0C: "\\f", 0x0D: "\\r",
}


def _quote(s: str) -> str:
    parts = ['"']
    for ch in s:
        code = ord(ch)
        if ch == '"':
            parts.append('\\"')
        elif ch == "\\":
            parts.append("\\\\")
        elif code in _ESCAPES:
            parts.append(_ESCAPES[code])
        elif code < 0x20:
            parts.append(f"\\u{code:04x}")  # 小写十六进制（ES/JSON.stringify）
        elif 0xD800 <= code <= 0xDFFF:
            # lone surrogate（Python str 为码点序列；合法代理对已组合为单码点，
            # 走到这里的一定是落单代理——JCS 要求转义，不得直写 UTF-8）
            parts.append(f"\\u{code:04x}")
        else:
            parts.append(ch)  # 非 ASCII 原样（输出层 UTF-8）
    parts.append('"')
    return "".join(parts)


def _sort_key_utf16(key: str) -> bytes:
    """UTF-16 码元序（RFC 8785 §3.2.3）——UTF-16BE 字节序比较即码元序。

    surrogatepass：lone surrogate 键按其码元参与排序（与 ES JSON.stringify
    行为一致——键中 lone surrogate 在输出层由 _quote 转义，不在此拒绝）。
    """
    return key.encode("utf-16-be", "surrogatepass")


# ---------------------------------------------------------------------------
# 主入口
# ---------------------------------------------------------------------------


def jcs(obj: Any) -> str:
    """RFC 8785 规范化序列化（返回 str——消费方 .encode("utf-8") 取被签字节）。"""
    return _serialize(obj)


def _serialize(obj: Any) -> str:
    if obj is True:
        return "true"
    if obj is False:
        return "false"
    if obj is None:
        return "null"
    if isinstance(obj, str):
        return _quote(obj)
    if isinstance(obj, int):  # bool 已在上方拦截（bool 是 int 子类）
        return str(obj)
    if isinstance(obj, float):
        return _es_number_str(obj)
    if isinstance(obj, dict):
        if not obj:
            return "{}"
        items = sorted(obj.items(), key=lambda kv: _sort_key_utf16(kv[0]))
        return "{" + ",".join(
            _quote(k) + ":" + _serialize(v) for k, v in items) + "}"
    if isinstance(obj, (list, tuple)):
        if not obj:
            return "[]"
        return "[" + ",".join(_serialize(v) for v in obj) + "]"
    raise JcsError(f"JCS 不支持类型：{type(obj).__name__}（I-JSON 值域外）")
