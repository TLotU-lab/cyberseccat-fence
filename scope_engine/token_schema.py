"""授权令牌 schema —— 范围执法引擎的数据模型（W1 落码版，项目第一行代码）。

规格来源（Final (frozen)，2026-09-14，D-PT-11）：
- 范围执法规格 §2（AuthorizationToken / ScopeAsset 字段级规格）、
  §3（四元组判定：域名, IP, 端口, 动作类型）

单一定义源关系：
- TargetQuad / ActionType 在本模块定义（14 §3 权威），blackboard.schema 经此引用
- client_approvers（14 §2）是 client 层 APPROVAL_RECORD 的 approver_identity 比对基准
  （05 §3.11/§4.5，W1 契约 ValidationContext.registered_approvers 的令牌侧来源）
- 判定逻辑不在本模块：前缀树 / 网关 / resolver 按 14 §8 模块依赖顺序后续落码，
  本模块仅 schema（05 §5 实现顺序同理）
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

ActionType = Literal["scan", "detect_probe", "exploit_poc", "data_proof"]
"""四元组的动作类型维度（14 §2/§3）。"""

Technique = ActionType
"""令牌 allowed_techniques 的元素类型（14 §2：{scan, detect_probe, exploit_poc, data_proof}，
与 ActionType 同域——别名保持单一定义源）。"""


class TargetQuad(BaseModel):
    """范围判定粒度四元组（域名, IP, 端口, 动作类型）——14 §3。

    EXPLOIT_ATTEMPT.target 与 SCOPE_BOUNDARY_HIT.attempted_target 的字段类型，
    与范围引擎同源校验（05 §3.5）。
    """

    domain: str | None = None
    ip: str | None = None
    port: int | None = Field(default=None, ge=1, le=65535)  # None = 资产全端口
    action_type: ActionType


class PortRange(BaseModel):
    """端口区间（14 §2 ScopeAsset.ports 的元素；None 整体 = 全端口）。"""

    start: int = Field(ge=1, le=65535)
    end: int = Field(ge=1, le=65535)


class TimeWindow(BaseModel):
    """时间窗口（14 §2：engagement_window 合同期 / test_window 约定测试时段）。"""

    start: datetime
    end: datetime


class ThirdPartyDep(BaseModel):
    """第三方依赖被动记录（14 §5.2：仅记录域名与用途，禁止主动测试）。"""

    domain: str
    usage: str


class ScopeAsset(BaseModel):
    """范围资产（14 §2）。notes = 边缘资产标注 → 触发客户层审批（04 §9）。"""

    kind: Literal["domain", "ip", "cidr", "api_endpoint"]
    value: str
    ports: list[PortRange] | None = None  # None = 全端口
    actions: set[ActionType] = Field(default_factory=set)
    notes: str | None = None


class AuthorizationToken(BaseModel):
    """授权令牌（14 §2）：客户合同的可机读凭据，token_id 为全链引用主键。

    生命周期：draft（合同录入）→ active（签名验证通过）→ suspended/revoked（熔断/到期）。
    令牌失效三处独立联动（14 §2）：黑板拒收新消息 / 网关拒绝新建连接 / 工具层拒绝 L2+ 动作。
    """

    token_id: str  # ULID
    contract_hash: str  # 客户合同文件 SHA-256
    client_signature: str  # 可靠电子签名（《电子签名法》）
    engagement_window: TimeWindow
    test_window: TimeWindow | None = None  # 窗口外静默
    scope_assets: list[ScopeAsset] = Field(default_factory=list)
    allowed_techniques: set[Technique] = Field(default_factory=set)
    forbidden_actions: set[str] = Field(default_factory=set)  # {persistence, exfiltration, destructive, dos, ...} 工具层联动硬禁
    third_party_deps: list[ThirdPartyDep] = Field(default_factory=list)  # 自动识别 + 标记（FR-03）
    client_approvers: list[str] = Field(default_factory=list)  # 客户方审批人身份登记（审批通道路由）
    token_state: Literal["draft", "active", "suspended", "revoked"] = "draft"
    revocation_reason: str | None = None  # 吊销留痕


# ---------------------------------------------------------------------------
# 生命周期迁移表（14 §2 生命周期 + §6 恢复条款——单一定义源，M3-S1）
#
# 数据规格而非判定逻辑：合法迁移路径的权威声明，执行（状态机强制）在
# egress_gateway.TokenRegistry.set_state——本模块 docstring 的"判定逻辑
# 不在本模块"边界不变，迁移表属 §2 schema 规格。
# ---------------------------------------------------------------------------

#: 合法迁移：draft → active（签名验证通过）/ draft → revoked（合同作废）/
#: active → suspended（熔断，§6 动作 1）/ active → revoked（终态吊销）/
#: suspended → active（客户显式确认恢复，§6——仅 suspended 可恢复）/
#: suspended → revoked（终态吊销）。revoked 终态不可恢复（§6）。
TOKEN_TRANSITIONS: dict[str, frozenset[str]] = {
    "draft": frozenset({"active", "revoked"}),
    "active": frozenset({"suspended", "revoked"}),
    "suspended": frozenset({"active", "revoked"}),
    "revoked": frozenset(),  # 终态（14 §6：revoked 不可恢复）
}

#: 进入即强制 revocation_reason 留痕的状态（14 §2"吊销留痕"——
#: 挂起/吊销均须可归因，无 reason 的状态迁移拒绝）。
REASON_REQUIRED_STATES = frozenset({"suspended", "revoked"})
