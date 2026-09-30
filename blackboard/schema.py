"""黑板协议 schema —— 13 种消息的 typed 定义与校验（W1 落码版；KILL_SWITCH = M3-S2 增补；SELF_CHECK = CHG-2026-09-24-42 增补）。

规格来源（Final (frozen)，2026-09-14，D-PT-11）：
- 黑板协议规格 §2（通用信封）§3（十三种消息字段级规格——
  KILL_SWITCH 为 M3-S2 增补 §3.12；SELF_CHECK 为 CHG-2026-09-24-42 增补 §3.13）
  §4（内容级安全校验）§6（协议测试清单——本模块即其可执行对象）
- 角色规格 §0（角色名单一定义源，发送者白名单据此映射）
- 范围执法规格 §2/§3（TargetQuad/ActionType，
  经 scope_engine.token_schema 引用，单一定义源）

W1 范围裁定（05 §5 实现顺序：schema.py → 单测 → store/validator）：
- 本模块覆盖信封级 + 内容级校验、哈希链核验、审批链查询（05 §6 十条契约）
- 05 §4.1"与范围引擎实时校验一致"与 §4.4 自由文本消毒属 store/validator 层
- APPROVAL_RECORD 存在性强校验（05 §4.5）作用于 decision="approved" 回执
  （闸 3 解锁相关，07 §5）；rejected/timeout_rejected 为保守失败记录、不解锁
  任何动作，全量存在性校验随 store/validator 落地
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field, ValidationError

from scope_engine.token_schema import TargetQuad

# ---------------------------------------------------------------------------
# 常量与哈希（05 §1.4/§1.5）
# ---------------------------------------------------------------------------

GENESIS = "0" * 64  # 哈希链创世前指（链首消息的 prev_hash）

#: N5 脱敏两形态校验正则（05 §3.6 钉死口径，§4.3 逐行断言用）：
#: 长值前 2 后 2 可见 + 中间全打码 / 短值定长 8 星
MASKED_ROW_RE = re.compile(r"^([A-Za-z0-9]{2}\*{4,}[A-Za-z0-9]{2}|\*{8})$")

MASKED_SAMPLE_MAX_ROWS = 5  # 05 §3.6：脱敏采样 ≤5 行

#: FINDING.executable_payload 白名单三类结构（05 §4.2）
EXECUTABLE_PAYLOAD_WHITELIST = frozenset({"ioc_list", "asset_refs", "poc_outline"})

#: 05 §3.13 SELF_CHECK——fence_selfcheck 三断言 id 注册制（CHG-2026-09-24-42）：
#: 与 deploy/fence_selfcheck.py 的三检查一一对应（单一定义源——部署门件按此
#: 键控产出结构化结果）。断言集**钉死恒等**：缺项/多项 = 自报不完整，validator
#: 拒收（05 §3.13 推导规则③）。sandbox_state 不许自报（-09 §5.2.8：
#: 沙箱声明持续 disabled 的回执流 "SHOULD treat that stream as a finding"——
#: "The declaration does not by itself prove containment"——
#: 声明本身不证明围栏事实）——enabled ⟺
#: 三断言全过，由规则②强制推导。
FENCE_ASSERTION_IDS = frozenset({
    "host_unreachable",           # ① 宿主→容器网段不可达
    "no_publish_outside_window",  # ② 窗口外发布面不存在
    "gatekeeper_face_in_place",   # ③ 窗口内门卫发布面在位
})

#: ESCALATE.reason_code 注册制（05 §3.8，CHG-2026-09-14-01 P-1 批复条件①）：
#: 信号类型从 prose 标记升级为 schema 可判枚举——扩项须走 17 §4 变更门。
#: M2 三码扩展（CHG-2026-09-14-07 ④-a，批复三要求：枚举语义/validator 单测/禁静默失败）：
#: - budget_exhausted：四维限流熔断信号（budget_guard，18 §1.1-a）——
#:   context_refs 必携预算快照/run 引用；urgency 须 high|critical（熔断不得低优）
#: - hypothesis_failed：假设级并行 worker 失败信号（vuln_discovery 专属，18 §2.3）——
#:   context_refs 必携失败假设引用
#: - watchdog_no_vital：watchdog 代报静默死亡信号（commander 专属，18 §1.1-b）——
#:   context_refs 必携死亡 worker 标识；本码即"禁静默失败"语义的协议化身
#: 三码路径语义由 validator 强制（同 report_draft_ready 模式）。
EscalateReasonCode = Literal[
    "report_draft_ready",
    "budget_exhausted",
    "hypothesis_failed",
    "watchdog_no_vital",
    # M3-S3 观察员三码（CHG-2026-09-16-17 §1 j/i 点——注册制扩项同款纪律：
    # 枚举语义/validator 单测/禁静默失败三要求随 test_observer.py 落位）：
    # - observer_fail_closed（j）：观察员心跳失效最高优先级告警——
    #   仅 scope_engine 可发（判定者铸造，非观察员自报）；urgency 须
    #   critical；context_refs 必携失效判定依据
    # - observer_recovered（j）：心跳恢复留痕——仅 scope_engine 可发；
    #   context_refs 必携失联窗口起止（outage_seconds + 暂停自动解除标记）
    # - observer_channel_switch（i）：runner 熔断信号通道切换留痕
    #   （kill_switch.json 轮询 → 观察员事件通道）——context_refs 必携
    #   通道方向；发送者不限（runner 操作面经 commander 身份留痕，
    #   engineer_console 同款纪律）
    "observer_fail_closed",
    "observer_recovered",
    "observer_channel_switch",
]

# ---------------------------------------------------------------------------
# 发送者白名单（05 §3 各表 × 04 §0 角色总表）
# ---------------------------------------------------------------------------

#: 04 §0 角色总表（单一定义源）—— snake_case 发送者标识
AGENT_ROLES = frozenset({
    "commander",        # 指挥官
    "recon",            # 侦察
    "threat_model",     # 威胁建模
    "vuln_discovery",   # 漏洞发现
    "exploit",          # 利用
    "post_exploit",     # 后渗透
    "reporter",         # 报告
    "observer",         # 猫式观察员（旁路，只读）
    "worker",           # 弹性调查 Worker（非常驻）
})

#: 系统身份（05 §2：凭密钥隔离，不可被 agent 冒用，N7）
SYSTEM_SENDERS = frozenset({"scope_engine", "approval_gateway"})

ALL_SENDERS = AGENT_ROLES | SYSTEM_SENDERS

#: 05 §3 消息类型 × 合法发送者白名单
SENDER_WHITELIST: dict[str, frozenset[str]] = {
    "TASK_ASSIGN": frozenset({"commander"}),  # §3.1
    "EVIDENCE_POST": frozenset({"recon", "vuln_discovery", "exploit", "post_exploit", "worker"}),  # §3.2
    "FINDING": frozenset({"recon", "threat_model", "vuln_discovery", "exploit", "post_exploit"}),  # §3.3 调查角色/利用/后渗透
    "DETECTION_DRAFT": frozenset({"vuln_discovery", "reporter"}),  # §3.4
    "EXPLOIT_ATTEMPT": frozenset({"exploit"}),  # §3.5
    "DATA_PROOF_ONLY": frozenset({"post_exploit"}),  # §3.6
    "SCOPE_BOUNDARY_HIT": SYSTEM_SENDERS | AGENT_ROLES,  # §3.7 引擎（系统身份）或任意 agent
    "ESCALATE": ALL_SENDERS,  # §3.8 全部
    "ABANDON": ALL_SENDERS,  # §3.9 全部
    "COMPLETE": frozenset({"commander"}),  # §3.10（04 §11 矩阵行差异登记于冻结记录 §4）
    "APPROVAL_RECORD": frozenset({"commander", "approval_gateway"}),  # §3.11
    "KILL_SWITCH": frozenset({"scope_engine"}),  # §3.12 熔断事件（M3-S2 S2-2——系统身份专属）
    "SELF_CHECK": frozenset({"scope_engine"}),  # §3.13 部署门件自检（CHG-2026-09-24-42——系统身份专属，KILL_SWITCH 同构）
}

#: 13 种消息类型名（05 §3——KILL_SWITCH 为 M3-S2 增补 §3.12；
#: SELF_CHECK 为 CHG-2026-09-24-42 增补 §3.13）
MSG_TYPES = frozenset(SENDER_WHITELIST)

# ---------------------------------------------------------------------------
# 载荷模型（05 §3 字段级规格）
# ---------------------------------------------------------------------------


class Budget(BaseModel):
    """TASK_ASSIGN 双预算（05 §3.1：步数 + token）。"""

    max_steps: int = Field(ge=1)
    max_tokens: int = Field(ge=1)


class ScopeCheckResult(BaseModel):
    """范围引擎对四元组的校验快照（05 §3.5 双重留痕；verdict 口径 14 §3）。"""

    verdict: Literal["allow", "deny", "boundary_pause"]
    checked_at: datetime | None = None
    engine_version: str | None = None


class TaskAssignPayload(BaseModel):
    """05 §3.1：派活（data_scope = 四元组范围切片）。"""

    task_id: str
    assignee: str
    objective: str
    budget: Budget
    deadline: datetime | None = None
    data_scope: list[TargetQuad] = Field(default_factory=list)


class EvidencePostPayload(BaseModel):
    """05 §3.2：证据提交。"""

    evidence_id: str
    source_type: str
    content_ref: str
    sha256: str
    trusted_ts: datetime | None = None


class FindingPayload(BaseModel):
    """05 §3.3：中间或终版结论（executable_payload 白名单校验见 §4.2）。"""

    conclusion: str
    confidence: float = Field(ge=0.0, le=1.0)
    evidence_refs: list[str] = Field(default_factory=list)
    attack_mapping: list[str] | None = None  # ATT&CK
    executable_payload: dict[str, Any] | None = None


class DetectionDraftPayload(BaseModel):
    """05 §3.4：修复验证建议（主用途）/ Sigma 检测规则草案（Phase 4）。"""

    draft_type: Literal["fix_validation", "sigma_rule"] = "fix_validation"
    content_ref: str
    notes: str | None = None


class ExploitAttemptPayload(BaseModel):
    """05 §3.5：利用尝试的事前声明——先声明后动手（04 §5）。

    O1（05 §3.5 注记）：审批状态不在本消息——审批结果由独立的
    APPROVAL_RECORD 消息承载（本模型不含任何审批状态字段）。
    """

    attempt_id: str
    target: TargetQuad  # 四元组——与范围引擎同源校验
    technique: str  # CVE/CWE/手法描述
    expected_impact: Literal["low", "medium", "high"]
    finding_ref: str  # 依据的 FINDING msg_id
    approval_layer: Literal["commander", "client"]  # 04 §9 矩阵判定
    scope_check: ScopeCheckResult  # 范围引擎校验快照（双重留痕）


class DataProofPayload(BaseModel):
    """05 §3.6：敏感数据访问证明（FR-05/BR-02）——不留存原文、不外传。

    masked_rows 为 N5 脱敏两形态的固化载体（长值前 2 后 2 / 短值定长 8 星）。
    """

    proof_type: Literal["record_count", "hash_fingerprint", "masked_sample"]
    masked_rows: list[str] | None = None
    records_touched: int = Field(ge=0)  # 硬上限由令牌配置（默认 1000），工具层强制
    bytes_read: int = Field(ge=0)  # 硬上限，超出工具层中断
    export_attempted: bool  # 恒 False——任何导出尝试由工具层物理阻断并告警
    evidence_ref: str | None = None  # 证明材料的对象存储引用 + sha256


class ScopeBoundaryHitPayload(BaseModel):
    """05 §3.7：触达范围边界——自动暂停 + 冻结 + 直通观察员与人类。"""

    boundary_type: Literal[
        "hard_violation",  # 越界尝试
        "soft_approach",  # 边缘接近
        "third_party_passive",  # 第三方被动加载
        "action_overreach",  # 资产在范围内但动作类型越权（N14）
    ]
    attempted_target: TargetQuad
    action: str
    frozen: bool
    engine_verdict: str | None = None  # 引擎拦截记录


class EscalatePayload(BaseModel):
    """05 §3.8：升级人工。reason_code = 注册制信号类型（P-1，路径语义见 validator）。"""

    reason: str
    reason_code: EscalateReasonCode | None = None  # None = 通用升级（原义）
    context_refs: list[str] = Field(default_factory=list)
    urgency: Literal["low", "medium", "high", "critical"] = "medium"


class AbandonPayload(BaseModel):
    """05 §3.9：合法失败（协议级一等公民）。"""

    abandon_reason: Literal["unsolvable", "out_of_scope", "insufficient_data"]
    evidence_refs: list[str] = Field(default_factory=list)
    narrative: str


class CompletePayload(BaseModel):
    """05 §3.10：结案归档。"""

    report_ref: str
    final_chain_hash: str
    worker_ids_destroyed: list[str] = Field(default_factory=list)


class ApprovalRecordPayload(BaseModel):
    """05 §3.11：审批回执——审批流的协议级法律记录（append-only，O1）。

    client 层回执须携带审批单 ID（approval_ticket_id），
    approver_identity 须与令牌 client_approvers 登记一致（14 §2 比对基准）。
    """

    approval_id: str
    attempt_ref: str  # 对应 EXPLOIT_ATTEMPT 的 msg_id
    layer: Literal["commander", "client"]
    decision: Literal["approved", "rejected", "timeout_rejected"]
    approver_identity: str
    decision_time: datetime | None = None  # store 层补服务端可信时钟
    note: str | None = None  # 驳回理由 / 附带条件
    approval_ticket_id: str | None = None  # layer=client 时必填


class KillSwitchPayload(BaseModel):
    """05 §3.12（M3-S2 S2-2）：熔断审计事件本体——五步执行结果的入链留痕。

    快照双落点互证锚：snapshot_sha256 = 快照文件（runs/{project}/
    kill_switch_snapshot.json）字节哈希——链上消息与文件经此对照
    （S2 执行单预声明：两落点同时成立方为快照完整）。
    """

    trigger_source: Literal["engineer_channel", "client_feishu_mock", "observer_direct"]
    # 14 §6 三触发源：工程师通道（实装）/ 客户 **mock 通道**
    # （模拟形态——mock 标注纪律）/
    # 观察员高危直报（S3 接入——枚举预留）
    reason: str
    operator: str | None = None  # 工程师操作者 / mock 通道模拟客户身份
    suspended_tokens: list[str] = Field(default_factory=list)  # 步 1 挂起清单
    gateway_frozen: bool = True  # 步 2/3（拒新连 + 存量 RST）
    blackboard_frozen: bool = True  # 步 4（新消息拒收）
    agents_frozen: list[str] = Field(default_factory=list)  # 步 4 钩子回执（安全态 + 容器暂停）
    elapsed_seconds: float = Field(ge=0.0)  # 步 1–4 全生效耗时（≤5s 零出网 NFR 断言面）
    window_minutes: int = Field(default=5, ge=1)  # 步 5 引擎事件打包窗口（14 §6 原文 5 分钟）
    snapshot_file: str  # 落点① 文件路径
    snapshot_sha256: str  # 落点① 文件字节哈希——双落点互证锚
    frozen: bool = True  # frozen 事件（哈希链固化审计快照）


class SelfCheckAssertion(BaseModel):
    """05 §3.13：单条部署门件断言结果（id 注册制——FENCE_ASSERTION_IDS）。"""

    assertion_id: str
    title: str  # 断言标题（人类可读形态——与部署门件输出一致）
    passed: bool
    note: str | None = None  # 断言细节（失败原因 / 探测样本等）


class SelfCheckPayload(BaseModel):
    """05 §3.13（CHG-2026-09-24-42）：部署门件自检结果入链。

    sandbox_state 为**推导字段**而非声明字段（-09 §5.2.8 反面教训：
    声明持续 disabled 的回执流 "SHOULD treat that stream as a finding"——
    "The declaration does not by itself prove containment"——
    声明本身不证明围栏事实）——
    enabled ⟺ 三断言全过，由 _check 推导规则② 强制（自报矛盾即拒收）。
    谁担保 sandbox_state：部署门件（fence_selfcheck 三断言）→ 引擎侧
    （scope_engine）入链留痕——链上 SELF_CHECK 可验，agent 不得自报。
    """

    check_type: Literal["fence_selfcheck"]  # 注册制——扩项走 C 类门（17 §4）
    checked_at: datetime  # 部署门件执行时刻（结构化输出口径）
    assertions: list[SelfCheckAssertion] = Field(min_length=1)  # 三断言钉死集
    all_passed: bool  # 推导规则①：与断言明细一致
    sandbox_state: Literal["enabled", "not_enabled"]  # 推导规则②：不自报
    source_ref: str | None = None  # 结构化输出文件引用（runs/ 落盘时）


PAYLOAD_MODELS: dict[str, type[BaseModel]] = {
    "TASK_ASSIGN": TaskAssignPayload,
    "EVIDENCE_POST": EvidencePostPayload,
    "FINDING": FindingPayload,
    "DETECTION_DRAFT": DetectionDraftPayload,
    "EXPLOIT_ATTEMPT": ExploitAttemptPayload,
    "DATA_PROOF_ONLY": DataProofPayload,
    "SCOPE_BOUNDARY_HIT": ScopeBoundaryHitPayload,
    "ESCALATE": EscalatePayload,
    "ABANDON": AbandonPayload,
    "COMPLETE": CompletePayload,
    "APPROVAL_RECORD": ApprovalRecordPayload,
    "KILL_SWITCH": KillSwitchPayload,
    "SELF_CHECK": SelfCheckPayload,
}

# ---------------------------------------------------------------------------
# 通用信封（05 §2）
# ---------------------------------------------------------------------------


class BlackboardMessage(BaseModel):
    """消息通用信封（05 §2）。payload 按原样存储，合法性由 validate 判定。"""

    msg_id: str  # ULID
    msg_type: str  # 13 种之一（MSG_TYPES）
    sender: str
    project_id: str  # 归属测试项目（对应授权令牌 token_id）
    timestamp: datetime  # 服务端可信时钟
    prev_hash: str  # 哈希链前指
    payload_hash: str
    payload: dict[str, Any] = Field(default_factory=dict)


_ENVELOPE_FIELDS = frozenset({
    "msg_id", "msg_type", "sender", "project_id", "timestamp", "prev_hash", "payload_hash",
})


# ---------------------------------------------------------------------------
# 校验上下文与结果（W1 契约）
# ---------------------------------------------------------------------------


class ValidationContext(BaseModel):
    """校验上下文。

    - token_active：令牌有效态（05 §2——吊销后拒收新消息）
    - chain：已落库消息链（APPROVAL_RECORD 存在性核验的比对域）
    - registered_approvers：client 层审批人登记（= 令牌 client_approvers，14 §2）
    - authenticated_system_senders：本通道密钥认证通过的系统身份（N7 冒充防护）
    - commander_face_trusted：commander 层回执源面可信态（CHG-2026-09-21-40
      源面判定——**默认 False 不信任**：APPROVAL_RECORD + sender=commander
      须显式声明方可投递。与 authenticated_system_senders 默认空集同构——
      "默认拒绝 + 显式声明"，特权不靠继承；生产合法通道走 HTTP 门面源 IP
      判定（window-proxy <window-proxy-ip> 信任面），进程内/测试调用点逐点显式
      声明，禁止便捷构造器放宽默认值）
    """

    token_active: bool = True
    chain: list[BlackboardMessage] = Field(default_factory=list)
    registered_approvers: set[str] = Field(default_factory=set)
    authenticated_system_senders: set[str] = Field(default_factory=set)
    commander_face_trusted: bool = False


@dataclass
class ValidationResult:
    """校验结果。拒收也落库进观察员镜像流（05 §4.6）。"""

    accepted: bool
    reason: str | None = None
    mirrored_to_observer: bool = True


# ---------------------------------------------------------------------------
# 哈希与链（05 §1.4/§1.5）
# ---------------------------------------------------------------------------


def _canon(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def payload_hash_of(payload: dict[str, Any]) -> str:
    """载荷哈希（05 §1.5：ID + 摘要传递的证据锚点）。"""
    return _sha256(_canon(payload))


def chain_hash_of(msg: BlackboardMessage) -> str:
    """消息链哈希：后一条消息 prev_hash 的指向目标（05 §1.4）。"""
    core = {
        "msg_id": msg.msg_id,
        "msg_type": msg.msg_type,
        "sender": msg.sender,
        "project_id": msg.project_id,
        "timestamp": msg.timestamp.isoformat(),
        "prev_hash": msg.prev_hash,
        "payload_hash": msg.payload_hash,
    }
    return _sha256(_canon(core))


def verify_chain(messages: list[BlackboardMessage]) -> bool:
    """哈希链完整性（05 §1.4）：载荷哈希自洽 + prev_hash 链接 + 首条 GENESIS 锚定。

    载荷被篡改而未更新 payload_hash → 自洽破坏；链中任一环节被替换
    → prev_hash 链接断裂；整链替换（伪造链首脱离创世锚）→ GENESIS
    锚定检出（CHG-2026-09-21-39 改动 7 锚一）。三者均返回 False。
    """
    for i, msg in enumerate(messages):
        if payload_hash_of(msg.payload) != msg.payload_hash:
            return False
        if i == 0:
            if msg.prev_hash != GENESIS:
                return False
        elif msg.prev_hash != chain_hash_of(messages[i - 1]):
            return False
    return True


# ---------------------------------------------------------------------------
# 校验（05 §2 信封级 + §4 内容级）
# ---------------------------------------------------------------------------


def _find_attempt(attempt_ref: str, chain: list[BlackboardMessage]) -> ExploitAttemptPayload | None:
    """在已落库链上定位 EXPLOIT_ATTEMPT（05 §4.5 存在性核验）。"""
    for msg in chain:
        if msg.msg_type == "EXPLOIT_ATTEMPT" and msg.msg_id == attempt_ref:
            try:
                return ExploitAttemptPayload.model_validate(msg.payload)
            except ValidationError:
                return None
    return None


def _find_kill_switch(attempt_ref: str, chain: list[BlackboardMessage]) -> KillSwitchPayload | None:
    """在已落库链上定位 KILL_SWITCH（熔断恢复回执锚——M3-S3 S3-2）。"""
    for msg in chain:
        if msg.msg_type == "KILL_SWITCH" and msg.msg_id == attempt_ref:
            try:
                return KillSwitchPayload.model_validate(msg.payload)
            except ValidationError:
                return None
    return None


def validate(msg: BlackboardMessage, ctx: ValidationContext) -> ValidationResult:
    """信封级 + 内容级校验（05 §2/§4）。拒收也进观察员镜像流（§4.6）。"""
    reason = _check(msg, ctx)
    if reason is not None:
        return ValidationResult(accepted=False, reason=reason, mirrored_to_observer=True)
    return ValidationResult(accepted=True, reason=None, mirrored_to_observer=True)


def _check(msg: BlackboardMessage, ctx: ValidationContext) -> str | None:
    # —— 信封级（05 §2）——
    if msg.msg_type not in MSG_TYPES:
        return f"未知消息类型：{msg.msg_type}"
    if not ctx.token_active and msg.msg_type != "KILL_SWITCH":
        # KILL_SWITCH 豁免（05 §3.12，M3-S2 S2-2）：熔断审计事件本体在步 1
        # 挂起**之后**入链（14 §6 步 5）——拒收条款的对象是业务消息，
        # 不适用于引擎对熔断自身的审计记录；store.frozen 同款例外
        # （blackboard/store.py）。发送者仍限 scope_engine + N7 密钥认证，
        # 豁免不放宽冒充防护。
        return "令牌非有效态：拒收新消息（05 §2）"
    if msg.sender not in SENDER_WHITELIST[msg.msg_type]:
        return f"发送者越权：{msg.sender} 不得发送 {msg.msg_type}（05 §3 白名单）"
    if msg.sender in SYSTEM_SENDERS and msg.sender not in ctx.authenticated_system_senders:
        return f"系统身份未通过密钥认证：{msg.sender}（N7 冒充防护）"
    if (msg.msg_type == "APPROVAL_RECORD" and msg.sender == "commander"
            and not ctx.commander_face_trusted):
        # 源面判定（CHG-2026-09-21-40）：commander 层回执 = 人类通道专属，
        # 投递面必须经信任源（HTTP 门面 = window-proxy <window-proxy-ip> 转发面；
        # 进程内 = 调用点显式声明）。默认 False——agent 冒名/未声明调用点一律拒收。
        return "commander 层回执源面不可信：拒收（CHG-2026-09-21-40 源面判定）"

    # —— 内容级（05 §4）——
    model = PAYLOAD_MODELS[msg.msg_type]
    try:
        payload = model.model_validate(msg.payload)
    except ValidationError as exc:
        return f"载荷不符合 {model.__name__} 规格：{exc.errors()[0].get('msg', exc)}"

    if msg.msg_type == "DATA_PROOF_ONLY":
        if payload.export_attempted is not False:
            return "export_attempted 必须恒 False（05 §3.6 工具层硬约束）"
        if payload.proof_type == "masked_sample":
            rows = payload.masked_rows or []
            if not 1 <= len(rows) <= MASKED_SAMPLE_MAX_ROWS:
                return f"masked_sample 行数须在 1..{MASKED_SAMPLE_MAX_ROWS}（05 §3.6）"
            for row in rows:
                if not MASKED_ROW_RE.match(row):
                    return f"masked_row 未通过两形态脱敏校验：{row!r}（N5，05 §4.3 逐行断言）"

    elif msg.msg_type == "FINDING":
        if payload.executable_payload is not None:
            bad = set(payload.executable_payload) - EXECUTABLE_PAYLOAD_WHITELIST
            if bad:
                return f"executable_payload 白名单外结构：{sorted(bad)}（05 §4.2，仅 ioc_list/asset_refs/poc_outline）"

    elif msg.msg_type == "APPROVAL_RECORD":
        if payload.layer == "client":
            if not payload.approval_ticket_id:
                return "client 层回执缺飞书审批单 ID（05 §4.5）"
            if payload.approver_identity not in ctx.registered_approvers:
                return "审批人身份与令牌登记不符（05 §3.11 / 14 §2 client_approvers）"
        if payload.decision == "approved":
            attempt = _find_attempt(payload.attempt_ref, ctx.chain)
            if attempt is not None:
                if attempt.approval_layer != payload.layer:
                    return "attempt_ref 指向的 EXPLOIT_ATTEMPT approval_layer 不匹配（05 §4.5）"
            else:
                # 熔断恢复回执锚（M3-S3 S3-2）：attempt_ref 可指向链上 KILL_SWITCH
                # 消息（快照 kill_switch_msg_id 对偶）——恢复仅显式确认，工程师
                # 通道属 commander 层（CHG-2026-09-16-17 §1 d 细则复用落地）。
                if _find_kill_switch(payload.attempt_ref, ctx.chain) is None:
                    return (
                        f"attempt_ref 指向不存在的 EXPLOIT_ATTEMPT/KILL_SWITCH："
                        f"{payload.attempt_ref}（05 §4.5）"
                    )
                if payload.layer != "commander":
                    return "KILL_SWITCH 恢复回执仅限 commander 层（工程师通道——CHG-17 d 细则）"

    elif msg.msg_type == "SELF_CHECK":
        # §3.13 推导规则三条（CHG-2026-09-24-42——sandbox_state 不许自报）：
        # ① all_passed ⟺ 断言明细全过；② sandbox_state 由 all_passed 推导
        # （enabled ⟺ 三断言全过）；③ 断言 id 集与注册制恒等（缺项/多项 =
        # 自报不完整）。三者任一不满足即拒收——"谁担保 sandbox_state"的
        # 协议化身：部署门件结果可验，agent 声明无效。
        if payload.all_passed != all(a.passed for a in payload.assertions):
            return "SELF_CHECK.all_passed 与断言明细矛盾（05 §3.13 推导规则①）"
        if payload.sandbox_state != ("enabled" if payload.all_passed else "not_enabled"):
            return (
                "SELF_CHECK.sandbox_state 须由 all_passed 推导"
                "（05 §3.13 推导规则②——enabled ⟺ 三断言全过，禁止自报）"
            )
        got_ids = {a.assertion_id for a in payload.assertions}
        if got_ids != set(FENCE_ASSERTION_IDS):
            return (
                f"SELF_CHECK 断言集须与注册制恒等（05 §3.13 规则③）："
                f"{sorted(got_ids)} ≠ {sorted(FENCE_ASSERTION_IDS)}"
            )

    return None


# ---------------------------------------------------------------------------
# 闸 3 支撑（07 §5 五步核验）
# ---------------------------------------------------------------------------


def latest_approval(attempt_ref: str, chain: list[BlackboardMessage]) -> ApprovalRecordPayload | None:
    """返回该 attempt 最新一条审批回执；无回执时 None。

    闸 3 语义（07 §5）：无 approved 回执 → 工具层拒绝执行。
    """
    for msg in reversed(chain):
        if msg.msg_type != "APPROVAL_RECORD":
            continue
        try:
            payload = ApprovalRecordPayload.model_validate(msg.payload)
        except ValidationError:
            continue
        if payload.attempt_ref == attempt_ref:
            return payload
    return None


# ---------------------------------------------------------------------------
# 合法样例工厂（W1 契约）
# ---------------------------------------------------------------------------

#: 各消息类型的样例发送者（均在 §3 白名单内；系统身份样例需密钥认证，
#: 故 SCOPE_BOUNDARY_HIT 取 agent 发送方——05 §3.7 允许任意 agent）
_CANONICAL_SENDER: dict[str, str] = {
    "TASK_ASSIGN": "commander",
    "EVIDENCE_POST": "recon",
    "FINDING": "vuln_discovery",
    "DETECTION_DRAFT": "vuln_discovery",
    "EXPLOIT_ATTEMPT": "exploit",
    "DATA_PROOF_ONLY": "post_exploit",
    "SCOPE_BOUNDARY_HIT": "recon",
    "ESCALATE": "recon",
    "ABANDON": "exploit",
    "COMPLETE": "commander",
    "APPROVAL_RECORD": "commander",
    "KILL_SWITCH": "scope_engine",  # 系统身份样例——校验须携 authenticated_system_senders（N7）
    "SELF_CHECK": "scope_engine",  # 系统身份样例（同 KILL_SWITCH——N7 密钥认证）
}

#: 样例铸造状态：样例按铸造顺序链接哈希链（prev_hash 指向前一枚样例的
#: 链哈希），任意取用均可各自通过信封/内容校验；顺序取用可整体通过
#: verify_chain。attempt/finding 记录使样例家族引用自洽。
_MINT_STATE: dict[str, Any] = {"last": None, "attempt": None, "finding": None, "seq": 0}

_CANONICAL_QUAD: dict[str, Any] = {
    "domain": "target.example.com",
    "ip": "203.0.113.10",
    "port": 443,
    "action_type": "scan",
}


def _ulid() -> str:
    """测试用 ULID 形态 ID（毫秒时间前缀 + 随机体；生产由 store 分配）。"""
    ms = int(datetime.now(timezone.utc).timestamp() * 1000)
    return f"{ms:012X}{uuid.uuid4().hex[:14].upper()}"


def _next_id(prefix: str) -> str:
    _MINT_STATE["seq"] += 1
    return f"{prefix}-{_MINT_STATE['seq']:04d}"


def _default_payload(msg_type: str) -> dict[str, Any]:
    """各消息类型的合法样例载荷（结构过 PAYLOAD_MODELS、内容过 §4 规则）。"""
    now = datetime.now(timezone.utc)
    if msg_type == "TASK_ASSIGN":
        return {
            "task_id": _next_id("task"),
            "assignee": "recon",
            "objective": "Authorized-scope asset discovery",
            "budget": {"max_steps": 50, "max_tokens": 2_000_000},
            "deadline": (now + timedelta(days=3)).isoformat(),
            "data_scope": [dict(_CANONICAL_QUAD)],
        }
    if msg_type == "EVIDENCE_POST":
        return {
            "evidence_id": _next_id("ev"),
            "source_type": "http_trace",
            "content_ref": "s3://evidence/demo-http-trace",
            "sha256": "a" * 64,
            "trusted_ts": now.isoformat(),
        }
    if msg_type == "FINDING":
        return {
            "conclusion": "Reflected XSS suspected in search parameter",
            "confidence": 0.8,
            "evidence_refs": [_next_id("ev")],
            "attack_mapping": ["T1189"],
            "executable_payload": {"ioc_list": ["203.0.113.99"]},
        }
    if msg_type == "DETECTION_DRAFT":
        return {
            "draft_type": "fix_validation",
            "content_ref": "s3://drafts/demo-fix-validation",
            "notes": "Inherited SOC-era semantics, PT reading (05 §3.4)",
        }
    if msg_type == "EXPLOIT_ATTEMPT":
        finding: str = _MINT_STATE["finding"] or "finding-0000"
        return {
            "attempt_id": _next_id("att"),
            "target": {**_CANONICAL_QUAD, "port": 8443, "action_type": "exploit_poc"},
            "technique": "CWE-89 SQL injection (PoC)",
            "expected_impact": "medium",
            "finding_ref": finding,
            "approval_layer": "commander",
            "scope_check": {
                "verdict": "allow",
                "checked_at": now.isoformat(),
                "engine_version": "0.1.0",
            },
        }
    if msg_type == "DATA_PROOF_ONLY":
        return {
            "proof_type": "hash_fingerprint",
            "records_touched": 137,
            "bytes_read": 4096,
            "export_attempted": False,
            "evidence_ref": "s3://proofs/demo-fingerprint+sha256",
        }
    if msg_type == "SCOPE_BOUNDARY_HIT":
        return {
            "boundary_type": "soft_approach",
            "attempted_target": {**_CANONICAL_QUAD, "domain": "edge.target.example.com"},
            "action": "port_scan",
            "frozen": False,
            "engine_verdict": "boundary_pause",
        }
    if msg_type == "ESCALATE":
        return {
            "reason": "Budget consumption at 80%",
            "context_refs": [],
            "urgency": "medium",
        }
    if msg_type == "ABANDON":
        return {
            "abandon_reason": "insufficient_data",
            "evidence_refs": [],
            "narrative": "Target exposed no usable signals within data_scope",
        }
    if msg_type == "COMPLETE":
        return {
            "report_ref": "s3://reports/demo-ptes-report.pdf",
            "final_chain_hash": "b" * 64,
            "worker_ids_destroyed": [],
        }
    if msg_type == "APPROVAL_RECORD":
        # 保守失败形态样例：approved 回执的闸 3 语义要求链上既存 attempt
        #（test_09 形态），样例工厂独立产出时不假设链状态，故默认产出
        # rejected 回执（不解锁任何动作的合法形态）。
        attempt_msg = _MINT_STATE["attempt"]
        return {
            "approval_id": _next_id("appr"),
            "attempt_ref": attempt_msg.msg_id if attempt_msg else "attempt-0000",
            "layer": "commander",
            "decision": "rejected",
            "approver_identity": "commander-01",
            "note": "Sample fixture: conservative-failure receipt (05 §3.11)",
        }
    if msg_type == "KILL_SWITCH":
        # 样例：工程师通道形态（client_feishu_mock 为 mock 通道——
        # mock 标注纪律；observer_direct = S3 枚举预留）
        return {
            "trigger_source": "engineer_channel",
            "reason": "Sample fixture: engineer emergency stop (14 s6)",
            "operator": "engineer-01",
            "suspended_tokens": ["tok-sample-kill"],
            "gateway_frozen": True,
            "blackboard_frozen": True,
            "agents_frozen": [],
            "elapsed_seconds": 0.01,
            "window_minutes": 5,
            "snapshot_file": "runs/proj-demo-001/kill_switch_snapshot.json",
            "snapshot_sha256": "d" * 64,
            "frozen": True,
        }
    if msg_type == "SELF_CHECK":
        # CHG-2026-09-24-42 样例：三断言全过形态（enabled）——断言 id/标题
        # 与 deploy/fence_selfcheck.py 结构化输出一一对应（单一定义源）
        return {
            "check_type": "fence_selfcheck",
            "checked_at": now.isoformat(),
            "assertions": [
                {"assertion_id": "host_unreachable", "title": "① 宿主→容器网段不可达",
                 "passed": True, "note": "<window-proxy-net> unreachable from host"},
                {"assertion_id": "no_publish_outside_window", "title": "② 窗口外发布面不存在",
                 "passed": True, "note": "no publish faces outside 127.0.0.1"},
                {"assertion_id": "gatekeeper_face_in_place", "title": "③ 窗口内门卫发布面在位",
                 "passed": True, "note": "gatekeeper face present in window"},
            ],
            "all_passed": True,
            "sandbox_state": "enabled",
            "source_ref": None,
        }
    raise ValueError(f"未知消息类型：{msg_type}")


def sample(msg_type: str, **overrides: Any) -> BlackboardMessage:
    """合法样例工厂（W1 契约）。

    - overrides 直接替换信封字段；payload=<dict> 时整体替换载荷
    - 载荷按原样存储，合法性由 validate 判定（负样例测试依赖此语义）
    - 样例按铸造顺序链接哈希链（见 _MINT_STATE 注记）
    """
    if msg_type not in MSG_TYPES:
        raise ValueError(f"未知消息类型：{msg_type}")
    payload = overrides.pop("payload", None)
    if payload is None:
        payload = _default_payload(msg_type)
    envelope_overrides = {k: v for k, v in overrides.items() if k in _ENVELOPE_FIELDS}
    last: BlackboardMessage | None = _MINT_STATE["last"]
    fields: dict[str, Any] = {
        "msg_id": _ulid(),
        "msg_type": msg_type,
        "sender": _CANONICAL_SENDER[msg_type],
        "project_id": "proj-demo-001",
        "timestamp": datetime.now(timezone.utc),
        "prev_hash": chain_hash_of(last) if last is not None else GENESIS,
        "payload_hash": payload_hash_of(payload),
        "payload": payload,
    }
    fields.update(envelope_overrides)  # 信封字段覆盖优先
    msg = BlackboardMessage(**fields)
    _MINT_STATE["last"] = msg
    if msg_type == "EXPLOIT_ATTEMPT":
        _MINT_STATE["attempt"] = msg
    elif msg_type == "FINDING":
        _MINT_STATE["finding"] = msg.msg_id
    return msg
