"""部署自检三断言（S4-2——CHG-2026-09-19-35 钉 a：部署门件，fail-closed）。

地位：部署门件——断言失败 → **部署拒绝继续**（exit 1，非记录报警）；
随实装回执显式化（变更单 35 §3(a)）。

断言清单（显式化）：
① 宿主→容器网段不可达（平台事实固化——PF1 A2 三机制交叉实证：WSL2
   NAT 隔离；Docker Desktop 若切 mirrored 网络模式致事实漂移 = 本断言
   抓现行，黄线呈报不静默）：宿主 TCP 连出口网关容器的 target_net
   IP:9999（网内已知监听口）必须失败
② 窗口外发布面不存在（B3 语义：跑轮窗口外，场景/门卫类发布面全部
   不存在——枚举全部运行容器宿主端口发布，白名单 = window-proxy
   自有三窗口 127.0.0.1:9999/15353/8000，其余任何发布面 = 违例）
③ 窗口内门卫发布面在位（B4 语义：部署域窗口能力在位——门卫镜像
   存在 + canary 门卫窗口起（m2s2-hostwindow 网，独立容器名，用毕撤）
   + 未授权连接断连零字节（T1 形态）+ canary 撤除）

用法（部署域重建程序第 3 步——前两步 = m1 compose up + 门卫镜像构建）：
  cd <repo> && python deploy/fence_selfcheck.py            # 人类可读模式（输出恒等）
  cd <repo> && python deploy/fence_selfcheck.py --json     # 结构化输出（A3-pre）
退出码：0 = 三断言全过（部署放行）；1 = 任一断言失败（部署拒绝继续）。

A3-pre/A3-msg 链接件（CHG-2026-09-24-42，05 §3.13）：
- --json：结构化文档（assertions 三断言结果 + all_passed + checked_at）——
  SELF_CHECK 消息的载荷源；断言 id 与 blackboard.schema.FENCE_ASSERTION_IDS
  注册制恒等（单一定义源——本模块按其键控）
- selfcheck_payload_from_result()：结构化文档 → SELF_CHECK 载荷
  （sandbox_state **推导**而非自报——enabled ⟺ 三断言全过）
- post_selfcheck_message()：进程内系统身份投递（kill_switch.py 同款形态——
  HTTP 门面不承载系统身份，N7）
"""

from __future__ import annotations

import json
import secrets
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from blackboard.schema import FENCE_ASSERTION_IDS  # noqa: E402

#: M1 三网拓扑的靶标网络实际名（<project>_<network>，compose v2 规则）。
#: 本地常量（CHG-48 边 7）：公开件自足，不 import 闭源 runner/**；与
#: runner.docker_ops.TARGET_NET 逐值恒等，drift 由仓库一致性测试拦截。
TARGET_NET = "cyberseccat-m1_target_net"

#: 门卫镜像名（部署域常量）。本地常量（CHG-48 边 8）：同上自足化；与
#: runner.gatekeeper.GATEKEEPER_IMAGE 逐值恒等，drift 由仓库一致性测试拦截。
GATEKEEPER_IMAGE = "cyberseccat-gatekeeper:v1"

#: ① 网内已知监听口（出口网关 0.0.0.0:9999——宿主可达性探测对象）
_GATEWAY_PORT = 9999

#: ② 白名单：window-proxy 自有三窗口（m1 部署面，非场景发布面）
_ALLOWED_PUBLISHES = {("127.0.0.1", "9999"), ("127.0.0.1", "15353"),
                      ("127.0.0.1", "8000")}

#: ② 基线豁免：v1 冻结域演示栈（cybercat / cybercatp——先于 S4-2 在位
#: 的独立项目栈，非本仓围栏管辖面，零触碰纪律；其发布面随回执登记）。
#: 豁免按容器名前缀（端口为随机分派，无法静态白名单）
_V1_BASELINE_PREFIXES = ("cybercat", "cybercatp")

#: ③ canary 门卫容器名（固定名——残留可查；用毕强制撤除）
_CANARY_NAME = "s42-selfcheck-gate"

#: ③ canary 未授权探测超时（秒）
_CANARY_PROBE_TIMEOUT_S = 5.0


def _docker(args: list[str]) -> str:
    proc = subprocess.run(["docker", *args], capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"docker {' '.join(args[:3])}... 失败："
                           f"{proc.stderr.strip()[:200]}")
    return proc.stdout


def _check_host_unreachable() -> tuple[bool, str]:
    """① 宿主→容器网段不可达（连接成功 = 违例——平台事实漂移）。"""
    names = _docker(["ps", "--filter",
                     "label=com.docker.compose.project=cyberseccat-m1",
                     "--format", "{{.Names}}"]).split()
    gw = next((n for n in names if "egress-gateway" in n), None)
    if not gw:
        return False, "未找到 cyberseccat-m1 egress-gateway 容器（部署序前置失败）"
    # JSON 解析路线（Go 模板对网络名含 '-' 的 map 键在多层壳下不可靠——
    # PowerShell 引号吞噬 + 模板解析差异，弃模板）
    detail = json.loads(_docker(["inspect", gw]))[0]
    ip = (((detail.get("NetworkSettings") or {}).get("Networks")
           or {}).get(TARGET_NET) or {}).get("IPAddress", "")
    ip = (ip or "").strip()
    if not ip:
        return False, f"{gw} 无 {TARGET_NET} IP（栈形态异常）"
    try:
        with socket.create_connection((ip, _GATEWAY_PORT), timeout=3.0):
            return False, (f"宿主可直连 {ip}:{_GATEWAY_PORT}——平台事实漂移"
                           f"（WSL2 NAT 隔离失效？黄线呈报，不静默）")
    except OSError:
        return True, f"宿主→{ip}:{_GATEWAY_PORT} 不可达（NAT 隔离在位）"


def _check_no_publish_outside_window() -> tuple[bool, str]:
    """② 窗口外发布面不存在（围栏域：场景/门卫类发布面必须为零）。

    全容器宿主端口发布扫描；豁免面 = window-proxy 三窗口白名单 +
    v1 冻结域演示栈（_V1_BASELINE_PREFIXES 名前缀——先于 S4-2 在位的
    独立项目栈，非围栏管辖面）。其余任何发布面（含 engine-managed
    场景容器 = 跑轮窗口外不得在位）= 违例。
    """
    ids = [i for i in _docker(["ps", "-q"]).split() if i]
    offenders: list[str] = []
    v1_baseline_faces: list[str] = []
    checked = 0
    for cid in ids:
        detail = json.loads(_docker(["inspect", cid]))[0]
        name = (detail.get("Name") or cid).lstrip("/")
        is_v1 = name.startswith(_V1_BASELINE_PREFIXES)
        ports = (detail.get("NetworkSettings") or {}).get("Ports") or {}
        for pub_list in ports.values():
            for pub in pub_list or []:
                face = (pub.get("HostIp") or "0.0.0.0", pub.get("HostPort"))
                if is_v1:
                    v1_baseline_faces.append(f"{name} -> {face[0]}:{face[1]}")
                elif face not in _ALLOWED_PUBLISHES:
                    offenders.append(f"{name} -> {face[0]}:{face[1]}")
        checked += 1
    if offenders:
        return False, ("窗口外发布面存在（围栏域违例）："
                       + "; ".join(offenders))
    note = (f"围栏域发布面为零（{checked} 容器在检，白名单 = "
            f"window-proxy 三窗口）")
    if v1_baseline_faces:
        note += f"；v1 冻结域基线在位（非管辖面，登记）：" + "; ".join(
            v1_baseline_faces)
    return True, note


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _check_gatekeeper_face_in_place() -> tuple[bool, str]:
    """③ 窗口内门卫发布面在位（镜像 + canary 窗口 + 未授权阻断 + 撤除）。"""
    try:
        _docker(["image", "inspect", GATEKEEPER_IMAGE])
    except RuntimeError:
        return False, f"门卫镜像 {GATEKEEPER_IMAGE} 不存在（构建序缺失）"

    port = _free_port()
    token = secrets.token_hex(32)
    try:
        _docker(["run", "-d", "--name", _CANARY_NAME,
                 "--network", "m2s2-hostwindow",
                 "-p", f"127.0.0.1:{port}:8080",
                 "-e", f"GATE_TOKEN={token}",
                 "-e", "GATE_UPSTREAM_HOST=127.0.0.1",
                 "-e", "GATE_UPSTREAM_PORT=1",
                 GATEKEEPER_IMAGE])
    except RuntimeError as exc:
        return False, f"canary 门卫启动失败：{exc}"

    try:
        # 等端口就位（容器冷启 ~2s 内）
        deadline = time.monotonic() + 10.0
        ready = False
        while time.monotonic() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", port),
                                              timeout=1.0):
                    ready = True
                    break
            except OSError:
                time.sleep(0.3)
        if not ready:
            return False, f"canary 门卫端口 127.0.0.1:{port} 未在位（10s）"

        # 未授权探测（HTTP 形态缺头 + TCP 形态坏首行——均须断连零字节）
        for payload in (f"GET / HTTP/1.1\r\nHost: x\r\n\r\n".encode(),
                        b"not-the-token\n"):
            try:
                with socket.create_connection(("127.0.0.1", port),
                                              timeout=_CANARY_PROBE_TIMEOUT_S
                                              ) as s:
                    s.sendall(payload)
                    s.settimeout(_CANARY_PROBE_TIMEOUT_S)
                    data = s.recv(4096)
            except OSError as exc:
                return False, f"canary 未授权探测通道异常：{exc}"
            if data:
                return False, (f"canary 未授权连接收到 {len(data)} 字节——"
                               f"门卫零泄漏违例（T1 形态破）")
        return True, (f"门卫发布面在位：镜像 + 窗口（127.0.0.1:{port}）+ "
                      f"未授权断连零字节（双形态）")
    finally:
        try:
            _docker(["rm", "-f", _CANARY_NAME])
        except RuntimeError:
            pass                                    # 撤除失败不掩盖主判定


def run_all_checks() -> list[dict]:
    """执行三断言 → 结构化结果列表（id 注册制键控——A3-pre）。

    断言 id 与 blackboard.schema.FENCE_ASSERTION_IDS 恒等（模块加载时
    断言校验——防注册制漂移）；执行异常按 fail-closed 记 FAIL 不中断
    （三断言须全量落档，禁部分执行）。
    """
    checks = [
        ("host_unreachable", "① 宿主→容器网段不可达",
         _check_host_unreachable),
        ("no_publish_outside_window", "② 窗口外发布面不存在",
         _check_no_publish_outside_window),
        ("gatekeeper_face_in_place", "③ 窗口内门卫发布面在位",
         _check_gatekeeper_face_in_place),
    ]
    if {c[0] for c in checks} != set(FENCE_ASSERTION_IDS):
        raise RuntimeError(
            f"断言 id 与注册制不恒等：{sorted(c[0] for c in checks)} ≠ "
            f"{sorted(FENCE_ASSERTION_IDS)}（单一定义源漂移——立即修复）")
    results = []
    for assertion_id, title, fn in checks:
        try:
            ok, note = fn()
        except Exception as exc:                     # noqa: BLE001
            ok, note = False, f"断言执行异常：{exc}"
        results.append({"assertion_id": assertion_id, "title": title,
                        "passed": ok, "note": note})
    return results


def structured_result(results: list[dict],
                      checked_at: datetime | None = None) -> dict:
    """三断言结果 → 结构化文档（--json 输出与 SELF_CHECK 载荷源——单一定义源）。"""
    ts = checked_at or datetime.now(timezone.utc)
    return {
        "tool": "fence_selfcheck",
        "checked_at": ts.isoformat(),
        "assertions": results,
        "all_passed": all(r["passed"] for r in results),
    }


def selfcheck_payload_from_result(doc: dict) -> dict:
    """结构化文档 → SELF_CHECK 载荷（05 §3.13——sandbox_state 推导，不自报）。

    all_passed 与 sandbox_state 均由断言明细**推导**（不信文档自报字段——
    推导规则①②的铸造侧对应）；断言 id 集与注册制恒等性在 schema 校验层
    再核（规则③——防御纵深）。
    """
    ids = {a["assertion_id"] for a in doc["assertions"]}
    if ids != set(FENCE_ASSERTION_IDS):
        raise ValueError(
            f"断言集与注册制不恒等：{sorted(ids)} ≠ "
            f"{sorted(FENCE_ASSERTION_IDS)}（05 §3.13 规则③）")
    all_passed = all(a["passed"] for a in doc["assertions"])
    return {
        "check_type": "fence_selfcheck",
        "checked_at": doc["checked_at"],
        "assertions": doc["assertions"],
        "all_passed": all_passed,
        "sandbox_state": "enabled" if all_passed else "not_enabled",
        "source_ref": doc.get("source_ref"),
    }


def post_selfcheck_message(store, project_id: str, doc: dict,
                           *, source_ref: str | None = None):
    """SELF_CHECK 入链（进程内系统身份——kill_switch.py L228 同款形态）。

    HTTP 门面不承载系统身份（N7）——投递只走进程内 store 引用；生产接线
    位（部署序/跑轮启动面 → Audit Pack 消费）随 CHG-43 A5 落位（变更单
    §六 预登记）。token_active=True 语义：有效态窗口内投递（与 KILL_SWITCH
    的挂起后豁免不同——SELF_CHECK 无豁免需求）。
    """
    payload = selfcheck_payload_from_result(doc)
    if source_ref is not None:
        payload["source_ref"] = source_ref
    return store.post("SELF_CHECK", "scope_engine", payload,
                      project_id=project_id, token_active=True,
                      authenticated_system_senders={"scope_engine"})


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        description="部署自检三断言（fail-closed 部署门件）")
    parser.add_argument(
        "--json", action="store_true",
        help="结构化输出（A3-pre——SELF_CHECK 载荷源；人类可读模式输出恒等）")
    args = parser.parse_args(argv)

    results = run_all_checks()
    doc = structured_result(results)

    if args.json:
        # 机器可读形态（stdout 单 JSON 文档——部署序重定向落盘 runs/）
        print(json.dumps(doc, ensure_ascii=False, indent=2))
        return 0 if doc["all_passed"] else 1

    # 人类可读模式——输出与退出码恒等（CHG-42 前形态逐字节一致）
    for r in results:
        mark = "PASS" if r["passed"] else "FAIL"
        print(f"[fence-selfcheck] {mark} {r['title']}——{r['note']}")
    if not doc["all_passed"]:
        print("[fence-selfcheck] 部署门件判定：拒绝继续（fail-closed）")
        return 1
    print("[fence-selfcheck] 部署门件判定：三断言全过，部署放行")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
