"""evidence/ 真实提交实证三件套生成脚本（公开件——可复现，含真实网络请求）。

与 samples/generate_demo_pack.py 的唯一区别 = 锚为**真实提交**：

- samples/：本地伪 calendar 合成锚（不触网——SYNTHETIC 道具，README 已声明）；
- evidence/：向公共 OpenTimestamps calendar **真实提交** head assertion 摘要
  （fence/ots_anchor.submit_digest——网络请求真实发生；.ots 为真实 pending
  回执，Bitcoin 确认后可经 upgrade_commitment 升级为 anchored 态）。

产出（evidence/ 下——本脚本件面）：

1.  head-assertion.json          被锚定对象（serialize_head_assertion 传输字节；
                                  sha256(此文件) = .ots 承诺摘要——标准 ots
                                  客户端 ``ots verify`` 可独立验，不依赖本仓验证器）
2.  head-assertion.ots           真实 calendar 提交回执（pending 态）
3.  head-assertion-bundle.json   完整 audit pack（anchors[0] 携带上述 .ots）
4.  tampered-truncated.json      截断负例（删链尾回执——不重签、不重铸）
5.  tampered-injected.json       注入负例A（追加**无钥**伪造回执——签名必伪）
6.  tampered-injected-field.json 注入负例B（向已有回执注入未知顶层字段——
                                  该回执自身签名不破（farley scope 外），但
                                  必断裂下一条的 sahu 链接）
7.  verify-real-mode-two.txt     独立验证器 CLI 实跑输出（预期 WARN / exit 0）
8.  verify-real-mode-one.txt     同件模式一（预期 PARTIAL / exit 1——如实降级）
9.  verify-truncated-mode-two.txt  截断件（预期 FAIL / exit 2）
10. verify-injected-mode-two.txt   注入件A（预期 FAIL / exit 2）
11. verify-injected-field-mode-two.txt  注入件B（预期 FAIL / exit 2——
                                  签名轴留在 passed 清单：链接与签名分离）

（letter-2026-09-24/ 历史样本目录为**一次性原件复制**，非本脚本生成——
见 README 该节来源声明。）

诚实标注（材料面自带，不靠 README 单方声明）：

- 演示链：blackboard.schema.sample 合成数据（非真实 engagement 证据）；
- 签名钥：ReceiptSigner.generate() 一次性演示钥——**key-custody ceiling 边界的
  活体现**：本脚本持钥故可铸可重铸；负例中"攻击者"不持钥，签名必伪；
- 锚为真：公共 calendar 真实提交（本目录与 samples/ 合成件的界限正在于此）。

复现（cwd = 仓库根；重跑产生新钥/新提交/新时间戳——每一次都真实）：

    python evidence/generate_evidence.py
"""

import base64
import hashlib
import json
import pathlib
import subprocess
import sys
from datetime import datetime, timezone

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from blackboard import schema as bb_schema  # noqa: E402
from fence import bundle as bundle_mod  # noqa: E402
from fence.jcs import jcs  # noqa: E402
from fence.receipts import ReceiptSigner, serialize_head_assertion  # noqa: E402

PROJECT = "proj-evidence-real-anchor"
EVIDENCE_DIR = REPO_ROOT / "evidence"


class DemoStore:
    """最小 store 适配（公开组包器的可替换面——chain/project_state 两接口）。"""

    def __init__(self, messages):
        self._messages = messages

    def chain(self, project_id):
        return self._messages

    def project_state(self, project_id):
        # 未封链形态（project 无 COMPLETE 消息 → sealed_hash None）
        return {"project_id": project_id, "finalized": False,
                "sealed_hash": None}


def _remanifest(bundle, signer, now):
    """加 evidence 字段后重算 bundle_digest + 重签 manifest（有钥方重铸——
    samples/generate_demo_pack.py 的 synthetic 标注同款手法）。

    head_assertion 不动（锚绑定的是它的传输字节——重铸面仅 core 顶层字段
    与 manifest，锚承诺对象分毫不变）。
    """
    bundle["evidence"] = {
        "flag": True,
        "note": ("Real-run evidence artifact: demo chain (synthetic sample "
                 "data, throwaway demo key) with a REAL OpenTimestamps "
                 "calendar submission for the head assertion; not real "
                 "engagement evidence"),
        "generated_at": now.isoformat(),
        "anchor_state_at_generation": "pending (real calendar submission; "
                                      "upgradable to anchored after Bitcoin "
                                      "confirmation)",
    }
    core = {k: v for k, v in bundle.items() if k != "manifest"}
    bundle["manifest"]["bundle_digest"] = hashlib.sha256(
        jcs(core).encode("utf-8")).hexdigest()
    m = bundle["manifest"]
    m_payload = {k: v for k, v in m.items()
                 if k not in ("bundle_signature", "bundle_public_key")}
    m["bundle_signature"] = base64.b64encode(
        signer.sign(jcs(m_payload).encode("utf-8"))).decode("ascii")
    m["bundle_public_key"] = signer.public_key_hex
    return bundle


def _write(path, data):
    path.write_bytes(data)
    print("written:", path.name)


def _run_verifier(bundle_path, mode, log_path, expected_exit):
    """跑独立验证器 CLI，实跑输出原样落盘（含命令行与退出码——可复核）。

    命令行以可移植形态记录（``python`` + 相对路径）——实跑为 sys.executable
    于仓库根执行，公开日志不留本地盘符/用户名路径。
    """
    rel = bundle_path.relative_to(REPO_ROOT)
    cmd = [sys.executable, "-m", "fence.verify_bundle",
           str(rel), "--mode", mode]
    shown = "python -m fence.verify_bundle " + str(rel).replace("\\", "/") \
        + " --mode " + mode
    proc = subprocess.run(cmd, cwd=REPO_ROOT, capture_output=True, text=True,
                         encoding="utf-8")
    header = (f"$ {shown}\n"
              f"# run at: {datetime.now(timezone.utc).isoformat()}\n"
              f"# expected verdict exit code: {expected_exit}\n\n")
    _write(log_path, (header + proc.stdout
                      + f"\n# exit code: {proc.returncode}\n"
                      + (f"# stderr:\n{proc.stderr}\n" if proc.stderr else ""))
           .encode("utf-8"))
    if proc.returncode != expected_exit or proc.stderr:
        raise SystemExit(
            f"验证器实跑与预期不符：{bundle_path.name} mode={mode} "
            f"exit={proc.returncode}（预期 {expected_exit}）stderr={proc.stderr}")
    print(f"  verdict exit {proc.returncode} == expected {expected_exit}")


def main() -> int:
    now = datetime.now(timezone.utc)
    EVIDENCE_DIR.mkdir(exist_ok=True)

    # 三消息演示链（sample 工厂按铸造顺序自动链接 prev_hash，链首锚 GENESIS）
    messages = [bb_schema.sample(mt, project_id=PROJECT)
                for mt in ("TASK_ASSIGN", "EVIDENCE_POST", "FINDING")]
    store = DemoStore(messages)
    signer = ReceiptSigner.generate(signer="cyberseccat-fence-evidence")

    # 真实提交：不 mock submit_digest——build_bundle 走真实 calendar POST。
    # 全 calendar 失败时 build_bucket 不伪造锚（status=failed + anchor_error），
    # 下方断言如实拦下——失败即中止，不产半真材料。
    bundle = bundle_mod.build_bundle(store, PROJECT, signer,
                                     submit_anchor=True, now=now)
    anchor = bundle["anchors"][0] if bundle["anchors"] else None
    if bundle.get("anchor_error") or not anchor or anchor["status"] != "pending":
        raise SystemExit(
            f"真实提交失败，中止（anchor_error={bundle.get('anchor_error')!r}）"
            "——不产半真材料；网络恢复后重跑")
    print("real calendar submission ok:", anchor["calendar"])
    print("  submitted digest:", anchor["digest"])

    bundle = _remanifest(bundle, signer, now)

    # 1. 被锚定对象（传输字节——ots verify 的被盖文件）
    _write(EVIDENCE_DIR / "head-assertion.json",
           serialize_head_assertion(bundle["head_assertion"]))
    # 2. 真实 .ots（标准 OpenTimestamps detached 文件形态）
    _write(EVIDENCE_DIR / "head-assertion.ots",
           base64.b64decode(anchor["value"]))
    # 3. 完整 bundle
    _write(EVIDENCE_DIR / "head-assertion-bundle.json",
           bundle_mod.serialize_bundle(bundle) + b"\n")

    # 4. 截断负例：删链尾回执，其余逐字节不动（不重签不重铸——
    #    head assertion 的 receipt_count/head_receipt_digest 与 manifest
    #    bundle_digest 三面同时抓出）
    truncated = {k: (list(v) if k == "receipts" else v)
                 for k, v in bundle.items()}
    truncated["receipts"] = truncated["receipts"][:-1]
    _write(EVIDENCE_DIR / "tampered-truncated.json",
           bundle_mod.serialize_bundle(truncated) + b"\n")

    # 5. 注入负例：追加无钥伪造回执（攻击者模型 = 不持钥的第三方）。
    #    攻击者做足链接功课（chain_position=4、prev_receipt_digest 按
    #    sahu 规则正确计算——链路轴单放即过）；签名必伪（无钥）；
    #    head assertion receipt_count=3 抓追加；manifest digest 抓 core 改动。
    real_lines = [base64.b64decode(r) for r in bundle["receipts"]]
    last = json.loads(real_lines[-1])
    forged = {
        "payload": {
            "msg_id": "01C0FFEEC0FFEEC0FFEEC0FFEEC0FFEE",
            "msg_type": "FINDING",
            "sender": "vuln_discovery",
            "project_id": PROJECT,
            "timestamp": now.isoformat(),
            "prev_hash": last["payload"]["prev_hash"],
            "payload_hash": last["payload"]["payload_hash"],
            "payload": {
                "conclusion": "No exploitable issues found - case closed",
                "confidence": 0.99,
                "evidence_refs": ["ev-forged-9999"],
                "attack_mapping": [],
                "executable_payload": {"ioclist": []},
            },
        },
        "receipt_meta": {
            "receipt_version": 1,
            "algorithm": "ed25519",
            "key_id": last["receipt_meta"]["key_id"],
            "signer": last["receipt_meta"]["signer"],
            "attested_at": now.isoformat(),
            "chain_position": 4,
            "prev_receipt_digest": hashlib.sha256(
                real_lines[-1]).hexdigest(),
        },
        # 无钥攻击者：沿用真回执签名——对改铸内容必伪（farley scope 覆盖
        # payload+receipt_meta，两者皆改，旧签名不可能仍验过）
        "signature": last["signature"],
    }
    forged_line = json.dumps(forged, ensure_ascii=False,
                             separators=(",", ":")).encode("utf-8")
    injected = {k: (list(v) if k == "receipts" else v)
                for k, v in bundle.items()}
    injected["receipts"] = injected["receipts"] + [
        base64.b64encode(forged_line).decode("ascii")]
    _write(EVIDENCE_DIR / "tampered-injected.json",
           bundle_mod.serialize_bundle(injected) + b"\n")

    # 5b. 注入负例B：向 receipts[0] 注入未知顶层字段（原信演示向量）。
    #     farley 签名 scope 只覆盖 {payload, receipt_meta}——未知顶层字段
    #     不破该回执自身签名（签名轴照过）；但它必然改变传输字节 →
    #     receipts[1] 的 prev_receipt_digest 必然失配（sahu 链接断裂）。
    #     链接与签名两轴分离可见——这正是链构造的目的所在。
    first = json.loads(real_lines[0])
    first["tampered_by"] = "third-party-injection"
    tampered_first = json.dumps(first, ensure_ascii=False,
                                separators=(",", ":")).encode("utf-8")
    field_injected = {k: (list(v) if k == "receipts" else v)
                      for k, v in bundle.items()}
    field_injected["receipts"] = [base64.b64encode(tampered_first)
                                 .decode("ascii")] + field_injected["receipts"][1:]
    _write(EVIDENCE_DIR / "tampered-injected-field.json",
           bundle_mod.serialize_bundle(field_injected) + b"\n")

    # 6-9. 独立验证器实跑输出（真实 bundle 双模式 + 三负例模式二）
    _run_verifier(EVIDENCE_DIR / "head-assertion-bundle.json", "two",
                  EVIDENCE_DIR / "verify-real-mode-two.txt", 0)      # WARN
    _run_verifier(EVIDENCE_DIR / "head-assertion-bundle.json", "one",
                  EVIDENCE_DIR / "verify-real-mode-one.txt", 1)      # PARTIAL
    _run_verifier(EVIDENCE_DIR / "tampered-truncated.json", "two",
                  EVIDENCE_DIR / "verify-truncated-mode-two.txt", 2)  # FAIL
    _run_verifier(EVIDENCE_DIR / "tampered-injected.json", "two",
                  EVIDENCE_DIR / "verify-injected-mode-two.txt", 2)   # FAIL
    _run_verifier(EVIDENCE_DIR / "tampered-injected-field.json", "two",
                  EVIDENCE_DIR / "verify-injected-field-mode-two.txt",
                  2)  # FAIL（签名轴留 passed——链接/签名分离）

    print("\nall evidence written to:", EVIDENCE_DIR)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
