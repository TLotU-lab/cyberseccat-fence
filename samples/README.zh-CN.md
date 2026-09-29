# samples/ —— SYNTHETIC 演示样本

**[English](README.md)**

## 1. SYNTHETIC 声明（必读）

`audit-pack.json` 为**合成演示样本**，不是真实渗透测试证据：

- 签名密钥为本机生成的**合成钥**（`ReceiptSigner.generate()`），不对应任何真实系统身份；
- OpenTimestamps 锚经**本地伪 calendar** 产生 pending 态（不向任何 calendar 服务发起请求）；
- **真实证据束应携带真实 OTS attestation**（向 calendar 提交后获得的 pending 证明，并随 Bitcoin 确认升级为 anchored 态）。

## 2. 生成方式（一条命令可复现，cwd = 仓库根）

```bash
python samples/generate_demo_pack.py
```

全部组件来自公开面：`blackboard/schema.py` 样例工厂（sample）+ `fence/bundle.py` 组包器（build_bundle）+ `fence/receipts.py` 签名面（ReceiptSigner）+ `fence/ots_anchor.py` 本地 .ots 构造（wrap_calendar_response，不触网）。闭源黑板存储以最小 DemoStore 适配替代（组包器仅消费 chain/project_state 两接口）。

## 3. 验证命令与预期判定

```bash
python -m fence.verify_bundle samples/audit-pack.json --mode two
```

判定 **WARN**（退出码 0）：13 项检查全过（10 结构轴 + 3 签名轴）、0 失败、0 deferred；唯一 WARN = pending 锚如实降级（"外部 Bitcoin attestation 尚未就位"）。

```bash
python -m fence.verify_bundle samples/audit-pack.json --mode one
```

判定 **PARTIAL**（退出码 1）：4 项 deferred（3 签名轴 + 锚密码学），不冒充 PASS。

## 4. 为什么是 WARN，不是 PASS（锚三态）

- **pending 锚**（本样本）：未超 7 天 bound → **WARN**——非失败，如实登记外部 Bitcoin attestation 尚未就位；
- **anchored 锚**：`anchor_crypto_reverify` 计 deferred（opentimestamps 库未引入）→ **PARTIAL**；
- **PASS = W5 后升级路径**：需 anchored 锚 + opentimestamps 库 + 密码学重验通过——当前依赖形态下设计性不可达（设计登记在 `tests/test_ch43_verify.py`）。

**WARN 不是缺陷，是降级机制工作现场**：四级判定（PASS/WARN/PARTIAL/FAIL）里，对"尚未上链"的锚如实降级、不冒充通过，正是本验证器"失败不伪装"主张的现场演示。

## 5. 不触网纪律

样本生成与双模式验证全程本地完成，零网络请求。锚为本机合成字节（结构过 `check_structure`：magic/版本/OpSHA256/digest 段），与测试域同款纪律（`tests/test_ch43_verify.py` 的不触网 fixtures）。
