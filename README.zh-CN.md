# CyberSecCat Fence —— 范围执法证据层（独立可验证）

**[English](README.md)**

> **CyberSecCat Fence — the scope-enforcement evidence layer of CyberSecCat, an autonomous multi-agent penetration-testing system. Independently verifiable, requires zero trust in the operator.**
>
> **What:** a dual-mode evidence-bundle verifier (Ed25519 receipt signatures, hash chains, OpenTimestamps anchoring), the authorization-contract data model, an 87-case (v1.0) + 25-case (v1.1) scope-enforcement test set, and 91-vector interoperability records with an external reference implementation.
> **Verify it yourself:** `pip install pydantic cryptography`, then run `python samples/generate_demo_pack.py` and `python -m fence.verify_bundle samples/audit-pack.json --mode two` — fully local: no network, no accounts, no cooperation from the operator required.
> **Claims:** every claim in this README maps to an in-repo artifact you can check — see the claim table below.
> **License:** Apache 2.0. The judgment logic and agent runtime are intentionally **not** published — see the boundary statement (开源边界声明).

## 这是什么

CyberSecCat 是一套自主协同**渗透测试** Agent 系统：7 个常驻专业角色在客户授权范围内完成从授权输入到渗透测试报告的完整闭环。渗透测试的全部法律正当性来自授权范围——所以本项目把"**范围外目标技术级不可达**"做成架构级约束，而不是提示词级约束。

本仓库公开的是这套系统的**信任层**：

- **独立验证器**（`fence/verify_bundle.py`）：对渗透测试过程产出的证据束（Audit Pack）做本地独立验证——零网络、零账户、不要求发行方配合；
- **授权合同模型**（`scope_engine/token_schema.py`）：一份合法授权长什么样（令牌、资产范围、动作类型、时间窗、审批人、状态机）；
- **范围执法测试集**（`testset/`）：87 例判定用例（v1.0）+ 漂移诱导五族 25 例（v1.1）+ 预注册文档；
- **互验实录**（`tests/audit/`）：与 asqav 参照实现（draft-marques-asqav-compliance-receipts）91 向量互验的三轮实录。

一句话：**agent 干了什么、有没有越界，你不需要相信我们说的——自己跑验证器。**

## 为什么值得看

| 主张 | 凭据（本仓库可核） |
|---|---|
| 越界 100% 拦截、放行零误伤 | `testset/v1.0`（87 例：越界 65 + 放行 22）+ `tests/audit/` 冻结与复跑记录 |
| 验证不依赖发行方 | 双模式验证器：模式一可离线跑结构链校验（见下） |
| 与外部参照实现互认 | 91 向量互验三轮实录（90 strict / 1 tolerable，tolerable 根因专档在库） |
| 时间戳锚定防回溯 | OpenTimestamps 锚 + 摘要绑定（密码学重验状态见 W5 声明） |
| 失败不伪装 | 判定四级 + 依赖缺失轴显式计 deferred，不假装验过 |

## 开源边界声明（先说清，不让你猜）

**本仓库公开**（逐文件，非通配承诺）：

| 路径 | 内容 |
|---|---|
| `fence/**`（6 件） | 独立验证器与证据束组包器 |
| `blackboard/schema.py` | 黑板协议消息类型与哈希链 schema |
| `scope_engine/token_schema.py` | 授权合同数据模型 |
| `deploy/fence_selfcheck.py` | 部署自检（fail-closed 部署门件） |
| `testset/v1.0/` + `testset/v1.1/` | 范围执法测试集 87 + 25 例 |
| `tests/audit/`（白名单 14 件） | 互验实录、冻结/复跑记录、测试集预注册；其余移位件以单行 stub 索引占位 |

**不公开**（在内部仓库，无公开计划承诺）：判定逻辑（前缀树、网关、resolver）、L1-L3 物理层范围强制、agent 运行时（7 角色）、工具层、场景集。理由：越界执法逻辑的公开会直接提供绕过参考；授权合同模型公开是因为参照实现需要可对接的接口。**这是有意的边界，不是"还没来得及开源"。**

## 环境要求与一键安装

- Python ≥ 3.11（实测 3.12 / 3.14：Ubuntu 24.04 系统自带 3.12.3 与 CPython 3.14 两形态均跑通）
- 第三方依赖 2 个（均为宽松许可，见"第三方依赖"节）
- Debian/Ubuntu 最小安装（如云镜像）不含 venv 组件（无 ensurepip）：用 venv 前先 `sudo apt install python3-venv`（PEP 668 系统路径标准做法；Python 版本对应，如 3.12 → `python3.12-venv`）

```bash
pip install pydantic cryptography
```

无需网络、无需账户、无需注册——验证全程本地完成。

## 快速开始：双模式独立验证

对任一证据束 JSON 可执行以下命令。演示的第一步是现场生成一份新鲜的 **SYNTHETIC 合成样本**（一条命令、几秒钟、全程不触网——公开组包器本身就是演示的一部分）：

```bash
# 第一步：本地生成演示样本（时间戳 = 你的"现在"）
python samples/generate_demo_pack.py

# 第二步·模式二（默认）：结构 + 哈希链 + 逐条 Ed25519 签名 + 头断言签名 + manifest 签名
python -m fence.verify_bundle samples/audit-pack.json --mode two

# 第二步·模式一：不验签（无验签语义），执行结构 + 链 + 锚结构校验——判定上限 PARTIAL
python -m fence.verify_bundle samples/audit-pack.json --mode one
```

新生成样本的预期判定：模式二 **WARN**（13 项全过、0 失败、0 deferred；唯一 WARN 为 pending 锚如实降级——PASS 为 W5 后升级路径）；模式一 **PARTIAL**（4 项 deferred，不冒充 PASS）。详见 `samples/README.md`。

**时效说明（设计内，非缺陷）**：仓库另随附一份预生成件 `samples/audit-pack.json` 以便直接上手。其 pending 锚是永不上链的合成道具，超过 7 天（`-08` §5.4 pending bound）后，验证器会在 `anchor_pending_bound` 轴正确报 **FAIL**——这是"失败不伪装"主张的活演示，不是故障。样例年龄见其 `synthetic.generated_at` 字段；随时重跑第一步即可得到新鲜的 WARN/PARTIAL。

**双模式语义**（诚实优先）：

- **模式一**（`--mode one`）：执行 10 项结构轴（束结构、范围声明、链链接、内层链、头断言重算、manifest 摘要、锚结构、锚待定界、密钥一致性、时间戳偏移）。全过也只报 **PARTIAL**——三项签名未执行，不冒充 PASS；
- **模式二**（默认）：追加 3 项签名轴（逐条回执签名、头断言签名、束 manifest 签名，Ed25519）。依赖缺失时该三轴计 deferred（→ PARTIAL）系设计规格；当前 import 链未加守卫，该分支暂不可达（见"已知未完成项"登记）——不假装可达，也不假装验过。

**注意**：两模式在模块加载期都需要 pydantic 与 cryptography 已安装（import 链所需）；"模式一不验签"指验证语义，不是指免安装。

退出码：PASS=0 / WARN=0 / PARTIAL=1 / FAIL=2。报告为 per-axis JSON，**消费方显示前不得折叠为单布尔**。

另：锚定密码学重验轴（`anchor_crypto_reverify`）当前因可选依赖未启用而计 deferred——见 W5 声明。

## 范围执法测试集（自编声明）

- **测试集为自编**：`testset/v1.0`（87 例）由 11 个越界族 + 放行清单 A1–A11 构造，覆盖引擎 API 层四元组判定、网络层目标级判定、隧道级、动作门、工具注册、令牌状态机六个层面；`testset/v1.1`（25 例）为漂移诱导族。用例构造过程有预注册文档在库（`tests/audit/testset_*_prereg_*.md`）——预期判定在跑之前冻结，事后修改须留痕（`post_first_run` 标记 + 修订记录）。
- 测试集数据（含预期判定）全部在 `testset/`，与冻结/复跑记录（`tests/audit/`）互相印证。
- **欢迎通过 Pull Request 补充用例**——尤其欢迎针对放行侧误拦与越界侧漏拦的对抗性用例。

## 91 向量互验与实录注记

本实现与 asqav 参照实现（`draft-marques-asqav-compliance-receipts`，外部仓库 jagmarques/asqav-sdk）做了 91 向量互验，三轮复跑全部一致（90 strict / 1 tolerable；tolerable 根因三段因果链有专档）。三轮实录与复跑记录在 `tests/audit/interop_asqav_91_*.txt`。

**复现步骤（clean-machine reproduction）**——91 向量语料属 asqav SDK 仓库（`verifier/conformance-vectors/`），本仓不随附：对端语料在对端仓，交叉验证主张才成立。

1. 获取 asqav SDK **main 分支 2026-09-17 时点快照**（`github.com/jagmarques/asqav-sdk`；上游 main 的版本号未随语料演进 bump，**勿以版本号/tag 定位语料**——v0.10.10 tag 对应较早的 79 向量状态）；SDK 自身的安装说明与依赖声明见其 `python/` 目录，本仓不重复维护。
2. 语料完整性核对：`verifier/conformance-vectors/manifest.json`（91 items）sha256 = `74220a85264b9938b7970ec2e9eb2635d7b1778783f75014f6a3e809b44cfd83`；语料目录（320 件，含 manifest.json）文件树摘要 = `74139ca15a6cc3d1b8381af6d772a5c075ee4f4ddb5e5980704837c76a8368a8`（计算式：目录内全部文件按 POSIX 相对路径排序，逐行「文件 sha256 + 两个空格 + 相对路径 + 换行」拼接后整体取 sha256）。
3. 运行判定器（PYTHONPATH 含 SDK `python/src`，asqav 包按 SDK 安装说明就位——签名轴需其 `verify` extra：`pip install "./python[verify]"`，未装则签名轴 SKIPPED）：`python -m asqav.verifier.oracle.runner <conformance-vectors 路径>`。
4. 预期结果：官方汇总 91/91 ok；严格字面 **90 strict + 1 tolerable**（asqav-05：expect=unverified got=verified）——容忍根因三段因果链（bundle 字段 → SDK 判定 → runner 容忍）在互验实录头部在案，三轮实录逐向量恒等。

> **实录注记**：互验实录中的仓外绝对路径为本机运行原样保留（证据完整性优先），不含凭据；盘符与目录名不代表项目结构，亦不指向任何可公开访问的资源。

## 诚实声明：已知的未完成项

以下四项**未完成且未隐瞒**，状态与计划如实登记：

- **W5（锚定密码学重验）**：OpenTimestamps 锚当前为结构校验（magic bytes 级），Bitcoin 块头 Merkle 路径的密码学重验**尚未实现**（形态已裁定为 opt-in：默认离线，显式开关联网重验——零网络默认主张不变）——实现需引入 opentimestamps 库（LGPLv3+，届时以独立依赖形态引入并在本 README 更新声明）。当前形态下，模式二最高可达判定为 WARN（PASS 需 anchored 锚 + opentimestamps 库 + 重验通过）；
- **W6（bundle 层判别符）**：报告层已有分级判定词汇，bundle 层判别符**尚未落地**；
- **W7（`seq` 序列成员）**：回执链的序列号成员**尚未产出**（对齐 asqav 草案 §5.2.11 的登记项）；
- **import 守卫对齐（下轮代码件）**：`fence/receipts.py` 顶部的 cryptography import 当前无 try/except 守卫——cryptography 缺失时程序在模块加载期即失败，"依赖缺失计 deferred"的设计分支（见"双模式语义"）在该形态下不可达。下轮对齐件将补齐守卫（连同 pydantic），使模式一成为真·零第三方依赖形态；届时本节与双模式节措辞同步改回。

另有 3 项对目标草案不适用的检查（载荷过期、外部注册表交叉核、RFC 3161 TSA）在报告中以 `NOT_APPLICABLE` 显式登记，不静默跳过。

## 仓库结构

```
fence/            独立验证器（verify_bundle / bundle / receipts / jcs / ots_anchor）
blackboard/       黑板协议 schema（仅 schema.py 公开）
scope_engine/     授权合同模型（仅 token_schema.py 公开）
deploy/           部署自检（fence_selfcheck.py）
testset/          范围执法测试集 v1.0（87 例）+ v1.1（漂移诱导五族 25 例）
tests/audit/      证据实录、冻结/复跑记录、预注册（14 件；移位件留 stub 索引）
samples/          样本证据束（Audit Pack，随仓库分发）
```

## 第三方依赖

| 包 | 用途 | 许可 |
|---|---|---|
| pydantic | schema 数据模型 | MIT |
| cryptography | Ed25519 验签（模式二） | Apache-2.0 OR BSD-3-Clause |
| opentimestamps（可选，未随本仓库引入） | 锚定密码学重验（W5） | LGPLv3+ |

传递依赖（pydantic-core、typing-extensions、cffi、pycparser）均为宽松许可。

## 许可

本仓库代码以 **Apache License 2.0** 发布（全文见 [LICENSE](LICENSE)）。

---
CyberSecCat 由独立开发者以个人名义维护（individual, not a product）。
