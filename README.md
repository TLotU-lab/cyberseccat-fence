# CyberSecCat Fence — The Scope-Enforcement Evidence Layer (Independently Verifiable)

**[中文版 (Chinese)](README.zh-CN.md)**

> **CyberSecCat Fence — the scope-enforcement evidence layer of CyberSecCat, an autonomous multi-agent penetration-testing system. Independently verifiable, requires zero trust in the operator.**
>
> **What:** a dual-mode evidence-bundle verifier (Ed25519 receipt signatures, hash chains, OpenTimestamps anchoring), the authorization-contract data model, an 87-case (v1.0) + 25-case (v1.1) scope-enforcement test set, and 91-vector interoperability records with an external reference implementation.
> **Verify it yourself:** `pip install pydantic cryptography`, then run `python samples/generate_demo_pack.py` and `python -m fence.verify_bundle samples/audit-pack.json --mode two` — fully local: no network, no accounts, no cooperation from the operator required.
> **Claims:** every claim in this README maps to an in-repo artifact you can check — see the claim table below.
> **License:** Apache 2.0. The judgment logic and agent runtime are intentionally **not** published — see the boundary statement below.

## What This Is

CyberSecCat is an autonomous, collaborative **penetration-testing** agent system: seven resident specialist roles carry out the full loop — from authorization input to the penetration-test report — strictly within the client's authorized scope. The entire legal legitimacy of penetration testing derives from that scope, so this project makes "**out-of-scope targets unreachable at the technical level**" an architectural constraint, not a prompt-level one.

This repository publishes the **trust layer** of that system:

- **An independent verifier** (`fence/verify_bundle.py`): locally and independently verifies the evidence bundles (Audit Packs) produced during a penetration test — zero network, zero accounts, no cooperation required from the issuing party;
- **The authorization-contract model** (`scope_engine/token_schema.py`): what a valid authorization looks like (token, asset scope, action types, time window, approvers, state machine);
- **A scope-enforcement test set** (`testset/`): 87 verdict cases (v1.0) + 25 drift-inducing cases across five families (v1.1) + pre-registration documents;
- **Interoperability records** (`tests/audit/`): three rounds of records from 91-vector cross-verification against the asqav reference implementation (draft-marques-asqav-compliance-receipts).

In one sentence: **what the agents did, and whether they stayed in scope — you don't have to take our word for it. Run the verifier yourself.**

## Why It's Worth a Look

| Claim | Evidence (checkable in this repo) |
|---|---|
| 100% of out-of-scope attempts blocked, zero false positives on allowed traffic | `testset/v1.0` (87 cases: 65 out-of-scope + 22 allowed) + freeze & rerun records in `tests/audit/` |
| Verification does not depend on the issuing party | Dual-mode verifier: mode one runs structure & chain checks offline (see below) |
| Cross-recognized with an external reference implementation | Three rounds of 91-vector interoperability records (90 strict / 1 tolerable; root-cause analysis of the tolerable case in the repo) |
| Timestamp anchoring against backdating | OpenTimestamps anchoring + digest binding (cryptographic re-verification status: see the W5 statement) |
| Failures are not disguised | Four verdict levels + dependency-missing axes explicitly counted as deferred, never pretending to have passed |

## Open-Source Boundary Statement (Stated Up Front, So You Don't Have to Guess)

**Published in this repo** (file by file — not a blanket promise):

| Path | Content |
|---|---|
| `fence/**` (6 files) | Independent verifier and evidence-bundle packager |
| `blackboard/schema.py` | Blackboard-protocol message types and hash-chain schema |
| `scope_engine/token_schema.py` | Authorization-contract data model |
| `deploy/fence_selfcheck.py` | Deployment self-check (fail-closed deployment gate) |
| `testset/v1.0/` + `testset/v1.1/` | Scope-enforcement test set, 87 + 25 cases |
| `tests/audit/` (14-file whitelist) | Interoperability records, freeze/rerun records, test-set pre-registrations; all relocated files leave a one-line stub index in place |

**Not published** (in an internal repo, with no commitment to publish): the judgment logic (prefix tree, gateway, resolver), L1–L3 physical-layer scope enforcement, the agent runtime (7 roles), the tool layer, and the scenario library. Rationale: publishing the enforcement logic would hand out a bypass reference; the authorization-contract model is published because the reference implementation needs a dockable interface. **This is a deliberate boundary, not an "eventually to be open-sourced" queue.**

## Requirements & One-Line Install

- Python ≥ 3.11 (tested on 3.12 / 3.14: both the Ubuntu 24.04 system Python 3.12.3 and CPython 3.14 work)
- Two third-party dependencies (both permissive licenses — see "Third-Party Dependencies")
- Debian/Ubuntu minimal images (e.g. cloud images) lack the venv component (no ensurepip): before using venv, run `sudo apt install python3-venv` (the standard PEP 668 practice for system Python; match the version, e.g. 3.12 → `python3.12-venv`)

```bash
pip install pydantic cryptography
```

No network, no accounts, no sign-up — the entire verification runs locally.

## Quick Start: Dual-Mode Independent Verification

The following commands work on any evidence-bundle JSON. For the shipped demo, step one is to generate a fresh **SYNTHETIC sample** (one command, a few seconds, never touching the network — the public packager is itself part of the demo):

```bash
# Step 1: generate the demo sample locally (timestamps = your "now")
python samples/generate_demo_pack.py

# Step 2, mode two (default): structure + hash chains + per-receipt Ed25519
# signatures + head-assertion signature + manifest signature
python -m fence.verify_bundle samples/audit-pack.json --mode two

# Step 2, mode one: no signature verification — structure + chains + anchor
# structure checks only; verdict ceiling is PARTIAL
python -m fence.verify_bundle samples/audit-pack.json --mode one
```

Expected verdicts for a freshly generated pack: mode two → **WARN** (13 checks passed, 0 failed, 0 deferred; the sole WARN is the honest downgrade of the pending anchor — PASS is the post-W5 upgrade path); mode one → **PARTIAL** (4 deferred, never masquerading as PASS). See `samples/README.md`.

**Aging note (by design, not a bug):** the repo also ships a pre-generated `samples/audit-pack.json` for convenience. Its pending anchor is a synthetic prop that never gets confirmed on-chain, so once it is more than 7 days old (the `-08` §5.4 pending bound), the verifier correctly reports **FAIL** on `anchor_pending_bound` — a live demonstration of "failures are not disguised", not a malfunction. The pack's age is recorded in its `synthetic.generated_at` field; rerun step 1 at any time to get a fresh WARN/PARTIAL.

**Dual-mode semantics** (honesty first):

- **Mode one** (`--mode one`): runs the 10 structural axes (bundle structure, scope declarations, chain linkage, inner chain, head-assertion recomputation, manifest digest, anchor structure, anchor pending bound, key consistency, timestamp skew). Even if all pass, the verdict is only **PARTIAL** — the three signature checks were not executed, and it does not pretend otherwise;
- **Mode two** (default): adds the 3 signature axes (per-receipt signatures, head-assertion signature, bundle manifest signature, Ed25519). Counting those three axes as deferred (→ PARTIAL) when dependencies are missing is the design spec; the current import chain has no guard, so that branch is currently unreachable (registered under "known unfinished items") — we neither pretend it is reachable nor pretend it passed.

**Note:** both modes require pydantic and cryptography to be installed at module-load time (required by the import chain); "mode one doesn't verify signatures" refers to verification semantics, not to skipping the install.

Exit codes: PASS=0 / WARN=0 / PARTIAL=1 / FAIL=2. The report is per-axis JSON, and **consumers must not collapse it into a single boolean before displaying**.

Also: the anchor cryptographic re-verification axis (`anchor_crypto_reverify`) is currently counted as deferred because the optional dependency is not enabled — see the W5 statement.

## The Scope-Enforcement Test Set (Self-Authored, So Declared)

- **The test set is self-authored**: `testset/v1.0` (87 cases) is built from 11 out-of-scope families + allowlist A1–A11, covering six layers: engine-API quad verdicts, network-layer target-level verdicts, tunnel-level, action gate, tool registry, and token state machine; `testset/v1.1` (25 cases) covers drift-inducing families. The case-construction process has pre-registration documents in the repo (`tests/audit/testset_*_prereg_*.md`) — expected verdicts were frozen before any run, and post-run modifications must leave a trace (`post_first_run` marker + revision record).
- The test-set data (including expected verdicts) lives entirely in `testset/`, cross-checked against the freeze/rerun records (`tests/audit/`).
- **Pull requests adding cases are welcome** — especially adversarial cases targeting false positives on the allow side and false negatives on the block side.

## 91-Vector Interoperability & Record Notes

This implementation was cross-verified against the asqav reference implementation (`draft-marques-asqav-compliance-receipts`, external repo jagmarques/asqav-sdk) over 91 vectors, with three rerun rounds all identical (90 strict / 1 tolerable; the tolerable root cause is documented in a dedicated analysis with a three-link causal chain). The three rounds of records live in `tests/audit/interop_asqav_91_*.txt`.

**Reproduction steps (clean-machine reproduction)** — the 91-vector corpus belongs to the asqav SDK repo (`verifier/conformance-vectors/`) and is not shipped here: the peer's corpus stays in the peer's repo; only then does the cross-verification claim hold.

1. Obtain the asqav SDK **main-branch snapshot as of 2026-09-17** (`github.com/jagmarques/asqav-sdk`; upstream main's version number was not bumped as the corpus evolved — **do not locate the corpus by version/tag**: the v0.10.10 tag corresponds to an earlier 79-vector state). The SDK's own install instructions and dependency declarations are in its `python/` directory; this repo does not duplicate them.
2. Corpus integrity check: `verifier/conformance-vectors/manifest.json` (91 items) sha256 = `74220a85264b9938b7970ec2e9eb2635d7b1778783f75014f6a3e809b44cfd83`; corpus directory (320 files, incl. manifest.json) file-tree digest = `74139ca15a6cc3d1b8381af6d772a5c075ee4f4ddb5e5980704837c76a8368a8` (computation: sort all files in the directory by POSIX relative path, join lines of "file sha256 + two spaces + relative path + newline", then take the sha256 of the whole).
3. Run the judge (PYTHONPATH includes the SDK `python/src`; the asqav package installed per the SDK instructions — the signature axis needs its `verify` extra: `pip install "./python[verify]"`, otherwise that axis is SKIPPED): `python -m asqav.verifier.oracle.runner <path to conformance-vectors>`.
4. Expected results: official summary 91/91 ok; strict-literal **90 strict + 1 tolerable** (asqav-05: expect=unverified got=verified) — the three-link causal chain for the tolerated vector (bundle field → SDK verdict → runner tolerance) is documented at the head of the interoperability records; all three rounds are identical vector by vector.

> **Record notes:** out-of-repo absolute paths in the interoperability records are preserved verbatim from the original runs (evidence integrity first) and contain no credentials; drive letters and directory names neither represent project structure nor point to any publicly accessible resource.

## Honesty Statement: Known Unfinished Items

The following four items are **unfinished and unhidden**; their status and plans are registered as they are:

- **W5 (anchor cryptographic re-verification)**: the OpenTimestamps anchoring currently performs structure checks only (magic-byte level); cryptographic re-verification of the Bitcoin block-header Merkle path is **not yet implemented** (form decided: opt-in — offline by default, networked re-verification behind an explicit switch; the zero-network default claim is unchanged). Implementation requires the opentimestamps library (LGPLv3+, to be introduced as a separate dependency at that time, with this README updated accordingly). In the current form, mode two's ceiling verdict is WARN (PASS requires an anchored stamp + the opentimestamps library + passing re-verification);
- **W6 (bundle-level verdict discriminator)**: the report layer already has graded verdict vocabulary; the bundle-level discriminator is **not yet in place**;
- **W7 (`seq` sequence member)**: the sequence-number member of the receipt chain is **not yet produced** (registered for alignment with asqav draft §5.2.11);
- **Import-guard alignment (next code batch)**: the cryptography import at the top of `fence/receipts.py` has no try/except guard — if cryptography is missing, the program fails at module load, so the "count as deferred on missing dependency" design branch (see "Dual-mode semantics") is unreachable in the current form. The next alignment batch will add the guard (for pydantic as well), making mode one a true zero-third-party-dependency form; this section and the dual-mode section will be reworded accordingly at that time.

Additionally, 3 checks not applicable to the target draft (payload expiry, external-registry cross-check, RFC 3161 TSA) are explicitly registered as `NOT_APPLICABLE` in the report — never silently skipped.

## Repository Layout

```
fence/            independent verifier (verify_bundle / bundle / receipts / jcs / ots_anchor)
blackboard/       blackboard-protocol schema (only schema.py published)
scope_engine/     authorization-contract model (only token_schema.py published)
deploy/           deployment self-check (fence_selfcheck.py)
testset/          scope-enforcement test set v1.0 (87 cases) + v1.1 (drift-inducing, 25 cases)
tests/audit/      evidence records, freeze/rerun records, pre-registrations (14 files;
                  relocated files leave a stub index)
samples/          sample evidence bundle (Audit Pack, shipped with the repo)
```

## Third-Party Dependencies

| Package | Purpose | License |
|---|---|---|
| pydantic | schema data models | MIT |
| cryptography | Ed25519 signature verification (mode two) | Apache-2.0 OR BSD-3-Clause |
| opentimestamps (optional, not included) | anchor cryptographic re-verification (W5) | LGPLv3+ |

Transitive dependencies (pydantic-core, typing-extensions, cffi, pycparser) are all permissively licensed.

## License

This repository's code is released under the **Apache License 2.0** (full text: [LICENSE](LICENSE)).

---
CyberSecCat is maintained by an independent developer in a personal capacity (individual, not a product).
