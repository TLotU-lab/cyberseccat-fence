# samples/ — SYNTHETIC Demo Samples

**[中文版 (Chinese)](README.zh-CN.md)**

## 1. SYNTHETIC Declaration (Read This First)

`audit-pack.json` is a **synthetic demonstration sample**, not real penetration-test evidence:

- The signing key is a **synthetic key** generated locally (`ReceiptSigner.generate()`); it does not correspond to any real-system identity;
- The OpenTimestamps anchor was produced in the **pending** state by a **local pseudo-calendar** (no request is sent to any calendar service);
- **A real evidence bundle should carry a real OTS attestation** — a pending proof obtained by submitting to a calendar, upgraded to the anchored state as Bitcoin confirms.

## 2. How It Is Generated (a single reproducible command; cwd = repo root)

```bash
python samples/generate_demo_pack.py
```

Every component comes from the published surface: the `blackboard/schema.py` sample factory (`sample`) + the `fence/bundle.py` packager (`build_bundle`) + the `fence/receipts.py` signing interface (`ReceiptSigner`) + `fence/ots_anchor.py` local .ots construction (`wrap_calendar_response`, no network). The closed-source blackboard store is replaced by a minimal DemoStore adapter (the packager consumes only its two interfaces: `chain` / `project_state`).

## 3. Verification Commands & Expected Verdicts

```bash
python -m fence.verify_bundle samples/audit-pack.json --mode two
```

Expected verdict **WARN** (exit code 0): all 13 checks pass (10 structural axes + 3 signature axes), 0 failed, 0 deferred; the sole WARN is the pending anchor being honestly downgraded ("the external Bitcoin attestation is not yet in place").

```bash
python -m fence.verify_bundle samples/audit-pack.json --mode one
```

Expected verdict **PARTIAL** (exit code 1): 4 checks deferred (the 3 signature axes + anchor cryptography) — it does not masquerade as PASS.

## 4. Why WARN, Not PASS (the anchor's three states)

- **Pending anchor** (this sample): within the 7-day bound → **WARN** — not a failure; it honestly records that the external Bitcoin attestation is not yet in place;
- **Anchored anchor**: `anchor_crypto_reverify` is counted as deferred (the opentimestamps library is not included in the dependency graph) → **PARTIAL**;
- **PASS = the post-W5 upgrade path**: requires an anchored anchor + the opentimestamps library + a passing cryptographic re-verification — under the current dependency shape this is unreachable by design (the design is registered in `tests/test_ch43_verify.py`).

**WARN is not a defect; it is the downgrade mechanism at work**: among the four verdict levels (PASS/WARN/PARTIAL/FAIL), honestly downgrading an anchor that has not yet been confirmed on-chain, instead of pretending it passed, is precisely a live demonstration of this verifier's "failures are not disguised" claim.

## 5. No-Network Discipline

Sample generation and dual-mode verification run entirely locally, with zero network requests. The anchor is a locally synthesized byte sequence (its structure passes `check_structure`: magic bytes / version / OpSHA256 / digest sections), following the same discipline as the test domain (the no-network fixtures of `tests/test_ch43_verify.py`).
