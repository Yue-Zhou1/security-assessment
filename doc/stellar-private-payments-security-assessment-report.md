# Stellar Private Payments Security Audit Report


## Engagement Overview

- **Project:** Stellar Private Payments
- **Repository Branch Reviewed:** `main`
- **Reviewed Commit:** `74db5ef`
- **Date:** 2026-03-07
- **Focus Areas:** ZK circuit constraint soundness, nullifier derivation, and anti-replay guarantees in the JoinSplit transaction model
- **Finding Count in This Report:** 1 confirmed medium-risk issue

## Scope

This report covers the following areas of the repository:

- `circuits/src/transaction.circom` — JoinSplit circuit with 2-input / 2-output shape
- `circuits/src/policyTransaction.circom` — policy-gated variant of the same circuit
- `app/js/transaction-builder.js` — frontend transaction builder and dummy-input generation
- `contracts/pool/src/pool.rs` — on-chain nullifier storage and spend checks

This report does not claim full coverage of the entire repository. It is intentionally limited to the single issue that was statically identified and validated during this review.

## Methodology

The review methodology combined:

- targeted static source review of the main branch at commit `74db5ef`
- line-by-line validation of the JoinSplit circuit constraint system, focusing on the zero-amount dummy-input code path
- analysis of the nullifier derivation and Merkle root verification gating logic
- local proof-of-concept reproduction by modifying the frontend transaction builder to supply fixed blinding values
- verification that the on-chain contract rejects replayed dummy nullifiers via `AlreadySpentNullifier`

## Acknowledgements

This report was prepared by GitHub user `@Yue-Zhou1` from an independent technical review of the public codebase and local reproduction work. No input, remediation guidance, or unpublished design notes were received from the Nethermind development team during preparation of this document.

## Severity Definition

For this report, **Medium** denotes an issue that is realistically reachable by a malicious or compromised client and can materially degrade protocol availability for affected users, but for which no direct fund theft, confidentiality break, or irreversible protocol-wide failure was demonstrated.

## Scope Limitations

This document should be read with the following limitations in mind:

- the review was intentionally scoped to one confirmed issue and does not represent a full-line audit of the repository
- evidence is based on static code review of Circom circuits plus local frontend modification for PoC reproduction, not a long-running adversarial network simulation
- no differential fuzzing, symbolic execution, or formal verification of the circuit constraint system was performed
- the review did not assess operational mitigations that might exist outside the repository, such as deployment policy, rate limiting, or external monitoring
- the review did not attempt to quantify real-world exploit frequency or the probability of frontend compromise under production conditions

## Findings Summary

| ID | Severity | Title | Status |
| --- | --- | --- | --- |
| `SPP-M-01` | Medium | Underconstrained Dummy-Input Nullifier Derivation Enables Targeted Deposit DoS | Confirmed |

---

## SPP-M-01: Underconstrained Dummy-Input Nullifier Derivation Enables Targeted Deposit DoS

- **Severity:** Medium
- **Status:** Confirmed
- **Affected Components:** `circuits/src/transaction.circom`, `circuits/src/policyTransaction.circom`, `app/js/transaction-builder.js`, `contracts/pool/src/pool.rs`

### Description

The protocol uses a fixed 2-input / 2-output JoinSplit shape. Deposits have no real input UTXOs, so the transaction builder pads with two zero-amount dummy inputs. For these dummy inputs, the circuit disables Merkle root verification:

```circom
// circuits/src/transaction.circom, line 93
inCheckRoot[tx].enabled <== inAmount[tx];  // skipped when inAmount == 0
```

However, the nullifier is still computed and submitted as a public input. The blinding factor used in nullifier derivation is a free private input with no circuit constraint tying it to a chain-unique or transaction-unique value:

```circom
// circuits/src/transaction.circom, line 63
inCommitmentHasher[tx].inputs[2] <== inBlinding[tx];  // free private input for dummy inputs
```

Nullifier uniqueness relies entirely on the frontend generating fresh random blindings via `generateBlinding()` in `app/js/transaction-builder.js` (lines 592–609). If the frontend is compromised or replaced by a custom client that supplies fixed or deterministic blindings, the same dummy nullifier can be reproduced across transactions. The first transaction succeeds and marks the nullifier as spent; subsequent transactions that reproduce the same nullifier are rejected with `AlreadySpentNullifier`.

The same pattern exists in `circuits/src/policyTransaction.circom` (lines 128 and 89).

### Impact

No direct theft of funds or confidentiality break is possible through this issue alone. The primary impact is targeted availability denial:

- an attacker controlling the frontend or supplying a malicious custom client can cause a victim's deposit or padded-input transaction to permanently fail due to a previously consumed dummy nullifier
- all deposits are affected because every deposit uses two zero-amount dummy inputs
- single-note spends padded with a zero-amount dummy input are also affected
- any deployment relying on the protocol to guarantee dummy-input nullifier uniqueness independent of client-side randomness is affected

The attack cannot be triggered passively by a third party against a user running an unmodified client with a functioning CSPRNG.

### Technical Details

The issue is caused by the following behavior chain:

1. The JoinSplit circuit uses `inAmount[tx]` to gate Merkle root verification. When `inAmount == 0` (dummy input), the root check is disabled.
   - `circuits/src/transaction.circom:93`

2. The nullifier is still computed from a commitment hash that includes `inBlinding[tx]` as a private input. For dummy inputs, no constraint binds this blinding to any on-chain or transaction-unique value.
   - `circuits/src/transaction.circom:63`

3. The frontend transaction builder is responsible for generating fresh random blindings via `generateBlinding()`, but this is a client-side guarantee only.
   - `app/js/transaction-builder.js:592–609`

4. The on-chain contract stores nullifiers and rejects duplicates with `AlreadySpentNullifier`, but has no mechanism to enforce that dummy-input blindings are unique.
   - `contracts/pool/src/pool.rs:549`

5. The same underconstrained pattern exists in the policy transaction variant.
   - `circuits/src/policyTransaction.circom:128`
   - `circuits/src/policyTransaction.circom:89`

### Risk Rationale

The vulnerability affects the protocol's anti-replay boundary for dummy inputs. A malicious or compromised frontend can deterministically reproduce dummy nullifiers and cause permanent deposit failures for targeted users. This is a protocol-level availability issue that bypasses the intended nullifier uniqueness guarantee. The severity is assessed as Medium because fund theft and confidentiality breaks are not possible, but targeted DoS against deposits is reliably achievable.

### Proof of Concept

The reproduction modifies the frontend transaction builder at commit `74db5ef` on branch `main`:

1. In `app/js/transaction-builder.js`, locate `buildTransactionInputs` and replace the `generateBlinding()` calls for dummy inputs with fixed values:

```javascript
inputNotes.push(createDummyInput(privKeyBytes, pubKeyBytes, 12345n));
inputNotes.push(createDummyInput(privKeyBytes, pubKeyBytes, 67890n));
```

2. Submit a deposit transaction with any amount. Observe that it succeeds and the dummy nullifiers are stored on-chain.

3. Submit a second deposit transaction using the same wallet without changing the fixed blindings. The circuit produces the same dummy nullifiers.

4. Observe the second transaction fails with `AlreadySpentNullifier` at `contracts/pool/src/pool.rs` line 549.

### Expected Result

**Expected:** The protocol makes dummy-input nullifier replay structurally impossible regardless of client behavior.

**Actual:** Dummy nullifier uniqueness depends entirely on frontend randomness, which is not enforced at the circuit or contract level.

### Recommendation

Enforce in the circuit that for zero-amount inputs, the effective blinding is derived from the already-verified public input `extDataHash` plus the compile-time input index:

```circom
isZeroInput[tx] = IsZero();
isZeroInput[tx].in <== inAmount[tx];
effectiveBlinding[tx] <== inBlinding[tx]
    + isZeroInput[tx].out * (extDataHash + tx - inBlinding[tx]);
inCommitmentHasher[tx].inputs[2] <== effectiveBlinding[tx];
```

This ensures:

1. both dummy inputs in the same transaction produce distinct nullifiers (via the `+ tx` term)
2. dummy nullifiers are bound to a transaction-unique value (`extDataHash`), preventing cross-transaction replay
3. no contract changes are required — the fix is entirely within the circuit
4. the frontend must compute dummy input nullifiers consistently using `extDataHash + index` as the blinding so that the frontend-computed public input matches the circuit-computed value

**Threat model note:** This fix closes the underconstrained private blinding attack. It does not provide absolute anti-replay against a fully custom proving client that can reproduce the entire `ext_data` including fixed encryption ephemeral keys, since the contract only verifies `hash(ext_data) == extDataHash` (consistency), not uniqueness. A stronger future improvement is a chain-maintained `tx_nonce` public input incremented by the contract after each transaction, making uniqueness independent of any client-side randomness.

---

## Fix Verification

Once remediation is implemented, the following verification steps are recommended before closing the finding:

1. verify that the circuit enforces `effectiveBlinding = extDataHash + tx` for all zero-amount inputs
2. confirm that the frontend computes dummy-input nullifiers using the same derivation
3. reproduce the PoC with fixed blindings and verify that the circuit now produces transaction-unique dummy nullifiers that do not collide across deposits
4. add permanent regression tests covering fixed-blinding, duplicate-blinding, and cross-transaction dummy nullifier collision cases
5. run the full circuit test suite to ensure the fix does not break existing transaction types

## Conclusion

The confirmed Medium severity issue affects the protocol's anti-replay guarantees for dummy inputs in the JoinSplit circuit. The underconstrained `inBlinding` private input allows a malicious or compromised client to deterministically reproduce dummy nullifiers, causing targeted deposit denial-of-service. The recommended circuit-level fix binds dummy-input blindings to `extDataHash`, making nullifier uniqueness independent of client-side randomness without requiring contract changes.
