# Security Policy

## Reporting a vulnerability

Please report security issues privately via a **GitHub Security Advisory** on
this repository — open a draft advisory at
<https://github.com/frankxue831/gm-crypto-rs/security/advisories/new>.

**What to include:**
- Affected crate(s), version, and enabled Cargo feature flags (or C ABI entry point).
- Minimal reproduction steps or proof-of-concept input.
- Expected vs. observed behavior and security impact.
- For timing-leak reports: Rust toolchain version, OS, and CPU model (`dudect` results if available).

We aim to acknowledge within 5 business days. There is no bug bounty.

On a confirmed vulnerability, the fix ships in a new release of the latest
supported minor (see below), accompanied by a published **GitHub Security
Advisory** (with a CVE requested via the advisory when warranted), and we will
file a **RustSec** advisory so `cargo audit` users are notified. Affected
crates.io versions are **yanked** when a safe upgrade exists
and the flaw is remotely exploitable (yanking blocks new resolutions without
deleting the version, so it never breaks existing pinned `Cargo.lock` builds).
Because the three crates release in lockstep at one exact version, a fix is
published across `gmcrypto-simd`, `gmcrypto-core`, and `gmcrypto-c` together.

## Supported versions

| Version | Supported |
|---|---|
| `1.21.x` | Yes — latest `1.21.1`, published 2026-12-30 |
| `< 1.21` | No |

Only the latest released minor version receives security fixes. There is no
LTS branch.

## Threat model

- **Deployment assumption:** server-side use on a dedicated, operator-trusted host
  (no independent third-party audit; review the code and use at your own risk).
- **In scope:** network MITM; malformed or adversarial untrusted inputs across all
  decoders and verifiers (SM2 signatures/ciphertexts, ASN.1/DER, PEM, PKCS#8,
  X.509, TLCP records); and timing side channels exercised by the in-CI
  `dudect-bencher` harness.
- **Out of scope:** side channels beyond what the `dudect` harness exercises
  (including variable-latency-multiply CPUs and power/EM/fault attacks),
  hardware-backed keys (HSM/SDF/SKF), TLS/TLCP protocol state machines and I/O,
  certificate revocation (CRL/OCSP), and endpoint identity binding
  (`x509::verify_chain` / `tlcp::chain::verify_pair` check structural trust only).

## Contents

**Detailed posture, history & guarantees**

- [API stability & SemVer](#api-stability--semver)
- [Constant-time posture](#constant-time-posture)
  - [`crypto-bigint::ConstMontyForm::invert` — v0.1 vs. main](#crypto-bigintconstmontyforminvert--v01-vs-main)
  - [`ct_sign_k_class` and the structural blind spot fix](#ct_sign_k_class-and-the-structural-blind-spot-fix)
  - [v1.0 constant-time baseline (settled — v0.18 / v0.19 / v0.20)](#v10-constant-time-baseline-settled--v018--v019--v020)
  - [Constant-time posture clarification (B-10)](#constant-time-posture-clarification-b-10)
  - [v0.23 re-audit hardening](#v023-re-audit-hardening)
  - [SM4 (W1) — S-box and CBC contract](#sm4-w1--s-box-and-cbc-contract)
  - [SM2 envelope encryption (Phase 3)](#sm2-envelope-encryption-phase-3)
- [Other known limitations (non-goals)](#other-known-limitations-non-goals)
- [Failure-mode invariant (defense-in-depth)](#failure-mode-invariant-defense-in-depth)
- [Logging & observability](#logging--observability)
- [Parser fuzzing (v0.14)](#parser-fuzzing-v014)
- [Compliance posture](#compliance-posture)

---

## API stability & SemVer

The crate line is **1.0 (stable)** as of the `1.0.0` release; **from 1.0, SemVer
is enforced** — the `cargo-semver-checks` forward gate in
`.github/workflows/api-stability.yml` runs `check-release` against the latest
crates.io release and is no longer informational. The **v1.0 readiness audit**
(v0.21) froze and CI-guarded the public surface ahead of the commitment, and the
**v0.22 API-tightening cycle** decoupled it from `crypto-bigint 0.7` (the audit's
§3.A finding — the always-on/default-features public API now names **zero**
`crypto-bigint` types; only the opt-in `crypto-bigint-scalar` `from_scalar(U256)`
retains one, a documented escape hatch). The SemVer contract covers the public Rust
API of `gmcrypto-core` (snapshotted in `docs/api-baseline/gmcrypto-core.txt`,
drift-checked in CI) and the `gmcrypto-c` **C ABI** (the committed
`crates/gmcrypto-c/include/gmcrypto.h`, drift-checked in CI). It does **not** cover
any `#[doc(hidden)]` item or the **`gmcrypto-simd`** crate (an internal acceleration
backend with no stable Rust API). The `#[doc(hidden)]`, not-SemVer-covered surface
is, as of v0.23: `sm2::sign_raw_with_id`; the
`Sm4Cbc{Encryptor,Decryptor}::take_output` FFI-shim drains; the low-level
`sm2::curve` / `sm2::scalar_mul` / `ProjectivePoint::to_affine` curve arithmetic
(v0.22); and the v0.23-hidden raw EC-point + low-level surface — the `sm2::point`
module + `ProjectivePoint` type + re-export, `Sm2PublicKey::{from_point, point}` +
`From<ProjectivePoint>`, the `asn1::{reader, writer, oid}` modules, and the
in-crate `traits::{Hash, Mac, BlockCipher}` module.

**Public dependency coupling.** The always-on public API takes an
`rand_core::TryCryptoRng` bound (sign / encrypt), so `rand_core 0.10.x` is part of
the 1.0 SemVer contract — a breaking `rand_core` release would require a
`gmcrypto-core` major bump. `crypto-bigint 0.7` is an always-on **internal**
dependency, but (per v0.22) no `crypto-bigint` type appears in the default public
API unless the opt-in `crypto-bigint-scalar` feature is enabled.

See [`docs/v1.0-readiness.md`](docs/v1.0-readiness.md) for the full posture, the
guard tooling, and the (now-resolved) §3.A decision.

## Constant-time posture

`gmcrypto-core` is **constant-time-designed** — secret-dependent operations are
written to avoid `==`, `if`, or `bool` on secret-derived values via
`subtle`-style masked selection (documented exceptions under
[Other known limitations](#other-known-limitations-non-goals) and B-9 below),
and the SM2 sign retry loop runs a fixed number of iterations regardless of
which (if any) candidate is valid.

The in-CI [`dudect-bencher`](https://docs.rs/dudect-bencher/) harness
(`benches/timing_leaks.rs`) ships **20 real `ct_*` targets** (12 always-on
+ 2 cfg-gated under `sm4-bitsliced-simd` + 3 cfg-gated under `sm4-aead`
+ 1 cfg-gated under `sm4-xts` + 1 cfg-gated under `sm2-key-exchange`
+ 1 cfg-gated under `tlcp`)
plus a deliberately-leaky `negative_control` and three noise probes (24
registered benches total). Neither dudect workflow is a required status check
on `main` or a release gate:
[`.github/workflows/dudect-pr.yml`](.github/workflows/dudect-pr.yml) runs a
`10K × 3` smoke on pull requests touching allowlisted crypto, harness, or
workflow paths (and honors `[skip ci]`), while
[`.github/workflows/dudect-main.yml`](.github/workflows/dudect-main.yml) runs
a `100K × 5` nightly check on daily cron and manual dispatch. Sixteen of the
twenty `ct_*` targets fail the job when their multi-run median `|tau|` exceeds
`0.20` in both PR smoke and nightly runs — with one SKU-specific exception:
`ct_sm4_cbc_decrypt_fanout` uses `|tau| <= 0.55` on **AMD EPYC 9V74** runners
only (`0.20` on all other CPUs, including unknown SKUs). The other four
(`ct_sign_k_class`, `ct_hmac_sm3`, `ct_fn_invert`, `ct_fp_invert`) are
**telemetry-only (non-blocking) on PR smoke** and fail **nightly** runs only
above the `0.55` gross-regression sentinel (`median |tau| > 0.55`) after the
2026-05-12 GH Actions runner-image shift — see the recalibration note below
and `docs/v0.5-dudect-recalibration.md`. `negative_control` gates the opposite
direction (`min |tau| > 1.0` **must** fire on every run to prove harness
wiring). The authoritative per-target thresholds live in
[`.github/workflows/dudect-pr.yml`](.github/workflows/dudect-pr.yml) and
[`.github/workflows/dudect-main.yml`](.github/workflows/dudect-main.yml).

**Real `ct_*` always-on (12):**

- `ct_mul_g`         — fixed-base scalar multiplication `k·G`.
- `ct_mul_var`       — variable-base scalar multiplication `k·P`.
- `ct_sign`          — full SM2 sign through `sign_raw_with_id`, class-split by
  private key `d` only (fresh random nonce `k` from `SysRng` on every sample).
- `ct_sign_k_class`  — same, class-split by nonce `k` magnitude (both retry
  nonces class-tied) with `d` held fixed (W0; closes the v0.1 structural blind
  spot to nonce-only leaks). Dropped from the PR-smoke 10K allowlist
  (telemetry-only there); its nightly `|tau| < 0.25` gate was **demoted to the
  gross-regression sentinel @0.55 (`median |tau| > 0.55` fails) on
  2026-06-07** — it shares the two-input class-split image-noise of the invert
  diagnostics (nightly median 0.2570–0.2768 while the direct diagnostics stayed
  quiet → false alarm, not a leak). `ct_fn_invert` / `ct_fp_invert` remain the
  authoritative invert-leak guards; a medium `k`-only leak in [0.25, 0.55] is
  unguarded until the new class-split-aware noise twin is calibrated and
  passes injected-leak controls. See
  `docs/v0.5-dudect-recalibration.md`.
- `ct_fn_invert`     — direct `Fn::invert((1+d) mod n)` diagnostic (W0).
  PR-smoke telemetry-only; nightly gross-regression sentinel failing at
  `median |tau| > 0.55`.
- `ct_fp_invert`     — direct `Fp::invert(Z)` diagnostic (W0). Same
  policy as `ct_fn_invert`.
- `ct_sm4_key_schedule` — SM4 key schedule class-split by master key bytes
  (v0.2 W1; the key-schedule pipeline runs the S-box on secret-derived state).
- `ct_sm4_encrypt_block` — SM4 "construct cipher + encrypt one block" timed
  under one window, class-split by master key bytes (v0.2 W1).
- `ct_sm4_ctr_encrypt` — SM4-CTR encrypt over a fixed 256-byte plaintext
  (16 blocks), class-split by master key bytes (v0.7 W3). Dispatches through
  `Sm4Cipher::encrypt_blocks` so the gate covers every cipher path: linear-scan
  default, gate-only `sm4-bitsliced`, SIMD-packed batches under
  `sm4-bitsliced-simd`.
- `ct_hmac_sm3` — HMAC-SM3 keyed MAC, class-split by two fixed keys over a
  fixed-length message (v0.2 W3). **DEMOTED 2026-06-17** to PR-smoke telemetry +
  a nightly gross-regression sentinel `@0.55` — the 4th two-input class-split
  target hit by the `ubuntu-24.04` image-noise (designed to be constant-time —
  no secret-indexed table lookups or secret-dependent branches — while this
  target is telemetry/sentinel-only; the 06-14 nightly median crossed 0.20
  co-spiking with the invert pair). **HONEST RESIDUAL:** unlike the invert pair
  (backstopped by `ct_sign`), the HMAC primitive has **NO direct non-composite
  backstop** after this — only the *diluted* `ct_pkcs8_decrypt` (iterated PBKDF2)
  covers key-byte HMAC timing; `ct_tlcp_cbc_deprotect` does **not** (fixed key,
  equalized Lucky13 path). Codex+Grok-reviewed. See
  `docs/v0.5-dudect-recalibration.md` (2026-06-17 resolution).
- `ct_sm2_decrypt` — SM2 decrypt, class-split by recipient `d_B`,
  fixed ciphertext encrypted to a third party so both classes fail
  at the MAC check via identical control flow (v0.2 Phase 3).
- `ct_pkcs8_decrypt` — encrypted-PKCS#8 decrypt + parse, class-split by
  password bytes (v0.3 W2). Both classes' blobs are valid for their class's
  password so both succeed via identical control flow.

**Always-on non-`ct_*` benches (4).** These are not leak targets, and counting
them is why the always-on bench vector has 16 entries against 12 `ct_*`:

- `negative_control` — a deliberately leaky comparison. It MUST report
  `|tau| > 1.0` on every single run; if it ever goes quiet, the harness is
  broken and every other green result that run is meaningless.
- `noise_floor_fn_invert` / `noise_floor_fp_invert` — fix-vs-fix probes (v0.19)
  that feed **both** dudect classes one identical input, so they cannot leak by
  construction and their `|tau|` is pure measurement noise. Telemetry only,
  never gating. They exist as evidence: they stay quiet (~0.005) while
  `ct_fn_invert` / `ct_fp_invert` spike, which is what established that the
  runner noise lives in the two-input **class split** rather than in the
  operation itself. See `docs/v0.5-dudect-recalibration.md` (v0.19 resolution).
- `noise_twin_class_split` — two distinct fixed inputs through fixed-work,
  branch-free code. Its measurement is required in every PR/nightly run but
  its value is non-blocking until hosted-runner calibration and injected-leak
  controls establish an authoritative relative threshold.

**Cfg-gated on `sm4-bitsliced-simd` (2):**

- `ct_sm4_encrypt_block_bitsliced_simd` — SM4 single-block encrypt under
  `sm4-bitsliced-simd`, using four-byte `sbox_x4` for `tau`. On `aarch64`,
  one NEON x16 invocation; on `x86_64` where `has_gfni_avx2()` holds,
  `sbox_x4_gfni`; otherwise exactly four scalar gate-circuit calls. The
  AVX2-only x4 implementation remains a test candidate, not the production
  branch. Same `|tau| <= 0.20` gate.
- `ct_sm4_cbc_decrypt_fanout` — `Sm4CbcDecryptor`'s batched fanout
  (`decrypt_batch`) timed under load, class-split by master key (v0.6 W6).
  On `x86_64`, `sbox_x32` processes 8 blocks × 4 tau bytes = 32 bytes,
  selecting GFNI where `has_gfni_avx2()` holds, otherwise AVX2 if available
  or the scalar fallback. On `aarch64`, `sbox_x16` uses NEON
  (4 blocks × 4 = 16 bytes). Gated at `|tau| <= 0.20` in both PR smoke and
  nightly runs on every CPU except **AMD EPYC 9V74**, where the bound is
  raised to `|tau| <= 0.55` since 2026-09-01 because no-change medians on
  that SKU reached `0.2904` (every other CPU, including unknown SKUs, keeps
  `0.20`; see `docs/v0.5-dudect-recalibration.md`).

Both GFNI paths are compiled only with rustc >= 1.89; the cached detector
requires GFNI, AVX2 and OS-enabled AVX-512 state. Older compilers, including
MSRV 1.87, retain the applicable non-GFNI paths. A timing run covers the
backend actually selected on that runner; a CPU model string alone does not
establish GFNI execution.

**Cfg-gated on `sm4-aead` (3):**

- `ct_sm4_gcm_decrypt` — single-shot SM4-GCM decrypt over a fixed
  256-byte plaintext + 16-byte AAD + 12-byte nonce, class-split by master
  key (v0.8 W4). Both classes' `(ct, tag)` verify under their own key so
  both reach the constant-time tag compare via identical control flow.
  Exercises `H = SM4_E(key, 0^128)`, the GHASH chain (rides CLMUL on
  `x86_64` / PMULL on `aarch64` / software Karatsuba elsewhere), GCTR,
  and `subtle::ConstantTimeEq`.
- `ct_sm4_ccm_decrypt` — single-shot SM4-CCM decrypt, same shape, fixed
  `tag_len = 16` (v0.8 W4). Exercises the sequential CBC-MAC chain + CTR
  stream + constant-time tag compare.
- `ct_sm4_gcm_decrypt_buffered` — incremental-input buffered SM4-GCM
  decrypt via `Sm4GcmDecryptor`, fed in two chunks to straddle block
  boundaries (v0.9 W3). Exercises the running-GHASH accumulator + the
  commit-on-verify path (plaintext released only after the tag verifies).

**Cfg-gated on `sm4-xts` (1):**

- `ct_sm4_xts_decrypt` — single-shot SM4-XTS decrypt via `mode_xts::decrypt`
  over a fixed CTS (non-block-multiple) data unit (100 B = 6 blocks + 4) so
  the ciphertext-stealing tail — the riskiest tweak arithmetic — gates, not
  just whole-block (v0.12 W3). Class-split by master key; both classes' data
  units are valid encrypts under their own 32-byte key so both decrypt via
  identical control flow. Exercises the key schedule, `T_0 = SM4_E(Key2,
  tweak)`, the constant-time bit-reflected α-doubling chain (right-shift +
  masked `0xE1`), the `decrypt_blocks` batch path (rides SIMD fanout under
  `sm4-bitsliced-simd`), and the CTS tail.

**The `x509` feature (v1.3) deliberately has NO dudect target**: X.509
certificate parse + signature verification consumes only public inputs (the
certificate bytes and the issuer's PUBLIC key) — no private key or other
secret exists anywhere on that path, so there is no secret-dependent timing
to gate (the first feature since v0.11 where that holds by construction).
The underlying `verify_with_id` is the same hardened public verify path the
SM2 signature API uses. The **v1.4 C FFI projection** of that surface
(`gmcrypto_x509_certificate_*`) inherits the same rationale doubled: a thin
shim over a public-inputs-only core.

**The v1.8 chain / certificate-pair verification (`x509::verify_chain`,
`tlcp::chain::verify_pair`) also has NO dudect target** — the v1.3 rationale
extends verbatim. Certificates, trust anchors, and the comparison time are
all public; each chain edge is the same public `verify_with_id`; the
keyUsage / basicConstraints reads and the Name byte-equality comparisons are
over public certificate bytes. No secret flows on the path, so there is
nothing secret-dependent to gate. The single `bool` return (never a reason)
is the **chain-rejection-oracle** defense, the same failure-mode-invariant
discipline the rest of the SDK follows — a caller / TLS stack must not learn
*why* a chain was rejected. Endpoint identity binding (the TLCP equivalent of
hostname verification) is **out of scope and permanently the caller's**:
`verify_pair == true` means the pair is CA-issued and role-correct, never
"this is the peer I dialed".

**The v1.9 TLCP toolkit C FFI adds NO dudect target** — a thin shim over
already-guarded core paths. The record `deprotect_cbc` FFI rides the existing
`ct_tlcp_cbc_deprotect` (the Lucky13 constant-time work lives entirely in core;
the shim is a pure `Option<Vec<u8>>` → copy-out-or-single-`GMCRYPTO_ERR`
translation that touches no output on failure); the no-confirmation KX
completers ride `ct_sm2_key_exchange`; the key-schedule FFI rides `ct_hmac_sm3`
(the keyed PRF primitive); and `verify_chain` / `verify_pair` are
public-inputs-only (the v1.8 rationale, doubled). The single `GMCRYPTO_ERR` on
every failure carries the chain-rejection-oracle / Lucky13 failure-mode
invariant across the ABI unchanged.

**The v1.11 `aead-traits` fit adds NO dudect target** — the same thin-shim
rationale, one layer up. `Sm4Gcm` / `Sm4Ccm` delegate to `mode_gcm` /
`mode_ccm` without adding cryptography, so the secret-touching bodies already
measured by `ct_sm4_gcm_decrypt` and `ct_sm4_ccm_decrypt` are **byte-identical
code** on the trait path; what the wrappers add is buffer copying and
allocation sized by public lengths, and their only branch is on the same
success/failure bit the caller already receives. Every failure funnels into the
single opaque `aead::Error`, so no failure-mode distinction is introduced.
Because that thinness is the argument rather than a nicety, it is guarded
directly: `fuzz_sm4_aead_traits` asserts the trait path is byte-identical to
the inherent path, so a future rewrite that quietly reimplemented mode logic in
the wrapper would fail the fuzz sweep rather than silently invalidate this
paragraph.

**The v1.12 streaming SM4-CCM types add NO dudect target** — two precedents,
one each. `Sm4CcmEncryptor`'s secret-dependent work is the same
`Sm4Cipher::encrypt_block(s)` chain the single-shot runs (CBC-MAC over
plaintext, CTR keystream); everything it adds — chunk boundaries, the leftover
keystream position, the committed length, the over-/under-feed arms — is
control flow over **public** quantities, and encryption has no tag comparison
and no secret-dependent failure arm. That is the reasoning under which
`Sm4GcmEncryptor` has no target, and `ct_sm4_ctr_encrypt` already gates the
keystream path class-split by key. `Sm4CcmDecryptor` is a thin wrapper over the
single-shot decrypt body (`decrypt_with_cipher`) already measured by
`ct_sm4_ccm_decrypt`: the code that touches the key is byte-identical, and
`fuzz_sm4_ccm_streaming_decrypt` fails the nightly sweep if a future rewrite
quietly reimplements mode logic in the wrapper. **This holds only while the
decryptor stays a delegator** — a length-declared decryptor, an incremental
CBC-MAC over unverified plaintext, or CTR-before-finalize would introduce a
new secret-touching body and reopen the question (`docs/v1.12-scope.md`
Q12.8). The **v1.13 C ABI over these types** (`gmcrypto_sm4_ccm_{encryptor,decryptor}_*`)
adds no target either — the v1.9 thin-shim rationale: pointer validation, the
`Box` lifecycle and a copy-out sized by public lengths over the bodies already
argued above; `c_smoke` is its gate (`docs/v1.13-scope.md` Q13.9).

**The v1.19 additions (`gmcrypto-c` parity, SM4-CTR FFI, and compressed SEC1
public keys) add NO dudect target** — the same thin-shim and public-input
rationales apply directly (`docs/v1.19-scope.md` Q19.1–Q19.6):
- The 19 new `gmcrypto-c` entry points (`gmcrypto_hkdf_sm3*`,
  `gmcrypto_sm2_privkey_{generate,generate_with_rng,public_key}`,
  `gmcrypto_sm2_hasher_*`, `gmcrypto_sm2_{sign,verify}_digest*`, and
  `gmcrypto_sm4_ctr_*`) are thin pointer/ownership wrappers over
  already-evaluated `gmcrypto-core` primitives: HKDF-SM3 over `HmacSm3`
  (with zeroization of temporary `PRK` copies in the shim), bounded key
  generation over `sample_scalar_in_range` + `ct_mul_g`, streaming SM2 hashing
  and verification over public `Sm3` + `verify_digest`, digest signing over
  `ct_sign` / `ct_sign_k_class`, and SM4-CTR over `ct_sm4_ctr_encrypt`, with
  `c_smoke` and `fuzz_c_abi` covering the C boundary.
- `Sm2PublicKey::{to_sec1_compressed, from_sec1_compressed}` operate
  exclusively on **public** curve points (public affine coordinates and
  public `(p + 1) / 4` field exponentiation; zero secret inputs), while
  keeping uncompressed decoding contracts unchanged on `from_sec1_bytes`,
  `spki::decode`, `sec1::decode`, and `gmcrypto_sm2_pubkey_new`.

**The v1.20 additions (`gmcrypto_core::x509::csr` PKCS#10 SM2 CSR) add NO
dudect target** (`docs/v1.20-scope.md` Q20.1–Q20.6):
- `CsrBuilder::{sign, sign_with_id}` assemble public DER metadata
  (`SubjectName`, `SubjectPublicKeyInfo`, optional `extensionRequest`) and
  delegate the sole secret-key operation directly to `sm2::sign_with_id`
  (already gated by `ct_sign` and `ct_sign_k_class`).
- `CertificationRequest::{from_der, from_pem, verify_signature,
  verify_signature_with_id}` operate strictly on **public** wire bytes and
  public keys (zero secret inputs); parser robustness and failure-mode
  opacity are enforced by `fuzz_pkcs10_csr`, offline OpenSSL 4.1.0 + GmSSL
  3.2.0 KATs, and in-CI GmSSL interop.

**The v1.21 additions (`gmcrypto-c` parity for compressed SEC1 public keys and
PKCS#10 SM2 CSRs) add NO dudect target** (`docs/v1.21-scope.md` Q21.1–Q21.6):
- All 27 new `gmcrypto-c` entry points
  (`gmcrypto_sm2_pubkey_{from,to}_sec1_compressed`, `gmcrypto_x509_csr_*`, and
  `gmcrypto_x509_csr_builder_*`) are thin pointer/ownership wrappers over
  already-evaluated `gmcrypto-core` APIs
  (`Sm2PublicKey::{from,to}_sec1_compressed` and `x509::csr::{SubjectName,
  CsrBuilder, CertificationRequest}`), with `gmcrypto-core` and `gmcrypto-simd`
  APIs unchanged.
- Compressed SEC1 import/export and CSR parsing/verification operate strictly on
  public inputs; CSR signing delegates the sole secret-key operation to
  `sm2::sign_with_id` (already gated by `ct_sign` and `ct_sign_k_class`), with
  `c_smoke` (`147` tests) and `fuzz_pkcs10_csr` / `fuzz_sm2_pubkey_sec1` /
  `fuzz_c_abi` covering the C boundary and parsers.

**Cfg-gated on `sm2-key-exchange` (1):**

- `ct_sm2_key_exchange` — the full SM2 key-exchange initiator side
  (constructor `Z` hashing + `produce_ephemeral` + `confirm`), class-split by
  the **static private key `d_A`** (v1.1 W3). The ephemeral is one fixed
  scalar for both classes, so the class label identifies only `d_A`; each
  class confirms against its own precomputed **valid** responder transcript
  (the `ct_pkcs8_decrypt` per-class-valid pattern), so both classes succeed
  via identical control flow — `t = (d + x̄·r) mod n`, the secret-scalar
  `mul_var`, the KDF, and both constant-time tag computations/compares all
  execute on every sample. Gate `|tau| <= 0.20` on the 4th dudect matrix leg.
  The v1.2 C FFI rides this target (a thin shim adds no new secret-dependent
  path — the v0.13/v0.16 precedent). **The v1.6 no-confirmation completers
  also ride it**: the initiator's `derive_without_key_confirmation` is a
  strict work-subset of the measured path (same `t`, same secret-scalar
  `mul_var`, same KDF; minus the public-input tag operations), and the
  responder's `respond_without_key_confirmation` is structurally covered by
  the identical `shared_secret` core (the target is initiator-side, so the
  responder is covered by construction, not literally measured).

**Cfg-gated on `tlcp` (1):**

- `ct_tlcp_cbc_deprotect` — the TLCP SM4-CBC **Lucky13-hardened** record
  deprotect (`tlcp::record::deprotect_cbc`, v1.7 W3), class-split by the
  **recovered-fragment (post-strip plaintext) length** with a FIXED key:
  both classes are valid records of the same wire length but fragment
  lengths that straddle an SM3 inner-hash compression boundary, so the
  length-independent inner-HMAC path is what is measured. Gate
  `|tau| <= 0.20` on the 4th dudect matrix leg (cfg `tlcp`). The deprotect
  equalizes **three** constant-time surfaces — (1) the inner-hash HMAC-SM3
  (`tlcp::record::mac_ct`: a fixed, public block schedule, every byte
  chosen by `subtle` selection among message / `0x80` / zero / length
  field, the digest state selected at the secret final-block index by
  masks), (2) a fixed `min(256, body)`-byte pad-validity scan (no early
  return, no padlen-bounded loop), (3) a data-independent MAC extraction
  at the secret offset — and a bad-padding record still runs the full MAC,
  with a single final `pad_ok & mac_ok` merge, single `None`, no plaintext
  on failure. **History of surface (1):** v1.7 – v1.11.0 used the streaming
  `HmacSm3` plus dummy compressions to a public upper bound. That equalizes
  the compression *count* but leaves the hasher's length-dependent buffer
  copy and its one- vs two-block finalize-padding branch; the residual sat
  under the gate on the EPYC 7763 runners the gate was calibrated on
  (`|tau|` 0.06–0.13) but read **≈ 0.30 at 100K samples on Zen 4 / Xeon
  8573C** once the v1.11.1 SM4 repair made the surrounding window cheaper
  (`docs/v1.11.1-release-review.md`, dudect note). v1.11.1 replaced it
  with the fixed-schedule construction above; the block count is
  unchanged, so the fix adds no SM3 work. The dudect target is the
  **residual guard**; it does NOT certify the equalization (a hard impl
  MUST), so `pub(crate)` tests pin that `mac_ct` equals an ordinary
  `HmacSm3` for every length under every bound and that its schedule
  depends only on the public bound. `sm3::compress` and `sm3::IV` are
  `pub(crate)` (not public API / not SemVer) so the single audited
  compression loop is reused rather than duplicated.

**The `tlcp` key schedule (v1.6) has NO dudect target, and the v1.7 SM4-GCM
record rides `ct_sm4_gcm_decrypt`**: the key schedule
(`tlcp::key_schedule`) is a chain of HMAC-SM3 invocations over secret keys
with PUBLIC lengths, labels, and iteration structure — the same keyed
primitive `ct_hmac_sm3` measures (the v0.3 Q7.6 streaming-HMAC precedent).
**Note (2026-06-17):** `ct_hmac_sm3` was demoted to a non-authoritative
telemetry/sentinel `@0.55` posture (`ubuntu-24.04` two-input image-noise; see
its target entry above), so the key schedule's HMAC primitive no longer has a
*direct* gate — its residual coverage is the diluted `ct_pkcs8_decrypt` PBKDF2
path. The class-split-aware noise twin now exists as required non-blocking
telemetry, but it cannot support re-promotion until multi-night/multi-image
calibration and injected-leak controls pass. The SM4-GCM record deprotect adds
no secret-dependent branch over `mode_gcm`'s
already-gated constant-time tag compare (salt/AAD shaping is on public
data). Only the SM4-CBC Lucky13 path earns the new `ct_tlcp_cbc_deprotect`
target above.

**The harness detects leaks; it does not prove constant-time.** Low
`|tau|` values mean the test could not detect a leak with the budget
given, not that no leak exists. Language is from `dudect-bencher`'s own
docs.

### `crypto-bigint::ConstMontyForm::invert` — v0.1 vs. main

**Published v0.1.0 (on `crypto-bigint = 0.6`).** Direct measurement on the
v0.1 harness showed `|tau| ≈ 0.70` for `ConstMontyForm::invert` between two
random non-degenerate inputs. Inside `ct_sign`, where invert is ~1-2% of
total sign time, the signal diluted to `|tau| ≈ 0.04–0.14` — under the
0.20 gate. The v0.1 harness was class-split by `d` only; nonce-only
leaks distributed uniformly across both classes, so the harness was
**structurally blind** to a leak in `Fp::invert(Z)` after `mul_g(k)`.

**Main (post-publish, on `crypto-bigint = 0.7.3`).** The dep upgrade
landed in commits `a670ce3` / `89abfb9` / `22b77a2`, and the v0.2 W0
harness expansion (`ct_sign_k_class`, `ct_fn_invert`, `ct_fp_invert`)
landed alongside. At 100K samples on the W0 harness:

| target (W0) | `\|tau\|` |
|---|---|
| `ct_fn_invert` (direct site 1 diagnostic) | 0.0071 |
| `ct_fp_invert` (direct site 2 diagnostic) | 0.0063 |
| `ct_sign_k_class` (nonce-class-split sign) | 0.0708 |
| `ct_sign` (private-key-class-split sign, retained) | 0.0044 |

All four are under the 0.10 Branch A threshold; both classes of direct
invert measurement land in the noise regime, two orders of magnitude
below the v0.6 measurement. The v0.2 Fermat-invert workstream (W5) is
**dropped**; `pow_bounded_exp` remains a fallback if a future
`crypto-bigint` release regresses on this gate.

**Recalibration note (2026-05-12).** The 100K-sample baseline above
was measured against the GH Actions `ubuntu-24.04` image
`20260413.86.1` (kernel `6.17.0-1010-azure`, Rust toolchain `1.94.1`).
After the 2026-05-12 image update to `20260512.134.1` (kernel
`6.17.0-1013-azure`, Rust toolchain `1.95.0`), `ct_fn_invert` and
`ct_fp_invert` began producing intermittent `|tau|` values in
[0.29–0.40] on identical source code, with same-commit pass/fail
across consecutive nightly runs. Both targets were moved to PR-smoke
telemetry + a nightly gross-regression sentinel failing at `median |tau| > 0.55` —
preserving protection against a real cryptographic leak (the v0.1
`ConstMontyForm::invert` regression at `|tau| ≈ 0.70` would still
fire) while acknowledging that the 0.20 gate is no longer authoritative
on the current shared runner. The code is unchanged from the v0.2
baseline. See [`docs/v0.5-dudect-recalibration.md`](docs/v0.5-dudect-recalibration.md).

The three secret-touching invert sites are documented for completeness:

1. `Fn::invert((1 + d) mod n)` in `sign_raw_with_id` — operates on the
   secret private key `d`. Direct diagnostic: `ct_fn_invert`.
2. `Fp::invert(Z)` in `ProjectivePoint::to_affine()`, called from
   `try_sign_once` *after* `mul_g(k)` — operates on `Z` derived from the
   secret nonce `k`. Direct diagnostic: `ct_fp_invert`. Sign-level
   diagnostic: `ct_sign_k_class`.
3. `Fp::invert(Z)` in `to_affine()`, called from `compute_z`'s public-key
   conversion — operates on **public** input only and reveals nothing new.

### `ct_sign_k_class` and the structural blind spot fix

`ct_sign` is class-split by `d` only while letting `k` be fresh-random in
every sample, so the v0.1 harness was structurally blind to nonce-only leaks.
`ct_sign_k_class` (W0) inverts the class assignment: `d` held fixed;
class-split by nonce `k` magnitude. **Both** retry nonces in the
`SIGN_RETRY_BUDGET = 2` loop are class-tied — a class label that only controls
the first nonce and lets the second be fresh-random would contaminate the
signal (the second nonce becomes a noise source distributing uniformly across
both classes).

`ct_sign_k_class` measuring `|tau| = 0.0708` at 100K samples (vs. `ct_sign`'s
0.0044) suggests the nonce path has slight signal elevation that the
`d`-class harness could not see. Well under threshold; readings stayed below
that threshold. Worth noting the elevated signal exists.

`ct_sign_k_class` median `|tau|` rose from about 0.02–0.04 on crypto-bigint
0.7.5 to about 0.09–0.13 on 0.7.6 and 0.7.8 in local and PR-smoke readings;
hosted 100K nightlies read medians of 0.11–0.38 across EPYC 7763 and 9V45
legs before the upgrade (2026-10-25, 0.7.5) and 0.02–0.18 on 9V45 and 9V74
after it (2026-10-26, 0.7.10), with 0.26–0.35 per pass on a 7763 leg that
timed out before its median.

PR #252 moved construction and reset of the class-specific nonce RNGs
outside the timed window. In three local target-only runs at 100K samples
on crypto-bigint 0.7.10, `|tau|` was 0.083–0.094 before the change
(`|t|` 11–21) and 0.009–0.012 afterward (`|t|` at most 3.14). The hosted
PR smoke medians (3 × 10K) were 0.022–0.028 across EPYC 9V74, EPYC 9V45
and Xeon 6973P-C runners. The effect of crypto-bigint version on the old
harness remains unexplained. [Local measurements and PR smoke](https://github.com/frankxue831/gm-crypto-rs/pull/252)

The first scheduled `dudect-main` run on the merged change (`c14e7b8`,
October 27) recorded median `|tau|` of 0.0067–0.0119 across four feature
configurations, overlapping the local range. Each hosted median covers
five 100K passes of the full suite. On October 28 the full-feature median
on an EPYC 7763 rose to 0.0881 on the same commit. A gross regression
above the 0.55 sentinel was not detected at this sample size. The higher
per-pass readings cited in issue #253 came from the frozen pre-#252
harness. The cause of the remaining variation on the revised harness is
unresolved. [Per-pass readings, runners and measured revisions](docs/v0.5-dudect-recalibration.md#october-2026-signing-nonce-timing)

### v1.0 constant-time baseline (settled — v0.18 / v0.19 / v0.20)

This is the **settled constant-time gate posture for v1.0**, with narrow,
explicitly-named revisit criteria (not "permanent/final", not "still an open
hardening gap"):

- **Composite dudect targets are gated at `|tau| <= 0.20` in the PR smoke
  (`10K × 3` median) and nightly (`100K × 5` median) runs
  (`ct_sm4_cbc_decrypt_fanout`: `<= 0.55` on AMD EPYC 9V74 only; `0.20` on all
  other CPUs, including unknown SKUs) — not a required merge check or release
  gate.** These are the 16 full-operation targets (SM2 `d`-split sign,
  scalar-mult, SM4 key-schedule / encrypt / CTR / bitsliced-SIMD / CBC-fanout /
  GCM / CCM / XTS decrypt, SM2 decrypt, SM2 key exchange, TLCP CBC deprotect,
  PKCS#8 decrypt).
- **The four two-input class-split targets are retained as telemetry-only
  (non-blocking) on PR smoke + a nightly gross-regression sentinel failing at
  `median |tau| > 0.55`** — *not* the `0.20` gate. This set grew as the
  `ubuntu-24.04` image-noise reached each: the two single-field-inversion
  micro-diagnostics (`ct_fn_invert`, `ct_fp_invert`; v0.5),
  `ct_sign_k_class` (2026-06-07), and `ct_hmac_sm3` (2026-06-17 — the only one
  with **no direct non-composite backstop**; see its entry above). Shared
  GitHub-runner measurements showed an empirically unstable **two-input
  class-split** floor for these targets (intermittent [0.21–0.47]; the 5-run
  *median* itself can cross 0.20), whereas the other full-operation targets
  stayed well below `0.20` on the baseline runners (with the later EPYC 9V74
  exception for `ct_sm4_cbc_decrypt_fanout` noted above).
- **Why not a tighter gate.** v0.18 pinned the toolchain/image + added a CI-level
  multi-run median; v0.19 then built two **fix-vs-fix noise probes**
  (`noise_floor_f{n,p}_invert`) and a self-calibrating relative gate to re-promote
  these two — and **falsified it**: the same-input probes stay quiet (~0.005)
  while the class-split targets spike (median 0.26, ratio ~50), i.e. the noise
  lives in the *two-input class-split difference*, which a same-input probe is
  structurally blind to. The probes are kept as permanent telemetry — they are
  the *evidence* for this baseline. (Full data: `docs/v0.5-dudect-recalibration.md`,
  v0.18 + v0.19 resolutions.)
- **Revisit criteria (narrow).** Re-promotion will be reconsidered **only** if a
  *materially different measurement design* exists: a **class-split-twin**
  diagnostic that reproduces the dudect two-input split geometry *without* the
  inversion operation (so it measures the runner's two-input noise floor a
  fix-vs-fix probe cannot), **or** an **offline / dedicated / manual-hardware**
  measurement. It will **not** be revisited by re-tuning shared-CI thresholds, and
  **not** via PR-executing public self-hosted CI (remote-code-execution risk,
  rejected at v0.17). This baseline does not block v1.0 — the constant-time
  *design* is unchanged (outside the documented residuals under
  [Other known limitations](#other-known-limitations-non-goals) and B-9 below:
  SM2-encrypt KDF retry, DER encoding of public `(r, s)`, and
  variable-latency-multiply CPUs); only the *measurability* of the short
  diagnostics on noisy shared CI is bounded.

### Constant-time posture clarification (B-10)

The implementation is constant-time **up to the single unavoidable public
validity bit** that must affect observable behavior — e.g. signature-valid /
tag-valid / decode-ok deciding `Some` vs `None`, `Ok` vs `Err`, or `true` vs
`false` — outside the documented residuals below (B-9 short-plaintext
SM2-encrypt KDF retry, DER encoding of public `(r, s)`, and
variable-latency-multiply CPUs). **No secret-dependent work or timing precedes
that decision:** the full
operation runs to completion (fixed-window scalar multiplication, constant-time
S-box, masked padding strip, `subtle::ConstantTimeEq` tag/MAC compare), and only
the final `Choice → bool` conversion branches — to choose the return shape and to
zeroize on the failure arm. The "one bit" is inherent (a verify/decrypt API must
report success or failure); it is not a leak of any secret beyond that bit. This
is the project-wide posture (subject to the documented residuals above); the
per-mode notes below are its instances (CBC's single `None`, the AEAD
constant-time tag compare, SM2 decrypt's zeroize-on-fail).

### v0.23 re-audit hardening

The v0.23 pre-1.0 re-audit remediation cycle (see
[`docs/v1.0-reaudit.md`](docs/v1.0-reaudit.md) §3) tightened several
defense-in-depth properties. None changes runtime output.

- **Fixed-budget constant-time SM2 nonce sampler.** `sample_nonzero_scalar` is now
  a fixed number of draws with a masked-select of the first valid candidate,
  collapsing exhaustion to `Failed` — no data-dependent loop count and no `if` /
  `bool` on a `k`-derived `Choice` (the prior code had a literal `if bool::from(..)`
  whose rejection probability was ≈ `2^-32`; this restores the documented "no `bool`
  on secrets" invariant at the sampling site).
- **Zeroization.** The SM2 sign nonce `k` and its scalar intermediates (including
  `1 + d`) are wiped on the way out; SM4-CCM `decrypt` zeroizes its tentative
  plaintext on the tag-fail arm (CCM must decrypt-before-verify); and `Sm3` now
  wipes its keyed compression state on `Drop` — at the field layer, which makes the
  `HmacSm3` zeroization claim true (the prior doc overclaimed a `Drop` / `finalize`
  zeroize that did not exist).
  Since **v1.13** every SM4 streaming type — `Sm4GcmEncryptor`, `Sm4GcmDecryptor`
  (with the GHASH subkey `H` and running state they hold), `Sm4CtrCipher`,
  `Sm4CbcEncryptor`, `Sm4CbcDecryptor`, `Sm4CcmEncryptor`, `Sm4CcmDecryptor` —
  derives `Zeroize` + `ZeroizeOnDrop`, wiping key schedule, keystream, partial
  blocks and buffered payload on drop (`docs/v1.13-scope.md` Q13.12–Q13.14).
  For the `Vec`-backed buffers (`Sm4GcmDecryptor`, the CBC pair, `Sm4CcmDecryptor`)
  the wipe covers only the current allocation: copies left in freed blocks by
  earlier reallocations of a growing buffer are out of reach, as `zeroize`
  itself documents.
  This is **best-effort stack zeroization**: the wipes
  cover the named owned values, but `subtle::CtOption` `Copy` duplicates produced
  during masked selection are not separately zeroable, and the compiler is free to
  leave transient copies in registers / spilled stack slots.
- **No-panic RNG-failure path.** `sm2::{sign_with_id, sign_raw_with_id, encrypt}`
  take the **fallible** `rand_core::TryCryptoRng` bound; an RNG failure collapses to
  the single `Failed` rather than panicking through an unwrap adapter.
- **GCM length ceiling.** Single-shot `sm4::mode_gcm::{encrypt, encrypt_with_tag_len}`
  now reject plaintext past the `2^36 − 32`-byte GCM 32-bit-counter ceiling (a `None`
  return), matching the streaming-encryptor poison and the `decrypt` guards — past
  that limit the counter would wrap and the keystream repeat.

### SM4 (W1) — S-box and CBC contract

**S-box.** SM4's 32-round Feistel-like structure runs four S-box lookups
per round on secret-derived state. v0.2 ships SM4 with a `subtle`-style
linear-scan S-box: each lookup runs a fixed 256-iteration loop over
`subtle::ConstantTimeEq` + `subtle::ConditionallySelectable::conditional_assign`,
mirroring the existing scalar-mult fixed-window table-lookup pattern.
Throughput drops from an LUT impl's ~150M blocks/sec to ~1-2M; the
trade keeps the cryptographic side-channel posture consistent with the
rest of the crate. Bitsliced S-box (faster, still constant-time) is
deferred to v0.4 alongside the C-ABI / wasm work. 100K dudect baseline
on `main`: `ct_sm4_key_schedule` `|tau| ≈ 0.011`, `ct_sm4_encrypt_block`
`|tau| ≈ 0.009` — noise-level.

**CBC IV contract.** Per NIST SP 800-38A Appendix C, CBC IVs must be
**unpredictable** — generated by an FIPS-approved RBG or equivalent
CSPRNG, never reused under the same key. "Unique per key" is the
**CTR**-mode rule and is **insufficient** for CBC (predictable IVs
leak via chosen-plaintext attacks; see e.g. BEAST). Caller-supplied
in this crate; `gmcrypto_core::sm4::mode_cbc::encrypt` does not
generate IVs internally — pull from `OsRng` or equivalent at the
call site.

**CBC authenticity caveat.** Raw CBC is unauthenticated. A
network-attached attacker who can distinguish "decrypt succeeded"
from "decrypt failed" via timing or side channels can mount a
padding-oracle attack on the plaintext. v0.2 `mode_cbc::decrypt`
implements PKCS#7 strip via a `subtle::ConditionallySelectable`
constant-time scan (the amount of work is independent of `pad_len`),
but the final `Option<Vec<u8>>` signals validity — one bit. Callers
needing integrity **MUST** pair CBC with HMAC-SM3 (`gmcrypto_core::hmac`)
in encrypt-then-MAC: serialize `(IV || ciphertext)`, compute the MAC
over that, send `IV || ciphertext || tag`, verify the MAC before
invoking `decrypt`.

**Streaming CBC — incremental output is unverified until `finalize` (B-6).**
`Sm4CbcDecryptor` emits decrypted blocks incrementally (buffering one block back
so the final PKCS#7 strip can run on `finalize`). That incremental plaintext is
**unauthenticated and unverified** until `finalize` returns — inherent to
streaming **unauthenticated** CBC (it provides confidentiality, not integrity).
A caller that acts on bytes emitted before `finalize` is acting on data that may
yet be rejected. `finalize` still returns a single `None` on any failure
(length, padding, or otherwise — no padding-oracle distinction). Callers needing
integrity use SM4-GCM / SM4-CCM, or wrap CBC in encrypt-then-MAC as above. (The
v0.20 differential fuzzer checks that the streaming decryptor is byte-identical
to the single-shot `mode_cbc::decrypt` across arbitrary chunk boundaries — no
divergence found.)

### SM2 envelope encryption (Phase 3)

**Invalid-curve attack defense.** `sm2::decrypt` validates the
received `C1 = (x, y)` lies on the SM2 curve before computing
`d_B * C1`. Without this check, an attacker submitting `C1` on a
twist or other curve sharing the same `x` coordinate could leak
bits of `d_B` via the small-order subgroup of the rogue curve.

**Failure-mode invariant.** `decrypt` returns
`Result<Vec<u8>, gmcrypto_core::Error>` (alias `sm2::Error`) with a
single `Failed` variant collapsing every failure mode (malformed
DER, off-curve `C1`, identity `C1`, all-zero KDF, MAC mismatch). MAC compare uses
`subtle::ConstantTimeEq` on the 32-byte digest; on failure the
already-XOR'd plaintext buffer is zeroized before return.

**Short-plaintext encrypt KDF-zero retry timing (B-9).** SM2 encryption is
spec-mandated to re-draw the ephemeral nonce if the KDF output is all-zero. For
very short plaintext this retry is observable in timing: it leaks a negligible
predicate on the ephemeral nonce `k` — roughly `2^-8` for a 1-byte plaintext,
`≤ 2^-32` for plaintext of 4 bytes or more. This is negligible for realistic
message lengths and reveals nothing about the recipient's private key. SM2
**encrypt** is not a `dudect`-gated path (the gated SM2 paths are sign and
decrypt); the retry behavior is documented here rather than gated.

**Wire format.** GM/T 0009-2012 §6 DER (superseded by GM/T 0009-2023; cf.
GB/T 35276-2017) is the primary wire format and
the only emit format until v0.3. v0.3 W4 added raw-byte concatenation
helpers: `sm2::raw_ciphertext::encode_c1c3c2` / `decode_c1c3c2` for
the modern `C1||C3||C2` ordering, and `decode_c1c2c3_legacy`
(decrypt-only) for the legacy `C1||C2||C3` gmssl ordering. v0.3 W3
added bidirectional gmssl `sm2encrypt`/`sm2decrypt` cross-validation
(gated on `GMCRYPTO_GMSSL=1`); v0.2's KAT-validation via internal
round-trip + fixed-`k` smoke test remains.

## Other known limitations (non-goals)

- **Variable-time multiplier CPUs.** Some older x86 / low-end embedded chips
  have data-dependent multiplication latencies (per `crypto-bigint`'s warnings);
  the constant-time contract degrades to "best-effort" on those targets.
- **DER encoding is not constant-time on `(r, s)`.** `encode_sig` strips
  leading zeros and conditionally pads on high-bit-set, so its runtime
  varies with the byte pattern of the signature. `(r, s)` is **public output**,
  so this leak does not reveal secrets — but `dudect` cannot tell the
  difference, which is why the harness target `ct_sign` gates against
  `sign_raw_with_id` (no DER) rather than `sign_with_id`.
- **Fault attacks.** No fault-injection countermeasures.
- **Hardware-backed keys (SDF/SKF/HSM).** Out of scope.
- **TLS / TLCP / GM-TLS *protocol* implementations.** Out of scope. The
  `tlcp` feature ships GB/T 38636 cryptographic building blocks — key
  schedule, record protection, certificate-pair verification — but **no
  handshake state machine, no record framing, no connection or session
  orchestration, and no transport I/O**. Driving those building blocks into
  a working protocol is the caller's job.
- **CRL, OCSP, CMS.** Out of scope. (PKCS#10 SM2 CSR construction, parsing,
  and self-signature verification shipped in v1.20/v1.21 under `x509` and
  `gmcrypto-c`, without CA signing or certificate issuance.)
- **Endpoint authentication.** Out of scope, permanently. `x509::verify_chain`
  and `tlcp::chain::verify_pair` (v1.8) do ship, but they establish
  **structural trust only** — that a chain links to a trusted anchor and that
  the roles are right. Binding a verified certificate to *the peer you
  actually dialled* is the caller's responsibility and always will be. See
  the chain-verification section above for exactly what is and is not checked.

## Failure-mode invariant (defense-in-depth)

`gmcrypto-core` collapses error variants to single uninformative shapes
wherever a distinguishing failure could leak information. Specifically:

- `verify_with_id` returns `bool` (never an error type).
- DER decode failures return `None`, never specific error variants.
- The workspace-wide `gmcrypto_core::Error` (with module-level
  aliases `sm2::Error`, `pem::Error`, `pkcs8::Error`) has exactly
  one variant: `Failed`. Marked `#[non_exhaustive]` to preserve
  flexibility, but no second variant is anticipated — adding one
  would itself be the kind of failure-mode distinction this
  invariant exists to forbid.

PRs that distinguish failure modes — even "helpfully" — will be rejected.

## Logging & observability

`gmcrypto-core` emits **no logs** — no `log` / `tracing` / `defmt` facade, no
`core::fmt` formatting of secret-derived values, no diagnostic output of any
kind. This is a contract, not a gap. The failure-mode invariant above makes
failure causes intentionally indistinguishable, so there is nothing a logging
hook would be permitted to say; and every logging call site would be a place a
future change could leak a failure cause or format a secret (formatting is
itself variable-time). A consequence integrators can rely on: **this crate
cannot leak key material, plaintext, or failure causes through your log
pipeline**, because it has no path into one. The `gmcrypto-c` ABI carries the
same posture — every failure is the single `GMCRYPTO_ERR`, never a reason.
Observability for developing the library itself lives in tests, benches, and
CI workflows (where `std` is available), never in the shipped crates. PRs
adding a logging facade or diagnostic output to `gmcrypto-core` will be
rejected, the same as PRs distinguishing failure modes.

## Parser fuzzing (v0.14)

The failure-mode invariant above is enforced not only by the type system and
KAT/interop tests over curated inputs, but by **coverage-guided fuzzing over
adversarial inputs**. The suite currently stands at **36 targets — see
"Post-1.0 growth" below for the current census, which is authoritative.**

The rest of this section is the *historical* v0.14 record. v0.14 introduced a
`cargo-fuzz` (libFuzzer) harness (`fuzz/`, a workspace-excluded nightly-only
crate — never in the published dependency graph) with **16 targets, which at
that time covered the whole untrusted-input decode/decrypt boundary**. That
boundary has since grown — X.509, TLCP records, and the C ABI all arrived
later — so the 16 below are a starting point, not present-day coverage:

- **Wire formats:** PEM, PKCS#8 (`decode` + PBES2 `decrypt`), SPKI, SEC1, the
  ASN.1 `SEQUENCE { r, s }` signature, the low-level strict-canonical DER reader
  primitives, the GM/T 0009 SM2 DER ciphertext, and the raw SM2 ciphertext
  (`C1‖C3‖C2` + legacy `C1‖C2‖C3`).
- **Public-key / composite paths:** `Sm2PublicKey::from_sec1_bytes`,
  `sm2::decrypt` (DER parse + KDF + MAC) and `verify_with_id` (DER signature
  parse + verify), both under a fixed test key.
- **Symmetric decrypts:** SM4-CBC, SM4-GCM (incl. truncated-tag
  `decrypt_with_tag_len`), SM4-CCM, SM4-XTS.

The property under test is exactly the failure-mode invariant on hostile bytes:
**every malformed input collapses to the single safe `None` / `Error::Failed`
(or `false`) — no panic, no unbounded allocation, no hang.** This is *negative-
input* fuzzing, not a correctness oracle (correctness is KAT/interop's job) and
not a constant-time check (that is `dudect`'s job — see above).

A capped nightly job (`.github/workflows/fuzz-nightly.yml`) runs the targets on
a schedule; a crash uploads a minimized reproducer, which becomes a committed
regression seed under `fuzz/seeds/`. The **initial v0.14 sweep found zero
crashes** across all 16 targets. Reproduce locally per
[`fuzz/README.md`](fuzz/README.md).

**v0.20 — streaming-decryptor differential fuzzing + coverage.** Two targets are
added (**18 total**): `fuzz_sm4_cbc_streaming_decrypt` and
`fuzz_sm4_gcm_streaming_decrypt`. These are **differential** harnesses, a stronger
property than negative-input: each feeds the ciphertext to the *streaming*
decryptor (`Sm4CbcDecryptor` / `Sm4GcmDecryptor`) in **arbitrary chunk
boundaries** and asserts the result is **byte-identical** to the *single-shot*
`mode_{cbc,gcm}::decrypt` oracle fed all-at-once (`Some==Some` plaintext, or
`None==None`) — so any chunking-dependent divergence (e.g. the CBC
buffer-back-by-one PKCS#7 boundary, or the GCM commit-on-verify GHASH
accumulator) is caught, on top of the no-panic/OOM/hang invariant. The initial
v0.20 sweep found **zero crashes and zero divergences**. The nightly workflow
also gained a non-gating **`cargo fuzz coverage`** job that renders per-target
`llvm-cov` region/line totals over the committed seed corpus and uploads them as
an artifact (the report is the deliverable, not a coverage-% gate). v0.20 is an
infra-assurance cycle — no published-crate change; workspace stays `0.16.0`.

**Post-1.0 growth (current census: 36 targets).** The post-1.0 hardening cycle
(PRs #98/#99) added seven more: primitive one-shot-vs-streaming differentials
`fuzz_sm3` / `fuzz_hmac_sm3`, the raw-pointer C-ABI surface `fuzz_c_abi`
(happy-path / NULL-rejection / undersized-buffer op families over the
`extern "C"` entry points), encrypt-side differentials `fuzz_sm4_cbc_encrypt` /
`fuzz_sm4_gcm_encrypt`, and encrypt→decrypt round-trips `fuzz_sm4_ccm_encrypt`
/ `fuzz_sm4_xts_encrypt`. **v1.1** added `fuzz_sm2_kx` (adversarial peer
`R_B`/`S_B` wire bytes into the key-exchange initiator's `confirm`); **v1.2**
extended `fuzz_c_abi` with a key-exchange op driving the new FFI handles
(attacker peer bytes; the spent-handle-after-failed-respond semantics are
asserted, not just no-panic); **v1.3** added `fuzz_x509` (certificate decode
+ verify over adversarial bytes, seeded with the gmssl KAT fixtures — census
26 → 27); **v1.4** extended `fuzz_c_abi` again with an X.509 op (attacker
bytes through `_from_der`, then the full accessor/verify surface with both
adequate and undersized output buffers); **v1.6** extended `fuzz_sm2_kx` to
drive THREE paths on every input (the v1.1 `confirm`, plus both
no-confirmation completers — the same adversarial 65 bytes feed the
initiator as `R_B` and the responder as `R_A`; no dispatch byte, no
seed-format change, census stays 27). The v1.6 `tlcp::key_schedule` gets
NO fuzz target: typed fixed-length inputs, not an untrusted-input decoder
(the v0.14 fuzz-surface contract). **v1.7** added
`fuzz_tlcp_cbc_deprotect` + `fuzz_tlcp_gcm_deprotect` (adversarial record
bodies; census 27 → 29); **v1.8** added `fuzz_x509_chain` (chain/pair over
length-prefixed DER blobs; 29 → 30); **v1.9** extended `fuzz_c_abi` with ops
9 (chain/pair verify) + 10 (record deprotect) over attacker handle / record
bytes (no new target — census stays 30 — op modulus 9 → 11, all seeds
audited). **v1.10** added `fuzz_sm4_xts_sectors` (the multi-sector helper
against a looped single-shot oracle) + `fuzz_sm4_gcm_tag_len_roundtrip`
(truncated-tag round-trip; census 30 → **32**), and upgraded the four DER
parser targets (`fuzz_sig`, `fuzz_spki`, `fuzz_sm2_ciphertext_der`,
`fuzz_sm2_raw_ciphertext`) from no-panic to **byte-idempotence**
(`encode(decode(x)) == x`), which catches a decoder admitting a second
spelling of the same value. The nightly `FUZZ_TARGETS` sweep
list must name every `fuzz/Cargo.toml` `[[bin]]` — a target absent from it
builds in CI but is silently never fuzzed (a drift that existed for
#98/#99's targets and was fixed in #102; the list now carries an explicit
must-match note).

**v1.12** added `fuzz_sm4_ccm_streaming_decrypt` (the buffered CCM decryptor
against `mode_ccm::decrypt(ct‖tag, tag_len)` across arbitrary chunking and
valid-and-invalid tag lengths) and `fuzz_sm4_ccm_streaming_encrypt` (the
length-committed encryptor against `mode_ccm::encrypt` plus round-trip, with
a declared-length mode byte so the over-feed and under-feed arms actually
fire; census 33 → **35**).

**v1.20** added `fuzz_pkcs10_csr` (PKCS#10 SM2 CSR strict-DER and PEM decode,
self-signature verification, accessor exercise, and exact DER/PEM round-trip
preservation over adversarial bytes; seeded with a GmSSL 3.2.0 DER/PEM CSR and
a Rust CSR carrying `extensionRequest` `KeyUsage` + `SubjectAltName`; census
35 → **36**).

**Every target must also have a committed `fuzz/seeds/<target>/` directory,
and CI now preflights this (#117).** libFuzzer treats a *nonexistent* corpus
directory as a fatal error and exits non-zero before executing a single input.
Because the sweep passed the seeds path unconditionally, v1.7's
`fuzz_tlcp_cbc_deprotect` and `fuzz_tlcp_gcm_deprotect` — the only two of 30
targets shipped without seeds — failed instantly every night and were reported
as `CRASH`. The nightly ran red for **44 consecutive nights**, and the real
damage was not the false alarm: **those two targets executed zero inputs the
entire time**, so the Lucky13-hardened `deprotect_cbc` path had no fuzz
coverage at all while appearing present in the 30-target census. The seed
directories now exist, a preflight step fails with an explicit
`config drift, NOT a crash` message naming the offending targets, and both the
sweep and the coverage job pass only directories that exist.

The general lesson is recorded because it will recur in other forms: **the
census proves a target is listed and compiles, not that it ran.** The
per-target coverage report (`fuzz-coverage` artifact) is the independent
check — it showed `coverage-build-failed` for both targets throughout, and
nothing was reading it.

**The "nothing was reading it" half was closed 2026-08-06 (#121 → #141).** The
coverage table is now appended to the run's job summary — readable on the run
page without downloading an artifact — and the coverage job **fails on any
`coverage-build-failed` line**, which is emitted only when a target produced no
coverage data at all (a profdata that merely failed to *render* reports
`profdata OK` instead and cannot trip it). The coverage *percentage* remains
ungated, as designed since v0.20. Had this gate existed, the 44-night gap would
have turned the nightly red on night one for the true reason instead of the
false one.

## Compliance posture

This is a personal open-source project. It is not a certified cryptographic
module and makes no regulatory, procurement, or production-suitability claim.
