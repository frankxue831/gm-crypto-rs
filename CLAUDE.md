# CLAUDE.md

Pure-Rust SM2/SM3/SM4 SDK. Three-crate workspace, lockstep version, path-deps
pinned **exactly** (`=X.Y.Z`); publish order **simd → core → c**:

- `crates/gmcrypto-core/` — `no_std` crypto core (default-member)
- `crates/gmcrypto-c/` — FFI shim (cdylib + staticlib + cbindgen header)
- `crates/gmcrypto-simd/` — SIMD backend (rlib-only; opt-in via core's
  `sm4-bitsliced-simd` or `sm4-aead`)

Read `README.md`, `SECURITY.md`, `CONTRIBUTING.md` for the user-facing posture.
This file holds only what **every** session needs. Area-specific constraints
are path-scoped in `.claude/rules/` and load when you read matching files:
`dudect`, `ffi`, `simd`, `sm4`, `sm2-sm3`, `protocols`, `fuzz`,
`features-and-ci`, `docs-and-release`. Cycle history: `docs/version-history.md`.

Test for new prose here: *would an agent that never read it break something,
in any area?* If it bites in one area, it goes in that rule; if it is
history, file it.

## Owner leave-and-return (local)

If `STATUS.local.md` exists at the repo root, read it first when returning to
this project. It is the short Owner-facing sheet: now / next / pending Owner /
unknown. Update it after bounded work; do not commit it (gitignored). Copy from
`STATUS.local.md.example` when missing. Public release truth stays in the
Release state table below and in `docs/`.

## Release state

| | |
|---|---|
| Live on crates.io | **`1.21.0`** — all three crates, published 2026-11-30 from `83e56dde7557448857acab312b93f223f7cf48cf`. Tag [`v1.21.0`](https://github.com/frankxue831/gm-crypto-rs/tree/v1.21.0) on `origin` has a verified ED25519 signature. Registry links and publication times: [version history](docs/version-history.md#cycles). The previous release was `1.20.0` on 2026-11-29 from `c5c5655d`. |
| Workspace version | `1.21.1` release candidate. Bump all three crates and their exact sibling pins together for a publishing cycle. Assurance-only cycles keep the workspace version. |
| Gate #1 | 1.21.1 passed on 2026-12-29 at `6220188` against downstream `ca847e6`. See [the gate evidence](docs/v1.21.1-gate1-evidence.md). `docs/ECOSYSTEM.md` §8 requires a PASS before each publish. The evidence attaches to any tip where `git diff <gated-sha> <tip> --stat -- crates/ Cargo.toml` is empty. Rerun the gate if that diff shows changes. Running the gate script is ordinary agent work. |

The maintainer controls `cargo publish` and SSH tag signing. Agents need
**explicit delegation for each release and action**. The usual agent path
is branch + PR. The maintainer
delegated publication for 1.11.0, 1.12.0 and 1.13.0, and both publication
and tag signing for 1.18.0, 1.20.0 and 1.21.0.

### v1.21.1 — hardening, standards conformance, and C ABI / SIMD soundness patch

The 1.21.1 release candidate consolidates post-1.21.0 hardening across all
three crates (`#310`–`#319` plus C GCM update pre-flight buffer checks) with
zero public Rust API diff (`docs/api-baseline/gmcrypto-core.txt` unchanged),
unchanged `158`-symbol C ABI (`c_smoke` `147 → 153` tests), and MSRV 1.87:
empty SM4-GCM nonce rejection and C GCM encryptor overflow poisoning /
retryable short-buffer pre-checks, TLCP CBC multi-block padding ceiling and
constant-time length check, streaming SM4-CCM CBC-MAC, broad secret
zeroization, PKCS#8 v2 `[1]` publicKey constant-time check and `pbkdf2_iters`
bounds, SM2 DER / C raw ciphertext bounds and heap-direct comb-table init,
strict X.509 / CSR / DER / PEM / TLCP pair validation, `gmcrypto-simd`
`cpufeatures 0.3.2` + `neon` / little-endian cfg gates, and `extern "C"` C++
guards in `include/gmcrypto.h`. Nightly `dudect-main.yml` passed on `c3066d1`
(run `52454157071`, 2026-12-29) and Gate #1 passed at `6220188` against
downstream `ca847e6`.

### v1.15 — noise-twin calibration (assurance cycle; closed 2026-11-29 as `insufficient evidence`)

No crate change, no version bump, no publish, no gate change. Spec
`docs/v1.15-scope.md`; protocol `docs/v1.15-protocol.md`; final outcome
`docs/v1.15-calibration-outcome.md`.

- **Historical finding (252 jobs, 2026-08-11 to 09-27):** `noise_twin_class_split`
  does not track demoted-target spikes (median `≤ 0.0198` across 161 episodes
  `> 0.20`); relative-gate proposal retired, twin retained as non-blocking
  telemetry.
- **Frozen calibration replay (42 days, 2026-09-29 to 11-09 UTC, Rust 1.95.0,
  `dudect-nightly.yml`):** all `168/168` scheduled slots captured (`117`
  eligible, `51` ineligible: `44` pre-isolation freeze refusals, `6` pass-5
  budget stops, `1` non-finite pass). Hosted `ubuntu-24.04` fleet rotation
  across 7 CPU models kept every `(target, feature_leg, cpu)` cell below the
  20-date minimum (`0/100` qualified, max `15` dates; `proposed: 0`,
  `activation_authorized: false`).
- **Disposition:** study closed under `insufficient evidence` — no prospective
  confirmation window (`T0` unset), no control dispatches, existing gates in
  `dudect-main.yml` and `dudect-pr.yml` remain authoritative. Zero `> 0.55`
  breaches occurred on the four demoted targets; four `ct_pkcs8_decrypt > 0.20`
  breaches on `EPYC 9V74` + `sm4-bitsliced-simd` (alongside the earlier
  2026-09-17 `ct_fp_invert` sentinel breach) remain `cause unresolved`. The
  v1.14 F21 result stands (`docs/f21-finalize-result.md`).

## Open backlog

- **F21** `ct_sm4_cbc_unpad` — composite window blind
  (`docs/v1.10-scope.md` Q10.9); narrow `finalize()` window distinguishable on
  the pinned local host only (`docs/f21-finalize-result.md`, v1.14): a
  research instrument, not a gate; any telemetry target waits for the
  runner-calibration conditions in `.claude/rules/dudect.md`.
- The current `noise_twin_class_split` relative-gate proposal is retired;
  the twin stays required non-blocking telemetry. Reopening requires a
  materially different reference, fresh calibration and injected-leak
  controls (`docs/v1.15-scope.md` Q15.2).

## Hard constraints (non-negotiable)

- `unsafe_code = "forbid"` on `gmcrypto-core`. Don't add `unsafe`.
  Exceptions (`unsafe_code = "warn"`, `// SAFETY:` on every block):
  `gmcrypto-c` (raw-pointer FFI) and `gmcrypto-simd` (`core::arch` +
  `#[target_feature]` on MSRV 1.87).
- `#![no_std]` + `alloc` only in `crates/gmcrypto-core/src/`. No `std::` paths.
  No generic `std` feature. A future file helper would be named like
  `std-file-io`. `gmcrypto-c` is `std`-OK.
- **Constant-time on secrets.** Never `==` / `if` / Rust `bool` on a
  secret-derived value. Use `subtle::{Choice, ConditionallySelectable,
  ConstantTimeEq, ConstantTimeLess, CtOption}`. SM2 sign retry is fixed `K=2`.
- **Failure-mode invariant.** `verify_with_id` returns `bool`. Every fallible
  `Result` uses `gmcrypto_core::Error` with a single `Failed` variant (module
  aliases point at the same type). DER decode returns `Option`. C ABI returns
  `GMCRYPTO_ERR` only. PRs that distinguish failure modes are rejected —
  see `SECURITY.md`.
- **No logging.** No `log`/`tracing`/`defmt` or any diagnostic output in the
  shipped crates (SECURITY.md "Logging & observability"); dev observability
  lives in tests/benches/workflows only.
- `Cargo.lock` is gitignored (lib-crate). Don't `git add` it. Anchor is
  `/Cargo.lock` (root only) so `fuzz/Cargo.lock` stays committed.
- MSRV **1.87**, edition **2024** (raised from 1.85 for the
  RUSTSEC-2026-0387 `crypto-bigint` 0.7.6 floor). Don't use post-1.87 APIs.
  The one exception is `gmcrypto-simd`'s GFNI path, compiled only on rustc
  >= 1.89 via its `build.rs` cfg (`.claude/rules/simd.md`).
- `sign_raw_with_id` is `#[doc(hidden)] pub` for dudect only — **not SemVer**.

## Commands

Not `cargo test --all-targets` (runs benches; CI 15-min timeout). `cargo build
--all-targets` is fine. `rustcrypto_aead_traits` is `required-features`-gated —
`cargo test --workspace` never builds it.

```bash
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p gmcrypto-core --features digest-traits,cipher-traits --all-targets -- -D warnings
cargo clippy -p gmcrypto-core --features sm4-bitsliced --all-targets -- -D warnings
cargo clippy -p gmcrypto-core --features sm4-aead --all-targets -- -D warnings
cargo clippy -p gmcrypto-core --features sm4-xts --all-targets -- -D warnings
cargo clippy -p gmcrypto-core --features sm2-key-exchange,crypto-bigint-scalar --all-targets -- -D warnings
cargo clippy -p gmcrypto-core --features x509 --all-targets -- -D warnings
cargo clippy -p gmcrypto-core --features tlcp --all-targets -- -D warnings
cargo clippy -p gmcrypto-core --features tlcp,x509 --all-targets -- -D warnings
cargo clippy -p gmcrypto-core --features aead-traits --all-targets -- -D warnings
cargo test -p gmcrypto-core --features aead-traits

cargo deny --exclude-dev check   # cargo generate-lockfile first
cargo deny --features gmcrypto-core/digest-traits,gmcrypto-core/cipher-traits,gmcrypto-core/sm4-bitsliced,gmcrypto-core/sm4-bitsliced-simd,gmcrypto-core/sm4-aead,gmcrypto-core/sm4-xts,gmcrypto-core/crypto-bigint-scalar,gmcrypto-core/sm2-key-exchange,gmcrypto-core/x509,gmcrypto-core/tlcp,gmcrypto-core/aead-traits --exclude-dev check

cargo +1.87 build -p gmcrypto-core
cargo +1.87 build -p gmcrypto-core --features digest-traits,cipher-traits,sm4-bitsliced,sm4-bitsliced-simd,sm4-aead,sm4-xts,crypto-bigint-scalar,sm2-key-exchange,x509,tlcp,aead-traits
cargo build -p gmcrypto-core --no-default-features

# wasm32: caller-supplied RNG; these features are pure-core/no_std.
cargo build -p gmcrypto-core --target wasm32-unknown-unknown --no-default-features
cargo build -p gmcrypto-core --target wasm32-unknown-unknown --no-default-features --features sm4-xts,sm2-key-exchange,x509,tlcp,aead-traits
cargo build -p gmcrypto-core --target wasm32-unknown-unknown --no-default-features --features sm4-bitsliced-simd
cargo build -p gmcrypto-core --target wasm32-unknown-unknown --no-default-features --features sm4-aead,sm4-bitsliced-simd

# C ABI: AEAD/XTS FFI is always-on. regen-header must not drift.
cargo build -p gmcrypto-c --release
cargo build -p gmcrypto-c --features regen-header
git diff --exit-code crates/gmcrypto-c/include/gmcrypto.h
cargo test -p gmcrypto-c
cargo clippy -p gmcrypto-c --all-targets -- -D warnings

# Dudect (gate |tau|; rules in .claude/rules/dudect.md)
DUDECT_SAMPLES=10000 cargo bench --bench timing_leaks --features crypto-bigint-scalar
DUDECT_SAMPLES=10000 cargo bench --bench timing_leaks --features sm2-key-exchange,sm4-xts,sm4-aead,sm4-bitsliced-simd,crypto-bigint-scalar

# gmssl interop
GMCRYPTO_GMSSL=1 cargo test --test interop_gmssl
GMCRYPTO_GMSSL=1 cargo test --test interop_gmssl --features sm4-aead,x509

# Fuzz (own workspace, nightly; see .claude/rules/fuzz.md for run syntax)
cargo +nightly fuzz build
cargo +nightly fuzz build --features simd

# Disclosure boundary (P1 blocks; P2 advisory)
python3 .github/scripts/check_disclosure_boundary.py --worktree
```

## Architecture

```
crates/gmcrypto-core/   no_std primitives (sm2/sm3/sm4, asn1, pkcs8, opt-in
                        x509/tlcp/aead-traits). benches/timing_leaks.rs = dudect
crates/gmcrypto-c/      C ABI; committed include/gmcrypto.h; tests/c_smoke.rs
crates/gmcrypto-simd/   AVX2/NEON + GHASH; unsafe quarantined here
fuzz/                   own workspace; seeds committed, corpus not
.github/workflows/      ci / dudect-pr / dudect-nightly / fuzz-* / api-stability
                        / gitleaks / disclosure-boundary
docs/                   scope + version-history + api-baseline; not session scratch
.claude/rules/          path-scoped agent constraints (committed)
```

`getrandom` is a direct workspace dep (`sys_rng`). `spin` (`once`) is the
no_std comb-table lazy init.

## Workflow

- Agent path: **branch + PR**, squash-merge, stage explicit paths (never
  `git add -A`). Direct `main` only for trivial time-sensitive fixes. WIP skip:
  `[skip ci]` in the **PR title**.
- Never merge with an unexplained red check. For dudect, read the
  `RUNNER-CPU:` line first (`.claude/rules/dudect.md`).
- Stacked PRs: merge parents **without** `--delete-branch` or GitHub closes
  the child and refuses reopen/retarget. After squash, rebase the child
  `--onto main`. CI on non-`main` bases: `gh workflow run ci.yml --ref <branch>`.
- Publish (maintainer, or explicit per-release delegation): simd → core → c
  from the tip the gate attaches to; `cd` inside the command; tag a named SHA
  (`.claude/rules/docs-and-release.md`).
- Worktree sessions: the guard refuses compound `git` commands and `cd` into
  the shared checkout — split into plain single commands. Share the warm
  cache with `CARGO_TARGET_DIR=<repo>/target`.

## Don't (every session)

- Don't add a `Cargo.toml` `authors` field.
- Don't reference any external "Java prototype" / `gm-crypto-lite-java` repo.
- Don't cite an absolute local path as KAT/evidence provenance, and don't
  commit session working documents into `docs/` (`docs/disclosure-boundary.md`).

## Gotchas (every session)

- Fuzz crate is a **separate workspace**: `cargo fmt --all` / `clippy
  --workspace` / `test --workspace` do **not** touch it.
- `cargo fmt` and `cargo fuzz build` may dirty `fuzz/Cargo.lock` or reformat
  an untouched fuzz target — restore with `git checkout --`, never stage it
  from a feature task.
- `pub(crate) const` inside `pub(crate) mod` trips clippy::pub-in-priv — use
  `pub` on inner items.
- Integration-test scratch: `env!("CARGO_TARGET_TMPDIR")` (no `tempfile` dep).
