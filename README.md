# gm-crypto-rs

English | [中文](README.zh-CN.md)

Pure-Rust SM2 / SM3 / SM4 — the Chinese national cryptographic algorithms —
with constant-time discipline that is **regression-tested for detectable timing
leaks in CI** (`dudect` detects leaks; it does not prove their absence).

[![Crates.io](https://img.shields.io/crates/v/gmcrypto-core.svg)](https://crates.io/crates/gmcrypto-core)
[![Documentation](https://docs.rs/gmcrypto-core/badge.svg)](https://docs.rs/gmcrypto-core)
[![MSRV](https://img.shields.io/badge/MSRV-1.87-blue.svg)](https://github.com/frankxue831/gm-crypto-rs#msrv)
[![License](https://img.shields.io/crates/l/gmcrypto-core.svg)](https://crates.io/crates/gmcrypto-core)

**Documentation:** [API reference (docs.rs)](https://docs.rs/gmcrypto-core) · [User guides](docs/README.md#for-users) · [Changelog](CHANGELOG.md)

**Try it in the browser:** [gm-crypto-web](https://www.frankxue.dev/gm-crypto-web/) runs SM2 / SM3 / SM4 locally through this crate compiled to WASM (unaudited demo; do not use production keys).

For Rust services that must speak GB/T 32918 / 32905 / 32907 and want a
`no_std` core with no C dependency — and for C, C++, Python, Go and Zig
callers through a complete, always-on C ABI. Every secret-touching path is
written against `subtle`'s constant-time primitives and checked by a
`dudect` timing-leak smoke on PRs that touch crypto code (16 of 20 targets
fail the job; not a required status check) plus a nightly 100K-sample run
(see [thresholds below](#how-constant-time-is-checked)).

**CBC provides confidentiality only, not authenticity.** This example demonstrates
the raw primitive. For authenticated encryption, use SM4-GCM / SM4-CCM with
`sm4-aead`. If your protocol requires CBC, use encrypt-then-MAC with a separate
HMAC-SM3 key: authenticate `IV || ciphertext` and verify the tag **before**
decrypting. See the [CBC security guidance](crates/gmcrypto-core/src/sm4/mode_cbc.rs).

```rust
use gmcrypto_core::{sm3, sm4};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let digest = sm3::hash(b"abc");                       // SM3: 32 bytes
    assert_eq!(digest.len(), 32);

    // SM4-CBC with PKCS#7 padding. Key and IV come from a CSPRNG; never reuse an IV.
    let (mut key, mut iv) = ([0u8; 16], [0u8; 16]);
    getrandom::fill(&mut key)?;
    getrandom::fill(&mut iv)?;
    let ct = sm4::mode_cbc::encrypt(&key, &iv, b"hello sm4");
    assert_eq!(sm4::mode_cbc::decrypt(&key, &iv, &ct).as_deref(), Some(&b"hello sm4"[..]));
    Ok(())
}
```

SM2 signing is the first of the [examples further down](#more-examples).

> ⚠️ **Not independently audited.** No third-party / external security audit has
> been performed. Assurance is internal: a multi-model adversarial pre-publish
> re-audit (see [`docs/v1.0-reaudit.md`](docs/v1.0-reaudit.md)), in-CI KAT vectors,
> in-CI gmssl 3.2.0 interop (all 15 tests, run with `sm4-aead,x509`; cross-validated against a pinned from-source
> build of a widely used reference implementation; a required check: a mismatch blocks merging, infrastructure
> failures only skip), an in-CI `dudect`
> timing-leak harness, and a 36-target `cargo-fuzz` suite. This is a solo-maintained, best-effort open-source
> project with no support SLA. Review the code and **use at your own risk.** See
> [`SECURITY.md`](SECURITY.md) for the threat model and disclosure process.

## Installation

```bash
cargo add gmcrypto-core
```

```toml
[dependencies]
gmcrypto-core = "1.21"
getrandom = { version = "0.4", default-features = false, features = ["sys_rng"] }
```

`default = []`. The base build is SM2, SM3, SM4-ECB/CBC/CTR, HMAC-SM3,
PBKDF2-HMAC-SM3, HKDF-SM3 and the DER / PEM / PKCS#8 codecs, with no optional
dependency. Everything else below is behind a feature flag. The crate
deliberately pulls no RNG; SM2 signing and encryption take any
`rand_core::TryCryptoRng`, and `getrandom`'s `SysRng` is the usual choice.

C / C++ / Python / Go / Zig callers want [`gmcrypto-c`](crates/gmcrypto-c/README.md)
instead. `gmcrypto-simd` is an internal backend — do not depend on it directly.

## What's in the box

| | Standard | Feature |
|---|---|---|
| SM2 sign / verify, encrypt / decrypt | GB/T 32918, GM/T 0009-2012 DER (superseded by GM/T 0009-2023; cf. GB/T 35276-2017) | default |
| SM3 hash, HMAC-SM3, PBKDF2-HMAC-SM3, HKDF-SM3 | GB/T 32905, RFC 2104 / 8018 / 5869 | default |
| SM4-ECB / CBC / CTR, single-shot and streaming | GB/T 32907 | default |
| DER / PEM / SPKI / SEC1 / PKCS#8 (incl. PBES2-encrypted) | RFC 5280 / 5915 / 5958 / 7468 | default |
| SM4-GCM / SM4-CCM AEAD, incremental-input GCM, length-committed streaming CCM | RFC 8998 | `sm4-aead` |
| SM4-XTS sector mode (confidentiality only) | GB/T 17964-2021 | `sm4-xts` |
| SM2 key exchange with key confirmation | GB/T 32918.3-2016 | `sm2-key-exchange` |
| X.509-with-SM2 leaf parse + verify, linear chain verify, PKCS#10 SM2 CSR | GM/T 0015-2012 (superseded by GM/T 0015-2023), RFC 2986 | `x509` |
| TLCP key schedule and CBC record protection | GB/T 38636-2020 | `tlcp` |
| TLCP GCM record protection | GB/T 38636-2020 | `tlcp` + `sm4-aead` |
| TLCP `[sign, enc]` certificate-pair verification | GB/T 38636-2020 | `tlcp` + `x509` |
| RustCrypto `digest` / `cipher` / `aead` trait fits | — | `*-traits` |
| Table-less bitsliced SM4 S-box; AVX2 / NEON packed batches; GFNI S-box on supported `x86_64` | — | `sm4-bitsliced[-simd]` |

Three crates, released together at one lockstep version:

| Crate | Role |
|---|---|
| [`gmcrypto-core`](https://crates.io/crates/gmcrypto-core) | The `no_std + alloc` crypto core, `unsafe_code = "forbid"`. The Rust API. |
| [`gmcrypto-c`](https://crates.io/crates/gmcrypto-c) | C ABI, cdylib + staticlib: 158 entry points, committed [`gmcrypto.h`](crates/gmcrypto-c/include/gmcrypto.h) drift-checked in CI. A default build exports the whole surface. |
| [`gmcrypto-simd`](https://crates.io/crates/gmcrypto-simd) | Internal AVX2 / GFNI / NEON / CLMUL / PMULL backend. No stable Rust API. |

## What this crate provides

| | This crate | Where to check |
|---|---|---|
| Timing checks in CI | ✅ `dudect` on 20 secret-dependent operations plus a negative control that must fire; 16 fail the job on PR smoke (10K×3) and nightly (100K×5, with a `0.55` EPYC 9V74 exception for `ct_sm4_cbc_decrypt_fanout`), 4 are PR telemetry / nightly `0.55` sentinels. Runs on PRs touching crypto code and nightly; not a required merge check | [`dudect-pr.yml`](.github/workflows/dudect-pr.yml), [`dudect-main.yml`](.github/workflows/dudect-main.yml), [how it's checked](#how-constant-time-is-checked) |
| Fuzzing in CI | ✅ 36 `cargo-fuzz` targets, nightly | [`fuzz-nightly.yml`](.github/workflows/fuzz-nightly.yml), [`fuzz/fuzz_targets`](fuzz/fuzz_targets) |
| GmSSL 3.2.0 interop | ✅ 15 tests on every CI run (version check, SM2 cross-verify, SM2 + SM4-CBC/CTR/GCM cross-decrypt, HMAC-SM3/PBKDF2 byte-equal, PKCS#10 CSR cross-parse/sign) | [`ci.yml`](.github/workflows/ci.yml) |
| SM4 S-box | ✅ no secret-indexed table lookups by default (256-entry scan, slower; bitsliced / SIMD optional) | [`sm4/cipher.rs`](crates/gmcrypto-core/src/sm4/cipher.rs) |
| C ABI | ✅ 158 entry points | [`gmcrypto-c`](crates/gmcrypto-c) |
| `no_std` | ✅ `no_std` + `alloc`; wasm32 builds in CI | [`ci.yml`](.github/workflows/ci.yml) |
| **External security audit** | **none** | [`SECURITY.md`](SECURITY.md) |
| **Production track record** | **thin: first published 2026, one maintainer** | [`CHANGELOG.md`](CHANGELOG.md) |

If you need a long production track record, RustCrypto's `sm2` / `sm3` /
`sm4` and `libsm` are more mature and far more widely used, and a better fit.

## How "constant-time" is checked

The check is an **in-CI regression harness**, not just design intent. On pull
requests touching allowlisted crypto, harness, or workflow paths
([`dudect-pr.yml`](.github/workflows/dudect-pr.yml), 10K samples × 3 runs;
honors `[skip ci]`) and every night
([`dudect-main.yml`](.github/workflows/dudect-main.yml), 100K samples × 5 runs;
daily cron and manual dispatch), a
[`dudect-bencher`](https://docs.rs/dudect-bencher/) harness times each
secret-touching operation under two input classes and checks the per-target
multi-run median `|tau|` statistic. Neither workflow is a GitHub required
status check on `main`. A deliberately leaky `negative_control` must fire on
every run (`min |tau| > 1.0`), proving the harness can still see a leak.

| Target | Secret it splits on | PR smoke (10K×3) | Nightly (100K×5) |
|---|---|---|---|
| `ct_sign` | private key `d` only (fresh random nonce `k` per sample) | `≤ 0.20` | `≤ 0.20` |
| `ct_sign_k_class` | nonce `k` magnitude (both retry nonces class-tied), fixed `d` — the leak `ct_sign` cannot see | telemetry | sentinel `≤ 0.55` |
| `ct_mul_g`, `ct_mul_var` | scalar | `≤ 0.20` | `≤ 0.20` |
| `ct_sm2_decrypt` | recipient `d_B` | `≤ 0.20` | `≤ 0.20` |
| `ct_sm2_key_exchange` (`sm2-key-exchange`) | initiator's static `d_A` | `≤ 0.20` | `≤ 0.20` |
| `ct_sm4_key_schedule`, `ct_sm4_encrypt_block`, `ct_sm4_ctr_encrypt` | master key | `≤ 0.20` | `≤ 0.20` |
| `ct_sm4_encrypt_block_bitsliced_simd` (`sm4-bitsliced-simd`) | master key, single-block SIMD path | `≤ 0.20` | `≤ 0.20` |
| `ct_sm4_cbc_decrypt_fanout` (`sm4-bitsliced-simd`) | master key, batched CBC decrypt fanout | `≤ 0.20`† | `≤ 0.20`† |
| `ct_sm4_gcm_decrypt`, `ct_sm4_gcm_decrypt_buffered`, `ct_sm4_ccm_decrypt` (`sm4-aead`) | master key, valid `(ct, tag)` for both classes | `≤ 0.20` | `≤ 0.20` |
| `ct_sm4_xts_decrypt` (`sm4-xts`) | master key, over a ciphertext-stealing tail | `≤ 0.20` | `≤ 0.20` |
| `ct_tlcp_cbc_deprotect` (`tlcp`) | recovered-fragment length, fixed key — the Lucky13 residual | `≤ 0.20` | `≤ 0.20` |
| `ct_hmac_sm3` | key | telemetry | sentinel `≤ 0.55` |
| `ct_pkcs8_decrypt` | password bytes, both blobs valid | `≤ 0.20` | `≤ 0.20` |
| `ct_fn_invert`, `ct_fp_invert` | field element, direct inversion diagnostics | telemetry | sentinel `≤ 0.55` |
| `negative_control` | deliberately leaky | must fire, `min > 1.0` | must fire, `min > 1.0` |

† `ct_sm4_cbc_decrypt_fanout` raises its threshold to `|tau| <= 0.55` on
**AMD EPYC 9V74** runners only in both PR smoke and nightly runs (no-change
medians reached `0.2904` on that SKU); every other CPU, including unknown
SKUs, keeps `0.20`.

Sixteen of the twenty `ct_*` targets fail the CI job when their multi-run
median `|tau|` exceeds `0.20` (`0.55` on AMD EPYC 9V74 for
`ct_sm4_cbc_decrypt_fanout`) in both PR smoke and nightly runs. The other four
(`ct_sign_k_class`, `ct_hmac_sm3`, `ct_fn_invert`, `ct_fp_invert`) are
**telemetry-only (non-blocking) on PR smoke** and fail **nightly** runs only
above the `0.55` gross-regression sentinel: their two-input class split reads
as runner-image noise above `0.20` on some hosted `ubuntu-24.04` CPUs. The
harness reports detection events — **it does not prove constant-time.** A low
`|tau|` means no leak was detected with the budget given, not that none exists.
The full discipline, the hosted-runner noise history, and every demotion with
its data are in [`SECURITY.md`](SECURITY.md) and
[`docs/v0.5-dudect-recalibration.md`](docs/v0.5-dudect-recalibration.md).

Beyond timing: KAT vectors in CI, 36 `cargo-fuzz` targets run nightly, and an
interop suite against a pinned from-source [GmSSL](https://github.com/guanzhi/GmSSL)
3.2.0 — a widely used reference implementation — covering SM2 signatures
(cross-verify), SM2 and SM4-CBC/CTR/GCM ciphertexts (cross-decrypt),
HMAC-SM3 / PBKDF2 (byte-equal), and PKCS#10 SM2 CSRs (bidirectional
`reqgen`/`reqparse`/`reqsign`); CCM, XTS, key exchange, X.509 chain, and TLCP
are not part of the GmSSL interop suite.

## What this isn't

- The TLCP toolkit provides a key schedule and CBC records with `tlcp`.
  Add `sm4-aead` for GCM records and `x509` for certificate-pair verification.
  The caller handles the handshake, record framing, sessions and transport I/O.
- Not SM9, ZUC, or post-quantum.
- Not an HSM / SDF / SKF integration, and not a certified cryptographic module.
- Not constant-time on CPUs with data-dependent multiply latencies (some older
  x86, some embedded).
- `verify_chain` / `verify_pair` make **structural** trust decisions only. A
  `true` means the chain links to an anchor you supplied — never "this is the
  peer I dialed". Binding an identity to an endpoint is the caller's, permanently.

## More examples

**SM2 sign / verify** with the default signer ID:

```rust
use gmcrypto_core::sm2::{DEFAULT_SIGNER_ID, Sm2PrivateKey, sign_with_id, verify_with_id};
use gmcrypto_core::sm3;
use getrandom::SysRng; // any `rand_core::TryCryptoRng`; this crate ships no RNG

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let digest = sm3::hash(b"hello");                     // SM3: 32 bytes
    assert_eq!(digest.len(), 32);

    // New SM2 key: 32 random bytes, retried in the ~2^-32 case they fall
    // outside [1, n-2]. (Or load one: `pkcs8`, `sec1`, `pem` modules.)
    let key = loop {
        let mut secret_32 = [0u8; 32];
        getrandom::fill(&mut secret_32)?;
        if let Some(key) = Sm2PrivateKey::from_bytes_be(&secret_32).into_option() {
            break key;
        }
    };
    let sig = sign_with_id(&key, DEFAULT_SIGNER_ID, b"hello", &mut SysRng)?;
    assert!(verify_with_id(&key.public_key(), DEFAULT_SIGNER_ID, b"hello", &sig));
    Ok(())
}
```

**SM2 key exchange** (`sm2-key-exchange`) — authenticated two-party agreement
with mandatory key confirmation. Each step consumes the state machine, so an
ephemeral cannot be reused and neither side sees the key before the peer's
confirmation tag verifies:

```rust
// Cargo.toml: gmcrypto-core with features = ["sm2-key-exchange"]
use gmcrypto_core::sm2::Sm2PrivateKey;
use gmcrypto_core::sm2::key_exchange::{Sm2KxInitiator, Sm2KxResponder};
use getrandom::SysRng;

fn random_key() -> Result<Sm2PrivateKey, Box<dyn std::error::Error>> {
    loop {
        let mut secret_32 = [0u8; 32];
        getrandom::fill(&mut secret_32)?;
        if let Some(key) = Sm2PrivateKey::from_bytes_be(&secret_32).into_option() {
            return Ok(key);
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut rng = SysRng;
    // Long-term keys; in practice each side knows only its own private key
    // and the peer's public key.
    let (key_a, key_b) = (random_key()?, random_key()?);
    let (pub_a, pub_b) = (key_a.public_key(), key_b.public_key());

    let init = Sm2KxInitiator::new(&key_a, &pub_b, b"A-id", b"B-id", 32)?;
    let (r_a, init_waiting) = init.produce_ephemeral(&mut rng)?;      // R_A -> B

    let resp = Sm2KxResponder::new(&key_b, &pub_a, b"A-id", b"B-id", 32)?;
    let (r_b, s_b, resp_waiting) = resp.respond(&r_a, &mut rng)?;      // (R_B, S_B) -> A

    let (k_a, s_a) = init_waiting.confirm(&r_b, &s_b)?;               // verifies S_B; S_A -> B
    let k_b = resp_waiting.finish(&s_a)?;                             // verifies S_A
    assert_eq!(k_a.as_bytes(), k_b.as_bytes());
    Ok(())
}
```

**X.509-with-SM2** (`x509`) — parse a DER v3 leaf and verify its SM2-with-SM3
signature against an issuer key. `true` means exactly "this issuer key signed
these wire `tbsCertificate` bytes"; no clock, no extension interpretation, no
revocation:

```rust
// Cargo.toml: gmcrypto-core with features = ["x509"]
use gmcrypto_core::x509::Certificate;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Replace these two paths with your own leaf and issuer certificates
    // (DER). The paths shown are this repo's test fixtures, so the example
    // only runs as-is from crates/gmcrypto-core, where it is a doctest.
    let leaf_der = std::fs::read("tests/data/x509_leaf.der")?;
    let issuer_der = std::fs::read("tests/data/x509_ca.der")?;

    let issuer = Certificate::from_der(&issuer_der).ok_or("not a GM/T 0015 cert")?;
    let issuer_public_key = issuer.subject_public_key();

    let cert = Certificate::from_der(&leaf_der).ok_or("not a GM/T 0015 cert")?;
    assert!(cert.verify_signature(&issuer_public_key));
    let _validity = (cert.not_before(), cert.not_after());  // exposed, never compared
    Ok(())
}
```

The same surfaces are reachable from C through `gmcrypto-c`; eleven shipped
[examples](crates/gmcrypto-c/examples/) — SM2 signing, streaming GCM,
single-shot and length-committed streaming CCM, XTS sectors, key exchange,
X.509, PKCS#10 CSRs, a TLCP handshake and pair verification — are syntax-checked in CI against
the committed header (`cc -std=c11 -Wall -Wextra -Werror -fsyntax-only`). CI does
not link or run them; the
[link recipe](crates/gmcrypto-c/README.md#linking-against-c) builds and runs one.

## MSRV

The Minimum Supported Rust Version is **Rust 1.87** (edition 2024), checked in
CI on native and `wasm32-unknown-unknown`. Raising the MSRV is treated as a
minor release, never a patch. (The optional GFNI SM4 S-box path in
`gmcrypto-simd` activates automatically on `rustc >= 1.89`.)

## SemVer

- **1.x is stable.** Every release since 1.0.0 has been additive;
  `cargo-semver-checks` gates breaking changes in CI. The only migration ever
  required was [0.16 → 1.0](docs/guides/migrating-0.16-to-1.0.md).
- **Covered:** the public Rust API of `gmcrypto-core` (snapshotted in
  [`docs/api-baseline/`](docs/api-baseline/), drift-checked in CI) and the
  `gmcrypto-c` C ABI (the committed header, drift-checked in CI).
- **Not covered:** anything `#[doc(hidden)]` — the low-level curve and point
  arithmetic, the raw DER reader / writer, the in-crate traits — and the whole
  of `gmcrypto-simd`. These exist for in-repo dev crates and may change in any
  release.
- **Wire output is byte-identical to 0.16.0:** SM2 signatures and ciphertexts,
  every SM4 mode.
- **Features are additive**, `default = []`, all eleven opt-in.
- **No `crypto-bigint` type in the always-on API.** Byte-adjacent types take
  and return `[u8; 32]`. The one exception is the opt-in `crypto-bigint-scalar`
  feature's `Sm2PrivateKey::from_scalar(U256)`, and enabling it opts you into
  that crate's major-version contract.
- **Failures are opaque by design.** `verify_with_id` returns `bool`; every
  other fallible operation returns one `Error::Failed` or `None`, never a
  reason. PRs that distinguish failure modes are rejected — see
  [`SECURITY.md`](SECURITY.md).

Release notes: [`CHANGELOG.md`](CHANGELOG.md), every published version. User
guides and per-cycle design records live under [`docs/`](docs/); the
verification-first method behind them — pre-registered scope, adversarial
review, executable evidence gates, failures kept as receipts — is in
[`CASE-STUDY.md`](CASE-STUDY.md). The TLCP toolkit is complete as a toolkit; a
sans-I/O protocol engine would be a separate crate and has not been committed
to.

## Threat model

See [`SECURITY.md`](SECURITY.md). Briefly: server-side use, dedicated host,
operator-trusted, network MITM in scope; side-channel attacks beyond what the
dudect harness covers are not.

## Build & test

```bash
cargo test --workspace                                                          # unit + integration
cargo bench --bench timing_leaks --features crypto-bigint-scalar                # local timing harness (~75s)
DUDECT_SAMPLES=10000 cargo bench --bench timing_leaks --features crypto-bigint-scalar  # match CI smoke budget
```

`gmssl` interop test (gated; install [`gmssl`](https://github.com/guanzhi/GmSSL)
**v3.2.0** to enable — this is what Homebrew currently ships):

```bash
GMCRYPTO_GMSSL=1 cargo test --test interop_gmssl                         # 11 tests (no SM4-GCM or CSR)
GMCRYPTO_GMSSL=1 cargo test --test interop_gmssl --features sm4-aead,x509  # all 15 tests, as CI runs it
```

The suite **pins its oracle version** and fails with an `ORACLE DRIFT` message
on any other build. GmSSL renames subcommands and narrows accepted input
ranges between releases, so an unpinned oracle quietly changes what "interop
passes" means. To cross-validate against a different release deliberately,
set `GMCRYPTO_GMSSL_VERSION` (e.g. `"GmSSL 3.1.1"`).

## wasm32 support

`gmcrypto-core` builds on `wasm32-unknown-unknown`; CI gates both stable and
MSRV builds on the target.

```bash
rustup target add wasm32-unknown-unknown
cargo build -p gmcrypto-core --target wasm32-unknown-unknown --no-default-features
```

The crate does not pull `getrandom`'s `wasm_js` backend or `wasm-bindgen` into
its default graph. To use `getrandom::SysRng` in a JavaScript host, enable
`sys_rng` for the RNG type and `wasm_js` for the backend in your application.

```toml
[dependencies]
gmcrypto-core = "1.21"
getrandom = { version = "0.4", default-features = false, features = ["sys_rng", "wasm_js"] }
```

There is no `wasm-bindgen-test` runner executing KAT vectors under Node or a
headless browser; adding one has not been committed to.

## License

Dual-licensed under either of

- Apache License, Version 2.0 ([`LICENSE-APACHE`](LICENSE-APACHE) or
  <https://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([`LICENSE-MIT`](LICENSE-MIT) or
  <https://opensource.org/licenses/MIT>)

at your option. Both texts ship inside every published crate from 1.11.0;
archives up to 1.9.0 on crates.io do not contain them — the licence that
governs those releases is unchanged, only the packaging was wrong.

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in this project by you, as defined in the Apache-2.0
license, shall be dual-licensed as above, without any additional terms or
conditions.

**Personal project notice:** not affiliated with, endorsed by, sponsored by, or
certified by any upstream cryptography project, payment gateway, standards body,
or vendor. Some reference outputs use the upstream
[`gmssl`](https://github.com/guanzhi/GmSSL) tool; this project is independent of
it. Official ecosystem membership, layering, versioning and compatibility gates
are defined in the [gmcrypto Rust ecosystem charter](docs/ECOSYSTEM.md).
