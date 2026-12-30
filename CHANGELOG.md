# Changelog

This file follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
the project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.21.1] - 2026-12-29

Hardening, standards-conformance, and platform-soundness patch across all three
crates. Public Rust APIs (`gmcrypto-core` / `gmcrypto-simd` baselines), the
`158`-symbol `gmcrypto-c` C ABI, `unsafe_code = "forbid"` in `gmcrypto-core`,
and the Rust 1.87 minimum stay unchanged. Callers passing previously accepted
malformed inputs (empty SM4-GCM nonces, out-of-range PKCS#8 `pbkdf2_iters`,
non-canonical DER booleans/OIDs, duplicate X.509 extension OIDs, or identical
TLCP sign/enc leaf keys) now receive the standard opaque rejection.

### Fixed

- **SM4-GCM empty-nonce rejection and C streaming fail-closed / retryable
  handling** (#317, release prep):
  - Reject empty SM4-GCM nonces per NIST SP 800-38D §5.2.1.1 in single-shot
    `mode_gcm::{encrypt,decrypt,encrypt_with_tag_len,decrypt_with_tag_len}`
    (`None`), `Sm4GcmEncryptor::new` (`assert!`), `Sm4GcmDecryptor::new`
    (latched reject), and all six C ABI GCM entry points (`GMCRYPTO_ERR` /
    `NULL`).
  - Poison `gmcrypto_sm4_gcm_encryptor_t` on cumulative length-ceiling overflow
    so subsequent `_update` and `_finalize*` calls fail closed (`GMCRYPTO_ERR`)
    instead of authenticating a truncated prefix.
  - Pre-validate `out_actual_len`, `pt`, `out_capacity`, and `out` in
    `gmcrypto_sm4_gcm_encryptor_update` before advancing the stream, reporting
    required length on short buffers without losing ciphertext (matching
    `gmcrypto_sm4_ctr_cipher_update`).
- **TLCP CBC padding bounds, SM4-CCM streaming CBC-MAC, and secret
  zeroization** (#317):
  - Raised TLCP `deprotect_cbc` body ceiling to `MAX_PLAINTEXT + MAC_LEN + 256`
    for legal multi-block TLS 1.1/TLCP padding (`1..=256` bytes) with `u64`
    padding-region bounds and constant-time `eff_len <= MAX_PLAINTEXT` folded
    into the single validity mask.
  - Replaced `mode_ccm`'s heap plaintext authentication copy (`auth: Vec<u8>`)
    with streaming block-wise CBC-MAC and delegated
    `Sm4Ccm::decrypt_inout_detached` directly to `decrypt_with_cipher`.
  - Zeroized remaining secret-derived intermediates across SM2
    (`sign`, `scalar_mul`, `encrypt`, `decrypt`, `key_exchange`), SM4
    (`mode_gcm`, `mode_ccm`, `cbc_streaming`, `mode_xts`), HMAC-SM3, TLCP
    (`key_schedule`, `record`), and `gmcrypto-c` decrypt / TLCP key-schedule
    FFI paths.
- **PKCS#8 v1/v2 validation, SM2 ciphertext bounds, and comb-table allocation**
  (#316):
  - Validated RFC 5958 v2 implicit `[1] BIT STRING publicKey` against `d·G` in
    constant time, enforced v1/v2 trailing structure and attribute checks before
    scalar decode, bounded `pkcs8::encrypt` `pbkdf2_iters` (`1..=10_000_000`)
    and salt length, and wiped intermediate buffers on error.
  - Bounded SM2 DER ciphertext plaintext length (`MAX_DER_PLAINTEXT`) and raw
    `C1||C3||C2` / `C1||C2||C3` C ABI decrypt inputs so oversized untrusted
    inputs return `None` / `GMCRYPTO_ERR` instead of panicking during DER
    encoding while preserving valid legacy raw reads.
  - Built the SM2 fixed-base comb table directly on the heap instead of through
    a 96 KiB stack array.
- **X.509, PKCS#10 CSR, ASN.1/DER, PEM, and TLCP pair strictness**
  (#311, #312, #318):
  - Enforced canonical DER OID encoding/validation and accepted RFC 7468 PEM
    vertical-tab whitespace (#311).
  - Enforced canonical DER `BOOLEAN` defaults, PKCS#10 attribute `SET OF` DER
    ordering, and non-CA decoding of present TLCP leaf `BasicConstraints`
    (#312, #318).
  - Rejected duplicate extension OIDs in certificates and CSR
    `extensionRequest` (RFC 5280 §4.2), empty/all-zero or `> 9`-bit `KeyUsage`,
    `pathLenConstraint` when `cA=FALSE`, empty issuer DNs in `verify_chain`,
    malformed critical extensions (fail-closed `has_unknown_critical`),
    identical TLCP sign/enc leaf public keys, `keyCertSign` on TLCP leaves, and
    mixed same-DN anchors on length-1 TLCP pairs; validated `issuerUniqueID` /
    `subjectUniqueID` bit strings and marked `subjectAltName` critical on
    empty-Subject CSRs (#318).
- **`gmcrypto-simd` `aarch64` feature/endianness soundness and `cpufeatures`
  floor** (#316):
  - Raised `cpufeatures` minimum from `0.3.1` to `0.3.2` (requiring both
    `HWCAP_AES` and `HWCAP_PMULL` on Linux/Android `aarch64`), gated NEON SM4
    on `target_feature = "neon"`, and gated PMULL GHASH on
    `target_endian = "little"`.
- **C++ header compatibility, C examples, fuzzing, and CI/doc hygiene**
  (#310, #313, #314, #319):
  - Enabled `cpp_compat` (`extern "C"` guards) and `no_includes` in
    `crates/gmcrypto-c/cbindgen.toml`, regenerated `include/gmcrypto.h`,
    hardened C example cleanup and stack zeroization (`GMCRYPTO_ZEROIZE`),
    clarified SM3/GCM handle ownership docs, expanded `c_smoke` (`147 → 153`
    tests) and `fuzz_c_abi` (v1.21 compressed SEC1 & CSR coverage), and updated
    yanked `spin 0.10.0 → 0.10.1` in `fuzz/Cargo.lock`.
  - Enforced Rust 1.87 on both MSRV CI builds (#313), added standalone `tlcp`
    and `sm4-xts` doc/test/clippy CI legs (#314, #319), documented wasm32 RNG
    and TLCP feature requirements (#314), and removed the unused `crypto-bigint`
    dev-dependency from `gmcrypto-c` (#314) and unused `cbindgen` entry from
    `deny.toml` (#319).

## [1.21.0] - 2026-11-30

The C ABI additions preserve compatibility with 1.20 (`131 → 158` exported
symbols in `gmcrypto-c`). The `gmcrypto-core` and `gmcrypto-simd` public APIs,
runtime dependencies, `unsafe_code = "forbid"` in `gmcrypto-core`, and the Rust
1.87 minimum stay the same. See [the release scope](docs/v1.21-scope.md).

### Added

- **Compressed SEC1 public key C ABI** in `gmcrypto-c` (#302):
  `GMCRYPTO_SM2_SEC1_COMPRESSED_SIZE` (`33`),
  `gmcrypto_sm2_pubkey_from_sec1_compressed`, and
  `gmcrypto_sm2_pubkey_to_sec1_compressed` exposing `02`/`03 || X` compressed
  SEC1 import/export while keeping `gmcrypto_sm2_pubkey_new` strictly 65-byte
  uncompressed.
- **PKCS#10 SM2 CSR handle and `KeyUsage` bit constants C ABI** in `gmcrypto-c`
  (#302): opaque `gmcrypto_x509_csr_t` with 14 entry points (`from_der`,
  `from_pem`, `free`, `to_der`, `to_pem`, `verify_signature`,
  `verify_signature_with_id`, `subject_public_key`, `cri_raw`, `subject_raw`,
  `attributes_raw`, `extension_request_raw`, `signature_raw`, `key_usage`) plus
  all nine `GMCRYPTO_X509_KEY_USAGE_*` `uint16_t` bit constants
  (`0x0001`..`0x0100`, shared with `gmcrypto_x509_certificate_key_usage`).
  `verify_signature_with_id` uses exact-ID semantics (empty slices and
  `(NULL, 0)` pass the literal empty signer ID `""`).
- **PKCS#10 SM2 CSR builder C ABI, C11 example, and smoke coverage** in
  `gmcrypto-c` (#303): opaque `gmcrypto_x509_csr_builder_t` with 11 entry
  points (`new`, `new_from_subject_raw`, `free`, `set_subject_attr`,
  `set_key_usage`, `add_san_dns`, `add_san_ip`, `sign`, `sign_with_id`,
  `sign_with_rng`, `sign_with_id_and_rng`), six `GMCRYPTO_X509_SUBJECT_*`
  `uint32_t` attribute constants (`1..=6`), non-consuming `const` builder
  signing with eager setter validation (leaving the builder intact on error),
  exact-ID `*_with_id` semantics, standalone C11 walkthrough
  [`crates/gmcrypto-c/examples/x509_csr.c`](crates/gmcrypto-c/examples/x509_csr.c),
  and expanded `c_smoke` coverage (`130 → 147` tests).

### Fixed

- **Header-regeneration build-script tracking** in `gmcrypto-c` (#302):
  added `cargo:rerun-if-changed=src` in `crates/gmcrypto-c/build.rs` so
  `--features regen-header` always re-runs `cbindgen` when `src/` changes under
  a warm build cache.
- **Raw-pointer C output writes across `gmcrypto-c`** (pre-release FFI
  hardening): replaced write-only `slice::from_raw_parts_mut` construction in
  `write_output`, fixed-size exports (including compressed/uncompressed SEC1,
  SM3/HMAC/HKDF, SM4-GCM tags, SM2 scalar/hasher/KX), and staged
  KDF/SM4-CTR/TLCP write-only paths with direct raw-pointer writes
  (`ptr::copy_nonoverlapping` after null/capacity validation), avoiding Rust
  1.87 uninitialized-memory UB on C `malloc`/stack buffers while preserving
  in-place SM4 block and XTS multi-sector semantics.
- **Strict DER `BIT STRING` padding check for `KeyUsage`** in `gmcrypto-core`:
  enforced ITU-T X.690 §8.6.2.3 (empty bit string requires `unused == 0`) and
  §11.2.1 (unused trailing padding bits must be zero) in
  `asn1::reader::read_bit_string` and bounded `KeyUsage::parse` extraction to
  `bit_len`, so non-zero padding bits are rejected (`None` / `out_present = 0`)
  on both certificates and PKCS#10 CSRs.
- **CSR parse-boundary and RNG-callback documentation** in `gmcrypto-c`
  (`include/gmcrypto.h`) and `gmcrypto-core`: documented the exact parse-time
  validation boundaries for CSR DER/PEM and raw accessors (outer `subject`
  `SEQUENCE`, outer `signature` `BIT STRING` vs `verify_signature*` decoding
  and verification) and emitted the complete `gmcrypto_rng_callback` CSPRNG,
  full-fill, non-reentrancy, and borrowed-argument-stability contract in
  `gmcrypto.h`.

## [1.20.0] - 2026-11-29

The Rust API additions preserve compatibility with 1.19. The C ABI export
surface (`131` symbols), runtime dependencies, `unsafe_code = "forbid"` in
`gmcrypto-core`, and the Rust 1.87 minimum stay the same. See
[the release scope](docs/v1.20-scope.md).

### Added

- **PKCS#10 SM2 Certificate Signing Requests (RFC 2986 / GM/T 0015)** in
  `gmcrypto_core::x509::csr` behind the existing `x509` feature (#293, #294):
  - `SubjectName` builder (`country`, `state`, `locality`, `organization`,
    `organizational_unit`, `common_name`, `to_der`) emitting canonical
    single-AVA RDNs (`PrintableString` for `C`, `UTF8String` for other fields).
  - `CsrBuilder` (`new`, `from_subject_raw`, `key_usage`, `san_dns`, `san_ip`,
    `sign`, `sign_with_id`) producing strict-DER `CertificationRequest` (`v1(0)`,
    uncompressed 65-byte SEC1 SPKI, empty `A0 00` attributes by default or a
    single RFC 2985 `extensionRequest` attribute carrying `keyUsage` and/or
    `subjectAltName` DNS/IPv4/IPv6, `sm2-sign-with-sm3` with absent parameters).
  - `CertificationRequest` strict-DER and RFC 7468 PEM (`"CERTIFICATE REQUEST"`)
    parser (`from_der`, `from_pem`, `to_der`, `to_pem`) separated from
    self-signature verification (`verify_signature`, `verify_signature_with_id`),
    plus `subject_public_key`, `cri_raw`, `subject_raw`, `attributes_raw`,
    `extension_request_raw`, `signature_raw`, and `key_usage` accessors.
  - Additive `x509::KeyUsage` bit constants (`DIGITAL_SIGNATURE`..`DECIPHER_ONLY`),
    `KeyUsage::empty()`, and `KeyUsage::union()`.
- **External CSR KATs, CI GmSSL interop, and fuzz coverage** (#294, #295, #296):
  - Offline integration KATs (`tests/x509_csr_kat.rs`) verifying an
    independently generated OpenSSL 4.1.0 SM2 CSR carrying `extensionRequest`
    (`KeyUsage` + DNS/IPv4/IPv6 `SAN`) and a bare GmSSL 3.2.0 CSR.
  - Bidirectional GmSSL 3.2.0 CSR interop (`gmssl reqgen` → Rust parse/verify;
    Rust `CsrBuilder` → `gmssl reqparse` + `gmssl reqsign` → Rust
    `x509::verify_chain`, plus custom SM2 signer ID via `-req_sm2_id`) enabled
    in CI (`--features sm4-aead,x509`, `13 → 15` interop tests).
  - `fuzz/fuzz_targets/fuzz_pkcs10_csr.rs` with 4 curated seeds (`35 → 36`
    nightly `cargo-fuzz` targets).

### Fixed

- **Secret redaction, buffer zeroization, and FFI hardening** (#292):
  - Replaced `#[derive(Debug)]` on `sec1::EcPrivateKey` with a manual redacted
    `Debug` impl (`[REDACTED]`) and zeroized the temporary decoded scalar buffer
    in `sec1::decode`.
  - Enforced consume-before-validate semantics in `gmcrypto_sm3_finalize`,
    `gmcrypto_hmac_sm3_finalize`, and `gmcrypto_hmac_sm3_verify` so valid
    handles are always freed even when output pointers are null, preventing
    memory leaks on caller error.
  - Wrapped all `gmcrypto_*_free` entry points in `std::panic::catch_unwind`
    to uphold the no-unwind-across-FFI invariant.
  - Zeroized temporary keystream/tweak/plaintext buffers across `sm4::mode_xts`
    and `tlcp::record` on drop/return.

## [1.19.0] - 2026-11-24

The Rust and C API additions preserve compatibility with 1.18. Runtime
dependencies and the Rust 1.87 minimum stay the same (`zeroize` is now a
direct dependency in `gmcrypto-c`). See [the release scope](docs/v1.19-scope.md).

### Added

- **HKDF-SM3 and SM2 key lifecycle C ABI** in `gmcrypto-c` (#285):
  `gmcrypto_hkdf_sm3_extract`, `gmcrypto_hkdf_sm3_expand`, and
  `gmcrypto_hkdf_sm3` (validating `1..=8160` output lengths before touching
  caller buffers, accepting empty/null zero-length inputs, and zeroizing
  temporary `PRK` copies), plus `gmcrypto_sm2_privkey_generate`,
  `gmcrypto_sm2_privkey_generate_with_rng`, and
  `gmcrypto_sm2_privkey_public_key` (independent owned `gmcrypto_sm2_pubkey_t *`
  outliving the private handle).
- **SM2 streaming hasher and precomputed-digest sign/verify C ABI** in
  `gmcrypto-c` (#286): `gmcrypto_sm2_hasher_t` with
  `gmcrypto_sm2_hasher_{new,new_with_id,update,finalize,free}` (explicit
  `_new_with_id` hashes literal empty signer ID `""` for zero-length inputs and
  rejects `id_len > 8191`, while `_finalize` consumes and frees a valid handle
  even on output error) and
  `gmcrypto_sm2_{sign_digest,sign_digest_with_rng,verify_digest}` over
  `e = SM3(Z_A || M)`.
- **SM4-CTR single-shot and streaming C ABI** in `gmcrypto-c` (#287):
  `gmcrypto_sm4_ctr_{encrypt,decrypt}` and
  `gmcrypto_sm4_ctr_cipher_{new,update,free}` (`112 → 131` exported C entry
  points; full 128-bit big-endian counter increment modulo `2^128`; pre-flight
  validation before mutating Rust stream state so failed updates stay retryable).
- **Compressed SEC1 bare SM2 public keys** in `gmcrypto_core::sm2` (#288):
  `Sm2PublicKey::{to_sec1_compressed, from_sec1_compressed}` (`02`/`03 || X`,
  33 bytes, `(p + 1) / 4` modular square-root decompression with `X < p`,
  quadratic-residue, parity, and curve validation). `Sm2PublicKey::from_sec1_bytes`,
  `spki::decode`, `sec1::decode`, and `gmcrypto_sm2_pubkey_new` remain
  strictly 65-byte uncompressed.

## [1.18.0] - 2026-11-22

The Rust API additions preserve compatibility with 1.17. The C ABI,
runtime dependencies and Rust 1.87 minimum stay the same. See [the release scope](docs/v1.18-scope.md).

### Added

- **HKDF-SM3 (RFC 5869)** in `gmcrypto_core::kdf` (#276): `hkdf_sm3_extract`,
  `hkdf_sm3_expand`, and `hkdf_sm3` over `HmacSm3` with zero heap allocation,
  intermediate `prk` / rolling `T(i)` zeroization, `None` rejection on empty or
  `> 8160`-byte outputs without modifying the output buffer, and
  OpenSSL-validated KATs.
- **`Sm2PrivateKey::generate`** in `gmcrypto_core::sm2` (#277): constant-time
  bounded-retry key generation over `[1, n-2]` via a shared
  `sample_scalar_in_range` helper, collapsing RNG and retry-budget exhaustion to
  `Error::Failed`; updated SM2 keygen doctests and `docs/guides/sm2-keys.md`.
- **Streaming SM2 hashing and pre-hashed signatures** in `gmcrypto_core::sm2`
  (#278): `Sm2Hasher` (`new`, `new_default_id`, `update`, `finalize`),
  `Sm2Digest` (`as_bytes`, `from_precomputed_z_hash`), `sign_digest`, and
  `verify_digest`, guarding against identity points and oversized signer IDs
  while sharing the constant-time `K=2` signing core.

### Changed

- **SM4 SIMD batch fanout and temporary-buffer zeroization** (#279): internal
  stack-batched (`BATCH = 16`) `Sm4Cipher::{encrypt_blocks,decrypt_blocks}`
  fanout in `Sm4GcmEncryptor::update` and single-shot `mode_cbc::decrypt`
  (MSRV 1.87 compliant, zero public API change), plus explicit `zeroize()`
  wiping of temporary buffers across `gcm_streaming.rs`, `mode_cbc.rs`
  (including the padding-failure path), `ctr_streaming.rs`, `mode_ctr.rs`,
  `mode_gcm.rs`, and `mode_ccm.rs`.

### Fixed

- **C ABI documentation hygiene** (`docs/v1.18-scope.md` Q18.6, zero C ABI
  change): removed nonexistent SM4-CTR (`_ctr_*`) claims from `gmcrypto-c` docs
  and regenerated `crates/gmcrypto-c/include/gmcrypto.h` (comment-only diff),
  refreshed stale pre-1.0 prose in `crates/gmcrypto-c/README.md` and
  `crates/gmcrypto-c/src/lib.rs` (including `_with_rng` RNG callbacks and `1.x`
  SemVer stability), and aligned `GMCRYPTO_FAILED` references to the exported
  `GMCRYPTO_ERR` constant across `gmcrypto-c`, `.claude/rules/ffi.md`,
  `CLAUDE.md`/`AGENTS.md`, and `SECURITY.md`.

## [1.17.0] - 2026-10-26

### Changed

- **MSRV is now Rust 1.87** (was 1.85).
- **SM2 operations are slower** (field arithmetic in `crypto-bigint` 0.7.6+).
  Signing (`sign_raw_with_id`) measured about 60% slower locally (about
  92 µs → 148 µs on one shared x86_64 Linux host: roughly +11% from `ctutils`
  0.4.5 and roughly +45% from `crypto-bigint` 0.7.6); other SM2 operations
  were not measured separately. Wire output is unchanged. A formal benchmark
  on CI hardware is pending; this figure will be replaced with the measured
  number.

### Security

- `sm2::mul_var` (variable-base k·P: encryption, decryption, key exchange)
  now lifts the scalar to `k + n` or `k + 2n` before the window loop, so the
  accumulator is never the point at infinity and every doubling acts on a
  real point (four extra doublings per call, about +1.5%). Under
  `crypto-bigint` 0.7.6+ the dudect `ct_mul_var` target, whose
  small-scalar class walks 63 windows on the identity, read a median
  `|tau|` of 0.05–0.35 on the EPYC 7763 runner class only (0.01 before the
  upgrade, 0.01 on every other runner class); the lifted loop reads at the
  noise floor on the same runner class. Results are unchanged (`n·P = O`).
- Fixes [RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387.html)
  and [RUSTSEC-2026-0385](https://rustsec.org/advisories/RUSTSEC-2026-0385.html)
  by flooring `crypto-bigint` at 0.7.6 (which requires `ctutils ^0.4.5`);
  at release, fresh resolution selects `crypto-bigint` 0.7.10 and `ctutils`
  0.4.6 (the candidate was tested on 0.7.8 / 0.4.5; upstream yanked 0.7.8 on
  2026-10-25). The
  MSRV moves to 1.87 because `crypto-bigint` 0.7.6 requires it: MSRV-aware
  resolution on Rust 1.85 previously selected the affected `crypto-bigint`
  0.7.5 / `ctutils` 0.4.2. `fuzz/Cargo.lock` moves to `crypto-bigint` 0.7.8 /
  `ctutils` 0.4.5.

## [1.16.0] - 2026-10-10

Publishes the merged GFNI improvements (#224, #226). All three workspace
crates publish together. The v1.14 and v1.15 assurance cycles do not
publish crates.

The frozen v1.15 study measures its pinned pre-GFNI source, not this
candidate. Its calibration does not validate the new GFNI build, and this
release does not change its protocol, thresholds, or activation criteria.

### Added

- **GFNI SM4 S-box on x86_64** (v1.16,
  [`docs/v1.16-scope.md`](docs/v1.16-scope.md)). Under `sm4-bitsliced-simd`,
  the batch path (`Sm4Cipher::encrypt_blocks` / `decrypt_blocks`, and so CTR,
  GCM, CCM and CBC decryption) and the single-block path (key setup,
  `encrypt_block` / `decrypt_block`, CBC encryption; about 60x on an Intel
  Xeon 6973P-C) compute the S-box with `GF2P8AFFINEQB` +
  `GF2P8AFFINEINVQB` on CPUs with GFNI, AVX2 and OS-enabled AVX-512 state
  (for example AMD Zen 4/5 and Ice Lake-SP or newer Xeon; Intel client parts
  without AVX-512 keep the AVX2 path). The batch path measured about 10x the
  AVX2 bitsliced throughput on an AMD EPYC 9V45 hosted runner (22 → 229 MB/s).
  Compiled only on rustc 1.89 or newer through a new dependency-free
  `build.rs` in `gmcrypto-simd`; MSRV stays 1.85 and older compilers build
  the previous code. No public API change. CI gains an Intel SDE job that
  asserts the GFNI path runs.

### Fixed

- Rust 1.99 build compatibility through the internal `cpufeatures` 0.3.1
  dependency and equivalent test-assertion updates, with warnings still
  denied. Workspace resolver 3 prefers Rust-1.85-compatible dependency
  versions during fresh resolution; the advertised MSRV remains 1.85.
- Render the x86-only `sbox_x4_avx2` helper name without a broken rustdoc
  link when documenting the SIMD crate on aarch64.

## [1.13.0] - 2026-09-04

**v1.13 — streaming-CCM C ABI + zeroize across the SM4 streaming family
(additive).** Scope + maintainer-pinned forks:
[`docs/v1.13-scope.md`](docs/v1.13-scope.md). Rust public API gains only
`Drop` + `Zeroize` impls; the C ABI gains eight symbols and changes nothing;
`zeroize` is pulled with its `alloc` feature (same crate, no new dependency);
MSRV 1.85 unchanged.

### Added

- **Streaming SM4-CCM in the C ABI.** `gmcrypto_sm4_ccm_encryptor_{new,update,finalize,free}`
  (length-committed: `plaintext_len` and `tag_len` at `_new`; one `_finalize`
  through the output triple; over-feed / under-feed / poison report zero
  bytes and the single `GMCRYPTO_ERR`) and
  `gmcrypto_sm4_ccm_decryptor_{new,update,finalize_verify,free}`
  (incremental-input buffered, commit-on-verify; the payload-ceiling latch
  surfaces at `_finalize_verify`). Header regenerated; `c_smoke` 97 → 109;
  `examples/sm4_ccm_streaming.c`. Scope: `docs/v1.13-scope.md` Q13.1–Q13.11.

### Changed

- **Every SM4 streaming type now zeroizes on drop.** `Sm4GcmEncryptor`,
  `Sm4GcmDecryptor`, `Sm4CtrCipher`, `Sm4CbcEncryptor`, `Sm4CbcDecryptor` and
  `Sm4CcmDecryptor` derive `Zeroize` + `ZeroizeOnDrop` (joining `Sm4Cipher`
  and `Sm4CcmEncryptor`), wiping key schedule, GHASH subkey/state, keystream,
  partial blocks and buffered payload — best-effort, as before. No signature
  changes; outputs byte-identical. `zeroize` is now pulled with its `alloc`
  feature (same crate, no new dependency). Scope: `docs/v1.13-scope.md`
  Q13.12–Q13.17.

## [1.12.0] - 2026-09-04

**v1.12 — length-committed streaming SM4-CCM (additive; behind the existing
`sm4-aead` feature).** Scope + maintainer-signed forks:
[`docs/v1.12-scope.md`](docs/v1.12-scope.md). Default-features build is
byte-identical; no new dependency; no C ABI change (FFI is the v1.13
candidate).

### Added

- **`sm4::Sm4CcmEncryptor`** — the caller commits to the plaintext length at
  construction (CCM encodes it in `B0`), and in exchange every `update` emits
  its chunk's ciphertext with `O(chunk)` memory. An over-feeding `update`
  emits nothing and poisons the encryptor; `finalize` returns `None` when
  poisoned or under-fed, so a partial stream is never tag-authenticated
  (deliberately stricter than `Sm4GcmEncryptor`). Zeroized on drop.
- **`sm4::Sm4CcmDecryptor`** — incremental-input, output-buffered,
  commit-on-verify (the `Sm4GcmDecryptor` shape; never called "streaming").
  A thin wrapper over the single-shot decrypt body, latched at the nonce's
  payload ceiling so a peer cannot grow the buffer without bound.
- Fuzz: `fuzz_sm4_ccm_streaming_decrypt` and `fuzz_sm4_ccm_streaming_encrypt`
  differential targets (census 33 → 35).

### Changed

- `sm4::mode_ccm` internals: the `A_i` counter encoder is one shared helper,
  and `decrypt` delegates to a body over a scheduled cipher. Public API and
  outputs unchanged (OpenSSL KATs pass unmodified). Module docs no longer
  state that CCM is "incompatible with streaming".

## [1.11.2] - 2026-08-23

**Presentation only.** No crypto code path, public API, C ABI, wire format,
MSRV, or dependency changed. The only edits under `crates/*/src` are doc
comments and one inner attribute that is inert unless `--cfg docsrs` is set —
which only docs.rs sets. `cargo-public-api` baselines are byte-identical to
1.11.1. Sibling pins move to `=1.11.2`.

It exists because crates.io metadata and docs.rs renders are baked into a
*published version*: everything below was already true in the repository at
1.11.1 and invisible to anyone who had not cloned it.

### Added

- **Feature labels on docs.rs.** Every gated item now renders an "Available on
  crate feature `x` only" badge — 101 of them, including compound gates like
  `tlcp` + `x509`. `sm4::gcm_streaming` and `sm2::key_exchange` previously
  named their gating feature in no rendered documentation at all. Mechanism is
  `#![cfg_attr(docsrs, feature(doc_cfg))]` plus `rustdoc-args = ["--cfg",
  "docsrs"]`; `doc_auto_cfg` was removed in Rust 1.92 and merged into
  `doc_cfg`, under which the auto-labelling needs no per-item attribute.
- **`gmcrypto-simd` has its own README.** It rendered the *workspace* README —
  an H1 reading `gm-crypto-rs`, three badges pointing at `gmcrypto-core`, and
  no sentence saying it is an internal `rlib` backend. A crates.io search for
  `sm4` ranks it above `gmcrypto-core`, so that page was a front door for the
  wrong crate. It now says what it is, that every public item is
  `#[doc(hidden)]` and outside SemVer, and what to depend on instead.
- **A landing page on the `gmcrypto-core` crate root:** posture stated on the
  page rather than delegated to a bare `README.md` mention with no URL,
  a `# Usage` section, and a runnable example that compiles under default
  features. `tlcp` was described under *Crate features* but missing from the
  module list.
- **Module landing pages** for `sm2`, `sm3`, `kdf` and `asn1` — previously
  1, 3, 4 and 6 lines — each with a runnable example. The `sm2` example
  verifies a signature under a *different* signer ID and asserts it fails;
  the `sm3` example uses the GB/T 32905-2016 §A.1 vector as its expected value.
- **An Installation section in the README**, above the quick-start, stating
  that `default = []` and that the examples need a caller-supplied RNG.
- **TLCP and chain-verification rows in the `gmcrypto-c` README.** Its
  crates.io page had zero mentions of TLCP, though the toolkit has been
  C-callable since 1.9.0 and two `tlcp_*.c` examples ship.

### Changed

- **The README is rewritten as a landing page**, not a changelog. It is the
  crates.io page for `gmcrypto-core`, and it opened with 34 lines of notices
  before saying what the crate does, put a competitor comparison before
  "What this is", and reached its first runnable code at line 166 of 465.
  Now: one-liner, badges, a three-line "for whom", a 12-line sign/verify
  example at **line 17**, then the unchanged not-audited notice, then
  Installation. 309 lines. The dudect coverage — a 1,726-character paragraph
  — is a table of target / secret it splits on / gate. The 131 version
  references and the release-history narrative are gone; `CHANGELOG.md`
  holds them. The personal-project and ecosystem-charter notices moved to the
  footer by the licence. Every word of the security posture is retained.
- **Crate-level docs de-jargoned.** `# Crate features` carried 17 internal
  cycle tags (`v0.4 W3`, `v0.5 W5 scaffolding`) meaningless to a reader, and
  two were stale: `sm4-bitsliced-simd` said its intrinsics "land in v0.5.x",
  `tlcp` said it shipped "the key schedule so far". Rewritten as capability /
  implementation / trait-fit groups; the module list is a table; a
  `# Release notes` section links `CHANGELOG.md` (API guideline C-RELNOTES).
  A "v0.5 W5 migration" block on `Sm2PrivateKey` — a pre-1.0 rename — is
  removed.
- **Every doctest uses `?`, none `unwrap` or `expect`** (API guideline
  C-QUESTION-MARK: readers copy examples, and an example that suppresses
  errors teaches suppression). Nine sites across six modules, with hidden
  `fn main() -> Result<…>` boilerplate. The crate-root example now mirrors
  the README's and is the compiled form of it.
- `gmcrypto-core` keywords: `sm4` added — it was missing from a crate that
  implements it — displacing self-coined `gm-crypto` and `no-std`, which
  duplicates a declared category.
- `homepage` dropped workspace-wide: it held the same URL as `repository`, so
  the crates.io sidebar printed the identical link twice.
- `gmcrypto-simd` and `gmcrypto-c` descriptions rewritten (the former rendered
  literal backticks; the latter listed no X.509 or TLCP).

### Fixed

- README staleness now visible on crates.io, where the README *is* the landing
  page: a July 2026 dateline, a parked-items list still naming the `aead`
  trait fit that shipped in 1.11.0, "all 10 are opt-in" against 11 features,
  "doc-only examples" for nine C files CI compiles with `-Werror`, and a
  v0.4-era wasm note in the present tense.
- The dudect gate description said the harness's 20 targets were "gated". They
  are not uniformly: 15 block at `|tau| <= 0.20`, four report to a `0.55`
  gross-regression sentinel, and `ct_sm4_gcm_decrypt_buffered` currently has
  no threshold in either workflow. The README now says so.
- Stale `html_root_url` (pinned at `1.0.0` since the 1.0 release) removed
  rather than re-pinned; docs.rs resolves cross-crate links itself.

## [1.11.1] - 2026-08-22

**A patch for two defects, one of which the other exposed.**

1. Enabling the opt-in `sm4-bitsliced-simd` feature on 1.11.0 makes serial
   SM4 — the CCM CBC-MAC path — *slower* than the scalar build on the
   measured AArch64 host (#163, fixed in #165, evidenced in #166). The
   repaired serial path **executes** only when `sm4-bitsliced-simd` is
   selected. `sm4-aead` (and so `gmcrypto-c` and `sm4-aead`-only downstreams)
   pulls `gmcrypto-simd` and *compiles* its `sbox_x4` module but never selects
   that path. **x86_64 throughput is unmeasured**: the repair is
   correctness-, KAT- and fuzz-covered on x86_64 CI, and no "no longer
   slower" claim is made for it (see *Fixed*).
2. The TLCP SM4-CBC deprotect's Lucky13 inner-HMAC was length-*count*
   equalized but not length-*independent*: the streaming hasher's buffer copy
   and finalize-padding branch still depended on the secret fragment length
   (since v1.7.0). Fix 1 made that residual measurable above the dudect gate
   on Zen 4 / Xeon 8573C runners, so this patch was **held** at its first cut
   and re-cut with the inner-HMAC rewritten as a fixed-schedule,
   constant-time construction (#169). This **executes in every build that
   enables `tlcp`** — including **`gmcrypto-c`** and every C-ABI consumer of
   the CBC deprotect. MAC values and wire bytes are unchanged. See *Security*
   below.

No public API, C ABI, wire-format, MSRV, or dependency change;
`cargo-semver-checks` clean against 1.11.0. Scope of the behavioural change,
stated precisely: default `gmcrypto-core` (`default = []`) enables neither
feature and is **behaviour- and timing-identical** to 1.11.0;
`tlcp`-enabled builds are **wire-identical** and their `deprotect_cbc` timing
deliberately changes (same SM3 block count, plus per-byte constant-time
selection); `sm4-bitsliced-simd` builds additionally get the serial-SM4
repair.

Everything below accumulated on `main` since 1.11.0 and ships with this patch.
Apart from the two fixes, it is assurance, CI, records, and C example-file
work. Sibling pins move to `=1.11.1`.

**2026-08-06–15 maintenance** — two batches, no production cryptographic
code, public API, or C ABI change. The example-file changes below ship with
this `gmcrypto-c` package.

**2026-08-06–11** — the three open `good first issue`s, two defects found while
fixing them (#140–#147), a follow-up assurance-hardening pass (#149), and a
records-correction + actions-version follow-up (#150–#152).

**2026-08-15 disclosure-boundary batch** (#154–#161) — the non-secret
counterpart to gitleaks: a normative policy, an executable gate, the first
full audit, twelve recorded decisions, and two self-inflicted follow-ups
found by verifying a green check. Nothing found required rotation, and
nothing found justifies a history rewrite.

### Added

- **`crates/gmcrypto-c/examples/sm4_ccm.c`** (#142, closes #120) — SM4-CCM was
  the one AEAD mode with a full C ABI and no worked example. Encrypt with AAD →
  print the `ct ‖ tag` single-buffer layout (the shape CCM callers coming from
  GCM get wrong) → decrypt round-trip → three rejection demonstrations
  (tampered tag, tampered ciphertext byte, modified AAD), since an AEAD example
  that only shows the happy path teaches the wrong lesson.
- **Class-split dudect noise-twin telemetry** — a sixteenth base target feeds
  two distinct fixed inputs through one data-independent fixed-work body. PR
  and nightly workflows require it to be measured in every run, but its
  `|tau|` remains non-blocking until hosted-runner calibration establishes
  whether it tracks the known two-input noise. No existing threshold changed.
- **Disclosure-boundary policy and gate** (#157, audit record #156) —
  `docs/disclosure-boundary.md` plus `.github/scripts/check_disclosure_boundary.py`
  and its own workflow. The gate asks a different question from gitleaks: is
  there information here that is not a credential, but that a public
  repository has no reason to carry (home-directory paths, OS account names,
  private-host addresses, handles into private systems, private-sibling
  internals). CI runs `--self-test` first — a silently stale rule would make
  the green check false assurance — then `--worktree`, then `--range` on PRs
  so a leak added and removed in the same squash is still visible. P1 blocks;
  P2 reports to the job summary. The history sweep is audit-only and is
  **not** wired to CI, because history cannot be fixed without a rewrite.
- **`sm4-bitsliced-simd` composition evidence** (#166, #163 follow-up; no code
  change). The #165 repair was unit-tested in `gmcrypto-simd` and core-tested
  on AArch64 only; the x86_64 `sbox_x4` branch (four scalar circuit calls —
  a different path from the NEON x16 staging) had no core-level coverage and
  no fuzz target reached it. Three additions, all CI-only: (1) the `simd-x86`
  job now also runs `cargo test -p gmcrypto-core` under `sm4-bitsliced-simd`
  and `sm4-aead,sm4-bitsliced-simd`, so `tau` → `sbox_x4`, key schedule,
  modes and `cpufeatures` dispatch are tested on x86_64; (2) the GB/T 32907
  A.1 million-round KAT — `#[ignore]`d in the default sweep — runs in
  release under the feature on both macos-14 (NEON) and the x86_64 job;
  (3) the fuzz crate gains an opt-in `simd` feature
  (`gmcrypto-core/sm4-bitsliced-simd`) and `fuzz-nightly.yml` a parallel
  `fuzz-simd` job that re-sweeps the seventeen SM4-touching targets under it
  (`FUZZ_SIMD_TARGETS`, preflight-checked as a subset of `FUZZ_TARGETS`);
  `fuzz-build.yml` compiles both profiles on PRs. Kept opt-in rather than
  always-on because features are additive — always-on would have silently
  stopped fuzzing the portable S-box that the default build ships.

### Fixed

- **`sm4-bitsliced-simd` made serial SM4 (CCM CBC-MAC) slower** (#163):
  `tau` called the one-byte-to-x8 adapter four times per word, so AArch64
  paid 32 scalar S-box evaluations instead of four. Serial `tau` now uses
  a four-byte `sbox_x4` entry (one NEON x16 on AArch64; four scalar calls
  on x86_64 — AVX2 not selected, 10% rule unmeasured on the implementation
  host). Full-batch `sbox_x16`/`sbox_x32` paths are unchanged. wasm32 CI
  builds `sm4-bitsliced-simd` and `sm4-aead,sm4-bitsliced-simd`.

  1 MiB success-encrypt vs forged-decrypt, Apple M1 Pro, rustc 1.94.1,
  release, 5-sample median (MiB/s). GCM forged decrypt is GHASH-bound
  (no serial SM4 path). x86_64 was not measured on an AVX2 host; that
  production path is four scalar `sbox_x4` calls.

  | features | CCM enc | CCM forged | GCM enc | GCM forged |
  |---|---|---|---|---|
  | `sm4-aead` | 0.24 | 0.24 | 0.47 | 36 |
  | `sm4-aead,sm4-bitsliced` | 0.39 | 0.39 | 0.76 | 36 |
  | `sm4-aead,sm4-bitsliced-simd` | 1.63 | 1.66 | 6.70 | 36 |
- **Three shipped C examples did not compile** (#144, closes #143):
  `sm4_gcm_streaming.c`, `sm4_xts_sector.c` and `sm4_xts_multisector.c` each
  carried a nested `/* … */` inside the header block comment, so the inner `*/`
  closed the header early and everything below parsed as code. The stale claim
  that nested comment was patching ("requires the `sm4-aead` feature" —
  removed in v0.23) is corrected by the same edit. The former CI gap is now
  closed: all nine shipped examples must pass a C11
  `cc -fsyntax-only -Wall -Wextra -Werror` sweep against the committed header.
- **The v1.11.0 gate-evidence record falsely claimed no release tag exists**
  (#150): `docs/v1.11.0-gate1-evidence.md` §6 (2026-08-03) concluded the exact
  tested tree was unrecoverable because "no `v1.11.0` tag was created — the
  newest tag is `v1.9.0`". Ground truth: the SSH-signed annotated `v1.11.0`
  tag → release commit `613f619` had been on origin since 2026-08-01, two days
  before §6 was written; the false negative came from lexicographic tag
  ordering (`v1.11.0` sorts before `v1.2.0`, so the tail of a sorted listing
  ends at `v1.9.0`). §7 corrects the record by addendum — §6 itself stands
  unedited per the file's convention — and a CLAUDE.md gotcha now flags
  version-sorted tag listings. The pre-squash commit `6e89e722` remains
  unrecoverable, but the tag preserves a tree whose `crates/` + `Cargo.lock`
  are byte-identical to it, so ECOSYSTEM §8's "preserve the exact tested
  commits" is materially satisfied for 1.11.0. Every gate result in §§1–6
  stands as run.
- **A local toolchain path in the #149 remediation plan** (#154): the
  working document named an absolute path into a local tool cache. Removed
  from HEAD; history accepted per the new policy. This was one of the five
  P1 findings in the 2026-08-15 audit — two of the five were found by a
  person reading for meaning, not by pattern matching.
- **Record-ID self-test fixture used a resolvable private-system identifier**
  (#158): the gate's own positive-control fixture embedded a real record ID
  from a private tracker. Replaced with a synthetic ID so the self-test
  still fires without publishing a handle into a private system.
- **An allowlist entry that outlived its finding became a hole** (#160):
  applying decision D2 (drop machine-addressed scaffolding) left an
  allowlist row with nothing left to allow, so it only suppressed a rule
  across four whole files. Retired. A correct entry outliving its finding
  is how a scanner quietly grows to permit more than intended — the same
  shape as the dead gitleaks paths in #140.
- **A compiled Python cache file reached `main`, and the gate reported
  clean** (#161): `git add -A` swept a `__pycache__/*.pyc` onto the public
  tree. A `.pyc` embeds the absolute path it was compiled from, so a home
  directory and account name shipped — and the scanner skipped the file
  whole because of a NUL byte. Both gaps closed: binary files now get a
  `strings`-style scan, and a new `build-artifact` path rule rejects
  `__pycache__` / `*.pyc`. Each fix was verified with a positive control
  against the real failure. History accepted, not rewritten.

### Changed

- **fuzz-nightly coverage job** (#141, closes #121): the per-target coverage
  table is now appended to the run's job summary — previously it existed only
  inside an artifact zip, which is how `coverage-build-failed` for both TLCP
  deprotect targets went unread for 44 nights — and the job now **fails** on
  any `coverage-build-failed` line (a target that produced no coverage data at
  all; a profdata that merely failed to render reports `profdata OK` and does
  not trip it). The coverage *percentage* remains ungated.
- **GmSSL failure classification:** an actual mismatch in the pinned 13-test
  interoperability suite is now blocking. Cache failure is reported separately
  while fallback provisioning proceeds; acquisition/build or oracle-version
  failure remains a non-blocking infrastructure event that skips the suite.
- **cargo-deny aligned to pinned `0.20.2`:** CI and contributor commands use
  the current option order for the default and explicit runtime-feature
  profiles. The optional `regen-header`/cbindgen build-tool tree remains
  deliberately outside the downstream runtime-dependency policy.
- **GitHub Actions majors bumped across all seven workflows** (#151, #152):
  `actions/checkout` v4 → v7, `actions/upload-artifact` v4 → v7,
  `actions/cache` v4 → v6 — the v4 generation runs node20, which GitHub now
  prints a deprecation notice for on every run. Two halves by design: #151
  covered the three workflows outside the assurance policy's reach
  (api-stability, fuzz-build, fuzz-nightly) and also pinned
  **`cargo-semver-checks` at 0.50.0** (previously the only unpinned tool in an
  enforced gate — a new release adding lints could redden a PR unrelated to
  its diff) and bumped `CARGO_FUZZ_VERSION` 0.13.1 → 0.13.2; #152 covered the
  four workflows fingerprinted by `check_assurance_policy.py` (ci, gitleaks,
  dudect-pr, dudect-nightly) with the required checker co-move — the interim
  all-red checker run before the co-move is the by-design evidence that an
  unreviewed action retarget cannot pass that gate. **Not a dudect
  re-baseline:** the calibration pins (`ubuntu-24.04` OS label +
  `dtolnay/rust-toolchain@1.95.0`) are byte-identical; a post-merge
  `dudect-nightly` dispatch sanity-checks the medians against the
  recent-nights envelope.
- **Twelve disclosure-boundary decisions recorded** (#159): the audit
  deliberately surfaced twelve §2.2 "decide explicitly" items rather than
  ruling on them. All are now decided in `docs/disclosure-boundary.md` §7
  with stable IDs. Charter impact (D1): `docs/ECOSYSTEM.md` §2, §5 and §8
  now state verification **obligations** rather than naming a private
  sibling's internal script paths. Gate-evidence documents keep the
  commands they actually ran — deleting a command from an evidence table
  would make the PASS beside it unverifiable (policy §7.1: fix the
  normative document, leave the record). Also decided: keep AI-review
  attributions and model versions (real provenance); keep published
  assurance gaps emphatically (`SECURITY.md` depends on them); keep the
  retired-runner RCE reasoning; drop machine-addressed scaffolding,
  tooling run IDs, and the tracker product name.

### Security

- **TLCP SM4-CBC deprotect: the Lucky13 inner-HMAC is now length-independent
  by construction** (`tlcp::record::mac_ct`, feature `tlcp`). Since v1.7 the
  deprotect equalized the inner-hash SM3 *compression count* with dummy
  compressions, but computed the real MAC with the streaming `HmacSm3` — whose
  `update` copies a secret-length tail into its buffer and whose `finalize`
  branches on `buffer_len > 56` for the one- vs two-block padding path. That
  residual sat under the `ct_tlcp_cbc_deprotect` gate on the EPYC 7763 runners
  the gate was calibrated on (`|tau|` 0.06–0.13) but read **0.30 at 100K
  samples on an Intel Xeon 8573C and 0.32–0.42 at 10K on EPYC 9V74** once the
  `sbox_x4` repair made the SM4 inside the window ~8× cheaper under
  `sm4-bitsliced-simd` on x86 (same CPU class, pre-repair: 0.12). The residual
  is in every release since 1.7.0 including 1.11.0; this patch was held at
  `8cb4aac` until it was fixed rather than shipped with its own CT gate red.
  The inner HMAC is now computed over a fixed, public block schedule with every
  byte chosen by `subtle` selection (message / `0x80` / zero / length field)
  and the digest state selected at the secret final-block index by masks —
  the shape of OpenSSL's `ssl3_cbc_digest_record`. The schedule equals what the
  dummy compressions already paid, so no extra SM3 work. Two `pub(crate)` tests
  pin equivalence with `HmacSm3` for every length under every bound and that
  the schedule depends only on the public bound; `sm3::IV` joins
  `sm3::compress` as `pub(crate)` (not public API). MAC values and wire format
  are unchanged. Record: `docs/v1.11.1-release-review.md`, dudect note.
- **gitleaks allowlist re-tightened in both directions.** #140 (closes #123)
  removed two dead scratch-path entries (`^docs/superpowers/`, `^\.repolens/`)
  whose directories do not exist — stale allowlist entries are how a secret
  scanner quietly grows to permit more than intended. #147 (closes #145;
  supersedes #146, auto-closed when its base branch was deleted on merge)
  covered the five benign post-audit findings **string-precisely** (path AND
  regex AND `targetRules` per entry, never a whole file or tree) and
  re-established the clean scan `docs/pre-opensource-audit.md` claims, with a
  planted-canary negative test proving the new entries do not suppress a real
  key in the same files. CI now checks the full committed history on every PR
  and main push with pinned gitleaks 8.30.1; generated working-tree artifacts
  remain outside that publication-relevant scan.
- **Disclosure boundary sits beside gitleaks, not inside it.** The 2026-08-15
  audit found five P1 items in a repository whose secret scan had been green
  the entire time those items were introduced. gitleaks was never wrong; it
  was answering a different question. The new gate is the mechanical half of
  that second question; the decisions register in
  `docs/disclosure-boundary.md` §7 is the other half.

## [1.11.0] - 2026-08-01

**v1.11 — RustCrypto `aead` 0.6 trait fit (additive, opt-in).** Scope +
maintainer-locked forks: [`docs/v1.11-scope.md`](docs/v1.11-scope.md).
Default-features build is byte-identical; the whole surface is behind the new
opt-in `aead-traits` flag.

### Added

- **`sm4::Sm4Gcm` and `sm4::Sm4Ccm<M, N>`** — SM4-GCM and SM4-CCM as
  `RustCrypto` [`aead`](https://docs.rs/aead) 0.6 ciphers, behind
  `aead-traits = ["sm4-aead", "dep:aead"]`. This closes a backlog item that had
  been blocked since v0.11 on `aead` still being `0.6.0-rc.10`; 0.6.1 is now
  stable, needs only `crypto-common 0.2` + `inout 0.2` (both already in-tree),
  and declares MSRV 1.85 — exactly ours. `aead` is the only new crate.
- The implemented traits are `KeySizeUser`, `KeyInit`, `AeadCore` and
  `AeadInOut`. The `Vec`-returning `Aead` and the `Buffer`-based
  `encrypt_in_place` / `decrypt_in_place` then arrive free, because `aead` 0.6
  **blanket-implements `Aead` for every `AeadInOut`** — which also means a
  direct `impl Aead for Sm4Gcm` cannot compile. (`AeadInPlace` is deprecated in
  0.6 and deliberately not implemented; `aead::stream` does not exist there, so
  `gcm_streaming` stays inherent-only.)
- **`Sm4Gcm`** is fixed at the canonical profile: 12-byte nonce, 16-byte postfix
  tag. Truncated tags (`GcmTagLen`) and arbitrary-length nonces remain reachable
  through `mode_gcm`. **`Sm4Ccm<M, N>`** carries tag and nonce sizes as type
  parameters (defaulting to 16/12) bounded by the sealed `CcmTagSize` /
  `CcmNonceSize` traits, which admit exactly the RFC 3610 §2.1 sets — so an
  invalid combination is a compile error rather than a runtime `None`.
- New differential fuzz target `fuzz_sm4_aead_traits` (census **32 → 33**),
  driving both ciphers on every input and asserting the trait path is
  byte-identical to the inherent path, round-trips, and agrees on failure.

### Notes

- **Both types are thin wrappers**, delegating to `mode_gcm` / `mode_ccm`
  without adding cryptography. That is why v1.11 adds **no dudect target** (the
  count stays 23): the secret-touching bodies measured by `ct_sm4_gcm_decrypt` /
  `ct_sm4_ccm_decrypt` are the same code on the trait path, and the wrappers'
  own work is data movement on public-length data. The new fuzz target exists
  to guard that premise, since a divergence would invalidate the reasoning and
  not merely be a wrapper bug.
- Every failure — the GCM `2^36 − 32`-byte ceiling, CCM's length-vs-`q` gate,
  invalid parameters, tag mismatch — becomes the single opaque `aead::Error`.
  The failure-mode invariant crosses the trait boundary by construction, since
  `aead::Error` is a unit struct with nothing to distinguish.
- Costs, stated rather than hidden: each call runs a fresh SM4 key schedule (the
  structs hold key bytes), and the methods named "in place" still allocate
  internally. Both are the price of wrapper thinness; throughput-sensitive
  callers should keep using the inherent API.
- SM4-XTS gets no equivalent and never will: it is confidentiality-only, has no
  tag, and must not be presented as an AEAD.

**v1.10 — assurance cycle, non-publishing.** No published crate's runtime
output changes, so the workspace stays at `1.9.1` and crates.io skips a
`1.10.0` (the v0.14 / v0.20 / v0.21 precedent). Full record:
[`docs/v1.10-scope.md`](docs/v1.10-scope.md).

### Fixed

- **The gmssl interop suite could not run at all against a current GmSSL.**
  It hardcoded 3.1.1-era subcommand names, but 3.2.0 renamed `pbkdf2` to
  `sm3_pbkdf2` and split `sm4 -cbc/-ctr/-gcm` into `sm4_cbc`/`sm4_ctr`/
  `sm4_gcm`. Every one of those call sites asserts on exit status, so against
  the build `brew install gmssl` provides today, **5 of the 11 default tests
  (7 of 13 under `sm4-aead`) failed** — meaning the "11/11 interop" claim in
  README.md was not reproducible. The suite is migrated (a pure rename; every
  option flag is unchanged across the two releases).

  Two behavioural bounds had genuinely moved and needed more than a rename:
  `sm3hmac` now accepts **12..=32 byte keys only** (the 12-byte lower bound is
  new, and rejected the RFC-style 4-byte `"Jefe"` and empty-key vectors — both
  already covered by in-tree KATs in `src/hmac.rs`), and `sm3_pbkdf2` rejects
  iteration counts below **10 000** (measured: 9 999 rejects). The old doc
  comment claimed `<1000` while its own inline comment claimed `<10000`; they
  contradicted each other and the doc one was wrong.

### Added

- **`interop-gmssl` CI job — closes audit finding F16.** The gmssl
  cross-validation suite is the project's headline wire guarantee and it ran
  in *no* CI job: nothing set `GMCRYPTO_GMSSL`, so every test self-skipped and
  reported `ok`. CI logs showed green lines named `gmssl_sm2_*` that had
  executed nothing.

  The job builds GmSSL from source at a **pinned tag** rather than installing a
  package, because an unpinned oracle silently changes what "interop passes"
  means. It carries a version assertion whose failure text leads `ORACLE DRIFT
  - NOT a gmcrypto-core regression`, and a **silent-skip guard** — since the
  suite passes when the env var is absent, a variable that failed to reach the
  test process would show 13 green tests that ran nothing (the same bug class
  as the missing seeds dir that mis-reported 44 consecutive nightly runs as
  CRASH). Non-gating on landing; flipping it to enforced is a maintainer call.

- **Two fuzz targets, census 30 → 32** — `fuzz_sm4_xts_sectors` (multi-sector
  XTS vs the looped single-shot, plus buf-untouched-on-`None`) and
  `fuzz_sm4_gcm_tag_len_roundtrip` (truncated-tag round-trip over all seven
  NIST-permitted lengths, which crosses two independent implementations since
  `decrypt_with_tag_len` recomputes rather than calling `decrypt`).

### Changed

- **The four DER parser fuzz targets now assert byte-idempotence**, not just
  no-panic: `decode(x) == Some(v)` implies `encode(v) == x`, i.e. the decoder
  accepts exactly one encoding per value. Strictly stronger than a value
  round-trip, and it needs no `PartialEq` on a published type — adding a derive
  to serve a fuzz target would have been an api-baseline change.
  `fuzz_sm2_raw_ciphertext` also gained a guard-parity differential against
  `decode_c1c2c3_legacy`, whose validation prologue is a byte-for-byte
  duplicate.

- **The two duplicated PKCS#7 unpad implementations are now one.**
  `mode_cbc::strip_pkcs7_ct` and `cbc_streaming::strip_pkcs7_block` were
  byte-identical private copies of the same constant-time masked scan. That is
  a hazard rather than untidiness: a timing target can only reach one of them,
  and "optimizing" the other with an early return stays *functionally*
  identical, so the fuzz differential and the timing target both stay green
  while one path leaks. Now a single `pub(crate)` primitive — below both
  `cargo-public-api` and `cargo-semver-checks`, so the published surface is
  unchanged (the v1.7 `sm3::compress` precedent). Behaviour-preserving.

### Notes

- **Audit finding F21 remains open, and a candidate fix was measured and
  rejected.** A `ct_sm4_cbc_unpad` dudect target was built and then
  deliberately *not* landed: its mandatory sensitivity control failed. A
  deliberately early-return (leaky) strip measured `|tau| = 0.0185` against the
  constant-time build's `0.0129` — indistinguishable — while a 10 000×
  amplified control reached `11.6`, proving the measurement path works and the
  null is a real sensitivity limit rather than a broken experiment.

  The cause is structural: the default `subtle` S-box scans all 256 entries per
  lookup, so one 32-byte `mode_cbc::decrypt` is ~10⁵ masked operations against
  ~15 byte comparisons for the leak — 0.015 %, and no ciphertext length
  improves it because the key schedule alone dominates. Landing it would have
  produced a gate that *cannot fail*, recorded as coverage of the PKCS#7 strip.
  The follow-up is recorded in the scope doc: time `Sm4CbcDecryptor::finalize()`
  instead, which is public and excludes the SM4 work.

## [1.9.1] - 2026-07-30 — PREPARED BUT NEVER PUBLISHED

> **This version is not on crates.io.** It was fully prepared, reviewed and
> gate-passed (`docs/v1.9.1-release-review.md`, candidate `530013b`), but was
> superseded before the authenticated publish ran: `1.11.0` shipped the same
> licence-text packaging fix, so crates.io goes `1.9.0 → 1.11.0`. The section
> below is kept verbatim as the record of what was prepared. **`1.11.0` is the
> first published release carrying licence text**; `1.9.0` and earlier remain
> without it permanently, since published archives are immutable.

Patch release — carries the licence-text packaging fix and the documentation
corrections. **No API / ABI / wire change**: the only `src/` delta
since 1.9.0 is inline `// SAFETY:` comments in the C shim, so a `1.9.0` consumer
upgrades with a plain `cargo update`. `cargo-public-api` and `cargo-semver-checks`
stayed green across the change.

### Changed

- **Licence: `Apache-2.0` → `MIT OR Apache-2.0`** (dual, at the consumer's
  option) across all three crates. This is a *widening* — every use permitted
  before is still permitted, and Apache-2.0 with its express patent grant
  remains available unchanged, so no existing consumer needs to do anything.
  The root `LICENSE` is now [`LICENSE-APACHE`](LICENSE-APACHE) (text
  byte-identical), joined by [`LICENSE-MIT`](LICENSE-MIT).

### Fixed

- **The published `.crate` archives contained no licence text at all.**
  `LICENSE` lived only at the repository root and no manifest named it:
  cargo will copy a file from outside the package directory when a manifest
  key points at it (as `readme = "../../README.md"` already does here), but
  no `license-file` key was set and no in-crate copy existed, so while the
  crates.io metadata declared a licence, `cargo package` shipped none of the
  three crates with a copy. Both licence files now sit in each crate
  directory and are verified present via `cargo package --list`.
  **Affected every release up to and including 1.9.0; 1.9.1 is the first
  published version to carry licence text**, since a released version is
  immutable and cannot be corrected in place.
- `CONTRIBUTING.md` told contributors that `ct_hmac_sm3` gates at
  `|tau| < 0.20`. That target was demoted to PR telemetry plus a nightly
  `@0.55` sentinel on 2026-06-17; the checklist had not followed. It also
  omitted `ct_sm4_xts_decrypt`, `ct_sm2_key_exchange`, and
  `ct_tlcp_cbc_deprotect`, and its bench command silently compiled out 8 of
  the 20 `ct_*` targets.
- `SECURITY.md` listed certificate-chain validation and TLCP as out of scope
  while documenting both as shipped elsewhere in the same file (v1.8 / v1.6–v1.9).

### Added

- `homepage` and per-crate `documentation` manifest metadata (both previously
  unset, so crates.io rendered neither).

## [1.9.0] - 2026-06-16

**TLCP toolkit C FFI** — the cadence FFI cycle that closes the TLCP
(GB/T 38636-2020) arc (per `docs/tlcp-decomposition.md` §7 + `docs/v1.9-scope.md`
Q9.1–Q9.8). Exposes the accumulated in-core toolkit — v1.6 key schedule +
no-confirmation SM2-KX, v1.7 record protection, v1.8 chain/pair verification —
through the `gmcrypto-c` C ABI, so a C client can run a full TLCP handshake
end-to-end. Additive; **no new dependency**; the committed `gmcrypto.h` still
matches a default build (the TLCP symbols are always-on).

A **thin shim**: every failure is one `GMCRYPTO_ERR`; record `deprotect` adds
no logic (the Lucky13 constant-time work stays in core); and `verify_chain` /
`verify_pair` are **structural trust only — NOT endpoint authentication**
(identity binding stays the caller's, permanently).

### Added

- **19 new C symbols + 2 opaque handles + 7 consts (85 → 104 entry points):**
  - **Key schedule:** `gmcrypto_tlcp_derive_master_secret` /
    `_derive_key_block` / `_finished_verify_data` (+ the `MASTER_SECRET_LEN` /
    `FINISHED_VERIFY_DATA_LEN` consts).
  - **No-confirmation SM2-KX completers:**
    `gmcrypto_sm2_kx_initiator_derive_unconfirmed` and
    `gmcrypto_sm2_kx_responder_respond_unconfirmed[_with_rng]` — the TLCP ECDHE
    path the v1.2 confirmed-flow FFI omitted (they consume + free the existing
    v1.2 handles).
  - **Record protection:** `gmcrypto_tlcp_record_keys_{cbc,gcm}_{new,free}`
    (opaque `ZeroizeOnDrop` key carriers) + `gmcrypto_tlcp_protect_cbc[_with_rng]`
    / `_deprotect_cbc` / `_protect_gcm` / `_deprotect_gcm` (copy-out; `deprotect`
    takes no length-in param; single `GMCRYPTO_ERR`).
  - **Chain/pair verification:** `gmcrypto_x509_verify_chain` +
    `gmcrypto_tlcp_verify_pair` (arrays of the v1.4 immutable cert handles + an
    out-param verdict + status) and the
    `gmcrypto_x509_certificate_{key_usage,basic_constraints}` readers.
- **`gmcrypto-core`** gains thin **additive** `#[doc(hidden)] pub`
  `x509::verify_chain_refs` / `tlcp::chain::verify_pair_refs` (`&[&Certificate]`,
  so the shim verifies an array of cert handles without a contiguous slice),
  `x509::KeyUsage::bits`, and `tlcp::record::{CBC,GCM}_KEY_BLOCK_LEN`. No new
  cryptographic code; runtime wire output byte-identical.

### Assurance

- `c_smoke` 84 → 97 (key-schedule equivalence vs core; no-confirm KX handshake
  agreement + `_with_rng`; record protect/deprotect round-trip + the
  bad-pad ≡ bad-MAC single-`ERR` oracle test; GCM round-trip + tamper;
  `verify_chain`/`verify_pair` == core + NULL semantics + role-swap reject;
  readers vs core). `fuzz_c_abi` gains ops 9 (chain/pair) + 10 (record
  deprotect), modulus 9 → 11, all seeds audited (census stays 30). **No new
  dudect target** (thin shim — record rides `ct_tlcp_cbc_deprotect`, chain/pair
  is public-inputs). Doc-only C examples `tlcp_handshake.c` +
  `tlcp_verify_pair.c` (compiled + run locally; a real GmSSL TLCP pair verifies
  end-to-end). Reviews: Codex scope consult + an Opus executed adversarial
  review (GO-WITH-FIXES; 6 must-fixes folded, two caught live at compile time).

Workspace 1.8.0 → 1.9.0 (sibling pins `=1.9.0`). The TLCP toolkit is now
complete in-core **and** from C — key schedule + record protection +
chain/pair verification.

## [1.8.0] - 2026-06-14

**TLCP certificate-pair / chain verification** — the third (and last *core*)
code cycle of the TLCP (GB/T 38636-2020) arc (gap G4 of
`docs/tlcp-decomposition.md`, the §4 derived chain/role profile, per
`docs/v1.8-scope.md` Q8.1–Q8.16). A deliberately narrow, single-`bool`
verifier: a generic linear chain walk in `x509`, the TLCP [sign, enc]
double-cert profile in a new `tlcp::chain`. Additive minor; default build
byte-identical; **no new dependency**; pure-core / `no_std`.

This is **certificate-pair / chain *signature* verification, NOT validation
and NOT server authentication**. A `true` means each chain links to a
caller-trusted anchor and each cert is usable for its TLCP role; **endpoint
identity binding (the TLCP equivalent of hostname verification) stays the
caller's, permanently**.

### Added

- **`x509::verify_chain(chain, anchors, Option<X509Time>) -> bool`** — a
  single linear, caller-ordered chain walk: per-edge SM2 signature +
  raw-Name (`issuer`↔`subject`) linking, intermediate CA-ness
  (`keyCertSign` + `basicConstraints CA=TRUE`), termination at a
  caller-trusted anchor (**every** same-Name anchor tried; the signature is
  authoritative), refusal of any **unknown critical extension** (RFC 5280
  §4.2), an optional validity window, and a `MAX_CHAIN_DEPTH` cap. The anchor
  is trusted by fiat (checked only by Name + signature + window).
- **`x509::KeyUsage` / `x509::BasicConstraints`** readers +
  `Certificate::{key_usage, basic_constraints}` accessors — the two
  interpreted extensions (the first extension *interpretation* this SDK does;
  `pathLenConstraint` is parsed but not enforced — depth-cap only).
- **`tlcp::chain::verify_pair(sign_chain, enc_chain, anchors, Option<time>)`**
  (needs `tlcp` + `x509`) — the TLCP double-cert profile: role keyUsage (sign
  `digitalSignature`; enc `keyEncipherment` | `keyAgreement`), leaf-not-CA,
  and pair binding (non-empty + byte-equal `subject` + byte-equal `issuer`
  Name + the **same issuing chain**, pinning both leaves to one actual CA).
- **`x509::MAX_CHAIN_DEPTH`** constant.

### Assurance

- **No new dudect target** — public-inputs-only (the v1.3 `x509` rationale;
  see `SECURITY.md`). New fuzz target `fuzz_x509_chain` (census 29 → 30).
- KATs over GmSSL 3-level fixtures (root → intermediate → [sign, enc] pair) +
  hand-built minted-cert negatives; a real TLCP pair verifies end-to-end.
- Resolves D-1/D-4/D-8/D-9/D-11 of the decomposition (gotlcp +
  GM/T 0015-sourced; three primary-text residuals tagged). Reviews: Codex
  scope consult + an Opus executed adversarial review (GO-WITH-FIXES; the
  cross-CA-same-Name pair-binding gap closed, 9 clippy fixes).

## [1.7.0] - 2026-06-14

**TLCP record protection** — the second code cycle of the TLCP
(GB/T 38636-2020) arc (gap G2 of `docs/tlcp-decomposition.md`, per
`docs/v1.7-scope.md` Q7.1–Q7.11). Byte-in/byte-out record protect/deprotect
primitives for the four SM2-family suites, under the existing `tlcp` umbrella
feature. Additive minor; default build byte-identical; **no new dependency**.

### Added

- **`tlcp::record`** — per-direction `ZeroizeOnDrop` key carriers
  (`RecordKeysCbc` / `RecordKeysGcm`, carved via `client_half` /
  `server_half` / `from_key_block`) + `protect_cbc` / `deprotect_cbc` +
  `protect_gcm` / `deprotect_gcm` + `TLCP_RECORD_VERSION`. Engine-shaped:
  caller-held `seq`, injected RNG for the CBC explicit IV, no hidden state.
- **SM4-CBC record** (pure `tlcp`): TLS-1.1-style explicit per-record IV,
  MAC-then-encrypt, TLS padding, HMAC-SM3 MAC. The **`deprotect_cbc` path is
  Lucky13-hardened** — constant-time over padding validity AND the MAC, with
  the inner-hash SM3 compression count equalized (dummy compressions on a
  throwaway state to a public upper bound), a fixed-window pad-validity scan,
  and a data-independent MAC extraction; bad padding still runs the full MAC;
  single `None`, no plaintext on failure.
- **SM4-GCM record** (requires `tlcp` + `sm4-aead`): RFC 5288 TLS-1.2 AEAD
  shape (4-byte salt ‖ 8-byte seq-derived nonce; AAD = seq‖type‖version‖
  length; 16-byte tag), a thin wrapper over `mode_gcm` (commit-on-verify).

### Notes

- Record bytes cross-validated byte-for-byte against **OpenSSL EVP SM4-CBC +
  GmSSL `sm3hmac`** (CBC) and **GmSSL `sm4 -gcm`** (GCM). New dudect target
  `ct_tlcp_cbc_deprotect` (|tau| ≈ 0.08) guards the Lucky13 equalization; two
  new fuzz targets (census 27 → 29). `sm3::compress` widened to `pub(crate)`
  (not public API / not SemVer) for the constant-compression-count MAC.
- **`(key, seq)` uniqueness is the caller's contract** — the stateless
  primitives cannot detect reuse/wrap. **crates.io: 1.6.0 → 1.7.0.**

## [1.6.0] - 2026-06-13

**TLCP key schedule + no-confirmation SM2 key exchange** — the first code
cycle of the TLCP (GB/T 38636-2020) arc mapped in
`docs/tlcp-decomposition.md` (gaps G1 + G3, per `docs/v1.6-scope.md`
Q6.1–Q6.10). Additive minor; default build byte-identical; **crates.io
skips 1.5.0** (the unpublished decomposition design cycle — the
v0.14→v0.15 precedent).

### Added

- New opt-in **`tlcp = []`** feature (pure-core, no new dependency,
  no_std-compatible) — the umbrella for the whole TLCP toolkit arc.
  First module: `tlcp::key_schedule` (GB/T 38636 §6.5, the TLS-1.2-style
  PRF over HMAC-SM3): `derive_master_secret` (typed 48-byte pre-master),
  `derive_key_block` (suite-agnostic caller-carved output; seed order
  flips server-first per §6.5.2), `finished_verify_data` + `TlcpRole`
  (12-byte `verify_data`), `MASTER_SECRET_LEN`, `FINISHED_VERIFY_DATA_LEN`.
  Engine-shaped: caller-supplied output buffers (the `pbkdf2_hmac_sm3`
  discipline), zero failure modes, internal `A(i)` chain wiped.
- **No-confirmation SM2-KX completers** on the existing
  `sm2-key-exchange` typestates (GB/T 32918.3 makes confirmation
  optional; TLCP's ECDHE suites omit the tags and confirm via Finished):
  `Sm2KxInitiatorWaiting::derive_without_key_confirmation` and
  `Sm2KxResponder::respond_without_key_confirmation`. Both reuse the
  v1.1 `shared_secret` core verbatim (same on-curve/identity/all-zero-K
  rejects, same zeroization, same constant-time discipline); the
  confirmed flow is unchanged byte-for-byte and remains the default
  recommendation.

### Testing

- Key-schedule KATs generated by OpenSSL 3.x `TLS1-PRF` with
  `digest:SM3` (the v0.8 EVP-oracle pattern; recipe + pins in
  `docs/v1.6-kat-sourcing.md`): master secret, key block at 128/40/200
  bytes (CBC/GCM carves + multi-iteration), Finished both roles, the
  seed-order-flip negative.
- The GM/T 0003.5 recommended-curve worked example pins both
  no-confirmation completers byte-for-byte (K is derived before the
  tags), plus confirmed-vs-unconfirmed differentials at klen 16 and 48
  and invalid-peer-point rejects on both roles.
- `fuzz_sm2_kx` now drives three paths on every input (confirm + both
  completers; no seed-format change, census stays 27). No new dudect
  target: `ct_hmac_sm3` covers the PRF's keyed primitive,
  `ct_sm2_key_exchange` covers the KX core (rationales in SECURITY.md).
- CI: `tlcp` legs added (test, clippy, MSRV, deny, wasm32); the
  api-stability docs leg now also covers `sm2-key-exchange`/`x509`/`tlcp`.

## [1.4.0] - 2026-06-12

**C FFI for X.509-with-SM2** — completes the core-in-vN / FFI-in-vN+1
cadence for the v1.3 `x509` core. Additive minor: **13 new `gmcrypto-c`
symbols + 1 opaque handle + 1 plain struct** (72 → **85** FFI entry
points), always-on per the v0.23 posture (`x509` enabled unconditionally
on the C shim's core dep; the committed `gmcrypto.h` == a default build;
`gmcrypto-core`'s own `x509` feature stays opt-in). No core API change;
`gmcrypto-core`/`gmcrypto-simd` bump in lockstep to 1.4.0 (`=1.4.0`
pins). Per `docs/v1.4-scope.md` Q4.1–Q4.15 (Codex design consult +
Fable-5 adversarial review GO-WITH-FIXES, all findings applied).

### Added
- `gmcrypto_x509_certificate_from_der` / `_free` — opaque
  `gmcrypto_x509_certificate_t` handle (immutable after construction;
  NULL on ANY parse failure, indistinguishable by design). **The
  no-trust-decisions contract crosses the ABI intact**: no chains, no
  time/validity decision, no extension interpretation, no revocation.
- `gmcrypto_x509_certificate_verify_signature` / `_with_id` — SM2-with-SM3
  signature verification over the exact wire `tbsCertificate` bytes
  against an issuer `gmcrypto_sm2_pubkey_t` handle; `id_len == 0` selects
  the GM / RFC 8998 default ID (the v1.2 KX convention). `GMCRYPTO_OK`
  only on a verifying signature.
- Raw copy-out accessors (`(out, out_capacity, out_actual_len)` two-call
  discovery): `_tbs_raw` (the exact signed span), `_serial_raw`
  (pad-stripped unsigned value bytes, 1..=20), `_issuer_raw` /
  `_subject_raw` (raw DER `Name` TLVs — match by byte equality),
  `_extensions_raw` (`*out_actual_len == 0` ⇔ the optional block is
  absent; a present block is never empty).
- `gmcrypto_x509_certificate_not_before` / `_not_after` — validity
  timestamps via the new plain `gmcrypto_x509_time_t` struct
  (`uint16_t year` + five `uint8_t` fields). **Exposed, never compared
  to a clock** — the validity decision is the caller's.
- `gmcrypto_x509_certificate_is_self_issued` — out-param + status shape
  ("not self-issued" is not a failure; keeps the header's universal
  "0 = success" int-return contract true).
- `gmcrypto_x509_certificate_subject_public_key` — the subject key as a
  NEWLY allocated `gmcrypto_sm2_pubkey_t` (caller frees), composing with
  `gmcrypto_sm2_verify`/encrypt/KX and manual leaf-vs-CA chaining.
- Doc-only example `crates/gmcrypto-c/examples/x509_verify.c` (parse
  leaf + issuer, extract the issuer subject key, verify; compiled + run
  locally against the committed fixtures).

### Testing
- 8 new c_smoke tests (76 → **84**): accessor byte-equivalence vs the
  Rust core on BOTH gmssl fixtures (incl. the CA serial pad-strip pin),
  an extensions-absent surgery test (the `[3]` block stripped, lengths
  patched — parse never verifies, so the broken signature is
  irrelevant), the verify matrix (CA self-verify, leaf-vs-CA,
  wrong-key/wrong-ID/tampered-tbs rejects), times/self-issued vs core,
  subject-key handle composition, copy-out too-small + NULL sweeps.
- `fuzz_c_abi` op 8 drives the new surface with attacker bytes (every
  accessor with adequate AND undersized buffers + both verifies);
  dispatch widened `% 8` → `% 9` with an audit of EVERY committed seed's
  op byte — `sm3_abc` (first byte `0x41`: 65 % 9 would remap it to the
  wrong op) rewritten to `0x01`; new committed `x509_leaf_op` seed.
  Census stays **27** targets. 60 s smoke: 547K runs, zero crashes.
- **No new dudect target** — thin shim over a public-inputs-only core
  (the v1.3 rationale, doubled; see `SECURITY.md`).

## [1.3.0] - 2026-06-11

**X.509-with-SM2: leaf certificate parse + signature verify** — the second
TLCP prerequisite (SM2 key exchange was the first). Additive minor: new
opt-in **`x509`** feature on `gmcrypto-core` (pure-core, no new dependency;
default build byte-identical); `gmcrypto-c`/`gmcrypto-simd` unchanged but
bump in lockstep to 1.3.0 (`=1.3.0` pins). Per `docs/v1.3-scope.md`
Q3.1–Q3.11 + `docs/v1.3-x509-sm2-design.md` (Codex-ranked depth;
Fable-5 adversarial review GO-WITH-FIXES, all findings applied).

### Added
- `x509::Certificate::from_der` — strict-DER parse of an X.509 **v3**
  certificate in the GM/T 0015 profile via the existing in-repo
  `asn1::reader` (no `x509-cert`/`der` dependency): exact wire
  `tbsCertificate` span capture, `sm2-sign-with-sm3` AlgorithmIdentifier
  (params absent-or-NULL; **full-span outer==inner byte equality**), SPKI
  delegated to `spki::decode` (sm2p256v1 + on-curve), strict negative-serial
  reject (deliberate deviation from RFC 5280's "gracefully handle"),
  pad-stripped 1..=20 serial, Zulu-only UTCTime/GeneralizedTime with the
  RFC 5280 pivot, one-level extensions shape-check with **zero
  interpretation**, BIT STRING unused-bits 0. Single `None` for every
  malformed input.
- `x509::Certificate::verify_signature(_with_id)` — SM2-with-SM3 signature
  verification over the **exact wire tbs bytes** via `verify_with_id`
  (default ID `1234567812345678` per RFC 8998 §3.2.1, override available).
  **NO trust decisions**: no chain building, no time/validity decision
  (`X509Time` exposed; the library has no clock), no extension/keyUsage/
  basicConstraints/critical evaluation, no revocation — documented bluntly
  on the module, the type, and the methods.
- Accessors: `subject_public_key` (infallible by construction), `tbs_raw`,
  `serial_raw`, `issuer_raw`/`subject_raw` (raw DER Names),
  `extensions_raw`, `not_before`/`not_after`, `is_self_issued`.
- Assurance: gmssl 3.1.1-generated CA+leaf KAT fixtures (chain-verified by
  gmssl before commit; regen recipe committed) with a full per-byte tbs
  tamper sweep, truncation sweep, OID-swap (inner/outer/both),
  negative-serial, pad-strip pin, unused-bits, and
  garbage-signature-parses-but-never-verifies tests; new fuzz target
  `fuzz_x509` (census 26 → **27**; 60 s smoke: 5.8M runs, zero crashes);
  `x509` legs across the test/clippy/deny/MSRV/wasm32 CI matrices.
  **No new dudect target** — certificate verification consumes only public
  inputs (no secret-dependent path exists; SECURITY.md documents the
  rationale).

### Changed
- Workspace version 1.2.0 → 1.3.0 (lockstep; exact sibling pins `=1.3.0`).

## [1.2.0] - 2026-06-11

**C FFI for SM2 key exchange (GM/T 0003.3)** — completes the
core-in-vN / FFI-in-vN+1 cadence for v1.1. Additive minor: no core API
change (the `gmcrypto-core` build is identical to 1.1.0 up to the version
string); three crates bump in lockstep to 1.2.0 with exact sibling pins
(`=1.2.0`). Per `docs/v1.2-scope.md` Q2.1–Q2.10.

### Added
- `gmcrypto-c`: **9 SM2-KX symbols + 2 opaque handle types + 1 const**
  (63 → 72 FFI entry points), always-on per the v0.23 posture
  (`sm2-key-exchange` enabled unconditionally on the C shim's core dep;
  the committed `gmcrypto.h` matches a default build):
  - `gmcrypto_sm2_kx_initiator_{new,new_with_rng,confirm,free}` — the
    initiator handle is born waiting (`_new` samples the ephemeral
    internally and writes `R_A`); `_confirm` verifies `S_B`
    constant-time, writes the agreed key (`klen` bytes) + `S_A`, and
    consumes + frees (the v0.10 `_finalize*` precedent).
  - `gmcrypto_sm2_kx_responder_{new,respond,respond_with_rng,finish,free}`
    — `_respond` takes `R_A` and emits `R_B` + `S_B` (a failed respond
    spends the handle; a stray second respond errors without disturbing
    the in-flight state); `_finish` verifies `S_A` and releases the key,
    consuming + freeing.
  - `GMCRYPTO_SM2_KX_CONFIRM_SIZE` (= 32); ephemeral points reuse
    `GMCRYPTO_SM2_SEC1_UNCOMPRESSED_SIZE` (= 65). `id_len == 0` selects
    the GM/T default ID `"1234567812345678"` (the sign-FFI convention).
  - RNG: `getrandom::SysRng` defaults + `_with_rng` variants riding the
    existing v0.5 `gmcrypto_rng_callback`. Every failure is the single
    `GMCRYPTO_ERR`; **the caller owns wiping `key_out`**.
- Assurance: c_smoke 65 → **76** — FFI↔FFI handshake, **FFI↔Rust
  cross-handshakes in both directions**, the **GM/T 0003.5
  recommended-curve KAT byte-for-byte through the C ABI** (fixed
  standard ephemerals via `_with_rng`; `R_A`/`R_B`/`S_B`/`K`/`S_A` all
  asserted), tampered-tag / off-curve / spent-handle / misuse-ordering /
  null negative tests. `fuzz_c_abi` grows a KX op (attacker peer wire
  bytes; asserted spent-handle semantics) + a committed valid-transcript
  seed (60 s smoke: 184K runs, zero crashes; the fuzz census stays 26).
  No new dudect target (thin shim — core's `ct_sm2_key_exchange` covers
  the secret-dependent path; the v0.13/v0.16 precedent).
- Doc-only example `crates/gmcrypto-c/examples/sm2_key_exchange.c`
  (full two-party handshake; compiled + run locally against the
  staticlib).

### Changed
- Workspace version 1.1.0 → 1.2.0 (lockstep; exact sibling pins `=1.2.0`).

## [1.1.0] - 2026-06-10

**SM2 key exchange (GM/T 0003.3 ≡ GB/T 32918.3-2016) with key confirmation** —
completes the SM2 family (sign + encrypt shipped; key agreement was the missing
third). Additive minor: the default-features build is byte-identical to 1.0.1;
`cargo-semver-checks` passes as non-breaking. Three crates bump in lockstep to
1.1.0 with exact sibling pins (`=1.1.0`); `gmcrypto-c` is otherwise unchanged
(C FFI for SM2-KX is deferred to v1.2, the core-in-vN / FFI-in-vN+1 cadence).

### Added
- `sm2::key_exchange` (opt-in feature **`sm2-key-exchange`**, pure-core, no new
  dependency): role state-machines `Sm2KxInitiator` (`new` →
  `produce_ephemeral` → `confirm`) and `Sm2KxResponder` (`new` → `respond` →
  `finish`) with supporting types `Sm2KxEphemeralPoint` (SEC1 `04‖X‖Y` wire
  form), `Sm2KxConfirm` (32-byte SM3 confirmation tag), and `Sm2SharedKey`
  (`klen`-byte agreed key, `ZeroizeOnDrop`). Each step consumes `self`, so an
  ephemeral cannot be reused and the key is unreachable before the peer's
  confirmation tag verifies (commit-on-confirm; the responder holds `K` until
  `S_A` checks out).
- Constant-time discipline: the ephemeral rides the existing fixed-budget
  masked nonce sampler; `t = (d + x̄·r) mod n` and both scalar multiplications
  are branch-free on secrets; peer `R` is validated on-curve before use
  (invalid-curve defense); confirmation tags compare via
  `subtle::ConstantTimeEq`; `t`, the `x̄·r` product, the KDF input, and
  `x_U`/`y_U` are zeroized after use. All failures collapse to the single
  `Error::Failed` (off-curve `R`, bad tag, RNG failure, identity `U`,
  all-zero `K`, bad `klen`/`id` — indistinguishable by design).
- KAT: byte-identical to the **GM/T 0003.5-2012 / GB/T 32918.5-2017
  recommended-curve worked example** — `K`, `S_A`, `S_B`, and every
  intermediate point asserted (the example uses the default ID
  `1234567812345678` for both parties; see
  `docs/v1.1-sm2kx-kat-sourcing.md`). Plus a random round-trip property test
  and negative tests (off-curve / bad-SEC1-tag peer `R`, tampered `S_A`/`S_B`,
  over-long `id`, bad `klen`, identity peer key).
- Assurance: new dudect target `ct_sm2_key_exchange` (full initiator side,
  class-split by static `d_A`, per-class valid responder transcripts; 10K
  smoke `|tau| ≈ 0.02`, gate `< 0.20`) wired into the dudect PR/nightly
  matrices; new fuzz target `fuzz_sm2_kx` (adversarial peer `R_B`/`S_B`
  bytes, no-panic invariant; 60 s smoke: 256K runs, zero crashes); new
  `sm2-key-exchange` legs across the clippy / cargo-deny / MSRV-1.85 /
  wasm32 CI matrices.

### Changed
- Workspace version 1.0.1 → 1.1.0 (lockstep; exact sibling pins `=1.1.0`).

## [1.0.1] - 2026-06-03

Patch release — the v1.0 release-readiness cleanup. **No API / ABI / wire change**
(`cargo-public-api` + `cargo-semver-checks` stayed green across the change); a `1.0.0`
consumer upgrades freely.

### Fixed
- `gmcrypto_version()` (C ABI) now returns the real crate version, derived from
  `CARGO_PKG_VERSION`; it previously returned the stale literal `"0.4.0"` on the
  `1.0.0` crate. (#87)
- `SECURITY.md` / `README.md` / `CLAUDE.md` / `docs/` corrected to the shipped post-1.0
  state: SemVer-enforced wording, the complete v0.23 `#[doc(hidden)]` enumeration, a
  README quick-start that compiles against 1.0, and a working `getrandom::SysRng`
  example (dropped the stale `UnwrapErr` wrapper). (#87 / #88)

### Added (documentation / CI — no runtime API change)
- ECB / no-semantic-security warnings on the raw single-block `Sm4Cipher::{encrypt,
  decrypt}_block` and their C symbols; a module-level pointer/length precondition block
  and RNG-fallible notes in `gmcrypto.h`. (#87)
- Disclosure of the `rand_core 0.10.x` public bound and the `crypto-bigint` /
  `cpufeatures` / `digest` / `cipher` pre-1.0 couplings in `SECURITY.md` / feature
  docstrings. (#87 / #88)
- CI: an x86_64 `gmcrypto-simd` test job covering the AVX2 / PCLMULQDQ paths (and the
  latent `unsafe_code` test-gap it surfaced); `sm4-xts` added to the MSRV / wasm32 /
  cargo-deny coverage; `cargo generate-lockfile` before `cargo-deny`; and doc-only PRs
  now run the required checks. (#88 / #89 / #91)

## [1.0.0] - 2026-06-01

First **stable** release — the deliberate 1.0 publish to crates.io of all three
crates (`gmcrypto-simd`, `gmcrypto-core`, `gmcrypto-c`) at one lockstep version,
with the intra-workspace path-deps pinned exactly (`=1.0.0`).

This graduates the v0.21 → v0.23 readiness arc: the public API is frozen and
tooling-guarded (`cargo-public-api` baselines + enforced drift-check), the
`crypto-bigint 0.7` types are decoupled from the always-on contract (v0.22), and a
multi-model adversarial pre-publish re-audit (v0.23) remediated 2 API/ABI BLOCKERs
plus a set of crypto/zeroize/doc should-fixes. From 1.0, `cargo-semver-checks`
becomes the enforced forward breaking-change gate.

The crates.io history **skips 0.17.0–0.23.0** (the non-publishing assurance +
API-finalization cycles; the v0.21–v0.23 cycles are detailed in the subsections
below, and the v0.17–v0.20 infra/assurance cycles — including the fuzz-suite
growth to **18 targets** in v0.20, the two streaming-decryptor differential
targets — are summarized in `CLAUDE.md` and the `docs/` scope files); their
changes all ship together in this first published `1.0.0`. The
**only migration is 0.16 → 1.0** — no published 0.x consumer ever saw an
intermediate break. The runtime wire output (SM2 signatures / ciphertexts, SM4
mode bytes) is **byte-identical to 0.16.0** (KAT + gmssl 3.1.1 interop 11/11); the
breaking changes are API *shape* only.

**Breaking (vs the unpublished 0.16.x line):**
- `Sm2PrivateKey::public_key()` returns `Sm2PublicKey` (was `ProjectivePoint`); the
  raw EC point surface (`ProjectivePoint`, `sm2::point`, the bare curve arithmetic)
  and the low-level `asn1::{reader,writer,oid}` + in-crate `traits` modules are
  `#[doc(hidden)]` (kept `pub` for in-repo dev; not SemVer-covered). `spki` / `sec1`
  speak `Sm2PublicKey`.
- `asn1::{encode,decode}_sig` and `Sm2Ciphertext::{x,y}` are `[u8; 32]` (were
  `U256`); the always-on public API names zero `crypto-bigint` types (the opt-in
  `crypto-bigint-scalar` `from_scalar(U256)` is the one documented escape hatch).
- SM2 `sign_with_id` / `sign_raw_with_id` / `encrypt` take the fallible
  `rand_core::TryCryptoRng` bound; single-shot `mode_gcm::{encrypt,
  encrypt_with_tag_len}` are now fallible (`-> Option<…>`, rejecting plaintext
  `> 2^36−32` bytes).
- C ABI: the SM4-GCM/CCM/XTS FFI symbols are always-on (the forwarding `sm4-aead`
  / `sm4-xts` cargo features on `gmcrypto-c` were removed); the committed
  `gmcrypto.h` matches a default `cargo build -p gmcrypto-c`.

See `docs/v1.0-readiness.md` for the full GO checklist + publish runbook, and the
per-cycle subsections below for the detail.

**v0.23 — pre-1.0 re-audit remediation (non-publishing).** A multi-model
adversarial pre-publish re-audit (Codex `gpt-5.5` + Grok, each finding
source-verified — see [`docs/v1.0-reaudit.md`](docs/v1.0-reaudit.md)) returned
**NO-GO as-is**: the core primitives are sound, but it surfaced **2 API/ABI
BLOCKERs** plus a set of API-finality, zeroize-on-failure, spec-ceiling, and
doc should-fixes that become irreversible or harder to fix after 1.0. This cycle
remediates them. The workspace stays **0.16.0** and crates.io skips `0.23.0`
(the v0.14/v0.17–v0.22 precedent); the **breaking API/ABI changes ship with the
deliberate `1.0.0` publish**, never reaching a published 0.x crate. **Runtime
output is byte-identical** for everything except the *deliberately* changed
signatures — full KAT + gmssl 3.1.1 interop **11/11** stay green; the SM2 DER
signature + ciphertext wire bytes, SM4 mode outputs, and PKCS#8/SPKI fixtures
are unchanged, and the zeroization changes are not observable in output. Per
`docs/v0.23-scope.md` (Q23.1–Q23.9), codex+grok-reviewed W0–W4.

### Changed — BREAKING (ships with 1.0; never a published 0.x crate)
- **`Sm2PrivateKey::public_key()` now returns `Sm2PublicKey`** (was
  `ProjectivePoint`). The raw EC point type no longer appears in the high-level
  key path; `Sm2PublicKey::from_sec1_bytes` (already on-curve-checked) is the
  public point constructor (A-2).
- **Single-shot `sm4::mode_gcm::{encrypt, encrypt_with_tag_len}` are now
  fallible** (`-> Option<…>`), rejecting plaintext longer than `2^36 − 32` bytes
  (the GCM 32-bit counter ceiling; past it the keystream would repeat), matching
  the streaming-encryptor poison and the `decrypt` guards. This is a *length-range*
  reject, not a failure-mode distinction (B-1).
- **`sm2::{sign_with_id, sign_raw_with_id, encrypt}` now take the fallible
  `rand_core::TryCryptoRng` bound** (was the infallible `CryptoRng + Rng`). An RNG
  failure collapses to the single `Failed` — a defined, no-panic RNG-failure path —
  and the `UnwrapErr` adapter is dropped. `rand_core` is the deliberate, documented
  ecosystem RNG-interop point (unlike the v0.22 `crypto-bigint` decoupling) (A-3).
- **C ABI: the SM4-GCM / CCM / XTS FFI symbols are now always-on in `gmcrypto-c`**
  — the forwarding `sm4-aead` / `sm4-xts` *cargo* features on the C shim are dropped,
  so the committed `gmcrypto.h` == a default `cargo build -p gmcrypto-c` (one
  complete, permanent ABI; resolves the header ⟷ build-contract mismatch). The C
  shim's default build now transitively pulls `gmcrypto-simd`; `gmcrypto-core` keeps
  its own feature gates (Rust callers still opt in) (A-1).

### Changed — `#[doc(hidden)]` (no longer SemVer-covered; kept `pub` for in-repo dev)
- The raw EC point surface is now internal: `sm2::point::ProjectivePoint` (the type,
  the `sm2::point` module, and the `sm2::ProjectivePoint` re-export), the bare
  `add`/`double`/`neg` / generator / identity arithmetic, and
  `Sm2PublicKey::{from_point, point}` + `From<ProjectivePoint> for Sm2PublicKey`.
  Kept `pub` only so in-repo dev crates (dudect bench / tests / fuzz) reach them —
  the v0.22 Group-A pattern (A-2).
- The low-level `asn1::{reader, writer, oid}` modules and the in-crate
  `traits::{Hash, Mac, BlockCipher}` module are now `#[doc(hidden)]` (module-level
  hiding). The wire types `asn1::{encode_sig, decode_sig}` + `Sm2Ciphertext` stay
  public (the intended v0.22 surface) (A-4/A-5).
- `sec1::EcPrivateKey.public` and the `spki::{encode, decode}` point-typed
  signatures now speak `Sm2PublicKey`, not `ProjectivePoint` (A-2/A-6).

### Security — hardening (defense-in-depth; no output change)
- **Constant-time SM2 nonce sampler.** `sample_nonzero_scalar` is now a
  fixed-budget (4-draw) **masked** sampler — no secret-dependent branch or loop,
  collapsing exhaustion to `Failed` (the K=2 sign-retry pattern). Removes the
  literal `if bool::from(..)` on a `k`-derived `Choice` (B-7).
- **Zeroization.** The SM2 sign nonce `k` + scalar intermediates (incl. `1 + d`)
  are wiped on the way out; SM4-CCM `decrypt` zeroizes the tentative plaintext on
  the tag-fail arm (it must decrypt-before-verify); and `Sm3` now wipes its keyed
  compression state on `Drop` — at the field layer, which also makes the
  `HmacSm3` zeroization claim true (the prior doc overclaimed a `Drop`/`finalize`
  zeroize that did not exist) (B-2/B-3/B-4). Best-effort, per the existing stack
  caveat.
- **SM2 KDF counter-wrap guard.** A `u32` counter-overflow guard on the SM2 KDF
  (`encrypt` is already fallible) (B-5).

### Notes
- Documentation refreshes (C-1 / D-1 + B-6/8/9/10): sharpened README audit-status
  banner (internal-assurance basis made explicit); SECURITY notes for the
  CT-until-the-validity-bit posture (B-10), the streaming-CBC unverified-incremental-
  output contract (B-6), and short-plaintext SM2-encrypt retry timing (B-9). See
  [`docs/v1.0-reaudit.md`](docs/v1.0-reaudit.md) §4/§5.
- The `cargo-public-api` baseline was regenerated to record the reshaped surface;
  the C header drift-check is green under the new always-on contract.

**v0.22 — API-tightening: decouple `crypto-bigint 0.7` from the 1.0 contract
(non-publishing).** Resolves the v0.21 §3.A finding via Option 2 (tighten the
surface). The **always-on (default-features) public API now names zero
`crypto-bigint` types**; the workspace stays **0.16.0** and crates.io skips
`0.22.0` (the breaking API-*shape* change ships with the deliberate `1.0.0`
publish). **Runtime output is byte-identical** — SM2 signature + ciphertext wire
bytes unchanged (full KAT + gmssl 3.1.1 interop 11/11). Per `docs/v0.22-scope.md`
(Q22.1–Q22.8), codex-reviewed W0–W3.

### Changed — BREAKING (Rust API shape; wire output unchanged)
- `asn1::sig::{encode_sig, decode_sig}` (+ the `asn1::{encode_sig, decode_sig}`
  re-exports) now take / return `[u8; 32]` big-endian scalars instead of
  `crypto_bigint::U256` (`(&[u8;32], &[u8;32]) -> Vec<u8>` /
  `&[u8] -> Option<([u8;32], [u8;32])>`). The DER wire format and all
  strict-canonical / zero / length rejects are unchanged.
- `asn1::ciphertext::Sm2Ciphertext::{x, y}` are now `[u8; 32]` (were `U256`). The
  decode-side `< p` malleability bound and the `decrypt` on-curve check are
  preserved at their existing boundaries.

### Changed — `#[doc(hidden)]` (no longer SemVer-covered; kept `pub` for in-repo dev)
- The low-level SM2 curve arithmetic is now `#[doc(hidden)]`: the whole
  `sm2::curve` module (`Fn`, `Fp`, `NMod`, `PMod`, `b`, `b3`), the whole
  `sm2::scalar_mul` module (`mul_g`, `mul_var`), the `sm2::{Fn, Fp, mul_g, mul_var}`
  re-exports, and `ProjectivePoint::to_affine`. These carry a "not public API / not
  covered by SemVer" contract and stay `pub` only so the in-repo dudect bench /
  integration tests / fuzz reach them. `ProjectivePoint` itself stays public +
  unchanged (it names no `crypto-bigint` type once `to_affine` is hidden).

### Unchanged / residual
- `Sm2PrivateKey::from_scalar(crypto_bigint::U256)` stays as the **opt-in**
  `crypto-bigint-scalar` escape hatch — enabling that feature is an explicit opt-in
  to the `crypto-bigint 0.7` type contract (documented). It is the only place a
  `crypto-bigint` type appears in the public API, and it is off by default.
- The committed `cargo-public-api` baseline (`docs/api-baseline/gmcrypto-core.txt`,
  regenerated) records exactly that residual; the C ABI (`gmcrypto.h`) is unchanged
  (the FFI never named these types).

**v0.21 — v1.0 readiness audit (non-publishing assurance cycle).** No published
crate changed: this entry covers docs + CI + dev-only changes; the workspace stays
**0.16.0** and crates.io skips `0.21.0` (the v0.14/v0.17/v0.18/v0.19/v0.20
precedent). The `1.0.0` publish is a separate, deliberate step — see
[`docs/v1.0-readiness.md`](docs/v1.0-readiness.md). Per `docs/v0.21-scope.md`
(Q21.1–Q21.9), codex-reviewed W0–W3.

### Added
- **API-stability CI guards** (`.github/workflows/api-stability.yml`): a committed
  `cargo-public-api` baseline + enforced drift-check (pinned `cargo-public-api
  0.52.0` + `nightly-2026-05-23`), `cargo-semver-checks` (informational pre-1.0),
  a `cargo doc -D warnings` gate, and a `--no-default-features`/`--all-features`
  matrix. Baselines committed under `docs/api-baseline/`.
- **`docs/v1.0-readiness.md`** — the GO/NO-GO checklist + the `1.0.0` publish
  runbook; surfaces the load-bearing pre-1.0 decision (the always-on public API
  names `crypto-bigint 0.7` types — §3.A).
- Compile-time existence tests pinning the `#[doc(hidden)]`/internal hooks
  (`tests/api_surface.rs`, `tests/internal_surface.rs`).

### Changed (docs/attributes only — no behavior change)
- Finalized the `#[doc(hidden)]` surface for 1.0: canonical "not part of the public
  API / not covered by SemVer" notes on `sm2::sign_raw_with_id` and
  `Sm4Cbc{Encryptor,Decryptor}::take_output`; `gmcrypto-simd`'s crate-root entry
  points are now `#[doc(hidden)]` (kept `pub` for cross-crate use) with a "no
  stable Rust API; internal acceleration backend" contract.
- Fixed pre-existing latent intra-doc-link breakage surfaced by the new `cargo doc`
  gate (de-linked arch-gated internal refs; disambiguated one link). Doc-only;
  default-features build output unchanged.
- README gained a **Stability & SemVer** section; SECURITY.md cross-refs it.

## [0.16.0] — 2026-05-29

C FFI for the v0.15 **SM4-XTS multi-sector (disk) helper** — the deferred
FFI half of v0.15, landed on the established **core-in-vN / FFI-in-vN+1**
cadence (XTS single-shot core v0.12 → FFI v0.13; the sector helper core v0.15
→ FFI here). With this, every cipher mode — including the in-place sector run —
is reachable from C / C++ / Go / Zig / Python. Additive; the default-features
build of both crates is byte-unchanged.

### Added

- **SM4-XTS multi-sector C FFI** (behind the existing forwarding `sm4-xts`
  feature on `gmcrypto-c`): two new symbols
  `gmcrypto_sm4_xts_encrypt_sectors` / `gmcrypto_sm4_xts_decrypt_sectors`
  exposing `gmcrypto_core::sm4::mode_xts::{encrypt_sectors, decrypt_sectors}`.
  They transform a contiguous run of equal-size sectors **in place**
  (`buf: *mut u8` + `buf_len`; `buf_len` must be a whole multiple of
  `sector_size`), deriving sector `i`'s tweak as little-endian-128
  (`start_sector + i`). `start_sector` is a `uint64_t` (the block-layer
  `sector_t` width; the core's `u128` range is a Rust-only nicety no device
  reaches). Byte-identical to the core helper; single `GMCRYPTO_ERR` on every
  failure (bad `sector_size`, bad `buf_len` multiple, `Key1 == Key2`, null),
  with `buf` **untouched** on error; `buf_len == 0` is a vacuous `GMCRYPTO_OK`
  (but the key is still validated). **Confidentiality only — no authentication.**
- New doc-only C example
  [`crates/gmcrypto-c/examples/sm4_xts_multisector.c`](crates/gmcrypto-c/examples/sm4_xts_multisector.c)
  (in-place 8-sector region round-trip). 11 new `c_smoke` tests (cfg-gated on
  `sm4-xts`): multi-sector equivalence vs core + round-trip, byte-boundary and
  high-64-bit-LBA starts, the full error matrix (each with `buf` untouched), and
  a raw-pointer key/buf-overlap regression test.

### Notes

- **In-place divergence from the single-shot XTS FFI.** Unlike every other
  single-shot symbol (uniformly out-of-place via `(out, out_capacity,
  out_actual_len)`), the sector functions are **in-place** — mirroring the
  core's `&mut [u8]` API (chosen so disk callers never double-allocate) and
  because the transform is length-preserving (so `out_actual_len` carries no
  information). A W0 codex review confirmed this is the right trade.
- **No new dependency, no new feature flag, no new `gmcrypto-core` API, no new
  dudect target.** The FFI is a thin shim over the v0.15 core; the per-sector
  secret path is already gated by `ct_sm4_xts_decrypt`, and the only new logic
  (sector-number → LE-128 tweak) is on public addresses. `regen-header` does
  **not** need to imply `sm4-xts` (two free-fn prototypes emit unconditionally;
  no new opaque struct types). MSRV stays 1.85.
- **The default-features build is byte-identical to 0.15.0.** The sector FFI is
  behind the opt-in `sm4-xts` feature; the three published crates' default
  builds are unchanged. Scope + decisions in
  [`docs/v0.16-scope.md`](docs/v0.16-scope.md) (Q16.1–Q16.12).

## [0.15.0] — 2026-05-28

SM4-XTS gains an **in-place multi-sector (disk) helper**. The v0.14
parser-fuzzing assurance harness — which landed on `main` without its own
release — ships in the same window. crates.io goes **0.13.0 → 0.15.0**:
`0.14.0` names the unpublished fuzzing cycle and is intentionally never
published (SemVer permits the gap).

### Added

- **SM4-XTS multi-sector helper** (opt-in `sm4-xts` feature):
  `mode_xts::{encrypt_sectors, decrypt_sectors}` encrypt/decrypt a contiguous run
  of equal-size disk sectors **in place** (`&mut [u8] -> Option<()>`), deriving
  sector `i`'s tweak as the **little-endian 128-bit** encoding of
  `start_sector + i` (the standard disk-XTS data-unit convention — owns the
  encoding the single-shot API left to the caller). Byte-identical to looping the
  single-shot `encrypt`/`decrypt` per sector with LE-128 tweaks (transitively
  OpenSSL `xts_standard=GB`-pinned). Whole-block sectors (no ciphertext
  stealing); ciphers built once and reused; reused scratch (no per-sector
  allocation). Single `None` for all validation (`sector_size` not a multiple of
  16 / outside `[16, 16 MiB]`; `buf.len()` not a whole multiple of `sector_size`;
  `Key1 == Key2`; sector-number overflow) with `buf` left untouched;
  `buf.len() == 0` is a vacuous `Some(())`. **Confidentiality only — no
  authentication.** **Pure-core: no new dependency, no new feature flag, no new
  SIMD, no new dudect target** (the existing `ct_sm4_xts_decrypt` covers the
  per-sector path). Scope + decisions in `docs/v0.15-scope.md` (Q15.1–Q15.12);
  C FFI deferred to v0.16.

### Added (assurance / infra — landed in the v0.14 cycle, no separate release)

- **Parser fuzzing (v0.14).** A `cargo-fuzz` (libFuzzer) harness in a new
  workspace-excluded `fuzz/` crate (nightly-only; never enters the published
  dependency graph), with **16 targets** over the full untrusted-input
  decode/decrypt surface of `gmcrypto-core`: PEM, PKCS#8 `decode` + PBES2
  `decrypt`, SPKI, SEC1, the DER `SEQUENCE { r, s }` signature, the low-level
  DER reader primitives, the GM/T 0009 SM2 DER ciphertext, raw SM2 ciphertext
  (`C1‖C3‖C2` + legacy), `Sm2PublicKey::from_sec1_bytes`, `sm2::decrypt`,
  `verify_with_id`, and the SM4-CBC/GCM/CCM/XTS decrypts. Each target proves the
  failure-mode invariant on adversarial bytes — no panic / no OOM / no hang —
  with cryptographically-valid committed seeds (`fuzz/seeds/`).
- **Nightly fuzz CI** (`.github/workflows/fuzz-nightly.yml`): a capped,
  `workflow_dispatch`-able `cargo-fuzz` sweep on the self-hosted runner with
  crash-artifact upload. Not a PR gate.
- `SECURITY.md` documents the fuzzing posture; `fuzz/README.md` is the local
  runbook. Scope + design in `docs/v0.14-scope.md` (Q14.1–Q14.12).

### Notes

- **crates.io skips `0.14.0`.** The v0.14 parser-fuzzing sweep found **zero
  crashes** across all 16 targets, so it merged as assurance/infra with no
  version bump and no publish (per `docs/v0.14-scope.md` Q14.11 — publishing
  byte-identical crypto is release noise). v0.15.0 — the next *code* change — is
  the next published version; `0.14.0` is never released.
- **The default-features build is byte-identical to 0.13.0.** The sector helper
  is behind the opt-in `sm4-xts` feature; the three published crates' default
  builds are unchanged.
- The fuzz crate is **not** subject to MSRV 1.85 (nightly-only) and is excluded
  from `cargo deny` (its `libfuzzer-sys` / `arbitrary` deps are not in the
  published graph).

## [0.13.0] — 2026-05-24

v0.13.0 exposes the v0.12 **SM4-XTS** core through the `gmcrypto-c` C ABI —
the deferred FFI half of v0.12 (the v0.8-core → v0.10-FFI cadence) — behind a
new forwarding `sm4-xts` feature on `gmcrypto-c`. **Additive only; no public
API breakage, no new dependency.** The default-features build of both crates is
byte-unchanged. Scope + design rationale in `docs/v0.13-scope.md`
(Q13.1–Q13.12).

### Added

- **C ABI for SM4-XTS** (behind the `gmcrypto-c` `sm4-xts` feature =
  `["gmcrypto-core/sm4-xts"]`, forwarding — no new transitive dependency):
  - `gmcrypto_sm4_xts_encrypt` / `gmcrypto_sm4_xts_decrypt` — single-shot,
    mirroring the single-shot SM4-GCM shape minus nonce/AAD/tag: 32-byte key
    (`Key1 ‖ Key2`), 16-byte raw tweak, `data` ptr+len → length-preserving
    output via the `(out, out_capacity, out_actual_len)` convention. Byte-
    identical to `gmcrypto_core::sm4::mode_xts`. **Confidentiality only — no
    authentication tag.**
  - `GMCRYPTO_SM4_XTS_KEY_SIZE` (= 32) constant in the header (always-on).
  - Single `GMCRYPTO_ERR` failure mode (`data_len` ∉ `[16, 16 MiB]`,
    `Key1 == Key2`, null pointer, or buffer too small — in which case
    `*out_actual_len` receives the required length), per the failure-mode
    invariant.
  - 5 new `c_smoke` Rust-equivalence tests (whole-block + CTS equivalence vs
    core + round-trip; short / weak-key / small-buffer → `GMCRYPTO_ERR`).
  - Doc-only C example `crates/gmcrypto-c/examples/sm4_xts_sector.c` (512-byte
    sector round-trip, sector number as the tweak).
  - Regenerated `include/gmcrypto.h` (additions only; `regen-header` did **not**
    need to imply `sm4-xts` — cbindgen emits free-function prototypes + the
    always-on `#define` from source regardless of cfg, unlike v0.10's cfg-gated
    opaque streaming-handle structs).

### Notes

- No new `gmcrypto-core` API, no new dudect target (the FFI is a thin shim;
  the core path is already gated by `ct_sm4_xts_decrypt` from v0.12). MSRV
  stays 1.85.

## [0.12.0] — 2026-05-23

v0.12.0 adds **SM4-XTS** — a tweakable block-cipher mode for disk/sector
encryption (GB/T 17964-2021, GM-T OID `1.2.156.10197.1.104.10`) — behind the
new opt-in `sm4-xts` feature. Single-shot, **full ciphertext stealing**,
byte-identical to OpenSSL 3.x EVP `SM4-XTS` (`xts_standard=GB`). **Default-features
users are unaffected** — additive, no API or behavior change, no new dependency.
Scope + design rationale in `docs/v0.12-scope.md` (Q12.1–Q12.13); KAT sourcing
in `docs/v0.12-xts-kat-sourcing.md`.

### Added

- **SM4-XTS single-shot mode** (`sm4::mode_xts::{encrypt, decrypt}`,
  `sm4::mode_xts::XTS_KEY_SIZE`) behind the opt-in `sm4-xts` feature:
  - GB/T 17964-2021 (**not** IEEE 1619 — the two differ in the GF(2¹²⁸) tweak
    doubling; GB uses the bit-reflected / GHASH-style convention). Byte-identical
    to OpenSSL 3.x EVP `SM4-XTS` with `xts_standard=GB`, validated by KAT across
    16/32/48/64 B whole-block and 17/20/31 B ciphertext-stealing lengths.
  - 32-byte key (`Key1 ‖ Key2`) + raw 16-byte tweak; data units of any length
    in `[16 B, 16 MiB]` (the NIST SP 800-38E 2²⁰-block ceiling). Single `None`
    failure mode (`len` out of range or `Key1 == Key2`).
  - **Confidentiality only — no authentication.** Callers needing integrity use
    an AEAD mode (GCM/CCM). The per-data-unit tweak-uniqueness contract is the
    caller's responsibility.
  - Pure `gmcrypto-core` — **no new dependency** (the α-doubling is a trivial
    bit-reflected multiply-by-x, not GHASH); the whole-block bulk rides the
    `Sm4Cipher::encrypt_blocks` batch API and picks up the SIMD fanout under
    `sm4-bitsliced-simd`. Constant-time tweak doubling (masked carry) +
    `subtle` weak-key compare.
  - New dudect target `ct_sm4_xts_decrypt` (cfg-gated on `sm4-xts`, gated at a
    CTS data-unit length, `|tau| < 0.20`).

### Fixed

- **CI dudect feature-conditional gates now actually fire.** `MATRIX_FEATURES`
  was `env`-scoped to the bench step only, so the "Parse and gate" step saw an
  empty value and the `sm4-bitsliced-simd` / `sm4-aead` / `sm4-xts` conditional
  `|tau|` gates never applied. Re-declared on the parse step in both dudect
  workflows (latent since v0.5/v0.8).

### Deferred

- **C FFI for SM4-XTS** (`gmcrypto_sm4_xts_*`) — to v0.13 (the v0.8 AEAD-core
  precedent: land the Rust core, let the API soak, add the C ABI next cycle).

## [0.11.0] — 2026-05-23

v0.11.0 modernizes the opt-in RustCrypto trait fit, migrating from
`digest 0.10` / `cipher 0.4` to `digest 0.11` / `cipher 0.5` (the
`crypto-common 0.2` / `hybrid-array` generation). **Default-features users are
unaffected** — no API or behavior change, and every SM2 / SM3 / SM4 / HMAC /
AEAD output is byte-identical (validated against the full KAT suite + gmssl
3.1.1 interop). Scope + design rationale in `docs/v0.11-scope.md`
(Q11.1–Q11.11).

### Changed

- **RustCrypto trait fit migrated to `digest 0.11` / `cipher 0.5`** (behind the
  opt-in `digest-traits` / `cipher-traits` features). The `cipher` block
  backend was reshaped to cipher 0.5's separate
  `BlockCipherEncBackend` / `BlockCipherDecBackend` traits; arrays moved from
  `generic-array` to `hybrid-array`.
  - **BREAKING (trait-fit consumers only):** code that enabled
    `digest-traits` / `cipher-traits` and composed `gmcrypto`'s impls against
    `digest 0.10` / `cipher 0.4` must bump its own `digest` / `cipher` deps to
    the `0.11` / `0.5` line. Two concrete shifts: (1) HMAC construction via the
    `Mac` trait moves to `digest::KeyInit::new_from_slice` — `digest 0.11`'s
    `Mac` no longer carries `KeyInit`; (2) the `cipher` block traits renamed
    `BlockEncrypt` / `BlockDecrypt` → `BlockCipherEncrypt` /
    `BlockCipherDecrypt`.
  - **Default-features users are unaffected** — `generic-array` /
    `hybrid-array` never enter the default dep graph.
- Feature-flag names unchanged (`digest-traits` / `cipher-traits`); only the
  underlying pinned versions move.

### Notes

- MSRV stays **1.85** — the whole new dep line (`digest 0.11.3`,
  `cipher 0.5.2`, `crypto-common 0.2.2`, `inout 0.2.2`, `hybrid-array 0.4.x`)
  declares `rust-version 1.85`.
- The RustCrypto `aead 0.6` trait fit remains deferred (still `0.6.0-rc.10`);
  v0.11 lands the `crypto-common 0.2` line it will require, shrinking that
  future work to a small delta.

## [0.10.0] — 2026-05-21

v0.10.0 cashes in the streaming AEAD FFI that v0.9 deferred (Q9.6): the
v0.9 incremental-input buffered SM4-GCM encryptor/decryptor are now
reachable from C / C++ / Go / Zig / Python. **No public API breakage** —
entirely additive behind the existing `sm4-aead` feature; v0.9.0 callers
can `cargo update` without migration. Scope + design rationale in
`docs/v0.10-scope.md` (Q10.1–Q10.11).

### Added

- **Streaming AEAD FFI for SM4-GCM** (`gmcrypto-c`, behind `sm4-aead`) —
  9 new symbols + 2 opaque handle types, mirroring the v0.5 CBC-streaming
  lifecycle:
  - `gmcrypto_sm4_gcm_encryptor_t` — output-streaming:
    `gmcrypto_sm4_gcm_encryptor_{new, update, finalize,
    finalize_with_tag_len, free}`. Each `update` emits its chunk's
    ciphertext; `finalize` emits the 16-byte tag (or a truncated tag).
  - `gmcrypto_sm4_gcm_decryptor_t` — input-incremental / output-buffered
    (commit-on-verify): `gmcrypto_sm4_gcm_decryptor_{new, update,
    finalize_verify, free}`. `update` emits **nothing**;
    `finalize_verify` releases the full plaintext only after a
    constant-time tag check — the AEAD chosen-ciphertext-distinguisher
    defense, carried across the C boundary.
  - `_finalize*` consume and free the handle; `_free` is the abort path.
    Single `GMCRYPTO_ERR` on every failure (no tag-/length-oracle).
  - C example: `crates/gmcrypto-c/examples/sm4_gcm_streaming.c`.

### Changed

- `gmcrypto-c`'s `regen-header` feature now implies `sm4-aead`. cbindgen
  drops cfg-gated opaque struct types when the feature is inactive
  (unlike the v0.9 primitive-only single-shot AEAD functions, which
  appear unconditionally), so the header is only complete + deterministic
  when `sm4-aead` is active during regen. Tying it to `regen-header`
  keeps the documented regen command and the CI drift gate producing the
  full, stable header.

### Notes

- No new `gmcrypto-core` API; no new dudect target (the FFI is a thin
  wrapper over the v0.9 `ct_sm4_gcm_decrypt_buffered`-gated path).
- Streaming **CCM** FFI and the RustCrypto `aead` trait fit remain
  deferred (`aead` still `0.6.0-rc.10`); see `docs/v0.10-scope.md` §5.

## [0.9.0] — 2026-05-17

v0.9.0 extends the v0.8 AEAD core with the three items v0.8 explicitly
deferred: **GCM tag-length parameterization**, **incremental-input
buffered SM4-GCM** (chunk-at-a-time input), and **single-shot AEAD C
FFI**. **No public API breakage** — entirely additive behind the
existing `sm4-aead` feature flag; v0.8.0 callers can `cargo update`
without migration. Scope + design rationale in `docs/v0.9-scope.md`
(Q9.1–Q9.10, codex-reviewed).

**Terminology.** The streaming GCM types are deliberately named
"incremental-input buffered" — NOT "streaming". The encryptor is
output-streaming (each `update` emits its chunk's ciphertext); the
decryptor is input-incremental but output-BUFFERED — it releases
plaintext only after the tag verifies (commit-on-verify), the AEAD
chosen-ciphertext-distinguisher defense. RustCrypto's segmented STREAM
construction (`aead::stream`) is a distinct primitive and is not what
this ships.

**Hard contract validated.** `Sm4GcmEncryptor` / `Sm4GcmDecryptor`
driven with arbitrary input chunking reproduce the single-shot
`mode_gcm::encrypt` / `decrypt` output byte-for-byte (differential KAT
across chunk sizes `{1,7,15,16,17,31,32,33,100,full}` + non-12-byte
nonce). Truncated tags are `MSB_t(full_tag)` per NIST SP 800-38D
§5.2.1.2, anchored on the gmssl-validated full tag.

**Deferred to v0.10** (per `docs/v0.9-scope.md` §5/§6): CCM
incremental input (CBC-MAC needs total length up-front), streaming
AEAD FFI (ABI permanence before the Rust API settles), RustCrypto
`aead` trait fit (upstream still on `0.6.0-rc`), pinned dudect runner,
AVX-512 `sbox_x64`, SM4-XTS, Argon2-with-SM3.

### Added

- `gmcrypto-core::sm4::GcmTagLen` — validated GCM tag-length newtype.
  `GcmTagLen::new(usize) -> Option<Self>` accepts `{4, 8, 12, 13, 14,
  15, 16}` bytes (NIST SP 800-38D §5.2.1.2); `as_usize()`. Centralizes
  the valid-length policy (single `None` failure mode).
- `gmcrypto-core::sm4::mode_gcm::encrypt_with_tag_len(key, nonce, aad,
  pt, tag_len) -> (Vec<u8>, Vec<u8>)` and `decrypt_with_tag_len(key,
  nonce, aad, ct, tag) -> Option<Vec<u8>>` (tag length inferred from
  `tag.len()`, validated). Ciphertext byte-identical to `encrypt`;
  only the tag is truncated. Fixed-16-byte `encrypt` / `decrypt`
  unchanged.
- `gmcrypto-core::sm4::gcm_streaming::Sm4GcmEncryptor` — output-
  streaming SM4-GCM. `new(key, nonce, aad)`, `update(chunk) ->
  Option<Vec<u8>>` (emits ciphertext; `None` once the cumulative
  plaintext would exceed the NIST §5.2.1.1 ceiling `2^36 − 32` bytes,
  then poisoned), `finalize() -> [u8; 16]`,
  `finalize_with_tag_len(GcmTagLen) -> Vec<u8>`.
- `gmcrypto-core::sm4::gcm_streaming::Sm4GcmDecryptor` — input-
  incremental, output-buffered SM4-GCM. `new(key, nonce, aad)`,
  `update(chunk)` (buffers ciphertext + folds GHASH; no plaintext
  emitted), `finalize_verify(tag) -> Option<Vec<u8>>` (constant-time
  tag compare; releases plaintext only on success). Tag length
  inferred from `tag.len()`. Re-exported at `sm4::`.
- 6 single-shot AEAD C FFI entry points in `gmcrypto-c` behind a new
  forwarding `sm4-aead` feature: `gmcrypto_sm4_gcm_encrypt` /
  `_decrypt` / `_encrypt_with_tag_len` / `_decrypt_with_tag_len` and
  `gmcrypto_sm4_ccm_encrypt` / `_decrypt`. Every error path returns
  `GMCRYPTO_ERR` (single failure code). Streaming AEAD FFI deferred to
  v0.10.
- New dudect target `ct_sm4_gcm_decrypt_buffered` in
  `gmcrypto-core/benches/timing_leaks.rs`, cfg-gated on `sm4-aead`.
  Class-split by master key; drives `Sm4GcmDecryptor` in two chunks.
  Same `|tau| < 0.20` gate. 5K-sample local smoke on aarch64:
  `|τ| ≈ 0.029`.

### Changed

- `gmcrypto-core`'s `mode_gcm` module docstring "Tag length" section
  now documents the parameterized variants.
- `mode_gcm::{inc32, derive_j0}` widened from private to `pub(super)`
  so `gcm_streaming` can reuse them.
- Workspace version `0.8.0` → `0.9.0`; `gmcrypto-c` → `gmcrypto-core`
  and `gmcrypto-core` → `gmcrypto-simd` path-dep versions bumped to
  `0.9`.

### Retrospective

| Version | Theme |
|---|---|
| v0.5.0 | SIMD scaffolding (transparent delegate) |
| v0.5.1 | AVX2 `sbox_x8` + runtime detect |
| v0.6.0 | `sbox_x32` / `sbox_x16` + CBC-decrypt fanout |
| v0.7.0 | Cipher modes (batch API + SM4-CTR + AEAD scope doc) |
| v0.8.0 | AEAD core (GHASH + SM4-GCM + SM4-CCM single-shot) |
| **v0.9.0** | **AEAD ergonomics (tag-len param + incremental-input buffered GCM + single-shot AEAD FFI)** |

## [0.8.0] — 2026-05-15

v0.8.0 lands the **AEAD core** that v0.7's public batch API and
SM4-CTR were designed to enable: SM4-GCM and SM4-CCM single-shot,
plus a constant-time GHASH primitive in `gmcrypto-simd` (CLMUL on
`x86_64` / NEON `pmull` on `aarch64` / software Karatsuba
fallback). **No public API breakage** — entirely additive behind
the new opt-in `sm4-aead` feature flag; v0.7.0 callers can `cargo
update` without migration.

**Hard contract validated.** SM4-GCM is byte-identical to gmssl
3.1.1 `sm4 -gcm` across the v0.8 W2 KAT scenarios + bidirectional
interop. SM4-CCM is byte-identical to OpenSSL 3.x EVP `SM4-CCM`
(OID `1.2.156.10197.1.104.9`) across 8 W3 KAT scenarios spanning
`nonce_len ∈ {7, 12, 13}`, `tag_len ∈ {4, 10, 16}`, empty PT,
empty AAD, long AAD crossing block boundary. gmssl 3.1.1 doesn't
ship `sm4 -ccm` so the CCM interop oracle comes from OpenSSL
EVP (see `docs/v0.8-ccm-kat-sourcing.md` for the W0 provenance
deliverable + harness source).

**Throughput shape.** GHASH dispatches to hardware CLMUL/PMULL64
when the host CPU supports it (Intel Westmere+ / AMD Bulldozer+ /
Apple Silicon / most modern ARM server / mobile chips); falls
back to constant-time software Karatsuba on other targets. SM4-GCM
and SM4-CCM's CTR layers ride `Sm4Cipher::encrypt_blocks` (v0.7
W1) so SIMD fanout under `sm4-bitsliced-simd` carries through. CCM's
CBC-MAC pass is sequential by spec — block-by-block.

### Added

- `gmcrypto-simd::ghash::ghash_mul(h, x) -> [u8; 16]` — public
  constant-time GHASH multiplication over `GF(2^128) /
  (x^128 + x^7 + x^2 + x + 1)`. Single dispatch entry point that
  selects at runtime between:
  - `ghash_mul_clmul` on `x86_64` (PCLMULQDQ + SSE2, runtime
    cpufeatures detect).
  - `ghash_mul_pmull` on `aarch64` (ARMv8.0 AES extension
    `vmull_p64`, runtime cpufeatures detect).
  - `ghash_mul_software` (bit-serial mask-XOR, available on every
    target; constant-time over both inputs).
- `gmcrypto-simd::has_pclmulqdq()` and `has_pmull()` runtime CPU
  feature checks (joining the existing `has_avx2()`).
- `gmcrypto-core::sm4::mode_gcm` behind the new `sm4-aead` feature
  flag — single-shot SM4-GCM AEAD per NIST SP 800-38D / GM/T 0009 /
  RFC 8998. `encrypt(key, nonce, aad, pt) -> (Vec<u8>, [u8; 16])`
  and `decrypt(key, nonce, aad, ct, tag) -> Option<Vec<u8>>`. Both
  12-byte canonical and arbitrary-length nonce paths supported.
  Tag length fixed at 128 bits in v0.8; parameterization deferred
  to v0.9.
- `gmcrypto-core::sm4::mode_ccm` behind the same `sm4-aead`
  feature flag — single-shot SM4-CCM AEAD per NIST SP 800-38C /
  RFC 3610 / GM/T 0009. `encrypt(key, nonce, aad, pt, tag_len) ->
  Option<Vec<u8>>` (output: `ct ‖ tag`) and `decrypt(key, nonce,
  aad, ct_with_tag, tag_len) -> Option<Vec<u8>>`. `tag_len ∈ {4,
  6, 8, 10, 12, 14, 16}` per spec, validated at API entry. `nonce.
  len() ∈ [7, 13]`. Pure-Rust CBC-MAC + CTR over the existing
  `Sm4Cipher` path — no GHASH.
- New feature flag `sm4-aead = ["dep:gmcrypto-simd"]` in
  `gmcrypto-core`. Default-off; additive on the default-features
  build.
- New dudect targets `ct_sm4_gcm_decrypt` and `ct_sm4_ccm_decrypt`
  in `gmcrypto-core/benches/timing_leaks.rs`, cfg-gated on
  `sm4-aead`. Same `|tau| < 0.20` gate as the rest of the SM4
  surface. 5K-sample local smoke on aarch64: GCM |τ|≈0.073, CCM
  |τ|≈0.063.
- New CI matrix slot `sm4-bitsliced-simd,sm4-aead` in both
  `dudect-pr.yml` and `dudect-nightly.yml` exercises the
  most-demanding cipher-stack combination. The 10K-sample PR
  smoke and 100K-sample nightly budgets both gate the new
  targets at `|τ| < 0.20`.
- `docs/v0.7-aead-scope.md` Q8.4 — back-reference to v0.8 W0
  resolution.
- `docs/v0.8-ccm-kat-sourcing.md` (v0.8 W0) — sourcing decision
  for SM4-CCM KAT vectors (OpenSSL 3.x EVP `SM4-CCM`), ~80-line
  C harness source, parametric-coverage matrix, three-way
  cross-validation plan.
- `crates/gmcrypto-core/tests/data/sm4_ccm_oracle.c` — the
  committed C harness with build/run recipe in
  `crates/gmcrypto-core/tests/data/README.md`.
- gmssl interop tests: `gmssl_sm4_gcm_encrypt_them_decrypt_us`
  and `gmssl_sm4_gcm_encrypt_us_decrypt_them` in
  `crates/gmcrypto-core/tests/interop_gmssl.rs` (cfg-gated on
  `sm4-aead`; gated on `GMCRYPTO_GMSSL=1`).

### Changed

- `gmcrypto-simd/Cargo.toml`: `cpufeatures` is now pulled in on
  `aarch64` too (was `x86_64`-only). Plain NEON stays compile-time
  baseline on `aarch64` per Q5.12 / Q6.3; the new `cpufeatures`
  dep enables runtime detection of the ARMv8.0 AES extension for
  PMULL64.
- Workspace version `0.7.0 → 0.8.0`; `gmcrypto-simd` and
  `gmcrypto-core` path-dep version pins updated accordingly.

### Scope retrospective

The v0.5–v0.8 arc — the "throughput-win + AEAD" four-version
sequence — has now landed in full:

| Version | Date       | Headline |
|---------|------------|----------|
| 0.5.0   | 2026-05-12 | W4 phase 1 scaffolding (transparent delegate) |
| 0.5.1   | 2026-05-13 | W4 phase 2 (AVX2 `sbox_x8`) |
| 0.6.0   | 2026-05-14 | W4 phase 3 + W6 (`sbox_x32` + `sbox_x16` + CBC-decrypt fanout) |
| 0.7.0   | 2026-05-14 | Cipher modes (public batch API + SM4-CTR + AEAD scope doc) |
| 0.8.0   | 2026-05-15 | AEAD (SM4-GCM + SM4-CCM + GHASH primitive) |

The v0.8 substrate (`Sm4Cipher::encrypt_blocks` + `gmcrypto-simd::
ghash::ghash_mul`) is now in place for v0.9's streaming AEAD work.
See `docs/v0.7-aead-scope.md` Q9.x candidate Q-list for the
next-version setup.

---

## [0.7.0] — 2026-05-14

v0.7.0 lands the **cipher-mode surface expansion** that v0.6's
SIMD-fanout machinery was designed to enable: SM4-CTR (single-shot
and streaming) plus the public length-flexible batch API on
`Sm4Cipher`. The AEAD scope doc for v0.8 ships alongside. **No
public API breakage** — purely additive surface; v0.6.0 callers
can `cargo update` without migration.

**Throughput shape.** SM4-CTR's keystream generation drives
`Sm4Cipher::encrypt_blocks` (W1 — newly public, length-flexible)
which internally chunks into `SIMD_BATCH` and routes through the
v0.6 W6 `crypt_batch_x8` / `crypt_batch_x4` helpers under
`sm4-bitsliced-simd`. CTR-encrypt of N blocks fans out as N/8
AVX2 batches on `x86_64` (or N/4 NEON batches on `aarch64`) plus
a per-block tail. Criterion benches deferred until v0.8 can
include AEAD throughput numbers in the same sweep.

### Added

- `Sm4Cipher::encrypt_blocks(&mut [[u8; 16]])` — public,
  length-flexible batched-encrypt. Internally chunks into
  `SIMD_BATCH` (8 on `x86_64` AVX2, 4 on `aarch64` NEON,
  1 elsewhere under `sm4-bitsliced-simd`; per-block loop
  without the feature). Tail handled per-block. Byte-identical
  to N calls into `Sm4Cipher::encrypt_block` — verified
  exhaustively in `tests/sm4_batch_api.rs` at every length
  0..=33. (PR [#40](https://github.com/frankxue831/gm-crypto-rs/pull/40), v0.7 W1.)
- `Sm4Cipher::decrypt_blocks(&mut [[u8; 16]])` — symmetric
  counterpart of `encrypt_blocks`. (PR [#40](https://github.com/frankxue831/gm-crypto-rs/pull/40), v0.7 W1.)
- `sm4::mode_ctr::encrypt(key, counter, plaintext) -> Vec<u8>` —
  GM/T 0002-2012 §5.4 / NIST SP 800-38A §6.5 single-shot
  SM4-CTR. Counter encoded big-endian, per-block keystream is
  `SM4_E(key, counter + i)` for `i = 0..N-1`, BE add, wrap at
  `2^128`. No padding; output length == input length. Module
  docstring documents the counter contract (unique-per-key, not
  unpredictable — opposite of CBC IV) and the no-authenticity
  caveat. (PR [#41](https://github.com/frankxue831/gm-crypto-rs/pull/41), v0.7 W2.)
- `sm4::mode_ctr::decrypt(key, counter, ciphertext) -> Vec<u8>` —
  CTR is its own inverse; byte-identical to `encrypt`. Both
  names exist as a readability affordance. (PR [#41](https://github.com/frankxue831/gm-crypto-rs/pull/41), v0.7 W2.)
- `sm4::ctr_streaming::Sm4CtrCipher` — streaming counterpart to
  `mode_ctr`. Single struct serves both encrypt and decrypt
  (CTR is symmetric). State machine: 16-byte leftover-keystream
  buffer + position cursor in 0..=16 handles unaligned chunk
  boundaries; the aligned middle of each `update()` routes
  through `Sm4Cipher::encrypt_blocks` for SIMD fanout. Re-exported
  as `sm4::Sm4CtrCipher`. (PR [#42](https://github.com/frankxue831/gm-crypto-rs/pull/42), v0.7 W3.)
- Dudect target `ct_sm4_ctr_encrypt` — class-split by master
  key bytes; fixed counter + fixed 256-byte plaintext. Runs
  under all three feature matrix entries (default linear-scan /
  `sm4-bitsliced` / `sm4-bitsliced-simd`). Gate: `|tau| < 0.20`.
  (PR [#42](https://github.com/frankxue831/gm-crypto-rs/pull/42), v0.7 W3.)
- `docs/v0.7-aead-scope.md` — design cycle scope doc for the
  v0.8 SM4-GCM + SM4-CCM implementation. Q8.1–Q8.8 sign-off list
  with provisional answers, hard-contract checklist, v0.9
  candidate Q-list. No code; pure design doc.
  (PR [#43](https://github.com/frankxue831/gm-crypto-rs/pull/43), v0.7 W4.)

### Changed

- `gmcrypto-core` workspace version: `0.6.0` → `0.7.0`.
- `gmcrypto-simd` workspace version: `0.6.0` → `0.7.0`.
- `gmcrypto-c` workspace version: `0.6.0` → `0.7.0`.
- `gmcrypto-core/Cargo.toml`: `gmcrypto-simd` path-dep pin
  `version = "0.6"` → `"0.7"`.
- `gmcrypto-c/Cargo.toml`: `gmcrypto-core` path-dep pin
  `version = "0.6"` → `"0.7"`.

### Retrospective: v0.5 → v0.7

The W4 SIMD milestone (closed in v0.6 as the "throughput-win
release") was scoped against a multi-version arc:

| version | landed | shape |
|---|---|---|
| v0.5.0 (W4 phase 1) | 2026-05-13 | Scaffolding: feature flag, dispatch path, dudect target, CI matrix entry — transparent delegate to v0.4 single-block bitslice. |
| v0.5.1 (W4 phase 2) | 2026-05-14 | AVX2 8-way `sbox_x8` in new sibling crate `gmcrypto-simd`; runtime CPU detect via `cpufeatures`; silent fallback. |
| v0.6.0 (W4 phase 3 / W6) | 2026-05-14 | `sbox_x32` (AVX2 32-byte full-width) + `sbox_x16` (NEON 4-way, compile-time baseline on `aarch64`) + `Sm4CbcDecryptor::process_chunk` SIMD fanout. |
| v0.7.0 (cipher modes) | 2026-05-14 | Public batch API + SM4-CTR (single-shot + streaming). First version where the v0.6 SIMD machinery is **directly callable** from user code outside the CBC-decrypt internal path. |

v0.7 is the first version where the throughput win reaches a
generic mode rather than a single internal CBC-decrypt path.
v0.8 (AEAD) extends that to authenticated modes; v0.9+ continues
through streaming AEAD, AVX-512, and trait-fit migration.

### Hard-contract carryover

- `unsafe_code = "forbid"` on `gmcrypto-core` — unchanged. SIMD
  intrinsics stay quarantined in `gmcrypto-simd`.
- `no_std` + `alloc` only inside `gmcrypto-core` — unchanged.
- Failure-mode invariant — unchanged. `mode_ctr::decrypt`
  returns `Vec<u8>` (cannot fail); AEAD's `Option<Vec<u8>>`
  lands in v0.8 per `docs/v0.7-aead-scope.md` Q8.5.
- MSRV 1.85, edition 2024 — unchanged.

## [0.6.0] — 2026-05-14

v0.6.0 lands **W6** from `docs/v0.6-scope.md`: multi-block SIMD
fanout for SM4-CBC decryption, plus the NEON 4-way bitsliced
backend on `aarch64`. **This is the throughput-win release** —
the W4 SIMD milestone formally closes (phases 1, 2, and 3 all
shipped). No public Rust API changes; no breaking changes; v0.5.1
callers can `cargo update` without migration.

**Throughput shape.** Under `--features sm4-bitsliced-simd`,
`Sm4CbcDecryptor::process_chunk` now batches ciphertext blocks
through the packed S-box: 8 blocks per call on `x86_64` (AVX2,
runtime-detected) and 4 blocks per call on `aarch64` (NEON,
compile-time baseline). Per round of the SM4 decrypt, all
batched blocks' `tau` inputs (32 bytes on AVX2, 16 on NEON) pack
into one SIMD register and run through the new packed S-box in
a single call — 32× fewer SIMD dispatches per 8-block batch than
v0.5.1 would do. Single-block decrypt and CBC encrypt are
unchanged (CBC chain-of-blocks defeats per-block SIMD packing
for encryption; Q5.10 decision unchanged).

### Added

- `gmcrypto-simd::sm4::sbox_x32::sbox_x32(&[u8; 32]) -> [u8; 32]`
  (PR [#35](https://github.com/frankxue831/gm-crypto-rs/pull/35),
  Q6.1 + Q6.2). AVX2 byte-parallel S-box across the full
  256-bit `__m256i`. Runtime-detected via `cpufeatures`; silent
  scalar fallback on non-AVX2 x86_64 (32 sequential `sbox_byte`
  calls — codex flag #1: not slower than scalar bitslice).
- `gmcrypto-simd::sm4::sbox_x16::sbox_x16(&[u8; 16]) -> [u8; 16]`
  (PR #35, Q6.3). NEON byte-parallel S-box across `uint8x16_t`.
  **Compile-time baseline on `aarch64`** (Q5.12 + Q6.3); no
  runtime detect. Scalar fallback for non-aarch64 targets.
- Private `gmcrypto-simd::sm4::neon` module with byte-parallel
  primitives (`gf_mul`, `gf_inv`, `affine_a`, `parity`,
  `sbox_round`, `sbox_x16_impl`). NEON's native byte-wise shifts
  (`vshlq_n_u8` / `vshrq_n_u8`) mean no inter-byte bleed, so the
  gate sequence is cleaner than the AVX2 equivalent.
- `Sm4CbcDecryptor::process_chunk` SIMD fanout
  (PR [#36](https://github.com/frankxue831/gm-crypto-rs/pull/36),
  Q5.10). **No new public Rust surface** — the feature flag
  swaps the underlying inner loop; `Sm4CbcDecryptor`'s
  buffer-back-by-one invariant is preserved exactly (codex's
  phase 3 design flag #2). Internal helpers:
  `pub(crate) fn decrypt_batch` in `cbc_streaming.rs` and
  `pub(super) fn Sm4Cipher::decrypt_blocks_simd` +
  `crypt_batch_x8` / `crypt_batch_x4` free functions in
  `cipher.rs`. Behavior is byte-identical to N sequential
  `decrypt_block` calls.
- New dudect target `ct_sm4_cbc_decrypt_fanout`
  (Q6.7) cfg-gated on `sm4-bitsliced-simd`. Class-split by
  master key (both classes' ciphertexts are valid encrypts
  under their own keys, so both decrypt paths share identical
  control flow). Gate `|tau| < 0.20` matching the rest of the
  SM4 surface. PR-smoke + nightly matrices add the entry under
  the `sm4-bitsliced-simd` feature.
- Three new chunk-boundary tests in `cbc_streaming::tests`:
  `cbc_decrypt_simd_batch_boundary_sweep` (8 block-counts
  around the SIMD batch size: `0, 1, N-1, N, N+1, 2N-1, 2N,
  2N+1`); `cbc_decrypt_simd_chunked_update_sweep` (9 chunk
  sizes); `cbc_decrypt_simd_take_output_preserves_held_back`.
  Per codex's phase 3 design flag #3.
- Exhaustive lane-position-shifted SIMD tests
  `crates/gmcrypto-simd/tests/lane_position_x32.rs` (8192
  cases: 256 input bytes × 32 lane positions) and
  `lane_position_x16.rs` (4096 cases: 256 × 16) per Q6.8 +
  codex's phase 3 flag #4 — lane-permutation bugs are the easy
  miss in `x32` / `x16`.

### Changed

- Refactor in `gmcrypto-simd` (PR #35): scalar bitslice
  primitives extracted to `sm4/scalar.rs` (private module);
  AVX2 byte-parallel primitives extracted to `sm4/avx2.rs`
  (shared between `sbox_x8` and the new `sbox_x32`). NEON
  primitives in new `sm4/neon.rs`. `sbox_x8.rs` slimmed to
  dispatch + AVX2 entry using the shared primitives. **Public
  surface of `gmcrypto-simd` unchanged for the `sbox_x8` path**
  (v0.5.1 callers see the same API); two new entries added.
- `gmcrypto-simd` gains a crate-level `#![allow(unsafe_code)]`
  in `src/lib.rs` with a comment block mirroring
  `gmcrypto-c/src/lib.rs`'s pattern. The Cargo.toml `[lints.rust]
  unsafe_code = "warn"` stays as intent marker; the crate-level
  allow keeps per-decl review noise off the critical path. Every
  `unsafe` block / fn carries a `// SAFETY:` comment naming the
  architectural / runtime-detect precondition. `gmcrypto-core`
  itself stays `unsafe_code = "forbid"`.

### Posture (unchanged from v0.5.1)

- `unsafe_code = "forbid"` on `gmcrypto-core`. Exceptions
  (`unsafe_code = "warn"`, `// SAFETY:` comment per `unsafe`
  block): `gmcrypto-c` (FFI shim), `gmcrypto-simd` (SIMD
  intrinsic backend).
- `no_std + alloc` only inside `crates/gmcrypto-core/src/` and
  `crates/gmcrypto-simd/src/`.
- MSRV 1.85, edition 2024. Constant-time discipline on all
  secret-touching paths. Failure-mode invariant unchanged.

### W4 milestone retrospective

v0.5 W4 originally split into three phases under one scope:
SIMD-packed bitsliced SM4. **All three phases now shipped:**

| Phase | Version | Content |
|---|---|---|
| Phase 1 | v0.5.0 | `sm4-bitsliced-simd` feature flag + transparent delegate to v0.4 single-block bitslice. Scaffolding. No SIMD intrinsics. |
| Phase 2 | v0.5.1 | New `gmcrypto-simd` sibling crate; AVX2 8-way packed S-box backend (`sbox_x8`) wired into `Sm4Cipher::tau` per-byte dispatch (7 wasted lanes per call). Throughput matches v0.4 single-block. |
| Phase 3 | **v0.6.0** | NEON 4-way path (`sbox_x16`); 32-byte AVX2 packed S-box (`sbox_x32`); `Sm4CbcDecryptor::process_chunk` SIMD fanout filling the lanes with real parallel data. Throughput win lands here. |

v0.7 candidate Q-list (from `docs/v0.6-scope.md` §8): pinned /
noise-isolated dudect runner; SM4-CTR; AEAD modes (SM4-GCM /
SM4-CCM); RustCrypto `digest = 0.11` / `cipher = 0.5` migration;
`wasm-bindgen-test` KAT runner; AVX-512 16-way; public batch API
on `Sm4Cipher`.

## [0.5.1] — 2026-05-14

v0.5.1 is a minor-additive patch on top of v0.5.0 (which shipped W4
**phase 1** scaffolding only). It closes the gap to **W4 phase 2**
— a real AVX2 8-way bitsliced SM4 S-box backend — and recalibrates
two dudect targets affected by an upstream GitHub Actions runner-
image change. No `gmcrypto-core` public API changes; no breaking
changes; v0.5.0 callers can `cargo update` without migration.

**Throughput note.** v0.5.1's AVX2 backend exists and is exercised
end-to-end (lane-equivalence test against the GB/T 32907-2016 §6.2
S-box table; dudect target `ct_sm4_encrypt_block_bitsliced_simd`
gated at `|tau| < 0.20` on CI's `ubuntu-24.04` AVX2 runner). It
does **not** yet batch real SM4-CBC decrypt blocks through the
packed S-box — `tau` dispatch still calls into the 8-way path
with the single input replicated across all 8 lanes, leaving 7
lanes wasted. **Production throughput on x86_64 with
`sm4-bitsliced-simd` enabled in v0.5.1 matches the v0.4 single-
block bitslice path** (and may trail it slightly on the AVX2 setup
cost per call). The real throughput win lands in W4 **phase 3**
(NEON 4-way on `aarch64` + `Sm4CbcDecryptor::process_chunk` SIMD
fanout per Q5.10), deferred to v0.5.2 or v0.6. Callers enabling
`sm4-bitsliced-simd` today pick up the phase 3 throughput when
it ships; the feature-flag name is stable across the full W4
rollout.

### Added

- **New crate `gmcrypto-simd`** (rlib-only, `unsafe_code = "warn"`,
  mirroring the established `gmcrypto-c` precedent) carrying an
  **AVX2 8-way packed bitsliced SM4 S-box** on `x86_64` with
  runtime CPU detection via
  [`cpufeatures`](https://crates.io/crates/cpufeatures) (no_std-OK,
  cached after first call) and silent scalar fallback on
  non-AVX2 hosts. The scalar path re-implements the v0.4 W3
  Boyar-Peralta Itoh-Tsujii gate sequence locally (~50 LOC)
  rather than widening the v0.4 module's `pub(crate)` visibility —
  sibling stays self-contained; lane-equivalence tests cross-check
  both paths against the public GB/T 32907-2016 §6.2 S-box table.
  `gmcrypto-core` keeps `unsafe_code = "forbid"` + `no_std`
  unchanged. The Q5.11 scope-doc addendum (in
  `docs/v0.5-scope.md`) records the architectural reset: the
  original `safe_arch` + `is_x86_feature_detected!` posture didn't
  compose with `forbid(unsafe_code)` + `no_std` on MSRV 1.85, so
  SIMD intrinsics live in the sibling crate behind `// SAFETY:`
  comments. Workspace member but NOT in `default-members` — same
  posture as `gmcrypto-c`.
- **W4 phase 2 `tau` dispatch wire-up.**
  `gmcrypto_core::sm4::sbox_bitsliced_simd::sbox` now calls into
  `gmcrypto_simd::sm4::sbox_x8::sbox_x8` instead of v0.5.0's
  transparent delegate. `tau` is unchanged at the call-site level;
  the routing under `cfg(feature = "sm4-bitsliced-simd")` now
  reaches the AVX2 path when the host CPU supports it (and the
  scalar bitslice otherwise). Phase 2's per-`tau` shape invokes the
  AVX2 path with the input replicated across all 8 lanes (7 wasted
  per call); see the throughput note in the section preamble.

### Changed

- **Dudect recalibration** — `ct_fn_invert` + `ct_fp_invert`
  demoted from the blocking allowlist after the 2026-05-12
  [GitHub `actions/runner-images`](https://github.com/actions/runner-images/releases)
  `ubuntu-24.04` update (image `20260413.86.1` → `20260512.134.1`,
  kernel `6.17.0-1010-azure` → `6.17.0-1013-azure`, Rust toolchain
  `1.94.1` → `1.95.0`) raised the empirical 100K noise floor on
  those two SM2 direct invert diagnostics from ~0.006 to
  intermittent [0.29–0.40], with same-commit pass/fail across
  consecutive nightly runs. PR-smoke: both targets now print as
  `TELEMETRY:` (non-blocking). Nightly: both targets gate at
  `|tau| ≥ 0.55` (gross-regression sentinel — the v0.1
  `crypto-bigint 0.6 ConstMontyForm::invert` regression at
  `|tau| ≈ 0.70` in isolation would still fire). New
  runner-environment-capture step printed in both workflows
  (`ImageVersion`, kernel, CPU model, governor, `rustc -Vv`).
  Full data + posture rationale in
  `docs/v0.5-dudect-recalibration.md`. Authoritative fix
  (pinned / noise-isolated dudect runner) deferred to a future
  scope doc. The CODE is unchanged from v0.2 baseline; the CI
  noise floor is the moving piece.

### Posture (unchanged from v0.5.0 except for the `gmcrypto-simd` addition)

- `unsafe_code = "forbid"` on `gmcrypto-core`. Exceptions
  (`unsafe_code = "warn"`, `// SAFETY:` comment per `unsafe` block):
  - `gmcrypto-c` — FFI shim (raw-pointer primitives).
  - **`gmcrypto-simd` (new in v0.5.1)** — SIMD intrinsic backend.
    `core::arch::*` intrinsics are all `unsafe fn` and
    `#[target_feature(enable = "...")] unsafe fn` is the only
    stable-Rust mechanism on MSRV 1.85 to combine runtime CPU
    dispatch with intrinsic calls. See `docs/v0.5-scope.md` Q5.11
    addendum.
- `no_std + alloc` only inside `crates/gmcrypto-core/src/` and
  `crates/gmcrypto-simd/src/`.
- MSRV 1.85, edition 2024. Constant-time discipline on all
  secret-touching paths. Failure-mode invariant unchanged.

## [0.5.0] — 2026-05-12

v0.5.0 lands two workstreams from `docs/v0.5-scope.md` — **W4 phase 1**
(SIMD-packed-bitsliced SM4 feature-flag scaffolding) and **W5 BREAKING**
(workspace-wide error type, `crypto_bigint::U256` escape hatch, `std`
feature removal). The C-ABI-completeness workstreams (W1 streaming
SM4-CBC FFI, W2 raw byte-concat SM2 ciphertext on the C ABI, W3
caller-supplied RNG callback on the C ABI) shipped earlier on `main`
during the v0.5 development window and roll into v0.5.0.

The original v0.5 scope also committed to **W4 phases 2 and 3** —
real AVX2 8-way and NEON 4-way bitsliced SIMD intrinsics, plus
`Sm4CbcDecryptor` SIMD fanout. Those phases are **deferred to v0.5.x
patch releases or v0.6** (see "Scope retrospective" below); the
`sm4-bitsliced-simd` feature flag in v0.5.0 transparently delegates
to the v0.4 single-block bitslice with no SIMD intrinsics. The
feature flag name is stable so callers enabling it in v0.5.0 will
transparently pick up the AVX2 / NEON fast paths when v0.5.x lands
them — no source change required.

### Changed — BREAKING (v0.5 W5)

- **Error-type unification (Q5.16).** All `Result`-returning public
  APIs in `gmcrypto-core` now use the new workspace-wide
  `gmcrypto_core::Error` enum (single `Failed` variant). The previous
  per-module enums (`sm2::SignError`, `sm2::EncryptError`,
  `sm2::DecryptError`) are **removed**; `pem::Error` and `pkcs8::Error`
  are now type aliases for the workspace-wide type. Module aliases
  `sm2::Error`, `pem::Error`, `pkcs8::Error` keep existing import
  paths working; callers matching on `SignError::Failed`,
  `EncryptError::Failed`, or `DecryptError::Failed` must migrate to
  `sm2::Error::Failed` (or `gmcrypto_core::Error::Failed`). The new
  type is `#[non_exhaustive]` so downstream **exhaustive** `match`
  arms must add a wildcard `_ => ...` (non-exhaustive's standard
  cross-crate behaviour); single-arm non-exhaustive matches and `if
  let pem::Error::Failed = _` callsites are unaffected. Failure
  semantics unchanged.
- **`Sm2PrivateKey::new(U256)` → `Sm2PrivateKey::from_scalar(U256)`
  under the new `crypto-bigint-scalar` feature flag (Q5.17).**
  Callers who don't want a transitive `crypto-bigint` dep should
  prefer the new always-on `Sm2PrivateKey::from_bytes_be(&[u8;
  32])` constructor. Migration recipe:
  ```text
  // Before v0.5:
  Sm2PrivateKey::new(d_u256)
  // After v0.5 (recommended — no crypto_bigint exposure):
  Sm2PrivateKey::from_bytes_be(&d_u256.to_be_bytes())
  // After v0.5 (with `crypto-bigint-scalar` enabled):
  Sm2PrivateKey::from_scalar(d_u256)
  ```
- **`Sm2PrivateKey::from_sec1_be` → `from_bytes_be`** (rename,
  always-on, SemVer-stable). Same `[1, n-2]` constant-time range
  check.
- **`Sm2PrivateKey::to_sec1_be` → `to_bytes_be`** (rename, always-on,
  **promoted from `#[doc(hidden)] pub` to SemVer-stable**). Caller
  is still responsible for zeroizing the returned `[u8; 32]`.
- **`std` Cargo feature flag removed (Q5.18).** It had been a no-op
  reservation since v0.3. Callers with `gmcrypto-core/std` in their
  feature list must remove the entry; no behavioural change. If a
  future v0.5.x ships a file-I/O helper, it will get a specific
  feature name like `std-file-io` rather than the generic `std`.

C ABI (`gmcrypto-c`) is unaffected — the failure path was already
`GMCRYPTO_FAILED` regardless of the Rust-side error type. FFI symbol
`gmcrypto_sm2_privkey_to_sec1_be` keeps its name for v0.4 → v0.5
C-side backcompat (the Rust implementation now calls the renamed
`to_bytes_be` internally).

### Added

- **`gmcrypto_core::Error`** — workspace-wide failure type with
  `Display` and `core::error::Error` impls. Single `Failed` variant
  (`#[non_exhaustive]`).
- **`Sm2PrivateKey::from_bytes_be(&[u8; 32]) -> CtOption<Self>`** —
  always-on, recommended public constructor. Same constant-time
  `[1, n-2]` range check as the renamed `from_scalar`.
- **`Sm2PrivateKey::to_bytes_be(&self) -> [u8; 32]`** — always-on,
  SemVer-stable promotion of v0.3's `#[doc(hidden)] pub fn
  to_sec1_be`.
- **`crypto-bigint-scalar` Cargo feature** — gates the public
  `Sm2PrivateKey::from_scalar(U256)`. Default-off.
- **v0.5 W4 phase 1** — `sm4-bitsliced-simd` opt-in feature flag
  scaffolding (Q5.10–Q5.15 in `docs/v0.5-scope.md`). Adds the new
  module `gmcrypto_core::sm4::sbox_bitsliced_simd` and wires it into
  `Sm4Cipher`'s `tau` dispatch under
  `cfg(feature = "sm4-bitsliced-simd")`. Phase 1 transparently
  delegates to the v0.4 single-block bitslice
  (`sm4::sbox_bitsliced::sbox`) — byte-identical output, identical
  timing profile. **No SIMD intrinsics in phase 1.** Phase 2 (W4
  phase-2 PR) replaces the inner body with AVX2 8-way bitsliced
  intrinsics on `x86_64` via the `safe_arch` crate (runtime CPU
  detection; silent fallback to single-block on non-AVX2 CPUs per
  Q5.13). Phase 3 adds NEON 4-way on `aarch64` and integrates the
  SIMD fast path into `Sm4CbcDecryptor` (Q5.10: CBC encryption
  stays single-block because of block-chain serialization).
  The feature-flag name is stable across all three phases; callers
  enabling `sm4-bitsliced-simd` in v0.5.0 transparently pick up the
  AVX2 / NEON fast paths as v0.5.x patch releases land. Default-off
  (Q5.15). Enabling `sm4-bitsliced-simd` also enables `sm4-bitsliced`.
- **dudect harness** — new target `ct_sm4_encrypt_block_bitsliced_simd`
  cfg-gated under `feature = "sm4-bitsliced-simd"`. Gates at
  `|tau| < 0.20` across all three phases of the W4 rollout (Q5.14).
  Both PR-smoke (10K samples) and nightly (100K samples) workflows
  add a third matrix entry under `features=sm4-bitsliced-simd`.
- **CI workflows** — `cargo test`, `cargo clippy`, MSRV build, and
  the dudect workflows all add `sm4-bitsliced-simd` to their feature
  matrices. The `cargo deny` opt-in-features pass extends to the new
  feature.
- **v0.5 W1 (gmcrypto-c)** — streaming SM4-CBC FFI surface. Adds
  `gmcrypto_sm4_cbc_encryptor_t` and `gmcrypto_sm4_cbc_decryptor_t`
  opaque types with 8 new entry points (new / update / finalize /
  free per direction). Buffer contract: `out_capacity ≥ pt_len + 16`.
  Wraps the v0.3 W5 streaming `Sm4Cbc{En,De}cryptor` shapes so C
  callers get the same streaming envelope Rust has. Closes the v0.4
  W4 Q4.16 deferral.
- **v0.5 W2 (gmcrypto-c)** — raw byte-concat SM2 ciphertext on the
  C ABI. Adds 3 entry points (`gmcrypto_sm2_encrypt_c1c3c2`,
  `gmcrypto_sm2_decrypt_c1c3c2`, `gmcrypto_sm2_decrypt_c1c2c3_legacy`).
  No `_c1c2c3_legacy` emit path — matches the gmcrypto-core surface
  (the legacy ordering is decrypt-only forever per the v0.3 W4
  decision; emitting it would propagate the legacy ordering). Closes
  the v0.4 W4 Q4.17 deferral.
- **v0.5 W3 (gmcrypto-c)** — caller-supplied RNG callback on the C
  ABI. Adds `gmcrypto_rng_callback` typedef +
  `gmcrypto_sm2_sign_with_rng` + `gmcrypto_sm2_encrypt_with_rng`.
  Existing `_sign` / `_encrypt` keep using `getrandom::SysRng`
  internally (additive surface). Callback failure collapses to
  `GMCRYPTO_FAILED`. Closes the v0.4 W4 Q4.18 deferral; opens the
  door for HSM / SDF / SKF RNG integrations.

### Scope retrospective

v0.5 originally committed to **W4 phase 2** (AVX2 8-way intrinsic
implementation) and **W4 phase 3** (NEON 4-way + `Sm4CbcDecryptor`
SIMD fanout). Both phases are deferred to v0.5.x patch releases or
v0.6.

Rationale: implementing multi-block SIMD-packed SM4 bit-slicing is a
multi-week R&D effort (no audited public Rust reference; needs
original bit-transposition design + cross-platform AVX2 / NEON +
extensive constant-time auditing of the gate sequence). The
scope-doc claim in Section "Posture" that "W4's SIMD intrinsics use
safe `core::arch` wrappers — no new `unsafe` blocks" is technically
inaccurate: `core::arch` intrinsics are all `unsafe fn`. Resolving
that honestly (`safe_arch` crate dep, or controlled module-level
`#[allow(unsafe_code)]`) is its own design decision worth doing
unhurried.

The v0.5 W4 phase 1 scaffolding delivered in this release is real
value: the feature flag is stable, dependent code (`tau` dispatch,
dudect target, CI matrix entry, deny allowlist) is wired, and the
v0.5.x patch releases that ship the AVX2 / NEON bodies will land as
pure-additive PRs with no further scaffolding churn.

### Changed

- **CI**: extended the dudect matrix to three feature configurations
  (`default`, `sm4-bitsliced`, `sm4-bitsliced-simd`). `cargo deny`'s
  opt-in-features pass extends to `crypto-bigint-scalar` and
  `sm4-bitsliced-simd`. Removed the redundant `--features std`
  wasm32 smoke build (the `std` feature is gone). The dudect bench
  invocation now passes `--features crypto-bigint-scalar` per the
  W5 bench-target requirement (`Sm2PrivateKey::from_scalar`).

### Posture (unchanged from v0.4)

- `unsafe_code = "forbid"` on `gmcrypto-core`; `unsafe_code = "warn"`
  on `gmcrypto-c` (FFI shim) with `// SAFETY:` comments on every
  `unsafe` block.
- `no_std + alloc` only inside `crates/gmcrypto-core/src/`. (The
  reserved `std` feature flag is removed in v0.5 W5; a future
  file-I/O helper would land under a specific feature name like
  `std-file-io` rather than the generic `std`.)
- MSRV 1.85, edition 2024.
- Constant-time discipline on all secret-touching paths.
- Failure-mode invariant: every fallible public API returns
  `Option`, `bool`, `CtOption`, or `Result<_, gmcrypto_core::Error>`
  (single `Failed` variant, `#[non_exhaustive]`).

## [0.4.0] — 2026-05-12

### Added

- **v0.4 W1** — `wasm32-unknown-unknown` build target. CI gates both
  stable and MSRV (1.85) on the target via a dedicated matrix job in
  `.github/workflows/ci.yml`. The crate is `no_std + alloc` only and
  does NOT pull `getrandom`'s `wasm_js` backend or
  `wasm-bindgen` / `js-sys` into its default dep graph; wasm callers
  wire their own `rand_core::Rng` impl (typically by enabling
  `getrandom`'s `wasm_js` feature in their own `Cargo.toml`).
  Explicit `rustup target add wasm32-unknown-unknown --toolchain
  ${MSRV}` workaround for `dtolnay/rust-toolchain@master` not
  reliably installing the target for non-stable toolchains on
  GitHub-hosted Ubuntu runners. A `wasm-bindgen-test`-driven KAT
  runner is deferred to v0.5+.
- **v0.4 W2** — RustCrypto-trait fit behind opt-in feature flags
  (`digest-traits` and `cipher-traits`, per Q4.3 in
  `docs/v0.4-scope.md`). Implements `digest::Digest` for
  `gmcrypto_core::sm3::Sm3` (via `HashMarker`, `OutputSizeUser`,
  `Update`, `FixedOutput`, `Reset`, `FixedOutputReset`);
  `digest::Mac` for `gmcrypto_core::hmac::HmacSm3` (via
  `MacMarker`, `KeySizeUser` with `KeySize = U64`, `KeyInit` with a
  custom `new_from_slice` covering the variable-length-key path,
  `OutputSizeUser`, `Update`, `FixedOutput`); and `cipher::BlockCipher`
  + `BlockEncrypt` + `BlockDecrypt` + `BlockSizeUser` + `KeySizeUser`
  + `KeyInit` for `gmcrypto_core::sm4::Sm4Cipher` via the
  `BlockBackend` pattern. Default-features build is unchanged — no
  extra runtime deps. New required-features-gated integration test
  at `crates/gmcrypto-core/tests/rustcrypto_traits.rs` (nine tests
  using UFCS to disambiguate inherent vs. trait methods). New
  workspace-deny pass with the runtime opt-in features enabled gates
  the allowlist for `digest` / `cipher` / `crypto-common` / `inout`.
  Two separate flags so callers needing only one half don't pay for
  both. Pinned at major+minor (`digest = "0.10"`, `cipher = "0.4"`);
  future `digest 0.11` / `cipher 0.5` lines are a v0.5+ candidate.
- **v0.4 W3** — bitsliced (table-less, gate-only) SM4 S-box behind
  the opt-in `sm4-bitsliced` feature (Q4.9 / Q4.11 in
  `docs/v0.4-scope.md`). Boyar-Peralta-style Itoh-Tsujii inversion in
  GF(2^8) (`x^254` via additive chain in the algebraic structure
  `S(x) = A·INV(A·x ⊕ B) ⊕ B` with `A` circulant first row `0xD3`,
  `B = 0xD3`, polynomial `x^8 + x^7 + x^6 + x^5 + x^4 + x^2 + 1`)
  plus two affine transformations. All `const`, all branch-free,
  zero table lookups. Byte-identical output to the default linear-
  scan S-box (exhaustive 256-input equivalence test in
  `sm4::sbox_bitsliced::tests::bitsliced_matches_table`). Constant-
  time by construction (no table lookups, no branches on secret
  bits). Single-block only in v0.4; multi-block SIMD-packed
  bitslicing deferred to v0.5+ per Q4.11. dudect harness matrix in
  `.github/workflows/dudect-{pr,nightly}.yml` adds a second entry
  (`features=sm4-bitsliced`) so the `ct_sm4_key_schedule` and
  `ct_sm4_encrypt_block` targets are gated under both feature
  configurations.
- **v0.4 W4** — `gmcrypto-c` workspace member: a thin C ABI over
  `gmcrypto-core` (cdylib + staticlib + rlib). 31 FFI entry points
  via the opaque-handle (`Box::into_raw`) pattern covering SM3 hash
  (single-shot + streaming), HMAC-SM3 (with constant-time `verify`),
  PBKDF2-HMAC-SM3, SM4 (block + CBC), and SM2 (key construction,
  sign / verify, encrypt / decrypt, PKCS#8 PEM). RNG is sourced via
  `getrandom::SysRng` internally per Q4.18; the C surface does not
  pass an RNG callback in v0.4. Every entry point follows the same
  null-check + slice-reconstruct + delegate + `write_output` pattern,
  with `ffi_guard()` wrapping `catch_unwind` so a Rust panic surfaces
  as `GMCRYPTO_FAILED` (never crosses the C ABI). Every error path
  collapses to a single `GMCRYPTO_FAILED` return code per the failure-
  mode invariant. Per Q4.7 in `docs/v0.4-scope.md`, the
  `unsafe_code = "forbid"` lint cannot apply to an FFI crate (slice
  reconstruction, `Box::from_raw`, `#[unsafe(no_mangle)]` all require
  `unsafe`); `gmcrypto-c` uses `unsafe_code = "warn"` with `// SAFETY:`
  comments on every `unsafe` block. `gmcrypto-core` itself stays
  `unsafe_code = "forbid"` workspace-wide. cbindgen 0.29 generates
  `crates/gmcrypto-c/include/gmcrypto.h`; the committed header is
  gated for drift via `git diff --exit-code` in CI (Q4.12). New
  `c_smoke` integration test exercises every entry point via Rust's
  own `extern "C"` interop and asserts Rust-equivalence. Per Q4.15,
  `gmcrypto-c` is a workspace member but NOT in `default-members`;
  most contributors work on `gmcrypto-core` and building the cdylib
  on every workspace `cargo build` would be surprising. CI explicitly
  `-p gmcrypto-c` for the FFI build / header-drift job.

### Changed

- **CI**: replaced `cargo install --locked cargo-deny` with
  `taiki-e/install-action@v2` (prebuilt-binary install). Split the
  old `[stable, "1.85"]` matrix into a stable `build` job (full
  test + clippy + fmt sweep, unchanged) and a separate `msrv` job
  (build-only — behaviour is rust-version-independent so test/clippy
  duplication was redundant per rust-lang/api-guidelines#231).
  Combined: ~33% reduction in total CI runner time per run
  (~2 min 11 sec saved). Added `workflow_dispatch` trigger to allow
  manual fire on stacked-PR branches.
- **dudect harness**: same 12 targets as v0.3; PR-smoke and nightly
  workflows now run the harness under a matrix over
  `features=[default, sm4-bitsliced]`. No new targets in v0.4.

### Posture (unchanged)

- `unsafe_code = "forbid"` on `gmcrypto-core` (workspace-wide for
  the no_std core crate; explicitly does not apply to the new
  `gmcrypto-c` FFI shim, which uses `unsafe_code = "warn"` with
  `// SAFETY:` comments on every `unsafe` block).
- `#![no_std]` + `alloc`-only inside `crates/gmcrypto-core/src/`;
  no `std::` paths.
- Constant-time discipline on all secret-touching paths. The W3
  bitsliced S-box is constant-time by construction (no table
  lookups, no branches on secret bits).
- Failure-mode invariant: every public surface that can fail returns
  `Option` or a single-`Failed` enum (`SignError::Failed`,
  `DecryptError::Failed`, `EncryptError::Failed`, `pem::Error::Failed`,
  `pkcs8::Error::Failed`). The C ABI collapses to a single
  `GMCRYPTO_FAILED` return code.
- MSRV 1.85, edition 2024.

## [0.3.0] — 2026-05-11

### Added

- **v0.3 W1** — reusable strict-canonical DER reader / writer subset
  (`gmcrypto_core::asn1::{reader, writer, oid}`). `asn1::sig` and
  `asn1::ciphertext` ported on top — byte-identical wire output and
  accept/reject behavior to v0.2. New OID constants for
  `id-ecPublicKey`, `sm2p256v1`, `sm2_sign_with_sm3`, `id-PBKDF2`,
  `id-PBES2`, `id-hmacWithSM3`, `sm4-cbc`. ~890 LOC net diff;
  unblocks W2/W4 and any future ASN.1 work.
- **v0.3 W2** — PEM / encrypted PKCS#8 / X.509 SPKI / SEC1 codecs
  (`gmcrypto_core::{pem, pkcs8, spki, sec1}`). Hand-rolled PEM
  (RFC 7468) with embedded base64 codec — strict-canonical encoder,
  liberal decoder. RFC 5958 OneAsymmetricKey + RFC 8018 PBES2 with
  PBKDF2-HMAC-SM3 + SM4-CBC for the encrypted variant. RFC 5280
  SubjectPublicKeyInfo with `id-ecPublicKey` + `sm2p256v1`. RFC 5915
  ECPrivateKey with SEC1 uncompressed point (`04 || X || Y`, 65
  bytes). New `Sm2PublicKey::{from_sec1_bytes, to_sec1_uncompressed,
  ConstantTimeEq}`. New `Sm2PrivateKey::{from_sec1_be, to_sec1_be}`
  — `to_sec1_be` ships `#[doc(hidden)]` and is **not SemVer-stable**
  (same posture as `sign_raw_with_id`). All failures collapse to a
  single `::Failed` variant per the failure-mode invariant. New
  dudect target `ct_pkcs8_decrypt`. gmssl 3.1.1 KAT fixtures
  committed as binary files under `crates/gmcrypto-core/tests/data/`
  with a regen recipe in `tests/data/README.md`.
- **v0.3 W3** — full bidirectional gmssl 3.1.1 interop in
  `tests/interop_gmssl.rs`. Six new tests cover SM2 sign / verify,
  SM2 encrypt / decrypt (GM/T 0009 DER), and SM4-CBC in both
  directions (gmssl → us and us → gmssl) using the W2 KAT fixtures.
  Gated on `GMCRYPTO_GMSSL=1`. Closes the v0.2 deferral; the
  headline interop bar finally clears.
- **v0.3 W4** — raw byte-concat SM2 ciphertext helpers
  (`gmcrypto_core::sm2::raw_ciphertext`). Modern `C1 || C3 || C2`
  emit + decode; legacy `C1 || C2 || C3` decrypt-only (deliberately
  **no** `encode_c1c2c3_legacy` — would propagate the legacy byte
  order forever). C1 is 65 bytes (`0x04 || X || Y`) per Q7.5. Same
  field-bound (`< p`) and on-curve checks as the GM/T 0009 DER
  decoder; same single-`None` failure-mode shape. Module placement
  pinned to `sm2::` (not `asn1::`) per Q7.4 — the helpers are
  explicitly not DER.
- **v0.3 W5** — streaming traits + streaming `HmacSm3` + streaming
  `Sm4CbcEncryptor` / `Sm4CbcDecryptor`. New `gmcrypto_core::traits`
  module with in-crate `Hash` / `Mac` / `BlockCipher` traits;
  RustCrypto trait fit (`digest::Digest`, `digest::Mac`,
  `cipher::BlockEncrypt`/`BlockDecrypt`) **deferred to v0.4** behind
  an opt-in feature flag per Q7.3 / Q7.10. Streaming `HmacSm3::new`
  / `update` / `finalize` produces byte-identical tags to single-
  shot `hmac_sm3` regardless of chunking; constant-time `verify`
  via `subtle::ConstantTimeEq`. Streaming `Sm4CbcDecryptor` uses
  **buffer-back-by-one** so the constant-time PKCS#7 strip applies
  uniformly at `finalize` time — no early-emit padding-oracle
  surface. No new dudect targets per Q7.6 (structural reuse of
  `ct_hmac_sm3` + `ct_sm4_*`).
- **v0.3 W6** — comb-table `mul_g` (~5× sign-side speedup).
  64 sub-tables × 16 entries each, lazily built once per process
  on first `mul_g` call. Constant-time linear scan over each sub-
  table preserved. `mul_g`'s public signature is unchanged. Per
  Q7.8: `spin::Once` is the new runtime-init primitive (no_std,
  ~4 KB lib, zero transitive deps, added to `deny.toml`
  allowlist); `std::sync::LazyLock` is forbidden because it
  violates `no_std`. 96 KB heap one-time-init; `w = 4` window
  width pinned per the table-size-vs-binary-bloat trade-off.
  100K-sample `ct_mul_g` measures `|tau| ≈ 0.04` — well under
  the 0.20 gate.

### Changed

- **dudect harness**: 11 → 12 targets (`ct_pkcs8_decrypt` added by
  W2; `ct_hmac_sm3_streaming` deliberately not added per Q7.6).
- **`mul_g`** is no longer a delegate to `mul_var` — it walks the
  W6 comb table directly. Output unchanged.
- **`asn1::sig`** and **`asn1::ciphertext`** internals now compose
  over the W1 reader / writer primitives. Wire output and
  accept / reject behavior unchanged.
- **Runtime dependencies**: `spin = "0.10"` (W6 lazy init). Added
  to `deny.toml` allowlist with a comment pointing back to Q7.8.

### Posture (unchanged)

- `unsafe_code = "forbid"` workspace-wide.
- `#![no_std]` + `alloc`-only inside `src/`; no `std::` paths.
- Constant-time discipline on all secret-touching paths.
- Failure-mode invariant: every public surface that can fail
  returns `Option` or a single-`Failed` enum.
- MSRV 1.85, edition 2024.

## [0.2.0] — 2026-05-10

### Added

- v0.2 W0 — dudect harness expansion, three new targets: `ct_sign_k_class`
  (nonce-magnitude class split with `d` held fixed; both retry nonces
  class-tied via a deterministic `ClassKRng`), `ct_fn_invert` (direct
  `Fn::invert((1+d) mod n)` diagnostic), `ct_fp_invert` (direct
  `Fp::invert(Z)` diagnostic). `dudect-pr.yml` and `dudect-nightly.yml`
  `required_low` allowlists extended to gate all three at `|tau| < 0.20`.
  Closes the v0.1 structural blind spot to nonce-only leaks (documented
  in published 0.1.0's SECURITY.md and CHANGELOG).
- v0.2 W1 — SM4 block cipher (`gmcrypto_core::sm4::Sm4Cipher`) per
  GB/T 32907-2016. Constant-time-designed: `subtle`-style linear-scan
  S-box (option b per the v0.2 scope plan). KAT vectors from
  GB/T 32907 Appendix A.1: single-block KAT and the 1,000,000-round KAT
  (the latter `#[ignore]`d by default; run with
  `cargo test --release -- --ignored` before release). Throughput
  trade documented in module-doc + this CHANGELOG: ~1-2M blocks/sec
  vs. ~150M for an LUT impl. Bitsliced S-box deferred to v0.4.
  `Sm4Cipher` zeroizes round-key buffer on drop via
  `#[derive(Zeroize, ZeroizeOnDrop)]`; key-schedule intermediates
  explicitly wiped before return.
- v0.2 W1 — SM4-CBC (`gmcrypto_core::sm4::mode_cbc::{encrypt, decrypt}`)
  with PKCS#7 padding (RFC 5652 §6.3). IV contract per NIST SP 800-38A
  Appendix C: caller-supplied, **unpredictable** (CSPRNG-derived),
  never reused under the same key. Padding-oracle caveat documented:
  raw CBC is unauthenticated; pair with HMAC-SM3 (W3, upcoming) in
  encrypt-then-MAC for integrity. PKCS#7 strip uses
  `subtle::ConditionallySelectable` constant-time scan over the final
  block; `decrypt` collapses every failure mode to a single `None`
  per the failure-mode invariant.
- v0.2 W1 — two new dudect harness targets: `ct_sm4_key_schedule`
  (class-split by master key bytes; key-schedule path) and
  `ct_sm4_encrypt_block` (class-split by master key bytes; "construct
  cipher + encrypt one block" timed under one window). Workflow
  allowlists extended to gate both at `|tau| < 0.20`. 100K baseline
  on `main`: `ct_sm4_key_schedule` `|tau| ≈ 0.011`,
  `ct_sm4_encrypt_block` `|tau| ≈ 0.009` — noise-level.
- v0.2 W3 — HMAC-SM3 (`gmcrypto_core::hmac::hmac_sm3`) per RFC 2104
  over GB/T 32905-2016 SM3. Single-shot
  `hmac_sm3(key, message) -> [u8; 32]` API; streaming
  `HmacSm3::new`/`update`/`finalize` deferred to v0.3 with the
  broader `Mac`-trait generalization. Hash-first long-key path per
  RFC 2104 §2 (key > 64 bytes → reduced via `SM3(K)` before pad).
  4 KAT vectors cross-validated against `gmssl sm3hmac` v3.1.1.
  Intermediate `K'`, `K' XOR ipad`, `K' XOR opad` buffers all
  zeroized before return.
- v0.2 W4 — PBKDF2-HMAC-SM3 (`gmcrypto_core::kdf::pbkdf2_hmac_sm3`)
  per RFC 8018 §5.2. Caller-supplied output buffer
  (`&mut [u8]` — output length implied by buffer length); avoids the
  allocation-failure question entirely and matches RustCrypto's
  pbkdf2 discipline. No iteration-count default (defaults age
  badly). Failure modes (`iterations == 0`, `output.is_empty()`,
  oversized output) all collapse to `None` per the failure-mode
  invariant. 5 KAT vectors cross-validated against `gmssl pbkdf2`
  v3.1.1. Intermediate `salt || INT(i)` scratch, `T_i` accumulator,
  and `U_j` chain all zeroized before return.
- v0.2 W3 — new dudect target `ct_hmac_sm3` (class-split by 32-byte
  master key bytes; fixed message). Covers W4's PBKDF2 inner PRF
  by structural reuse — no separate `ct_pbkdf2_hmac_sm3` target.
  100K baseline on `main`: `ct_hmac_sm3` `|tau| ≈ 0.008` —
  noise-level.
- v0.2 W3+W4 — `tests/interop_gmssl.rs` extended with two gmssl
  cross-validation tests (`hmac_sm3_matches_gmssl`,
  `pbkdf2_hmac_sm3_matches_gmssl`) gated on `GMCRYPTO_GMSSL=1`.
  Each runs against multiple input cases at commit time.
- v0.2 Phase 3 — GM/T 0009 SM2 ciphertext DER (`asn1::ciphertext`).
  `Sm2Ciphertext { x, y, hash, ciphertext }` with `encode`/`decode`
  per the SEQUENCE shape `{ XCoordinate INTEGER, YCoordinate INTEGER,
  HASH OCTET STRING, CipherText OCTET STRING }`. Strict X.690
  canonical INTEGER rules kept identical to `asn1::sig` (redundant
  `00`-pad rejected, sign-bit-set first byte rejected, empty INTEGER
  rejected) — prevents ciphertext malleability. Length encoding
  supports up to ~16 MB ciphertext (3-byte 0x83 length); larger
  payloads panic on encode (callers should chunk via SM4-CBC + an
  outer SM2 wrap). Raw byte concatenation (`C1||C3||C2` modern,
  `C1||C2||C3` legacy gmssl) is OUT OF SCOPE for v0.2 — DER only.
- v0.2 Phase 3 — SM2 public-key encryption
  (`gmcrypto_core::sm2::encrypt`) per GB/T 32918.4-2017 §6, returning
  GM/T 0009 DER. Single-shot `encrypt(public, plaintext, rng)` →
  `Result<Vec<u8>, EncryptError>` with single `Failed` variant.
  Includes the SM3 counter-mode KDF (§5.4.3) inline; `kdf.rs` is
  reserved for PBKDF2.
- v0.2 Phase 3 — SM2 public-key decryption
  (`gmcrypto_core::sm2::decrypt`) per GB/T 32918.4-2017 §7. Single-
  shot `decrypt(private, ciphertext_der)` →
  `Result<Vec<u8>, DecryptError>` with single `Failed` variant
  collapsing every failure mode (malformed DER, off-curve `C1`,
  identity `C1`, all-zero KDF, MAC mismatch). Defends against
  invalid-curve attacks via an explicit `point_on_curve` check on
  `C1`. MAC compare via `subtle::ConstantTimeEq`. Plaintext on the
  failure branch is zeroized before return.
- v0.2 Phase 3 — `ct_sm2_decrypt` dudect target. Class-split by
  recipient `d_B`; fixed ciphertext encrypted to a third party so
  both classes fail at the MAC check via identical control flow.
  Workflow allowlists extended; 100K baseline `|tau| ≈ 0.010` —
  noise-level.
- **SM2 encrypt/decrypt cross-validation against gmssl is OUT OF
  SCOPE for v0.2.** gmssl CLI requires PEM/PKCS#8/SPKI key wrapping,
  which is v0.3 work. v0.2 SM2 envelope encryption is KAT-validated
  via internal round-trip + a fixed-`k` smoke test only.

### Fixed

- SM2 ciphertext DER decoder now accepts the canonical encoding of
  zero (`02 01 00`) on `C1.x` / `C1.y` and rejects 32-byte coordinates
  `≥ p` (the SM2 field modulus). The v0.2 release-readiness review
  flagged that the previous decoder copied the signature INTEGER rule
  intended for `r, s ∈ [1, n-1]` — under those rules the canonical
  zero encoding was rejected (`(0, y)` is a valid C1) and 32-byte
  values above `p` slipped through to `Fp::new`, which silently
  reduced them, admitting two distinct DER blobs for the same field
  element (a malleability primitive on the ciphertext path). Decoder
  rules are now documented inline as the SM2-specific deltas vs.
  `asn1::sig`, and three regression tests pin the round-trip and
  rejection behavior. Asymmetrically affects the encode-then-decode
  round trip on `(0, _)` and `(_, 0)` C1 points: v0.1.0 did not ship
  SM2 envelope encryption at all (it lands in v0.2 Phase 3), so no
  *released* encrypt blob can be mis-decoded by the pre-fix
  decoder regardless. For v0.2's encrypt path, a uniform CSPRNG
  produces a coordinate whose top byte is zero with probability
  `≈ 2^-8`, the full coordinate is zero with probability `≈ 2^-256`
  (cryptographically negligible but **not** zero — the encrypt path
  rejects only the identity point, not zero coordinates per se), and
  the deterministic-`k` smoke test vectors used non-zero `k` so they
  do not exercise the boundary. The fix unblocks v0.3 callers who
  construct `Sm2Ciphertext` directly with `(0, _)` or `(_, 0)`
  coordinates without going through `encrypt`.
- HMAC-SM3 long-key path (`key.len() > 64`) now zeroizes the SM3
  digest stack buffer after copying it into `K'`. The codex review
  surfaced that for long keys `SM3(key)` is the *effective* RFC 2104
  HMAC key (per `HMAC(K, m) == HMAC(SM3(K), m)`), not merely a
  key-derived value, so leaving it unwiped weakened the documented
  zeroization guarantee.
- SM2 decrypt's KDF-zero rejection is now non-branching. The
  second-pass codex review flagged that an early-return on
  `all_zero(KDF) → Err(Failed)` exposed a chosen-ciphertext timing
  oracle: for short `C2` the per-attempt KDF-zero probability is
  `2^(-8·|C2|)` (e.g. `1/256` for a 1-byte `C2`), and the early-return
  branch skipped the XOR / SM3 / MAC work — observably faster than a
  normal MAC failure. Decrypt now folds the all-zero detection into a
  `subtle::Choice`, computes the SM3 MAC unconditionally, and combines
  `(mac_ok & !kdf_zero)` into one validity bit. Both failure classes
  collapse to identical control flow per the failure-mode invariant.
  Empty `C2` continues to suppress the KDF-zero check via a `nonempty`
  Choice mask. Two regression tests added: `rejects_forged_short_ciphertext`
  exercises the new branchless path on 1-byte ciphertexts; the
  existing `round_trip_boundary_lengths` covers the empty-suppression
  behaviour and a new `round_trip_empty_plaintext` pins it
  independently.
- SM2 encrypt's `ENCRYPT_RETRY_BUDGET` raised from `4` to `64`. The
  second-pass codex review noted that the per-iteration KDF-zero
  probability is length-dependent (`2^(-8·|M|)`, not the asymptotic
  `2^-256` figure the original budget assumed). At budget=4 a 1-byte
  plaintext fails ~`2^-32` of encryptions even with a uniform CSPRNG
  — observable in production. At budget=64 the cumulative-failure
  probability is `≤ 2^-512` for any plaintext length. GB/T 32918.4
  specifies the retry as indefinite; the 64-step bound is a
  defense-in-depth ceiling, never reached in practice.

### Changed

- `crypto-bigint` workspace dep raised from 0.6 to 0.7.3 (commits
  `a670ce3` / `89abfb9` / `22b77a2`). Edition raised from 2021 to 2024.
  MSRV raised from 1.74 (v0.1 initial) to 1.85 (`crypto-bigint 0.7`
  requirement). `subtle` 2.6.1, `zeroize` 1.8.2, `rand_core` 0.10.1,
  `dudect-bencher` 0.7.0, `hex-literal` 1.1.0; `getrandom` 0.4.2 added
  as a direct workspace dep with `sys_rng` feature (replacing the
  `rand_core` 0.6 `getrandom` integration that 0.10 dropped).

### Decided (v0.2 scope)

- **Fermat-invert workstream (W5) dropped.** The original v0.2 plan
  proposed replacing `Fn::invert` and `Fp::invert` at the two
  secret-touching call sites with a constant-time `pow_bounded_exp`.
  Direct measurement on the W0 harness against current `main`
  (`crypto-bigint 0.7.3`) at 100K samples lands `ct_fn_invert` at
  `|tau| ≈ 0.0071`, `ct_fp_invert` at `|tau| ≈ 0.0063`, `ct_sign_k_class`
  at `|tau| ≈ 0.0708`, and `ct_sign` at `|tau| ≈ 0.0044` — all under
  the 0.10 W5 Branch A threshold, two orders of magnitude below the
  v0.6-era 0.70. The 0.7 upgrade resolved the leak directly. The
  Fermat-invert option remains available as a fallback if a future
  `crypto-bigint` release regresses.

## [0.1.0] — 2026-05-10

### Added

- Initial release of `gmcrypto-core` (`#![no_std]` + `alloc`).
- SM3 hash function with KAT vectors from GB/T 32905-2016 (empty, "abc",
  16× "abcd", 63 zero bytes, plus a streaming-vs-one-shot equivalence test).
- `Fp` and `Fn` field arithmetic over `crypto-bigint = 0.7` `ConstMontyForm`,
  including `Fp::invert` / `Fn::invert` round-trip KATs.
- SM2 curve (GB/T 32918.5-2017) with Renes-Costello-Batina complete addition
  formulas (a=-3 specialized).
- `ProjectivePoint` with constant-time `ConstantTimeEq` via cross-multiplication.
- Fixed-base scalar multiplication (`mul_g`) and variable-base (`mul_var`),
  4-bit fixed window with constant-time-designed `subtle::ConditionallySelectable`
  linear-scan table lookup.
- `Sm2PrivateKey` with `[1, n-2]` range check (constant-time via
  `subtle::ConstantTimeLess`) and `ZeroizeOnDrop`.
- SM2 sign / verify with custom signer ID, default `1234567812345678` per
  GM/T 0009.
- Fixed-K masked-select signing retry (`SIGN_RETRY_BUDGET = 2`): the retry
  loop runs unconditionally regardless of which iteration produced a valid
  signature.
- `sign_raw_with_id` (`#[doc(hidden)] pub`): returns `(r, s)` without DER
  encoding. Provided for the dudect harness; not covered by SemVer stability.
- Minimal ASN.1 DER encoder/decoder for `SEQUENCE { r, s }`.
- `dudect-bencher` detectable-leak regression harness (`benches/timing_leaks.rs`)
  with deliberately-leaky negative control. Gates on `|tau|` (scale-free):
  `|tau| > 1.0` for the negative control, `|tau| < 0.20` for the real targets
  (`ct_mul_g`, `ct_mul_var`, `ct_sign`).
- PR-smoke workflow (`.github/workflows/dudect-pr.yml`) at 10⁴ samples.
- Nightly workflow (`.github/workflows/dudect-nightly.yml`) at 10⁵ samples;
  30-day raw-log artifact retention.
- `gmssl` CLI integration test gated on `GMCRYPTO_GMSSL=1`. v0.1 reduces the
  scope to binary reachability; full bidirectional signature interop ships in
  v0.3 (requires PKCS#8 + X.509 SPKI).
- KAT vectors:
  - GB/T 32905 (SM3): empty, "abc", 16× "abcd", 63 zeros.
  - GB/T 32918.2 Appendix A.2 (SM2): Z computation, fixed-k sign producing
    `r=0x88348A09…EA4C`, `s=0x0AD2CE55…D48D`, sample (D, P) pair, sign-verify
    round-trip.
  - 2G / 3G points cross-validated against an independent Python derivation.

### Hardening (pre-release)

The following issues were found and fixed during pre-release review;
listing them so the public history records why v0.1 ships with the
behavior it does. All of these were caught by external code review
across two review passes — the first five in the initial pass, the
last two in a follow-up pass.

- **Verify panicked on identity public key.** A caller could construct
  `Sm2PublicKey::from_point(ProjectivePoint::identity())` and then
  `verify_with_id` would panic inside `compute_z`'s `to_affine()`,
  contradicting the documented "returns false on any failure mode"
  contract. Fixed: `verify_with_id` rejects identity public keys at
  the API boundary. New regression test
  `verify::tests::identity_public_key_rejected_no_panic`.
- **DER decoder accepted non-canonical INTEGER encodings.** The
  previous `read_integer` stripped a leading `0x00` without checking
  the X.690 canonical-encoding rules and did not reject sign-bit-set
  first bytes (negative integers). This created a signature
  malleability surface — multiple distinct DER blobs mapping to the
  same `(r, s)`. Fixed: strict canonical check rejects redundant
  `00`-pad, sign-bit-set first byte, and zero-length INTEGER content.
  Three new regression tests in `asn1::sig::tests`.
- **Signer-ID length silently wrapped at 8192 bytes.** `compute_z`
  computed `ENTL_A` via `(id.len() as u16).wrapping_mul(8)`, so IDs
  above 8191 bytes produced non-spec `ENTL_A` values. Two SM2
  implementations both running this old code would agree (the wrap
  is identical on both sides), but interop with anything outside
  this crate would silently break. Fixed: `MAX_ID_LEN = 8191` const
  exposed; `sign_with_id` returns `SignError::Failed`,
  `verify_with_id` returns `false`. Two new regression tests.
- **README first-screen still advertised SM4.** v0.1 ships SM2 + SM3
  only; SM4 lands in v0.2. Fixed.
- **Honest disclosure of the dudect harness's coverage gap.** The
  harness can detect leaks on the secret `d` (currently diluted under
  the gate) but not on the secret nonce `k`. Specifically the
  `Fp::invert(Z)` inside `kg.to_affine()` after `mul_g(k)` is a
  nonce-dependent timing surface that the v0.1 class layout cannot
  see. Documented in `SECURITY.md`, the harness module docs, and
  the README. v0.2 will address both invert sites and add a
  `k`-class-split harness target.
- **`.gitignore` rule was not actually matching `Cargo.lock`.** A
  trailing inline comment after `Cargo.lock` was parsed as part of
  the pattern (gitignore does not support trailing comments on a
  pattern line), so the rule never matched the actual file. The
  workspace's "do not commit lockfile" library policy was therefore
  not being enforced. Fixed: split the comment to its own line.
- **`sample_nonzero_scalar` had a modulo bias.** The previous code
  called `Fn::new(&candidate)` — which reduces mod `n` — *before*
  the zero check, so candidates in `[n, 2^256)` were folded into
  `[0, 2^256 - n)` and added a slight upward bias on small scalars.
  The bias is small (~2^-32 per draw) but real, and a constant-time-
  designed crypto crate should not ship with it. Fixed: rejection-
  sample on `candidate != 0 && candidate < n` *before* reduction,
  matching NIST FIPS 186 Appendix B's standard ECDSA approach. New
  regression test
  `sm2::sign::tests::sample_nonzero_scalar_rejects_candidates_above_order`.

### Known limitations

- **`crypto-bigint::ConstMontyForm::invert` is not constant-time across
  inputs.** Three invert sites in v0.1's secret-touching code path:
  - `Fn::invert((1 + d) mod n)` — secret-dependent. Diluted to
    `|tau| ≈ 0.04-0.14` in `sign_raw_with_id`; under the harness's
    0.20 gate.
  - `Fp::invert(Z)` in `to_affine()` after `mul_g(k)` —
    **nonce-dependent**. Not caught by v0.1's class layout.
  - `Fp::invert(Z)` in `to_affine()` from `compute_z`'s public-key
    conversion — public input only.
  v0.2 will address these sites. Candidate fixes include upgrading
  to a `crypto-bigint` line whose `invert` measures empirically more
  constant-time on this harness, or replacing with a Fermat-invert
  via `pow_bounded_exp`. See `SECURITY.md`.
- **DER `encode_sig` is variable-time on `(r, s)` byte patterns.** `(r, s)`
  is public output, so this leak does not reveal secrets — but the harness
  target `ct_sign` deliberately goes through `sign_raw_with_id` (no DER) to
  avoid the false-positive signal.
- **`gmssl` interop test verifies binary reachability only.** Full bidirectional
  signature interop deferred to v0.3.
- **Fixed-base `mul_g` delegates to `mul_var(k, &generator())` in v0.1.**
  Comb-table optimization deferred to v0.2.
- **Variable-time-multiplier CPUs are out of scope.**

[Unreleased]: https://github.com/frankxue831/gm-crypto-rs/compare/v1.21.1...HEAD
[1.21.1]: https://github.com/frankxue831/gm-crypto-rs/compare/v1.21.0...v1.21.1
[1.21.0]: https://github.com/frankxue831/gm-crypto-rs/compare/v1.20.0...v1.21.0
[1.20.0]: https://github.com/frankxue831/gm-crypto-rs/compare/v1.19.0...v1.20.0
[1.19.0]: https://github.com/frankxue831/gm-crypto-rs/compare/v1.18.0...v1.19.0
[1.18.0]: https://github.com/frankxue831/gm-crypto-rs/compare/v1.17.0...v1.18.0
[1.17.0]: https://github.com/frankxue831/gm-crypto-rs/compare/v1.16.0...v1.17.0
[1.16.0]: https://github.com/frankxue831/gm-crypto-rs/compare/v1.13.0...v1.16.0
[1.13.0]: https://github.com/frankxue831/gm-crypto-rs/compare/v1.12.0...v1.13.0
[1.12.0]: https://github.com/frankxue831/gm-crypto-rs/compare/v1.11.2...v1.12.0
[1.11.2]: https://github.com/frankxue831/gm-crypto-rs/compare/v1.11.1...v1.11.2
[1.11.1]: https://github.com/frankxue831/gm-crypto-rs/compare/v1.11.0...v1.11.1
[1.11.0]: https://github.com/frankxue831/gm-crypto-rs/compare/v1.9.0...v1.11.0
[1.9.1]: docs/v1.9.1-release-review.md
[1.9.0]: https://github.com/frankxue831/gm-crypto-rs/compare/v1.8.0...v1.9.0
[1.8.0]: https://github.com/frankxue831/gm-crypto-rs/compare/v1.7.0...v1.8.0
[1.7.0]: https://github.com/frankxue831/gm-crypto-rs/compare/v1.6.0...v1.7.0
[1.6.0]: https://github.com/frankxue831/gm-crypto-rs/compare/v1.4.0...v1.6.0
[1.4.0]: https://github.com/frankxue831/gm-crypto-rs/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/frankxue831/gm-crypto-rs/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/frankxue831/gm-crypto-rs/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/frankxue831/gm-crypto-rs/compare/v1.0.1...v1.1.0
[1.0.1]: https://github.com/frankxue831/gm-crypto-rs/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/frankxue831/gm-crypto-rs/compare/v0.16.0...v1.0.0
[0.16.0]: https://github.com/frankxue831/gm-crypto-rs/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/frankxue831/gm-crypto-rs/compare/v0.13.0...v0.15.0
[0.13.0]: https://github.com/frankxue831/gm-crypto-rs/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/frankxue831/gm-crypto-rs/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/frankxue831/gm-crypto-rs/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/frankxue831/gm-crypto-rs/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/frankxue831/gm-crypto-rs/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/frankxue831/gm-crypto-rs/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/frankxue831/gm-crypto-rs/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/frankxue831/gm-crypto-rs/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/frankxue831/gm-crypto-rs/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/frankxue831/gm-crypto-rs/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/frankxue831/gm-crypto-rs/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/frankxue831/gm-crypto-rs/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/frankxue831/gm-crypto-rs/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/frankxue831/gm-crypto-rs/releases/tag/v0.1.0
