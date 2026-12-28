# gmcrypto-c

C ABI for `gmcrypto-core` — pure-Rust SM2 / SM3 / SM4 SDK exposed to
C / C++ / Python (cffi) / Go (cgo) / Zig / Ruby (FFI) callers via a
cdylib + staticlib and a cbindgen-generated header.

The library is a thin shim over [`gmcrypto-core`](https://crates.io/crates/gmcrypto-core);
every cryptographic operation runs in the Rust core, not in this crate. The C
ABI is the language-binding surface only.

> ⚠️ **Not independently audited.** No third-party / external security audit has
> been performed. This is a solo-maintained, best-effort open-source project
> with no support SLA. Review the code and **use at your own risk.** See
> [`SECURITY.md`](https://github.com/frankxue831/gm-crypto-rs/blob/main/SECURITY.md)
> for the threat model, constant-time posture, and vulnerability disclosure
> process.

## Build

```bash
# cdylib (libgmcrypto_c.so / .dylib / .dll) + staticlib (.a / .lib) +
# rlib (for Rust consumers).
cargo build -p gmcrypto-c --release
```

Output artifacts land in `target/release/`:

- `libgmcrypto_c.so` (Linux) / `libgmcrypto_c.dylib` (macOS) /
  `gmcrypto_c.dll` (Windows) — shared library.
- `libgmcrypto_c.a` (Linux/macOS) / `gmcrypto_c.lib` (Windows) —
  static library.

## Coverage (complete, always-on)

The C ABI is **complete and always-on**: a default `cargo build -p gmcrypto-c`
exports the full surface (158 entry points) — SM2 (message-level +
streaming hasher/precomputed-digest sign & verify + keygen + compressed/uncompressed SEC1) / SM3 / SM4-ECB+CBC+CTR /
HKDF-SM3 / HMAC-SM3 / PBKDF2-HMAC-SM3 **plus** everything in the table below:
the remaining SM4 modes, SM2 key
exchange, X.509 certificate parse/chain verification, PKCS#10 SM2 CSRs, and the TLCP toolkit. As of **v0.23** the AEAD/XTS symbols
are no longer behind opt-in cargo features (the former `sm4-aead` / `sm4-xts`
forwarding features were removed), so the committed
[`include/gmcrypto.h`](include/gmcrypto.h) matches the default build exactly —
no feature flags are needed.

| Mode | Symbols | Example |
|---|---|---|
| Compressed SEC1 SM2 public keys (33-byte `02`/`03 \|\| X`; `gmcrypto_sm2_pubkey_new` remains 65-byte uncompressed; v1.21) | `gmcrypto_sm2_pubkey_{from,to}_sec1_compressed` + `GMCRYPTO_SM2_SEC1_COMPRESSED_SIZE` | [`examples/x509_csr.c`](examples/x509_csr.c) |
| PKCS#10 SM2 CSR parse, verify, and builder (RFC 2986 / GM/T 0015; DER + PEM; `SubjectName` / raw DER `Name`, `KeyUsage`, SAN DNS/IPv4/IPv6; v1.21) | `gmcrypto_x509_csr_{from_der,from_pem,free,to_der,to_pem,verify_signature,verify_signature_with_id,subject_public_key,cri_raw,subject_raw,attributes_raw,extension_request_raw,signature_raw,key_usage}` / `gmcrypto_x509_csr_builder_{new,new_from_subject_raw,free,set_subject_attr,set_key_usage,add_san_dns,add_san_ip,sign,sign_with_id,sign_with_rng,sign_with_id_and_rng}` + `GMCRYPTO_X509_SUBJECT_*` / `GMCRYPTO_X509_KEY_USAGE_*` | [`examples/x509_csr.c`](examples/x509_csr.c) |
| HKDF-SM3 KDF (RFC 5869 extract, expand, one-shot; v1.19) | `gmcrypto_hkdf_sm3_{extract,expand}` / `gmcrypto_hkdf_sm3` | — |
| SM2 key generation, streaming digest hasher, and digest sign/verify (v1.19) | `gmcrypto_sm2_privkey_{generate,generate_with_rng,public_key}` / `gmcrypto_sm2_hasher_{new,new_with_id,update,finalize,free}` / `gmcrypto_sm2_{sign_digest,sign_digest_with_rng,verify_digest}` | [`examples/sm2_sign.c`](examples/sm2_sign.c) |
| SM4-CTR single-shot & streaming (128-bit BE counter mod `2^128`; confidentiality only; v1.19) | `gmcrypto_sm4_ctr_{encrypt,decrypt}` / `gmcrypto_sm4_ctr_cipher_{new,update,free}` | — |
| SM4-GCM / SM4-CCM AEAD (single-shot + streaming SM4-GCM + length-committed streaming SM4-CCM encryptor / incremental-input buffered decryptor, v1.13) | `gmcrypto_sm4_gcm_*` / `gmcrypto_sm4_ccm_*` | [`examples/sm4_gcm_streaming.c`](examples/sm4_gcm_streaming.c), [`examples/sm4_ccm.c`](examples/sm4_ccm.c), [`examples/sm4_ccm_streaming.c`](examples/sm4_ccm_streaming.c) |
| SM4-XTS tweakable disk/sector mode (GB/T 17964-2021): single-shot + in-place multi-sector | `gmcrypto_sm4_xts_{encrypt,decrypt}` / `gmcrypto_sm4_xts_{encrypt,decrypt}_sectors` | [`examples/sm4_xts_sector.c`](examples/sm4_xts_sector.c), [`examples/sm4_xts_multisector.c`](examples/sm4_xts_multisector.c) |
| SM2 key exchange (GM/T 0003.3) with key confirmation (v1.2) and unconfirmed TLCP ECDHE completers (v1.9): two opaque role handles with [consuming operations](#handle-ownership) and `_with_rng` variants for caller-supplied randomness | `gmcrypto_sm2_kx_initiator_{new,new_with_rng,confirm,derive_unconfirmed,free}` / `gmcrypto_sm2_kx_responder_{new,respond,respond_with_rng,finish,respond_unconfirmed,respond_unconfirmed_with_rng,free}` | [`examples/sm2_key_exchange.c`](examples/sm2_key_exchange.c), [`examples/tlcp_handshake.c`](examples/tlcp_handshake.c) |
| X.509-with-SM2 leaf certificate parse + signature verify (v1.4 / v1.8): one immutable opaque handle; the parse layer itself makes **no trust decisions** (no clock comparison, no revocation) | `gmcrypto_x509_certificate_{from_der, free, verify_signature, verify_signature_with_id, tbs_raw, serial_raw, issuer_raw, subject_raw, extensions_raw, key_usage, basic_constraints, not_before, not_after, is_self_issued, subject_public_key}` + `gmcrypto_x509_time_t` | [`examples/x509_verify.c`](examples/x509_verify.c) |
| Certificate-chain verification (v1.8): one linear, leaf-first chain against caller-supplied anchors, optional validity window. **Structural trust only** — never endpoint authentication | `gmcrypto_x509_verify_chain` + `GMCRYPTO_X509_MAX_CHAIN_DEPTH` | [`examples/tlcp_verify_pair.c`](examples/tlcp_verify_pair.c) |
| TLCP (GB/T 38636-2020) key schedule (v1.9): `P_SM3` PRF outputs — master secret, key block, Finished `verify_data` | `gmcrypto_tlcp_derive_master_secret` / `gmcrypto_tlcp_derive_key_block` / `gmcrypto_tlcp_finished_verify_data` | [`examples/tlcp_handshake.c`](examples/tlcp_handshake.c) |
| TLCP record protection (v1.9): SM4-CBC (Lucky13-hardened deprotect) and SM4-GCM, behind opaque per-direction key handles | `gmcrypto_tlcp_record_keys_{cbc,gcm}_{new,free}` / `gmcrypto_tlcp_protect_cbc{,_with_rng}` / `gmcrypto_tlcp_protect_gcm` / `gmcrypto_tlcp_deprotect_{cbc,gcm}` + `GMCRYPTO_TLCP_{CBC,GCM}_KEY_BLOCK_LEN` | [`examples/tlcp_handshake.c`](examples/tlcp_handshake.c) |
| TLCP `[sign, enc]` double-certificate pair verification (v1.9): both chains to trusted anchors, role usability, one shared identity | `gmcrypto_tlcp_verify_pair` | [`examples/tlcp_verify_pair.c`](examples/tlcp_verify_pair.c) |

**SM2 key exchange** notes: the initiator handle is created already holding
its ephemeral (`_new` writes `R_A`); the agreed key is written to caller
memory and **the caller owns wiping it**; every failure (off-curve peer `R`,
tag mismatch, misuse ordering, null, RNG failure) is the single
`GMCRYPTO_ERR`. `id_len == 0` selects the GM/T default ID
`"1234567812345678"`.

**X.509 & PKCS#10 CSR** notes: `verify_signature` answers exactly "did this issuer KEY
sign these exact wire `tbsCertificate` bytes" (or, on a CSR, "did the embedded
subject key sign these wire `certificationRequestInfo` bytes") — it is deliberately not
named "validate" and makes no validity/trust decision; `not_before` /
`not_after` fill a plain `gmcrypto_x509_time_t` that is never compared to a
clock; the raw accessors follow the copy-out two-call discovery convention
(`extensions_raw`, `attributes_raw`, and `extension_request_raw` report
`*out_actual_len == 0` with `GMCRYPTO_OK` when empty/absent);
`subject_public_key` returns a normal `gmcrypto_sm2_pubkey_t` the caller frees.
On PKCS#10 CSRs, `gmcrypto_x509_csr_builder_sign*` borrows the builder without
consuming it (always free via `gmcrypto_x509_csr_builder_free`), PEM inputs and
outputs are UTF-8 byte slices without NUL termination, and all CSR `*_with_id`
entry points use exact-ID semantics (`(NULL, 0)` and `(non-null, 0)` pass the
literal empty ID `""`; use the default-ID functions for `"1234567812345678"`).
`is_self_issued` uses an out-param so the universal "`0` = success" status
convention stays intact.

**TLCP** notes: this is the GB/T 38636 crypto toolkit, **not a protocol
implementation** — there is no handshake state machine, no record framing, and
no transport I/O; sequencing and I/O stay the caller's. The deprotect entries
compute the post-strip plaintext length internally and never take it as a
parameter, because that length is secret; the CBC path's inner HMAC is
length-independent by construction (`ct_tlcp_cbc_deprotect` gates it). Record
key handles are per-direction and freed by the caller.

**Chain and pair verification** are **structural** trust only.
`gmcrypto_x509_verify_chain` and `gmcrypto_tlcp_verify_pair` return
`GMCRYPTO_OK` on valid arguments and write the verdict to `*out_verified` (`1`
for verified, `0` for rejected; `GMCRYPTO_ERR` on NULL/invalid arguments). A
`1` in `*out_verified` means the chain links to an anchor you supplied — it
does **not** mean the certificate belongs to the endpoint you dialed. Binding
an identity to a peer is the caller's decision, permanently.

```bash
cargo build -p gmcrypto-c --release   # the complete ABI — no feature flags
```

**SM4-XTS** takes a 32-byte key (`Key1 ‖ Key2`; `Key1 == Key2` is
rejected) and a 16-byte tweak (the per-sector data-unit identifier,
caller-unique per key). It is length-preserving and **confidentiality
only — it does not authenticate**; use an AEAD mode if you need
integrity. Sizes are exported as `GMCRYPTO_SM4_XTS_KEY_SIZE` (32) and
`GMCRYPTO_SM4_BLOCK_SIZE` (16).

The **`*_sectors`** variants encrypt/decrypt a contiguous run of equal-size
sectors **in place** (`buf` is both input and output; `buf_len` must be a
whole multiple of `sector_size`), deriving sector `i`'s tweak as
little-endian-128(`start_sector + i`) — the standard disk-XTS LBA convention.
`start_sector` is a `uint64_t`. **Sector numbers must be unique within an
XTS-key namespace** — do not encrypt multiple devices / partitions / snapshots
under one key all starting at sector 0 (use absolute LBAs or a per-device
key); reuse leaks block-equality structure. On `GMCRYPTO_ERR` (bad
`sector_size`, bad `buf_len` multiple, weak key, null) `buf` is untouched; a
zero-length run is a vacuous success (but the key is still validated).

## Header

The committed header at [`include/gmcrypto.h`](include/gmcrypto.h)
defines the 1.x C ABI contract. To regenerate after editing the FFI
surface in [`src/lib.rs`](src/lib.rs):

```bash
cargo build -p gmcrypto-c --features regen-header
```

CI verifies the committed header is in sync via `git diff --exit-code`
on every PR.

## Linking against C

Run these from the repository root. Put the library **after** the
source file: GNU `ld` resolves symbols left to right, so
`-lgmcrypto_c` before `sm2_sign.c` fails with undefined references.

```bash
# Build the shared and static libraries into target/release.
cargo build -p gmcrypto-c --release

# Compile a C consumer against the shared library.
gcc -I crates/gmcrypto-c/include \
    crates/gmcrypto-c/examples/sm2_sign.c \
    -L target/release -lgmcrypto_c \
    -o sm2_sign

# Run (set LD_LIBRARY_PATH on Linux / DYLD_LIBRARY_PATH on macOS):
LD_LIBRARY_PATH=target/release ./sm2_sign
```

Static linking:

```bash
gcc -I crates/gmcrypto-c/include \
    crates/gmcrypto-c/examples/sm2_sign.c \
    target/release/libgmcrypto_c.a \
    -o sm2_sign-static
./sm2_sign-static
```

## Failure-mode invariant

Every entry point returning `int` follows the workspace
failure-mode discipline:

- `0` (= `GMCRYPTO_OK`) on success.
- Non-zero (= `GMCRYPTO_ERR` etc.) on failure. **All non-zero
  returns are equivalent**; do not distinguish failure modes by
  the specific value.

Per Q4.8 in [`docs/v0.4-scope.md`](../../docs/v0.4-scope.md):
distinguishing failure modes (wrong password vs. malformed PEM
vs. inner-key-parse failure) would introduce a password-oracle
attack surface. C consumers MUST treat all non-zero returns as
opaque.

## Output buffer convention

Variable-length output (signatures, ciphertexts, PKCS#8 blobs)
uses the `(out_ptr, out_capacity, out_actual_len)` shape per
Q4.13:

```c
size_t actual = 0;
int rc = gmcrypto_sm2_sign(
    key, NULL, 0,         /* signer_id = DEFAULT */
    msg, msg_len,
    sig_buf, sizeof sig_buf,
    &actual);
if (rc != GMCRYPTO_OK) {
    if (actual > sizeof sig_buf) {
        /* too-small buffer; `actual` carries the required length */
    } else {
        /* other failure */
    }
}
```

On too-small buffer: `rc != 0`, `*out_actual_len` set to the
required length, `out_ptr` unmodified.

## Handle ownership

Release every owned handle exactly once. Call the matching `_free` for
keys, builders and other live handles, including streams you abort.
`_free(NULL)` is a no-op. Signing a CSR borrows the builder and returns a
separately owned CSR.

The following calls consume and free their handle even on error. Clear
the pointer after the call and never pass it to `_free` again.

- `_finalize`, `_finalize_with_tag_len`, `_finalize_verify` and
  `gmcrypto_hmac_sm3_verify`
- SM2 key exchange `_confirm`, `_finish`, `_derive_unconfirmed` and
  `_respond_unconfirmed`

`gmcrypto_sm2_kx_responder_respond_unconfirmed_with_rng` consumes the
responder only when the callback pointer is non-null. If the callback
pointer is null, the caller still owns the responder.

Private-key handles inherit `ZeroizeOnDrop` from gmcrypto-core; the
inner scalar / round keys are zeroized before the heap slot is
freed.

## RNG sourcing

Randomized entry points (`gmcrypto_sm2_privkey_generate`,
`gmcrypto_sm2_sign`, `gmcrypto_sm2_sign_digest`, `gmcrypto_sm2_encrypt`,
`gmcrypto_sm2_encrypt_c1c3c2`, `gmcrypto_sm2_privkey_to_pkcs8`,
`gmcrypto_sm2_kx_initiator_new`, `gmcrypto_sm2_kx_responder_respond`,
`gmcrypto_sm2_kx_responder_respond_unconfirmed`, `gmcrypto_tlcp_protect_cbc`,
`gmcrypto_x509_csr_builder_sign`, and `gmcrypto_x509_csr_builder_sign_with_id`)
source randomness from `getrandom::SysRng` internally.

For caller-supplied randomness (HSMs, deterministic KATs, or custom
entropy sources), pass a `gmcrypto_rng_callback` plus opaque `void *`
context to the `_with_rng` variants: `gmcrypto_sm2_privkey_generate_with_rng`,
`gmcrypto_sm2_sign_with_rng`, `gmcrypto_sm2_sign_digest_with_rng`,
`gmcrypto_sm2_encrypt_with_rng`,
`gmcrypto_sm2_kx_initiator_new_with_rng`,
`gmcrypto_sm2_kx_responder_respond_with_rng`,
`gmcrypto_sm2_kx_responder_respond_unconfirmed_with_rng`,
`gmcrypto_tlcp_protect_cbc_with_rng`, `gmcrypto_x509_csr_builder_sign_with_rng`,
and `gmcrypto_x509_csr_builder_sign_with_id_and_rng`. A null or failing callback
collapses to the single `GMCRYPTO_ERR` (or `NULL` for handle constructors).

## `unsafe_code` posture

Per Q4.7 in the scope doc: `gmcrypto-c` cannot satisfy
`unsafe_code = "forbid"` because raw-pointer dereferencing and
`Box::from_raw` are inherent to FFI. Every `unsafe` block carries
a `// SAFETY:` comment naming the caller-side preconditions. The
core crate [`gmcrypto-core`](../gmcrypto-core) itself stays
`unsafe_code = "forbid"`.

## SemVer

`gmcrypto-c` versions in lockstep with `gmcrypto-core` and follows
[Semantic Versioning](https://semver.org/). Within the `1.x` line,
exported C symbols, signatures, struct layouts, and constants are
stable; minor releases are strictly additive, and breaking C ABI
changes require a `2.0` major bump.

`gmcrypto_sm2_privkey_to_sec1_be` is part of the stable `1.x` C ABI
(keeping its `sec1` suffix while wrapping Rust's
`Sm2PrivateKey::to_bytes_be`). The caller **MUST** zeroize the
returned 32-byte scalar buffer after use (e.g., via `GMCRYPTO_ZEROIZE`
or a platform secure-zero primitive).
