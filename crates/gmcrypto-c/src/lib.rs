//! C ABI for `gmcrypto-core`.
//!
//! Exposes SM2 (message-level and streaming-hasher/digest sign/verify, key
//! generation and public-key derivation, encrypt/decrypt, and — since v1.2 —
//! the GM/T 0003.3 key exchange with key confirmation) / SM3 / SM4
//! (ECB/CBC/CTR/GCM/CCM/XTS, with streaming CBC/CTR/GCM handles, a
//! length-committed streaming CCM encryptor and an incremental-input
//! buffered CCM decryptor) / HKDF-SM3 / HMAC-SM3 / PBKDF2-HMAC-SM3 plus SM2
//! key import/export and — since v1.4 — X.509-with-SM2 leaf certificate
//! parse + signature verify (NO trust decisions) to C / C++ / Python /
//! Go / Zig / Ruby callers via opaque handles and a cbindgen-generated
//! header at `include/gmcrypto.h`.
//!
//! # Failure-mode invariant
//!
//! Every entry point returning `c_int` uses the convention:
//!
//! - `0` = success.
//! - Non-zero = failure (single-`Failed`-equivalent per the workspace
//!   failure-mode invariant; **no enumerated error codes**).
//!
//! C callers MUST treat all non-zero returns as opaque failure. Per
//! Q4.8 in `docs/v0.4-scope.md`, distinguishing failure modes would
//! introduce a padding-oracle / wrong-password-oracle attack surface.
//!
//! # Output buffer convention
//!
//! Entry points emitting variable-length output (signatures,
//! ciphertexts, PKCS#8 blobs) follow the
//! `(out_ptr, out_capacity, out_actual_len)` shape per Q4.13:
//!
//! - `out_ptr`: caller-allocated buffer.
//! - `out_capacity`: buffer length in bytes.
//! - `out_actual_len`: pointer to a `size_t` where the entry point
//!   writes the actual output length (or the required capacity if
//!   the buffer was too small).
//!
//! On too-small buffer: return non-zero, write the required length
//! to `*out_actual_len`, do not modify `out_ptr`.
//!
//! # Handle ownership
//!
//! Release every owned handle exactly once. A consuming call such as
//! `_finalize` or `gmcrypto_hmac_sm3_verify` frees the handle even on
//! error. Use the matching `_free` only for handles you still own.
//! See each function's ownership contract. Double-free and use-after-free
//! are undefined behaviour. Calling `_free(NULL)` is a no-op.
//!
//! # Constant-time
//!
//! The FFI shim itself does not introduce new secret-touching paths.
//! Every cryptographic operation runs in `gmcrypto-core`'s already-
//! dudect-gated code. The null-pointer check at each entry point
//! is constant-time (single integer compare); the return-on-null
//! early-exit has a different timing signature than a successful
//! call, but the attacker who could measure this is local-host and
//! has far more invasive options.
//!
//! # Panic discipline
//!
//! Every entry point wraps its body in `std::panic::catch_unwind`.
//! Rust panics unwinding into C are undefined behaviour; on panic
//! we convert to a non-zero return. Per the failure-mode invariant,
//! the C caller cannot distinguish panic from other failure modes.
//!
//! # Caller-supplied RNG callback
//!
//! Entry points ending in `_with_rng` or `_with_id_and_rng` accept a
//! [`gmcrypto_rng_callback`] function pointer plus an opaque `context`.
//! Before returning `0` (success), the callback MUST fill all `buf_len` bytes
//! of `buf` with cryptographically secure random bytes. While the callback
//! runs, re-entrancy into `gmcrypto-c` is forbidden, and every handle and
//! input slice borrowed by the enclosing `*_with_rng` call (builders, keys,
//! responder handles, explicit signer IDs, messages, plaintexts, peer points)
//! MUST remain valid, unmodified, and non-overlapping with `buf`.

#![warn(missing_docs)]
#![allow(clippy::missing_safety_doc)]
// C consumers expect snake_case-named opaque struct types
// (`gmcrypto_sm3_t`, `gmcrypto_sm2_privkey_t`, ...); the Rust
// convention warning is suppressed crate-wide for these.
#![allow(non_camel_case_types)]
// v0.4 W4 / Q4.7 — this is the FFI shim crate; raw-pointer
// dereferencing and `Box::from_raw` are inherent. The raw-pointer
// primitives (slice reconstruction and `ptr::write`) are localized
// to documented helpers (`try_slice`, `try_inout_slice_mut`,
// `write_exact`, `write_output`, `collect_cert_refs`); the `Box::from_raw`,
// `&*`/`&mut *`, and `as_ref` deref blocks each carry an inline
// `// SAFETY:` comment naming the caller-side preconditions, and
// helper call-sites rely on the helper's documented contract rather
// than repeating it. The Cargo.toml lint `unsafe_code = "warn"`
// flags any new `unsafe` for reviewer attention rather than blocking
// compile. `gmcrypto-core` itself stays `unsafe_code = "forbid"`.
#![allow(unsafe_code)]

use core::ffi::{c_char, c_int, c_void};
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use core::ptr;
use core::slice;

use gmcrypto_core::asn1::ciphertext::{
    decode as ciphertext_der_decode, encode as ciphertext_der_encode,
};
use gmcrypto_core::hmac::{HmacSm3 as InnerHmacSm3, hmac_sm3};
use gmcrypto_core::kdf::{hkdf_sm3, hkdf_sm3_expand, hkdf_sm3_extract, pbkdf2_hmac_sm3};
use gmcrypto_core::sm2::raw_ciphertext::{decode_c1c2c3_legacy, decode_c1c3c2, encode_c1c3c2};
use gmcrypto_core::sm2::{
    DEFAULT_SIGNER_ID, Sm2Digest, Sm2Hasher as InnerSm2Hasher, Sm2PrivateKey, Sm2PublicKey,
    decrypt as sm2_decrypt, encrypt as sm2_encrypt, sign_digest, sign_with_id, verify_digest,
    verify_with_id,
};
// v1.2 — SM2 key-exchange (GM/T 0003.3) FFI. Always compiled into the
// C ABI (the v0.23 W3 posture: `sm2-key-exchange` is enabled
// unconditionally on the core dep — see Cargo.toml).
use gmcrypto_core::sm2::key_exchange::{
    Sm2KxConfirm, Sm2KxEphemeralPoint, Sm2KxInitiator as InnerSm2KxInitiator,
    Sm2KxInitiatorWaiting as InnerSm2KxInitiatorWaiting, Sm2KxResponder as InnerSm2KxResponder,
    Sm2KxResponderWaiting as InnerSm2KxResponderWaiting,
};
use gmcrypto_core::sm3::{Sm3 as InnerSm3, hash as sm3_hash};
use gmcrypto_core::sm4::{
    Sm4CbcDecryptor as InnerSm4CbcDec, Sm4CbcEncryptor as InnerSm4CbcEnc, Sm4Cipher,
    Sm4CtrCipher as InnerSm4CtrCipher, mode_cbc, mode_ctr,
};
// v0.9 W4 — single-shot AEAD (SM4-GCM / SM4-CCM) FFI. v0.23 W3 (A-1):
// always compiled into the C ABI (the forwarding `sm4-aead` feature was
// removed; `gmcrypto-core` is pulled with `sm4-aead` always enabled).
use gmcrypto_core::sm4::{
    GcmTagLen, Sm4CcmDecryptor as InnerSm4CcmDec, Sm4CcmEncryptor as InnerSm4CcmEnc,
    Sm4GcmDecryptor as InnerSm4GcmDec, Sm4GcmEncryptor as InnerSm4GcmEnc, mode_ccm, mode_gcm,
};
// v0.13 — single-shot SM4-XTS FFI. v0.23 W3 (A-1): always compiled into
// the C ABI (the forwarding `sm4-xts` feature was removed).
use gmcrypto_core::sm4::mode_xts;
// v1.4 (Q4.10) — X.509-with-SM2 certificate parse + verify, always-on
// in the C ABI (`x509` enabled unconditionally on the core dep).
// v1.21 — PKCS#10 SM2 CSR handle + builder (`x509::csr`) joins under the same
// always-on `x509` feature.
use gmcrypto_core::x509::csr::{CertificationRequest, CsrBuilder, SubjectName};
use gmcrypto_core::x509::{Certificate, KeyUsage, X509Time};
use gmcrypto_core::{pem, pkcs8};
use rand_core::TryRng;
use zeroize::Zeroize;

// ============================================================
// Constants exported to the C side.
// ============================================================

/// Success return code.
pub const GMCRYPTO_OK: c_int = 0;

/// Generic failure return code. All non-zero returns are equivalent
/// per the failure-mode invariant; this constant exists only as a
/// convenience for C callers that want a named symbol for the
/// not-success case.
pub const GMCRYPTO_ERR: c_int = -1;

/// SM3 digest output size in bytes (32 = 256 bits).
pub const GMCRYPTO_SM3_DIGEST_SIZE: usize = 32;

/// SM4 block size in bytes (16 = 128 bits).
pub const GMCRYPTO_SM4_BLOCK_SIZE: usize = 16;

/// SM4 key size in bytes (16 = 128 bits).
pub const GMCRYPTO_SM4_KEY_SIZE: usize = 16;

/// SM4-XTS key size in bytes (32 = `Key1 ‖ Key2`, two 128-bit keys).
pub const GMCRYPTO_SM4_XTS_KEY_SIZE: usize = 2 * GMCRYPTO_SM4_KEY_SIZE;

/// SEC1 uncompressed-point size for SM2 public keys
/// (`04 || X || Y` = 65 bytes).
pub const GMCRYPTO_SM2_SEC1_UNCOMPRESSED_SIZE: usize = 65;

/// SEC1 compressed-point size for SM2 public keys
/// (`02 || X` or `03 || X` = 33 bytes; v1.21).
pub const GMCRYPTO_SM2_SEC1_COMPRESSED_SIZE: usize = 33;

/// SM2 private-key scalar size in bytes (32 = 256 bits big-endian).
pub const GMCRYPTO_SM2_SCALAR_SIZE: usize = 32;

/// SM2 key-exchange confirmation-tag size in bytes (`S_A` / `S_B` are
/// SM3 digests; v1.2). Ephemeral points `R_A` / `R_B` use
/// [`GMCRYPTO_SM2_SEC1_UNCOMPRESSED_SIZE`] (65).
pub const GMCRYPTO_SM2_KX_CONFIRM_SIZE: usize = 32;

// ============================================================
// Opaque handle types (cbindgen emits as forward-declared structs).
// ============================================================

/// Opaque handle for a streaming SM3 hasher.
pub struct gmcrypto_sm3_t {
    inner: InnerSm3,
}

/// Opaque handle for a streaming HMAC-SM3 keyed MAC.
pub struct gmcrypto_hmac_sm3_t {
    inner: InnerHmacSm3,
}

/// Opaque handle for an SM4 cipher (key-scheduled).
pub struct gmcrypto_sm4_t {
    inner: Sm4Cipher,
}

/// Opaque handle for a streaming SM4-CBC encryptor (v0.5 W1).
/// Construct with [`gmcrypto_sm4_cbc_encryptor_new`], feed plaintext via
/// [`gmcrypto_sm4_cbc_encryptor_update`], emit the trailing PKCS#7-
/// padded block(s) via [`gmcrypto_sm4_cbc_encryptor_finalize`].
pub struct gmcrypto_sm4_cbc_encryptor_t {
    inner: InnerSm4CbcEnc,
}

/// Opaque handle for a streaming SM4-CBC decryptor (v0.5 W1). Same
/// buffer-back-by-one padding-oracle defense as the v0.3 W5 Rust
/// streaming surface: the most recent decrypted block is held back
/// from emission until [`gmcrypto_sm4_cbc_decryptor_finalize`]
/// confirms it is the last block and validates the PKCS#7 padding.
pub struct gmcrypto_sm4_cbc_decryptor_t {
    inner: InnerSm4CbcDec,
}

/// Opaque handle for a streaming SM4-CTR cipher (v1.19). Encryption and
/// decryption are symmetric XOR with the SM4 keystream.
///
/// The 128-bit initial counter increments as a big-endian integer modulo
/// `2^128`. Construct with [`gmcrypto_sm4_ctr_cipher_new`], process chunks
/// with [`gmcrypto_sm4_ctr_cipher_update`] (partial-block unused keystream
/// carries across calls), and release/wipe via
/// [`gmcrypto_sm4_ctr_cipher_free`] (`NULL` is a no-op; there is no
/// separate `_finalize`). **Confidentiality only — SM4-CTR does not
/// authenticate**, and callers MUST keep counter ranges disjoint per key.
pub struct gmcrypto_sm4_ctr_cipher_t {
    inner: InnerSm4CtrCipher,
}

/// Opaque handle for a streaming (incremental-input) SM4-GCM encryptor
/// (v0.10 W1). Output-streaming: each
/// [`gmcrypto_sm4_gcm_encryptor_update`] emits the ciphertext for its
/// chunk; [`gmcrypto_sm4_gcm_encryptor_finalize`] emits the 16-byte tag.
/// Construct with [`gmcrypto_sm4_gcm_encryptor_new`]; pair with exactly
/// one finalize (which frees the handle) **or** one
/// [`gmcrypto_sm4_gcm_encryptor_free`].
pub struct gmcrypto_sm4_gcm_encryptor_t {
    inner: InnerSm4GcmEnc,
    poisoned: bool,
}

/// Opaque handle for a streaming (incremental-input, output-BUFFERED)
/// SM4-GCM decryptor (v0.10 W2). Commit-on-verify:
/// [`gmcrypto_sm4_gcm_decryptor_update`] buffers ciphertext and emits
/// **nothing**; [`gmcrypto_sm4_gcm_decryptor_finalize_verify`] releases
/// the full plaintext only after a constant-time tag check. Memory is
/// `O(message)`. Construct with [`gmcrypto_sm4_gcm_decryptor_new`].
pub struct gmcrypto_sm4_gcm_decryptor_t {
    inner: InnerSm4GcmDec,
}

/// Opaque handle for a length-committed streaming SM4-CCM encryptor
/// (v1.13). The plaintext length and the tag length are committed at
/// gmcrypto_sm4_ccm_encryptor_new (CCM encodes both in its first CBC-MAC
/// block, RFC 3610 section 2.2); in exchange every
/// gmcrypto_sm4_ccm_encryptor_update emits the ciphertext for its chunk
/// with O(chunk) memory, and gmcrypto_sm4_ccm_encryptor_finalize emits
/// the committed tag. Pair each handle with exactly one finalize (which
/// frees it) OR one gmcrypto_sm4_ccm_encryptor_free. The key schedule and
/// all stream state are wiped when the handle is freed (best-effort: stack
/// copies and register spills are outside what the wipe reaches).
pub struct gmcrypto_sm4_ccm_encryptor_t {
    inner: InnerSm4CcmEnc,
}

/// Opaque handle for an incremental-input, output-BUFFERED SM4-CCM
/// decryptor (v1.13) — not a streaming type: CCM authenticates the
/// plaintext and needs the total length first, so
/// gmcrypto_sm4_ccm_decryptor_update buffers ciphertext and emits
/// NOTHING, and gmcrypto_sm4_ccm_decryptor_finalize_verify releases the
/// whole plaintext only after a constant-time tag check
/// (commit-on-verify). Memory is O(message), bounded by the nonce's
/// payload ceiling. Construct with gmcrypto_sm4_ccm_decryptor_new. The key
/// schedule and buffers are wiped when the handle is freed (best-effort).
pub struct gmcrypto_sm4_ccm_decryptor_t {
    inner: InnerSm4CcmDec,
}

/// Opaque handle for an SM2 private key.
pub struct gmcrypto_sm2_privkey_t {
    inner: Sm2PrivateKey,
}

/// Opaque handle for an SM2 public key.
pub struct gmcrypto_sm2_pubkey_t {
    inner: Sm2PublicKey,
}

/// Opaque handle for a streaming GB/T 32918.2 SM2 digest hasher computing
/// `e = SM3(Z_A || M)`. Construct with [`gmcrypto_sm2_hasher_new`] (binds
/// `DEFAULT_SIGNER_ID`) or [`gmcrypto_sm2_hasher_new_with_id`] (explicit ID),
/// absorb message chunks via [`gmcrypto_sm2_hasher_update`], and finish with
/// exactly one terminal call: [`gmcrypto_sm2_hasher_finalize`] (which
/// consumes and frees the handle even on output error) **or**
/// [`gmcrypto_sm2_hasher_free`] (abort path). Do NOT call `_free` after
/// `_finalize`.
pub struct gmcrypto_sm2_hasher_t {
    inner: InnerSm2Hasher,
}

/// Opaque handle for an SM2 key-exchange INITIATOR (party A; GM/T
/// 0003.3, v1.2). Born already awaiting the responder's reply —
/// [`gmcrypto_sm2_kx_initiator_new`] samples the ephemeral internally
/// and writes `R_A` immediately, so no pre-ephemeral state exists in
/// C. Pair with exactly one [`gmcrypto_sm2_kx_initiator_confirm`]
/// (which consumes + frees) **or** one
/// [`gmcrypto_sm2_kx_initiator_free`].
pub struct gmcrypto_sm2_kx_initiator_t {
    inner: InnerSm2KxInitiatorWaiting,
    klen: usize,
}

/// Internal state for the responder handle. The Rust `respond`
/// consumes the responder, so a FAILED respond leaves nothing to
/// retry with — the handle transitions to `Spent` and every further
/// call fails (the caller frees it). A successful respond moves to
/// `Waiting`; a second `_respond` on a `Waiting` handle returns
/// `GMCRYPTO_ERR` **without** touching the in-flight state.
enum InnerKxResponderState {
    // Boxed: the live variants are large (static key + points + Z
    // hashes) next to the zero-size `Spent` (clippy
    // large-enum-variant); the handle itself is heap-allocated anyway.
    Fresh(Box<InnerSm2KxResponder>),
    Waiting(Box<InnerSm2KxResponderWaiting>),
    Spent,
}

/// Opaque handle for an SM2 key-exchange RESPONDER (party B; GM/T
/// 0003.3, v1.2). Lifecycle: [`gmcrypto_sm2_kx_responder_new`] →
/// [`gmcrypto_sm2_kx_responder_respond`] (takes `R_A`, emits
/// `R_B` + `S_B`) → [`gmcrypto_sm2_kx_responder_finish`] (takes
/// `S_A`, releases `K`, consumes + frees). Pair with exactly one
/// `_finish` **or** one [`gmcrypto_sm2_kx_responder_free`].
pub struct gmcrypto_sm2_kx_responder_t {
    state: InnerKxResponderState,
    klen: usize,
}

// ============================================================
// Helpers — all `unsafe` localized here with SAFETY comments.
// ============================================================

/// Reconstruct a `&[u8]` from a `(ptr, len)` pair, treating `(NULL, 0)`
/// as an empty slice.
///
/// # Safety
/// - `ptr` must be valid for reads of `len` bytes, OR `len == 0`.
/// - The memory must not be mutated for the lifetime of the returned
///   slice.
#[allow(unsafe_code)]
unsafe fn try_slice<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if len == 0 {
        // `(NULL, 0)` and `(non-null, 0)` both denote empty input.
        Some(&[])
    } else if ptr.is_null() {
        None
    } else {
        // SAFETY: caller guarantees ptr is valid for `len` bytes.
        Some(unsafe { slice::from_raw_parts(ptr, len) })
    }
}

/// Reconstruct a `&mut [u8]` from a `(ptr, len)` pair for genuinely
/// **in-place read+write** caller buffers (such as SM4 block and XTS
/// multi-sector transforms).
///
/// **Never** use this helper for write-only output buffers (`malloc` or
/// uninitialized C stack arrays): `slice::from_raw_parts_mut` requires all
/// `len` bytes to be already initialized before the slice is created. Use
/// [`write_exact`] / [`write_output`] for write-only outputs instead.
///
/// # Safety
/// - `ptr` must point to `len` consecutive **already-initialized** bytes valid
///   for both reads and writes, OR `len == 0`.
/// - The memory must not be aliased for the lifetime of the returned slice.
#[allow(unsafe_code)]
unsafe fn try_inout_slice_mut<'a>(ptr: *mut u8, len: usize) -> Option<&'a mut [u8]> {
    if len == 0 {
        Some(&mut [])
    } else if ptr.is_null() {
        None
    } else {
        // SAFETY: caller guarantees `ptr` points to `len` initialized bytes
        // valid for read+write and unaliased.
        Some(unsafe { slice::from_raw_parts_mut(ptr, len) })
    }
}

/// Copy `bytes` into a write-only caller output buffer `out` that is NOT
/// required to be initialized beforehand (C `malloc` or uninitialized stack
/// storage). Never constructs `&mut [u8]` over caller memory.
///
/// Returns [`GMCRYPTO_OK`] immediately when `bytes.is_empty()` without
/// dereferencing `out`; returns [`GMCRYPTO_ERR`] when `!bytes.is_empty()` and
/// `out.is_null()`.
///
/// # Safety
/// - When `!bytes.is_empty()` and `!out.is_null()`, `out` must be valid for
///   writes of `bytes.len()` bytes and must not overlap `bytes`.
#[allow(unsafe_code)]
unsafe fn write_exact(bytes: &[u8], out: *mut u8) -> c_int {
    if bytes.is_empty() {
        return GMCRYPTO_OK;
    }
    if out.is_null() {
        return GMCRYPTO_ERR;
    }
    // SAFETY: `out` is non-null and valid for `bytes.len()` writes per caller
    // contract; `bytes` resides in a disjoint Rust buffer/allocation and does
    // not overlap `out`.
    unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len()) };
    GMCRYPTO_OK
}

/// Write a slice into a caller-supplied `(out, out_capacity,
/// out_actual_len)` buffer per the v0.4 W4 / Q4.13 convention.
/// Returns [`GMCRYPTO_OK`] on success or [`GMCRYPTO_ERR`] if the
/// buffer is too small (and writes the required length to
/// `*out_actual_len` without modifying `out`).
///
/// Never constructs `&mut [u8]` over `out`, so uninitialized C buffers
/// (`malloc`, uninitialized stack arrays) are sound under Rust 1.87.
///
/// # Safety
/// - When `!bytes.is_empty()`, `bytes.len() <= out_capacity`, and
///   `!out.is_null()`, `out` must be valid for writes of `bytes.len()` bytes
///   and must not overlap `bytes` (every caller passes either a local Rust
///   buffer or a private `Vec<u8>` owned inside an opaque handle whose interior
///   address is never exposed across FFI).
/// - `out_actual_len` must be NULL or valid for one `usize` write.
#[allow(unsafe_code)]
unsafe fn write_output(
    bytes: &[u8],
    out: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    if out_actual_len.is_null() {
        return GMCRYPTO_ERR;
    }
    // SAFETY: `out_actual_len` verified non-null above.
    unsafe { ptr::write(out_actual_len, bytes.len()) };
    if bytes.len() > out_capacity {
        return GMCRYPTO_ERR;
    }
    // SAFETY: `bytes.len() <= out_capacity` checked above; forwarded
    // non-overlap + writable-buffer contract.
    unsafe { write_exact(bytes, out) }
}

/// Catch any panic and convert to a [`GMCRYPTO_ERR`] return. Per the
/// failure-mode invariant, the C caller cannot distinguish panic
/// from other failure modes — which is the intended posture.
#[inline]
fn ffi_guard<F: FnOnce() -> c_int + std::panic::UnwindSafe>(f: F) -> c_int {
    std::panic::catch_unwind(f).unwrap_or(GMCRYPTO_ERR)
}

// ============================================================
// Version string.
// ============================================================

/// Returns a NUL-terminated string with the `gmcrypto-c` crate version,
/// tracking Cargo's `CARGO_PKG_VERSION` at build time (e.g. `"1.0.0"`).
/// The returned pointer is to a static `&'static CStr` and must NOT be
/// freed by the caller.
#[unsafe(no_mangle)]
pub extern "C" fn gmcrypto_version() -> *const c_char {
    // The version string lives in the binary; static lifetime. Derived from
    // CARGO_PKG_VERSION so it auto-tracks the workspace version bump (the
    // literal previously drifted — it still read "0.4.0" on the 1.0.0 crate).
    const VERSION: &core::ffi::CStr = match core::ffi::CStr::from_bytes_with_nul(
        concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes(),
    ) {
        Ok(s) => s,
        Err(_) => unreachable!(),
    };
    VERSION.as_ptr()
}

// ============================================================
// SM3 — single-shot + streaming.
// ============================================================

/// Single-shot SM3 hash. Writes 32 bytes to `out_digest`.
///
/// # Returns
/// [`GMCRYPTO_OK`] on success; [`GMCRYPTO_ERR`] on invalid input
/// (null `out_digest`, null `msg` with non-zero `msg_len`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm3_hash(
    msg: *const u8,
    msg_len: usize,
    out_digest: *mut u8,
) -> c_int {
    ffi_guard(|| {
        // SAFETY: contract documented on each helper.
        let input = match unsafe { try_slice(msg, msg_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        if out_digest.is_null() {
            return GMCRYPTO_ERR;
        }
        let digest = sm3_hash(input);
        // SAFETY: `out_digest` is non-null and valid for 32 writes; `digest`
        // is a local stack array disjoint from caller memory.
        unsafe { write_exact(&digest, out_digest) }
    })
}

/// Construct a fresh streaming SM3 hasher. End its lifetime exactly once.
/// Call [`gmcrypto_sm3_finalize`] to produce the digest or [`gmcrypto_sm3_free`]
/// to abort. Finalization frees the handle even on error.
///
/// Never returns NULL: construction is infallible apart from heap allocation,
/// and allocation failure aborts the process via Rust's global allocator
/// (it does not — and cannot, on stable Rust — return NULL here).
#[unsafe(no_mangle)]
pub extern "C" fn gmcrypto_sm3_new() -> *mut gmcrypto_sm3_t {
    let boxed = Box::new(gmcrypto_sm3_t {
        inner: InnerSm3::new(),
    });
    Box::into_raw(boxed)
}

/// Absorb `data` into the streaming SM3 hasher.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm3_update(
    hasher: *mut gmcrypto_sm3_t,
    data: *const u8,
    data_len: usize,
) -> c_int {
    ffi_guard(|| {
        if hasher.is_null() {
            return GMCRYPTO_ERR;
        }
        let input = match unsafe { try_slice(data, data_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        // SAFETY: `hasher` non-null per check above; caller guarantees
        // unique access for the duration of this call.
        let h = unsafe { &mut *hasher };
        h.inner.update(input);
        GMCRYPTO_OK
    })
}

/// Consume the streaming SM3 hasher and write the digest to
/// `out_digest`. The handle is **freed** by this call (even on error);
/// do not call [`gmcrypto_sm3_free`] on it afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm3_finalize(
    hasher: *mut gmcrypto_sm3_t,
    out_digest: *mut u8,
) -> c_int {
    ffi_guard(|| {
        if hasher.is_null() {
            return GMCRYPTO_ERR;
        }
        // SAFETY: hasher non-null and came from `Box::into_raw`; take
        // ownership before validating `out_digest` so the handle is freed
        // even on output error.
        let boxed = unsafe { Box::from_raw(hasher) };
        if out_digest.is_null() {
            return GMCRYPTO_ERR;
        }
        let digest = boxed.inner.finalize();
        // SAFETY: `out_digest` is non-null and valid for 32 writes; `digest`
        // is a local stack array disjoint from caller memory.
        unsafe { write_exact(&digest, out_digest) }
    })
}

/// Free a streaming SM3 hasher. Passing NULL is a no-op.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm3_free(hasher: *mut gmcrypto_sm3_t) {
    let _ = std::panic::catch_unwind(|| {
        if hasher.is_null() {
            return;
        }
        // SAFETY: hasher came from `Box::into_raw` and the caller has not
        // freed it before.
        drop(unsafe { Box::from_raw(hasher) });
    });
}

// ============================================================
// HMAC-SM3 — single-shot + streaming.
// ============================================================

/// Single-shot HMAC-SM3. Writes 32 bytes to `out_tag`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_hmac_sm3(
    key: *const u8,
    key_len: usize,
    msg: *const u8,
    msg_len: usize,
    out_tag: *mut u8,
) -> c_int {
    ffi_guard(|| {
        let k = match unsafe { try_slice(key, key_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let m = match unsafe { try_slice(msg, msg_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        if out_tag.is_null() {
            return GMCRYPTO_ERR;
        }
        let tag = hmac_sm3(k, m);
        // SAFETY: `out_tag` is non-null and valid for 32 writes; `tag` is a
        // local stack array disjoint from caller memory.
        unsafe { write_exact(&tag, out_tag) }
    })
}

/// Construct a fresh streaming HMAC-SM3 instance keyed with `key`.
/// Returns NULL on invalid input.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_hmac_sm3_new(
    key: *const u8,
    key_len: usize,
) -> *mut gmcrypto_hmac_sm3_t {
    let result = std::panic::catch_unwind(|| {
        let k = unsafe { try_slice(key, key_len) }?;
        Some(Box::into_raw(Box::new(gmcrypto_hmac_sm3_t {
            inner: InnerHmacSm3::new(k),
        })))
    });
    match result {
        Ok(Some(ptr)) => ptr,
        _ => ptr::null_mut(),
    }
}

/// Absorb `data` into the streaming HMAC-SM3 instance.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_hmac_sm3_update(
    mac: *mut gmcrypto_hmac_sm3_t,
    data: *const u8,
    data_len: usize,
) -> c_int {
    ffi_guard(|| {
        if mac.is_null() {
            return GMCRYPTO_ERR;
        }
        let input = match unsafe { try_slice(data, data_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        // SAFETY: `mac` is non-null per the check above; the caller
        // guarantees exclusive access for the duration of the call.
        let m = unsafe { &mut *mac };
        m.inner.update(input);
        GMCRYPTO_OK
    })
}

/// Consume the streaming HMAC-SM3 instance and write the 32-byte tag
/// to `out_tag`. The handle is **freed** by this call (even on error).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_hmac_sm3_finalize(
    mac: *mut gmcrypto_hmac_sm3_t,
    out_tag: *mut u8,
) -> c_int {
    ffi_guard(|| {
        if mac.is_null() {
            return GMCRYPTO_ERR;
        }
        // SAFETY: `mac` is non-null and came from `Box::into_raw`;
        // take ownership before validating `out_tag` so the handle is freed
        // even on output error.
        let boxed = unsafe { Box::from_raw(mac) };
        if out_tag.is_null() {
            return GMCRYPTO_ERR;
        }
        let tag = boxed.inner.finalize();
        // SAFETY: `out_tag` is non-null and valid for 32 writes; `tag` is a
        // local stack array disjoint from caller memory.
        unsafe { write_exact(&tag, out_tag) }
    })
}

/// Consume the streaming HMAC-SM3 instance and verify the candidate
/// tag in constant time. Returns [`GMCRYPTO_OK`] on match;
/// [`GMCRYPTO_ERR`] on mismatch. The handle is **freed** by this call
/// (even on error).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_hmac_sm3_verify(
    mac: *mut gmcrypto_hmac_sm3_t,
    expected_tag: *const u8,
) -> c_int {
    ffi_guard(|| {
        if mac.is_null() {
            return GMCRYPTO_ERR;
        }
        // SAFETY: `mac` is non-null and came from `Box::into_raw`;
        // take ownership before validating `expected_tag` so the handle is
        // freed even on input error.
        let boxed = unsafe { Box::from_raw(mac) };
        if expected_tag.is_null() {
            return GMCRYPTO_ERR;
        }
        let expected = match unsafe { try_slice(expected_tag, GMCRYPTO_SM3_DIGEST_SIZE) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let mut expected_arr = [0u8; GMCRYPTO_SM3_DIGEST_SIZE];
        expected_arr.copy_from_slice(expected);
        if boxed.inner.verify(&expected_arr) {
            GMCRYPTO_OK
        } else {
            GMCRYPTO_ERR
        }
    })
}

/// Free a streaming HMAC-SM3 instance. NULL is a no-op.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_hmac_sm3_free(mac: *mut gmcrypto_hmac_sm3_t) {
    let _ = std::panic::catch_unwind(|| {
        if mac.is_null() {
            return;
        }
        // SAFETY: `mac` came from `Box::into_raw` and has not been
        // freed (NULL handled above).
        drop(unsafe { Box::from_raw(mac) });
    });
}

// ============================================================
// PBKDF2-HMAC-SM3.
// ============================================================

/// Derive `out_len` bytes via PBKDF2-HMAC-SM3 over `(pwd, salt,
/// iterations)`. Writes into the caller-supplied `out` buffer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_pbkdf2_hmac_sm3(
    pwd: *const u8,
    pwd_len: usize,
    salt: *const u8,
    salt_len: usize,
    iterations: u32,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    ffi_guard(|| {
        let p = match unsafe { try_slice(pwd, pwd_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let s = match unsafe { try_slice(salt, salt_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let max_dklen = (GMCRYPTO_SM3_DIGEST_SIZE as u64) * u64::from(u32::MAX);
        if iterations == 0 || out_len == 0 || out.is_null() || (out_len as u64) > max_dklen {
            return GMCRYPTO_ERR;
        }
        let mut derived = vec![0u8; out_len];
        let rc = match pbkdf2_hmac_sm3(p, s, iterations, &mut derived) {
            Some(()) => {
                // SAFETY: `out` is non-null and valid for `out_len` writes;
                // `derived` is a freshly allocated disjoint Rust buffer.
                unsafe { write_exact(&derived, out) }
            }
            None => GMCRYPTO_ERR,
        };
        derived.zeroize();
        rc
    })
}

// ============================================================
// HKDF-SM3 (RFC 5869 over HMAC-SM3).
// ============================================================

/// RFC 5869 §2.3 maximum HKDF-SM3 output length (`255 * 32 = 8160` bytes).
const HKDF_SM3_MAX_OUTPUT: usize = 255 * GMCRYPTO_SM3_DIGEST_SIZE;

/// RFC 5869 §2.2 **HKDF-Extract** over HMAC-SM3. Writes a fixed 32-byte
/// pseudorandom key (`PRK`) to `out_prk`.
///
/// Empty `salt` and empty `ikm` are valid, including `(NULL, 0)` and
/// `(non-null, 0)`. An empty `salt` is treated identically to 32 zero bytes.
/// Input buffers (`salt`, `ikm`) and `out_prk` MUST be disjoint. Callers are
/// responsible for wiping secret input buffers and `out_prk` when no longer
/// needed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_hkdf_sm3_extract(
    salt: *const u8,
    salt_len: usize,
    ikm: *const u8,
    ikm_len: usize,
    out_prk: *mut u8,
) -> c_int {
    ffi_guard(|| {
        let s = match unsafe { try_slice(salt, salt_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let i = match unsafe { try_slice(ikm, ikm_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        if out_prk.is_null() {
            return GMCRYPTO_ERR;
        }
        let mut prk = hkdf_sm3_extract(s, i);
        // SAFETY: `out_prk` is non-null and valid for 32 writes; `prk` is a
        // local stack array disjoint from caller memory.
        let rc = unsafe { write_exact(&prk, out_prk) };
        prk.zeroize();
        rc
    })
}

/// RFC 5869 §2.3 **HKDF-Expand** over HMAC-SM3.
///
/// Expands the fixed 32-byte pseudorandom key `prk` with context `info` into
/// `out` (`out_len` bytes). Valid output lengths are `1..=8160` (`255 * 32`).
/// Empty `info` is valid, including `(NULL, 0)` and `(non-null, 0)`.
///
/// Invalid output lengths (`0` or `> 8160`) and null pointers are rejected
/// **before** writing anything to `out` (even when `out` is non-null).
/// Input buffers (`prk`, `info`) and `out` MUST be disjoint. Callers are
/// responsible for wiping `prk` and `out`; temporary `PRK` copies in the shim
/// are wiped before return.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_hkdf_sm3_expand(
    prk: *const u8,
    info: *const u8,
    info_len: usize,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    ffi_guard(|| {
        let p = match unsafe { try_slice(prk, GMCRYPTO_SM3_DIGEST_SIZE) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let inf = match unsafe { try_slice(info, info_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        if out.is_null() || out_len == 0 || out_len > HKDF_SM3_MAX_OUTPUT {
            return GMCRYPTO_ERR;
        }
        let mut prk_arr = [0u8; GMCRYPTO_SM3_DIGEST_SIZE];
        prk_arr.copy_from_slice(p);
        let mut derived = vec![0u8; out_len];
        let result = hkdf_sm3_expand(&prk_arr, inf, &mut derived);
        prk_arr.zeroize();
        let rc = match result {
            Some(()) => {
                // SAFETY: `out` is non-null and valid for `out_len` writes;
                // `derived` is a freshly allocated disjoint Rust buffer.
                unsafe { write_exact(&derived, out) }
            }
            None => GMCRYPTO_ERR,
        };
        derived.zeroize();
        rc
    })
}

/// Single-shot **HKDF-SM3** (RFC 5869 extract-then-expand over HMAC-SM3).
///
/// Derives `out_len` bytes (`1..=8160`) into `out` from `(salt, ikm, info)`.
/// Empty `salt`, `ikm`, and `info` are valid, including `(NULL, 0)` and
/// `(non-null, 0)`. An empty `salt` is treated identically to 32 zero bytes.
///
/// Invalid output lengths (`0` or `> 8160`) and null pointers are rejected
/// **before** writing anything to `out`. Input buffers (`salt`, `ikm`,
/// `info`) and `out` MUST be disjoint. Callers are responsible for wiping
/// `ikm` and `out`; internal `PRK` and expansion states are wiped before return.
#[allow(clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_hkdf_sm3(
    salt: *const u8,
    salt_len: usize,
    ikm: *const u8,
    ikm_len: usize,
    info: *const u8,
    info_len: usize,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    ffi_guard(|| {
        let s = match unsafe { try_slice(salt, salt_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let i = match unsafe { try_slice(ikm, ikm_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let inf = match unsafe { try_slice(info, info_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        if out.is_null() || out_len == 0 || out_len > HKDF_SM3_MAX_OUTPUT {
            return GMCRYPTO_ERR;
        }
        let mut derived = vec![0u8; out_len];
        let rc = match hkdf_sm3(s, i, inf, &mut derived) {
            Some(()) => {
                // SAFETY: `out` is non-null and valid for `out_len` writes;
                // `derived` is a freshly allocated disjoint Rust buffer.
                unsafe { write_exact(&derived, out) }
            }
            None => GMCRYPTO_ERR,
        };
        derived.zeroize();
        rc
    })
}

// ============================================================
// SM4 — block cipher (single-block) + CBC (single-shot).
// ============================================================

/// Construct an SM4 cipher from a 16-byte key. Returns NULL on null
/// key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_new(key: *const u8) -> *mut gmcrypto_sm4_t {
    let result = std::panic::catch_unwind(|| {
        let k = unsafe { try_slice(key, GMCRYPTO_SM4_KEY_SIZE) }?;
        let k_arr: &[u8; GMCRYPTO_SM4_KEY_SIZE] = k.try_into().ok()?;
        Some(Box::into_raw(Box::new(gmcrypto_sm4_t {
            inner: Sm4Cipher::new(k_arr),
        })))
    });
    match result {
        Ok(Some(p)) => p,
        _ => ptr::null_mut(),
    }
}

/// Encrypt one 16-byte block in place under the SM4 cipher.
///
/// WARNING: this is the raw SM4 block, not a cipher mode. Calling it in a
/// loop over a multi-block buffer is ECB — it leaks plaintext-block equality
/// and has no semantic security. To encrypt messages use a mode
/// (`gmcrypto_sm4_gcm_*` / `_ccm_*` authenticated; or `_cbc_*` / `_ctr_*` /
/// `_xts_*` confidentiality-only with a unique IV/nonce/tweak).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_encrypt_block(
    cipher: *const gmcrypto_sm4_t,
    block: *mut u8,
) -> c_int {
    ffi_guard(|| {
        if cipher.is_null() {
            return GMCRYPTO_ERR;
        }
        // SAFETY: `block` is an initialized 16-byte in-place read+write buffer.
        let b = match unsafe { try_inout_slice_mut(block, GMCRYPTO_SM4_BLOCK_SIZE) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let b_arr: &mut [u8; GMCRYPTO_SM4_BLOCK_SIZE] = match b.try_into() {
            Ok(a) => a,
            Err(_) => return GMCRYPTO_ERR,
        };
        // SAFETY: `cipher` is non-null per the check above; shared
        // borrow for the duration of the call.
        let c = unsafe { &*cipher };
        c.inner.encrypt_block(b_arr);
        GMCRYPTO_OK
    })
}

/// Decrypt one 16-byte block in place under the SM4 cipher.
///
/// WARNING: raw SM4 block, not a cipher mode (see
/// `gmcrypto_sm4_encrypt_block`). Looping it over a buffer is ECB
/// decryption — no semantic security, no authentication. Decrypt real
/// messages with a mode.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_decrypt_block(
    cipher: *const gmcrypto_sm4_t,
    block: *mut u8,
) -> c_int {
    ffi_guard(|| {
        if cipher.is_null() {
            return GMCRYPTO_ERR;
        }
        // SAFETY: `block` is an initialized 16-byte in-place read+write buffer.
        let b = match unsafe { try_inout_slice_mut(block, GMCRYPTO_SM4_BLOCK_SIZE) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let b_arr: &mut [u8; GMCRYPTO_SM4_BLOCK_SIZE] = match b.try_into() {
            Ok(a) => a,
            Err(_) => return GMCRYPTO_ERR,
        };
        // SAFETY: `cipher` is non-null per the check above; shared
        // borrow for the duration of the call.
        let c = unsafe { &*cipher };
        c.inner.decrypt_block(b_arr);
        GMCRYPTO_OK
    })
}

/// Free an SM4 cipher. NULL is a no-op.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_free(cipher: *mut gmcrypto_sm4_t) {
    let _ = std::panic::catch_unwind(|| {
        if cipher.is_null() {
            return;
        }
        // SAFETY: `cipher` came from `Box::into_raw` and has not
        // been freed (NULL handled above).
        drop(unsafe { Box::from_raw(cipher) });
    });
}

/// SM4-CBC single-shot encrypt with PKCS#7 padding. IV must be
/// caller-supplied and unpredictable (per NIST SP 800-38A
/// Appendix C). Output length is always `((pt_len / 16) + 1) * 16`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_cbc_encrypt(
    key: *const u8,
    iv: *const u8,
    pt: *const u8,
    pt_len: usize,
    out: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    ffi_guard(|| {
        let k = match unsafe { try_slice(key, GMCRYPTO_SM4_KEY_SIZE) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let iv_slice = match unsafe { try_slice(iv, GMCRYPTO_SM4_BLOCK_SIZE) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let p = match unsafe { try_slice(pt, pt_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let k_arr: &[u8; GMCRYPTO_SM4_KEY_SIZE] = match k.try_into() {
            Ok(a) => a,
            Err(_) => return GMCRYPTO_ERR,
        };
        let iv_arr: &[u8; GMCRYPTO_SM4_BLOCK_SIZE] = match iv_slice.try_into() {
            Ok(a) => a,
            Err(_) => return GMCRYPTO_ERR,
        };
        let ciphertext = mode_cbc::encrypt(k_arr, iv_arr, p);
        unsafe { write_output(&ciphertext, out, out_capacity, out_actual_len) }
    })
}

/// SM4-CBC single-shot decrypt. Single-`Failed` return on any
/// failure mode (length not multiple of 16, bad padding, key/IV
/// mismatch) per the failure-mode invariant.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_cbc_decrypt(
    key: *const u8,
    iv: *const u8,
    ct: *const u8,
    ct_len: usize,
    out: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    ffi_guard(|| {
        let k = match unsafe { try_slice(key, GMCRYPTO_SM4_KEY_SIZE) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let iv_slice = match unsafe { try_slice(iv, GMCRYPTO_SM4_BLOCK_SIZE) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let c = match unsafe { try_slice(ct, ct_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let k_arr: &[u8; GMCRYPTO_SM4_KEY_SIZE] = match k.try_into() {
            Ok(a) => a,
            Err(_) => return GMCRYPTO_ERR,
        };
        let iv_arr: &[u8; GMCRYPTO_SM4_BLOCK_SIZE] = match iv_slice.try_into() {
            Ok(a) => a,
            Err(_) => return GMCRYPTO_ERR,
        };
        match mode_cbc::decrypt(k_arr, iv_arr, c) {
            // SAFETY: write_output validates the caller buffer.
            Some(mut plaintext) => {
                let rc = unsafe { write_output(&plaintext, out, out_capacity, out_actual_len) };
                plaintext.zeroize();
                rc
            }
            None => GMCRYPTO_ERR,
        }
    })
}

// ============================================================
// SM4-CBC — streaming (v0.5 W1).
//
// Wraps `gmcrypto_core::sm4::{Sm4CbcEncryptor, Sm4CbcDecryptor}`.
// Streaming-emit pattern: each `_update` call may emit zero or more
// full 16-byte ciphertext / plaintext blocks; `_finalize` emits the
// final block(s) (encryptor: PKCS#7 padding; decryptor: PKCS#7 strip
// of the held-back final block). Encryptor and decryptor are
// independent opaque types — Q5.2 pinned this over a unified `_cbc_t`
// with mode enum.
//
// Output buffer convention matches Q5.3: every `_update` /
// `_finalize` uses `(out, out_capacity, out_actual_len)`; on too-
// small capacity we return `GMCRYPTO_ERR` and write the required
// length to `*out_actual_len` (caller-retry pattern).
//
// Buffer-back-by-one padding-oracle defense is preserved across the
// FFI boundary: the decryptor's `_finalize` never returns plaintext
// if the final block's padding is invalid.
// ============================================================

/// Construct a streaming SM4-CBC encryptor. `key` is exactly 16
/// bytes; `iv` is exactly 16 bytes and MUST be caller-supplied
/// unpredictable bytes (NIST SP 800-38A Appendix C). Returns NULL
/// on invalid pointer input.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_cbc_encryptor_new(
    key: *const u8,
    iv: *const u8,
) -> *mut gmcrypto_sm4_cbc_encryptor_t {
    let result = std::panic::catch_unwind(|| {
        let k = unsafe { try_slice(key, GMCRYPTO_SM4_KEY_SIZE) }?;
        let v = unsafe { try_slice(iv, GMCRYPTO_SM4_BLOCK_SIZE) }?;
        let k_arr: &[u8; GMCRYPTO_SM4_KEY_SIZE] = k.try_into().ok()?;
        let v_arr: &[u8; GMCRYPTO_SM4_BLOCK_SIZE] = v.try_into().ok()?;
        Some(Box::into_raw(Box::new(gmcrypto_sm4_cbc_encryptor_t {
            inner: InnerSm4CbcEnc::new(k_arr, v_arr),
        })))
    });
    match result {
        Ok(Some(p)) => p,
        _ => ptr::null_mut(),
    }
}

/// Absorb plaintext into the streaming SM4-CBC encryptor and emit
/// zero or more full ciphertext blocks. The caller-allocated `out`
/// buffer MUST be at least `pt_len + 16` bytes — that is the upper
/// bound on bytes emitted by a single `_update` call (a buffered
/// partial block from a prior call can produce one extra block when
/// this call's input fills it). On insufficient capacity, the call
/// returns [`GMCRYPTO_ERR`] and the encryptor state is left mid-
/// stream (the ciphertext bytes that would have been emitted are
/// lost). Callers should size the output buffer correctly up-front.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_cbc_encryptor_update(
    enc: *mut gmcrypto_sm4_cbc_encryptor_t,
    pt: *const u8,
    pt_len: usize,
    out: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    ffi_guard(|| {
        if enc.is_null() {
            return GMCRYPTO_ERR;
        }
        let input = match unsafe { try_slice(pt, pt_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        // SAFETY: enc non-null per check above; caller guarantees
        // unique access for the duration of this call.
        let e = unsafe { &mut *enc };
        e.inner.update(input);
        let emitted = e.inner.take_output();
        unsafe { write_output(&emitted, out, out_capacity, out_actual_len) }
    })
}

/// Apply PKCS#7 padding to the buffered tail and emit the final
/// ciphertext block(s). Consumes the encryptor — the handle is
/// **freed** by this call; do NOT call
/// [`gmcrypto_sm4_cbc_encryptor_free`] on it afterwards.
///
/// Output is always exactly one block (16 bytes).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_cbc_encryptor_finalize(
    enc: *mut gmcrypto_sm4_cbc_encryptor_t,
    out: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    ffi_guard(|| {
        if enc.is_null() {
            return GMCRYPTO_ERR;
        }
        // SAFETY: enc came from Box::into_raw; take ownership and drop.
        let boxed = unsafe { Box::from_raw(enc) };
        // finalize() returns ALL of self.output (including any bytes
        // previously drained via take_output) — but we drained those
        // on prior update calls, so the returned Vec contains only
        // the new final padded block(s).
        let final_bytes = boxed.inner.finalize();
        unsafe { write_output(&final_bytes, out, out_capacity, out_actual_len) }
    })
}

/// Free a streaming SM4-CBC encryptor. Passing NULL is a no-op. Do
/// NOT call after [`gmcrypto_sm4_cbc_encryptor_finalize`] — that
/// already consumed the handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_cbc_encryptor_free(enc: *mut gmcrypto_sm4_cbc_encryptor_t) {
    let _ = std::panic::catch_unwind(|| {
        if enc.is_null() {
            return;
        }
        // SAFETY: enc came from Box::into_raw and has not been freed.
        drop(unsafe { Box::from_raw(enc) });
    });
}

/// Construct a streaming SM4-CBC decryptor. `key` is exactly 16
/// bytes; `iv` is exactly 16 bytes and must match the value used
/// during encryption. Returns NULL on invalid pointer input.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_cbc_decryptor_new(
    key: *const u8,
    iv: *const u8,
) -> *mut gmcrypto_sm4_cbc_decryptor_t {
    let result = std::panic::catch_unwind(|| {
        let k = unsafe { try_slice(key, GMCRYPTO_SM4_KEY_SIZE) }?;
        let v = unsafe { try_slice(iv, GMCRYPTO_SM4_BLOCK_SIZE) }?;
        let k_arr: &[u8; GMCRYPTO_SM4_KEY_SIZE] = k.try_into().ok()?;
        let v_arr: &[u8; GMCRYPTO_SM4_BLOCK_SIZE] = v.try_into().ok()?;
        Some(Box::into_raw(Box::new(gmcrypto_sm4_cbc_decryptor_t {
            inner: InnerSm4CbcDec::new(k_arr, v_arr),
        })))
    });
    match result {
        Ok(Some(p)) => p,
        _ => ptr::null_mut(),
    }
}

/// Absorb ciphertext into the streaming SM4-CBC decryptor and emit
/// zero or more full plaintext blocks. The final-candidate block is
/// HELD BACK from emission until `_finalize` validates the trailing
/// padding (buffer-back-by-one padding-oracle defense). Same buffer-
/// size contract as the encryptor's `_update`: caller MUST allocate
/// `out_capacity >= ct_len + 16` (strict upper bound on bytes emitted
/// in one call). On insufficient capacity returns [`GMCRYPTO_ERR`]
/// and the decryptor state is left mid-stream; size the buffer
/// up-front.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_cbc_decryptor_update(
    dec: *mut gmcrypto_sm4_cbc_decryptor_t,
    ct: *const u8,
    ct_len: usize,
    out: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    ffi_guard(|| {
        if dec.is_null() {
            return GMCRYPTO_ERR;
        }
        let input = match unsafe { try_slice(ct, ct_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        // SAFETY: dec non-null per check above.
        let d = unsafe { &mut *dec };
        d.inner.update(input);
        let mut emitted = d.inner.take_output();
        let rc = unsafe { write_output(&emitted, out, out_capacity, out_actual_len) };
        emitted.zeroize();
        rc
    })
}

/// Strip PKCS#7 padding from the held-back final block and emit the
/// last plaintext bytes. Consumes the decryptor — the handle is
/// **freed** by this call; do NOT call
/// [`gmcrypto_sm4_cbc_decryptor_free`] on it afterwards.
///
/// Returns [`GMCRYPTO_ERR`] on any failure mode (length not multiple
/// of 16, no full blocks seen, or padding-strip rejection) — single
/// uninformative failure code per the failure-mode invariant. The
/// caller-supplied `out_actual_len` is set to `0` on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_cbc_decryptor_finalize(
    dec: *mut gmcrypto_sm4_cbc_decryptor_t,
    out: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    ffi_guard(|| {
        if dec.is_null() {
            return GMCRYPTO_ERR;
        }
        // SAFETY: dec came from Box::into_raw; take ownership and drop.
        let boxed = unsafe { Box::from_raw(dec) };
        if let Some(mut final_bytes) = boxed.inner.finalize() {
            // SAFETY: write_output's contract documented at its decl.
            let rc = unsafe { write_output(&final_bytes, out, out_capacity, out_actual_len) };
            final_bytes.zeroize();
            rc
        } else {
            if !out_actual_len.is_null() {
                // SAFETY: caller-asserted non-null.
                unsafe { ptr::write(out_actual_len, 0) };
            }
            GMCRYPTO_ERR
        }
    })
}

/// Free a streaming SM4-CBC decryptor. Passing NULL is a no-op. Do
/// NOT call after [`gmcrypto_sm4_cbc_decryptor_finalize`] — that
/// already consumed the handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_cbc_decryptor_free(dec: *mut gmcrypto_sm4_cbc_decryptor_t) {
    let _ = std::panic::catch_unwind(|| {
        if dec.is_null() {
            return;
        }
        // SAFETY: dec came from Box::into_raw and has not been freed.
        drop(unsafe { Box::from_raw(dec) });
    });
}

// ============================================================
// SM4-CTR — single-shot + streaming (v1.19).
//
// Wraps `gmcrypto_core::sm4::mode_ctr` and `Sm4CtrCipher`. Encryption and
// decryption use the same full-width 128-bit big-endian counter increment
// modulo 2^128. Disjoint buffers required on nonempty calls. Validation on
// `cipher_update` runs before mutating Rust stream state so failed calls
// leave counter + leftover keystream intact for retry.
// ============================================================

type CtrFn = fn(&[u8; GMCRYPTO_SM4_KEY_SIZE], &[u8; GMCRYPTO_SM4_BLOCK_SIZE], &[u8]) -> Vec<u8>;

#[derive(Clone, Copy)]
struct CtrOutBuf {
    ptr: *mut u8,
    capacity: usize,
    actual_len: *mut usize,
}

fn sm4_ctr_oneshot(
    key: *const u8,
    iv: *const u8,
    input: *const u8,
    input_len: usize,
    out: CtrOutBuf,
    op: CtrFn,
) -> c_int {
    ffi_guard(|| {
        let k = match unsafe { try_slice(key, GMCRYPTO_SM4_KEY_SIZE) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let iv_slice = match unsafe { try_slice(iv, GMCRYPTO_SM4_BLOCK_SIZE) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let src = match unsafe { try_slice(input, input_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        if out.actual_len.is_null() {
            return GMCRYPTO_ERR;
        }
        // SAFETY: `out.actual_len` verified non-null above.
        unsafe { ptr::write(out.actual_len, input_len) };
        if input_len == 0 {
            return GMCRYPTO_OK;
        }
        if input_len > out.capacity || out.ptr.is_null() {
            return GMCRYPTO_ERR;
        }
        let k_arr: &[u8; GMCRYPTO_SM4_KEY_SIZE] = match k.try_into() {
            Ok(a) => a,
            Err(_) => return GMCRYPTO_ERR,
        };
        let iv_arr: &[u8; GMCRYPTO_SM4_BLOCK_SIZE] = match iv_slice.try_into() {
            Ok(a) => a,
            Err(_) => return GMCRYPTO_ERR,
        };
        let mut out_vec = op(k_arr, iv_arr, src);
        // SAFETY: `out.ptr` verified non-null and `out.capacity >= input_len`;
        // `out_vec` is a freshly allocated disjoint Rust buffer.
        let rc = unsafe { write_exact(&out_vec, out.ptr) };
        out_vec.zeroize();
        rc
    })
}

/// SM4-CTR single-shot encrypt. `key` is 16 bytes; `iv` is the 16-byte initial
/// big-endian counter (incremented modulo `2^128` across blocks). Emits
/// `pt_len` bytes via `(out, out_capacity, out_actual_len)`.
///
/// `pt` and `out` MUST be disjoint for nonempty inputs. An empty plaintext
/// (`pt_len == 0`) accepts `(NULL, 0)` / `(non-null, 0)` for `pt` and `out`
/// and writes `*out_actual_len = 0`. **Confidentiality only — SM4-CTR does not
/// authenticate**, and callers MUST keep counter ranges disjoint per key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_ctr_encrypt(
    key: *const u8,
    iv: *const u8,
    pt: *const u8,
    pt_len: usize,
    out: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    sm4_ctr_oneshot(
        key,
        iv,
        pt,
        pt_len,
        CtrOutBuf {
            ptr: out,
            capacity: out_capacity,
            actual_len: out_actual_len,
        },
        mode_ctr::encrypt,
    )
}

/// SM4-CTR single-shot decrypt. Inverse of [`gmcrypto_sm4_ctr_encrypt`] with
/// identical key/initial-counter and disjoint-buffer contracts; emits
/// `ct_len` plaintext bytes. **Confidentiality only — SM4-CTR does not
/// authenticate.**
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_ctr_decrypt(
    key: *const u8,
    iv: *const u8,
    ct: *const u8,
    ct_len: usize,
    out: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    sm4_ctr_oneshot(
        key,
        iv,
        ct,
        ct_len,
        CtrOutBuf {
            ptr: out,
            capacity: out_capacity,
            actual_len: out_actual_len,
        },
        mode_ctr::decrypt,
    )
}

/// Construct a streaming SM4-CTR cipher from a 16-byte `key` and 16-byte
/// initial counter `iv` (incremented as a big-endian integer modulo `2^128`).
/// Both encryption and decryption use [`gmcrypto_sm4_ctr_cipher_update`].
///
/// Returns `NULL` if `key` or `iv` is null. Free with
/// [`gmcrypto_sm4_ctr_cipher_free`] (which completes and zeroizes the stream).
/// **Confidentiality only — never reuse counter blocks under a key.**
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_ctr_cipher_new(
    key: *const u8,
    iv: *const u8,
) -> *mut gmcrypto_sm4_ctr_cipher_t {
    let result = std::panic::catch_unwind(|| {
        let k = unsafe { try_slice(key, GMCRYPTO_SM4_KEY_SIZE) }?;
        let iv_slice = unsafe { try_slice(iv, GMCRYPTO_SM4_BLOCK_SIZE) }?;
        let k_arr: &[u8; GMCRYPTO_SM4_KEY_SIZE] = k.try_into().ok()?;
        let iv_arr: &[u8; GMCRYPTO_SM4_BLOCK_SIZE] = iv_slice.try_into().ok()?;
        Some(Box::into_raw(Box::new(gmcrypto_sm4_ctr_cipher_t {
            inner: InnerSm4CtrCipher::new(k_arr, iv_arr),
        })))
    });
    match result {
        Ok(Some(p)) => p,
        _ => ptr::null_mut(),
    }
}

/// XOR `data` (`data_len` bytes) with the next `data_len` bytes of SM4-CTR
/// keystream and write the result to `out`, carrying unused keystream bytes
/// from partial blocks cleanly into the next update.
///
/// `data` and `out` MUST be disjoint for nonempty updates. Empty updates
/// (`data_len == 0`) accept `(NULL, 0)` and `(non-null, 0)` for both `data`
/// and `out`, write `*out_actual_len = 0`, and return [`GMCRYPTO_OK`].
///
/// `out_actual_len`, `data`, `out_capacity`, and (for nonempty output) `out`
/// are validated **before** advancing the stream. On short buffer
/// (`out_capacity < data_len`), writes `*out_actual_len = data_len`, writes
/// nothing to `out`, returns [`GMCRYPTO_ERR`], and leaves counter and
/// leftover keystream intact so callers can retry with an adequately sized
/// buffer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_ctr_cipher_update(
    cipher: *mut gmcrypto_sm4_ctr_cipher_t,
    data: *const u8,
    data_len: usize,
    out: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    ffi_guard(|| {
        if cipher.is_null() || out_actual_len.is_null() {
            return GMCRYPTO_ERR;
        }
        let input = match unsafe { try_slice(data, data_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        // SAFETY: `out_actual_len` verified non-null above.
        unsafe { ptr::write(out_actual_len, data_len) };
        if data_len == 0 {
            return GMCRYPTO_OK;
        }
        if data_len > out_capacity || out.is_null() {
            return GMCRYPTO_ERR;
        }
        // SAFETY: `cipher` non-null per check above; caller guarantees unique
        // access for the duration of this call.
        let c = unsafe { &mut *cipher };
        let mut chunk_out = vec![0u8; data_len];
        c.inner.update(input, &mut chunk_out);
        // SAFETY: `out` verified non-null and `out_capacity >= data_len`;
        // `chunk_out` is a freshly allocated disjoint Rust buffer.
        let rc = unsafe { write_exact(&chunk_out, out) };
        chunk_out.zeroize();
        rc
    })
}

/// Complete, zeroize, and free a streaming SM4-CTR cipher handle. Passing
/// `NULL` is a no-op.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_ctr_cipher_free(cipher: *mut gmcrypto_sm4_ctr_cipher_t) {
    let _ = std::panic::catch_unwind(|| {
        if cipher.is_null() {
            return;
        }
        // SAFETY: `cipher` came from `Box::into_raw` and has not been freed.
        drop(unsafe { Box::from_raw(cipher) });
    });
}

// ============================================================
// SM4 AEAD — single-shot (v0.9 W4).
//
// Wraps `gmcrypto_core::sm4::{mode_gcm, mode_ccm}`. Six entry points:
// GCM encrypt/decrypt (+ tag-len variants) and CCM encrypt/decrypt.
// Every error path returns GMCRYPTO_ERR (single failure code per the
// failure-mode invariant — no tag-mismatch vs. bad-length vs. invalid-
// nonce distinction across the C boundary). Variable-length outputs
// use the (out, out_capacity, out_actual_len) convention; the GCM tag
// is a fixed-size bare output buffer the caller sizes (16 bytes, or
// `tag_len` for the truncated variant). Streaming SM4-GCM and SM4-CCM FFI handles follow below.
// ============================================================

/// SM4-GCM single-shot encrypt. `nonce_len` must be non-zero (12 bytes
/// canonical; empty nonces return [`GMCRYPTO_ERR`] per NIST SP 800-38D
/// §5.2.1.1). `ct_out` receives `pt_len` bytes (via the capacity/actual-len
/// convention); `tag_out` receives exactly 16 bytes. Returns [`GMCRYPTO_OK`] /
/// [`GMCRYPTO_ERR`].
#[allow(clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_gcm_encrypt(
    key: *const u8,
    nonce: *const u8,
    nonce_len: usize,
    aad: *const u8,
    aad_len: usize,
    pt: *const u8,
    pt_len: usize,
    ct_out: *mut u8,
    ct_capacity: usize,
    ct_actual_len: *mut usize,
    tag_out: *mut u8,
) -> c_int {
    ffi_guard(|| {
        if nonce_len == 0 {
            return GMCRYPTO_ERR;
        }
        let k = match unsafe { try_slice(key, GMCRYPTO_SM4_KEY_SIZE) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let n = match unsafe { try_slice(nonce, nonce_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let a = match unsafe { try_slice(aad, aad_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let p = match unsafe { try_slice(pt, pt_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let k_arr: &[u8; GMCRYPTO_SM4_KEY_SIZE] = match k.try_into() {
            Ok(a) => a,
            Err(_) => return GMCRYPTO_ERR,
        };
        if tag_out.is_null() {
            return GMCRYPTO_ERR;
        }
        // `None` when `nonce` is empty or `pt_len > 2^36 − 32` (the GCM
        // keystream ceiling). Collapses to the single error code like every
        // other failure path.
        let (ciphertext, tag) = match mode_gcm::encrypt(k_arr, n, a, p) {
            Some(out) => out,
            None => return GMCRYPTO_ERR,
        };
        // SAFETY: ct_out valid for ct_capacity bytes; ct_actual_len valid.
        let rc = unsafe { write_output(&ciphertext, ct_out, ct_capacity, ct_actual_len) };
        if rc != GMCRYPTO_OK {
            return rc;
        }
        // SAFETY: `tag_out` verified non-null and valid for 16 writes; `tag`
        // is a local stack array disjoint from caller memory.
        unsafe { write_exact(&tag, tag_out) }
    })
}

/// SM4-GCM single-shot decrypt with a 16-byte tag. `nonce_len` must be
/// non-zero (NIST SP 800-38D §5.2.1.1); `pt_out` receives `ct_len` bytes.
/// Returns [`GMCRYPTO_OK`] only if the tag verifies; [`GMCRYPTO_ERR`] on any
/// failure (single failure mode).
#[allow(clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_gcm_decrypt(
    key: *const u8,
    nonce: *const u8,
    nonce_len: usize,
    aad: *const u8,
    aad_len: usize,
    ct: *const u8,
    ct_len: usize,
    tag: *const u8,
    pt_out: *mut u8,
    pt_capacity: usize,
    pt_actual_len: *mut usize,
) -> c_int {
    ffi_guard(|| {
        if nonce_len == 0 {
            return GMCRYPTO_ERR;
        }
        let k = match unsafe { try_slice(key, GMCRYPTO_SM4_KEY_SIZE) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let n = match unsafe { try_slice(nonce, nonce_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let a = match unsafe { try_slice(aad, aad_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let c = match unsafe { try_slice(ct, ct_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let t = match unsafe { try_slice(tag, GMCRYPTO_SM4_BLOCK_SIZE) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let k_arr: &[u8; GMCRYPTO_SM4_KEY_SIZE] = match k.try_into() {
            Ok(a) => a,
            Err(_) => return GMCRYPTO_ERR,
        };
        let t_arr: &[u8; GMCRYPTO_SM4_BLOCK_SIZE] = match t.try_into() {
            Ok(a) => a,
            Err(_) => return GMCRYPTO_ERR,
        };
        match mode_gcm::decrypt(k_arr, n, a, c, t_arr) {
            // SAFETY: pt_out valid for pt_capacity bytes; pt_actual_len valid.
            Some(mut plaintext) => {
                let rc = unsafe { write_output(&plaintext, pt_out, pt_capacity, pt_actual_len) };
                plaintext.zeroize();
                rc
            }
            None => GMCRYPTO_ERR,
        }
    })
}

/// SM4-GCM encrypt with a truncated tag. `nonce_len` must be non-zero
/// (NIST SP 800-38D §5.2.1.1); `tag_len` must be in
/// `{4, 8, 12, 13, 14, 15, 16}`; `tag_out` receives `tag_len` bytes.
/// Invalid `nonce_len` or `tag_len` → [`GMCRYPTO_ERR`].
#[allow(clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_gcm_encrypt_with_tag_len(
    key: *const u8,
    nonce: *const u8,
    nonce_len: usize,
    aad: *const u8,
    aad_len: usize,
    pt: *const u8,
    pt_len: usize,
    tag_len: usize,
    ct_out: *mut u8,
    ct_capacity: usize,
    ct_actual_len: *mut usize,
    tag_out: *mut u8,
) -> c_int {
    ffi_guard(|| {
        if nonce_len == 0 {
            return GMCRYPTO_ERR;
        }
        let tl = match GcmTagLen::new(tag_len) {
            Some(t) => t,
            None => return GMCRYPTO_ERR,
        };
        let k = match unsafe { try_slice(key, GMCRYPTO_SM4_KEY_SIZE) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let n = match unsafe { try_slice(nonce, nonce_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let a = match unsafe { try_slice(aad, aad_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let p = match unsafe { try_slice(pt, pt_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let k_arr: &[u8; GMCRYPTO_SM4_KEY_SIZE] = match k.try_into() {
            Ok(a) => a,
            Err(_) => return GMCRYPTO_ERR,
        };
        if tag_out.is_null() {
            return GMCRYPTO_ERR;
        }
        // `None` when `nonce` is empty or `pt_len > 2^36 − 32` (the GCM
        // keystream ceiling). Collapses to the single error code.
        let (ciphertext, tag) = match mode_gcm::encrypt_with_tag_len(k_arr, n, a, p, tl) {
            Some(out) => out,
            None => return GMCRYPTO_ERR,
        };
        // SAFETY: ct_out valid for ct_capacity bytes; ct_actual_len valid.
        let rc = unsafe { write_output(&ciphertext, ct_out, ct_capacity, ct_actual_len) };
        if rc != GMCRYPTO_OK {
            return rc;
        }
        // SAFETY: `tag_out` verified non-null and valid for `tag.len()` writes;
        // `tag` is a locally allocated disjoint Rust buffer.
        unsafe { write_exact(&tag, tag_out) }
    })
}

/// SM4-GCM decrypt with a truncated tag. `nonce_len` must be non-zero
/// (NIST SP 800-38D §5.2.1.1); `tag` is `tag_len` bytes; `tag_len` must be in
/// `{4, 8, 12, 13, 14, 15, 16}`. `pt_out` receives `ct_len` bytes.
/// [`GMCRYPTO_ERR`] on any failure.
#[allow(clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_gcm_decrypt_with_tag_len(
    key: *const u8,
    nonce: *const u8,
    nonce_len: usize,
    aad: *const u8,
    aad_len: usize,
    ct: *const u8,
    ct_len: usize,
    tag: *const u8,
    tag_len: usize,
    pt_out: *mut u8,
    pt_capacity: usize,
    pt_actual_len: *mut usize,
) -> c_int {
    ffi_guard(|| {
        if nonce_len == 0 {
            return GMCRYPTO_ERR;
        }
        let k = match unsafe { try_slice(key, GMCRYPTO_SM4_KEY_SIZE) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let n = match unsafe { try_slice(nonce, nonce_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let a = match unsafe { try_slice(aad, aad_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let c = match unsafe { try_slice(ct, ct_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        // `decrypt_with_tag_len` validates `tag_len` (= t.len()) itself.
        let t = match unsafe { try_slice(tag, tag_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let k_arr: &[u8; GMCRYPTO_SM4_KEY_SIZE] = match k.try_into() {
            Ok(a) => a,
            Err(_) => return GMCRYPTO_ERR,
        };
        match mode_gcm::decrypt_with_tag_len(k_arr, n, a, c, t) {
            // SAFETY: pt_out valid for pt_capacity bytes; pt_actual_len valid.
            Some(mut plaintext) => {
                let rc = unsafe { write_output(&plaintext, pt_out, pt_capacity, pt_actual_len) };
                plaintext.zeroize();
                rc
            }
            None => GMCRYPTO_ERR,
        }
    })
}

/// SM4-CCM single-shot encrypt. `tag_len` must be in
/// `{4, 6, 8, 10, 12, 14, 16}`; `nonce_len` in `[7, 13]`. `out`
/// receives `pt_len + tag_len` bytes (`ciphertext ‖ tag`). Invalid
/// parameters → [`GMCRYPTO_ERR`].
#[allow(clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_ccm_encrypt(
    key: *const u8,
    nonce: *const u8,
    nonce_len: usize,
    aad: *const u8,
    aad_len: usize,
    pt: *const u8,
    pt_len: usize,
    tag_len: usize,
    out: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    ffi_guard(|| {
        let k = match unsafe { try_slice(key, GMCRYPTO_SM4_KEY_SIZE) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let n = match unsafe { try_slice(nonce, nonce_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let a = match unsafe { try_slice(aad, aad_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let p = match unsafe { try_slice(pt, pt_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let k_arr: &[u8; GMCRYPTO_SM4_KEY_SIZE] = match k.try_into() {
            Ok(a) => a,
            Err(_) => return GMCRYPTO_ERR,
        };
        match mode_ccm::encrypt(k_arr, n, a, p, tag_len) {
            // SAFETY: out valid for out_capacity bytes; out_actual_len valid.
            Some(ct_with_tag) => unsafe {
                write_output(&ct_with_tag, out, out_capacity, out_actual_len)
            },
            None => GMCRYPTO_ERR,
        }
    })
}

/// SM4-CCM single-shot decrypt. Input `ct` is `ct_len` bytes
/// (`ciphertext ‖ tag`); `tag_len` must match the value used at
/// encrypt time. `pt_out` receives `ct_len - tag_len` bytes.
/// [`GMCRYPTO_ERR`] on any failure (single failure mode).
#[allow(clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_ccm_decrypt(
    key: *const u8,
    nonce: *const u8,
    nonce_len: usize,
    aad: *const u8,
    aad_len: usize,
    ct: *const u8,
    ct_len: usize,
    tag_len: usize,
    pt_out: *mut u8,
    pt_capacity: usize,
    pt_actual_len: *mut usize,
) -> c_int {
    ffi_guard(|| {
        let k = match unsafe { try_slice(key, GMCRYPTO_SM4_KEY_SIZE) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let n = match unsafe { try_slice(nonce, nonce_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let a = match unsafe { try_slice(aad, aad_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let c = match unsafe { try_slice(ct, ct_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let k_arr: &[u8; GMCRYPTO_SM4_KEY_SIZE] = match k.try_into() {
            Ok(a) => a,
            Err(_) => return GMCRYPTO_ERR,
        };
        match mode_ccm::decrypt(k_arr, n, a, c, tag_len) {
            // SAFETY: pt_out valid for pt_capacity bytes; pt_actual_len valid.
            Some(mut plaintext) => {
                let rc = unsafe { write_output(&plaintext, pt_out, pt_capacity, pt_actual_len) };
                plaintext.zeroize();
                rc
            }
            None => GMCRYPTO_ERR,
        }
    })
}

// ============================================================
// SM4-XTS — single-shot tweakable mode (v0.13; GB/T 17964-2021).
//
// Wraps gmcrypto_core::sm4::mode_xts (always compiled into the C ABI as
// of v0.23 W3 / A-1). Stateless per call: key = 32 bytes (Key1‖Key2),
// tweak = 16 raw bytes, output length == data_len (length-preserving).
// Confidentiality only — NO authentication tag. Single GMCRYPTO_ERR on
// every failure (data_len ∉ [16, 16 MiB], Key1==Key2, null, or buffer
// too small). The constant-time Key1==Key2 reject + α-doubling live in
// core; this shim only reconstructs slices and forwards `None`.
// ============================================================

/// SM4-XTS single-shot encrypt (GB/T 17964-2021, `xts_standard=GB`).
/// `key` is exactly [`GMCRYPTO_SM4_XTS_KEY_SIZE`] (32) bytes (`Key1 ‖
/// Key2`); `tweak` is exactly [`GMCRYPTO_SM4_BLOCK_SIZE`] (16) raw bytes
/// (the data-unit/sector identifier — caller-unique per key). `out`
/// receives `data_len` bytes (length-preserving) via the
/// capacity/actual-len convention. Returns [`GMCRYPTO_OK`] /
/// [`GMCRYPTO_ERR`] (single failure mode: `data_len` outside
/// `[16, 16 MiB]`, `Key1 == Key2`, null pointer, or buffer too small —
/// in which case `*out_actual_len` is set to the required length).
/// **Confidentiality only — SM4-XTS does not authenticate.**
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_xts_encrypt(
    key: *const u8,
    tweak: *const u8,
    data: *const u8,
    data_len: usize,
    out: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    ffi_guard(|| {
        let k = match unsafe { try_slice(key, GMCRYPTO_SM4_XTS_KEY_SIZE) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let tw = match unsafe { try_slice(tweak, GMCRYPTO_SM4_BLOCK_SIZE) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let d = match unsafe { try_slice(data, data_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let k_arr: &[u8; GMCRYPTO_SM4_XTS_KEY_SIZE] = match k.try_into() {
            Ok(a) => a,
            Err(_) => return GMCRYPTO_ERR,
        };
        let tw_arr: &[u8; GMCRYPTO_SM4_BLOCK_SIZE] = match tw.try_into() {
            Ok(a) => a,
            Err(_) => return GMCRYPTO_ERR,
        };
        match mode_xts::encrypt(k_arr, tw_arr, d) {
            // SAFETY: out valid for out_capacity bytes; out_actual_len valid.
            Some(ct) => unsafe { write_output(&ct, out, out_capacity, out_actual_len) },
            None => GMCRYPTO_ERR,
        }
    })
}

/// SM4-XTS single-shot decrypt (GB/T 17964-2021, `xts_standard=GB`).
/// Inverse of [`gmcrypto_sm4_xts_encrypt`] with the same argument shape;
/// `out` receives `data_len` bytes. Returns [`GMCRYPTO_OK`] /
/// [`GMCRYPTO_ERR`] (same single failure mode). XTS is unauthenticated,
/// so decrypt cannot detect tampering — it only fails on invalid
/// parameters (length / weak key / buffer).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_xts_decrypt(
    key: *const u8,
    tweak: *const u8,
    data: *const u8,
    data_len: usize,
    out: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    ffi_guard(|| {
        let k = match unsafe { try_slice(key, GMCRYPTO_SM4_XTS_KEY_SIZE) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let tw = match unsafe { try_slice(tweak, GMCRYPTO_SM4_BLOCK_SIZE) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let d = match unsafe { try_slice(data, data_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let k_arr: &[u8; GMCRYPTO_SM4_XTS_KEY_SIZE] = match k.try_into() {
            Ok(a) => a,
            Err(_) => return GMCRYPTO_ERR,
        };
        let tw_arr: &[u8; GMCRYPTO_SM4_BLOCK_SIZE] = match tw.try_into() {
            Ok(a) => a,
            Err(_) => return GMCRYPTO_ERR,
        };
        match mode_xts::decrypt(k_arr, tw_arr, d) {
            // SAFETY: out valid for out_capacity bytes; out_actual_len valid.
            Some(mut pt) => {
                let rc = unsafe { write_output(&pt, out, out_capacity, out_actual_len) };
                pt.zeroize();
                rc
            }
            None => GMCRYPTO_ERR,
        }
    })
}

// ============================================================
// SM4-XTS — multi-sector (disk) helper (v0.16; GB/T 17964-2021).
//
// Wraps gmcrypto_core::sm4::mode_xts::{encrypt_sectors, decrypt_sectors}
// (always compiled into the C ABI as of v0.23 W3 / A-1). Encrypt/decrypt a
// contiguous run of equal-size sectors **in place**, deriving sector i's
// tweak as the little-endian 128-bit encoding of `start_sector + i` (the
// standard disk-XTS data-unit convention). Distinct shape from the
// single-shot XTS FFI above: no out/out_capacity/out_actual_len (the
// transform is in place and length-preserving), and `start_sector` is a
// uint64_t (the block-layer sector_t width; the core's u128 range is a
// Rust-only nicety no addressable device reaches). Whole-block sectors
// only (no ciphertext stealing). Single GMCRYPTO_ERR on every failure
// (sector_size ∉ [16, 16 MiB] or not a multiple of 16; buf_len not a whole
// multiple of sector_size; Key1 == Key2; null). All validation is
// pre-flighted in core before any mutation, so `buf` is left untouched on
// GMCRYPTO_ERR. Confidentiality only — NO authentication tag.
// ============================================================

/// SM4-XTS in-place multi-sector encrypt (GB/T 17964-2021,
/// `xts_standard=GB`). `key` is exactly [`GMCRYPTO_SM4_XTS_KEY_SIZE`] (32)
/// bytes (`Key1 ‖ Key2`); `buf` is a contiguous run of `buf_len / sector_size`
/// equal-size sectors transformed **in place** (`buf_len` must be a whole
/// multiple of `sector_size`). Sector `i` is encrypted under
/// tweak = little-endian-128(`start_sector + i`) — the data-unit / LBA
/// convention; sector numbers must be unique within the XTS-key namespace
/// (caller's contract). `start_sector` is a `uint64_t` (LBA width), so the
/// addressable range is `[0, 2^64 − 1]`; for the full u128 sector space use
/// the Rust `mode_xts::encrypt_sectors` API. Returns [`GMCRYPTO_OK`] /
/// [`GMCRYPTO_ERR`] (single
/// failure mode: `sector_size` outside `[16, 16 MiB]` or not a multiple of 16,
/// `buf_len` not a whole multiple of `sector_size`, `Key1 == Key2`, or null
/// pointer). **`buf` is untouched on [`GMCRYPTO_ERR`].** `buf_len == 0` is a
/// vacuous [`GMCRYPTO_OK`] (but the key is still validated, so empty + weak key
/// → [`GMCRYPTO_ERR`]). **Confidentiality only — SM4-XTS does not
/// authenticate.**
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_xts_encrypt_sectors(
    key: *const u8,
    sector_size: usize,
    start_sector: u64,
    buf: *mut u8,
    buf_len: usize,
) -> c_int {
    ffi_guard(|| {
        let k = match unsafe { try_slice(key, GMCRYPTO_SM4_XTS_KEY_SIZE) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        // Copy the key into an OWNED array so no shared borrow of the key memory
        // is alive while `buf` is borrowed mutably below. This makes a
        // (caller-error) `key`/`buf` overlap a benign copy instead of `&`/`&mut`
        // aliasing UB — the in-place path is the only FFI surface that holds a
        // `&mut` over caller memory alongside the key. (W0 codex finding.)
        let mut key_owned: [u8; GMCRYPTO_SM4_XTS_KEY_SIZE] = match k.try_into() {
            Ok(a) => a,
            Err(_) => return GMCRYPTO_ERR,
        };
        // SAFETY: `buf` is an initialized in-place read+write buffer of `buf_len` bytes, or `buf_len == 0`.
        let Some(b) = (unsafe { try_inout_slice_mut(buf, buf_len) }) else {
            key_owned.zeroize();
            return GMCRYPTO_ERR;
        };
        let res = mode_xts::encrypt_sectors(&key_owned, sector_size, u128::from(start_sector), b);
        key_owned.zeroize();
        match res {
            Some(()) => GMCRYPTO_OK,
            None => GMCRYPTO_ERR,
        }
    })
}

/// SM4-XTS in-place multi-sector decrypt (GB/T 17964-2021, `xts_standard=GB`).
/// Inverse of [`gmcrypto_sm4_xts_encrypt_sectors`] under the same
/// `(key, sector_size, start_sector)`; same in-place contract, single failure
/// mode, and `buf`-untouched-on-error guarantee. XTS is unauthenticated, so
/// decrypt cannot detect tampering — it only fails on invalid parameters.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_xts_decrypt_sectors(
    key: *const u8,
    sector_size: usize,
    start_sector: u64,
    buf: *mut u8,
    buf_len: usize,
) -> c_int {
    ffi_guard(|| {
        let k = match unsafe { try_slice(key, GMCRYPTO_SM4_XTS_KEY_SIZE) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        // Copy the key into an OWNED array so no shared borrow of the key memory
        // is alive while `buf` is borrowed mutably below (see the encrypt-side
        // note — avoids `&`/`&mut` aliasing UB on a caller `key`/`buf` overlap).
        let mut key_owned: [u8; GMCRYPTO_SM4_XTS_KEY_SIZE] = match k.try_into() {
            Ok(a) => a,
            Err(_) => return GMCRYPTO_ERR,
        };
        // SAFETY: `buf` is an initialized in-place read+write buffer of `buf_len` bytes, or `buf_len == 0`.
        let Some(b) = (unsafe { try_inout_slice_mut(buf, buf_len) }) else {
            key_owned.zeroize();
            return GMCRYPTO_ERR;
        };
        let res = mode_xts::decrypt_sectors(&key_owned, sector_size, u128::from(start_sector), b);
        key_owned.zeroize();
        match res {
            Some(()) => GMCRYPTO_OK,
            None => GMCRYPTO_ERR,
        }
    })
}

// ============================================================
// SM4-GCM AEAD — streaming / incremental-input (v0.10 W1+W2).
//
// Wraps gmcrypto_core::sm4::{Sm4GcmEncryptor, Sm4GcmDecryptor}.
// Lifecycle mirrors the v0.5 CBC-streaming handles: `_new` ->
// Box::into_raw; `_update` -> &mut *; `_finalize*` -> Box::from_raw
// (consume + free); `_free` is the abort path (no-op on NULL). Single
// GMCRYPTO_ERR on every error. Asymmetry: the encryptor `_update`
// emits ciphertext (out triple); the decryptor `_update` emits NOTHING
// (commit-on-verify) and plaintext is released only by
// `_finalize_verify` after a constant-time tag check. See
// docs/v0.10-scope.md. The length-committed streaming SM4-CCM encryptor
// and incremental-input buffered decryptor handles follow in the next
// section (v1.13; Rust design docs/v1.12-scope.md, projection
// docs/v1.13-scope.md).
// ============================================================

/// Construct a streaming SM4-GCM encryptor. `key` is exactly 16 bytes;
/// `nonce` is `nonce_len` bytes with `nonce_len > 0` (12 = canonical; other
/// non-empty lengths invoke the extra GHASH J0-derivation per NIST SP 800-38D
/// §8.2.2; empty nonces return `NULL` per §5.2.1.1); `aad` is the full
/// associated data (the message header, supplied up-front). Returns NULL on
/// invalid pointer/length input. **Nonce uniqueness is the caller's
/// responsibility** — reusing `(key, nonce)` is catastrophic for GCM.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_gcm_encryptor_new(
    key: *const u8,
    nonce: *const u8,
    nonce_len: usize,
    aad: *const u8,
    aad_len: usize,
) -> *mut gmcrypto_sm4_gcm_encryptor_t {
    let result = std::panic::catch_unwind(|| {
        if nonce_len == 0 {
            return None;
        }
        let k = unsafe { try_slice(key, GMCRYPTO_SM4_KEY_SIZE) }?;
        let n = unsafe { try_slice(nonce, nonce_len) }?;
        let a = unsafe { try_slice(aad, aad_len) }?;
        let k_arr: &[u8; GMCRYPTO_SM4_KEY_SIZE] = k.try_into().ok()?;
        Some(Box::into_raw(Box::new(gmcrypto_sm4_gcm_encryptor_t {
            inner: InnerSm4GcmEnc::new(k_arr, n, a),
            poisoned: false,
        })))
    });
    match result {
        Ok(Some(p)) => p,
        _ => ptr::null_mut(),
    }
}

/// Encrypt `pt_len` bytes of plaintext, emitting the ciphertext for
/// this chunk (length == `pt_len`; GCM does not pad or buffer).
///
/// `out_actual_len`, `pt`, `out_capacity`, and (for nonempty output) `out`
/// are validated **before** advancing the stream. Empty updates
/// (`pt_len == 0`) on a non-poisoned encryptor accept `(NULL, 0)` and
/// `(non-null, 0)` for both `pt` and `out`, write `*out_actual_len = 0`,
/// and return [`GMCRYPTO_OK`]. On a short buffer (`out_capacity < pt_len`)
/// or null `out` with `pt_len > 0`, writes `*out_actual_len = pt_len`,
/// writes nothing to `out`, returns [`GMCRYPTO_ERR`], and leaves the
/// encryptor state intact so callers can retry with an adequately sized
/// buffer.
///
/// Returns [`GMCRYPTO_ERR`] (writing `0` to `*out_actual_len`) once the
/// cumulative plaintext would exceed the GCM ceiling (`2^36 − 32` bytes);
/// the encryptor is poisoned and all later `_update` and `_finalize*` calls
/// also return [`GMCRYPTO_ERR`]. On a ceiling-overflow error, abort with
/// [`gmcrypto_sm4_gcm_encryptor_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_gcm_encryptor_update(
    enc: *mut gmcrypto_sm4_gcm_encryptor_t,
    pt: *const u8,
    pt_len: usize,
    out: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    ffi_guard(|| {
        if enc.is_null() || out_actual_len.is_null() {
            return GMCRYPTO_ERR;
        }
        let input = match unsafe { try_slice(pt, pt_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        // SAFETY: enc non-null per the check; caller guarantees unique
        // access for the duration of this call.
        let e = unsafe { &mut *enc };
        if e.poisoned {
            // SAFETY: `out_actual_len` verified non-null above.
            unsafe { ptr::write(out_actual_len, 0) };
            return GMCRYPTO_ERR;
        }
        if pt_len == 0 {
            // SAFETY: `out_actual_len` verified non-null above.
            unsafe { ptr::write(out_actual_len, 0) };
            return GMCRYPTO_OK;
        }
        if pt_len > out_capacity || out.is_null() {
            // SAFETY: `out_actual_len` verified non-null above.
            unsafe { ptr::write(out_actual_len, pt_len) };
            return GMCRYPTO_ERR;
        }
        if let Some(ct) = e.inner.update(input) {
            // SAFETY: `out` verified non-null and `out_capacity >= pt_len`,
            // and `ct.len() == pt_len`; `out_actual_len` verified non-null.
            unsafe { write_output(&ct, out, out_capacity, out_actual_len) }
        } else {
            e.poisoned = true;
            // SAFETY: `out_actual_len` verified non-null above.
            unsafe { ptr::write(out_actual_len, 0) };
            GMCRYPTO_ERR // length-ceiling overflow → poisoned
        }
    })
}

/// Finish and emit the full 16-byte tag. **Consumes the encryptor —
/// the handle is freed by this call** (even on error); do NOT call
/// [`gmcrypto_sm4_gcm_encryptor_free`] on it afterwards. `tag_out`
/// must be valid for exactly 16 bytes. Returns [`GMCRYPTO_ERR`] if the
/// encryptor was poisoned by a prior length-ceiling overflow.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_gcm_encryptor_finalize(
    enc: *mut gmcrypto_sm4_gcm_encryptor_t,
    tag_out: *mut u8,
) -> c_int {
    ffi_guard(|| {
        if enc.is_null() {
            return GMCRYPTO_ERR;
        }
        // SAFETY: enc came from Box::into_raw; take ownership + free
        // (consumed even if poisoned or tag_out is invalid, per the CBC precedent).
        let boxed = unsafe { Box::from_raw(enc) };
        if boxed.poisoned || tag_out.is_null() {
            return GMCRYPTO_ERR;
        }
        let tag = boxed.inner.finalize();
        // SAFETY: `tag_out` verified non-null and valid for 16 writes; `tag`
        // is a local stack array disjoint from caller memory.
        unsafe { write_exact(&tag, tag_out) }
    })
}

/// Finish and emit a truncated tag of `tag_len` bytes (`MSB_t` per NIST
/// SP 800-38D §5.2.1.2). `tag_len` must be in `{4, 8, 12, 13, 14, 15,
/// 16}` (else [`GMCRYPTO_ERR`]). Returns [`GMCRYPTO_ERR`] (with
/// `*out_actual_len = 0`) if the encryptor was poisoned by a prior
/// length-ceiling overflow or `tag_len` is invalid. **Consumes the encryptor —
/// the handle is freed by this call** (even on error); do NOT call
/// [`gmcrypto_sm4_gcm_encryptor_free`] afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_gcm_encryptor_finalize_with_tag_len(
    enc: *mut gmcrypto_sm4_gcm_encryptor_t,
    tag_len: usize,
    out: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    ffi_guard(|| {
        if enc.is_null() {
            return GMCRYPTO_ERR;
        }
        if !out_actual_len.is_null() {
            // SAFETY: caller-asserted valid *mut usize.
            unsafe { ptr::write(out_actual_len, 0) };
        }
        // SAFETY: enc came from Box::into_raw; take ownership + free
        // (consumed even on poison or invalid tag_len — the handle is spent).
        let boxed = unsafe { Box::from_raw(enc) };
        if boxed.poisoned {
            return GMCRYPTO_ERR;
        }
        let tl = match GcmTagLen::new(tag_len) {
            Some(t) => t,
            None => return GMCRYPTO_ERR, // boxed dropped here → freed
        };
        let tag = boxed.inner.finalize_with_tag_len(tl);
        // SAFETY: out valid for out_capacity; out_actual_len valid.
        unsafe { write_output(&tag, out, out_capacity, out_actual_len) }
    })
}

/// Free a streaming SM4-GCM encryptor without finalizing (abort path).
/// Passing NULL is a no-op. Do NOT call after any `_finalize*` — those
/// already consumed the handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_gcm_encryptor_free(enc: *mut gmcrypto_sm4_gcm_encryptor_t) {
    let _ = std::panic::catch_unwind(|| {
        if enc.is_null() {
            return;
        }
        // SAFETY: enc came from Box::into_raw and has not been freed.
        drop(unsafe { Box::from_raw(enc) });
    });
}

/// Construct a streaming SM4-GCM decryptor. Same parameter contract as
/// [`gmcrypto_sm4_gcm_encryptor_new`] (`nonce_len` must be non-zero).
/// Returns NULL on invalid input.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_gcm_decryptor_new(
    key: *const u8,
    nonce: *const u8,
    nonce_len: usize,
    aad: *const u8,
    aad_len: usize,
) -> *mut gmcrypto_sm4_gcm_decryptor_t {
    let result = std::panic::catch_unwind(|| {
        if nonce_len == 0 {
            return None;
        }
        let k = unsafe { try_slice(key, GMCRYPTO_SM4_KEY_SIZE) }?;
        let n = unsafe { try_slice(nonce, nonce_len) }?;
        let a = unsafe { try_slice(aad, aad_len) }?;
        let k_arr: &[u8; GMCRYPTO_SM4_KEY_SIZE] = k.try_into().ok()?;
        Some(Box::into_raw(Box::new(gmcrypto_sm4_gcm_decryptor_t {
            inner: InnerSm4GcmDec::new(k_arr, n, a),
        })))
    });
    match result {
        Ok(Some(p)) => p,
        _ => ptr::null_mut(),
    }
}

/// Buffer `ct_len` bytes of ciphertext and fold them into the running
/// GHASH. **Emits no plaintext** (commit-on-verify) — there is no
/// output parameter. Returns [`GMCRYPTO_ERR`] only on null handle or
/// invalid input pointer; a length-ceiling overflow is latched and
/// surfaces as [`GMCRYPTO_ERR`] at
/// [`gmcrypto_sm4_gcm_decryptor_finalize_verify`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_gcm_decryptor_update(
    dec: *mut gmcrypto_sm4_gcm_decryptor_t,
    ct: *const u8,
    ct_len: usize,
) -> c_int {
    ffi_guard(|| {
        if dec.is_null() {
            return GMCRYPTO_ERR;
        }
        let input = match unsafe { try_slice(ct, ct_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        // SAFETY: dec non-null per the check; unique access for the call.
        let d = unsafe { &mut *dec };
        d.inner.update(input);
        GMCRYPTO_OK
    })
}

/// Verify `tag` (`tag_len` bytes; the length is validated against the
/// NIST-permitted set `{4, 8, 12, 13, 14, 15, 16}`) and, on success,
/// write the full decrypted plaintext (length == total ciphertext fed)
/// to `(out, out_capacity, out_actual_len)`.
///
/// Returns [`GMCRYPTO_ERR`] in two cases, both of which still **consume
/// and free the handle** (do NOT call
/// [`gmcrypto_sm4_gcm_decryptor_free`] afterwards):
///
/// - **Verification failure** (tag mismatch, invalid `tag_len`, or
///   length-ceiling overflow): `*out_actual_len` is `0` and no
///   plaintext is written (commit-on-verify; single failure mode).
/// - **Tag verified but `out` too small**: `*out_actual_len` is set to
///   the required plaintext length and no plaintext is written. The
///   handle is consumed, so you cannot retry — size `out` to the total
///   ciphertext length up-front (GCM plaintext is the same length).
#[allow(clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_gcm_decryptor_finalize_verify(
    dec: *mut gmcrypto_sm4_gcm_decryptor_t,
    tag: *const u8,
    tag_len: usize,
    out: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    ffi_guard(|| {
        if dec.is_null() {
            return GMCRYPTO_ERR;
        }
        // Default the reported length to 0 up-front so *every* failure path
        // (bad tag pointer, tag mismatch, invalid tag_len, overflow)
        // satisfies the "finalize failure writes 0 to *out_actual_len"
        // boundary invariant. On success / capacity-retry, write_output
        // overwrites this with the produced / required length.
        if !out_actual_len.is_null() {
            // SAFETY: caller-asserted valid *mut usize.
            unsafe { ptr::write(out_actual_len, 0) };
        }
        // SAFETY: dec came from Box::into_raw; take ownership + free.
        let boxed = unsafe { Box::from_raw(dec) };
        let t = match unsafe { try_slice(tag, tag_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR, // boxed dropped → freed; len already 0
        };
        if let Some(mut pt) = boxed.inner.finalize_verify(t) {
            // SAFETY: out valid for out_capacity; out_actual_len valid.
            let rc = unsafe { write_output(&pt, out, out_capacity, out_actual_len) };
            pt.zeroize();
            rc
        } else {
            GMCRYPTO_ERR // commit-on-verify failure; len already 0
        }
    })
}

/// Free a streaming SM4-GCM decryptor without verifying (abort path).
/// NULL is a no-op. Do NOT call after
/// [`gmcrypto_sm4_gcm_decryptor_finalize_verify`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_gcm_decryptor_free(dec: *mut gmcrypto_sm4_gcm_decryptor_t) {
    let _ = std::panic::catch_unwind(|| {
        if dec.is_null() {
            return;
        }
        // SAFETY: dec came from Box::into_raw and has not been freed.
        drop(unsafe { Box::from_raw(dec) });
    });
}

// ============================================================
// SM4-CCM AEAD — length-committed streaming encryptor and
// incremental-input buffered decryptor (v1.13).
//
// Wraps gmcrypto_core::sm4::{Sm4CcmEncryptor, Sm4CcmDecryptor} (v1.12).
// Same lifecycle as the GCM handles above. Two deliberate differences
// (docs/v1.13-scope.md F3, Q13.3, Q13.5): the encryptor has ONE finalize
// through the output triple because the tag length is committed at
// `_new`; and the over-feed / under-feed / poisoned `None` arms write 0
// to `*out_actual_len` before returning GMCRYPTO_ERR, so a failed call
// never leaves a stale length behind.
// ============================================================

/// Construct a length-committed streaming SM4-CCM encryptor. `key` is
/// exactly 16 bytes; `nonce` is `nonce_len` bytes with `nonce_len` in
/// 7..=13; `aad` is the full associated data, supplied once here;
/// `plaintext_len` is the exact number of plaintext bytes the caller
/// commits to feeding through `_update`; `tag_len` is one of
/// {4, 6, 8, 10, 12, 14, 16}. Returns NULL on any invalid pointer or
/// parameter, including a `plaintext_len` that does not fit the nonce's
/// length field (a 13-byte nonce allows at most 65535 bytes). Nonce
/// uniqueness per key is the caller's responsibility; the same
/// (key, nonce) with a different `plaintext_len` is still a nonce reuse.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_ccm_encryptor_new(
    key: *const u8,
    nonce: *const u8,
    nonce_len: usize,
    aad: *const u8,
    aad_len: usize,
    plaintext_len: usize,
    tag_len: usize,
) -> *mut gmcrypto_sm4_ccm_encryptor_t {
    let result = std::panic::catch_unwind(|| {
        // SAFETY: caller guarantees each (ptr, len) pair is readable or len == 0.
        let k = unsafe { try_slice(key, GMCRYPTO_SM4_KEY_SIZE) }?;
        // SAFETY: as above.
        let n = unsafe { try_slice(nonce, nonce_len) }?;
        // SAFETY: as above.
        let a = unsafe { try_slice(aad, aad_len) }?;
        let k_arr: &[u8; GMCRYPTO_SM4_KEY_SIZE] = k.try_into().ok()?;
        // The Rust constructor validates nonce length, tag length and the
        // length-field fit; the shim adds nothing (spec Q13.2).
        let inner = InnerSm4CcmEnc::new(k_arr, n, a, plaintext_len, tag_len)?;
        Some(Box::into_raw(Box::new(gmcrypto_sm4_ccm_encryptor_t {
            inner,
        })))
    });
    match result {
        Ok(Some(p)) => p,
        _ => ptr::null_mut(),
    }
}

/// Encrypt `pt_len` bytes of plaintext, emitting the ciphertext for this
/// chunk (length == `pt_len`; CCM's CTR component does not pad). `out`
/// must hold at least `pt_len` bytes; on a short buffer this returns
/// GMCRYPTO_ERR with the required length in `*out_actual_len`, and the
/// chunk is lost (size the buffer to the chunk). A chunk that would take
/// the cumulative plaintext past the committed `plaintext_len` emits
/// nothing, writes 0 to `*out_actual_len`, returns GMCRYPTO_ERR, and
/// poisons the handle: every later `_update` and the `_finalize` also
/// fail. `pt_len == 0` is a no-op that returns GMCRYPTO_OK with
/// `*out_actual_len == 0`. `_update` never frees the handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_ccm_encryptor_update(
    enc: *mut gmcrypto_sm4_ccm_encryptor_t,
    pt: *const u8,
    pt_len: usize,
    out: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    ffi_guard(|| {
        if enc.is_null() {
            return GMCRYPTO_ERR;
        }
        // SAFETY: caller guarantees (pt, pt_len) is readable or pt_len == 0.
        let input = match unsafe { try_slice(pt, pt_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        // SAFETY: enc non-null per the check; caller guarantees unique
        // access for the duration of this call.
        let e = unsafe { &mut *enc };
        if let Some(ct) = e.inner.update(input) {
            // SAFETY: out valid for out_capacity; out_actual_len valid.
            unsafe { write_output(&ct, out, out_capacity, out_actual_len) }
        } else {
            // Over-feed or already poisoned: report zero bytes, then the
            // single error (spec Q13.3). Not routed through write_output,
            // whose empty-input path returns GMCRYPTO_OK.
            if !out_actual_len.is_null() {
                // SAFETY: caller-asserted valid *mut usize.
                unsafe { ptr::write(out_actual_len, 0) };
            }
            GMCRYPTO_ERR
        }
    })
}

/// Finish and emit the committed `tag_len`-byte tag through
/// `(out, out_capacity, out_actual_len)`. **Consumes the encryptor — the
/// handle is freed by this call on every path**; do not call
/// gmcrypto_sm4_ccm_encryptor_free afterwards. Returns GMCRYPTO_ERR with
/// `*out_actual_len == 0` if the handle is poisoned or was UNDER-FED
/// (fewer than `plaintext_len` bytes were fed): a partial stream is never
/// tag-authenticated. A short `out` returns GMCRYPTO_ERR with the required
/// length in `*out_actual_len` and the tag is lost (size `out` to the
/// `tag_len` you committed).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_ccm_encryptor_finalize(
    enc: *mut gmcrypto_sm4_ccm_encryptor_t,
    out: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    ffi_guard(|| {
        if enc.is_null() {
            return GMCRYPTO_ERR;
        }
        // Default the reported length to 0 so the two `None` arms (poison,
        // under-feed) satisfy "finalize failure writes 0" (spec Q13.5).
        // write_output overwrites it on success / short buffer.
        if !out_actual_len.is_null() {
            // SAFETY: caller-asserted valid *mut usize.
            unsafe { ptr::write(out_actual_len, 0) };
        }
        // SAFETY: enc came from Box::into_raw; take ownership + free
        // (consumed even on failure, per the CBC/GCM precedent).
        let boxed = unsafe { Box::from_raw(enc) };
        match boxed.inner.finalize() {
            // SAFETY: out valid for out_capacity; out_actual_len valid.
            Some(tag) => unsafe { write_output(&tag, out, out_capacity, out_actual_len) },
            None => GMCRYPTO_ERR, // poisoned or under-fed; len already 0
        }
    })
}

/// Free a streaming SM4-CCM encryptor without finalizing (abort path).
/// Passing NULL is a no-op. Do NOT call after `_finalize` — it already
/// consumed the handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_ccm_encryptor_free(enc: *mut gmcrypto_sm4_ccm_encryptor_t) {
    let _ = std::panic::catch_unwind(|| {
        if enc.is_null() {
            return;
        }
        // SAFETY: enc came from Box::into_raw and has not been freed.
        drop(unsafe { Box::from_raw(enc) });
    });
}

/// Construct an incremental-input buffered SM4-CCM decryptor. `key` is
/// exactly 16 bytes; `nonce` is `nonce_len` bytes with `nonce_len` in
/// 7..=13; `aad` is the full associated data, supplied once here. There
/// is no length or tag-length parameter: the tag's length is taken from
/// `tag_len` at `_finalize_verify`. Returns NULL on invalid input.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_ccm_decryptor_new(
    key: *const u8,
    nonce: *const u8,
    nonce_len: usize,
    aad: *const u8,
    aad_len: usize,
) -> *mut gmcrypto_sm4_ccm_decryptor_t {
    let result = std::panic::catch_unwind(|| {
        // SAFETY: caller guarantees each (ptr, len) pair is readable or len == 0.
        let k = unsafe { try_slice(key, GMCRYPTO_SM4_KEY_SIZE) }?;
        // SAFETY: as above.
        let n = unsafe { try_slice(nonce, nonce_len) }?;
        // SAFETY: as above.
        let a = unsafe { try_slice(aad, aad_len) }?;
        let k_arr: &[u8; GMCRYPTO_SM4_KEY_SIZE] = k.try_into().ok()?;
        let inner = InnerSm4CcmDec::new(k_arr, n, a)?;
        Some(Box::into_raw(Box::new(gmcrypto_sm4_ccm_decryptor_t {
            inner,
        })))
    });
    match result {
        Ok(Some(p)) => p,
        _ => ptr::null_mut(),
    }
}

/// Buffer `ct_len` bytes of ciphertext. **Emits no plaintext**
/// (commit-on-verify) — there is no output parameter. Returns
/// GMCRYPTO_ERR only on a NULL handle or an invalid input pointer. Feeding
/// more than the nonce's payload ceiling (65535 bytes for a 13-byte
/// nonce; 2^(8*(15 - nonce_len)) - 1 in general) is latched inside the
/// handle and surfaces as GMCRYPTO_ERR at
/// gmcrypto_sm4_ccm_decryptor_finalize_verify, not here.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_ccm_decryptor_update(
    dec: *mut gmcrypto_sm4_ccm_decryptor_t,
    ct: *const u8,
    ct_len: usize,
) -> c_int {
    ffi_guard(|| {
        if dec.is_null() {
            return GMCRYPTO_ERR;
        }
        // SAFETY: caller guarantees (ct, ct_len) is readable or ct_len == 0.
        let input = match unsafe { try_slice(ct, ct_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        // SAFETY: dec non-null per the check; unique access for the call.
        let d = unsafe { &mut *dec };
        d.inner.update(input);
        GMCRYPTO_OK
    })
}

/// Verify `tag` (`tag_len` bytes; must be one of {4, 6, 8, 10, 12, 14,
/// 16}) and, on success, write the full plaintext (length == total
/// ciphertext fed) to `(out, out_capacity, out_actual_len)`.
///
/// **Consumes and frees the handle on every path**; do not call
/// gmcrypto_sm4_ccm_decryptor_free afterwards. Returns GMCRYPTO_ERR in
/// two cases: verification failure (tag mismatch, invalid `tag_len`, or
/// the payload-ceiling latch) — `*out_actual_len` is 0 and no plaintext
/// is written; or the tag verified but `out` is too small —
/// `*out_actual_len` is the required length and no plaintext is written.
/// The handle is gone either way, so size `out` to the total ciphertext
/// length up-front (CCM plaintext has the same length).
#[allow(clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_ccm_decryptor_finalize_verify(
    dec: *mut gmcrypto_sm4_ccm_decryptor_t,
    tag: *const u8,
    tag_len: usize,
    out: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    ffi_guard(|| {
        if dec.is_null() {
            return GMCRYPTO_ERR;
        }
        // Default the reported length to 0 so every failure arm satisfies
        // "finalize failure writes 0" (the GCM decryptor precedent).
        if !out_actual_len.is_null() {
            // SAFETY: caller-asserted valid *mut usize.
            unsafe { ptr::write(out_actual_len, 0) };
        }
        // SAFETY: dec came from Box::into_raw; take ownership + free.
        let boxed = unsafe { Box::from_raw(dec) };
        // SAFETY: caller guarantees (tag, tag_len) is readable or tag_len == 0.
        let t = match unsafe { try_slice(tag, tag_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR, // boxed dropped → freed; len already 0
        };
        if let Some(mut pt) = boxed.inner.finalize_verify(t) {
            // SAFETY: out valid for out_capacity; out_actual_len valid.
            let rc = unsafe { write_output(&pt, out, out_capacity, out_actual_len) };
            pt.zeroize();
            rc
        } else {
            GMCRYPTO_ERR // commit-on-verify failure; len already 0
        }
    })
}

/// Free a buffered SM4-CCM decryptor without verifying (abort path).
/// NULL is a no-op. Do NOT call after `_finalize_verify`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm4_ccm_decryptor_free(dec: *mut gmcrypto_sm4_ccm_decryptor_t) {
    let _ = std::panic::catch_unwind(|| {
        if dec.is_null() {
            return;
        }
        // SAFETY: dec came from Box::into_raw and has not been freed.
        drop(unsafe { Box::from_raw(dec) });
    });
}

// ============================================================
// SM2 key construction + I/O.
// ============================================================

/// Construct an SM2 private key from a 32-byte big-endian scalar.
/// Returns NULL on out-of-range scalar (must be in `[1, n-2]`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_privkey_new(d_be: *const u8) -> *mut gmcrypto_sm2_privkey_t {
    let result = std::panic::catch_unwind(|| {
        let bytes = unsafe { try_slice(d_be, GMCRYPTO_SM2_SCALAR_SIZE) }?;
        let arr: &[u8; GMCRYPTO_SM2_SCALAR_SIZE] = bytes.try_into().ok()?;
        // Use the byte-array import path — does the constant-time
        // `[1, n-2]` range check via `Sm2PrivateKey::from_bytes_be`
        // (renamed from `from_sec1_be` in v0.5 W5; the FFI symbol
        // name `gmcrypto_sm2_privkey_new` is unchanged for C ABI
        // backcompat).
        let key_opt: Option<Sm2PrivateKey> = Sm2PrivateKey::from_bytes_be(arr).into_option();
        key_opt.map(|inner| Box::into_raw(Box::new(gmcrypto_sm2_privkey_t { inner })))
    });
    match result {
        Ok(Some(p)) => p,
        _ => ptr::null_mut(),
    }
}

/// Generate a fresh SM2 private key (`d` in `[1, n-2]`) using the system RNG
/// (`getrandom::SysRng`).
///
/// Delegates to `Sm2PrivateKey::generate`'s fixed-budget constant-time sampler.
/// Returns an owned [`gmcrypto_sm2_privkey_t`] handle on success, or NULL on
/// RNG failure or sampler exhaustion. Free with [`gmcrypto_sm2_privkey_free`].
#[unsafe(no_mangle)]
pub extern "C" fn gmcrypto_sm2_privkey_generate() -> *mut gmcrypto_sm2_privkey_t {
    let result = std::panic::catch_unwind(|| {
        let mut rng = getrandom::SysRng;
        let inner = Sm2PrivateKey::generate(&mut rng).ok()?;
        Some(Box::into_raw(Box::new(gmcrypto_sm2_privkey_t { inner })))
    });
    match result {
        Ok(Some(p)) => p,
        _ => ptr::null_mut(),
    }
}

/// `_with_rng` variant of [`gmcrypto_sm2_privkey_generate`]: samples the key
/// using the caller's `rng_callback` and opaque `rng_context` instead of
/// `getrandom::SysRng`.
///
/// Delegates to `Sm2PrivateKey::generate`'s fixed-budget constant-time sampler
/// (always draws 4 × 32-byte blocks unless `rng_callback` returns non-zero).
/// Returns NULL if `rng_callback` is NULL, if `rng_callback` returns non-zero,
/// or if all 4 draws fall outside `[1, n-2]`. Free with
/// [`gmcrypto_sm2_privkey_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_privkey_generate_with_rng(
    rng_callback: gmcrypto_rng_callback,
    rng_context: *mut c_void,
) -> *mut gmcrypto_sm2_privkey_t {
    let result = std::panic::catch_unwind(|| {
        let callback = rng_callback?;
        let mut rng = CallbackRng {
            callback,
            context: rng_context,
        };
        let inner = Sm2PrivateKey::generate(&mut rng).ok()?;
        Some(Box::into_raw(Box::new(gmcrypto_sm2_privkey_t { inner })))
    });
    match result {
        Ok(Some(p)) => p,
        _ => ptr::null_mut(),
    }
}

/// Derive an independently owned SM2 public key handle from a private key.
///
/// Borrows `key` only for the duration of the call; the returned handle
/// remains valid after [`gmcrypto_sm2_privkey_free`] is called on `key`.
/// Returns NULL if `key` is NULL. Free the returned handle with
/// [`gmcrypto_sm2_pubkey_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_privkey_public_key(
    key: *const gmcrypto_sm2_privkey_t,
) -> *mut gmcrypto_sm2_pubkey_t {
    let result = std::panic::catch_unwind(|| {
        // SAFETY: `key` is either NULL or a valid `gmcrypto_sm2_privkey_t` handle.
        let k = unsafe { key.as_ref() }?;
        Some(Box::into_raw(Box::new(gmcrypto_sm2_pubkey_t {
            inner: k.inner.public_key(),
        })))
    });
    match result {
        Ok(Some(p)) => p,
        _ => ptr::null_mut(),
    }
}

/// Construct an SM2 public key from a SEC1 uncompressed-point byte
/// string (`04 || X || Y`, 65 bytes). Returns NULL on
/// invalid input (off-curve, identity point, non-uncompressed
/// prefix).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_pubkey_new(
    sec1_uncompressed: *const u8,
) -> *mut gmcrypto_sm2_pubkey_t {
    let result = std::panic::catch_unwind(|| {
        let bytes = unsafe { try_slice(sec1_uncompressed, GMCRYPTO_SM2_SEC1_UNCOMPRESSED_SIZE) }?;
        let key = Sm2PublicKey::from_sec1_bytes(bytes)?;
        Some(Box::into_raw(Box::new(gmcrypto_sm2_pubkey_t {
            inner: key,
        })))
    });
    match result {
        Ok(Some(p)) => p,
        _ => ptr::null_mut(),
    }
}

/// Export the SM2 private key as a 32-byte big-endian scalar.
///
/// **Caller MUST zeroize the output buffer** after use (e.g., via
/// `GMCRYPTO_ZEROIZE` or a platform secure-zero primitive). Wraps
/// `Sm2PrivateKey::to_bytes_be`; the C symbol name keeps the `sec1`
/// suffix for 1.x C ABI stability.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_privkey_to_sec1_be(
    key: *const gmcrypto_sm2_privkey_t,
    out: *mut u8,
) -> c_int {
    ffi_guard(|| {
        if key.is_null() || out.is_null() {
            return GMCRYPTO_ERR;
        }
        // SAFETY: `key` is non-null per the check above; shared
        // borrow for the duration of the call.
        let k = unsafe { &*key };
        // `to_bytes_be` is the v0.5 W5 rename of v0.3's
        // `#[doc(hidden)] pub fn to_sec1_be(&self)` (now SemVer-
        // stable). The FFI symbol name keeps the `sec1` suffix for
        // C ABI backcompat.
        let mut bytes = k.inner.to_bytes_be();
        // SAFETY: `out` verified non-null and valid for 32 writes; `bytes` is
        // a local stack array disjoint from caller memory.
        let rc = unsafe { write_exact(&bytes, out) };
        bytes.zeroize();
        // The caller is responsible for zeroizing `out`.
        rc
    })
}

/// Construct an SM2 public key from a SEC1 compressed-point byte
/// string (`02 || X` for even Y, `03 || X` for odd Y; 33 bytes =
/// [`GMCRYPTO_SM2_SEC1_COMPRESSED_SIZE`]; v1.21).
///
/// Performs full SEC1 decompression and on-curve validation (`X < p`,
/// quadratic residue check, parity match). Returns `NULL` on null
/// pointer or invalid input (wrong prefix such as `04` or `00`,
/// out-of-range coordinate, non-residue). Caller MUST free via
/// [`gmcrypto_sm2_pubkey_free`].
///
/// Note: [`gmcrypto_sm2_pubkey_new`] remains strictly 65-byte
/// uncompressed; pass 33-byte compressed keys exclusively here.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_pubkey_from_sec1_compressed(
    sec1_compressed: *const u8,
) -> *mut gmcrypto_sm2_pubkey_t {
    let result = std::panic::catch_unwind(|| {
        // SAFETY: caller guarantees `sec1_compressed` is valid for 33 reads.
        let bytes = unsafe { try_slice(sec1_compressed, GMCRYPTO_SM2_SEC1_COMPRESSED_SIZE) }?;
        let key = Sm2PublicKey::from_sec1_compressed(bytes)?;
        Some(Box::into_raw(Box::new(gmcrypto_sm2_pubkey_t {
            inner: key,
        })))
    });
    match result {
        Ok(Some(p)) => p,
        _ => ptr::null_mut(),
    }
}

/// Export the SM2 public key as a SEC1 uncompressed-point byte
/// string (`04 || X || Y`, 65 bytes).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_pubkey_to_sec1_uncompressed(
    key: *const gmcrypto_sm2_pubkey_t,
    out: *mut u8,
) -> c_int {
    ffi_guard(|| {
        if key.is_null() || out.is_null() {
            return GMCRYPTO_ERR;
        }
        // SAFETY: `key` is non-null per the check above; shared
        // borrow for the duration of the call.
        let k = unsafe { &*key };
        let bytes = k.inner.to_sec1_uncompressed();
        // SAFETY: `out` verified non-null and valid for 65 writes; `bytes` is
        // a local stack array disjoint from caller memory.
        unsafe { write_exact(&bytes, out) }
    })
}

/// Export the SM2 public key as a SEC1 compressed-point byte string
/// (`02 || X` for even Y, `03 || X` for odd Y; 33 bytes =
/// [`GMCRYPTO_SM2_SEC1_COMPRESSED_SIZE`]; v1.21).
///
/// Returns [`GMCRYPTO_OK`] on success, or [`GMCRYPTO_ERR`] if `key`
/// or `out` is `NULL`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_pubkey_to_sec1_compressed(
    key: *const gmcrypto_sm2_pubkey_t,
    out: *mut u8,
) -> c_int {
    ffi_guard(|| {
        if key.is_null() || out.is_null() {
            return GMCRYPTO_ERR;
        }
        // SAFETY: `key` is non-null per the check above; shared
        // borrow for the duration of the call.
        let k = unsafe { &*key };
        let bytes = k.inner.to_sec1_compressed();
        // SAFETY: `out` verified non-null and valid for 33 writes; `bytes` is
        // a local stack array disjoint from caller memory.
        unsafe { write_exact(&bytes, out) }
    })
}

/// Free an SM2 private key. NULL is a no-op. The inner scalar is
/// zeroized via `ZeroizeOnDrop` before the heap slot is freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_privkey_free(key: *mut gmcrypto_sm2_privkey_t) {
    let _ = std::panic::catch_unwind(|| {
        if key.is_null() {
            return;
        }
        // SAFETY: `key` came from `Box::into_raw` and has not been
        // freed (NULL handled above).
        drop(unsafe { Box::from_raw(key) });
    });
}

/// Free an SM2 public key. NULL is a no-op.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_pubkey_free(key: *mut gmcrypto_sm2_pubkey_t) {
    let _ = std::panic::catch_unwind(|| {
        if key.is_null() {
            return;
        }
        // SAFETY: `key` came from `Box::into_raw` and has not been
        // freed (NULL handled above).
        drop(unsafe { Box::from_raw(key) });
    });
}

/// Emit a password-encrypted PKCS#8 PEM blob containing the SM2
/// private key. PBES2 / PBKDF2-HMAC-SM3 / SM4-CBC per RFC 8018.
/// `pbkdf2_iters` must be in `1..=10_000_000`, as required for import.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_privkey_to_pkcs8(
    key: *const gmcrypto_sm2_privkey_t,
    password: *const u8,
    pwd_len: usize,
    pbkdf2_iters: u32,
    out_pem: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    ffi_guard(|| {
        if key.is_null() {
            return GMCRYPTO_ERR;
        }
        let pwd = match unsafe { try_slice(password, pwd_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        // SAFETY: `key` is non-null per the check above; shared
        // borrow for the duration of the call.
        let k = unsafe { &*key };
        // Generate a fresh 16-byte salt and IV from SysRng. PBKDF2's
        // salt is public; SM4-CBC's IV must be unpredictable (NIST
        // SP 800-38A Appendix C). SysRng satisfies both.
        let mut salt = [0u8; 16];
        let mut iv = [0u8; 16];
        if getrandom::SysRng.try_fill_bytes(&mut salt).is_err() {
            return GMCRYPTO_ERR;
        }
        if getrandom::SysRng.try_fill_bytes(&mut iv).is_err() {
            return GMCRYPTO_ERR;
        }
        let der = match pkcs8::encrypt(&k.inner, pwd, &salt, pbkdf2_iters, &iv) {
            Ok(d) => d,
            Err(_) => return GMCRYPTO_ERR,
        };
        let pem_blob = pem::encode("ENCRYPTED PRIVATE KEY", &der);
        unsafe { write_output(pem_blob.as_bytes(), out_pem, out_capacity, out_actual_len) }
    })
}

/// Load an SM2 private key from a password-encrypted PKCS#8 PEM blob.
/// On success, writes the new handle to `*out_key` and returns
/// [`GMCRYPTO_OK`]. Caller MUST free via [`gmcrypto_sm2_privkey_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_privkey_from_pkcs8(
    pem: *const u8,
    pem_len: usize,
    password: *const u8,
    pwd_len: usize,
    out_key: *mut *mut gmcrypto_sm2_privkey_t,
) -> c_int {
    ffi_guard(|| {
        if out_key.is_null() {
            return GMCRYPTO_ERR;
        }
        let pem_bytes = match unsafe { try_slice(pem, pem_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let pwd = match unsafe { try_slice(password, pwd_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let pem_str = match core::str::from_utf8(pem_bytes) {
            Ok(s) => s,
            Err(_) => return GMCRYPTO_ERR,
        };
        let der = match pem::decode(pem_str, "ENCRYPTED PRIVATE KEY") {
            Ok(d) => d,
            Err(_) => return GMCRYPTO_ERR,
        };
        let key = match pkcs8::decrypt(&der, pwd) {
            Ok(k) => k,
            Err(_) => return GMCRYPTO_ERR,
        };
        let boxed = Box::into_raw(Box::new(gmcrypto_sm2_privkey_t { inner: key }));
        // SAFETY: out_key non-null per check above.
        unsafe { ptr::write(out_key, boxed) };
        GMCRYPTO_OK
    })
}

// ============================================================
// SM2 — sign / verify / encrypt / decrypt.
// ============================================================

/// Sign `msg` with the SM2 private key using the supplied
/// `signer_id` (or [`DEFAULT_SIGNER_ID`] = `"1234567812345678"` if
/// `signer_id_len == 0`). Output is DER-encoded
/// `SEQUENCE { r, s }`. RNG is sourced from `getrandom::SysRng`.
///
/// May return [`GMCRYPTO_ERR`] if the system RNG fails (in addition to the
/// usual null / short-buffer errors); the error is terminal — do not retry
/// on the same inputs expecting success.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_sign(
    key: *const gmcrypto_sm2_privkey_t,
    signer_id: *const u8,
    signer_id_len: usize,
    msg: *const u8,
    msg_len: usize,
    out_der_sig: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    ffi_guard(|| {
        if key.is_null() {
            return GMCRYPTO_ERR;
        }
        let id: &[u8] = if signer_id_len == 0 {
            DEFAULT_SIGNER_ID
        } else {
            match unsafe { try_slice(signer_id, signer_id_len) } {
                Some(s) => s,
                None => return GMCRYPTO_ERR,
            }
        };
        let m = match unsafe { try_slice(msg, msg_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        // SAFETY: `key` is non-null per the check above; shared
        // borrow for the duration of the call.
        let k = unsafe { &*key };
        let mut rng = getrandom::SysRng;
        let sig = match sign_with_id(&k.inner, id, m, &mut rng) {
            Ok(s) => s,
            Err(_) => return GMCRYPTO_ERR,
        };
        unsafe { write_output(&sig, out_der_sig, out_capacity, out_actual_len) }
    })
}

/// Verify a DER-encoded `(r, s)` signature against `msg` using the
/// SM2 public key and `signer_id`. Returns [`GMCRYPTO_OK`] on
/// valid; [`GMCRYPTO_ERR`] on invalid or any error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_verify(
    key: *const gmcrypto_sm2_pubkey_t,
    signer_id: *const u8,
    signer_id_len: usize,
    msg: *const u8,
    msg_len: usize,
    der_sig: *const u8,
    der_sig_len: usize,
) -> c_int {
    ffi_guard(|| {
        if key.is_null() {
            return GMCRYPTO_ERR;
        }
        let id: &[u8] = if signer_id_len == 0 {
            DEFAULT_SIGNER_ID
        } else {
            match unsafe { try_slice(signer_id, signer_id_len) } {
                Some(s) => s,
                None => return GMCRYPTO_ERR,
            }
        };
        let m = match unsafe { try_slice(msg, msg_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let sig = match unsafe { try_slice(der_sig, der_sig_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        // SAFETY: `key` is non-null per the check above; shared
        // borrow for the duration of the call.
        let k = unsafe { &*key };
        if verify_with_id(&k.inner, id, m, sig) {
            GMCRYPTO_OK
        } else {
            GMCRYPTO_ERR
        }
    })
}

/// SM2 public-key encrypt. Output is GM/T 0009-2012 DER. RNG from
/// `getrandom::SysRng`.
///
/// May return [`GMCRYPTO_ERR`] if the system RNG fails (in addition to the
/// usual null / short-buffer errors); the error is terminal.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_encrypt(
    key: *const gmcrypto_sm2_pubkey_t,
    pt: *const u8,
    pt_len: usize,
    out_der_ct: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    ffi_guard(|| {
        if key.is_null() {
            return GMCRYPTO_ERR;
        }
        let p = match unsafe { try_slice(pt, pt_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        // SAFETY: `key` is non-null per the check above; shared
        // borrow for the duration of the call.
        let k = unsafe { &*key };
        let mut rng = getrandom::SysRng;
        let ct = match sm2_encrypt(&k.inner, p, &mut rng) {
            Ok(c) => c,
            Err(_) => return GMCRYPTO_ERR,
        };
        unsafe { write_output(&ct, out_der_ct, out_capacity, out_actual_len) }
    })
}

// ============================================================
// v0.5 W3 — Caller-supplied RNG callback adapter.
//
// C ABI:
//   typedef int (*gmcrypto_rng_callback)(
//       void *context,
//       uint8_t *buf,
//       size_t buf_len);
//
// Contract per Q5.6 / Q5.8 / Q5.9:
//   - Returns 0 on success, non-zero on failure. On failure, the
//     enclosing `*_with_rng` call returns
//     `GMCRYPTO_ERR` (or `NULL` for handle constructors).
//   - The `context` pointer is opaque to gmcrypto-c — callers stash
//     HSM session handles, SDF/SKF context, whatever is needed.
//   - Callbacks MUST NOT call back into gmcrypto-c (no re-entrancy), and MUST
//     NOT mutate, alias with `buf`, or free any handle or input slice borrowed
//     by the enclosing `*_with_rng` call (live Rust `&` / `&mut` borrows span
//     the callback invocation, so violating this is aliasing/UAF UB).
//   - The buffer MUST be fully filled with `buf_len` cryptographically secure
//     random bytes before the callback returns 0. Partial or predictable fills
//     break SM2 key/nonce/IV security.
// ============================================================

/// C ABI function pointer for caller-supplied RNG.
///
/// - **Return codes:** return `0` on success and any non-zero value on failure.
///   A non-zero return causes the enclosing `*_with_rng` / `*_with_id_and_rng`
///   call to fail with [`GMCRYPTO_ERR`] (or `NULL` for handle constructors),
///   indistinguishable from other failure modes.
/// - **Cryptographic randomness & full fill:** before returning `0`, the
///   callback MUST completely fill `buf[0..buf_len]` with `buf_len`
///   cryptographically secure random bytes (`buf_len == 0` requires no writes).
///   Partial fills or predictable/non-cryptographic bytes compromise SM2
///   key/nonce/IV security (nonce reuse or bias leaks the SM2 private key).
/// - **No re-entrancy:** the callback MUST NOT call any `gmcrypto_*` function
///   while executing.
/// - **Borrowed inputs remain live and immutable:** all handles (such as
///   `builder`, `key`, `public_key`, `responder`, `keys`) and input buffers
///   (such as `id`, `signer_id`, `msg`, `pt`, `r_a`, `version`, `plaintext`)
///   passed to the enclosing `*_with_rng` / `*_with_id_and_rng` call remain
///   borrowed across the callback and MUST remain valid, unchanged, and
///   disjoint from `buf` until the enclosing call returns.
pub type gmcrypto_rng_callback =
    Option<unsafe extern "C" fn(context: *mut c_void, buf: *mut u8, buf_len: usize) -> c_int>;

/// Tiny error type — only used internally for the `TryRng` impl;
/// never crosses the FFI boundary. The callback's non-zero return is
/// erased to a single `GMCRYPTO_ERR` per the failure-mode invariant.
#[derive(Debug)]
struct CallbackRngError;

impl core::fmt::Display for CallbackRngError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("callback returned non-zero")
    }
}

impl core::error::Error for CallbackRngError {}

/// Bridge from the C ABI function pointer + opaque context to
/// `rand_core::TryRng + TryCryptoRng`. Passed **directly** (no
/// `UnwrapErr`) to the core `sign_with_id` / `encrypt`, whose public
/// bound is now the fallible `TryCryptoRng` (v0.23): a callback failure
/// surfaces as `Err(CallbackRngError)`, the core collapses it to
/// `Error::Failed`, and the FFI maps that to `GMCRYPTO_ERR` — a
/// defined, no-panic RNG-failure path (the previous design panicked via
/// `UnwrapErr` and relied on `ffi_guard` to catch it).
struct CallbackRng {
    callback: unsafe extern "C" fn(context: *mut c_void, buf: *mut u8, buf_len: usize) -> c_int,
    context: *mut c_void,
}

impl rand_core::TryRng for CallbackRng {
    type Error = CallbackRngError;

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        // SAFETY: caller of the FFI fn guarantees the callback is
        // either null (rejected upstream) or a valid function pointer.
        // `dst` is a valid mutable slice and `dst.len()` is its length.
        let rc = unsafe { (self.callback)(self.context, dst.as_mut_ptr(), dst.len()) };
        if rc == 0 {
            Ok(())
        } else {
            Err(CallbackRngError)
        }
    }

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut buf = [0u8; 4];
        self.try_fill_bytes(&mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut buf = [0u8; 8];
        self.try_fill_bytes(&mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }
}

// Trust the caller: their RNG is suitable for cryptographic use.
impl rand_core::TryCryptoRng for CallbackRng {}

/// SM2 private-key decrypt of a GM/T 0009-2012 DER ciphertext.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_decrypt(
    key: *const gmcrypto_sm2_privkey_t,
    der_ct: *const u8,
    der_ct_len: usize,
    out_pt: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    ffi_guard(|| {
        if key.is_null() {
            return GMCRYPTO_ERR;
        }
        let c = match unsafe { try_slice(der_ct, der_ct_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        // SAFETY: `key` is non-null per the check above; shared
        // borrow for the duration of the call.
        let k = unsafe { &*key };
        match sm2_decrypt(&k.inner, c) {
            Ok(mut pt) => {
                let rc = unsafe { write_output(&pt, out_pt, out_capacity, out_actual_len) };
                pt.zeroize();
                rc
            }
            Err(_) => GMCRYPTO_ERR,
        }
    })
}

// ============================================================
// SM2 — raw byte-concat ciphertext (v0.5 W2).
//
// Wraps `gmcrypto_core::sm2::raw_ciphertext::{encode_c1c3c2,
// decode_c1c3c2, decode_c1c2c3_legacy}`. The DER `gmcrypto_sm2_encrypt`
// / `gmcrypto_sm2_decrypt` above remain the recommended path; these
// raw-byte entry points exist for interop with legacy Chinese-standard
// libraries (older gmssl, certain HSM drivers) that expect raw byte
// ordering rather than GM/T 0009 DER.
//
// **No `gmcrypto_sm2_encrypt_c1c2c3_legacy`** — same posture as the
// Rust crate (`encode_c1c2c3_legacy` deliberately doesn't exist).
// The legacy `C1 || C2 || C3` ordering is **decrypt-only**; emitting
// it would propagate the legacy ordering forever (per CLAUDE.md
// "Don't" entry).
//
// Implementation note: encryption goes
//   sm2::encrypt -> DER bytes -> asn1::ciphertext::decode ->
//     Sm2Ciphertext -> encode_c1c3c2 -> raw bytes
// and decryption goes
//   raw bytes -> decode_c1c3c2 (or decode_c1c2c3_legacy) ->
//     Sm2Ciphertext -> asn1::ciphertext::encode -> DER bytes ->
//     sm2::decrypt
// The internal DER round-trip is a few hundred extra nanoseconds vs.
// adding new `_ciphertext`-shaped Rust API entry points. The SM2
// scalar-multiplication / KDF / SM3-MAC work dominates the cost by
// 3+ orders of magnitude, so the round-trip is invisible at the
// caller. Avoiding the round-trip is not worth additional public API unless a
// real workload measures the difference.
// ============================================================

/// SM2 public-key encrypt; output in the modern raw byte-concat
/// `C1 || C3 || C2` format. `C1` is the 65-byte SEC1-uncompressed
/// point (`0x04 || X || Y`); `C3` is the 32-byte SM3 MAC; `C2` is
/// `msg_len` bytes of XOR-ed ciphertext. Output length is exactly
/// `65 + 32 + msg_len`.
///
/// RNG is sourced from `getrandom::SysRng` internally (same as
/// [`gmcrypto_sm2_encrypt`]). For caller-supplied RNG, use
/// [`gmcrypto_sm2_encrypt_with_rng`] (DER output).
///
/// Same failure-mode posture as [`gmcrypto_sm2_encrypt`]: single
/// [`GMCRYPTO_ERR`] on any failure mode (identity public key, KDF-
/// zero retries exhausted).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_encrypt_c1c3c2(
    key: *const gmcrypto_sm2_pubkey_t,
    pt: *const u8,
    pt_len: usize,
    out_raw_ct: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    ffi_guard(|| {
        if key.is_null() {
            return GMCRYPTO_ERR;
        }
        let p = match unsafe { try_slice(pt, pt_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        // SAFETY: key non-null per check above.
        let k = unsafe { &*key };
        let mut rng = getrandom::SysRng;
        let der_bytes = match sm2_encrypt(&k.inner, p, &mut rng) {
            Ok(b) => b,
            Err(_) => return GMCRYPTO_ERR,
        };
        // DER → Sm2Ciphertext → raw bytes.
        let parsed = match ciphertext_der_decode(&der_bytes) {
            Some(ct) => ct,
            None => return GMCRYPTO_ERR,
        };
        let raw_bytes = encode_c1c3c2(&parsed);
        unsafe { write_output(&raw_bytes, out_raw_ct, out_capacity, out_actual_len) }
    })
}

const SM2_RAW_OVERHEAD: usize = GMCRYPTO_SM2_SEC1_UNCOMPRESSED_SIZE + GMCRYPTO_SM3_DIGEST_SIZE;
// Exclusive upper bound before forming a slice. Check the exact DER size below.
const SM2_RAW_LEN_LIMIT: usize = SM2_RAW_OVERHEAD + gmcrypto_core::asn1::reader::MAX_DER_LEN;

/// Both raw formats contain the same uncompressed C1 prefix and a 32-byte C3.
/// Near the DER limit, use the actual INTEGER encodings to preserve reads of
/// older ciphertexts whose coordinates need less than the worst-case space.
fn raw_sm2_fits_der(raw: &[u8]) -> bool {
    use gmcrypto_core::asn1::{reader::MAX_DER_LEN, writer::write_integer};
    let Some(c2_len) = raw.len().checked_sub(SM2_RAW_OVERHEAD) else {
        return false;
    };
    // Each coordinate takes at most 35 bytes. C3 takes 34 and the C2 header
    // takes exactly 5 in the near-limit case.
    if c2_len < MAX_DER_LEN - (2 * 35 + 34 + 5) {
        return true;
    }
    let mut coordinates = Vec::with_capacity(70);
    write_integer(&mut coordinates, &raw[1..33]);
    write_integer(&mut coordinates, &raw[33..65]);
    c2_len < MAX_DER_LEN - (coordinates.len() + 34 + 5)
}

#[test]
fn raw_sm2_der_boundary_depends_on_c1() {
    use gmcrypto_core::asn1::reader::MAX_DER_LEN;
    let mut raw = vec![0; SM2_RAW_OVERHEAD + MAX_DER_LEN - 109];
    raw[0] = 4;
    raw[1] = 0x80;
    raw[33] = 0x7f;
    assert!(raw_sm2_fits_der(&raw));
    raw[33] = 0x80;
    assert!(!raw_sm2_fits_der(&raw));
    assert!(raw_sm2_fits_der(&raw[..raw.len() - 1]));
}

/// SM2 private-key decrypt of a modern raw byte-concat
/// `C1 || C3 || C2` ciphertext. Input length must be at least
/// `65 + 32 = 97` bytes (C1 + C3 + C2, where C2 may be empty). Both
/// raw formats require the re-encoded DER SEQUENCE body to fit below
/// 16 MiB. C2 up to 16 MiB minus 110 bytes always fits.
///
/// Same failure-mode posture as [`gmcrypto_sm2_decrypt`]: single
/// [`GMCRYPTO_ERR`] on any failure mode (malformed input, off-curve
/// C1, identity C1, MAC mismatch, or KDF-zero detection). Caller
/// cannot distinguish wrong-key from corrupt-ciphertext via timing
/// or return code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_decrypt_c1c3c2(
    key: *const gmcrypto_sm2_privkey_t,
    raw_ct: *const u8,
    raw_ct_len: usize,
    out_pt: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    ffi_guard(|| {
        if key.is_null() || raw_ct_len >= SM2_RAW_LEN_LIMIT {
            return GMCRYPTO_ERR;
        }
        // SAFETY: the caller supplies raw_ct_len readable bytes or a null pointer.
        let c = match unsafe { try_slice(raw_ct, raw_ct_len) } {
            Some(s) if raw_sm2_fits_der(s) => s,
            _ => return GMCRYPTO_ERR,
        };
        // Raw bytes → Sm2Ciphertext → DER bytes → sm2::decrypt.
        let parsed = match decode_c1c3c2(c) {
            Some(ct) => ct,
            None => return GMCRYPTO_ERR,
        };
        let der_bytes = ciphertext_der_encode(&parsed);
        // SAFETY: key non-null per check above.
        let k = unsafe { &*key };
        match sm2_decrypt(&k.inner, &der_bytes) {
            Ok(mut pt) => {
                let rc = unsafe { write_output(&pt, out_pt, out_capacity, out_actual_len) };
                pt.zeroize();
                rc
            }
            Err(_) => GMCRYPTO_ERR,
        }
    })
}

/// SM2 private-key decrypt of a **legacy** raw byte-concat
/// `C1 || C2 || C3` ciphertext. Decrypt-only — there is no emit path
/// for the legacy ordering, and none will be added.
///
/// The two raw byte-concat orderings (`C1 || C3 || C2` modern vs
/// `C1 || C2 || C3` legacy) are NOT auto-detected. The caller MUST
/// know which format their wire-data follows. Mis-feeding modern
/// ciphertext to this entry point or vice-versa will fail at the MAC
/// check (`GMCRYPTO_ERR`); the failure-mode invariant precludes the
/// caller from distinguishing wrong-format from wrong-key.
///
/// Same failure-mode posture as [`gmcrypto_sm2_decrypt_c1c3c2`]:
/// single [`GMCRYPTO_ERR`] on any failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_decrypt_c1c2c3_legacy(
    key: *const gmcrypto_sm2_privkey_t,
    raw_ct: *const u8,
    raw_ct_len: usize,
    out_pt: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    ffi_guard(|| {
        if key.is_null() || raw_ct_len >= SM2_RAW_LEN_LIMIT {
            return GMCRYPTO_ERR;
        }
        // SAFETY: the caller supplies raw_ct_len readable bytes or a null pointer.
        let c = match unsafe { try_slice(raw_ct, raw_ct_len) } {
            Some(s) if raw_sm2_fits_der(s) => s,
            _ => return GMCRYPTO_ERR,
        };
        let parsed = match decode_c1c2c3_legacy(c) {
            Some(ct) => ct,
            None => return GMCRYPTO_ERR,
        };
        let der_bytes = ciphertext_der_encode(&parsed);
        // SAFETY: key non-null per check above.
        let k = unsafe { &*key };
        match sm2_decrypt(&k.inner, &der_bytes) {
            Ok(mut pt) => {
                let rc = unsafe { write_output(&pt, out_pt, out_capacity, out_actual_len) };
                pt.zeroize();
                rc
            }
            Err(_) => GMCRYPTO_ERR,
        }
    })
}

// ============================================================
// SM2 — sign / encrypt with caller-supplied RNG (v0.5 W3).
//
// `_with_rng` variants of [`gmcrypto_sm2_sign`] and
// [`gmcrypto_sm2_encrypt`] taking a `gmcrypto_rng_callback` function
// pointer + opaque context. The existing `_sign` / `_encrypt` keep
// using `getrandom::SysRng` internally — additive surface per Q5.7.
//
// All bytes drawn from the callback flow through the same constant-
// time `sm2::sign_raw_with_id` / `sm2::encrypt` core. The fixed-K
// masked-select retry contract on sign is preserved: a callback
// returning the same bytes twice still gets masked-select retry on
// both candidates, exactly the same as a real RNG.
// ============================================================

/// `_with_rng` variant of [`gmcrypto_sm2_sign`]. Identical contract
/// except RNG bytes come from the caller's `rng_callback` rather
/// than `getrandom::SysRng`.
///
/// Returns [`GMCRYPTO_OK`] on success; [`GMCRYPTO_ERR`] on any
/// failure including:
/// - null `key` pointer
/// - null `rng_callback` pointer
/// - callback returned non-zero on any draw
/// - signing produced no valid signature within the retry budget
///
/// Per the failure-mode invariant, the caller cannot distinguish
/// callback-error from signing-failure via return code or timing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_sign_with_rng(
    key: *const gmcrypto_sm2_privkey_t,
    signer_id: *const u8,
    signer_id_len: usize,
    msg: *const u8,
    msg_len: usize,
    rng_callback: gmcrypto_rng_callback,
    rng_context: *mut c_void,
    out_der_sig: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    ffi_guard(|| {
        if key.is_null() {
            return GMCRYPTO_ERR;
        }
        let callback = match rng_callback {
            Some(cb) => cb,
            None => return GMCRYPTO_ERR,
        };
        let id: &[u8] = if signer_id_len == 0 {
            DEFAULT_SIGNER_ID
        } else {
            match unsafe { try_slice(signer_id, signer_id_len) } {
                Some(s) => s,
                None => return GMCRYPTO_ERR,
            }
        };
        let m = match unsafe { try_slice(msg, msg_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        // SAFETY: key non-null per check above.
        let k = unsafe { &*key };
        let mut rng = CallbackRng {
            callback,
            context: rng_context,
        };
        let sig = match sign_with_id(&k.inner, id, m, &mut rng) {
            Ok(s) => s,
            Err(_) => return GMCRYPTO_ERR,
        };
        unsafe { write_output(&sig, out_der_sig, out_capacity, out_actual_len) }
    })
}

/// `_with_rng` variant of [`gmcrypto_sm2_encrypt`]. Identical
/// contract except RNG bytes come from the caller's `rng_callback`
/// rather than `getrandom::SysRng`.
///
/// Output is GM/T 0009-2012 DER (same as `gmcrypto_sm2_encrypt`).
/// For raw byte-concat output (`C1 || C3 || C2`), use
/// `gmcrypto_sm2_encrypt_c1c3c2` — no `_c1c3c2_with_rng` combined
/// variant is provided; if needed, callers can re-encode the DER
/// output via gmcrypto-core's `asn1::ciphertext::decode` +
/// `raw_ciphertext::encode_c1c3c2`.
///
/// Same `GMCRYPTO_ERR`-on-any-failure posture as
/// `gmcrypto_sm2_sign_with_rng`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_encrypt_with_rng(
    key: *const gmcrypto_sm2_pubkey_t,
    pt: *const u8,
    pt_len: usize,
    rng_callback: gmcrypto_rng_callback,
    rng_context: *mut c_void,
    out_der_ct: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    ffi_guard(|| {
        if key.is_null() {
            return GMCRYPTO_ERR;
        }
        let callback = match rng_callback {
            Some(cb) => cb,
            None => return GMCRYPTO_ERR,
        };
        let p = match unsafe { try_slice(pt, pt_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        // SAFETY: key non-null per check above.
        let k = unsafe { &*key };
        let mut rng = CallbackRng {
            callback,
            context: rng_context,
        };
        let ct = match sm2_encrypt(&k.inner, p, &mut rng) {
            Ok(c) => c,
            Err(_) => return GMCRYPTO_ERR,
        };
        unsafe { write_output(&ct, out_der_ct, out_capacity, out_actual_len) }
    })
}

// ============================================================
// SM2 — streaming hasher and precomputed-digest sign / verify (v1.19).
//
// Exposes `gmcrypto_sm2_hasher_*` (streaming `e = SM3(Z_A || M)`) and
// `gmcrypto_sm2_{sign,verify}_digest` (acting on that 32-byte `e`).
// Caller-owned 32-byte digest buffers (`GMCRYPTO_SM3_DIGEST_SIZE`) rather
// than a heap digest handle; see `docs/v1.19-scope.md` Q19.3.
// ============================================================

/// Construct a streaming SM2 hasher bound to `public_key` and
/// [`DEFAULT_SIGNER_ID`] (`"1234567812345678"`, 16 bytes), immediately
/// computing and absorbing `Z_A`.
///
/// Returns `NULL` if `public_key` is null or invalid. Pair a non-null handle
/// with **exactly one** terminal call: [`gmcrypto_sm2_hasher_finalize`] or
/// [`gmcrypto_sm2_hasher_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_hasher_new(
    public_key: *const gmcrypto_sm2_pubkey_t,
) -> *mut gmcrypto_sm2_hasher_t {
    let result = std::panic::catch_unwind(|| {
        if public_key.is_null() {
            return None;
        }
        // SAFETY: `public_key` is non-null per the check above and borrowed
        // only to compute `Z_A` during construction.
        let pk = unsafe { &*public_key };
        let inner = InnerSm2Hasher::new_default_id(&pk.inner)?;
        Some(Box::into_raw(Box::new(gmcrypto_sm2_hasher_t { inner })))
    });
    match result {
        Ok(Some(p)) => p,
        _ => ptr::null_mut(),
    }
}

/// Construct a streaming SM2 hasher bound to `public_key` and an explicit
/// `id` (`id_len` bytes), immediately computing and absorbing `Z_A`.
///
/// **Zero-length ID semantics differ from message-level SM2 C calls:**
/// both `(NULL, 0)` and `(non-null, 0)` hash a literal empty signer ID `""`
/// (`ENTL_A = 0x0000`). In contrast, `gmcrypto_sm2_sign` /
/// `gmcrypto_sm2_verify` treat `signer_id_len == 0` as `DEFAULT_SIGNER_ID`.
/// Use [`gmcrypto_sm2_hasher_new`] when you want `DEFAULT_SIGNER_ID`.
///
/// Returns `NULL` if `public_key` is null/invalid, if `id` is null with
/// `id_len > 0`, or if `id_len > 8191` (`MAX_ID_LEN`). Pair a non-null
/// handle with **exactly one** terminal call:
/// [`gmcrypto_sm2_hasher_finalize`] or [`gmcrypto_sm2_hasher_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_hasher_new_with_id(
    public_key: *const gmcrypto_sm2_pubkey_t,
    id: *const u8,
    id_len: usize,
) -> *mut gmcrypto_sm2_hasher_t {
    let result = std::panic::catch_unwind(|| {
        if public_key.is_null() {
            return None;
        }
        let id_slice = unsafe { try_slice(id, id_len) }?;
        // SAFETY: `public_key` is non-null per the check above and borrowed
        // only to compute `Z_A` during construction.
        let pk = unsafe { &*public_key };
        let inner = InnerSm2Hasher::new(&pk.inner, id_slice)?;
        Some(Box::into_raw(Box::new(gmcrypto_sm2_hasher_t { inner })))
    });
    match result {
        Ok(Some(p)) => p,
        _ => ptr::null_mut(),
    }
}

/// Absorb a message chunk (`data`, `data_len` bytes) into a streaming SM2
/// hasher. Empty chunks (`data_len == 0`, including `(NULL, 0)`) are valid
/// no-ops.
///
/// Returns [`GMCRYPTO_OK`] on success, or [`GMCRYPTO_ERR`] if `hasher` is
/// null or `data` is null with `data_len > 0` (leaving `hasher` untouched).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_hasher_update(
    hasher: *mut gmcrypto_sm2_hasher_t,
    data: *const u8,
    data_len: usize,
) -> c_int {
    ffi_guard(|| {
        if hasher.is_null() {
            return GMCRYPTO_ERR;
        }
        let chunk = match unsafe { try_slice(data, data_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        // SAFETY: `hasher` non-null per check above; caller guarantees unique
        // access for the duration of this call.
        let h = unsafe { &mut *hasher };
        h.inner.update(chunk);
        GMCRYPTO_OK
    })
}

/// Consume the streaming SM2 hasher and write the 32-byte GB/T 32918.2
/// digest `e = SM3(Z_A || M)` (`GMCRYPTO_SM3_DIGEST_SIZE`) to `out_digest`.
///
/// **Consumes and frees any non-null `hasher` handle even when `out_digest`
/// is null (`GMCRYPTO_ERR`)** — do NOT call [`gmcrypto_sm2_hasher_free`] on
/// the handle afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_hasher_finalize(
    hasher: *mut gmcrypto_sm2_hasher_t,
    out_digest: *mut u8,
) -> c_int {
    ffi_guard(|| {
        if hasher.is_null() {
            return GMCRYPTO_ERR;
        }
        // SAFETY: `hasher` came from `Box::into_raw`; take ownership before
        // validating `out_digest` so the handle is freed even on output error.
        let boxed = unsafe { Box::from_raw(hasher) };
        if out_digest.is_null() {
            return GMCRYPTO_ERR;
        }
        let digest = boxed.inner.finalize();
        // SAFETY: `out_digest` verified non-null and valid for 32 writes;
        // `digest` is a local value disjoint from caller memory.
        unsafe { write_exact(digest.as_bytes(), out_digest) }
    })
}

/// Free a streaming SM2 hasher without finalizing (abort path). Passing
/// `NULL` is a no-op. Do NOT call after [`gmcrypto_sm2_hasher_finalize`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_hasher_free(hasher: *mut gmcrypto_sm2_hasher_t) {
    let _ = std::panic::catch_unwind(|| {
        if hasher.is_null() {
            return;
        }
        // SAFETY: `hasher` came from `Box::into_raw` and has not been freed.
        drop(unsafe { Box::from_raw(hasher) });
    });
}

/// Sign a precomputed 32-byte GB/T 32918.2 digest `digest` (`e = SM3(Z_A || M)`)
/// using `key` and system randomness (`getrandom::SysRng`), writing the
/// DER-encoded `SEQUENCE { r, s }` signature via the
/// `(out_der_sig, out_capacity, out_actual_len)` convention.
///
/// **CRITICAL CONTRACT — `e = SM3(Z_A || M)` REQUIRED:** `digest` MUST be the
/// 32-byte identity- and key-bound GB/T 32918.2 digest `e = SM3(Z_A || M)`
/// (for example produced by [`gmcrypto_sm2_hasher_new`] +
/// [`gmcrypto_sm2_hasher_finalize`]), **NOT** a plain `SM3(M)` digest. A
/// caller passing precomputed bytes owns the signer-ID and public-key (`Z_A`)
/// binding; this entry point cannot infer or verify `Z_A` from 32 raw bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_sign_digest(
    key: *const gmcrypto_sm2_privkey_t,
    digest: *const u8,
    out_der_sig: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    ffi_guard(|| {
        if key.is_null() {
            return GMCRYPTO_ERR;
        }
        let d = match unsafe { try_slice(digest, GMCRYPTO_SM3_DIGEST_SIZE) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let d_arr: [u8; GMCRYPTO_SM3_DIGEST_SIZE] = match d.try_into() {
            Ok(a) => a,
            Err(_) => return GMCRYPTO_ERR,
        };
        // SAFETY: `key` non-null per check above.
        let k = unsafe { &*key };
        let mut rng = getrandom::SysRng;
        let sm2_digest = Sm2Digest::from_precomputed_z_hash(d_arr);
        let sig = match sign_digest(&k.inner, &sm2_digest, &mut rng) {
            Ok(s) => s,
            Err(_) => return GMCRYPTO_ERR,
        };
        unsafe { write_output(&sig, out_der_sig, out_capacity, out_actual_len) }
    })
}

/// `_with_rng` variant of [`gmcrypto_sm2_sign_digest`], drawing signing
/// randomness from `rng_callback` (`rng_context`) instead of
/// `getrandom::SysRng`.
///
/// **CRITICAL CONTRACT — `e = SM3(Z_A || M)` REQUIRED:** `digest` MUST be the
/// fixed 32-byte identity-bound digest `e = SM3(Z_A || M)`, **NOT** raw
/// `SM3(M)`. Callers supplying a precomputed digest own the `(key, signer_id)`
/// `Z_A` binding.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_sign_digest_with_rng(
    key: *const gmcrypto_sm2_privkey_t,
    digest: *const u8,
    rng_callback: gmcrypto_rng_callback,
    rng_context: *mut c_void,
    out_der_sig: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    ffi_guard(|| {
        if key.is_null() {
            return GMCRYPTO_ERR;
        }
        let callback = match rng_callback {
            Some(cb) => cb,
            None => return GMCRYPTO_ERR,
        };
        let d = match unsafe { try_slice(digest, GMCRYPTO_SM3_DIGEST_SIZE) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let d_arr: [u8; GMCRYPTO_SM3_DIGEST_SIZE] = match d.try_into() {
            Ok(a) => a,
            Err(_) => return GMCRYPTO_ERR,
        };
        // SAFETY: `key` non-null per check above.
        let k = unsafe { &*key };
        let mut rng = CallbackRng {
            callback,
            context: rng_context,
        };
        let sm2_digest = Sm2Digest::from_precomputed_z_hash(d_arr);
        let sig = match sign_digest(&k.inner, &sm2_digest, &mut rng) {
            Ok(s) => s,
            Err(_) => return GMCRYPTO_ERR,
        };
        unsafe { write_output(&sig, out_der_sig, out_capacity, out_actual_len) }
    })
}

/// Verify a DER-encoded `(r, s)` signature against a precomputed 32-byte
/// GB/T 32918.2 digest `digest` (`e = SM3(Z_A || M)`) under public `key`.
///
/// **CRITICAL CONTRACT — `e = SM3(Z_A || M)` REQUIRED:** `digest` MUST be the
/// 32-byte identity-bound digest `e = SM3(Z_A || M)` matching `key` and its
/// signer ID (for example from [`gmcrypto_sm2_hasher_finalize`]), **NOT**
/// plain `SM3(M)`. Callers supplying external bytes own the key and signer-ID
/// (`Z_A`) binding.
///
/// Returns [`GMCRYPTO_OK`] if valid, or [`GMCRYPTO_ERR`] for any failure
/// (signature mismatch, malformed DER, identity public key, or null args).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_verify_digest(
    key: *const gmcrypto_sm2_pubkey_t,
    digest: *const u8,
    der_sig: *const u8,
    der_sig_len: usize,
) -> c_int {
    ffi_guard(|| {
        if key.is_null() {
            return GMCRYPTO_ERR;
        }
        let d = match unsafe { try_slice(digest, GMCRYPTO_SM3_DIGEST_SIZE) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let d_arr: [u8; GMCRYPTO_SM3_DIGEST_SIZE] = match d.try_into() {
            Ok(a) => a,
            Err(_) => return GMCRYPTO_ERR,
        };
        let sig = match unsafe { try_slice(der_sig, der_sig_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        // SAFETY: `key` non-null per check above.
        let k = unsafe { &*key };
        let sm2_digest = Sm2Digest::from_precomputed_z_hash(d_arr);
        if verify_digest(&k.inner, &sm2_digest, sig) {
            GMCRYPTO_OK
        } else {
            GMCRYPTO_ERR
        }
    })
}

// ============================================================
// SM2 key exchange (GM/T 0003.3) — v1.2.
//
// C-shaped projection of the v1.1 `sm2::key_exchange` role state-
// machines. The Rust consume-on-transition typestate cannot cross the
// FFI, so the four Rust types collapse to TWO opaque handles (scope
// Q2.2, docs/v1.2-scope.md):
//
// - the INITIATOR handle is born "waiting": `_new` samples the
//   ephemeral internally and writes `R_A` immediately, so the
//   pre-ephemeral state is unrepresentable in C;
// - `_confirm` / `_finish` CONSUME + FREE their handle (the v0.10
//   `_finalize*` precedent); `_free` is for abandonment only;
// - a second `_respond` on a waiting responder returns GMCRYPTO_ERR
//   with the in-flight state preserved; a FAILED `_respond` spends
//   the handle (the Rust responder was consumed by the attempt).
//
// Misuse ordering, invalid peer points, tag mismatches, RNG failure,
// and bad parameters all collapse to the single GMCRYPTO_ERR (the
// failure-mode invariant). The agreed key is written to caller
// memory — the CALLER owns wiping `key_out` (the
// `gmcrypto_sm2_privkey_to_sec1_be` contract); handle-internal
// secrets zeroize on drop/consume in the core.
//
// RNG: `_new` / `_respond` use `getrandom::SysRng`; the `_with_rng`
// variants take the v0.5 `gmcrypto_rng_callback` + context (which is
// how the c_smoke suite reproduces the GM/T 0003.5 recommended-curve
// KAT byte-for-byte through this ABI).
// ============================================================

/// Identity-string convention shared by the KX (v1.2) and X.509 (v1.4)
/// surfaces (mirrors the sign FFI): `len == 0` selects
/// [`DEFAULT_SIGNER_ID`] (`"1234567812345678"` — also the ID the GM/T
/// 0003.5 worked example uses for both parties). Over-long ids collapse
/// to the single failure mode in the core.
///
/// # Safety
///
/// `ptr` must be valid for `len` reads when `len > 0` (the
/// `try_slice` contract).
unsafe fn signer_id_or_default<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if len == 0 {
        Some(DEFAULT_SIGNER_ID)
    } else {
        // SAFETY: forwarded caller contract — `ptr` valid for `len` reads.
        unsafe { try_slice(ptr, len) }
    }
}

/// Copy an exactly-`N`-byte slice (just produced by `try_slice(ptr, N)`)
/// into an owned array for the core's fixed-size wire types.
fn kx_to_array<const N: usize>(s: &[u8]) -> [u8; N] {
    let mut a = [0u8; N];
    a.copy_from_slice(s);
    a
}

/// Shared tail of the two initiator constructors: run the core
/// state-machine (`new` → `produce_ephemeral`) and box the waiting
/// state.
///
/// # Safety
/// `out_r_a` must be non-null and valid for 65 writes (need not be
/// initialized beforehand).
unsafe fn kx_initiator_build<R: rand_core::TryCryptoRng>(
    d: &Sm2PrivateKey,
    p_peer: &Sm2PublicKey,
    id_a: &[u8],
    id_b: &[u8],
    klen: usize,
    out_r_a: *mut u8,
    rng: &mut R,
) -> Option<*mut gmcrypto_sm2_kx_initiator_t> {
    let initiator = InnerSm2KxInitiator::new(d, p_peer, id_a, id_b, klen).ok()?;
    let (r_a, waiting) = initiator.produce_ephemeral(rng).ok()?;
    let r_a_bytes = r_a.to_bytes();
    // SAFETY: caller guarantees `out_r_a` is non-null and valid for 65 writes;
    // `r_a_bytes` is a local stack array disjoint from caller memory.
    unsafe {
        ptr::copy_nonoverlapping(
            r_a_bytes.as_ptr(),
            out_r_a,
            GMCRYPTO_SM2_SEC1_UNCOMPRESSED_SIZE,
        );
    }
    Some(Box::into_raw(Box::new(gmcrypto_sm2_kx_initiator_t {
        inner: waiting,
        klen,
    })))
}

/// Shared body of the two responder `_respond` entry points: state
/// transition + the core `respond`. Returns the `(R_B, S_B)` wire
/// bytes to write out, or `None` for the single failure mode.
fn kx_respond<R: rand_core::TryCryptoRng>(
    handle: &mut gmcrypto_sm2_kx_responder_t,
    r_a: &[u8; GMCRYPTO_SM2_SEC1_UNCOMPRESSED_SIZE],
    rng: &mut R,
) -> Option<(
    [u8; GMCRYPTO_SM2_SEC1_UNCOMPRESSED_SIZE],
    [u8; GMCRYPTO_SM2_KX_CONFIRM_SIZE],
)> {
    // A `Waiting` handle must not be disturbed by a misuse call —
    // check before take-and-replace so the in-flight handshake
    // survives a stray second `_respond`.
    if !matches!(handle.state, InnerKxResponderState::Fresh(_)) {
        return None;
    }
    // The Rust `respond` consumes the responder; on failure the handle
    // stays `Spent` (nothing remains to retry with — caller frees).
    let prev = core::mem::replace(&mut handle.state, InnerKxResponderState::Spent);
    let InnerKxResponderState::Fresh(responder) = prev else {
        return None;
    };
    let (r_b, s_b, waiting) = (*responder)
        .respond(&Sm2KxEphemeralPoint::from_bytes(r_a), rng)
        .ok()?;
    handle.state = InnerKxResponderState::Waiting(Box::new(waiting));
    Some((r_b.to_bytes(), s_b.to_bytes()))
}

/// Construct a key-exchange INITIATOR (party A) and write its
/// ephemeral point `R_A` (SEC1 uncompressed `04 ‖ X ‖ Y`, exactly
/// [`GMCRYPTO_SM2_SEC1_UNCOMPRESSED_SIZE`] = 65 bytes) to `out_r_a`.
/// The handle is created already awaiting the responder's reply: send
/// `out_r_a` to the responder, then call
/// [`gmcrypto_sm2_kx_initiator_confirm`] with its `(R_B, S_B)`.
///
/// `local_privkey` is A's static key; `peer_pubkey` is B's static
/// public key. `id_a` / `id_b` are the parties' identity strings
/// (`len == 0` selects the GM/T default ID `"1234567812345678"`).
/// `klen` is the agreed-key length in bytes (non-zero, under the KDF
/// ceiling); the SAME `klen` sizes `key_out` at confirm time.
/// Ephemeral randomness comes from the OS (`getrandom::SysRng`).
///
/// Returns the handle, or NULL on any failure (null pointer, bad
/// `klen`/`id`, RNG failure — indistinguishable by design). Pair with
/// exactly one `_confirm` (which frees) **or** one `_free`.
///
/// # Safety
///
/// `local_privkey` / `peer_pubkey` must be valid handles from this
/// library; `out_r_a` must be valid for 65 writes; `id_a` / `id_b`
/// must be valid for their lengths when non-zero.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_kx_initiator_new(
    local_privkey: *const gmcrypto_sm2_privkey_t,
    peer_pubkey: *const gmcrypto_sm2_pubkey_t,
    id_a: *const u8,
    id_a_len: usize,
    id_b: *const u8,
    id_b_len: usize,
    klen: usize,
    out_r_a: *mut u8,
) -> *mut gmcrypto_sm2_kx_initiator_t {
    let result = std::panic::catch_unwind(|| {
        if local_privkey.is_null() || peer_pubkey.is_null() {
            return None;
        }
        // SAFETY: id pointers valid per the caller contract.
        let ida = unsafe { signer_id_or_default(id_a, id_a_len) }?;
        // SAFETY: as above.
        let idb = unsafe { signer_id_or_default(id_b, id_b_len) }?;
        if out_r_a.is_null() {
            return None;
        }
        // SAFETY: non-null per the check above; valid handles per contract.
        let d = unsafe { &*local_privkey };
        // SAFETY: as above.
        let p = unsafe { &*peer_pubkey };
        // SAFETY: `out_r_a` verified non-null and valid for 65 writes per contract.
        unsafe {
            kx_initiator_build(
                &d.inner,
                &p.inner,
                ida,
                idb,
                klen,
                out_r_a,
                &mut getrandom::SysRng,
            )
        }
    });
    match result {
        Ok(Some(p)) => p,
        _ => ptr::null_mut(),
    }
}

/// `_with_rng` variant of [`gmcrypto_sm2_kx_initiator_new`]: identical
/// contract except the ephemeral randomness comes from the caller's
/// `rng_callback` (the v0.5 `gmcrypto_rng_callback` shape) rather than
/// `getrandom::SysRng`. A null or failing callback returns NULL —
/// indistinguishable from every other failure by design.
///
/// # Safety
///
/// As [`gmcrypto_sm2_kx_initiator_new`]; additionally `rng_callback`
/// must be NULL or a valid function pointer honouring the callback
/// contract (fill `buf_len` bytes, return 0 on success).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_kx_initiator_new_with_rng(
    local_privkey: *const gmcrypto_sm2_privkey_t,
    peer_pubkey: *const gmcrypto_sm2_pubkey_t,
    id_a: *const u8,
    id_a_len: usize,
    id_b: *const u8,
    id_b_len: usize,
    klen: usize,
    rng_callback: gmcrypto_rng_callback,
    rng_context: *mut c_void,
    out_r_a: *mut u8,
) -> *mut gmcrypto_sm2_kx_initiator_t {
    let result = std::panic::catch_unwind(|| {
        if local_privkey.is_null() || peer_pubkey.is_null() {
            return None;
        }
        let callback = rng_callback?;
        // SAFETY: id pointers valid per the caller contract.
        let ida = unsafe { signer_id_or_default(id_a, id_a_len) }?;
        // SAFETY: as above.
        let idb = unsafe { signer_id_or_default(id_b, id_b_len) }?;
        if out_r_a.is_null() {
            return None;
        }
        // SAFETY: non-null per the check above; valid handles per contract.
        let d = unsafe { &*local_privkey };
        // SAFETY: as above.
        let p = unsafe { &*peer_pubkey };
        let mut rng = CallbackRng {
            callback,
            context: rng_context,
        };
        // SAFETY: `out_r_a` verified non-null and valid for 65 writes per contract.
        unsafe { kx_initiator_build(&d.inner, &p.inner, ida, idb, klen, out_r_a, &mut rng) }
    });
    match result {
        Ok(Some(p)) => p,
        _ => ptr::null_mut(),
    }
}

/// Receive the responder's reply and finish the initiator side:
/// verify `S_B` (constant-time), and on success write the agreed key
/// (exactly `klen` bytes, the `klen` given at `_new`) to `key_out`
/// and the initiator's confirmation tag `S_A`
/// ([`GMCRYPTO_SM2_KX_CONFIRM_SIZE`] = 32 bytes) to `out_s_a` — send
/// `S_A` to the responder. `r_b` is the responder's ephemeral point
/// (65 bytes); `s_b` its confirmation tag (32 bytes).
///
/// CONSUMES + FREES the handle — even when the arguments are invalid
/// or the confirmation fails (the `_finalize*` precedent); do NOT
/// call `_free` afterwards. Returns [`GMCRYPTO_OK`] only when `S_B`
/// verified and the key was written; every failure (invalid `R_B`,
/// tag mismatch, null pointer) is the single [`GMCRYPTO_ERR`].
/// **The caller owns wiping `key_out`.**
///
/// # Safety
///
/// `initiator` must be a live handle from a `_new` (not yet consumed
/// or freed); `r_b` valid for 65 reads, `s_b` for 32 reads, `key_out`
/// for `klen` writes, `out_s_a` for 32 writes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_kx_initiator_confirm(
    initiator: *mut gmcrypto_sm2_kx_initiator_t,
    r_b: *const u8,
    s_b: *const u8,
    key_out: *mut u8,
    out_s_a: *mut u8,
) -> c_int {
    ffi_guard(|| {
        if initiator.is_null() {
            return GMCRYPTO_ERR;
        }
        // SAFETY: came from Box::into_raw; take ownership + free
        // (consumed even on argument errors, per the _finalize
        // precedent — the drop wipes the ephemeral state).
        let boxed = unsafe { Box::from_raw(initiator) };
        let gmcrypto_sm2_kx_initiator_t { inner, klen } = *boxed;
        let rb = match unsafe { try_slice(r_b, GMCRYPTO_SM2_SEC1_UNCOMPRESSED_SIZE) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let sb = match unsafe { try_slice(s_b, GMCRYPTO_SM2_KX_CONFIRM_SIZE) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        if key_out.is_null() || out_s_a.is_null() {
            return GMCRYPTO_ERR;
        }
        let r_b_point = Sm2KxEphemeralPoint::from_bytes(&kx_to_array(rb));
        let s_b_tag = Sm2KxConfirm::from_bytes(&kx_to_array(sb));
        match inner.confirm(&r_b_point, &s_b_tag) {
            Ok((key, s_a)) => {
                if key.as_bytes().len() != klen {
                    return GMCRYPTO_ERR;
                }
                // SAFETY: `key_out` verified non-null and valid for `klen`
                // writes; `key` is a disjoint Rust allocation.
                if unsafe { write_exact(key.as_bytes(), key_out) } != GMCRYPTO_OK {
                    return GMCRYPTO_ERR;
                }
                let sa_bytes = s_a.to_bytes();
                // SAFETY: `out_s_a` verified non-null and valid for 32 writes;
                // `sa_bytes` is a local stack array disjoint from caller memory.
                // `key` (Sm2SharedKey) drops here → the core zeroizes its copy;
                // the caller owns the `key_out` bytes.
                unsafe { write_exact(&sa_bytes, out_s_a) }
            }
            Err(_) => GMCRYPTO_ERR,
        }
    })
}

/// Free an UNCONSUMED initiator handle (abandonment path — e.g. the
/// responder never replied). Safe on NULL. Do NOT call after
/// `_confirm` (which already consumed + freed the handle).
///
/// # Safety
///
/// `initiator` must be NULL or a live handle from a `_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_kx_initiator_free(
    initiator: *mut gmcrypto_sm2_kx_initiator_t,
) {
    let _ = std::panic::catch_unwind(|| {
        if !initiator.is_null() {
            // SAFETY: came from Box::into_raw; reclaim + drop (the core's
            // drop-wipes run on the inner ephemeral state).
            drop(unsafe { Box::from_raw(initiator) });
        }
    });
}

/// Construct a key-exchange RESPONDER (party B). `local_privkey` is
/// B's static key; `peer_pubkey` is A's static public key; ids and
/// `klen` follow the [`gmcrypto_sm2_kx_initiator_new`] conventions
/// (and must match the initiator's, or the confirmation tags will
/// not verify). The handle then waits for the initiator's `R_A` —
/// call [`gmcrypto_sm2_kx_responder_respond`].
///
/// Returns the handle, or NULL on any failure. Pair with exactly one
/// [`gmcrypto_sm2_kx_responder_finish`] (which frees) **or** one
/// [`gmcrypto_sm2_kx_responder_free`].
///
/// # Safety
///
/// `local_privkey` / `peer_pubkey` must be valid handles from this
/// library; `id_a` / `id_b` must be valid for their lengths when
/// non-zero.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_kx_responder_new(
    local_privkey: *const gmcrypto_sm2_privkey_t,
    peer_pubkey: *const gmcrypto_sm2_pubkey_t,
    id_a: *const u8,
    id_a_len: usize,
    id_b: *const u8,
    id_b_len: usize,
    klen: usize,
) -> *mut gmcrypto_sm2_kx_responder_t {
    let result = std::panic::catch_unwind(|| {
        if local_privkey.is_null() || peer_pubkey.is_null() {
            return None;
        }
        // SAFETY: id pointers valid per the caller contract.
        let ida = unsafe { signer_id_or_default(id_a, id_a_len) }?;
        // SAFETY: as above.
        let idb = unsafe { signer_id_or_default(id_b, id_b_len) }?;
        // SAFETY: non-null per the check above; valid handles per contract.
        let d = unsafe { &*local_privkey };
        // SAFETY: as above.
        let p = unsafe { &*peer_pubkey };
        let responder = InnerSm2KxResponder::new(&d.inner, &p.inner, ida, idb, klen).ok()?;
        Some(Box::into_raw(Box::new(gmcrypto_sm2_kx_responder_t {
            state: InnerKxResponderState::Fresh(Box::new(responder)),
            klen,
        })))
    });
    match result {
        Ok(Some(p)) => p,
        _ => ptr::null_mut(),
    }
}

/// Receive the initiator's `R_A` (65 bytes) and produce the
/// responder's reply: writes `R_B` (65 bytes) to `out_r_b` and the
/// responder's confirmation tag `S_B` (32 bytes) to `out_s_b` — send
/// both to the initiator, then call
/// [`gmcrypto_sm2_kx_responder_finish`] with its `S_A`. Ephemeral
/// randomness comes from the OS (`getrandom::SysRng`).
///
/// The handle stays alive (it now holds the agreed key, wiped on
/// drop, pending the initiator's confirmation). Calling `_respond`
/// twice returns [`GMCRYPTO_ERR`] without disturbing the in-flight
/// state. A FAILED respond (invalid `R_A`, RNG failure) spends the
/// handle — every further call fails and the caller frees it.
///
/// # Safety
///
/// `responder` must be a live handle from `_new`; `r_a` valid for 65
/// reads, `out_r_b` for 65 writes, `out_s_b` for 32 writes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_kx_responder_respond(
    responder: *mut gmcrypto_sm2_kx_responder_t,
    r_a: *const u8,
    out_r_b: *mut u8,
    out_s_b: *mut u8,
) -> c_int {
    ffi_guard(|| {
        if responder.is_null() {
            return GMCRYPTO_ERR;
        }
        let ra = match unsafe { try_slice(r_a, GMCRYPTO_SM2_SEC1_UNCOMPRESSED_SIZE) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        if out_r_b.is_null() || out_s_b.is_null() {
            return GMCRYPTO_ERR;
        }
        // SAFETY: non-null per the check above; live handle per contract.
        let handle = unsafe { &mut *responder };
        match kx_respond(handle, &kx_to_array(ra), &mut getrandom::SysRng) {
            Some((rb, sb)) => {
                // SAFETY: `out_r_b` and `out_s_b` verified non-null and valid
                // for 65 / 32 writes; `rb`/`sb` are local stack arrays.
                if unsafe { write_exact(&rb, out_r_b) } != GMCRYPTO_OK {
                    return GMCRYPTO_ERR;
                }
                unsafe { write_exact(&sb, out_s_b) }
            }
            None => GMCRYPTO_ERR,
        }
    })
}

/// `_with_rng` variant of [`gmcrypto_sm2_kx_responder_respond`]:
/// identical contract except the ephemeral randomness comes from the
/// caller's `rng_callback` rather than `getrandom::SysRng`.
///
/// # Safety
///
/// As [`gmcrypto_sm2_kx_responder_respond`]; additionally
/// `rng_callback` must be NULL or a valid function pointer honouring
/// the callback contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_kx_responder_respond_with_rng(
    responder: *mut gmcrypto_sm2_kx_responder_t,
    r_a: *const u8,
    rng_callback: gmcrypto_rng_callback,
    rng_context: *mut c_void,
    out_r_b: *mut u8,
    out_s_b: *mut u8,
) -> c_int {
    ffi_guard(|| {
        if responder.is_null() {
            return GMCRYPTO_ERR;
        }
        let callback = match rng_callback {
            Some(cb) => cb,
            None => return GMCRYPTO_ERR,
        };
        let ra = match unsafe { try_slice(r_a, GMCRYPTO_SM2_SEC1_UNCOMPRESSED_SIZE) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        if out_r_b.is_null() || out_s_b.is_null() {
            return GMCRYPTO_ERR;
        }
        // SAFETY: non-null per the check above; live handle per contract.
        let handle = unsafe { &mut *responder };
        let mut rng = CallbackRng {
            callback,
            context: rng_context,
        };
        match kx_respond(handle, &kx_to_array(ra), &mut rng) {
            Some((rb, sb)) => {
                // SAFETY: `out_r_b` and `out_s_b` verified non-null and valid
                // for 65 / 32 writes; `rb`/`sb` are local stack arrays.
                if unsafe { write_exact(&rb, out_r_b) } != GMCRYPTO_OK {
                    return GMCRYPTO_ERR;
                }
                unsafe { write_exact(&sb, out_s_b) }
            }
            None => GMCRYPTO_ERR,
        }
    })
}

/// Verify the initiator's confirmation tag `S_A` (32 bytes,
/// constant-time) and on success write the agreed key (exactly
/// `klen` bytes, the `klen` given at `_new`) to `key_out`.
///
/// CONSUMES + FREES the handle — even when the arguments are invalid
/// or the tag mismatches (the held key is wiped on drop in every
/// case); do NOT call `_free` afterwards. Returns [`GMCRYPTO_OK`]
/// only when `S_A` verified and the key was written; calling
/// `_finish` before a successful `_respond` is the same single
/// [`GMCRYPTO_ERR`]. **The caller owns wiping `key_out`.**
///
/// # Safety
///
/// `responder` must be a live handle from `_new` (not yet consumed
/// or freed); `s_a` valid for 32 reads, `key_out` for `klen` writes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_kx_responder_finish(
    responder: *mut gmcrypto_sm2_kx_responder_t,
    s_a: *const u8,
    key_out: *mut u8,
) -> c_int {
    ffi_guard(|| {
        if responder.is_null() {
            return GMCRYPTO_ERR;
        }
        // SAFETY: came from Box::into_raw; take ownership + free
        // (consumed even on argument errors, per the _finalize
        // precedent — the drop wipes the held key).
        let boxed = unsafe { Box::from_raw(responder) };
        let gmcrypto_sm2_kx_responder_t { state, klen } = *boxed;
        let sa = match unsafe { try_slice(s_a, GMCRYPTO_SM2_KX_CONFIRM_SIZE) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        if key_out.is_null() {
            return GMCRYPTO_ERR;
        }
        let InnerKxResponderState::Waiting(waiting) = state else {
            return GMCRYPTO_ERR;
        };
        match (*waiting).finish(&Sm2KxConfirm::from_bytes(&kx_to_array(sa))) {
            Ok(key) => {
                if key.as_bytes().len() != klen {
                    return GMCRYPTO_ERR;
                }
                // SAFETY: `key_out` verified non-null and valid for `klen`
                // writes; `key` is a disjoint Rust allocation (zeroized on drop).
                unsafe { write_exact(key.as_bytes(), key_out) }
            }
            Err(_) => GMCRYPTO_ERR,
        }
    })
}

/// Free an UNCONSUMED responder handle (abandonment path — e.g. the
/// initiator never confirmed, or a `_respond` failure spent the
/// handle). Safe on NULL. Do NOT call after `_finish` (which already
/// consumed + freed the handle). Any held key material is wiped.
///
/// # Safety
///
/// `responder` must be NULL or a live handle from `_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_kx_responder_free(
    responder: *mut gmcrypto_sm2_kx_responder_t,
) {
    let _ = std::panic::catch_unwind(|| {
        if !responder.is_null() {
            // SAFETY: came from Box::into_raw; reclaim + drop (the core's
            // drop-wipes run on any held key / waiting state).
            drop(unsafe { Box::from_raw(responder) });
        }
    });
}

// ============================================================
// X.509-with-SM2 certificate parse + signature verify (v1.4).
//
// Full mirror of the v1.3 `gmcrypto_core::x509::Certificate`
// surface per docs/v1.4-scope.md Q4.1–Q4.15. NO trust decisions
// cross this ABI: no chains, no time/validity decision, no
// extension interpretation, no revocation — see the core module.
// ============================================================

/// Opaque X.509 certificate handle (v1.4). Immutable after construction —
/// every accessor takes `const *`; free with
/// [`gmcrypto_x509_certificate_free`].
pub struct gmcrypto_x509_certificate_t {
    inner: Certificate,
}

/// A certificate validity timestamp — plain calendar fields, mirroring the
/// Rust `X509Time` exactly (Zulu-only at parse). **This library has no
/// clock**: comparing these to "now" (the actual validity decision) is the
/// caller's call.
#[repr(C)]
pub struct gmcrypto_x509_time_t {
    /// Full year (the UTCTime 1950/2050 pivot is already applied at parse).
    pub year: u16,
    /// Month, 1–12.
    pub month: u8,
    /// Day of month, 1–31.
    pub day: u8,
    /// Hour, 0–23.
    pub hour: u8,
    /// Minute, 0–59.
    pub minute: u8,
    /// Second, 0–59.
    pub second: u8,
}

impl From<X509Time> for gmcrypto_x509_time_t {
    fn from(t: X509Time) -> Self {
        Self {
            year: t.year,
            month: t.month,
            day: t.day,
            hour: t.hour,
            minute: t.minute,
            second: t.second,
        }
    }
}

/// Parse a DER X.509-with-SM2 **v3 leaf** certificate (GM/T 0015 profile:
/// `sm2-sign-with-sm3` signature algorithm, SM2 SPKI). Returns NULL on ANY
/// failure (null/empty input, malformed DER, wrong profile) —
/// indistinguishable by design. **Parsing makes NO trust decisions** (no
/// chain / time / extension / revocation logic — see `gmcrypto-core`'s
/// `x509` module docs).
///
/// # Safety
///
/// `der` must be valid for `der_len` reads (or `der_len == 0`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_certificate_from_der(
    der: *const u8,
    der_len: usize,
) -> *mut gmcrypto_x509_certificate_t {
    let result = std::panic::catch_unwind(|| {
        // SAFETY: caller guarantees `der` valid for `der_len` reads.
        let bytes = unsafe { try_slice(der, der_len) }?;
        let inner = Certificate::from_der(bytes)?;
        Some(Box::into_raw(Box::new(gmcrypto_x509_certificate_t {
            inner,
        })))
    });
    match result {
        Ok(Some(p)) => p,
        _ => ptr::null_mut(),
    }
}

/// Free a certificate handle. NULL is a no-op.
///
/// # Safety
///
/// `cert` must be a handle from this library, not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_certificate_free(cert: *mut gmcrypto_x509_certificate_t) {
    let _ = std::panic::catch_unwind(|| {
        if cert.is_null() {
            return;
        }
        // SAFETY: came from Box::into_raw in `_from_der`; reclaim + drop.
        drop(unsafe { Box::from_raw(cert) });
    });
}

/// Shared copy-out body for the raw-byte accessors.
///
/// The closure is `move` — a by-reference capture of the generic `get`
/// would fail `ffi_guard`'s `UnwindSafe` bound (`&G: UnwindSafe` needs
/// `G: RefUnwindSafe`); capture-by-value makes the declared bound suffice.
///
/// # Safety
///
/// Forwarded caller contract — `out` valid for `out_capacity` writes,
/// `out_actual_len` valid for one write. This is the first `write_output`
/// site whose source slice borrows from the handle itself (every prior
/// site copies from a locally-owned buffer); a caller passing `out`
/// overlapping the handle's interior heap would be `&`/`&mut` aliasing —
/// unreachable without already-UB pointer forgery, since no API exposes
/// those addresses.
unsafe fn x509_copy_out(
    cert: *const gmcrypto_x509_certificate_t,
    get: impl Fn(&Certificate) -> &[u8] + std::panic::UnwindSafe,
    out: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    ffi_guard(move || {
        // SAFETY: `cert` is a valid handle or NULL per the caller contract.
        let Some(cert) = (unsafe { cert.as_ref() }) else {
            return GMCRYPTO_ERR;
        };
        // SAFETY: forwarded caller contract (see above).
        unsafe { write_output(get(&cert.inner), out, out_capacity, out_actual_len) }
    })
}

/// The exact `TBSCertificate` TLV bytes as they appeared on the wire (the
/// bytes the signature covers) — NOT re-encoded, NOT trust-validated.
/// Copy-out convention: too-small buffer → [`GMCRYPTO_ERR`] + required
/// length in `*out_actual_len`.
///
/// # Safety
///
/// `cert` must be a valid handle; `out` valid for `out_capacity` writes;
/// `out_actual_len` valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_certificate_tbs_raw(
    cert: *const gmcrypto_x509_certificate_t,
    out: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    // SAFETY: forwarded caller contract.
    unsafe { x509_copy_out(cert, |c| c.tbs_raw(), out, out_capacity, out_actual_len) }
}

/// The serial number as unsigned big-endian value bytes (the DER
/// disambiguating pad is stripped), 1..=20 bytes; negative serials were
/// rejected at parse. Copy-out convention as
/// [`gmcrypto_x509_certificate_tbs_raw`].
///
/// # Safety
///
/// As [`gmcrypto_x509_certificate_tbs_raw`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_certificate_serial_raw(
    cert: *const gmcrypto_x509_certificate_t,
    out: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    // SAFETY: forwarded caller contract.
    unsafe { x509_copy_out(cert, |c| c.serial_raw(), out, out_capacity, out_actual_len) }
}

/// The issuer `Name` as its full raw DER TLV — no interpretation; match
/// issuers by byte equality. Copy-out convention as
/// [`gmcrypto_x509_certificate_tbs_raw`].
///
/// # Safety
///
/// As [`gmcrypto_x509_certificate_tbs_raw`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_certificate_issuer_raw(
    cert: *const gmcrypto_x509_certificate_t,
    out: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    // SAFETY: forwarded caller contract.
    unsafe { x509_copy_out(cert, |c| c.issuer_raw(), out, out_capacity, out_actual_len) }
}

/// The subject `Name` as its full raw DER TLV — no interpretation.
/// Copy-out convention as [`gmcrypto_x509_certificate_tbs_raw`].
///
/// # Safety
///
/// As [`gmcrypto_x509_certificate_tbs_raw`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_certificate_subject_raw(
    cert: *const gmcrypto_x509_certificate_t,
    out: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    // SAFETY: forwarded caller contract.
    unsafe { x509_copy_out(cert, |c| c.subject_raw(), out, out_capacity, out_actual_len) }
}

/// The `Extensions` SEQUENCE TLV if present — shape-checked at parse but
/// NEVER interpreted (`critical` flags included); a caller building trust
/// logic on top inherits RFC 5280 §4.2's reject-unrecognized-critical
/// obligation. **`*out_actual_len == 0` means the optional extensions
/// block is ABSENT** (a present block is never empty), with
/// [`GMCRYPTO_OK`]. Copy-out convention otherwise as
/// [`gmcrypto_x509_certificate_tbs_raw`].
///
/// # Safety
///
/// As [`gmcrypto_x509_certificate_tbs_raw`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_certificate_extensions_raw(
    cert: *const gmcrypto_x509_certificate_t,
    out: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    // SAFETY: forwarded caller contract.
    unsafe {
        x509_copy_out(
            cert,
            |c| c.extensions_raw().unwrap_or(&[]),
            out,
            out_capacity,
            out_actual_len,
        )
    }
}

/// Verify the certificate's SM2-with-SM3 signature over the exact wire
/// `tbsCertificate` bytes against the issuer's public key
/// (`issuer_pubkey` is a KEY handle, not an issuer certificate), using the
/// GM / RFC 8998 default signer ID `"1234567812345678"`. Returns
/// [`GMCRYPTO_OK`] only on a verifying signature; [`GMCRYPTO_ERR`] on
/// invalid or any error (indistinguishable by design).
///
/// **This is NOT certificate validation** — no chain / time / extension /
/// revocation logic; success means exactly "this issuer key signed these
/// tbs bytes".
///
/// # Safety
///
/// `cert` / `issuer_pubkey` must be valid handles from this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_certificate_verify_signature(
    cert: *const gmcrypto_x509_certificate_t,
    issuer_pubkey: *const gmcrypto_sm2_pubkey_t,
) -> c_int {
    // SAFETY: forwarded caller contract; null id + 0 len selects the
    // default ID.
    unsafe {
        gmcrypto_x509_certificate_verify_signature_with_id(cert, issuer_pubkey, ptr::null(), 0)
    }
}

/// As [`gmcrypto_x509_certificate_verify_signature`] with a caller-supplied
/// SM2 signer ID; `id_len == 0` selects the default ID (the v1.2 KX
/// convention — an empty ID is unrepresentable through this ABI).
///
/// # Safety
///
/// `cert` / `issuer_pubkey` must be valid handles; `id` must be valid for
/// `id_len` reads when `id_len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_certificate_verify_signature_with_id(
    cert: *const gmcrypto_x509_certificate_t,
    issuer_pubkey: *const gmcrypto_sm2_pubkey_t,
    id: *const u8,
    id_len: usize,
) -> c_int {
    ffi_guard(|| {
        // SAFETY: `cert`/`issuer_pubkey` are valid handles or NULL per contract.
        let (Some(cert), Some(issuer)) =
            (unsafe { cert.as_ref() }, unsafe { issuer_pubkey.as_ref() })
        else {
            return GMCRYPTO_ERR;
        };
        // SAFETY: forwarded caller contract; len 0 maps to the default
        // signer ID (the helper shared with the v1.2 KX surface).
        let Some(id) = (unsafe { signer_id_or_default(id, id_len) }) else {
            return GMCRYPTO_ERR;
        };
        if cert.inner.verify_signature_with_id(&issuer.inner, id) {
            GMCRYPTO_OK
        } else {
            GMCRYPTO_ERR
        }
    })
}

/// Shared body of the two validity-time getters (the `x509_copy_out`
/// pattern; the closure is `move` for the same `UnwindSafe` reason).
///
/// # Safety
///
/// Forwarded caller contract — `cert` a valid handle or NULL; `out_time`
/// valid for one write or NULL.
unsafe fn x509_write_time(
    cert: *const gmcrypto_x509_certificate_t,
    get: impl Fn(&Certificate) -> X509Time + std::panic::UnwindSafe,
    out_time: *mut gmcrypto_x509_time_t,
) -> c_int {
    ffi_guard(move || {
        // SAFETY: `cert` is a valid handle or NULL per the caller contract.
        let (Some(cert), false) = (unsafe { cert.as_ref() }, out_time.is_null()) else {
            return GMCRYPTO_ERR;
        };
        // SAFETY: out_time checked non-null; caller guarantees validity
        // for one write.
        unsafe { out_time.write(get(&cert.inner).into()) };
        GMCRYPTO_OK
    })
}

/// Write the certificate's `notBefore` into `*out_time`. Exposure only —
/// NO validity decision is made (see [`gmcrypto_x509_time_t`]).
///
/// # Safety
///
/// `cert` must be a valid handle; `out_time` valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_certificate_not_before(
    cert: *const gmcrypto_x509_certificate_t,
    out_time: *mut gmcrypto_x509_time_t,
) -> c_int {
    // SAFETY: forwarded caller contract.
    unsafe { x509_write_time(cert, Certificate::not_before, out_time) }
}

/// Write the certificate's `notAfter` into `*out_time`. Exposure only —
/// NO validity decision is made (see [`gmcrypto_x509_time_t`]).
///
/// # Safety
///
/// `cert` must be a valid handle; `out_time` valid for one write.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_certificate_not_after(
    cert: *const gmcrypto_x509_certificate_t,
    out_time: *mut gmcrypto_x509_time_t,
) -> c_int {
    // SAFETY: forwarded caller contract.
    unsafe { x509_write_time(cert, Certificate::not_after, out_time) }
}

/// Write `1` to `*out_is_self_issued` if the certificate's subject and
/// issuer `Name`s are byte-identical (the RFC 5280 self-ISSUED notion),
/// else `0`; returns [`GMCRYPTO_OK`] for a successful evaluation,
/// [`GMCRYPTO_ERR`] on null/bad arguments ("not self-issued" is NOT a
/// failure). NOT "self-signed": use
/// [`gmcrypto_x509_certificate_verify_signature`] against the cert's own
/// subject key for a self-signature check.
///
/// # Safety
///
/// `cert` must be a valid handle or NULL; `out_is_self_issued` must be
/// valid for one write or NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_certificate_is_self_issued(
    cert: *const gmcrypto_x509_certificate_t,
    out_is_self_issued: *mut c_int,
) -> c_int {
    ffi_guard(|| {
        // SAFETY: `cert` is a valid handle or NULL per the caller contract.
        let (Some(cert), false) = (unsafe { cert.as_ref() }, out_is_self_issued.is_null()) else {
            return GMCRYPTO_ERR;
        };
        // SAFETY: out_is_self_issued checked non-null; caller guarantees
        // validity for one write.
        unsafe { out_is_self_issued.write(c_int::from(cert.inner.is_self_issued())) };
        GMCRYPTO_OK
    })
}

/// The subject's SM2 public key as a NEWLY allocated pubkey handle — the
/// caller owns it and frees it via [`gmcrypto_sm2_pubkey_free`]. Composes
/// with `gmcrypto_sm2_verify` / `gmcrypto_sm2_encrypt` / the KX
/// constructors — and with
/// [`gmcrypto_x509_certificate_verify_signature`] for manual leaf-vs-CA
/// chaining. NULL only on NULL input (the key was validated on-curve at
/// parse).
///
/// # Safety
///
/// `cert` must be a valid handle or NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_certificate_subject_public_key(
    cert: *const gmcrypto_x509_certificate_t,
) -> *mut gmcrypto_sm2_pubkey_t {
    let result = std::panic::catch_unwind(|| {
        // SAFETY: caller guarantees `cert` is a valid handle or NULL.
        let cert = unsafe { cert.as_ref() }?;
        Some(Box::into_raw(Box::new(gmcrypto_sm2_pubkey_t {
            inner: cert.inner.subject_public_key(),
        })))
    });
    match result {
        Ok(Some(p)) => p,
        _ => ptr::null_mut(),
    }
}

// ============================================================
// TLCP toolkit (v1.9) — the accumulated GB/T 38636 surface through the C
// ABI: key schedule, no-confirmation SM2-KX completers, record protection,
// and certificate chain/pair verification. Always-on (`tlcp` enabled
// unconditionally on the core dep — see Cargo.toml).
//
// A THIN shim over the in-core toolkit: every failure is a single
// GMCRYPTO_ERR (never a reason); the record `deprotect` adds NO logic (the
// Lucky13 constant-time work lives entirely in core's `deprotect_cbc`); and
// `verify_chain` / `verify_pair` are STRUCTURAL trust only — NOT endpoint
// authentication (identity binding stays the caller's, permanently).
// ============================================================

use gmcrypto_core::tlcp::chain::verify_pair_refs;
use gmcrypto_core::tlcp::key_schedule::{
    TlcpRole, derive_key_block, derive_master_secret, finished_verify_data,
};
use gmcrypto_core::tlcp::record::{
    RecordKeysCbc, RecordKeysGcm, deprotect_cbc, deprotect_gcm, protect_cbc, protect_gcm,
};
use gmcrypto_core::x509::verify_chain_refs;

/// TLCP master-secret length (bytes).
pub const GMCRYPTO_TLCP_MASTER_SECRET_LEN: usize = 48;
/// TLCP Finished `verify_data` length (bytes).
pub const GMCRYPTO_TLCP_FINISHED_VERIFY_DATA_LEN: usize = 12;
/// SM4-CBC record key-block length (bytes) for `gmcrypto_tlcp_record_keys_cbc_new`.
pub const GMCRYPTO_TLCP_CBC_KEY_BLOCK_LEN: usize = 128;
/// SM4-GCM record key-block length (bytes) for `gmcrypto_tlcp_record_keys_gcm_new`.
pub const GMCRYPTO_TLCP_GCM_KEY_BLOCK_LEN: usize = 40;
/// Maximum chain length `gmcrypto_x509_verify_chain` accepts.
pub const GMCRYPTO_X509_MAX_CHAIN_DEPTH: usize = 8;
/// TLCP record version major byte (`0x01`). `version` is a caller parameter on
/// every protect/deprotect call; these constants are a convenience.
pub const GMCRYPTO_TLCP_RECORD_VERSION_MAJOR: u8 = 0x01;
/// TLCP record version minor byte (`0x01`).
pub const GMCRYPTO_TLCP_RECORD_VERSION_MINOR: u8 = 0x01;

// Drift guard: the ABI constants must equal the core anchors.
const _: () = assert!(
    GMCRYPTO_TLCP_MASTER_SECRET_LEN == gmcrypto_core::tlcp::key_schedule::MASTER_SECRET_LEN
);
const _: () = assert!(
    GMCRYPTO_TLCP_FINISHED_VERIFY_DATA_LEN
        == gmcrypto_core::tlcp::key_schedule::FINISHED_VERIFY_DATA_LEN
);
const _: () =
    assert!(GMCRYPTO_TLCP_CBC_KEY_BLOCK_LEN == gmcrypto_core::tlcp::record::CBC_KEY_BLOCK_LEN);
const _: () =
    assert!(GMCRYPTO_TLCP_GCM_KEY_BLOCK_LEN == gmcrypto_core::tlcp::record::GCM_KEY_BLOCK_LEN);
const _: () = assert!(GMCRYPTO_X509_MAX_CHAIN_DEPTH == gmcrypto_core::x509::MAX_CHAIN_DEPTH);

/// Map a C `role` (`0` = Client, `1` = Server) to a [`TlcpRole`].
fn tlcp_role(role: c_int) -> Option<TlcpRole> {
    match role {
        0 => Some(TlcpRole::Client),
        1 => Some(TlcpRole::Server),
        _ => None,
    }
}

// ----- key schedule (GB/T 38636 §6.5) -----

/// Derive the 48-byte TLCP master secret from a 48-byte `pre_master` and the
/// two 32-byte randoms. Infallible in core — returns [`GMCRYPTO_ERR`] only on a
/// NULL pointer. **The caller owns wiping `pre_master` and `out`.**
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_tlcp_derive_master_secret(
    pre_master: *const u8,
    client_random: *const u8,
    server_random: *const u8,
    out: *mut u8,
) -> c_int {
    ffi_guard(|| {
        let pm = match unsafe { try_slice(pre_master, 48) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let cr = match unsafe { try_slice(client_random, 32) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let sr = match unsafe { try_slice(server_random, 32) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        if out.is_null() {
            return GMCRYPTO_ERR;
        }
        let mut pm_arr = kx_to_array::<48>(pm);
        let mut master = [0u8; 48];
        derive_master_secret(
            &pm_arr,
            &kx_to_array::<32>(cr),
            &kx_to_array::<32>(sr),
            &mut master,
        );
        pm_arr.zeroize();
        // SAFETY: `out` verified non-null and valid for 48 writes; `master` is
        // a local stack array disjoint from caller memory.
        let rc = unsafe { write_exact(&master, out) };
        master.zeroize();
        rc
    })
}

/// Expand the key block: `PRF(master_secret, "key expansion",
/// server_random ‖ client_random)`. Writes exactly `out_len` bytes (the caller
/// carves per suite — CBC 128, GCM 40). `out_len == 0` is vacuously OK. **The
/// caller owns wiping `out`.**
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_tlcp_derive_key_block(
    master_secret: *const u8,
    client_random: *const u8,
    server_random: *const u8,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    ffi_guard(|| {
        let ms = match unsafe { try_slice(master_secret, 48) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let cr = match unsafe { try_slice(client_random, 32) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let sr = match unsafe { try_slice(server_random, 32) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        if out_len == 0 {
            return GMCRYPTO_OK;
        }
        if out.is_null() {
            return GMCRYPTO_ERR;
        }
        let mut ms_arr = kx_to_array::<48>(ms);
        let mut kb = vec![0u8; out_len];
        derive_key_block(
            &ms_arr,
            &kx_to_array::<32>(cr),
            &kx_to_array::<32>(sr),
            &mut kb,
        );
        ms_arr.zeroize();
        // SAFETY: `out` verified non-null and valid for `out_len` writes; `kb`
        // is a freshly allocated disjoint Rust buffer.
        let rc = unsafe { write_exact(&kb, out) };
        kb.zeroize();
        rc
    })
}

/// Compute the 12-byte Finished `verify_data` for `role` (`0` = Client,
/// `1` = Server). `transcript_hash` is the caller's SM3 over the handshake
/// messages (stateless). **The caller owns wiping `out`.**
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_tlcp_finished_verify_data(
    master_secret: *const u8,
    role: c_int,
    transcript_hash: *const u8,
    out: *mut u8,
) -> c_int {
    ffi_guard(|| {
        let role = match tlcp_role(role) {
            Some(r) => r,
            None => return GMCRYPTO_ERR,
        };
        let ms = match unsafe { try_slice(master_secret, 48) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let th = match unsafe { try_slice(transcript_hash, 32) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        if out.is_null() {
            return GMCRYPTO_ERR;
        }
        let mut ms_arr = kx_to_array::<48>(ms);
        let mut vd = [0u8; 12];
        finished_verify_data(&ms_arr, role, &kx_to_array::<32>(th), &mut vd);
        ms_arr.zeroize();
        // SAFETY: `out` verified non-null and valid for 12 writes; `vd` is a
        // local stack array disjoint from caller memory.
        let rc = unsafe { write_exact(&vd, out) };
        vd.zeroize();
        rc
    })
}

// ----- no-confirmation SM2-KX completers (GB/T 32918.3; TLCP ECDHE) -----

/// Complete the SM2 key exchange on the INITIATOR side WITHOUT key confirmation
/// (the TLCP Finished message plays the S_A/S_B role). CONSUMES + FREES the
/// `gmcrypto_sm2_kx_initiator_t` handle on every path; takes only the peer
/// `R_B` (65 bytes, SEC1 `04 ‖ X ‖ Y`) and writes the agreed key (the `klen`
/// given at `_new`) to `key_out`. An invalid `R_B` is the single
/// [`GMCRYPTO_ERR`]. **The caller owns wiping `key_out`.** Do NOT `_free`
/// afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_kx_initiator_derive_unconfirmed(
    initiator: *mut gmcrypto_sm2_kx_initiator_t,
    r_b: *const u8,
    key_out: *mut u8,
) -> c_int {
    ffi_guard(|| {
        if initiator.is_null() {
            return GMCRYPTO_ERR;
        }
        // SAFETY: from Box::into_raw; owns + frees on every path (the
        // _confirm/_finish precedent — the drop wipes the ephemeral state).
        let boxed = unsafe { Box::from_raw(initiator) };
        let gmcrypto_sm2_kx_initiator_t { inner, klen } = *boxed;
        let rb = match unsafe { try_slice(r_b, GMCRYPTO_SM2_SEC1_UNCOMPRESSED_SIZE) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        if key_out.is_null() {
            return GMCRYPTO_ERR;
        }
        let r_b_point = Sm2KxEphemeralPoint::from_bytes(&kx_to_array(rb));
        // Stage: write the key only after the core call succeeds.
        match inner.derive_without_key_confirmation(&r_b_point) {
            Ok(key) => {
                if key.as_bytes().len() != klen {
                    return GMCRYPTO_ERR;
                }
                // SAFETY: `key_out` verified non-null and valid for `klen`
                // writes; `key` is a disjoint Rust allocation (zeroized on drop).
                unsafe { write_exact(key.as_bytes(), key_out) }
            }
            Err(_) => GMCRYPTO_ERR,
        }
    })
}

/// Shared body of the two no-confirmation responder entry points. CONSUMES +
/// FREES the responder handle on every path (`Box::from_raw` + a `Fresh`-variant
/// match — the `_finish` precedent, NOT the confirmed-flow take-and-replace that
/// keeps the handle alive), runs the core respond-without-confirmation, and
/// STAGES the outputs (writes nothing until the core call returns `Ok`).
fn kx_respond_unconfirmed<R: rand_core::TryCryptoRng>(
    responder: *mut gmcrypto_sm2_kx_responder_t,
    r_a: *const u8,
    out_r_b: *mut u8,
    key_out: *mut u8,
    rng: &mut R,
) -> c_int {
    if responder.is_null() {
        return GMCRYPTO_ERR;
    }
    // SAFETY: from Box::into_raw; owns + frees on every path.
    let boxed = unsafe { Box::from_raw(responder) };
    let gmcrypto_sm2_kx_responder_t { state, klen } = *boxed;
    let InnerKxResponderState::Fresh(inner) = state else {
        // A Waiting/Spent (or already-used confirmed) handle — single ERR,
        // freed.
        return GMCRYPTO_ERR;
    };
    let ra = match unsafe { try_slice(r_a, GMCRYPTO_SM2_SEC1_UNCOMPRESSED_SIZE) } {
        Some(s) => s,
        None => return GMCRYPTO_ERR,
    };
    if out_r_b.is_null() || key_out.is_null() {
        return GMCRYPTO_ERR;
    }
    let ra_point = Sm2KxEphemeralPoint::from_bytes(&kx_to_array(ra));
    match (*inner).respond_without_key_confirmation(&ra_point, rng) {
        Ok((r_b, key)) => {
            if key.as_bytes().len() != klen {
                return GMCRYPTO_ERR;
            }
            let rb_bytes = r_b.to_bytes();
            // SAFETY: `out_r_b` and `key_out` verified non-null and valid for
            // 65 / `klen` writes; `rb_bytes` and `key` are disjoint Rust storage.
            if unsafe { write_exact(&rb_bytes, out_r_b) } != GMCRYPTO_OK {
                return GMCRYPTO_ERR;
            }
            unsafe { write_exact(key.as_bytes(), key_out) }
        }
        Err(_) => GMCRYPTO_ERR,
    }
}

/// Complete the SM2 key exchange on the RESPONDER side WITHOUT key confirmation
/// (single call — no S_A to verify). CONSUMES + FREES the handle; takes the
/// initiator's `R_A` (65 bytes), writes `R_B` (65 bytes) to `out_r_b` and the
/// agreed key (`klen` bytes) to `key_out`. Ephemeral randomness comes from the
/// OS. **The caller owns wiping `key_out`.** Do NOT `_free` afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_kx_responder_respond_unconfirmed(
    responder: *mut gmcrypto_sm2_kx_responder_t,
    r_a: *const u8,
    out_r_b: *mut u8,
    key_out: *mut u8,
) -> c_int {
    ffi_guard(|| kx_respond_unconfirmed(responder, r_a, out_r_b, key_out, &mut getrandom::SysRng))
}

/// `_with_rng` variant of [`gmcrypto_sm2_kx_responder_respond_unconfirmed`]:
/// the ephemeral randomness comes from `rng_callback` rather than the OS. A
/// NULL callback returns [`GMCRYPTO_ERR`] WITHOUT consuming the handle (free it
/// yourself), matching the confirmed `_with_rng` flow.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_sm2_kx_responder_respond_unconfirmed_with_rng(
    responder: *mut gmcrypto_sm2_kx_responder_t,
    r_a: *const u8,
    rng_callback: gmcrypto_rng_callback,
    rng_context: *mut c_void,
    out_r_b: *mut u8,
    key_out: *mut u8,
) -> c_int {
    ffi_guard(|| {
        let callback = match rng_callback {
            Some(cb) => cb,
            None => return GMCRYPTO_ERR,
        };
        let mut rng = CallbackRng {
            callback,
            context: rng_context,
        };
        kx_respond_unconfirmed(responder, r_a, out_r_b, key_out, &mut rng)
    })
}

// ----- record protection (GB/T 38636 §6.3) -----

/// Opaque per-direction SM4-CBC record key carrier (`ZeroizeOnDrop`). Build with
/// [`gmcrypto_tlcp_record_keys_cbc_new`]; free + wipe with
/// [`gmcrypto_tlcp_record_keys_cbc_free`]. Immutable — protect/deprotect borrow
/// it.
pub struct gmcrypto_tlcp_record_keys_cbc_t {
    inner: RecordKeysCbc,
}

/// Opaque per-direction SM4-GCM record key carrier (`ZeroizeOnDrop`).
pub struct gmcrypto_tlcp_record_keys_gcm_t {
    inner: RecordKeysGcm,
}

/// Carve the SM4-CBC record keys for `role` (`0` = Client, `1` = Server) from a
/// 128-byte (`GMCRYPTO_TLCP_CBC_KEY_BLOCK_LEN`) key block. Returns NULL on a bad
/// role / NULL block. Free with [`gmcrypto_tlcp_record_keys_cbc_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_tlcp_record_keys_cbc_new(
    role: c_int,
    key_block: *const u8,
) -> *mut gmcrypto_tlcp_record_keys_cbc_t {
    let result = std::panic::catch_unwind(|| {
        let role = tlcp_role(role)?;
        // SAFETY: forwarded caller contract — `key_block` valid for 128 reads.
        let block = unsafe { try_slice(key_block, GMCRYPTO_TLCP_CBC_KEY_BLOCK_LEN) }?;
        let mut kb = kx_to_array::<128>(block);
        let inner = RecordKeysCbc::from_key_block(role, &kb);
        kb.zeroize();
        Some(Box::into_raw(Box::new(gmcrypto_tlcp_record_keys_cbc_t {
            inner,
        })))
    });
    match result {
        Ok(Some(p)) => p,
        _ => ptr::null_mut(),
    }
}

/// Free (and wipe) an SM4-CBC record key carrier. Safe on NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_tlcp_record_keys_cbc_free(
    keys: *mut gmcrypto_tlcp_record_keys_cbc_t,
) {
    let _ = std::panic::catch_unwind(|| {
        if !keys.is_null() {
            // SAFETY: from Box::into_raw; reclaim + drop (ZeroizeOnDrop wipes).
            drop(unsafe { Box::from_raw(keys) });
        }
    });
}

/// Carve the SM4-GCM record keys for `role` from a 40-byte
/// (`GMCRYPTO_TLCP_GCM_KEY_BLOCK_LEN`) key block. Returns NULL on a bad role /
/// NULL block. Free with [`gmcrypto_tlcp_record_keys_gcm_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_tlcp_record_keys_gcm_new(
    role: c_int,
    key_block: *const u8,
) -> *mut gmcrypto_tlcp_record_keys_gcm_t {
    let result = std::panic::catch_unwind(|| {
        let role = tlcp_role(role)?;
        // SAFETY: forwarded caller contract — `key_block` valid for 40 reads.
        let block = unsafe { try_slice(key_block, GMCRYPTO_TLCP_GCM_KEY_BLOCK_LEN) }?;
        let mut kb = kx_to_array::<40>(block);
        let inner = RecordKeysGcm::from_key_block(role, &kb);
        kb.zeroize();
        Some(Box::into_raw(Box::new(gmcrypto_tlcp_record_keys_gcm_t {
            inner,
        })))
    });
    match result {
        Ok(Some(p)) => p,
        _ => ptr::null_mut(),
    }
}

/// Free (and wipe) an SM4-GCM record key carrier. Safe on NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_tlcp_record_keys_gcm_free(
    keys: *mut gmcrypto_tlcp_record_keys_gcm_t,
) {
    let _ = std::panic::catch_unwind(|| {
        if !keys.is_null() {
            // SAFETY: from Box::into_raw; reclaim + drop (ZeroizeOnDrop wipes).
            drop(unsafe { Box::from_raw(keys) });
        }
    });
}

/// Shared body of the two SM4-CBC protect entry points (copy-out via
/// `write_output`; the IV comes from `rng`).
#[allow(clippy::too_many_arguments)]
fn tlcp_protect_cbc_impl<R: rand_core::TryCryptoRng>(
    keys: *const gmcrypto_tlcp_record_keys_cbc_t,
    seq: u64,
    content_type: u8,
    version: *const u8,
    plaintext: *const u8,
    pt_len: usize,
    out: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
    rng: &mut R,
) -> c_int {
    if keys.is_null() {
        return GMCRYPTO_ERR;
    }
    let ver = match unsafe { try_slice(version, 2) } {
        Some(s) => s,
        None => return GMCRYPTO_ERR,
    };
    let pt = match unsafe { try_slice(plaintext, pt_len) } {
        Some(s) => s,
        None => return GMCRYPTO_ERR,
    };
    // SAFETY: non-null per the check; valid handle per contract.
    let k = unsafe { &(*keys).inner };
    match protect_cbc(k, seq, content_type, [ver[0], ver[1]], pt, rng) {
        // SAFETY: write_output validates the caller buffer.
        Some(rec) => unsafe { write_output(&rec, out, out_capacity, out_actual_len) },
        None => GMCRYPTO_ERR,
    }
}

/// Protect (MAC-then-encrypt) a plaintext record under SM4-CBC with HMAC-SM3,
/// a fresh OS-sampled explicit IV. `version` is 2 bytes; output to the
/// `(out, out_capacity, out_actual_len)` copy-out buffer. Single
/// [`GMCRYPTO_ERR`]. **`(key, seq)` uniqueness is the caller's contract.**
#[allow(clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_tlcp_protect_cbc(
    keys: *const gmcrypto_tlcp_record_keys_cbc_t,
    seq: u64,
    content_type: u8,
    version: *const u8,
    plaintext: *const u8,
    pt_len: usize,
    out: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    ffi_guard(|| {
        tlcp_protect_cbc_impl(
            keys,
            seq,
            content_type,
            version,
            plaintext,
            pt_len,
            out,
            out_capacity,
            out_actual_len,
            &mut getrandom::SysRng,
        )
    })
}

/// `_with_rng` variant of [`gmcrypto_tlcp_protect_cbc`]: the explicit IV comes
/// from `rng_callback` (REQUIRED for record-KAT reproduction) rather than the
/// OS. A NULL callback returns [`GMCRYPTO_ERR`].
#[allow(clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_tlcp_protect_cbc_with_rng(
    keys: *const gmcrypto_tlcp_record_keys_cbc_t,
    seq: u64,
    content_type: u8,
    version: *const u8,
    plaintext: *const u8,
    pt_len: usize,
    rng_callback: gmcrypto_rng_callback,
    rng_context: *mut c_void,
    out: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    ffi_guard(|| {
        let callback = match rng_callback {
            Some(cb) => cb,
            None => return GMCRYPTO_ERR,
        };
        let mut rng = CallbackRng {
            callback,
            context: rng_context,
        };
        tlcp_protect_cbc_impl(
            keys,
            seq,
            content_type,
            version,
            plaintext,
            pt_len,
            out,
            out_capacity,
            out_actual_len,
            &mut rng,
        )
    })
}

/// Deprotect an SM4-CBC record (`explicit_IV(16) ‖ CBC_ct`) — the Lucky13
/// constant-time operation lives in core; this shim adds NO logic. The
/// recovered plaintext goes to the copy-out buffer ONLY on success; on ANY
/// failure (bad pad, bad MAC, bad length — indistinguishable) it returns a
/// single [`GMCRYPTO_ERR`] and touches NO output pointer. There is deliberately
/// **no** length-in parameter (the post-strip length is secret).
#[allow(clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_tlcp_deprotect_cbc(
    keys: *const gmcrypto_tlcp_record_keys_cbc_t,
    seq: u64,
    content_type: u8,
    version: *const u8,
    record: *const u8,
    record_len: usize,
    out: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    ffi_guard(|| {
        if keys.is_null() {
            return GMCRYPTO_ERR;
        }
        let ver = match unsafe { try_slice(version, 2) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let rec = match unsafe { try_slice(record, record_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        // SAFETY: non-null per the check; valid handle per contract.
        let k = unsafe { &(*keys).inner };
        match deprotect_cbc(k, seq, content_type, [ver[0], ver[1]], rec) {
            // SAFETY: write_output validates the caller buffer.
            Some(mut pt) => {
                let rc = unsafe { write_output(&pt, out, out_capacity, out_actual_len) };
                pt.zeroize();
                rc
            }
            // Failure path: NO output touched (write_output is Some-only).
            None => GMCRYPTO_ERR,
        }
    })
}

/// Protect a plaintext record under SM4-GCM (RFC 5288: seq-derived nonce, TLS
/// AAD). Output to the copy-out buffer; single [`GMCRYPTO_ERR`].
/// **`(key, seq)` uniqueness is the caller's contract.**
#[allow(clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_tlcp_protect_gcm(
    keys: *const gmcrypto_tlcp_record_keys_gcm_t,
    seq: u64,
    content_type: u8,
    version: *const u8,
    plaintext: *const u8,
    pt_len: usize,
    out: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    ffi_guard(|| {
        if keys.is_null() {
            return GMCRYPTO_ERR;
        }
        let ver = match unsafe { try_slice(version, 2) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let pt = match unsafe { try_slice(plaintext, pt_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        // SAFETY: non-null per the check; valid handle per contract.
        let k = unsafe { &(*keys).inner };
        match protect_gcm(k, seq, content_type, [ver[0], ver[1]], pt) {
            // SAFETY: write_output validates the caller buffer.
            Some(rec) => unsafe { write_output(&rec, out, out_capacity, out_actual_len) },
            None => GMCRYPTO_ERR,
        }
    })
}

/// Deprotect an SM4-GCM record (`explicit_nonce(8) ‖ ct ‖ tag(16)`,
/// commit-on-verify). Plaintext to the copy-out buffer ONLY if the tag
/// verifies; otherwise a single [`GMCRYPTO_ERR`] (short record / over-ceiling /
/// bad tag are indistinguishable). No length-in parameter.
#[allow(clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_tlcp_deprotect_gcm(
    keys: *const gmcrypto_tlcp_record_keys_gcm_t,
    seq: u64,
    content_type: u8,
    version: *const u8,
    record: *const u8,
    record_len: usize,
    out: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    ffi_guard(|| {
        if keys.is_null() {
            return GMCRYPTO_ERR;
        }
        let ver = match unsafe { try_slice(version, 2) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        let rec = match unsafe { try_slice(record, record_len) } {
            Some(s) => s,
            None => return GMCRYPTO_ERR,
        };
        // SAFETY: non-null per the check; valid handle per contract.
        let k = unsafe { &(*keys).inner };
        match deprotect_gcm(k, seq, content_type, [ver[0], ver[1]], rec) {
            // SAFETY: write_output validates the caller buffer.
            Some(mut pt) => {
                let rc = unsafe { write_output(&pt, out, out_capacity, out_actual_len) };
                pt.zeroize();
                rc
            }
            None => GMCRYPTO_ERR,
        }
    })
}

// ----- certificate chain / pair verification (GB/T 38636 §4) -----

/// Build a `Vec<&Certificate>` from a C array of cert-handle pointers.
/// `(NULL, 0)` → an empty slice; `(NULL, n>0)` or any NULL element → `None`
/// (ABI misuse).
///
/// # Safety
/// `arr` must be NULL or valid for `n` pointer reads; each non-NULL element
/// must be a live `gmcrypto_x509_certificate_t` handle from this library.
unsafe fn collect_cert_refs<'a>(
    arr: *const *const gmcrypto_x509_certificate_t,
    n: usize,
) -> Option<Vec<&'a Certificate>> {
    if n == 0 {
        return Some(Vec::new());
    }
    if arr.is_null() {
        return None;
    }
    // SAFETY: caller guarantees `arr` valid for `n` pointer reads.
    let ptrs = unsafe { slice::from_raw_parts(arr, n) };
    let mut v = Vec::with_capacity(n);
    for &p in ptrs {
        if p.is_null() {
            return None;
        }
        // SAFETY: caller guarantees each non-NULL element is a live handle.
        v.push(&unsafe { &*p }.inner);
    }
    Some(v)
}

/// Map the C time struct to the core `X509Time` (field copy; there is no
/// `From<&gmcrypto_x509_time_t>` — only the reverse, used by the v1.4
/// accessors).
fn x509_time_from_c(t: &gmcrypto_x509_time_t) -> X509Time {
    X509Time {
        year: t.year,
        month: t.month,
        day: t.day,
        hour: t.hour,
        minute: t.minute,
        second: t.second,
    }
}

/// Verify a single linear, leaf-first certificate chain links to a
/// caller-trusted anchor. `chain` / `anchors` are arrays of cert handles;
/// `at_time` (NULL = skip the validity window) is the comparison time; the
/// `bool` verdict is written to `*out_verified` (1 = verifies, 0 = does not,
/// e.g. over-depth). Returns [`GMCRYPTO_OK`] for a successful evaluation,
/// [`GMCRYPTO_ERR`] only on NULL `out_verified` or a malformed handle array.
///
/// **⚠ This is structural-trust verification, NOT endpoint authentication.** A
/// `1` means the chain links to a trusted CA — never "this is the peer I
/// dialed" (identity binding is the caller's, permanently).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_verify_chain(
    chain: *const *const gmcrypto_x509_certificate_t,
    chain_len: usize,
    anchors: *const *const gmcrypto_x509_certificate_t,
    anchors_len: usize,
    at_time: *const gmcrypto_x509_time_t,
    out_verified: *mut c_int,
) -> c_int {
    ffi_guard(|| {
        if out_verified.is_null() {
            return GMCRYPTO_ERR;
        }
        let chain = match unsafe { collect_cert_refs(chain, chain_len) } {
            Some(v) => v,
            None => return GMCRYPTO_ERR,
        };
        let anchors = match unsafe { collect_cert_refs(anchors, anchors_len) } {
            Some(v) => v,
            None => return GMCRYPTO_ERR,
        };
        // SAFETY: NULL → None; otherwise a valid struct per contract.
        let t = unsafe { at_time.as_ref() }.map(x509_time_from_c);
        let verified = verify_chain_refs(&chain, &anchors, t);
        // SAFETY: out_verified checked non-null.
        unsafe { out_verified.write(c_int::from(verified)) };
        GMCRYPTO_OK
    })
}

/// Verify a TLCP [signature, encryption] certificate pair (each a leaf-first
/// chain) against the caller's `anchors`. Verdict to `*out_verified`. Returns
/// [`GMCRYPTO_ERR`] only on NULL `out_verified` or a malformed handle array.
///
/// **⚠ NOT endpoint authentication.** A `1` means each chain links to a trusted
/// anchor, each leaf is usable for its TLCP role, neither leaf is a CA, and the
/// two leaves share one identity (subject + the same issuing chain). It does
/// **NOT** mean "this is the server I dialed" — *whose* identity the pair
/// carries is the caller's decision, permanently.
#[allow(clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_tlcp_verify_pair(
    sign_chain: *const *const gmcrypto_x509_certificate_t,
    sign_chain_len: usize,
    enc_chain: *const *const gmcrypto_x509_certificate_t,
    enc_chain_len: usize,
    anchors: *const *const gmcrypto_x509_certificate_t,
    anchors_len: usize,
    at_time: *const gmcrypto_x509_time_t,
    out_verified: *mut c_int,
) -> c_int {
    ffi_guard(|| {
        if out_verified.is_null() {
            return GMCRYPTO_ERR;
        }
        let sign = match unsafe { collect_cert_refs(sign_chain, sign_chain_len) } {
            Some(v) => v,
            None => return GMCRYPTO_ERR,
        };
        let enc = match unsafe { collect_cert_refs(enc_chain, enc_chain_len) } {
            Some(v) => v,
            None => return GMCRYPTO_ERR,
        };
        let anchors = match unsafe { collect_cert_refs(anchors, anchors_len) } {
            Some(v) => v,
            None => return GMCRYPTO_ERR,
        };
        // SAFETY: NULL → None; otherwise a valid struct per contract.
        let t = unsafe { at_time.as_ref() }.map(x509_time_from_c);
        let verified = verify_pair_refs(&sign, &enc, &anchors, t);
        // SAFETY: out_verified checked non-null.
        unsafe { out_verified.write(c_int::from(verified)) };
        GMCRYPTO_OK
    })
}

/// Read the `keyUsage` extension. Writes `1`/`0` to `*out_present` (absent OR
/// malformed → `0`) and the raw bitmask to `*out_bits` (bit 0 =
/// `digitalSignature`). Returns [`GMCRYPTO_ERR`] only on NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_certificate_key_usage(
    cert: *const gmcrypto_x509_certificate_t,
    out_present: *mut c_int,
    out_bits: *mut u16,
) -> c_int {
    ffi_guard(|| {
        let (Some(cert), false, false) = (
            // SAFETY: `cert` is a valid handle or NULL per the caller contract.
            unsafe { cert.as_ref() },
            out_present.is_null(),
            out_bits.is_null(),
        ) else {
            return GMCRYPTO_ERR;
        };
        let (present, bits) = match cert.inner.key_usage() {
            Some(ku) => (1, ku.bits()),
            None => (0, 0),
        };
        // SAFETY: both out pointers checked non-null.
        unsafe {
            out_present.write(present);
            out_bits.write(bits);
        }
        GMCRYPTO_OK
    })
}

/// Read the `basicConstraints` extension. Writes `1`/`0` to `*out_present`
/// (absent/malformed → `0`), the `cA` flag to `*out_is_ca`, and the
/// `pathLenConstraint` to `*out_path_len` guarded by `*out_has_path_len`
/// (parsed, **not** enforced — informational). Returns [`GMCRYPTO_ERR`] only on
/// NULL.
#[allow(clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_certificate_basic_constraints(
    cert: *const gmcrypto_x509_certificate_t,
    out_present: *mut c_int,
    out_is_ca: *mut c_int,
    out_has_path_len: *mut c_int,
    out_path_len: *mut u32,
) -> c_int {
    ffi_guard(|| {
        let (Some(cert), false, false, false, false) = (
            // SAFETY: `cert` is a valid handle or NULL per the caller contract.
            unsafe { cert.as_ref() },
            out_present.is_null(),
            out_is_ca.is_null(),
            out_has_path_len.is_null(),
            out_path_len.is_null(),
        ) else {
            return GMCRYPTO_ERR;
        };
        let (present, is_ca, has_pl, pl) = match cert.inner.basic_constraints() {
            Some(bc) => match bc.path_len {
                Some(pl) => (1, c_int::from(bc.is_ca), 1, pl),
                None => (1, c_int::from(bc.is_ca), 0, 0),
            },
            None => (0, 0, 0, 0),
        };
        // SAFETY: all four out pointers checked non-null.
        unsafe {
            out_present.write(present);
            out_is_ca.write(is_ca);
            out_has_path_len.write(has_pl);
            out_path_len.write(pl);
        }
        GMCRYPTO_OK
    })
}

// ============================================================
// PKCS#10 SM2 Certificate Signing Requests (v1.21)
// ============================================================

/// X.509 `keyUsage` bit 0: `digitalSignature` (`0x0001`; v1.21).
///
/// Matches bit layout of [`gmcrypto_x509_certificate_key_usage`] and
/// [`gmcrypto_x509_csr_key_usage`].
pub const GMCRYPTO_X509_KEY_USAGE_DIGITAL_SIGNATURE: u16 = 0x0001;
/// X.509 `keyUsage` bit 1: `nonRepudiation` / `contentCommitment` (`0x0002`; v1.21).
pub const GMCRYPTO_X509_KEY_USAGE_CONTENT_COMMITMENT: u16 = 0x0002;
/// X.509 `keyUsage` bit 2: `keyEncipherment` (`0x0004`; v1.21).
pub const GMCRYPTO_X509_KEY_USAGE_KEY_ENCIPHERMENT: u16 = 0x0004;
/// X.509 `keyUsage` bit 3: `dataEncipherment` (`0x0008`; v1.21).
pub const GMCRYPTO_X509_KEY_USAGE_DATA_ENCIPHERMENT: u16 = 0x0008;
/// X.509 `keyUsage` bit 4: `keyAgreement` (`0x0010`; v1.21).
pub const GMCRYPTO_X509_KEY_USAGE_KEY_AGREEMENT: u16 = 0x0010;
/// X.509 `keyUsage` bit 5: `keyCertSign` (`0x0020`; v1.21).
pub const GMCRYPTO_X509_KEY_USAGE_KEY_CERT_SIGN: u16 = 0x0020;
/// X.509 `keyUsage` bit 6: `cRLSign` (`0x0040`; v1.21).
pub const GMCRYPTO_X509_KEY_USAGE_CRL_SIGN: u16 = 0x0040;
/// X.509 `keyUsage` bit 7: `encipherOnly` (`0x0080`; v1.21).
pub const GMCRYPTO_X509_KEY_USAGE_ENCIPHER_ONLY: u16 = 0x0080;
/// X.509 `keyUsage` bit 8: `decipherOnly` (`0x0100`; v1.21).
pub const GMCRYPTO_X509_KEY_USAGE_DECIPHER_ONLY: u16 = 0x0100;

// Drift guards: C KeyUsage bitmask constants must match gmcrypto-core exactly.
const _: () =
    assert!(GMCRYPTO_X509_KEY_USAGE_DIGITAL_SIGNATURE == KeyUsage::DIGITAL_SIGNATURE.bits());
const _: () =
    assert!(GMCRYPTO_X509_KEY_USAGE_CONTENT_COMMITMENT == KeyUsage::CONTENT_COMMITMENT.bits());
const _: () =
    assert!(GMCRYPTO_X509_KEY_USAGE_KEY_ENCIPHERMENT == KeyUsage::KEY_ENCIPHERMENT.bits());
const _: () =
    assert!(GMCRYPTO_X509_KEY_USAGE_DATA_ENCIPHERMENT == KeyUsage::DATA_ENCIPHERMENT.bits());
const _: () = assert!(GMCRYPTO_X509_KEY_USAGE_KEY_AGREEMENT == KeyUsage::KEY_AGREEMENT.bits());
const _: () = assert!(GMCRYPTO_X509_KEY_USAGE_KEY_CERT_SIGN == KeyUsage::KEY_CERT_SIGN.bits());
const _: () = assert!(GMCRYPTO_X509_KEY_USAGE_CRL_SIGN == KeyUsage::CRL_SIGN.bits());
const _: () = assert!(GMCRYPTO_X509_KEY_USAGE_ENCIPHER_ONLY == KeyUsage::ENCIPHER_ONLY.bits());
const _: () = assert!(GMCRYPTO_X509_KEY_USAGE_DECIPHER_ONLY == KeyUsage::DECIPHER_ONLY.bits());

/// Opaque handle for a parsed or freshly signed PKCS#10 SM2 Certificate
/// Signing Request (RFC 2986 / GM/T 0015; v1.21).
///
/// Construct via [`gmcrypto_x509_csr_from_der`] or
/// [`gmcrypto_x509_csr_from_pem`] (which validate outer DER framing and the
/// embedded SM2 SPKI only — they do not parse interior `subject` RDNs, decode
/// inner `SEQUENCE { r, s }` signature bytes, or verify the self-signature).
/// Verify signature encoding and proof of possession with
/// [`gmcrypto_x509_csr_verify_signature`] or
/// [`gmcrypto_x509_csr_verify_signature_with_id`], and release via
/// [`gmcrypto_x509_csr_free`].
pub struct gmcrypto_x509_csr_t {
    inner: CertificationRequest,
}

/// Strict-DER parse of an RFC 2986 SM2 PKCS#10 CSR (v1.21).
///
/// **Validation boundary:** validates the outer `CertificationRequest`
/// `SEQUENCE` (no trailing bytes), `certificationRequestInfo` `SEQUENCE` (no
/// trailing fields), `version == 0` (`v1`), `subject` outer `SEQUENCE` TLV
/// framing (without parsing or validating interior RDNs/AVAs), SM2
/// `SubjectPublicKeyInfo` (`id-ecPublicKey` + `sm2p256v1` + 65-byte
/// uncompressed on-curve non-identity point), `[0] IMPLICIT Attributes` TLV
/// framing (plus single-`extensionRequest` `Extensions` framing, keeping
/// attribute values and `extnValue` payloads uninterpreted),
/// `signatureAlgorithm` (`sm2-sign-with-sm3`, parameters absent or `NULL`),
/// and outer `signature` `BIT STRING` framing (`unused_bits == 0`, non-empty
/// payload, no trailing bytes).
///
/// Does **not** decode the inner `SEQUENCE { r, s }` signature DER or verify
/// the self-signature; call [`gmcrypto_x509_csr_verify_signature`] or
/// [`gmcrypto_x509_csr_verify_signature_with_id`] afterwards. Returns `NULL`
/// on NULL/invalid arguments or inputs failing the structural/SPKI checks
/// above. Caller MUST free via [`gmcrypto_x509_csr_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_csr_from_der(
    der: *const u8,
    der_len: usize,
) -> *mut gmcrypto_x509_csr_t {
    let result = std::panic::catch_unwind(|| {
        // SAFETY: caller guarantees `der` is valid for `der_len` reads (or len == 0).
        let bytes = unsafe { try_slice(der, der_len) }?;
        let inner = CertificationRequest::from_der(bytes)?;
        Some(Box::into_raw(Box::new(gmcrypto_x509_csr_t { inner })))
    });
    match result {
        Ok(Some(p)) => p,
        _ => ptr::null_mut(),
    }
}

/// Parse a PEM-armored PKCS#10 SM2 CSR (`-----BEGIN CERTIFICATE REQUEST-----`;
/// v1.21).
///
/// `pem` is a UTF-8 byte slice of length `pem_len` (need not be
/// NUL-terminated). Rejects invalid UTF-8, wrong PEM labels (including legacy
/// `"NEW CERTIFICATE REQUEST"`), and DER failing
/// [`gmcrypto_x509_csr_from_der`]'s structural/SPKI validation boundary with
/// `NULL`. Does **not** parse interior `subject` RDNs, decode inner
/// `SEQUENCE { r, s }` signature bytes, or verify the self-signature; call
/// [`gmcrypto_x509_csr_verify_signature`] or
/// [`gmcrypto_x509_csr_verify_signature_with_id`] afterwards. Caller MUST free
/// via [`gmcrypto_x509_csr_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_csr_from_pem(
    pem: *const u8,
    pem_len: usize,
) -> *mut gmcrypto_x509_csr_t {
    let result = std::panic::catch_unwind(|| {
        // SAFETY: caller guarantees `pem` is valid for `pem_len` reads (or len == 0).
        let bytes = unsafe { try_slice(pem, pem_len) }?;
        let pem_str = core::str::from_utf8(bytes).ok()?;
        let inner = CertificationRequest::from_pem(pem_str)?;
        Some(Box::into_raw(Box::new(gmcrypto_x509_csr_t { inner })))
    });
    match result {
        Ok(Some(p)) => p,
        _ => ptr::null_mut(),
    }
}

/// Free a CSR handle. `NULL` is a no-op (v1.21).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_csr_free(csr: *mut gmcrypto_x509_csr_t) {
    let _ = std::panic::catch_unwind(|| {
        if csr.is_null() {
            return;
        }
        // SAFETY: `csr` came from `Box::into_raw` and has not been freed.
        drop(unsafe { Box::from_raw(csr) });
    });
}

/// Shared copy-out body for borrowed-slice CSR accessors (mirrors `x509_copy_out`).
///
/// # Safety
///
/// Forwarded caller contract — `csr` is a valid handle or NULL; `out` is valid
/// for `out_capacity` writes; `out_actual_len` is valid for one write. As in
/// `x509_copy_out`, the source slice borrows a private `Vec<u8>` owned inside
/// the opaque `csr` handle whose interior address is never exposed across FFI,
/// so a valid caller buffer `out` cannot overlap it.
unsafe fn csr_copy_out(
    csr: *const gmcrypto_x509_csr_t,
    get: impl Fn(&CertificationRequest) -> &[u8] + std::panic::UnwindSafe,
    out: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    ffi_guard(move || {
        // SAFETY: `csr` is a valid handle or NULL per the caller contract.
        let Some(csr) = (unsafe { csr.as_ref() }) else {
            return GMCRYPTO_ERR;
        };
        // SAFETY: forwarded caller contract.
        unsafe { write_output(get(&csr.inner), out, out_capacity, out_actual_len) }
    })
}

/// Export the exact DER bytes of the CSR (v1.21).
///
/// Copy-out convention: too-small buffer returns [`GMCRYPTO_ERR`] and writes
/// the required byte length to `*out_actual_len` without modifying `out`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_csr_to_der(
    csr: *const gmcrypto_x509_csr_t,
    out: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    // SAFETY: forwarded caller contract.
    unsafe {
        csr_copy_out(
            csr,
            CertificationRequest::to_der,
            out,
            out_capacity,
            out_actual_len,
        )
    }
}

/// Export the CSR as UTF-8 PEM bytes with the RFC 7468 `"CERTIFICATE REQUEST"`
/// label (v1.21).
///
/// Output is **not** NUL-terminated (matching [`gmcrypto_sm2_privkey_to_pkcs8`]).
/// Copy-out convention as [`gmcrypto_x509_csr_to_der`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_csr_to_pem(
    csr: *const gmcrypto_x509_csr_t,
    out_pem: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    ffi_guard(|| {
        // SAFETY: `csr` is a valid handle or NULL per the caller contract.
        let Some(csr) = (unsafe { csr.as_ref() }) else {
            return GMCRYPTO_ERR;
        };
        let pem_str = csr.inner.to_pem();
        // SAFETY: forwarded caller contract.
        unsafe { write_output(pem_str.as_bytes(), out_pem, out_capacity, out_actual_len) }
    })
}

/// Verify the CSR's SM2-with-SM3 self-signature over `certificationRequestInfo`
/// against its embedded subject public key using the default SM2 signer ID
/// `"1234567812345678"` (v1.21).
///
/// Returns [`GMCRYPTO_OK`] only on a valid self-signature; [`GMCRYPTO_ERR`] on
/// mismatch or NULL handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_csr_verify_signature(
    csr: *const gmcrypto_x509_csr_t,
) -> c_int {
    ffi_guard(|| {
        // SAFETY: `csr` is a valid handle or NULL per the caller contract.
        let Some(csr) = (unsafe { csr.as_ref() }) else {
            return GMCRYPTO_ERR;
        };
        if csr.inner.verify_signature() {
            GMCRYPTO_OK
        } else {
            GMCRYPTO_ERR
        }
    })
}

/// Verify the CSR's SM2-with-SM3 self-signature using an explicit SM2 signer ID
/// (v1.21).
///
/// **Exact-ID semantics (v1.19/v1.21 convention):** passes `id[..id_len]`
/// verbatim. Both `(NULL, 0)` and `(non-null, 0)` verify against the literal
/// empty signer ID `""` — they do **not** select `"1234567812345678"` (use
/// [`gmcrypto_x509_csr_verify_signature`] for the default ID). Passing
/// `(NULL, nonzero)` returns [`GMCRYPTO_ERR`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_csr_verify_signature_with_id(
    csr: *const gmcrypto_x509_csr_t,
    id: *const u8,
    id_len: usize,
) -> c_int {
    ffi_guard(|| {
        // SAFETY: `csr` is a valid handle or NULL per the caller contract.
        let Some(csr) = (unsafe { csr.as_ref() }) else {
            return GMCRYPTO_ERR;
        };
        // SAFETY: caller guarantees `id` is valid for `id_len` reads (or len == 0).
        let Some(id_bytes) = (unsafe { try_slice(id, id_len) }) else {
            return GMCRYPTO_ERR;
        };
        if csr.inner.verify_signature_with_id(id_bytes) {
            GMCRYPTO_OK
        } else {
            GMCRYPTO_ERR
        }
    })
}

/// Extract the CSR's subject SM2 public key as a newly allocated handle
/// (v1.21).
///
/// The returned handle is independent of `csr` (remains usable after
/// [`gmcrypto_x509_csr_free`]); caller MUST free via
/// [`gmcrypto_sm2_pubkey_free`]. Returns `NULL` only on NULL `csr`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_csr_subject_public_key(
    csr: *const gmcrypto_x509_csr_t,
) -> *mut gmcrypto_sm2_pubkey_t {
    let result = std::panic::catch_unwind(|| {
        // SAFETY: caller guarantees `csr` is a valid handle or NULL.
        let csr = unsafe { csr.as_ref() }?;
        Some(Box::into_raw(Box::new(gmcrypto_sm2_pubkey_t {
            inner: csr.inner.subject_public_key(),
        })))
    });
    match result {
        Ok(Some(p)) => p,
        _ => ptr::null_mut(),
    }
}

/// Copy out the exact wire `CertificationRequestInfo` SEQUENCE TLV bytes (the
/// bytes covered by the self-signature; v1.21). Copy-out convention as
/// [`gmcrypto_x509_csr_to_der`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_csr_cri_raw(
    csr: *const gmcrypto_x509_csr_t,
    out: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    // SAFETY: forwarded caller contract.
    unsafe {
        csr_copy_out(
            csr,
            CertificationRequest::cri_raw,
            out,
            out_capacity,
            out_actual_len,
        )
    }
}

/// Copy out the subject `Name` as its full raw DER SEQUENCE TLV (matching
/// [`gmcrypto_x509_certificate_subject_raw`]; v1.21).
///
/// Parse validates only the outer `SEQUENCE` TLV framing; interior RDNs/AVAs
/// are uninterpreted and returned verbatim. Copy-out convention as
/// [`gmcrypto_x509_csr_to_der`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_csr_subject_raw(
    csr: *const gmcrypto_x509_csr_t,
    out: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    // SAFETY: forwarded caller contract.
    unsafe {
        csr_copy_out(
            csr,
            CertificationRequest::subject_raw,
            out,
            out_capacity,
            out_actual_len,
        )
    }
}

/// Copy out the raw content bytes inside `[0] IMPLICIT Attributes` (v1.21).
///
/// Parse validates `Attribute` (`OID` + `SET` of TLVs) framing and rejects
/// duplicate `extensionRequest` attributes, while individual attribute values
/// (other than `extensionRequest` outer/element framing) remain uninterpreted.
/// When the CSR has empty attributes (`A0 00`), writes `0` to `*out_actual_len`
/// and returns [`GMCRYPTO_OK`]. Copy-out convention otherwise as
/// [`gmcrypto_x509_csr_to_der`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_csr_attributes_raw(
    csr: *const gmcrypto_x509_csr_t,
    out: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    // SAFETY: forwarded caller contract.
    unsafe {
        csr_copy_out(
            csr,
            CertificationRequest::attributes_raw,
            out,
            out_capacity,
            out_actual_len,
        )
    }
}

/// Copy out the requested X.509 `Extensions` SEQUENCE TLV extracted from an
/// RFC 2985 `extensionRequest` attribute (`1.2.840.113549.1.9.14`; v1.21).
///
/// Parse validates `Extension` (`OID` + optional `BOOLEAN` + `OCTET STRING`)
/// framing one level deep; individual `extnValue` payloads are kept raw
/// (`keyUsage` is parsed on demand by [`gmcrypto_x509_csr_key_usage`]).
/// **`*out_actual_len == 0` with [`GMCRYPTO_OK`] means `extensionRequest` is
/// absent** (matching [`gmcrypto_x509_certificate_extensions_raw`]). Copy-out
/// convention otherwise as [`gmcrypto_x509_csr_to_der`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_csr_extension_request_raw(
    csr: *const gmcrypto_x509_csr_t,
    out: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    // SAFETY: forwarded caller contract.
    unsafe {
        csr_copy_out(
            csr,
            |c| c.extension_request_raw().unwrap_or(&[]),
            out,
            out_capacity,
            out_actual_len,
        )
    }
}

/// Copy out the raw payload bytes carried inside the outer `signature`
/// `BIT STRING` (`unused_bits == 0`, non-empty; v1.21).
///
/// Parse validates only the outer `BIT STRING` framing — these bytes are
/// **not** decoded as `SEQUENCE { r, s }` or cryptographically verified until
/// [`gmcrypto_x509_csr_verify_signature`] or
/// [`gmcrypto_x509_csr_verify_signature_with_id`] succeeds. Copy-out
/// convention as [`gmcrypto_x509_csr_to_der`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_csr_signature_raw(
    csr: *const gmcrypto_x509_csr_t,
    out: *mut u8,
    out_capacity: usize,
    out_actual_len: *mut usize,
) -> c_int {
    // SAFETY: forwarded caller contract.
    unsafe {
        csr_copy_out(
            csr,
            CertificationRequest::signature_raw,
            out,
            out_capacity,
            out_actual_len,
        )
    }
}

/// Read the requested `keyUsage` extension from `extensionRequest` (v1.21).
///
/// Mirrors [`gmcrypto_x509_certificate_key_usage`]: writes `1`/`0` to
/// `*out_present` (absent or malformed → `0`) and the raw bitmask to
/// `*out_bits` (see `GMCRYPTO_X509_KEY_USAGE_*`; `0` when absent). Returns
/// [`GMCRYPTO_ERR`] only on NULL pointer(s).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_csr_key_usage(
    csr: *const gmcrypto_x509_csr_t,
    out_present: *mut c_int,
    out_bits: *mut u16,
) -> c_int {
    ffi_guard(|| {
        let (Some(csr), false, false) = (
            // SAFETY: `csr` is a valid handle or NULL per the caller contract.
            unsafe { csr.as_ref() },
            out_present.is_null(),
            out_bits.is_null(),
        ) else {
            return GMCRYPTO_ERR;
        };
        let (present, bits) = match csr.inner.key_usage() {
            Some(ku) => (1, ku.bits()),
            None => (0, 0),
        };
        // SAFETY: both out pointers checked non-null.
        unsafe {
            out_present.write(present);
            out_bits.write(bits);
        }
        GMCRYPTO_OK
    })
}

// ============================================================
// PKCS#10 SM2 CSR Builder (v1.21)
// ============================================================

/// Subject attribute ID for `countryName` (`C`, OID `2.5.4.6`; 2 ASCII letters; v1.21).
pub const GMCRYPTO_X509_SUBJECT_COUNTRY: u32 = 1;
/// Subject attribute ID for `stateOrProvinceName` (`ST`, OID `2.5.4.8`; UTF-8; v1.21).
pub const GMCRYPTO_X509_SUBJECT_STATE: u32 = 2;
/// Subject attribute ID for `localityName` (`L`, OID `2.5.4.7`; UTF-8; v1.21).
pub const GMCRYPTO_X509_SUBJECT_LOCALITY: u32 = 3;
/// Subject attribute ID for `organizationName` (`O`, OID `2.5.4.10`; UTF-8; v1.21).
pub const GMCRYPTO_X509_SUBJECT_ORGANIZATION: u32 = 4;
/// Subject attribute ID for `organizationalUnitName` (`OU`, OID `2.5.4.11`; UTF-8; v1.21).
pub const GMCRYPTO_X509_SUBJECT_ORGANIZATIONAL_UNIT: u32 = 5;
/// Subject attribute ID for `commonName` (`CN`, OID `2.5.4.3`; UTF-8; v1.21).
pub const GMCRYPTO_X509_SUBJECT_COMMON_NAME: u32 = 6;

/// Maximum DNS SAN length enforced eagerly in [`gmcrypto_x509_csr_builder_add_san_dns`].
const MAX_CSR_SAN_DNS_LEN: usize = 65_535;

enum CsrBuilderSubject {
    Structured(SubjectName),
    RawDer(Vec<u8>),
}

/// Opaque handle for building and signing a PKCS#10 SM2 Certificate Signing
/// Request (RFC 2986 / GM/T 0015; v1.21).
///
/// Construct with [`gmcrypto_x509_csr_builder_new`] (empty structured
/// `SubjectName`) or [`gmcrypto_x509_csr_builder_new_from_subject_raw`]
/// (caller-encoded DER `Name` SEQUENCE TLV), configure subject/extensions via
/// setters, and sign with [`gmcrypto_x509_csr_builder_sign`] (or `_with_id` /
/// `_with_rng` / `_with_id_and_rng`). Signing borrows the builder without
/// consuming it; always release via [`gmcrypto_x509_csr_builder_free`].
pub struct gmcrypto_x509_csr_builder_t {
    subject: CsrBuilderSubject,
    key_usage: Option<(KeyUsage, bool)>,
    san_dns: Vec<String>,
    san_ips: Vec<IpAddr>,
}

impl gmcrypto_x509_csr_builder_t {
    fn to_core_builder(&self) -> CsrBuilder {
        let mut b = match &self.subject {
            CsrBuilderSubject::Structured(name) => CsrBuilder::new(name.clone()),
            CsrBuilderSubject::RawDer(raw) => CsrBuilder::from_subject_raw(raw),
        };
        if let Some((ku, critical)) = self.key_usage {
            b = b.key_usage(ku, critical);
        }
        for dns in &self.san_dns {
            b = b.san_dns(dns.as_str());
        }
        for &ip in &self.san_ips {
            b = b.san_ip(ip);
        }
        b
    }
}

fn key_usage_from_bits(bits: u16) -> Option<KeyUsage> {
    const ALL: [(u16, KeyUsage); 9] = [
        (
            GMCRYPTO_X509_KEY_USAGE_DIGITAL_SIGNATURE,
            KeyUsage::DIGITAL_SIGNATURE,
        ),
        (
            GMCRYPTO_X509_KEY_USAGE_CONTENT_COMMITMENT,
            KeyUsage::CONTENT_COMMITMENT,
        ),
        (
            GMCRYPTO_X509_KEY_USAGE_KEY_ENCIPHERMENT,
            KeyUsage::KEY_ENCIPHERMENT,
        ),
        (
            GMCRYPTO_X509_KEY_USAGE_DATA_ENCIPHERMENT,
            KeyUsage::DATA_ENCIPHERMENT,
        ),
        (
            GMCRYPTO_X509_KEY_USAGE_KEY_AGREEMENT,
            KeyUsage::KEY_AGREEMENT,
        ),
        (
            GMCRYPTO_X509_KEY_USAGE_KEY_CERT_SIGN,
            KeyUsage::KEY_CERT_SIGN,
        ),
        (GMCRYPTO_X509_KEY_USAGE_CRL_SIGN, KeyUsage::CRL_SIGN),
        (
            GMCRYPTO_X509_KEY_USAGE_ENCIPHER_ONLY,
            KeyUsage::ENCIPHER_ONLY,
        ),
        (
            GMCRYPTO_X509_KEY_USAGE_DECIPHER_ONLY,
            KeyUsage::DECIPHER_ONLY,
        ),
    ];
    if bits == 0 || (bits & !0x01FF) != 0 {
        return None;
    }
    let mut ku = KeyUsage::empty();
    for (mask, flag) in ALL {
        if bits & mask != 0 {
            ku = ku.union(flag);
        }
    }
    Some(ku)
}

/// Create a new PKCS#10 CSR builder with an empty structured `SubjectName`
/// (v1.21).
///
/// Leaving all subject attributes unset emits an empty `Name` (`30 00`), valid
/// under RFC 5280 when identity is carried in `subjectAltName`. Populate
/// attributes with [`gmcrypto_x509_csr_builder_set_subject_attr`]. Caller MUST
/// free via [`gmcrypto_x509_csr_builder_free`].
#[unsafe(no_mangle)]
pub extern "C" fn gmcrypto_x509_csr_builder_new() -> *mut gmcrypto_x509_csr_builder_t {
    let result = std::panic::catch_unwind(|| {
        Box::into_raw(Box::new(gmcrypto_x509_csr_builder_t {
            subject: CsrBuilderSubject::Structured(SubjectName::new()),
            key_usage: None,
            san_dns: Vec::new(),
            san_ips: Vec::new(),
        }))
    });
    result.unwrap_or(ptr::null_mut())
}

/// Create a new PKCS#10 CSR builder carrying a caller-encoded DER `Name`
/// `SEQUENCE` TLV (v1.21).
///
/// Returns `NULL` if `subject_der` is `NULL` or `subject_der_len == 0`. Full
/// DER structural validation (single `SEQUENCE` TLV, no trailing bytes, length
/// ceiling) runs at sign time. Calling
/// [`gmcrypto_x509_csr_builder_set_subject_attr`] on a raw-subject builder
/// returns [`GMCRYPTO_ERR`]. Caller MUST free via
/// [`gmcrypto_x509_csr_builder_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_csr_builder_new_from_subject_raw(
    subject_der: *const u8,
    subject_der_len: usize,
) -> *mut gmcrypto_x509_csr_builder_t {
    let result = std::panic::catch_unwind(|| {
        if subject_der_len == 0 {
            return None;
        }
        // SAFETY: caller guarantees `subject_der` is valid for `subject_der_len` reads.
        let bytes = unsafe { try_slice(subject_der, subject_der_len) }?;
        Some(Box::into_raw(Box::new(gmcrypto_x509_csr_builder_t {
            subject: CsrBuilderSubject::RawDer(bytes.to_vec()),
            key_usage: None,
            san_dns: Vec::new(),
            san_ips: Vec::new(),
        })))
    });
    match result {
        Ok(Some(p)) => p,
        _ => ptr::null_mut(),
    }
}

/// Free a CSR builder handle. `NULL` is a no-op (v1.21).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_csr_builder_free(builder: *mut gmcrypto_x509_csr_builder_t) {
    let _ = std::panic::catch_unwind(|| {
        if builder.is_null() {
            return;
        }
        // SAFETY: `builder` came from `Box::into_raw` and has not been freed.
        drop(unsafe { Box::from_raw(builder) });
    });
}

/// Set or replace one X.520 subject attribute on a structured-subject CSR
/// builder (v1.21).
///
/// `attr_id` must be one of `GMCRYPTO_X509_SUBJECT_{COUNTRY, STATE, LOCALITY,
/// ORGANIZATION, ORGANIZATIONAL_UNIT, COMMON_NAME}` (`1..=6`). `value` is a
/// non-empty UTF-8 byte slice of length `value_len` (need not be
/// NUL-terminated); for [`GMCRYPTO_X509_SUBJECT_COUNTRY`], `value` must be
/// exactly 2 ASCII letters.
///
/// Validates eagerly before mutating: on [`GMCRYPTO_ERR`] (NULL pointer,
/// raw-subject builder, unknown `attr_id`, empty value, invalid UTF-8, or
/// invalid country code), `builder` remains intact and usable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_csr_builder_set_subject_attr(
    builder: *mut gmcrypto_x509_csr_builder_t,
    attr_id: u32,
    value: *const u8,
    value_len: usize,
) -> c_int {
    ffi_guard(|| {
        // SAFETY: caller guarantees `builder` is a valid mutable handle or NULL.
        let Some(builder) = (unsafe { builder.as_mut() }) else {
            return GMCRYPTO_ERR;
        };
        if value_len == 0 {
            return GMCRYPTO_ERR;
        }
        // SAFETY: caller guarantees `value` is valid for `value_len` reads.
        let Some(bytes) = (unsafe { try_slice(value, value_len) }) else {
            return GMCRYPTO_ERR;
        };
        let Ok(s) = core::str::from_utf8(bytes) else {
            return GMCRYPTO_ERR;
        };
        if attr_id == GMCRYPTO_X509_SUBJECT_COUNTRY
            && (s.len() != 2 || !s.bytes().all(|b| b.is_ascii_alphabetic()))
        {
            return GMCRYPTO_ERR;
        }
        let CsrBuilderSubject::Structured(name) = &mut builder.subject else {
            return GMCRYPTO_ERR;
        };
        let updated = match attr_id {
            GMCRYPTO_X509_SUBJECT_COUNTRY => core::mem::take(name).country(s),
            GMCRYPTO_X509_SUBJECT_STATE => core::mem::take(name).state(s),
            GMCRYPTO_X509_SUBJECT_LOCALITY => core::mem::take(name).locality(s),
            GMCRYPTO_X509_SUBJECT_ORGANIZATION => core::mem::take(name).organization(s),
            GMCRYPTO_X509_SUBJECT_ORGANIZATIONAL_UNIT => {
                core::mem::take(name).organizational_unit(s)
            }
            GMCRYPTO_X509_SUBJECT_COMMON_NAME => core::mem::take(name).common_name(s),
            _ => return GMCRYPTO_ERR,
        };
        *name = updated;
        GMCRYPTO_OK
    })
}

/// Set or replace the requested X.509 `keyUsage` extension (`2.5.29.15`) on a
/// CSR builder (v1.21).
///
/// `bits` is a bitwise OR of `GMCRYPTO_X509_KEY_USAGE_*` flags (`0x0001`..
/// `0x0100`); `critical != 0` marks the extension critical. Rejects `NULL`
/// `builder`, `bits == 0` (RFC 5280 §4.2.1.3), or reserved bits above bit 8
/// (`bits & ~0x01FF != 0`) with [`GMCRYPTO_ERR`] without modifying `builder`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_csr_builder_set_key_usage(
    builder: *mut gmcrypto_x509_csr_builder_t,
    bits: u16,
    critical: c_int,
) -> c_int {
    ffi_guard(|| {
        // SAFETY: caller guarantees `builder` is a valid mutable handle or NULL.
        let Some(builder) = (unsafe { builder.as_mut() }) else {
            return GMCRYPTO_ERR;
        };
        let Some(ku) = key_usage_from_bits(bits) else {
            return GMCRYPTO_ERR;
        };
        builder.key_usage = Some((ku, critical != 0));
        GMCRYPTO_OK
    })
}

/// Append a DNS name (`dNSName`, `[2] IMPLICIT IA5String`) to the CSR
/// builder's requested `subjectAltName` extension (`2.5.29.17`; v1.21).
///
/// `dns_name` must be a non-empty printable ASCII slice (`0x20..=0x7E`, at
/// most 65,535 bytes; need not be NUL-terminated). Rejects invalid inputs with
/// [`GMCRYPTO_ERR`] without modifying `builder`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_csr_builder_add_san_dns(
    builder: *mut gmcrypto_x509_csr_builder_t,
    dns_name: *const u8,
    dns_name_len: usize,
) -> c_int {
    ffi_guard(|| {
        // SAFETY: caller guarantees `builder` is a valid mutable handle or NULL.
        let Some(builder) = (unsafe { builder.as_mut() }) else {
            return GMCRYPTO_ERR;
        };
        if dns_name_len == 0 || dns_name_len > MAX_CSR_SAN_DNS_LEN {
            return GMCRYPTO_ERR;
        }
        // SAFETY: caller guarantees `dns_name` is valid for `dns_name_len` reads.
        let Some(bytes) = (unsafe { try_slice(dns_name, dns_name_len) }) else {
            return GMCRYPTO_ERR;
        };
        if !bytes.iter().all(|&b| (0x20..=0x7E).contains(&b)) {
            return GMCRYPTO_ERR;
        }
        let Ok(s) = core::str::from_utf8(bytes) else {
            return GMCRYPTO_ERR;
        };
        builder.san_dns.push(s.to_owned());
        GMCRYPTO_OK
    })
}

/// Append an IPv4 or IPv6 address (`iPAddress`, `[7] IMPLICIT OCTET STRING`)
/// to the CSR builder's requested `subjectAltName` extension (`2.5.29.17`;
/// v1.21).
///
/// `ip_len` must be `4` (IPv4, big-endian / network byte order) or `16` (IPv6,
/// big-endian / network byte order). Rejects `NULL` pointers or any other
/// length with [`GMCRYPTO_ERR`] without modifying `builder`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_csr_builder_add_san_ip(
    builder: *mut gmcrypto_x509_csr_builder_t,
    ip_bytes: *const u8,
    ip_len: usize,
) -> c_int {
    ffi_guard(|| {
        // SAFETY: caller guarantees `builder` is a valid mutable handle or NULL.
        let Some(builder) = (unsafe { builder.as_mut() }) else {
            return GMCRYPTO_ERR;
        };
        let ip = match ip_len {
            4 => {
                // SAFETY: caller guarantees `ip_bytes` is valid for 4 reads.
                let Some(bytes) = (unsafe { try_slice(ip_bytes, 4) }) else {
                    return GMCRYPTO_ERR;
                };
                let Ok(arr) = <[u8; 4]>::try_from(bytes) else {
                    return GMCRYPTO_ERR;
                };
                IpAddr::V4(Ipv4Addr::from(arr))
            }
            16 => {
                // SAFETY: caller guarantees `ip_bytes` is valid for 16 reads.
                let Some(bytes) = (unsafe { try_slice(ip_bytes, 16) }) else {
                    return GMCRYPTO_ERR;
                };
                let Ok(arr) = <[u8; 16]>::try_from(bytes) else {
                    return GMCRYPTO_ERR;
                };
                IpAddr::V6(Ipv6Addr::from(arr))
            }
            _ => return GMCRYPTO_ERR,
        };
        builder.san_ips.push(ip);
        GMCRYPTO_OK
    })
}

fn sign_csr_with_rng_inner<R: rand_core::TryCryptoRng>(
    builder: &gmcrypto_x509_csr_builder_t,
    key: &gmcrypto_sm2_privkey_t,
    id: &[u8],
    rng: &mut R,
) -> Option<*mut gmcrypto_x509_csr_t> {
    let core_builder = builder.to_core_builder();
    let inner = core_builder.sign_with_id(&key.inner, id, rng).ok()?;
    Some(Box::into_raw(Box::new(gmcrypto_x509_csr_t { inner })))
}

/// Build and sign a PKCS#10 SM2 CSR using the default SM2 signer ID
/// `"1234567812345678"` and `getrandom::SysRng` (v1.21).
///
/// Borrows `builder` and `key` without consuming either; `builder` remains
/// valid and reusable, and the caller MUST free both `builder` and the
/// returned CSR handle. Returns `NULL` on NULL arguments, invalid raw subject
/// DER, RNG failure, or signing retry exhaustion.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_csr_builder_sign(
    builder: *const gmcrypto_x509_csr_builder_t,
    key: *const gmcrypto_sm2_privkey_t,
) -> *mut gmcrypto_x509_csr_t {
    let result = std::panic::catch_unwind(|| {
        // SAFETY: caller guarantees `builder` and `key` are valid handles or NULL.
        let (Some(builder), Some(key)) = (unsafe { builder.as_ref() }, unsafe { key.as_ref() })
        else {
            return None;
        };
        let mut rng = getrandom::SysRng;
        sign_csr_with_rng_inner(builder, key, DEFAULT_SIGNER_ID, &mut rng)
    });
    match result {
        Ok(Some(p)) => p,
        _ => ptr::null_mut(),
    }
}

/// Build and sign a PKCS#10 SM2 CSR using an explicit SM2 signer ID and
/// `getrandom::SysRng` (v1.21).
///
/// **Exact-ID semantics (v1.19/v1.21 convention):** passes `id[..id_len]`
/// verbatim. Both `(NULL, 0)` and `(non-null, 0)` sign with the literal empty
/// signer ID `""` — use [`gmcrypto_x509_csr_builder_sign`] for
/// `"1234567812345678"`. Passing `(NULL, nonzero)` or `id_len > 8191` returns
/// `NULL`. Borrows `builder` and `key` without consuming either.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_csr_builder_sign_with_id(
    builder: *const gmcrypto_x509_csr_builder_t,
    key: *const gmcrypto_sm2_privkey_t,
    id: *const u8,
    id_len: usize,
) -> *mut gmcrypto_x509_csr_t {
    let result = std::panic::catch_unwind(|| {
        // SAFETY: caller guarantees `builder` and `key` are valid handles or NULL.
        let (Some(builder), Some(key)) = (unsafe { builder.as_ref() }, unsafe { key.as_ref() })
        else {
            return None;
        };
        // SAFETY: caller guarantees `id` is valid for `id_len` reads (or len == 0).
        let id_bytes = unsafe { try_slice(id, id_len) }?;
        let mut rng = getrandom::SysRng;
        sign_csr_with_rng_inner(builder, key, id_bytes, &mut rng)
    });
    match result {
        Ok(Some(p)) => p,
        _ => ptr::null_mut(),
    }
}

/// Build and sign a PKCS#10 SM2 CSR using the default SM2 signer ID
/// `"1234567812345678"` and a caller-supplied RNG callback (v1.21).
///
/// Returns `NULL` if `builder`, `key`, or `rng_callback` is `NULL`, if
/// `rng_callback` returns non-zero, or if signing fails. Borrows `builder` and
/// `key` without consuming either; both MUST remain valid and unmodified while
/// `rng_callback` runs (see [`gmcrypto_rng_callback`] for the full CSPRNG,
/// non-reentrancy, and borrow-stability contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_csr_builder_sign_with_rng(
    builder: *const gmcrypto_x509_csr_builder_t,
    key: *const gmcrypto_sm2_privkey_t,
    rng_callback: gmcrypto_rng_callback,
    rng_context: *mut c_void,
) -> *mut gmcrypto_x509_csr_t {
    let result = std::panic::catch_unwind(|| {
        // SAFETY: caller guarantees `builder` and `key` are valid handles or NULL.
        let (Some(builder), Some(key)) = (unsafe { builder.as_ref() }, unsafe { key.as_ref() })
        else {
            return None;
        };
        let callback = rng_callback?;
        let mut rng = CallbackRng {
            callback,
            context: rng_context,
        };
        sign_csr_with_rng_inner(builder, key, DEFAULT_SIGNER_ID, &mut rng)
    });
    match result {
        Ok(Some(p)) => p,
        _ => ptr::null_mut(),
    }
}

/// Build and sign a PKCS#10 SM2 CSR using an explicit SM2 signer ID and a
/// caller-supplied RNG callback (v1.21).
///
/// **Exact-ID semantics (v1.19/v1.21 convention):** passes `id[..id_len]`
/// verbatim; both `(NULL, 0)` and `(non-null, 0)` sign with the literal empty
/// signer ID `""`. Returns `NULL` if `builder`, `key`, or `rng_callback` is
/// `NULL`, if `(NULL, nonzero)` is passed for `id`, if `rng_callback` fails,
/// or if signing fails. Borrows `builder`, `key`, and `id[..id_len]` without
/// consuming them; all three MUST remain valid and unmodified while
/// `rng_callback` runs (see [`gmcrypto_rng_callback`] for the full CSPRNG,
/// non-reentrancy, and borrow-stability contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gmcrypto_x509_csr_builder_sign_with_id_and_rng(
    builder: *const gmcrypto_x509_csr_builder_t,
    key: *const gmcrypto_sm2_privkey_t,
    id: *const u8,
    id_len: usize,
    rng_callback: gmcrypto_rng_callback,
    rng_context: *mut c_void,
) -> *mut gmcrypto_x509_csr_t {
    let result = std::panic::catch_unwind(|| {
        // SAFETY: caller guarantees `builder` and `key` are valid handles or NULL.
        let (Some(builder), Some(key)) = (unsafe { builder.as_ref() }, unsafe { key.as_ref() })
        else {
            return None;
        };
        // SAFETY: caller guarantees `id` is valid for `id_len` reads (or len == 0).
        let id_bytes = unsafe { try_slice(id, id_len) }?;
        let callback = rng_callback?;
        let mut rng = CallbackRng {
            callback,
            context: rng_context,
        };
        sign_csr_with_rng_inner(builder, key, id_bytes, &mut rng)
    });
    match result {
        Ok(Some(p)) => p,
        _ => ptr::null_mut(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sm4_gcm_encryptor_poisoned_rejects_update_and_finalize() {
        let key = [0x42u8; GMCRYPTO_SM4_KEY_SIZE];
        let nonce = [0x01u8; 12];
        let aad = b"hdr";

        for truncated in [false, true] {
            // SAFETY: key, nonce, and aad are valid initialized buffers.
            let enc = unsafe {
                gmcrypto_sm4_gcm_encryptor_new(
                    key.as_ptr(),
                    nonce.as_ptr(),
                    nonce.len(),
                    aad.as_ptr(),
                    aad.len(),
                )
            };
            assert!(!enc.is_null());
            // SAFETY: `enc` is a freshly allocated, uniquely owned handle; simulate
            // a prior length-ceiling overflow without feeding 64 GiB.
            unsafe { (*enc).poisoned = true };

            // Even empty or short-buffer updates fail closed and report 0 bytes.
            let mut actual = 99usize;
            // SAFETY: `enc` is valid; empty input/output pairs and `&raw mut actual` are valid.
            assert_eq!(
                unsafe {
                    gmcrypto_sm4_gcm_encryptor_update(
                        enc,
                        ptr::null(),
                        0,
                        ptr::null_mut(),
                        0,
                        &raw mut actual,
                    )
                },
                GMCRYPTO_ERR
            );
            assert_eq!(actual, 0);

            let pt = b"more";
            let mut short = [0xAAu8; 2];
            actual = 99;
            // SAFETY: `enc`, `pt`, `short`, and `&raw mut actual` are valid disjoint buffers.
            assert_eq!(
                unsafe {
                    gmcrypto_sm4_gcm_encryptor_update(
                        enc,
                        pt.as_ptr(),
                        pt.len(),
                        short.as_mut_ptr(),
                        short.len(),
                        &raw mut actual,
                    )
                },
                GMCRYPTO_ERR
            );
            assert_eq!(actual, 0);
            assert_eq!(short, [0xAAu8; 2]);

            if truncated {
                let mut tag = [0xBBu8; 12];
                let mut tag_actual = 99usize;
                // SAFETY: `enc` is consumed here; `tag` and `&raw mut tag_actual` are valid.
                assert_eq!(
                    unsafe {
                        gmcrypto_sm4_gcm_encryptor_finalize_with_tag_len(
                            enc,
                            12,
                            tag.as_mut_ptr(),
                            tag.len(),
                            &raw mut tag_actual,
                        )
                    },
                    GMCRYPTO_ERR
                );
                assert_eq!(tag_actual, 0);
                assert_eq!(tag, [0xBBu8; 12]);
            } else {
                let mut tag = [0xCCu8; 16];
                // SAFETY: `enc` is consumed here; `tag` is valid for 16 bytes.
                assert_eq!(
                    unsafe { gmcrypto_sm4_gcm_encryptor_finalize(enc, tag.as_mut_ptr()) },
                    GMCRYPTO_ERR
                );
                assert_eq!(tag, [0xCCu8; 16]);
            }
        }
    }
}
