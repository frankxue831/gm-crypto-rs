//! Fuzz target: the `gmcrypto-c` C ABI surface.
//!
//! Drives the `extern "C"` entry points the way a C caller would — raw
//! pointers + lengths + caller-owned output buffers — with attacker-controlled
//! bytes, to exercise the `unsafe` slice-reconstruction, null-checks, output
//! buffer-capacity handling, and opaque-handle lifecycle in
//! `gmcrypto-c/src/lib.rs`. Closes the "the C ABI layer has no dedicated fuzz
//! target" gap (every Rust-side parser is fuzzed; the FFI shim was not).
//!
//! The first byte selects an operation family:
//!   * ops 0–4 drive the happy-path contract (valid pointers, adequately sized
//!     buffers, each opaque handle freed exactly once — a handle consumed by
//!     `finalize()` is never also `free()`d);
//!   * op 5 drives NULL-pointer rejection: every guarded entry point must
//!     return `GMCRYPTO_ERR` (asserted), never deref or panic across FFI;
//!   * op 6 drives the output-capacity check with a deliberately undersized
//!     `out_capacity`: the call must reject (return value) without writing past
//!     the buffer (ASAN would catch an overflow);
//!   * op 7 (v1.2) drives the SM2 key-exchange handle lifecycle with
//!     attacker-controlled peer wire bytes (`R`: 65, `S`: 32) against fixed
//!     static keys + a fixed deterministic ephemeral: initiator `confirm` and
//!     responder `respond`/`finish` including the consume-on-success and
//!     spent-handle-on-failed-respond paths (the second respond after a
//!     failure is ASSERTED to fail);
//!   * op 8 (v1.4 / v1.21) drives the X.509 certificate and PKCS#10 CSR
//!     surfaces: attacker bytes → certificate `_from_der` (all copy-out
//!     accessors, times, self-issued, subject key, verifies) AND CSR
//!     `_from_der` / `_from_pem` (all copy-out accessors, key_usage, subject
//!     key, verifies) plus `gmcrypto_x509_csr_builder_*` construction + signing;
//!   * op 9 (v1.9) drives X.509 chain + TLCP certificate-pair verification;
//!   * op 10 (v1.9) drives TLCP CBC/GCM record deprotect.
//!
//! It does NOT probe documented-UB contract *violations* (e.g. double-free, or
//! passing a non-null but too-small fixed-size buffer) — those are caller UB by
//! design and out of scope.
#![no_main]

use gmcrypto_c::*;
use libfuzzer_sys::fuzz_target;
use std::ptr;

// A fixed, valid SM2 private scalar in [1, n-2] (same value the SM2 decrypt
// seed generator uses), so the decrypt path is reachable with attacker DER.
const FIXED_D: [u8; GMCRYPTO_SM2_SCALAR_SIZE] = [
    0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
    0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
];

/// The SEC1 public point for [`FIXED_D`], derived once via the core (the
/// fuzz target plays both KX roles against itself — a valid static peer).
fn fixed_pub_sec1() -> &'static [u8; GMCRYPTO_SM2_SEC1_UNCOMPRESSED_SIZE] {
    static P: std::sync::OnceLock<[u8; GMCRYPTO_SM2_SEC1_UNCOMPRESSED_SIZE]> =
        std::sync::OnceLock::new();
    P.get_or_init(|| {
        let key: gmcrypto_core::sm2::Sm2PrivateKey =
            Option::from(gmcrypto_core::sm2::Sm2PrivateKey::from_bytes_be(&FIXED_D))
                .expect("FIXED_D is a valid scalar");
        key.public_key().to_sec1_uncompressed()
    })
}

/// Deterministic RNG callback for the KX op (op 7): every draw is
/// 0x5A-filled, so the local ephemeral is a fixed valid scalar and the
/// op stays reproducible (no OS RNG nondeterminism in the fuzz loop).
unsafe extern "C" fn fixed_fill_rng(
    _context: *mut core::ffi::c_void,
    buf: *mut u8,
    buf_len: usize,
) -> core::ffi::c_int {
    if buf_len == 0 {
        return 0;
    }
    if buf.is_null() {
        return -1;
    }
    // SAFETY: `buf` is non-null and valid for `buf_len` bytes per the callback
    // contract (the shim always passes a real slice).
    unsafe { std::slice::from_raw_parts_mut(buf, buf_len) }.fill(0x5A);
    0
}

/// Number of op families in the dispatch below (ops `0..FUZZ_OP_COUNT`).
/// Bumping this REMAPS every committed seed's first byte under the new
/// modulus — audit each file in `fuzz/seeds/fuzz_c_abi/` and rewrite any
/// op byte that no longer selects the op it was built for (the v1.4
/// `% 8 → % 9` widening silently moved `sm3_abc` until its byte was
/// rewritten; see fuzz/README.md).
const FUZZ_OP_COUNT: u8 = 11;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    // First byte selects the entry point under test; the rest is the payload.
    let op = data[0];
    let body = &data[1..];

    // SAFETY: ops 0–4, 7, 8, 9 and 10 pass valid (ptr, len) for the
    // documented fixed sizes, output buffers large enough for the worst-case
    // write (op 8's accessor spans + ops 9/10's verify-verdict and
    // deprotect-output are all bounded by the input, so an input-sized buffer
    // is always adequate), and free each opaque handle exactly once (handles
    // consumed by finalize/confirm/finish are never also freed; op 9's cert
    // handles and op 10's record-key carriers are each freed once, and
    // verify_chain/verify_pair do NOT consume their handle-array arguments).
    // Op 5 passes NULL pointers to guarded entry points
    // (which must report GMCRYPTO_ERR). Ops 6 and 8 also pass a real but
    // small buffer with a matching (small) out_capacity, exercising the
    // capacity check. No call violates the documented pointer/length
    // contract.
    unsafe {
        match op % FUZZ_OP_COUNT {
            // (0) Single-shot SM3 + HKDF-SM3 over arbitrary bytes.
            0 => {
                let mut digest = [0u8; GMCRYPTO_SM3_DIGEST_SIZE];
                let _ = gmcrypto_sm3_hash(body.as_ptr(), body.len(), digest.as_mut_ptr());

                let (salt, rest) = body.split_at(body.len() / 3);
                let (ikm, info) = rest.split_at(rest.len() / 2);
                let mut prk = [0u8; GMCRYPTO_SM3_DIGEST_SIZE];
                assert_eq!(
                    gmcrypto_hkdf_sm3_extract(
                        salt.as_ptr(),
                        salt.len(),
                        ikm.as_ptr(),
                        ikm.len(),
                        prk.as_mut_ptr(),
                    ),
                    GMCRYPTO_OK
                );
                let out_len = body
                    .first()
                    .copied()
                    .map_or(0, |b| usize::from(b).saturating_mul(33))
                    .min(8200);
                let mut okm_exp = vec![0u8; out_len.max(1)];
                let mut okm_one = vec![0u8; out_len.max(1)];
                let rc1 = gmcrypto_hkdf_sm3_expand(
                    prk.as_ptr(),
                    info.as_ptr(),
                    info.len(),
                    okm_exp.as_mut_ptr(),
                    out_len,
                );
                let rc2 = gmcrypto_hkdf_sm3(
                    salt.as_ptr(),
                    salt.len(),
                    ikm.as_ptr(),
                    ikm.len(),
                    info.as_ptr(),
                    info.len(),
                    okm_one.as_mut_ptr(),
                    out_len,
                );
                assert_eq!(rc1, rc2);
                if (1..=8160).contains(&out_len) {
                    assert_eq!(rc1, GMCRYPTO_OK);
                    assert_eq!(okm_exp[..out_len], okm_one[..out_len]);
                } else {
                    assert_eq!(rc1, GMCRYPTO_ERR);
                }
            }

            // (1) Streaming SM3 + v1.19 SM2 keygen / streaming hasher / digest
            //     sign+verify lifecycles. Every finalize consumes its handle.
            1 => {
                let h = gmcrypto_sm3_new();
                if !h.is_null() {
                    for chunk in body.chunks(7) {
                        let _ = gmcrypto_sm3_update(h, chunk.as_ptr(), chunk.len());
                    }
                    let mut digest = [0u8; GMCRYPTO_SM3_DIGEST_SIZE];
                    let _ = gmcrypto_sm3_finalize(h, digest.as_mut_ptr());
                    // h was consumed by finalize(); do NOT free.
                }

                let sk =
                    gmcrypto_sm2_privkey_generate_with_rng(Some(fixed_fill_rng), ptr::null_mut());
                if !sk.is_null() {
                    let pk = gmcrypto_sm2_privkey_public_key(sk);
                    if !pk.is_null() {
                        let hasher = if body.is_empty() {
                            gmcrypto_sm2_hasher_new(pk)
                        } else {
                            let id_len = usize::from(body[0]).min(body.len() - 1);
                            gmcrypto_sm2_hasher_new_with_id(pk, body[1..].as_ptr(), id_len)
                        };
                        if !hasher.is_null() {
                            for chunk in body.chunks(11) {
                                assert_eq!(
                                    gmcrypto_sm2_hasher_update(hasher, chunk.as_ptr(), chunk.len(),),
                                    GMCRYPTO_OK
                                );
                            }
                            let mut digest = [0u8; GMCRYPTO_SM3_DIGEST_SIZE];
                            assert_eq!(
                                gmcrypto_sm2_hasher_finalize(hasher, digest.as_mut_ptr()),
                                GMCRYPTO_OK
                            );
                            let mut sig = [0u8; 128];
                            let mut sig_len = 0usize;
                            if gmcrypto_sm2_sign_digest_with_rng(
                                sk,
                                digest.as_ptr(),
                                Some(fixed_fill_rng),
                                ptr::null_mut(),
                                sig.as_mut_ptr(),
                                sig.len(),
                                &mut sig_len,
                            ) == GMCRYPTO_OK
                            {
                                assert_eq!(
                                    gmcrypto_sm2_verify_digest(
                                        pk,
                                        digest.as_ptr(),
                                        sig.as_ptr(),
                                        sig_len,
                                    ),
                                    GMCRYPTO_OK
                                );
                            }
                            let _ = gmcrypto_sm2_verify_digest(
                                pk,
                                digest.as_ptr(),
                                body.as_ptr(),
                                body.len(),
                            );
                        }
                        gmcrypto_sm2_pubkey_free(pk);
                    }
                    gmcrypto_sm2_privkey_free(sk);
                }
            }

            // (2) SM2 public-key parse from 65-byte uncompressed and 33-byte
            //     compressed SEC1 points, then export round-trip. Bytes are
            //     arbitrary (most are invalid points).
            2 => {
                let mut sec1 = [0u8; GMCRYPTO_SM2_SEC1_UNCOMPRESSED_SIZE];
                let n = body.len().min(sec1.len());
                sec1[..n].copy_from_slice(&body[..n]);
                let pk = gmcrypto_sm2_pubkey_new(sec1.as_ptr());
                if !pk.is_null() {
                    let mut out = [0u8; GMCRYPTO_SM2_SEC1_UNCOMPRESSED_SIZE];
                    assert_eq!(
                        gmcrypto_sm2_pubkey_to_sec1_uncompressed(pk, out.as_mut_ptr()),
                        GMCRYPTO_OK
                    );
                    let mut comp = [0u8; GMCRYPTO_SM2_SEC1_COMPRESSED_SIZE];
                    assert_eq!(
                        gmcrypto_sm2_pubkey_to_sec1_compressed(pk, comp.as_mut_ptr()),
                        GMCRYPTO_OK
                    );
                    let pk2 = gmcrypto_sm2_pubkey_from_sec1_compressed(comp.as_ptr());
                    assert!(!pk2.is_null());
                    let mut out2 = [0u8; GMCRYPTO_SM2_SEC1_UNCOMPRESSED_SIZE];
                    assert_eq!(
                        gmcrypto_sm2_pubkey_to_sec1_uncompressed(pk2, out2.as_mut_ptr()),
                        GMCRYPTO_OK
                    );
                    assert_eq!(out, out2);
                    gmcrypto_sm2_pubkey_free(pk2);
                    gmcrypto_sm2_pubkey_free(pk);
                }

                let mut comp_in = [0u8; GMCRYPTO_SM2_SEC1_COMPRESSED_SIZE];
                let m = body.len().min(comp_in.len());
                comp_in[..m].copy_from_slice(&body[..m]);
                let pk_c = gmcrypto_sm2_pubkey_from_sec1_compressed(comp_in.as_ptr());
                if !pk_c.is_null() {
                    let mut comp_rt = [0u8; GMCRYPTO_SM2_SEC1_COMPRESSED_SIZE];
                    assert_eq!(
                        gmcrypto_sm2_pubkey_to_sec1_compressed(pk_c, comp_rt.as_mut_ptr()),
                        GMCRYPTO_OK
                    );
                    assert_eq!(comp_rt, comp_in);
                    gmcrypto_sm2_pubkey_free(pk_c);
                }
            }

            // (3) SM4-CBC decrypt + SM4-CTR single-shot/streaming differential:
            //     key / IV / payload carved from the input.
            3 => {
                if body.len() >= GMCRYPTO_SM4_KEY_SIZE + GMCRYPTO_SM4_BLOCK_SIZE {
                    let (key, r1) = body.split_at(GMCRYPTO_SM4_KEY_SIZE);
                    let (iv, ct) = r1.split_at(GMCRYPTO_SM4_BLOCK_SIZE);
                    let mut out = vec![0u8; ct.len().max(1)];
                    let mut out_len = 0usize;
                    let _ = gmcrypto_sm4_cbc_decrypt(
                        key.as_ptr(),
                        iv.as_ptr(),
                        ct.as_ptr(),
                        ct.len(),
                        out.as_mut_ptr(),
                        out.len(),
                        &mut out_len,
                    );

                    let mut ctr_ct = vec![0u8; ct.len().max(1)];
                    let mut ctr_ct_len = 0usize;
                    assert_eq!(
                        gmcrypto_sm4_ctr_encrypt(
                            key.as_ptr(),
                            iv.as_ptr(),
                            ct.as_ptr(),
                            ct.len(),
                            ctr_ct.as_mut_ptr(),
                            ctr_ct.len(),
                            &mut ctr_ct_len,
                        ),
                        GMCRYPTO_OK
                    );
                    assert_eq!(ctr_ct_len, ct.len());

                    let cipher = gmcrypto_sm4_ctr_cipher_new(key.as_ptr(), iv.as_ptr());
                    assert!(!cipher.is_null());
                    let mut streamed = Vec::with_capacity(ct.len());
                    for chunk in ct.chunks(5) {
                        let mut c_out = vec![0u8; chunk.len()];
                        let mut c_len = 0usize;
                        assert_eq!(
                            gmcrypto_sm4_ctr_cipher_update(
                                cipher,
                                chunk.as_ptr(),
                                chunk.len(),
                                c_out.as_mut_ptr(),
                                c_out.len(),
                                &mut c_len,
                            ),
                            GMCRYPTO_OK
                        );
                        streamed.extend_from_slice(&c_out[..c_len]);
                    }
                    gmcrypto_sm4_ctr_cipher_free(cipher);
                    assert_eq!(streamed, ctr_ct[..ctr_ct_len]);

                    let mut ctr_rt = vec![0u8; ct.len().max(1)];
                    let mut ctr_rt_len = 0usize;
                    assert_eq!(
                        gmcrypto_sm4_ctr_decrypt(
                            key.as_ptr(),
                            iv.as_ptr(),
                            ctr_ct.as_ptr(),
                            ctr_ct_len,
                            ctr_rt.as_mut_ptr(),
                            ctr_rt.len(),
                            &mut ctr_rt_len,
                        ),
                        GMCRYPTO_OK
                    );
                    assert_eq!(&ctr_rt[..ctr_rt_len], ct);
                }
            }

            // (4) SM2 decrypt with a FIXED valid private key + attacker DER
            //     ciphertext. Plaintext <= ciphertext length, so out=body.len()
            //     is a safe upper bound.
            4 => {
                let sk = gmcrypto_sm2_privkey_new(FIXED_D.as_ptr());
                if !sk.is_null() {
                    let mut out = vec![0u8; body.len().max(1)];
                    let mut out_len = 0usize;
                    let _ = gmcrypto_sm2_decrypt(
                        sk,
                        body.as_ptr(),
                        body.len(),
                        out.as_mut_ptr(),
                        out.len(),
                        &mut out_len,
                    );
                    gmcrypto_sm2_privkey_free(sk);
                }
            }

            // (5) NULL-pointer rejection: guarded entry points must return
            //     GMCRYPTO_ERR rather than dereference or panic across FFI.
            5 => {
                let mut digest = [0u8; GMCRYPTO_SM3_DIGEST_SIZE];
                let mut out = [0u8; GMCRYPTO_SM2_SEC1_COMPRESSED_SIZE];
                let mut out_len = 0usize;
                assert_eq!(
                    gmcrypto_sm3_hash(ptr::null(), 1, digest.as_mut_ptr()),
                    GMCRYPTO_ERR
                );
                assert_eq!(
                    gmcrypto_sm3_hash(body.as_ptr(), body.len(), ptr::null_mut()),
                    GMCRYPTO_ERR
                );
                assert_eq!(
                    gmcrypto_sm3_finalize(ptr::null_mut(), digest.as_mut_ptr()),
                    GMCRYPTO_ERR
                );
                assert_eq!(
                    gmcrypto_sm4_cbc_decrypt(
                        ptr::null(),
                        ptr::null(),
                        body.as_ptr(),
                        body.len(),
                        out.as_mut_ptr(),
                        out.len(),
                        &mut out_len,
                    ),
                    GMCRYPTO_ERR
                );
                assert_eq!(
                    gmcrypto_sm2_decrypt(
                        ptr::null::<gmcrypto_sm2_privkey_t>(),
                        body.as_ptr(),
                        body.len(),
                        out.as_mut_ptr(),
                        out.len(),
                        &mut out_len,
                    ),
                    GMCRYPTO_ERR
                );
                assert_eq!(
                    gmcrypto_hkdf_sm3_extract(
                        ptr::null(),
                        1,
                        body.as_ptr(),
                        body.len(),
                        digest.as_mut_ptr(),
                    ),
                    GMCRYPTO_ERR
                );
                assert_eq!(
                    gmcrypto_hkdf_sm3_expand(
                        ptr::null(),
                        body.as_ptr(),
                        body.len(),
                        out.as_mut_ptr(),
                        32
                    ),
                    GMCRYPTO_ERR
                );
                assert!(gmcrypto_sm2_privkey_generate_with_rng(None, ptr::null_mut()).is_null());
                assert!(gmcrypto_sm2_privkey_public_key(ptr::null()).is_null());
                assert!(gmcrypto_sm2_hasher_new(ptr::null()).is_null());
                assert!(
                    gmcrypto_sm2_hasher_new_with_id(ptr::null(), body.as_ptr(), body.len())
                        .is_null()
                );
                assert_eq!(
                    gmcrypto_sm2_hasher_update(ptr::null_mut(), body.as_ptr(), body.len()),
                    GMCRYPTO_ERR
                );
                assert_eq!(
                    gmcrypto_sm2_hasher_finalize(ptr::null_mut(), digest.as_mut_ptr()),
                    GMCRYPTO_ERR
                );
                gmcrypto_sm2_hasher_free(ptr::null_mut());
                assert_eq!(
                    gmcrypto_sm2_sign_digest(
                        ptr::null(),
                        digest.as_ptr(),
                        out.as_mut_ptr(),
                        out.len(),
                        &mut out_len,
                    ),
                    GMCRYPTO_ERR
                );
                assert_eq!(
                    gmcrypto_sm2_verify_digest(ptr::null(), digest.as_ptr(), out.as_ptr(), 1),
                    GMCRYPTO_ERR
                );
                assert_eq!(
                    gmcrypto_sm4_ctr_encrypt(
                        ptr::null(),
                        ptr::null(),
                        body.as_ptr(),
                        body.len(),
                        out.as_mut_ptr(),
                        out.len(),
                        &mut out_len,
                    ),
                    GMCRYPTO_ERR
                );
                assert!(gmcrypto_sm4_ctr_cipher_new(ptr::null(), ptr::null()).is_null());
                assert_eq!(
                    gmcrypto_sm4_ctr_cipher_update(
                        ptr::null_mut(),
                        body.as_ptr(),
                        body.len(),
                        out.as_mut_ptr(),
                        out.len(),
                        &mut out_len,
                    ),
                    GMCRYPTO_ERR
                );
                gmcrypto_sm4_ctr_cipher_free(ptr::null_mut());
                // v1.21 compressed SEC1 + PKCS#10 CSR NULL-pointer guards.
                assert!(gmcrypto_sm2_pubkey_from_sec1_compressed(ptr::null()).is_null());
                assert_eq!(
                    gmcrypto_sm2_pubkey_to_sec1_compressed(ptr::null(), out.as_mut_ptr()),
                    GMCRYPTO_ERR
                );
                assert!(gmcrypto_x509_csr_from_der(ptr::null(), 1).is_null());
                assert!(gmcrypto_x509_csr_from_pem(ptr::null(), 1).is_null());
                gmcrypto_x509_csr_free(ptr::null_mut());
                assert_eq!(
                    gmcrypto_x509_csr_to_der(
                        ptr::null(),
                        out.as_mut_ptr(),
                        out.len(),
                        &mut out_len
                    ),
                    GMCRYPTO_ERR
                );
                assert_eq!(
                    gmcrypto_x509_csr_to_pem(
                        ptr::null(),
                        out.as_mut_ptr(),
                        out.len(),
                        &mut out_len
                    ),
                    GMCRYPTO_ERR
                );
                assert_eq!(
                    gmcrypto_x509_csr_verify_signature(ptr::null()),
                    GMCRYPTO_ERR
                );
                assert_eq!(
                    gmcrypto_x509_csr_verify_signature_with_id(ptr::null(), ptr::null(), 0),
                    GMCRYPTO_ERR
                );
                assert!(gmcrypto_x509_csr_subject_public_key(ptr::null()).is_null());
                let (mut ku_present, mut ku_bits) = (0, 0u16);
                assert_eq!(
                    gmcrypto_x509_csr_key_usage(ptr::null(), &mut ku_present, &mut ku_bits),
                    GMCRYPTO_ERR
                );
                assert!(gmcrypto_x509_csr_builder_new_from_subject_raw(ptr::null(), 1).is_null());
                gmcrypto_x509_csr_builder_free(ptr::null_mut());
                assert_eq!(
                    gmcrypto_x509_csr_builder_set_subject_attr(
                        ptr::null_mut(),
                        GMCRYPTO_X509_SUBJECT_COMMON_NAME,
                        body.as_ptr(),
                        body.len(),
                    ),
                    GMCRYPTO_ERR
                );
                assert_eq!(
                    gmcrypto_x509_csr_builder_set_key_usage(
                        ptr::null_mut(),
                        GMCRYPTO_X509_KEY_USAGE_DIGITAL_SIGNATURE,
                        1,
                    ),
                    GMCRYPTO_ERR
                );
                assert_eq!(
                    gmcrypto_x509_csr_builder_add_san_dns(
                        ptr::null_mut(),
                        body.as_ptr(),
                        body.len(),
                    ),
                    GMCRYPTO_ERR
                );
                assert_eq!(
                    gmcrypto_x509_csr_builder_add_san_ip(
                        ptr::null_mut(),
                        body.as_ptr(),
                        body.len(),
                    ),
                    GMCRYPTO_ERR
                );
                assert!(gmcrypto_x509_csr_builder_sign(ptr::null(), ptr::null()).is_null());
                assert!(gmcrypto_x509_csr_builder_sign_with_id(
                    ptr::null(),
                    ptr::null(),
                    ptr::null(),
                    0,
                )
                .is_null());
                assert!(gmcrypto_x509_csr_builder_sign_with_rng(
                    ptr::null(),
                    ptr::null(),
                    Some(fixed_fill_rng),
                    ptr::null_mut(),
                )
                .is_null());
                assert!(gmcrypto_x509_csr_builder_sign_with_id_and_rng(
                    ptr::null(),
                    ptr::null(),
                    ptr::null(),
                    0,
                    Some(fixed_fill_rng),
                    ptr::null_mut(),
                )
                .is_null());
            }

            // (7) SM2 key exchange (v1.2): fixed static keys + fixed 0x5A
            //     ephemeral; the PEER's wire bytes (R: 65, S: 32, carved from
            //     the front of the body, zero-padded) are attacker-controlled.
            //     Initiator side: new_with_rng -> confirm(attacker R_B, S_B)
            //     [confirm consumes — no free]. Responder side: new ->
            //     respond_with_rng(attacker R_A); on success drive
            //     finish(attacker S_A) [consumes]; on failure the handle is
            //     SPENT — a retry respond is asserted to fail, then freed.
            7 => {
                let mut r_bytes = [0u8; GMCRYPTO_SM2_SEC1_UNCOMPRESSED_SIZE];
                let n = body.len().min(r_bytes.len());
                r_bytes[..n].copy_from_slice(&body[..n]);
                let rest = &body[n..];
                let mut s_bytes = [0u8; GMCRYPTO_SM2_KX_CONFIRM_SIZE];
                let m = rest.len().min(s_bytes.len());
                s_bytes[..m].copy_from_slice(&rest[..m]);

                let sk = gmcrypto_sm2_privkey_new(FIXED_D.as_ptr());
                let pk = gmcrypto_sm2_pubkey_new(fixed_pub_sec1().as_ptr());
                if !sk.is_null() && !pk.is_null() {
                    // Initiator lifecycle against attacker (R_B, S_B).
                    let mut r_a = [0u8; GMCRYPTO_SM2_SEC1_UNCOMPRESSED_SIZE];
                    let init = gmcrypto_sm2_kx_initiator_new_with_rng(
                        sk,
                        pk,
                        ptr::null(),
                        0,
                        ptr::null(),
                        0,
                        16,
                        Some(fixed_fill_rng),
                        ptr::null_mut(),
                        r_a.as_mut_ptr(),
                    );
                    if !init.is_null() {
                        let mut key = [0u8; 16];
                        let mut s_a = [0u8; GMCRYPTO_SM2_KX_CONFIRM_SIZE];
                        let _ = gmcrypto_sm2_kx_initiator_confirm(
                            init,
                            r_bytes.as_ptr(),
                            s_bytes.as_ptr(),
                            key.as_mut_ptr(),
                            s_a.as_mut_ptr(),
                        );
                        // init was consumed by confirm; do NOT free.
                    }

                    // Responder lifecycle against attacker R_A.
                    let resp =
                        gmcrypto_sm2_kx_responder_new(sk, pk, ptr::null(), 0, ptr::null(), 0, 16);
                    if !resp.is_null() {
                        let mut r_b = [0u8; GMCRYPTO_SM2_SEC1_UNCOMPRESSED_SIZE];
                        let mut s_b = [0u8; GMCRYPTO_SM2_KX_CONFIRM_SIZE];
                        let rc = gmcrypto_sm2_kx_responder_respond_with_rng(
                            resp,
                            r_bytes.as_ptr(),
                            Some(fixed_fill_rng),
                            ptr::null_mut(),
                            r_b.as_mut_ptr(),
                            s_b.as_mut_ptr(),
                        );
                        if rc == GMCRYPTO_OK {
                            // Valid attacker point: drive finish with the
                            // attacker S_A (consumes the handle).
                            let mut key = [0u8; 16];
                            let _ = gmcrypto_sm2_kx_responder_finish(
                                resp,
                                s_bytes.as_ptr(),
                                key.as_mut_ptr(),
                            );
                        } else {
                            // Failed respond SPENDS the handle: a retry with
                            // the same bytes must also fail; then free.
                            assert_eq!(
                                gmcrypto_sm2_kx_responder_respond(
                                    resp,
                                    r_bytes.as_ptr(),
                                    r_b.as_mut_ptr(),
                                    s_b.as_mut_ptr(),
                                ),
                                GMCRYPTO_ERR
                            );
                            gmcrypto_sm2_kx_responder_free(resp);
                        }
                    }
                }
                if !sk.is_null() {
                    gmcrypto_sm2_privkey_free(sk);
                }
                if !pk.is_null() {
                    gmcrypto_sm2_pubkey_free(pk);
                }
            }

            // (8) X.509-with-SM2 (v1.4): attacker bytes -> certificate
            //     parse; on success, the full accessor + verify surface.
            //     Every accessor span is a subslice of the parsed DER, so
            //     a body-sized output buffer is always adequate; the tiny
            //     buffer exercises the capacity reject (ASAN guards it).
            8 => {
                let cert = gmcrypto_x509_certificate_from_der(body.as_ptr(), body.len());
                if !cert.is_null() {
                    let mut out = vec![0u8; body.len().max(1)];
                    let mut tiny = [0u8; 1];
                    let mut out_len = 0usize;
                    let accessors: [unsafe extern "C" fn(
                        *const gmcrypto_x509_certificate_t,
                        *mut u8,
                        usize,
                        *mut usize,
                    ) -> core::ffi::c_int; 5] = [
                        gmcrypto_x509_certificate_tbs_raw,
                        gmcrypto_x509_certificate_serial_raw,
                        gmcrypto_x509_certificate_issuer_raw,
                        gmcrypto_x509_certificate_subject_raw,
                        gmcrypto_x509_certificate_extensions_raw,
                    ];
                    for f in accessors {
                        let _ = f(cert, out.as_mut_ptr(), out.len(), &mut out_len);
                        let _ = f(cert, tiny.as_mut_ptr(), tiny.len(), &mut out_len);
                    }
                    let mut t = gmcrypto_x509_time_t {
                        year: 0,
                        month: 0,
                        day: 0,
                        hour: 0,
                        minute: 0,
                        second: 0,
                    };
                    let _ = gmcrypto_x509_certificate_not_before(cert, &mut t);
                    let _ = gmcrypto_x509_certificate_not_after(cert, &mut t);
                    let mut self_issued = 0;
                    let _ = gmcrypto_x509_certificate_is_self_issued(cert, &mut self_issued);
                    let subject = gmcrypto_x509_certificate_subject_public_key(cert);
                    if !subject.is_null() {
                        gmcrypto_sm2_pubkey_free(subject);
                    }
                    let pk = gmcrypto_sm2_pubkey_new(fixed_pub_sec1().as_ptr());
                    if !pk.is_null() {
                        let _ = gmcrypto_x509_certificate_verify_signature(cert, pk);
                        // Attacker-controlled signer ID (first 16 body bytes;
                        // len 0 selects the default ID).
                        let id_len = body.len().min(16);
                        let _ = gmcrypto_x509_certificate_verify_signature_with_id(
                            cert,
                            pk,
                            body.as_ptr(),
                            id_len,
                        );
                        gmcrypto_sm2_pubkey_free(pk);
                    }
                    gmcrypto_x509_certificate_free(cert);
                }

                // v1.21 PKCS#10 CSR DER/PEM parse + accessors + verify + builder.
                for csr in [
                    gmcrypto_x509_csr_from_der(body.as_ptr(), body.len()),
                    gmcrypto_x509_csr_from_pem(body.as_ptr(), body.len()),
                ] {
                    if !csr.is_null() {
                        let mut out = vec![0u8; body.len().saturating_mul(2).max(256)];
                        let mut tiny = [0u8; 1];
                        let mut out_len = 0usize;
                        let csr_accessors: [unsafe extern "C" fn(
                            *const gmcrypto_x509_csr_t,
                            *mut u8,
                            usize,
                            *mut usize,
                        )
                            -> core::ffi::c_int; 7] = [
                            gmcrypto_x509_csr_to_der,
                            gmcrypto_x509_csr_to_pem,
                            gmcrypto_x509_csr_cri_raw,
                            gmcrypto_x509_csr_subject_raw,
                            gmcrypto_x509_csr_attributes_raw,
                            gmcrypto_x509_csr_extension_request_raw,
                            gmcrypto_x509_csr_signature_raw,
                        ];
                        for f in csr_accessors {
                            let _ = f(csr, out.as_mut_ptr(), out.len(), &mut out_len);
                            let _ = f(csr, tiny.as_mut_ptr(), tiny.len(), &mut out_len);
                        }
                        let (mut ku_present, mut ku_bits) = (0, 0u16);
                        assert_eq!(
                            gmcrypto_x509_csr_key_usage(csr, &mut ku_present, &mut ku_bits),
                            GMCRYPTO_OK
                        );
                        let sub_pk = gmcrypto_x509_csr_subject_public_key(csr);
                        assert!(!sub_pk.is_null());
                        gmcrypto_sm2_pubkey_free(sub_pk);
                        let _ = gmcrypto_x509_csr_verify_signature(csr);
                        let id_len = body.len().min(16);
                        let _ =
                            gmcrypto_x509_csr_verify_signature_with_id(csr, body.as_ptr(), id_len);
                        let _ = gmcrypto_x509_csr_verify_signature_with_id(csr, ptr::null(), 0);
                        gmcrypto_x509_csr_free(csr);
                    }
                }

                // Builder surface with attacker-controlled subject/extensions + deterministic RNG.
                let sk = gmcrypto_sm2_privkey_new(FIXED_D.as_ptr());
                if !sk.is_null() {
                    let b = gmcrypto_x509_csr_builder_new();
                    if !b.is_null() {
                        if let Some((&first, tail)) = body.split_first() {
                            let attr_id = u32::from(first % 8);
                            let _ = gmcrypto_x509_csr_builder_set_subject_attr(
                                b,
                                attr_id,
                                tail.as_ptr(),
                                tail.len().min(64),
                            );
                            let ku_bits = u16::from(first) | ((u16::from(first & 3)) << 8);
                            let _ = gmcrypto_x509_csr_builder_set_key_usage(
                                b,
                                ku_bits,
                                core::ffi::c_int::from(first & 1),
                            );
                            let _ = gmcrypto_x509_csr_builder_add_san_dns(
                                b,
                                tail.as_ptr(),
                                tail.len().min(64),
                            );
                            let ip_len = tail.len().min(16);
                            let _ = gmcrypto_x509_csr_builder_add_san_ip(b, tail.as_ptr(), ip_len);
                        }
                        let id_len = body.len().min(16);
                        let built = gmcrypto_x509_csr_builder_sign_with_id_and_rng(
                            b,
                            sk,
                            body.as_ptr(),
                            id_len,
                            Some(fixed_fill_rng),
                            ptr::null_mut(),
                        );
                        if !built.is_null() {
                            assert_eq!(
                                gmcrypto_x509_csr_verify_signature_with_id(
                                    built,
                                    body.as_ptr(),
                                    id_len,
                                ),
                                GMCRYPTO_OK
                            );
                            gmcrypto_x509_csr_free(built);
                        }
                        gmcrypto_x509_csr_builder_free(b);
                    }

                    let raw_b =
                        gmcrypto_x509_csr_builder_new_from_subject_raw(body.as_ptr(), body.len());
                    if !raw_b.is_null() {
                        let built = gmcrypto_x509_csr_builder_sign_with_rng(
                            raw_b,
                            sk,
                            Some(fixed_fill_rng),
                            ptr::null_mut(),
                        );
                        if !built.is_null() {
                            assert_eq!(gmcrypto_x509_csr_verify_signature(built), GMCRYPTO_OK);
                            gmcrypto_x509_csr_free(built);
                        }
                        gmcrypto_x509_csr_builder_free(raw_b);
                    }
                    gmcrypto_sm2_privkey_free(sk);
                }
            }

            // (9) TLCP/X.509 chain + pair verification over attacker handle
            //     arrays. Carve BE-u16-length-prefixed DER blobs, _from_der
            //     each, collect the non-null handles, run verify_chain +
            //     verify_pair (which do NOT consume the handles) + the
            //     readers, then free every handle exactly once.
            9 => {
                let mut handles: Vec<*mut gmcrypto_x509_certificate_t> = Vec::new();
                let mut rest = body;
                while rest.len() >= 2 && handles.len() < 8 {
                    let n = ((rest[0] as usize) << 8) | rest[1] as usize;
                    rest = &rest[2..];
                    let take = n.min(rest.len());
                    let (der, tail) = rest.split_at(take);
                    rest = tail;
                    let h = gmcrypto_x509_certificate_from_der(der.as_ptr(), der.len());
                    if !h.is_null() {
                        handles.push(h);
                    }
                }
                let ptrs: Vec<*const gmcrypto_x509_certificate_t> =
                    handles.iter().map(|&h| h.cast_const()).collect();
                let mut verified = 0;
                let _ = gmcrypto_x509_verify_chain(
                    ptrs.as_ptr(),
                    ptrs.len(),
                    ptrs.as_ptr(),
                    ptrs.len(),
                    ptr::null(),
                    &mut verified,
                );
                let _ = gmcrypto_tlcp_verify_pair(
                    ptrs.as_ptr(),
                    ptrs.len(),
                    ptrs.as_ptr(),
                    ptrs.len(),
                    ptrs.as_ptr(),
                    ptrs.len(),
                    ptr::null(),
                    &mut verified,
                );
                if let Some(&h) = handles.first() {
                    let (mut present, mut bits) = (0, 0u16);
                    let _ = gmcrypto_x509_certificate_key_usage(h, &mut present, &mut bits);
                    let (mut p2, mut is_ca, mut hpl, mut pl) = (0, 0, 0, 0u32);
                    let _ = gmcrypto_x509_certificate_basic_constraints(
                        h, &mut p2, &mut is_ca, &mut hpl, &mut pl,
                    );
                }
                for h in handles {
                    gmcrypto_x509_certificate_free(h);
                }
            }

            // (10) TLCP record deprotect over attacker record bytes against
            //      fixed key carriers — no panic, no plaintext on failure.
            //      Deprotect output is never longer than the record, so a
            //      body-sized buffer is always adequate.
            10 => {
                let cbc_block = [0x11u8; 128];
                let gcm_block = [0x22u8; 40];
                let version = [0x01u8, 0x01];
                let mut out = vec![0u8; body.len().max(1)];
                let mut out_len = 0usize;
                let cbc = gmcrypto_tlcp_record_keys_cbc_new(0, cbc_block.as_ptr());
                if !cbc.is_null() {
                    let _ = gmcrypto_tlcp_deprotect_cbc(
                        cbc,
                        0,
                        23,
                        version.as_ptr(),
                        body.as_ptr(),
                        body.len(),
                        out.as_mut_ptr(),
                        out.len(),
                        &mut out_len,
                    );
                    gmcrypto_tlcp_record_keys_cbc_free(cbc);
                }
                let gcm = gmcrypto_tlcp_record_keys_gcm_new(0, gcm_block.as_ptr());
                if !gcm.is_null() {
                    let _ = gmcrypto_tlcp_deprotect_gcm(
                        gcm,
                        0,
                        23,
                        version.as_ptr(),
                        body.as_ptr(),
                        body.len(),
                        out.as_mut_ptr(),
                        out.len(),
                        &mut out_len,
                    );
                    gmcrypto_tlcp_record_keys_gcm_free(gcm);
                }
            }

            // (6) Undersized output buffer: a real 1-byte buffer with
            //     out_capacity=1. The capacity check must reject without
            //     writing past the buffer (ASAN catches any overflow).
            _ => {
                let mut tiny = [0u8; 1];
                let mut out_len = 0usize;
                if body.len() >= GMCRYPTO_SM4_KEY_SIZE + GMCRYPTO_SM4_BLOCK_SIZE {
                    let (key, r1) = body.split_at(GMCRYPTO_SM4_KEY_SIZE);
                    let (iv, ct) = r1.split_at(GMCRYPTO_SM4_BLOCK_SIZE);
                    let _ = gmcrypto_sm4_cbc_decrypt(
                        key.as_ptr(),
                        iv.as_ptr(),
                        ct.as_ptr(),
                        ct.len(),
                        tiny.as_mut_ptr(),
                        tiny.len(),
                        &mut out_len,
                    );
                }
                let sk = gmcrypto_sm2_privkey_new(FIXED_D.as_ptr());
                if !sk.is_null() {
                    let _ = gmcrypto_sm2_decrypt(
                        sk,
                        body.as_ptr(),
                        body.len(),
                        tiny.as_mut_ptr(),
                        tiny.len(),
                        &mut out_len,
                    );
                    let fixed_dig = [0x11u8; GMCRYPTO_SM3_DIGEST_SIZE];
                    let _ = gmcrypto_sm2_sign_digest_with_rng(
                        sk,
                        fixed_dig.as_ptr(),
                        Some(fixed_fill_rng),
                        ptr::null_mut(),
                        tiny.as_mut_ptr(),
                        tiny.len(),
                        &mut out_len,
                    );
                    gmcrypto_sm2_privkey_free(sk);
                }
                if body.len() > GMCRYPTO_SM4_KEY_SIZE + GMCRYPTO_SM4_BLOCK_SIZE + 1 {
                    let (key, r1) = body.split_at(GMCRYPTO_SM4_KEY_SIZE);
                    let (iv, pt) = r1.split_at(GMCRYPTO_SM4_BLOCK_SIZE);
                    assert_eq!(
                        gmcrypto_sm4_ctr_encrypt(
                            key.as_ptr(),
                            iv.as_ptr(),
                            pt.as_ptr(),
                            pt.len(),
                            tiny.as_mut_ptr(),
                            tiny.len(),
                            &mut out_len,
                        ),
                        GMCRYPTO_ERR
                    );
                    let cipher = gmcrypto_sm4_ctr_cipher_new(key.as_ptr(), iv.as_ptr());
                    if !cipher.is_null() {
                        assert_eq!(
                            gmcrypto_sm4_ctr_cipher_update(
                                cipher,
                                pt.as_ptr(),
                                pt.len(),
                                tiny.as_mut_ptr(),
                                tiny.len(),
                                &mut out_len,
                            ),
                            GMCRYPTO_ERR
                        );
                        gmcrypto_sm4_ctr_cipher_free(cipher);
                    }
                }
            }
        }
    }
});
