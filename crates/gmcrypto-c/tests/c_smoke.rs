//! Exercise the exported functions through their Rust declarations.
//! Compare results with core APIs and known answers, and test the C
//! contracts for errors, output buffers and handle ownership.
//! The C examples separately compile against the generated header.

#![allow(unsafe_code)]
#![allow(clippy::missing_safety_doc)]
// The c_smoke test passes `&mut usize` to FFI fns that expect
// `*mut usize`; this is intentional and constant across tests.
#![allow(unknown_lints)]
#![allow(clippy::implicit_borrow_as_raw_pointer)]
#![allow(clippy::borrow_as_ptr)]
#![allow(clippy::used_underscore_binding)]

use core::ptr;

use gmcrypto_c::{
    GMCRYPTO_ERR, GMCRYPTO_OK, GMCRYPTO_SM2_SCALAR_SIZE, GMCRYPTO_SM2_SEC1_UNCOMPRESSED_SIZE,
    GMCRYPTO_SM3_DIGEST_SIZE, gmcrypto_hkdf_sm3, gmcrypto_hkdf_sm3_expand,
    gmcrypto_hkdf_sm3_extract, gmcrypto_hmac_sm3, gmcrypto_hmac_sm3_finalize,
    gmcrypto_hmac_sm3_new, gmcrypto_hmac_sm3_t, gmcrypto_hmac_sm3_update, gmcrypto_hmac_sm3_verify,
    gmcrypto_pbkdf2_hmac_sm3, gmcrypto_rng_callback, gmcrypto_sm2_decrypt,
    gmcrypto_sm2_decrypt_c1c2c3_legacy, gmcrypto_sm2_decrypt_c1c3c2, gmcrypto_sm2_encrypt,
    gmcrypto_sm2_encrypt_c1c3c2, gmcrypto_sm2_encrypt_with_rng, gmcrypto_sm2_hasher_finalize,
    gmcrypto_sm2_hasher_free, gmcrypto_sm2_hasher_new, gmcrypto_sm2_hasher_new_with_id,
    gmcrypto_sm2_hasher_t, gmcrypto_sm2_hasher_update, gmcrypto_sm2_privkey_free,
    gmcrypto_sm2_privkey_from_pkcs8, gmcrypto_sm2_privkey_generate,
    gmcrypto_sm2_privkey_generate_with_rng, gmcrypto_sm2_privkey_new,
    gmcrypto_sm2_privkey_public_key, gmcrypto_sm2_privkey_t, gmcrypto_sm2_privkey_to_pkcs8,
    gmcrypto_sm2_privkey_to_sec1_be, gmcrypto_sm2_pubkey_free, gmcrypto_sm2_pubkey_new,
    gmcrypto_sm2_pubkey_t, gmcrypto_sm2_pubkey_to_sec1_uncompressed, gmcrypto_sm2_sign,
    gmcrypto_sm2_sign_digest, gmcrypto_sm2_sign_digest_with_rng, gmcrypto_sm2_sign_with_rng,
    gmcrypto_sm2_verify, gmcrypto_sm2_verify_digest, gmcrypto_sm3_finalize, gmcrypto_sm3_free,
    gmcrypto_sm3_hash, gmcrypto_sm3_new, gmcrypto_sm3_t, gmcrypto_sm3_update,
    gmcrypto_sm4_cbc_decrypt, gmcrypto_sm4_cbc_decryptor_finalize, gmcrypto_sm4_cbc_decryptor_free,
    gmcrypto_sm4_cbc_decryptor_new, gmcrypto_sm4_cbc_decryptor_t,
    gmcrypto_sm4_cbc_decryptor_update, gmcrypto_sm4_cbc_encrypt,
    gmcrypto_sm4_cbc_encryptor_finalize, gmcrypto_sm4_cbc_encryptor_free,
    gmcrypto_sm4_cbc_encryptor_new, gmcrypto_sm4_cbc_encryptor_t,
    gmcrypto_sm4_cbc_encryptor_update, gmcrypto_sm4_ctr_cipher_free, gmcrypto_sm4_ctr_cipher_new,
    gmcrypto_sm4_ctr_cipher_t, gmcrypto_sm4_ctr_cipher_update, gmcrypto_sm4_ctr_decrypt,
    gmcrypto_sm4_ctr_encrypt, gmcrypto_sm4_decrypt_block, gmcrypto_sm4_encrypt_block,
    gmcrypto_sm4_free, gmcrypto_sm4_new, gmcrypto_sm4_t,
};
use hex_literal::hex;

// ============================================================
// SM3
// ============================================================

#[test]
fn sm3_hash_matches_core() {
    let mut out = [0u8; 32];
    let r = unsafe { gmcrypto_sm3_hash(b"abc".as_ptr(), 3, out.as_mut_ptr()) };
    assert_eq!(r, GMCRYPTO_OK);
    assert_eq!(
        out,
        hex!("66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"),
    );
    assert_eq!(out, gmcrypto_core::sm3::hash(b"abc"));
}

#[test]
fn sm3_streaming_matches_core() {
    let h: *mut gmcrypto_sm3_t = gmcrypto_sm3_new();
    assert!(!h.is_null());
    let mut out = [0u8; 32];
    unsafe {
        assert_eq!(gmcrypto_sm3_update(h, b"a".as_ptr(), 1), GMCRYPTO_OK);
        assert_eq!(gmcrypto_sm3_update(h, b"bc".as_ptr(), 2), GMCRYPTO_OK);
        assert_eq!(gmcrypto_sm3_finalize(h, out.as_mut_ptr()), GMCRYPTO_OK);
    }
    assert_eq!(out, gmcrypto_core::sm3::hash(b"abc"));
}

#[test]
fn sm3_empty_via_ffi() {
    let mut out = [0u8; 32];
    let r = unsafe { gmcrypto_sm3_hash(ptr::null(), 0, out.as_mut_ptr()) };
    assert_eq!(r, GMCRYPTO_OK);
    assert_eq!(out, gmcrypto_core::sm3::hash(&[]));
}

#[test]
fn sm3_null_out_rejected() {
    let r = unsafe { gmcrypto_sm3_hash(b"abc".as_ptr(), 3, ptr::null_mut()) };
    assert_eq!(r, GMCRYPTO_ERR);
}

#[test]
fn sm3_free_null_is_noop() {
    unsafe { gmcrypto_sm3_free(ptr::null_mut()) };
}

#[test]
fn sm3_abort_after_update() {
    let h = gmcrypto_sm3_new();
    assert!(!h.is_null());
    // SAFETY: The input is live and we own h until the single abort.
    unsafe {
        assert_eq!(gmcrypto_sm3_update(h, b"abc".as_ptr(), 3), GMCRYPTO_OK);
        gmcrypto_sm3_free(h);
    }
}

// ============================================================
// HMAC-SM3
// ============================================================

#[test]
fn hmac_sm3_single_shot_matches_core() {
    let key = [0x0bu8; 20];
    let msg = b"Hi There";
    let mut tag = [0u8; 32];
    let r = unsafe {
        gmcrypto_hmac_sm3(
            key.as_ptr(),
            key.len(),
            msg.as_ptr(),
            msg.len(),
            tag.as_mut_ptr(),
        )
    };
    assert_eq!(r, GMCRYPTO_OK);
    assert_eq!(tag, gmcrypto_core::hmac::hmac_sm3(&key, msg));
}

#[test]
fn hmac_sm3_streaming_matches_core() {
    let key = b"Jefe";
    let msg = b"what do ya want for nothing?";
    let h: *mut gmcrypto_hmac_sm3_t = unsafe { gmcrypto_hmac_sm3_new(key.as_ptr(), key.len()) };
    assert!(!h.is_null());
    let mut tag = [0u8; 32];
    unsafe {
        // Feed in two chunks to exercise streaming.
        assert_eq!(gmcrypto_hmac_sm3_update(h, msg.as_ptr(), 5), GMCRYPTO_OK);
        assert_eq!(
            gmcrypto_hmac_sm3_update(h, msg[5..].as_ptr(), msg.len() - 5),
            GMCRYPTO_OK,
        );
        assert_eq!(gmcrypto_hmac_sm3_finalize(h, tag.as_mut_ptr()), GMCRYPTO_OK);
    }
    assert_eq!(tag, gmcrypto_core::hmac::hmac_sm3(key, msg));
}

#[test]
fn hmac_sm3_abort_after_update_and_free_null() {
    let key = b"test key";
    // SAFETY: Both slices live through their calls. The live handle
    // is freed exactly once, and the API also accepts a null pointer.
    unsafe {
        let h = gmcrypto_hmac_sm3_new(key.as_ptr(), key.len());
        assert!(!h.is_null());
        assert_eq!(gmcrypto_hmac_sm3_update(h, b"abc".as_ptr(), 3), GMCRYPTO_OK);
        gmcrypto_c::gmcrypto_hmac_sm3_free(h);
        gmcrypto_c::gmcrypto_hmac_sm3_free(ptr::null_mut());
    }
}

#[test]
fn hmac_sm3_verify_matches_core() {
    let key = [0x0bu8; 20];
    let msg = b"Hi There";
    let expected = gmcrypto_core::hmac::hmac_sm3(&key, msg);

    let h = unsafe { gmcrypto_hmac_sm3_new(key.as_ptr(), key.len()) };
    assert!(!h.is_null());
    unsafe {
        assert_eq!(
            gmcrypto_hmac_sm3_update(h, msg.as_ptr(), msg.len()),
            GMCRYPTO_OK
        );
        assert_eq!(
            gmcrypto_hmac_sm3_verify(h, expected.as_ptr()),
            GMCRYPTO_OK,
            "valid tag accepted",
        );
    }

    // And one that should fail.
    let mut wrong = expected;
    wrong[0] ^= 1;
    let h2 = unsafe { gmcrypto_hmac_sm3_new(key.as_ptr(), key.len()) };
    unsafe {
        assert_eq!(
            gmcrypto_hmac_sm3_update(h2, msg.as_ptr(), msg.len()),
            GMCRYPTO_OK
        );
        assert_eq!(
            gmcrypto_hmac_sm3_verify(h2, wrong.as_ptr()),
            GMCRYPTO_ERR,
            "wrong tag rejected",
        );
    }
}

#[test]
fn sm3_and_hmac_finalize_verify_consume_handle_on_null_output() {
    let sm3 = gmcrypto_sm3_new();
    assert!(!sm3.is_null());
    assert_eq!(
        unsafe { gmcrypto_sm3_finalize(sm3, ptr::null_mut()) },
        GMCRYPTO_ERR
    );

    let key = [0x11u8; 16];
    let mac_fin = unsafe { gmcrypto_hmac_sm3_new(key.as_ptr(), key.len()) };
    assert!(!mac_fin.is_null());
    assert_eq!(
        unsafe { gmcrypto_hmac_sm3_finalize(mac_fin, ptr::null_mut()) },
        GMCRYPTO_ERR
    );

    let mac_ver = unsafe { gmcrypto_hmac_sm3_new(key.as_ptr(), key.len()) };
    assert!(!mac_ver.is_null());
    assert_eq!(
        unsafe { gmcrypto_hmac_sm3_verify(mac_ver, ptr::null()) },
        GMCRYPTO_ERR
    );
}

// ============================================================
// PBKDF2-HMAC-SM3
// ============================================================

#[test]
fn pbkdf2_hmac_sm3_matches_core() {
    let pw = b"password";
    let salt = b"salt";
    let mut via_ffi = [0u8; 32];
    let mut via_core = [0u8; 32];
    let r = unsafe {
        gmcrypto_pbkdf2_hmac_sm3(
            pw.as_ptr(),
            pw.len(),
            salt.as_ptr(),
            salt.len(),
            4096,
            via_ffi.as_mut_ptr(),
            via_ffi.len(),
        )
    };
    assert_eq!(r, GMCRYPTO_OK);
    gmcrypto_core::kdf::pbkdf2_hmac_sm3(pw, salt, 4096, &mut via_core).unwrap();
    assert_eq!(via_ffi, via_core);
}

#[test]
fn pbkdf2_zero_iters_rejected() {
    let mut out = [0u8; 32];
    let r = unsafe {
        gmcrypto_pbkdf2_hmac_sm3(
            b"pw".as_ptr(),
            2,
            b"salt".as_ptr(),
            4,
            0, // iterations == 0 → Failed per the failure-mode invariant
            out.as_mut_ptr(),
            out.len(),
        )
    };
    assert_eq!(r, GMCRYPTO_ERR);
}

// ============================================================
// HKDF-SM3 (v1.19 Q19.1)
// ============================================================

#[test]
fn hkdf_sm3_openssl_kats_basic_and_long() {
    // OpenSSL-validated RFC 5869 A.1 shape.
    let ikm = [0x0bu8; 22];
    let salt = hex!("000102030405060708090a0b0c");
    let info = hex!("f0f1f2f3f4f5f6f7f8f9");
    let expected_prk = hex!("e0d6f7b0bd056327b7659f1f39ad850561fbcf4fb10fb58e88eafa55cf7cd01e");
    let expected_okm = hex!(
        "c69fe91b7aaee2dd5718d72dcaee0cce93f1b8e41f792da51261b6a517e68b36ed2c595572b01dfa359b"
    );

    let mut prk = [0u8; 32];
    let rc = unsafe {
        gmcrypto_hkdf_sm3_extract(
            salt.as_ptr(),
            salt.len(),
            ikm.as_ptr(),
            ikm.len(),
            prk.as_mut_ptr(),
        )
    };
    assert_eq!(rc, GMCRYPTO_OK);
    assert_eq!(prk, expected_prk);
    assert_eq!(prk, gmcrypto_core::kdf::hkdf_sm3_extract(&salt, &ikm));

    let mut okm_expand = [0u8; 42];
    let rc = unsafe {
        gmcrypto_hkdf_sm3_expand(
            prk.as_ptr(),
            info.as_ptr(),
            info.len(),
            okm_expand.as_mut_ptr(),
            okm_expand.len(),
        )
    };
    assert_eq!(rc, GMCRYPTO_OK);
    assert_eq!(okm_expand, expected_okm);

    let mut okm_oneshot = [0u8; 42];
    let rc = unsafe {
        gmcrypto_hkdf_sm3(
            salt.as_ptr(),
            salt.len(),
            ikm.as_ptr(),
            ikm.len(),
            info.as_ptr(),
            info.len(),
            okm_oneshot.as_mut_ptr(),
            okm_oneshot.len(),
        )
    };
    assert_eq!(rc, GMCRYPTO_OK);
    assert_eq!(okm_oneshot, expected_okm);

    // OpenSSL-validated RFC 5869 A.2 shape (> 64-byte SM3 block size salt).
    let long_ikm: Vec<u8> = (0x00u8..=0x4f).collect();
    let long_salt: Vec<u8> = (0x60u8..=0xaf).collect();
    let long_info: Vec<u8> = (0xb0u8..=0xff).collect();
    let expected_long_prk =
        hex!("1a43a7fedb2d111eb33babd0d256c272aa3262cdb12e6b43d4321ae8888485d5");
    let expected_long_okm = hex!(
        "c1226236bbdefa7921f9febe27b864f33e449201b436d8844ea53f58170dd6426defbd22ed1f3c5960f35523e62e3b6c0d657f2c61893436f539013199bfaef25aafd1e7726ede927623a9f5cbb8885c7e5d"
    );
    let mut long_prk = [0u8; 32];
    assert_eq!(
        unsafe {
            gmcrypto_hkdf_sm3_extract(
                long_salt.as_ptr(),
                long_salt.len(),
                long_ikm.as_ptr(),
                long_ikm.len(),
                long_prk.as_mut_ptr(),
            )
        },
        GMCRYPTO_OK
    );
    assert_eq!(long_prk, expected_long_prk);
    let mut long_okm = [0u8; 82];
    assert_eq!(
        unsafe {
            gmcrypto_hkdf_sm3(
                long_salt.as_ptr(),
                long_salt.len(),
                long_ikm.as_ptr(),
                long_ikm.len(),
                long_info.as_ptr(),
                long_info.len(),
                long_okm.as_mut_ptr(),
                long_okm.len(),
            )
        },
        GMCRYPTO_OK
    );
    assert_eq!(long_okm, expected_long_okm);
}

#[test]
fn hkdf_sm3_openssl_kats_empty_salt_and_info() {
    // OpenSSL-validated empty salt and info — both (NULL, 0) and (non-null, 0)
    // must match 32 zero bytes for salt and empty slice for info.
    let ikm = [0x0bu8; 22];
    let expected_empty_salt_prk =
        hex!("004fc37143377d072d74e82ff480e8d7937ec607411bc1ec65dd34401871ff9c");
    let expected_empty_salt_okm = hex!(
        "c8c91a38ae2fb3b023a7c38ce9f0748f28230d59b6b950ba3ba949bf0d713a5774815778801741cb2034"
    );
    let empty_slice: [u8; 0] = [];
    let zero_salt = [0u8; 32];
    let mut prk_null = [0u8; 32];
    let mut prk_nonnull = [0u8; 32];
    let mut prk_zeros = [0u8; 32];
    assert_eq!(
        unsafe {
            gmcrypto_hkdf_sm3_extract(
                ptr::null(),
                0,
                ikm.as_ptr(),
                ikm.len(),
                prk_null.as_mut_ptr(),
            )
        },
        GMCRYPTO_OK
    );
    assert_eq!(
        unsafe {
            gmcrypto_hkdf_sm3_extract(
                empty_slice.as_ptr(),
                0,
                ikm.as_ptr(),
                ikm.len(),
                prk_nonnull.as_mut_ptr(),
            )
        },
        GMCRYPTO_OK
    );
    assert_eq!(
        unsafe {
            gmcrypto_hkdf_sm3_extract(
                zero_salt.as_ptr(),
                zero_salt.len(),
                ikm.as_ptr(),
                ikm.len(),
                prk_zeros.as_mut_ptr(),
            )
        },
        GMCRYPTO_OK
    );
    assert_eq!(prk_null, expected_empty_salt_prk);
    assert_eq!(prk_nonnull, expected_empty_salt_prk);
    assert_eq!(prk_zeros, expected_empty_salt_prk);

    let mut okm_null = [0u8; 42];
    let mut okm_nonnull = [0u8; 42];
    assert_eq!(
        unsafe {
            gmcrypto_hkdf_sm3(
                ptr::null(),
                0,
                ikm.as_ptr(),
                ikm.len(),
                ptr::null(),
                0,
                okm_null.as_mut_ptr(),
                okm_null.len(),
            )
        },
        GMCRYPTO_OK
    );
    assert_eq!(
        unsafe {
            gmcrypto_hkdf_sm3(
                empty_slice.as_ptr(),
                0,
                ikm.as_ptr(),
                ikm.len(),
                empty_slice.as_ptr(),
                0,
                okm_nonnull.as_mut_ptr(),
                okm_nonnull.len(),
            )
        },
        GMCRYPTO_OK
    );
    assert_eq!(okm_null, expected_empty_salt_okm);
    assert_eq!(okm_nonnull, expected_empty_salt_okm);
}

#[test]
fn hkdf_sm3_openssl_kats_empty_ikm() {
    // OpenSSL-validated empty IKM and all-empty inputs (NULL and non-null).
    let empty_slice: [u8; 0] = [];
    let expected_all_empty_prk =
        hex!("0d23f72ba15e9c189a879aefc70996b06091de6e64d31b7a84004356dd915261");
    let expected_all_empty_okm =
        hex!("6071f9176291908880772c097e692e360c53707af2773c845e123ead3b3fb4d7");
    let mut prk_all_empty = [0u8; 32];
    let mut okm_all_empty = [0u8; 32];
    assert_eq!(
        unsafe {
            gmcrypto_hkdf_sm3_extract(ptr::null(), 0, ptr::null(), 0, prk_all_empty.as_mut_ptr())
        },
        GMCRYPTO_OK
    );
    assert_eq!(prk_all_empty, expected_all_empty_prk);
    assert_eq!(
        unsafe {
            gmcrypto_hkdf_sm3(
                empty_slice.as_ptr(),
                0,
                empty_slice.as_ptr(),
                0,
                ptr::null(),
                0,
                okm_all_empty.as_mut_ptr(),
                okm_all_empty.len(),
            )
        },
        GMCRYPTO_OK
    );
    assert_eq!(okm_all_empty, expected_all_empty_okm);
}

#[test]
fn hkdf_sm3_length_boundaries_1_and_8160() {
    let ikm = [0x0bu8; 22];
    let salt = hex!("000102030405060708090a0b0c");
    let info = hex!("f0f1f2f3f4f5f6f7f8f9");
    let mut prk = [0u8; 32];
    assert_eq!(
        unsafe {
            gmcrypto_hkdf_sm3_extract(
                salt.as_ptr(),
                salt.len(),
                ikm.as_ptr(),
                ikm.len(),
                prk.as_mut_ptr(),
            )
        },
        GMCRYPTO_OK
    );

    // Output lengths 1 and 8160 (RFC 5869 maximum: 255 * 32).
    let mut out1_expand = [0u8; 1];
    let mut out1_oneshot = [0u8; 1];
    assert_eq!(
        unsafe {
            gmcrypto_hkdf_sm3_expand(
                prk.as_ptr(),
                info.as_ptr(),
                info.len(),
                out1_expand.as_mut_ptr(),
                1,
            )
        },
        GMCRYPTO_OK
    );
    assert_eq!(
        unsafe {
            gmcrypto_hkdf_sm3(
                salt.as_ptr(),
                salt.len(),
                ikm.as_ptr(),
                ikm.len(),
                info.as_ptr(),
                info.len(),
                out1_oneshot.as_mut_ptr(),
                1,
            )
        },
        GMCRYPTO_OK
    );
    assert_eq!(out1_expand, [0xc6]);
    assert_eq!(out1_oneshot, [0xc6]);

    let mut out_max_oneshot = vec![0u8; 8160];
    let mut out_max_expand = vec![0u8; 8160];
    assert_eq!(
        unsafe {
            gmcrypto_hkdf_sm3(
                salt.as_ptr(),
                salt.len(),
                ikm.as_ptr(),
                ikm.len(),
                info.as_ptr(),
                info.len(),
                out_max_oneshot.as_mut_ptr(),
                out_max_oneshot.len(),
            )
        },
        GMCRYPTO_OK
    );
    assert_eq!(
        unsafe {
            gmcrypto_hkdf_sm3_expand(
                prk.as_ptr(),
                info.as_ptr(),
                info.len(),
                out_max_expand.as_mut_ptr(),
                out_max_expand.len(),
            )
        },
        GMCRYPTO_OK
    );
    assert_eq!(out_max_expand, out_max_oneshot);
    assert_eq!(
        gmcrypto_core::sm3::hash(&out_max_oneshot),
        hex!("d298439103e24c9d568bceb921082c55ae96691a2df2ad5dcc729e2418d26185")
    );
}

#[test]
fn hkdf_sm3_invalid_lengths_leave_sentinel_untouched() {
    let ikm = [0x0bu8; 22];
    let salt = hex!("000102030405060708090a0b0c");
    let info = hex!("f0f1f2f3f4f5f6f7f8f9");
    let mut prk = [0u8; 32];
    assert_eq!(
        unsafe {
            gmcrypto_hkdf_sm3_extract(
                salt.as_ptr(),
                salt.len(),
                ikm.as_ptr(),
                ikm.len(),
                prk.as_mut_ptr(),
            )
        },
        GMCRYPTO_OK
    );

    // Rejected lengths (0 and 8161) must return GMCRYPTO_ERR and leave valid
    // caller buffers untouched.
    let mut sentinel_zero = [0xA5u8; 16];
    assert_eq!(
        unsafe {
            gmcrypto_hkdf_sm3_expand(
                prk.as_ptr(),
                info.as_ptr(),
                info.len(),
                sentinel_zero.as_mut_ptr(),
                0,
            )
        },
        GMCRYPTO_ERR
    );
    assert!(sentinel_zero.iter().all(|&b| b == 0xA5));
    assert_eq!(
        unsafe {
            gmcrypto_hkdf_sm3(
                salt.as_ptr(),
                salt.len(),
                ikm.as_ptr(),
                ikm.len(),
                info.as_ptr(),
                info.len(),
                sentinel_zero.as_mut_ptr(),
                0,
            )
        },
        GMCRYPTO_ERR
    );
    assert!(sentinel_zero.iter().all(|&b| b == 0xA5));

    let mut sentinel_over = vec![0xA5u8; 8161];
    assert_eq!(
        unsafe {
            gmcrypto_hkdf_sm3_expand(
                prk.as_ptr(),
                info.as_ptr(),
                info.len(),
                sentinel_over.as_mut_ptr(),
                8161,
            )
        },
        GMCRYPTO_ERR
    );
    assert!(sentinel_over.iter().all(|&b| b == 0xA5));
    assert_eq!(
        unsafe {
            gmcrypto_hkdf_sm3(
                salt.as_ptr(),
                salt.len(),
                ikm.as_ptr(),
                ikm.len(),
                info.as_ptr(),
                info.len(),
                sentinel_over.as_mut_ptr(),
                8161,
            )
        },
        GMCRYPTO_ERR
    );
    assert!(sentinel_over.iter().all(|&b| b == 0xA5));
}

#[test]
fn hkdf_sm3_null_args_rejected() {
    let mut prk = [0u8; 32];
    let mut out = [0u8; 32];
    unsafe {
        assert_eq!(
            gmcrypto_hkdf_sm3_extract(ptr::null(), 1, b"ikm".as_ptr(), 3, prk.as_mut_ptr()),
            GMCRYPTO_ERR
        );
        assert_eq!(
            gmcrypto_hkdf_sm3_extract(b"salt".as_ptr(), 4, ptr::null(), 1, prk.as_mut_ptr()),
            GMCRYPTO_ERR
        );
        assert_eq!(
            gmcrypto_hkdf_sm3_extract(b"salt".as_ptr(), 4, b"ikm".as_ptr(), 3, ptr::null_mut()),
            GMCRYPTO_ERR
        );
        assert_eq!(
            gmcrypto_hkdf_sm3_expand(ptr::null(), b"info".as_ptr(), 4, out.as_mut_ptr(), 32),
            GMCRYPTO_ERR
        );
        assert_eq!(
            gmcrypto_hkdf_sm3_expand(prk.as_ptr(), ptr::null(), 1, out.as_mut_ptr(), 32),
            GMCRYPTO_ERR
        );
        assert_eq!(
            gmcrypto_hkdf_sm3_expand(prk.as_ptr(), b"info".as_ptr(), 4, ptr::null_mut(), 32),
            GMCRYPTO_ERR
        );
        assert_eq!(
            gmcrypto_hkdf_sm3(
                ptr::null(),
                1,
                b"ikm".as_ptr(),
                3,
                b"info".as_ptr(),
                4,
                out.as_mut_ptr(),
                32
            ),
            GMCRYPTO_ERR
        );
        assert_eq!(
            gmcrypto_hkdf_sm3(
                b"salt".as_ptr(),
                4,
                ptr::null(),
                1,
                b"info".as_ptr(),
                4,
                out.as_mut_ptr(),
                32
            ),
            GMCRYPTO_ERR
        );
        assert_eq!(
            gmcrypto_hkdf_sm3(
                b"salt".as_ptr(),
                4,
                b"ikm".as_ptr(),
                3,
                ptr::null(),
                1,
                out.as_mut_ptr(),
                32
            ),
            GMCRYPTO_ERR
        );
        assert_eq!(
            gmcrypto_hkdf_sm3(
                b"salt".as_ptr(),
                4,
                b"ikm".as_ptr(),
                3,
                b"info".as_ptr(),
                4,
                ptr::null_mut(),
                32
            ),
            GMCRYPTO_ERR
        );
    }
}

// ============================================================
// SM4 single-block + CBC
// ============================================================

#[test]
fn sm4_single_block_matches_core() {
    let key = hex!("0123456789abcdeffedcba9876543210");
    let pt = hex!("0123456789abcdeffedcba9876543210");
    let expected_ct = hex!("681edf34d206965e86b3e94f536e4246");

    let cipher: *mut gmcrypto_sm4_t = unsafe { gmcrypto_sm4_new(key.as_ptr()) };
    assert!(!cipher.is_null());
    let mut buf = pt;
    unsafe {
        assert_eq!(
            gmcrypto_sm4_encrypt_block(cipher, buf.as_mut_ptr()),
            GMCRYPTO_OK
        );
    }
    assert_eq!(buf, expected_ct);
    // Decrypt round-trip.
    unsafe {
        assert_eq!(
            gmcrypto_sm4_decrypt_block(cipher, buf.as_mut_ptr()),
            GMCRYPTO_OK
        );
    }
    assert_eq!(buf, pt);
    unsafe { gmcrypto_sm4_free(cipher) };
}

#[test]
fn sm4_cbc_round_trip() {
    let key = [0x42u8; 16];
    let iv = [0x37u8; 16];
    let pt = b"the quick brown fox jumps over"; // 30 bytes
    let mut ct = vec![0u8; 64]; // capacity > pt + padding
    let mut actual = 0usize;
    let r = unsafe {
        gmcrypto_sm4_cbc_encrypt(
            key.as_ptr(),
            iv.as_ptr(),
            pt.as_ptr(),
            pt.len(),
            ct.as_mut_ptr(),
            ct.len(),
            &mut actual,
        )
    };
    assert_eq!(r, GMCRYPTO_OK);
    // 30 bytes → 32 bytes after PKCS#7 pad.
    assert_eq!(actual, 32);
    ct.truncate(actual);

    // Compare with the core API directly.
    let core_ct = gmcrypto_core::sm4::mode_cbc::encrypt(&key, &iv, pt);
    assert_eq!(ct, core_ct);

    // Round-trip decrypt.
    let mut pt_back = vec![0u8; 64];
    let mut actual_pt = 0usize;
    let r = unsafe {
        gmcrypto_sm4_cbc_decrypt(
            key.as_ptr(),
            iv.as_ptr(),
            ct.as_ptr(),
            ct.len(),
            pt_back.as_mut_ptr(),
            pt_back.len(),
            &mut actual_pt,
        )
    };
    assert_eq!(r, GMCRYPTO_OK);
    assert_eq!(actual_pt, pt.len());
    pt_back.truncate(actual_pt);
    assert_eq!(pt_back.as_slice(), pt.as_slice());
}

#[test]
fn sm4_cbc_too_small_buffer_returns_required_len() {
    let key = [0u8; 16];
    let iv = [0u8; 16];
    let pt = [0u8; 100]; // → 112 bytes after pad
    let mut out = [0u8; 16]; // too small
    let mut actual = 0usize;
    let r = unsafe {
        gmcrypto_sm4_cbc_encrypt(
            key.as_ptr(),
            iv.as_ptr(),
            pt.as_ptr(),
            pt.len(),
            out.as_mut_ptr(),
            out.len(),
            &mut actual,
        )
    };
    assert_eq!(r, GMCRYPTO_ERR);
    assert_eq!(actual, 112, "required length reported");
}

// ============================================================
// SM4-CBC streaming (v0.5 W1)
// ============================================================

/// Helper: streaming-encrypt `pt` in `chunks` chunks via the FFI.
/// Returns the ciphertext.
fn ffi_stream_encrypt(key: &[u8; 16], iv: &[u8; 16], pt: &[u8], chunk_size: usize) -> Vec<u8> {
    let enc: *mut gmcrypto_sm4_cbc_encryptor_t =
        unsafe { gmcrypto_sm4_cbc_encryptor_new(key.as_ptr(), iv.as_ptr()) };
    assert!(!enc.is_null());

    let mut ciphertext = Vec::new();
    let mut offset = 0;
    while offset < pt.len() {
        let take = chunk_size.min(pt.len() - offset);
        let chunk = &pt[offset..offset + take];
        // Per the contract, cap = chunk.len() + 16 upper-bounds emit.
        let mut buf = vec![0u8; chunk.len() + 16];
        let mut actual = 0usize;
        let rc = unsafe {
            gmcrypto_sm4_cbc_encryptor_update(
                enc,
                chunk.as_ptr(),
                chunk.len(),
                buf.as_mut_ptr(),
                buf.len(),
                &mut actual,
            )
        };
        assert_eq!(rc, GMCRYPTO_OK);
        buf.truncate(actual);
        ciphertext.extend_from_slice(&buf);
        offset += take;
    }

    // finalize emits exactly one block (the padded trailing block).
    let mut final_buf = [0u8; 16];
    let mut final_actual = 0usize;
    let rc = unsafe {
        gmcrypto_sm4_cbc_encryptor_finalize(
            enc,
            final_buf.as_mut_ptr(),
            final_buf.len(),
            &mut final_actual,
        )
    };
    assert_eq!(rc, GMCRYPTO_OK);
    assert_eq!(final_actual, 16);
    ciphertext.extend_from_slice(&final_buf);
    // enc is freed by finalize — do NOT call _free.
    ciphertext
}

/// Helper: streaming-decrypt `ct` in `chunks` chunks via the FFI.
/// Returns `Some(plaintext)` on success, `None` on any failure.
fn ffi_stream_decrypt(
    key: &[u8; 16],
    iv: &[u8; 16],
    ct: &[u8],
    chunk_size: usize,
) -> Option<Vec<u8>> {
    let dec: *mut gmcrypto_sm4_cbc_decryptor_t =
        unsafe { gmcrypto_sm4_cbc_decryptor_new(key.as_ptr(), iv.as_ptr()) };
    if dec.is_null() {
        return None;
    }

    let mut plaintext = Vec::new();
    let mut offset = 0;
    while offset < ct.len() {
        let take = chunk_size.min(ct.len() - offset);
        let chunk = &ct[offset..offset + take];
        let mut buf = vec![0u8; chunk.len() + 16];
        let mut actual = 0usize;
        let rc = unsafe {
            gmcrypto_sm4_cbc_decryptor_update(
                dec,
                chunk.as_ptr(),
                chunk.len(),
                buf.as_mut_ptr(),
                buf.len(),
                &mut actual,
            )
        };
        if rc != GMCRYPTO_OK {
            unsafe { gmcrypto_sm4_cbc_decryptor_free(dec) };
            return None;
        }
        buf.truncate(actual);
        plaintext.extend_from_slice(&buf);
        offset += take;
    }

    // finalize emits at most 16 bytes (the strip of the held-back block).
    let mut final_buf = [0u8; 16];
    let mut final_actual = 0usize;
    let rc = unsafe {
        gmcrypto_sm4_cbc_decryptor_finalize(
            dec,
            final_buf.as_mut_ptr(),
            final_buf.len(),
            &mut final_actual,
        )
    };
    // dec is freed by finalize regardless of success — do NOT call _free.
    if rc != GMCRYPTO_OK {
        return None;
    }
    plaintext.extend_from_slice(&final_buf[..final_actual]);
    Some(plaintext)
}

#[test]
fn sm4_cbc_streaming_encrypt_matches_single_shot() {
    let key = [0x42u8; 16];
    let iv = [0x37u8; 16];
    let pt = b"the quick brown fox jumps over the lazy dog";

    // Single-shot (golden).
    let golden = gmcrypto_core::sm4::mode_cbc::encrypt(&key, &iv, pt);

    // Streaming with chunk_size=7 (deliberately non-multiple of 16 to
    // exercise the partial-block buffer path).
    let streamed = ffi_stream_encrypt(&key, &iv, pt, 7);
    assert_eq!(streamed, golden, "streaming encrypt matches single-shot");
}

#[test]
fn sm4_cbc_streaming_decrypt_matches_single_shot() {
    let key = [0x42u8; 16];
    let iv = [0x37u8; 16];
    let pt = b"the quick brown fox jumps over the lazy dog";
    let ct = gmcrypto_core::sm4::mode_cbc::encrypt(&key, &iv, pt);

    let streamed = ffi_stream_decrypt(&key, &iv, &ct, 5).expect("decrypt ok");
    assert_eq!(streamed, pt, "streaming decrypt matches plaintext");
}

#[test]
fn sm4_cbc_streaming_chunk_boundary_invariance() {
    let key = [0x11u8; 16];
    let iv = [0x22u8; 16];
    // 100 bytes — exercises 6 full blocks plus a 4-byte trailing
    // partial.
    let pt: Vec<u8> = (0u8..100).collect();
    let golden = gmcrypto_core::sm4::mode_cbc::encrypt(&key, &iv, &pt);

    // Try a sweep of chunk sizes; every one must match the single-shot
    // result byte-for-byte.
    for chunk in [1usize, 2, 5, 13, 15, 16, 17, 31, 32, 33, 100] {
        let streamed = ffi_stream_encrypt(&key, &iv, &pt, chunk);
        assert_eq!(
            streamed, golden,
            "chunk size {chunk} should yield identical ciphertext"
        );
    }
}

#[test]
fn sm4_cbc_streaming_round_trip_chunk_boundary_invariance() {
    let key = [0x9bu8; 16];
    let iv = [0xa7u8; 16];
    let pt: Vec<u8> = (0u8..=255).collect(); // 256 bytes = 16 full blocks
    let ct = gmcrypto_core::sm4::mode_cbc::encrypt(&key, &iv, &pt);

    for chunk in [1usize, 7, 16, 17, 64, 256] {
        let plaintext = ffi_stream_decrypt(&key, &iv, &ct, chunk).expect("decrypt ok");
        assert_eq!(plaintext, pt, "chunk size {chunk} must round-trip cleanly");
    }
}

#[test]
fn sm4_cbc_streaming_decrypt_rejects_truncated() {
    let key = [0u8; 16];
    let iv = [0u8; 16];
    // 7 bytes of "ciphertext" — not a multiple of 16. Finalize MUST
    // reject (single GMCRYPTO_ERR, no plaintext leak).
    let bogus_ct = [0x00u8; 7];
    let res = ffi_stream_decrypt(&key, &iv, &bogus_ct, 7);
    assert!(res.is_none(), "truncated input must collapse to None");
}

#[test]
fn sm4_cbc_streaming_decrypt_rejects_bad_padding() {
    let key = [0x55u8; 16];
    let iv = [0x66u8; 16];
    // Construct a valid 32-byte ciphertext, then flip the last byte
    // (corrupts the PKCS#7 padding-strip's pad-len byte).
    let pt = b"sixteen-bytes ok";
    let mut ct = gmcrypto_core::sm4::mode_cbc::encrypt(&key, &iv, pt);
    let last = ct.len() - 1;
    ct[last] ^= 0x80;
    let res = ffi_stream_decrypt(&key, &iv, &ct, 16);
    assert!(res.is_none(), "bad padding must collapse to None");
}

#[test]
fn sm4_cbc_streaming_abort_live_handles() {
    let key = [0x11u8; 16];
    let iv = [0x22u8; 16];
    // SAFETY: The constructor inputs are 16 bytes each. Neither
    // handle has been finalized, so the caller still owns both.
    unsafe {
        let enc = gmcrypto_sm4_cbc_encryptor_new(key.as_ptr(), iv.as_ptr());
        assert!(!enc.is_null());
        gmcrypto_sm4_cbc_encryptor_free(enc);
        let dec = gmcrypto_sm4_cbc_decryptor_new(key.as_ptr(), iv.as_ptr());
        assert!(!dec.is_null());
        gmcrypto_sm4_cbc_decryptor_free(dec);
    }
}

#[test]
fn sm4_cbc_streaming_free_null_is_noop() {
    // Both free fns accept NULL — must not crash.
    unsafe { gmcrypto_sm4_cbc_encryptor_free(ptr::null_mut()) };
    unsafe { gmcrypto_sm4_cbc_decryptor_free(ptr::null_mut()) };
}

// ============================================================
// SM4-CTR — single-shot + streaming (v1.19)
// ============================================================

unsafe fn sm4_ctr_stream_run(
    key: &[u8; 16],
    iv: &[u8; 16],
    input: &[u8],
    chunks: &[usize],
) -> Vec<u8> {
    let cipher: *mut gmcrypto_sm4_ctr_cipher_t =
        unsafe { gmcrypto_sm4_ctr_cipher_new(key.as_ptr(), iv.as_ptr()) };
    assert!(!cipher.is_null());
    let mut out = Vec::with_capacity(input.len());
    let mut offset = 0usize;
    let mut step_idx = 0usize;
    while offset < input.len() {
        let take = chunks[step_idx % chunks.len()].min(input.len() - offset);
        let mut buf = vec![0u8; take];
        let mut actual = 0usize;
        assert_eq!(
            unsafe {
                gmcrypto_sm4_ctr_cipher_update(
                    cipher,
                    input[offset..].as_ptr(),
                    take,
                    buf.as_mut_ptr(),
                    buf.len(),
                    &mut actual,
                )
            },
            GMCRYPTO_OK
        );
        assert_eq!(actual, take);
        out.extend_from_slice(&buf);
        offset += take;
        step_idx += 1;
    }
    unsafe { gmcrypto_sm4_ctr_cipher_free(cipher) };
    out
}

fn ecb_ctr_reference(key: &[u8; 16], iv: &[u8; 16], input: &[u8]) -> Vec<u8> {
    let ecb = unsafe { gmcrypto_sm4_new(key.as_ptr()) };
    assert!(!ecb.is_null());
    let mut ctr = *iv;
    let mut out = vec![0u8; input.len()];
    for (idx, chunk) in out.chunks_mut(16).enumerate() {
        let mut ks = ctr;
        assert_eq!(
            unsafe { gmcrypto_sm4_encrypt_block(ecb, ks.as_mut_ptr()) },
            GMCRYPTO_OK
        );
        let src_chunk = &input[idx * 16..idx * 16 + chunk.len()];
        for (dst, (p, k)) in chunk.iter_mut().zip(src_chunk.iter().zip(ks.iter())) {
            *dst = p ^ k;
        }
        for b in ctr.iter_mut().rev() {
            let (next, carry) = b.overflowing_add(1);
            *b = next;
            if !carry {
                break;
            }
        }
    }
    unsafe { gmcrypto_sm4_free(ecb) };
    out
}

#[test]
fn sm4_ctr_oneshot_and_streaming_match_ecb_and_gmssl_kats() {
    let gbt_key = hex!("0123456789abcdeffedcba9876543210");
    let iv_zero = [0u8; 16];
    let pt: Vec<u8> = (0u8..53).collect();
    let expected = ecb_ctr_reference(&gbt_key, &iv_zero, &pt);

    let mut ct = vec![0u8; pt.len()];
    let mut ct_len = 0usize;
    assert_eq!(
        unsafe {
            gmcrypto_sm4_ctr_encrypt(
                gbt_key.as_ptr(),
                iv_zero.as_ptr(),
                pt.as_ptr(),
                pt.len(),
                ct.as_mut_ptr(),
                ct.len(),
                &mut ct_len,
            )
        },
        GMCRYPTO_OK
    );
    assert_eq!(ct_len, pt.len());
    assert_eq!(ct, expected);

    let mut dec = vec![0u8; pt.len()];
    let mut dec_len = 0usize;
    assert_eq!(
        unsafe {
            gmcrypto_sm4_ctr_decrypt(
                gbt_key.as_ptr(),
                iv_zero.as_ptr(),
                ct.as_ptr(),
                ct.len(),
                dec.as_mut_ptr(),
                dec.len(),
                &mut dec_len,
            )
        },
        GMCRYPTO_OK
    );
    assert_eq!(dec_len, pt.len());
    assert_eq!(dec, pt);

    // Pinned GmSSL 3.2.0 `sm4_ctr` ciphertext vector (enc + dec + streaming).
    let gm_key = [0xABu8; 16];
    let gm_iv = [0xCDu8; 16];
    let gm_pt = b"v0.7 W2 SM4-CTR cross-validation, partial-block tail xyz";
    let gm_expected = hex!(
        "841ef0e2abdb3ccfab937e471261ddbb12722aa11d36b2f6eed1e409a11b84ef"
        "b93bd4b7fa094fb3f8c737be2848326763164c3fabf8f6a1"
    );
    let streamed_ct = unsafe { sm4_ctr_stream_run(&gm_key, &gm_iv, gm_pt, &[7, 16, 1, 13]) };
    assert_eq!(streamed_ct.as_slice(), gm_expected.as_slice());
    let streamed_pt = unsafe { sm4_ctr_stream_run(&gm_key, &gm_iv, &streamed_ct, &[3, 17]) };
    assert_eq!(streamed_pt.as_slice(), gm_pt.as_slice());
}

#[test]
fn sm4_ctr_zero_length_and_block_boundary_splits() {
    let key = [0x24u8; 16];
    let iv = [0x99u8; 16];
    let empty: [u8; 0] = [];
    let mut actual = 77usize;

    assert_eq!(
        unsafe {
            gmcrypto_sm4_ctr_encrypt(
                key.as_ptr(),
                iv.as_ptr(),
                ptr::null(),
                0,
                ptr::null_mut(),
                0,
                &mut actual,
            )
        },
        GMCRYPTO_OK
    );
    assert_eq!(actual, 0);
    assert_eq!(
        unsafe {
            gmcrypto_sm4_ctr_decrypt(
                key.as_ptr(),
                iv.as_ptr(),
                empty.as_ptr(),
                0,
                empty.as_ptr().cast_mut(),
                0,
                &mut actual,
            )
        },
        GMCRYPTO_OK
    );
    assert_eq!(actual, 0);

    let pt: Vec<u8> = (0u8..100).collect();
    let expected = gmcrypto_core::sm4::mode_ctr::encrypt(&key, &iv, &pt);

    let cipher = unsafe { gmcrypto_sm4_ctr_cipher_new(key.as_ptr(), iv.as_ptr()) };
    assert!(!cipher.is_null());
    actual = 99;
    assert_eq!(
        unsafe {
            gmcrypto_sm4_ctr_cipher_update(cipher, ptr::null(), 0, ptr::null_mut(), 0, &mut actual)
        },
        GMCRYPTO_OK
    );
    assert_eq!(actual, 0);
    unsafe { gmcrypto_sm4_ctr_cipher_free(cipher) };

    for split in [1usize, 15, 16, 17, 31, 32, 33, 48, 100] {
        let ct = unsafe { sm4_ctr_stream_run(&key, &iv, &pt, &[split]) };
        assert_eq!(ct, expected, "encrypt mismatch at chunk {split}");
        let dec = unsafe { sm4_ctr_stream_run(&key, &iv, &ct, &[split]) };
        assert_eq!(dec, pt, "decrypt mismatch at chunk {split}");
    }
    assert_eq!(
        unsafe { sm4_ctr_stream_run(&key, &iv, &pt, &[1, 3, 5, 7, 13, 17, 31]) },
        expected
    );
}

#[test]
fn sm4_ctr_counter_carry_32bit_and_full_width_wrap() {
    let key = hex!("fedcba98765432100123456789abcdef");
    let data = vec![0x5Au8; 64];

    // Crosses 32-bit boundary: ..._0000_0000_ffff_fffe -> +1 -> +2 (carry into byte 11).
    let iv_carry32 = hex!("000000000000000000000000fffffffe");
    let expected_carry32 = ecb_ctr_reference(&key, &iv_carry32, &data);
    let mut oneshot = vec![0u8; 64];
    let mut actual = 0usize;
    assert_eq!(
        unsafe {
            gmcrypto_sm4_ctr_encrypt(
                key.as_ptr(),
                iv_carry32.as_ptr(),
                data.as_ptr(),
                data.len(),
                oneshot.as_mut_ptr(),
                oneshot.len(),
                &mut actual,
            )
        },
        GMCRYPTO_OK
    );
    assert_eq!(oneshot, expected_carry32);
    assert_eq!(
        unsafe { sm4_ctr_stream_run(&key, &iv_carry32, &data, &[15, 17, 16, 16]) },
        expected_carry32
    );

    // Full-width 2^128 wrap: ff..ff -> 00..00 -> 00..01.
    let iv_wrap = [0xFFu8; 16];
    let expected_wrap = ecb_ctr_reference(&key, &iv_wrap, &data);
    assert_eq!(
        unsafe { sm4_ctr_stream_run(&key, &iv_wrap, &data, &[5, 27, 32]) },
        expected_wrap
    );
    assert_eq!(
        unsafe { sm4_ctr_stream_run(&key, &iv_wrap, &expected_wrap, &[11, 21, 32]) },
        data
    );
}

unsafe fn ctr_update_ok(cipher: *mut gmcrypto_sm4_ctr_cipher_t, data: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; data.len()];
    let mut n = 0usize;
    assert_eq!(
        unsafe {
            gmcrypto_sm4_ctr_cipher_update(
                cipher,
                data.as_ptr(),
                data.len(),
                out.as_mut_ptr(),
                out.len(),
                &mut n,
            )
        },
        GMCRYPTO_OK
    );
    assert_eq!(n, data.len());
    out
}

#[test]
fn sm4_ctr_mid_block_error_recovery_and_short_buffer_sentinel() {
    let key = [0x13u8; 16];
    let iv = [0x37u8; 16];
    let cipher = unsafe { gmcrypto_sm4_ctr_cipher_new(key.as_ptr(), iv.as_ptr()) };
    let ref_cipher = unsafe { gmcrypto_sm4_ctr_cipher_new(key.as_ptr(), iv.as_ptr()) };
    assert!(!cipher.is_null() && !ref_cipher.is_null());

    // Advance 5 bytes so leftover_pos == 5 mid-block.
    let head = [0x11u8; 5];
    let _ = unsafe { ctr_update_ok(cipher, &head) };
    let _ = unsafe { ctr_update_ok(ref_cipher, &head) };

    let tail: Vec<u8> = (0u8..27).collect();
    let follow: Vec<u8> = (100u8..120).collect();
    let ref_tail = unsafe { ctr_update_ok(ref_cipher, &tail) };
    let ref_follow = unsafe { ctr_update_ok(ref_cipher, &follow) };

    let mut n = 0usize;
    // 1) Null `out` on nonempty input -> GMCRYPTO_ERR.
    assert_eq!(
        unsafe {
            gmcrypto_sm4_ctr_cipher_update(cipher, tail.as_ptr(), 27, ptr::null_mut(), 64, &mut n)
        },
        GMCRYPTO_ERR
    );
    // 2) Null `out_actual_len` -> GMCRYPTO_ERR.
    let mut tmp = [0u8; 27];
    assert_eq!(
        unsafe {
            gmcrypto_sm4_ctr_cipher_update(
                cipher,
                tail.as_ptr(),
                27,
                tmp.as_mut_ptr(),
                27,
                ptr::null_mut(),
            )
        },
        GMCRYPTO_ERR
    );
    // 3) Short buffer -> reports 27, sentinel untouched, leftover + counter preserved.
    let mut sentinel = [0xA5u8; 10];
    n = 0;
    assert_eq!(
        unsafe {
            gmcrypto_sm4_ctr_cipher_update(
                cipher,
                tail.as_ptr(),
                27,
                sentinel.as_mut_ptr(),
                sentinel.len(),
                &mut n,
            )
        },
        GMCRYPTO_ERR
    );
    assert_eq!(n, 27);
    assert_eq!(sentinel, [0xA5u8; 10]);

    // Valid retry must match uninterrupted reference byte-for-byte.
    assert_eq!(unsafe { ctr_update_ok(cipher, &tail) }, ref_tail);
    assert_eq!(unsafe { ctr_update_ok(cipher, &follow) }, ref_follow);

    unsafe {
        gmcrypto_sm4_ctr_cipher_free(cipher);
        gmcrypto_sm4_ctr_cipher_free(ref_cipher);
    }
}

#[test]
fn sm4_ctr_null_rejections_short_oneshot_and_free_null() {
    let key = [0u8; 16];
    let iv = [0u8; 16];
    let pt = [1u8; 20];
    let mut out = [0x5Au8; 8];
    let mut actual = 0usize;

    unsafe { gmcrypto_sm4_ctr_cipher_free(ptr::null_mut()) };
    assert!(unsafe { gmcrypto_sm4_ctr_cipher_new(ptr::null(), iv.as_ptr()) }.is_null());
    assert!(unsafe { gmcrypto_sm4_ctr_cipher_new(key.as_ptr(), ptr::null()) }.is_null());
    assert_eq!(
        unsafe {
            gmcrypto_sm4_ctr_cipher_update(
                ptr::null_mut(),
                pt.as_ptr(),
                4,
                out.as_mut_ptr(),
                8,
                &mut actual,
            )
        },
        GMCRYPTO_ERR
    );
    assert_eq!(
        unsafe {
            gmcrypto_sm4_ctr_encrypt(
                ptr::null(),
                iv.as_ptr(),
                pt.as_ptr(),
                20,
                out.as_mut_ptr(),
                8,
                &mut actual,
            )
        },
        GMCRYPTO_ERR
    );
    assert_eq!(
        unsafe {
            gmcrypto_sm4_ctr_encrypt(
                key.as_ptr(),
                ptr::null(),
                pt.as_ptr(),
                20,
                out.as_mut_ptr(),
                8,
                &mut actual,
            )
        },
        GMCRYPTO_ERR
    );
    assert_eq!(
        unsafe {
            gmcrypto_sm4_ctr_encrypt(
                key.as_ptr(),
                iv.as_ptr(),
                ptr::null(),
                1,
                out.as_mut_ptr(),
                8,
                &mut actual,
            )
        },
        GMCRYPTO_ERR
    );
    assert_eq!(
        unsafe {
            gmcrypto_sm4_ctr_encrypt(
                key.as_ptr(),
                iv.as_ptr(),
                pt.as_ptr(),
                20,
                out.as_mut_ptr(),
                out.len(),
                &mut actual,
            )
        },
        GMCRYPTO_ERR
    );
    assert_eq!(actual, 20);
    assert_eq!(out, [0x5Au8; 8]);
    assert_eq!(
        unsafe {
            gmcrypto_sm4_ctr_decrypt(
                key.as_ptr(),
                iv.as_ptr(),
                pt.as_ptr(),
                20,
                ptr::null_mut(),
                64,
                &mut actual,
            )
        },
        GMCRYPTO_ERR
    );
}

// ============================================================
// SM2 keys + sign / verify
// ============================================================

fn fresh_sm2_keys() -> (*mut gmcrypto_sm2_privkey_t, *mut gmcrypto_sm2_pubkey_t) {
    use gmcrypto_core::sm2::Sm2PrivateKey;

    // v0.5 W5 — `Sm2PrivateKey::new(U256)` renamed to `from_scalar` and
    // gated behind `crypto-bigint-scalar`. The c_smoke test uses the
    // always-on `from_bytes_be` constructor instead.
    let d_be: [u8; 32] = hex!("3945208F7B2144B13F36E38AC6D39F95889393692860B51A42FB81EF4DF7C5B8");
    let key = Sm2PrivateKey::from_bytes_be(&d_be).expect("valid d");
    let scalar_bytes: [u8; 32] = key.to_bytes_be();
    let pub_bytes: [u8; 65] = key.public_key().to_sec1_uncompressed();

    let priv_ptr = unsafe { gmcrypto_sm2_privkey_new(scalar_bytes.as_ptr()) };
    let pub_ptr = unsafe { gmcrypto_sm2_pubkey_new(pub_bytes.as_ptr()) };
    assert!(!priv_ptr.is_null());
    assert!(!pub_ptr.is_null());
    (priv_ptr, pub_ptr)
}

#[test]
fn sm2_key_roundtrip_through_ffi() {
    let (priv_ptr, pub_ptr) = fresh_sm2_keys();
    let mut priv_bytes = [0u8; GMCRYPTO_SM2_SCALAR_SIZE];
    let mut pub_bytes = [0u8; GMCRYPTO_SM2_SEC1_UNCOMPRESSED_SIZE];
    unsafe {
        assert_eq!(
            gmcrypto_sm2_privkey_to_sec1_be(priv_ptr, priv_bytes.as_mut_ptr()),
            GMCRYPTO_OK
        );
        assert_eq!(
            gmcrypto_sm2_pubkey_to_sec1_uncompressed(pub_ptr, pub_bytes.as_mut_ptr()),
            GMCRYPTO_OK
        );
        gmcrypto_sm2_privkey_free(priv_ptr);
        gmcrypto_sm2_pubkey_free(pub_ptr);
    }
    // Re-import via the same bytes; should succeed and produce the same export.
    let priv2 = unsafe { gmcrypto_sm2_privkey_new(priv_bytes.as_ptr()) };
    let pub2 = unsafe { gmcrypto_sm2_pubkey_new(pub_bytes.as_ptr()) };
    assert!(!priv2.is_null() && !pub2.is_null());
    let mut priv2_bytes = [0u8; GMCRYPTO_SM2_SCALAR_SIZE];
    let mut pub2_bytes = [0u8; GMCRYPTO_SM2_SEC1_UNCOMPRESSED_SIZE];
    unsafe {
        gmcrypto_sm2_privkey_to_sec1_be(priv2, priv2_bytes.as_mut_ptr());
        gmcrypto_sm2_pubkey_to_sec1_uncompressed(pub2, pub2_bytes.as_mut_ptr());
        gmcrypto_sm2_privkey_free(priv2);
        gmcrypto_sm2_pubkey_free(pub2);
    }
    assert_eq!(priv_bytes, priv2_bytes);
    assert_eq!(pub_bytes, pub2_bytes);
}

#[test]
fn sm2_sign_verify_round_trip_via_ffi() {
    let (priv_ptr, pub_ptr) = fresh_sm2_keys();
    let msg = b"the quick brown fox jumps over the lazy dog";
    let mut sig = vec![0u8; 128]; // generous capacity
    let mut sig_len = 0usize;
    let r = unsafe {
        gmcrypto_sm2_sign(
            priv_ptr,
            ptr::null(),
            0, // use DEFAULT_SIGNER_ID
            msg.as_ptr(),
            msg.len(),
            sig.as_mut_ptr(),
            sig.len(),
            &mut sig_len,
        )
    };
    assert_eq!(r, GMCRYPTO_OK);
    sig.truncate(sig_len);

    let v = unsafe {
        gmcrypto_sm2_verify(
            pub_ptr,
            ptr::null(),
            0,
            msg.as_ptr(),
            msg.len(),
            sig.as_ptr(),
            sig.len(),
        )
    };
    assert_eq!(v, GMCRYPTO_OK, "valid sig accepted");

    // Tamper one byte and re-verify.
    let mut tampered = sig.clone();
    tampered[5] ^= 1;
    let v2 = unsafe {
        gmcrypto_sm2_verify(
            pub_ptr,
            ptr::null(),
            0,
            msg.as_ptr(),
            msg.len(),
            tampered.as_ptr(),
            tampered.len(),
        )
    };
    assert_eq!(v2, GMCRYPTO_ERR, "tampered sig rejected");

    unsafe {
        gmcrypto_sm2_privkey_free(priv_ptr);
        gmcrypto_sm2_pubkey_free(pub_ptr);
    }
}

#[test]
fn sm2_encrypt_decrypt_round_trip_via_ffi() {
    let (priv_ptr, pub_ptr) = fresh_sm2_keys();
    let pt = b"hello SM2 via C ABI";
    let mut ct = vec![0u8; 512];
    let mut ct_len = 0usize;
    let r = unsafe {
        gmcrypto_sm2_encrypt(
            pub_ptr,
            pt.as_ptr(),
            pt.len(),
            ct.as_mut_ptr(),
            ct.len(),
            &mut ct_len,
        )
    };
    assert_eq!(r, GMCRYPTO_OK);
    ct.truncate(ct_len);

    let mut pt_back = vec![0u8; 256];
    let mut pt_len = 0usize;
    let r = unsafe {
        gmcrypto_sm2_decrypt(
            priv_ptr,
            ct.as_ptr(),
            ct.len(),
            pt_back.as_mut_ptr(),
            pt_back.len(),
            &mut pt_len,
        )
    };
    assert_eq!(r, GMCRYPTO_OK);
    pt_back.truncate(pt_len);
    assert_eq!(pt_back.as_slice(), pt.as_slice());

    unsafe {
        gmcrypto_sm2_privkey_free(priv_ptr);
        gmcrypto_sm2_pubkey_free(pub_ptr);
    }
}

// ============================================================
// SM2 raw byte-concat ciphertext (v0.5 W2)
// ============================================================

#[test]
fn sm2_encrypt_c1c3c2_round_trip_via_ffi() {
    let (priv_ptr, pub_ptr) = fresh_sm2_keys();
    let pt = b"hello SM2 raw bytes";
    // Output is exactly 65 + 32 + pt.len() bytes.
    let expected_len = 65 + 32 + pt.len();
    let mut ct = vec![0u8; 256];
    let mut ct_len = 0usize;
    let r = unsafe {
        gmcrypto_sm2_encrypt_c1c3c2(
            pub_ptr,
            pt.as_ptr(),
            pt.len(),
            ct.as_mut_ptr(),
            ct.len(),
            &mut ct_len,
        )
    };
    assert_eq!(r, GMCRYPTO_OK);
    assert_eq!(ct_len, expected_len, "raw c1c3c2 size is 65+32+msg_len");
    ct.truncate(ct_len);

    // First byte of C1 is the SEC1 uncompressed tag.
    assert_eq!(ct[0], 0x04);

    let mut pt_back = vec![0u8; 256];
    let mut pt_len = 0usize;
    let r = unsafe {
        gmcrypto_sm2_decrypt_c1c3c2(
            priv_ptr,
            ct.as_ptr(),
            ct.len(),
            pt_back.as_mut_ptr(),
            pt_back.len(),
            &mut pt_len,
        )
    };
    assert_eq!(r, GMCRYPTO_OK);
    pt_back.truncate(pt_len);
    assert_eq!(pt_back.as_slice(), pt.as_slice());

    unsafe {
        gmcrypto_sm2_privkey_free(priv_ptr);
        gmcrypto_sm2_pubkey_free(pub_ptr);
    }
}

#[test]
fn sm2_raw_decrypt_empty_c2_oversized_and_pkcs8_iters_bounds() {
    let (priv_ptr, pub_ptr) = fresh_sm2_keys();

    // Empty C2 (97-byte raw ciphertext) round-trips cleanly.
    let mut ct_empty = [0u8; 128];
    let mut ct_empty_len = 0usize;
    assert_eq!(
        unsafe {
            gmcrypto_sm2_encrypt_c1c3c2(
                pub_ptr,
                core::ptr::null(),
                0,
                ct_empty.as_mut_ptr(),
                ct_empty.len(),
                &mut ct_empty_len,
            )
        },
        GMCRYPTO_OK
    );
    assert_eq!(ct_empty_len, 97);
    let mut pt_empty_len = 99usize;
    assert_eq!(
        unsafe {
            gmcrypto_sm2_decrypt_c1c3c2(
                priv_ptr,
                ct_empty.as_ptr(),
                ct_empty_len,
                core::ptr::null_mut(),
                0,
                &mut pt_empty_len,
            )
        },
        GMCRYPTO_OK
    );
    assert_eq!(pt_empty_len, 0);

    // Oversized raw ciphertexts above the 16 MiB DER envelope ceiling are
    // rejected up-front before decoding or re-encoding (no panic/abort).
    let oversized_len = 65 + 32 + (16 * 1024 * 1024 - 109);
    let mut oversized = vec![0; oversized_len];
    oversized[0] = 4;
    oversized[1] = 0x80;
    oversized[33] = 0x80;
    let mut pt_back = [0u8; 32];
    let mut pt_len = 0usize;
    assert_eq!(
        unsafe {
            gmcrypto_sm2_decrypt_c1c3c2(
                priv_ptr,
                oversized.as_ptr(),
                oversized.len(),
                pt_back.as_mut_ptr(),
                pt_back.len(),
                &mut pt_len,
            )
        },
        GMCRYPTO_ERR
    );
    assert_eq!(
        unsafe {
            gmcrypto_sm2_decrypt_c1c2c3_legacy(
                priv_ptr,
                oversized.as_ptr(),
                oversized.len(),
                pt_back.as_mut_ptr(),
                pt_back.len(),
                &mut pt_len,
            )
        },
        GMCRYPTO_ERR
    );

    // Exported PKCS#8 rejects iterations above PBKDF2_MAX_ITERATIONS.
    let mut pem_buf = [0u8; 512];
    let mut pem_len = 0usize;
    assert_eq!(
        unsafe {
            gmcrypto_sm2_privkey_to_pkcs8(
                priv_ptr,
                b"pw".as_ptr(),
                2,
                gmcrypto_core::pkcs8::PBKDF2_MAX_ITERATIONS + 1,
                pem_buf.as_mut_ptr(),
                pem_buf.len(),
                &mut pem_len,
            )
        },
        GMCRYPTO_ERR
    );

    unsafe {
        gmcrypto_sm2_privkey_free(priv_ptr);
        gmcrypto_sm2_pubkey_free(pub_ptr);
    }
}

#[test]
fn sm2_decrypt_c1c2c3_legacy_via_ffi() {
    // Construct a legacy C1||C2||C3 ciphertext via the gmcrypto-core
    // surface (no encode-legacy emit fn — by design).
    use gmcrypto_core::asn1::ciphertext::decode as der_decode;
    use gmcrypto_core::sm2::raw_ciphertext::{C1_LEN, C3_LEN, encode_c1c3c2};
    use gmcrypto_core::sm2::{Sm2PrivateKey, encrypt as core_encrypt};

    // v0.5 W5 — use `from_bytes_be` (always-on); `new(U256)` removed.
    let d_be: [u8; 32] = hex!("3945208F7B2144B13F36E38AC6D39F95889393692860B51A42FB81EF4DF7C5B8");
    let key = Sm2PrivateKey::from_bytes_be(&d_be).expect("valid d");
    let pub_key = key.public_key();

    let pt = b"legacy ordering";
    let mut rng = getrandom::SysRng;
    let der_ct = core_encrypt(&pub_key, pt, &mut rng).expect("encrypt ok");
    let parsed = der_decode(&der_ct).expect("DER decode ok");

    // First emit the modern C1||C3||C2 byte ordering, then rearrange
    // to the legacy C1||C2||C3 ordering: same C1 (65 bytes) then C2
    // (variable, equals encrypted plaintext length) then C3 (32 bytes).
    let modern = encode_c1c3c2(&parsed);
    assert_eq!(modern.len(), C1_LEN + C3_LEN + pt.len());
    let c1 = &modern[..C1_LEN];
    let c3 = &modern[C1_LEN..C1_LEN + C3_LEN];
    let c2 = &modern[C1_LEN + C3_LEN..];
    let mut legacy = Vec::new();
    legacy.extend_from_slice(c1);
    legacy.extend_from_slice(c2);
    legacy.extend_from_slice(c3);

    // Pass key into the FFI through SEC1 import.
    let scalar_bytes: [u8; 32] = key.to_bytes_be();
    let priv_ptr = unsafe { gmcrypto_sm2_privkey_new(scalar_bytes.as_ptr()) };
    assert!(!priv_ptr.is_null());

    let mut pt_back = vec![0u8; 256];
    let mut pt_len = 0usize;
    let r = unsafe {
        gmcrypto_sm2_decrypt_c1c2c3_legacy(
            priv_ptr,
            legacy.as_ptr(),
            legacy.len(),
            pt_back.as_mut_ptr(),
            pt_back.len(),
            &mut pt_len,
        )
    };
    assert_eq!(r, GMCRYPTO_OK, "legacy decrypt of constructed legacy ct");
    pt_back.truncate(pt_len);
    assert_eq!(pt_back.as_slice(), pt.as_slice());

    // And confirm that the legacy entry point REJECTS modern ordering
    // — no auto-detection, per the W2 cbindgen-header doc.
    let mut pt_back2 = vec![0u8; 256];
    let mut pt_len2 = 0usize;
    let r2 = unsafe {
        gmcrypto_sm2_decrypt_c1c2c3_legacy(
            priv_ptr,
            modern.as_ptr(),
            modern.len(),
            pt_back2.as_mut_ptr(),
            pt_back2.len(),
            &mut pt_len2,
        )
    };
    assert_eq!(
        r2, GMCRYPTO_ERR,
        "modern ordering through legacy fn must fail"
    );

    unsafe { gmcrypto_sm2_privkey_free(priv_ptr) };
}

#[test]
fn sm2_decrypt_c1c3c2_rejects_modern_wrong_format() {
    // Modern ct fed to a corrupted prefix → MAC mismatch.
    let (priv_ptr, pub_ptr) = fresh_sm2_keys();
    let pt = b"modern";
    let mut ct = vec![0u8; 256];
    let mut ct_len = 0usize;
    let r = unsafe {
        gmcrypto_sm2_encrypt_c1c3c2(
            pub_ptr,
            pt.as_ptr(),
            pt.len(),
            ct.as_mut_ptr(),
            ct.len(),
            &mut ct_len,
        )
    };
    assert_eq!(r, GMCRYPTO_OK);
    ct.truncate(ct_len);

    // Flip a byte inside C3 (the MAC) — must collapse to GMCRYPTO_ERR
    // without leaking plaintext.
    ct[65 + 5] ^= 0x80;

    let mut pt_back = vec![0u8; 256];
    let mut pt_len_back = 0usize;
    let r = unsafe {
        gmcrypto_sm2_decrypt_c1c3c2(
            priv_ptr,
            ct.as_ptr(),
            ct.len(),
            pt_back.as_mut_ptr(),
            pt_back.len(),
            &mut pt_len_back,
        )
    };
    assert_eq!(r, GMCRYPTO_ERR);

    unsafe {
        gmcrypto_sm2_privkey_free(priv_ptr);
        gmcrypto_sm2_pubkey_free(pub_ptr);
    }
}

#[test]
fn sm2_decrypt_c1c3c2_rejects_truncated() {
    let (priv_ptr, pub_ptr) = fresh_sm2_keys();
    // < C1 + C3 = 97 bytes, so decode_c1c3c2 rejects at parse time.
    let bogus = [0u8; 96];
    let mut pt_back = vec![0u8; 256];
    let mut pt_len = 0usize;
    let r = unsafe {
        gmcrypto_sm2_decrypt_c1c3c2(
            priv_ptr,
            bogus.as_ptr(),
            bogus.len(),
            pt_back.as_mut_ptr(),
            pt_back.len(),
            &mut pt_len,
        )
    };
    assert_eq!(r, GMCRYPTO_ERR, "too-short input must collapse to ERR");

    unsafe {
        gmcrypto_sm2_privkey_free(priv_ptr);
        gmcrypto_sm2_pubkey_free(pub_ptr);
    }
}

// ============================================================
// SM2 RNG callback (v0.5 W3) — used in tests below.
// ============================================================

/// Simple deterministic byte-pool RNG: callbacks pull bytes from a
/// Vec<u8> until exhausted, then fail. Used to drive sign-with-rng
/// tests without depending on the system RNG.
struct ByteRng {
    pool: Vec<u8>,
    cursor: usize,
}

/// Trampoline that interprets the opaque `context` as a `*mut ByteRng`.
/// SAFETY: caller MUST pass a valid `*mut ByteRng` as context.
unsafe extern "C" fn byte_rng_callback(
    context: *mut core::ffi::c_void,
    buf: *mut u8,
    buf_len: usize,
) -> core::ffi::c_int {
    if context.is_null() || (buf.is_null() && buf_len > 0) {
        return -1;
    }
    // SAFETY: caller asserts context is *mut ByteRng.
    let rng = unsafe { &mut *(context.cast::<ByteRng>()) };
    if rng.cursor + buf_len > rng.pool.len() {
        return -1;
    }
    // SAFETY: buf is valid for buf_len bytes per the FFI contract.
    let dst = unsafe { core::slice::from_raw_parts_mut(buf, buf_len) };
    dst.copy_from_slice(&rng.pool[rng.cursor..rng.cursor + buf_len]);
    rng.cursor += buf_len;
    0
}

/// Trampoline that always fails (returns 1). Used to test the
/// callback-error path.
unsafe extern "C" fn always_fail_rng_callback(
    _context: *mut core::ffi::c_void,
    _buf: *mut u8,
    _buf_len: usize,
) -> core::ffi::c_int {
    1
}

#[test]
fn sm2_sign_with_rng_round_trip_via_ffi() {
    let (priv_ptr, pub_ptr) = fresh_sm2_keys();
    // ByteRng's pool is large enough to satisfy multiple draws across
    // the sign retry budget (~2 retries × 32 bytes each, plus padding).
    let mut rng = ByteRng {
        pool: vec![0x42u8; 4096],
        cursor: 0,
    };
    let msg = b"hello W3 RNG callback";
    let mut sig = vec![0u8; 256];
    let mut sig_len = 0usize;
    let callback: gmcrypto_rng_callback = Some(byte_rng_callback);
    let r = unsafe {
        gmcrypto_sm2_sign_with_rng(
            priv_ptr,
            ptr::null(),
            0, // default signer id
            msg.as_ptr(),
            msg.len(),
            callback,
            (&raw mut rng).cast::<core::ffi::c_void>(),
            sig.as_mut_ptr(),
            sig.len(),
            &mut sig_len,
        )
    };
    assert_eq!(r, GMCRYPTO_OK);
    assert!(rng.cursor > 0, "callback was called");
    sig.truncate(sig_len);

    // Verify with the public key — sign-with-rng must produce a
    // valid signature against the regular verify path.
    let v = unsafe {
        gmcrypto_sm2_verify(
            pub_ptr,
            ptr::null(),
            0,
            msg.as_ptr(),
            msg.len(),
            sig.as_ptr(),
            sig.len(),
        )
    };
    assert_eq!(v, GMCRYPTO_OK, "sign-with-rng signature verifies");

    unsafe {
        gmcrypto_sm2_privkey_free(priv_ptr);
        gmcrypto_sm2_pubkey_free(pub_ptr);
    }
}

#[test]
fn sm2_encrypt_with_rng_round_trip_via_ffi() {
    let (priv_ptr, pub_ptr) = fresh_sm2_keys();
    let mut rng = ByteRng {
        pool: vec![0xa5u8; 4096],
        cursor: 0,
    };
    let pt = b"hello SM2 encrypt with rng";
    let mut ct = vec![0u8; 512];
    let mut ct_len = 0usize;
    let callback: gmcrypto_rng_callback = Some(byte_rng_callback);
    let r = unsafe {
        gmcrypto_sm2_encrypt_with_rng(
            pub_ptr,
            pt.as_ptr(),
            pt.len(),
            callback,
            (&raw mut rng).cast::<core::ffi::c_void>(),
            ct.as_mut_ptr(),
            ct.len(),
            &mut ct_len,
        )
    };
    assert_eq!(r, GMCRYPTO_OK);
    assert!(rng.cursor > 0, "callback was called");
    ct.truncate(ct_len);

    // Round-trip through the regular decrypt path.
    let mut pt_back = vec![0u8; 256];
    let mut pt_len_back = 0usize;
    let r = unsafe {
        gmcrypto_sm2_decrypt(
            priv_ptr,
            ct.as_ptr(),
            ct.len(),
            pt_back.as_mut_ptr(),
            pt_back.len(),
            &mut pt_len_back,
        )
    };
    assert_eq!(r, GMCRYPTO_OK);
    pt_back.truncate(pt_len_back);
    assert_eq!(pt_back.as_slice(), pt.as_slice());

    unsafe {
        gmcrypto_sm2_privkey_free(priv_ptr);
        gmcrypto_sm2_pubkey_free(pub_ptr);
    }
}

#[test]
fn sm2_sign_with_rng_callback_failure_returns_err() {
    let (priv_ptr, pub_ptr) = fresh_sm2_keys();
    let msg = b"x";
    let mut sig = vec![0u8; 256];
    let mut sig_len = 0usize;
    let callback: gmcrypto_rng_callback = Some(always_fail_rng_callback);
    let r = unsafe {
        gmcrypto_sm2_sign_with_rng(
            priv_ptr,
            ptr::null(),
            0,
            msg.as_ptr(),
            msg.len(),
            callback,
            ptr::null_mut(),
            sig.as_mut_ptr(),
            sig.len(),
            &mut sig_len,
        )
    };
    assert_eq!(
        r, GMCRYPTO_ERR,
        "callback always-failing must surface as GMCRYPTO_ERR"
    );

    unsafe {
        gmcrypto_sm2_privkey_free(priv_ptr);
        gmcrypto_sm2_pubkey_free(pub_ptr);
    }
}

#[test]
fn sm2_sign_with_rng_null_callback_rejected() {
    let (priv_ptr, pub_ptr) = fresh_sm2_keys();
    let msg = b"x";
    let mut sig = vec![0u8; 256];
    let mut sig_len = 0usize;
    let callback: gmcrypto_rng_callback = None;
    let r = unsafe {
        gmcrypto_sm2_sign_with_rng(
            priv_ptr,
            ptr::null(),
            0,
            msg.as_ptr(),
            msg.len(),
            callback,
            ptr::null_mut(),
            sig.as_mut_ptr(),
            sig.len(),
            &mut sig_len,
        )
    };
    assert_eq!(r, GMCRYPTO_ERR, "null callback rejected up-front");

    unsafe {
        gmcrypto_sm2_privkey_free(priv_ptr);
        gmcrypto_sm2_pubkey_free(pub_ptr);
    }
}

#[test]
fn sm2_pkcs8_round_trip_via_ffi() {
    let (priv_ptr, _pub_ptr) = fresh_sm2_keys();
    let pwd = b"secret-password";
    let mut pem = vec![0u8; 4096];
    let mut pem_len = 0usize;
    let r = unsafe {
        gmcrypto_sm2_privkey_to_pkcs8(
            priv_ptr,
            pwd.as_ptr(),
            pwd.len(),
            1024, // iterations
            pem.as_mut_ptr(),
            pem.len(),
            &mut pem_len,
        )
    };
    assert_eq!(r, GMCRYPTO_OK);
    pem.truncate(pem_len);

    // Read it back.
    let mut imported: *mut gmcrypto_sm2_privkey_t = ptr::null_mut();
    let r = unsafe {
        gmcrypto_sm2_privkey_from_pkcs8(
            pem.as_ptr(),
            pem.len(),
            pwd.as_ptr(),
            pwd.len(),
            &mut imported,
        )
    };
    assert_eq!(r, GMCRYPTO_OK);
    assert!(!imported.is_null());

    // Exported scalar bytes should match the original.
    let mut original_bytes = [0u8; GMCRYPTO_SM2_SCALAR_SIZE];
    let mut imported_bytes = [0u8; GMCRYPTO_SM2_SCALAR_SIZE];
    unsafe {
        gmcrypto_sm2_privkey_to_sec1_be(priv_ptr, original_bytes.as_mut_ptr());
        gmcrypto_sm2_privkey_to_sec1_be(imported, imported_bytes.as_mut_ptr());
    }
    assert_eq!(original_bytes, imported_bytes);

    // Wrong password fails.
    let mut imported2: *mut gmcrypto_sm2_privkey_t = ptr::null_mut();
    let r = unsafe {
        gmcrypto_sm2_privkey_from_pkcs8(
            pem.as_ptr(),
            pem.len(),
            b"wrong".as_ptr(),
            5,
            &mut imported2,
        )
    };
    assert_eq!(r, GMCRYPTO_ERR);
    assert!(imported2.is_null());

    unsafe {
        gmcrypto_sm2_privkey_free(priv_ptr);
        gmcrypto_sm2_privkey_free(imported);
        gmcrypto_sm2_pubkey_free(_pub_ptr);
    }
}

#[test]
fn sm2_privkey_out_of_range_returns_null() {
    let zero = [0u8; 32]; // d == 0 is out of [1, n-2]
    let p = unsafe { gmcrypto_sm2_privkey_new(zero.as_ptr()) };
    assert!(p.is_null());
}

#[test]
fn sm2_pubkey_malformed_returns_null() {
    let mut bad = [0u8; 65];
    bad[0] = 0x05; // non-uncompressed prefix
    let p = unsafe { gmcrypto_sm2_pubkey_new(bad.as_ptr()) };
    assert!(p.is_null());
}

#[test]
fn sm2_privkey_generate_sysrng_round_trip() {
    let sk = gmcrypto_sm2_privkey_generate();
    assert!(!sk.is_null());

    let mut d_be = [0u8; GMCRYPTO_SM2_SCALAR_SIZE];
    assert_eq!(
        unsafe { gmcrypto_sm2_privkey_to_sec1_be(sk, d_be.as_mut_ptr()) },
        GMCRYPTO_OK
    );
    let core_sk = gmcrypto_core::sm2::Sm2PrivateKey::from_bytes_be(&d_be)
        .into_option()
        .expect("generated scalar is in [1, n-2]");

    let pk = unsafe { gmcrypto_sm2_privkey_public_key(sk) };
    assert!(!pk.is_null());
    let mut pk_bytes = [0u8; GMCRYPTO_SM2_SEC1_UNCOMPRESSED_SIZE];
    assert_eq!(
        unsafe { gmcrypto_sm2_pubkey_to_sec1_uncompressed(pk, pk_bytes.as_mut_ptr()) },
        GMCRYPTO_OK
    );
    assert_eq!(pk_bytes, core_sk.public_key().to_sec1_uncompressed());

    let msg = b"sm2 C keygen round-trip";
    let mut sig = [0u8; 128];
    let mut sig_len = 0usize;
    assert_eq!(
        unsafe {
            gmcrypto_sm2_sign(
                sk,
                ptr::null(),
                0,
                msg.as_ptr(),
                msg.len(),
                sig.as_mut_ptr(),
                sig.len(),
                &mut sig_len,
            )
        },
        GMCRYPTO_OK
    );
    assert_eq!(
        unsafe {
            gmcrypto_sm2_verify(
                pk,
                ptr::null(),
                0,
                msg.as_ptr(),
                msg.len(),
                sig.as_ptr(),
                sig_len,
            )
        },
        GMCRYPTO_OK
    );

    let mut ct = [0u8; 256];
    let mut ct_len = 0usize;
    assert_eq!(
        unsafe {
            gmcrypto_sm2_encrypt(
                pk,
                msg.as_ptr(),
                msg.len(),
                ct.as_mut_ptr(),
                ct.len(),
                &mut ct_len,
            )
        },
        GMCRYPTO_OK
    );
    let mut pt_out = [0u8; 64];
    let mut pt_len = 0usize;
    assert_eq!(
        unsafe {
            gmcrypto_sm2_decrypt(
                sk,
                ct.as_ptr(),
                ct_len,
                pt_out.as_mut_ptr(),
                pt_out.len(),
                &mut pt_len,
            )
        },
        GMCRYPTO_OK
    );
    assert_eq!(&pt_out[..pt_len], msg);

    unsafe {
        gmcrypto_sm2_pubkey_free(pk);
        gmcrypto_sm2_privkey_free(sk);
    }
}

#[test]
fn sm2_privkey_generate_with_rng_scripted_known_key() {
    // Draw 1: 0 (invalid) -> Draw 2: GB/T 32918.2 sample D (selected) -> Draw 3, 4: dummy valid
    // draws (still consumed to honor the fixed 4-draw constant-time budget).
    let expected_d = hex!("3945208F7B2144B13F36E38AC6D39F95889393692860B51A42FB81EF4DF7C5B8");
    let expected_pub = hex!(
        "0409F9DF311E5421A150DD7D161E4BC5C672179FAD1833FC076BB08FF356F35020CCEA490CE26775A52DC6EA718CC1AA600AED05FBF35E084A6632F6072DA9AD13"
    );

    let mut pool = Vec::with_capacity(128);
    pool.extend_from_slice(&[0u8; 32]);
    pool.extend_from_slice(&expected_d);
    pool.extend_from_slice(&[0x07u8; 32]);
    pool.extend_from_slice(&[0x09u8; 32]);

    let mut rng = ByteRng { pool, cursor: 0 };
    let sk = unsafe {
        gmcrypto_sm2_privkey_generate_with_rng(
            Some(byte_rng_callback),
            (&raw mut rng).cast::<core::ffi::c_void>(),
        )
    };
    assert!(!sk.is_null());
    assert_eq!(rng.cursor, 128, "fixed 4-draw budget must be consumed");

    let mut d_out = [0u8; GMCRYPTO_SM2_SCALAR_SIZE];
    assert_eq!(
        unsafe { gmcrypto_sm2_privkey_to_sec1_be(sk, d_out.as_mut_ptr()) },
        GMCRYPTO_OK
    );
    assert_eq!(d_out, expected_d);

    let pk = unsafe { gmcrypto_sm2_privkey_public_key(sk) };
    assert!(!pk.is_null());
    let mut pub_out = [0u8; GMCRYPTO_SM2_SEC1_UNCOMPRESSED_SIZE];
    assert_eq!(
        unsafe { gmcrypto_sm2_pubkey_to_sec1_uncompressed(pk, pub_out.as_mut_ptr()) },
        GMCRYPTO_OK
    );
    assert_eq!(pub_out, expected_pub);

    unsafe {
        gmcrypto_sm2_pubkey_free(pk);
        gmcrypto_sm2_privkey_free(sk);
    }
}

#[test]
fn sm2_privkey_generate_with_rng_failures_and_all_invalid_draws() {
    // Missing callback -> NULL.
    assert!(unsafe { gmcrypto_sm2_privkey_generate_with_rng(None, ptr::null_mut()) }.is_null());

    // Callback failure -> NULL.
    assert!(
        unsafe {
            gmcrypto_sm2_privkey_generate_with_rng(Some(always_fail_rng_callback), ptr::null_mut())
        }
        .is_null()
    );

    // Callback fails on 3rd draw (only 64 bytes in pool) -> NULL.
    let mut short_rng = ByteRng {
        pool: vec![0x11u8; 64],
        cursor: 0,
    };
    assert!(
        unsafe {
            gmcrypto_sm2_privkey_generate_with_rng(
                Some(byte_rng_callback),
                (&raw mut short_rng).cast::<core::ffi::c_void>(),
            )
        }
        .is_null()
    );
    assert_eq!(short_rng.cursor, 64);

    // All 4 draws invalid for [1, n-2]: 0, n-1, n, 0xFF..FF.
    let n: [u8; 32] = hex!("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123");
    let n_minus_one: [u8; 32] =
        hex!("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54122");
    let mut invalid_pool = Vec::with_capacity(128);
    invalid_pool.extend_from_slice(&[0u8; 32]);
    invalid_pool.extend_from_slice(&n_minus_one);
    invalid_pool.extend_from_slice(&n);
    invalid_pool.extend_from_slice(&[0xFFu8; 32]);

    let mut invalid_rng = ByteRng {
        pool: invalid_pool,
        cursor: 0,
    };
    assert!(
        unsafe {
            gmcrypto_sm2_privkey_generate_with_rng(
                Some(byte_rng_callback),
                (&raw mut invalid_rng).cast::<core::ffi::c_void>(),
            )
        }
        .is_null()
    );
    assert_eq!(invalid_rng.cursor, 128);
}

#[test]
fn sm2_privkey_public_key_outlives_private_handle() {
    assert!(unsafe { gmcrypto_sm2_privkey_public_key(ptr::null()) }.is_null());

    let sk = gmcrypto_sm2_privkey_generate();
    assert!(!sk.is_null());

    let mut d_copy = [0u8; GMCRYPTO_SM2_SCALAR_SIZE];
    assert_eq!(
        unsafe { gmcrypto_sm2_privkey_to_sec1_be(sk, d_copy.as_mut_ptr()) },
        GMCRYPTO_OK
    );

    let msg = b"public handle survives private free";
    let mut sig = [0u8; 128];
    let mut sig_len = 0usize;
    assert_eq!(
        unsafe {
            gmcrypto_sm2_sign(
                sk,
                ptr::null(),
                0,
                msg.as_ptr(),
                msg.len(),
                sig.as_mut_ptr(),
                sig.len(),
                &mut sig_len,
            )
        },
        GMCRYPTO_OK
    );

    let pk = unsafe { gmcrypto_sm2_privkey_public_key(sk) };
    assert!(!pk.is_null());

    // Immediately free the private key before using `pk`.
    unsafe { gmcrypto_sm2_privkey_free(sk) };

    let mut pub_bytes = [0u8; GMCRYPTO_SM2_SEC1_UNCOMPRESSED_SIZE];
    assert_eq!(
        unsafe { gmcrypto_sm2_pubkey_to_sec1_uncompressed(pk, pub_bytes.as_mut_ptr()) },
        GMCRYPTO_OK
    );
    assert_eq!(pub_bytes[0], 0x04);
    assert_eq!(
        unsafe {
            gmcrypto_sm2_verify(
                pk,
                ptr::null(),
                0,
                msg.as_ptr(),
                msg.len(),
                sig.as_ptr(),
                sig_len,
            )
        },
        GMCRYPTO_OK
    );

    // Encrypt with `pk` after `sk` was freed and decrypt using a fresh handle
    // from `d_copy`.
    let mut ct = [0u8; 256];
    let mut ct_len = 0usize;
    assert_eq!(
        unsafe {
            gmcrypto_sm2_encrypt(
                pk,
                msg.as_ptr(),
                msg.len(),
                ct.as_mut_ptr(),
                ct.len(),
                &mut ct_len,
            )
        },
        GMCRYPTO_OK
    );
    let sk2 = unsafe { gmcrypto_sm2_privkey_new(d_copy.as_ptr()) };
    assert!(!sk2.is_null());
    let mut pt = [0u8; 64];
    let mut pt_len = 0usize;
    assert_eq!(
        unsafe {
            gmcrypto_sm2_decrypt(
                sk2,
                ct.as_ptr(),
                ct_len,
                pt.as_mut_ptr(),
                pt.len(),
                &mut pt_len,
            )
        },
        GMCRYPTO_OK
    );
    assert_eq!(&pt[..pt_len], msg);

    unsafe {
        gmcrypto_sm2_privkey_free(sk2);
        gmcrypto_sm2_pubkey_free(pk);
    }
}

unsafe fn compute_stream_digest_c(
    pk: *const gmcrypto_sm2_pubkey_t,
    id: Option<&[u8]>,
    chunks: &[&[u8]],
) -> [u8; GMCRYPTO_SM3_DIGEST_SIZE] {
    let hasher: *mut gmcrypto_sm2_hasher_t = match id {
        None => unsafe { gmcrypto_sm2_hasher_new(pk) },
        Some(bytes) => unsafe { gmcrypto_sm2_hasher_new_with_id(pk, bytes.as_ptr(), bytes.len()) },
    };
    assert!(!hasher.is_null());
    let empty: [u8; 0] = [];
    assert_eq!(
        unsafe { gmcrypto_sm2_hasher_update(hasher, ptr::null(), 0) },
        GMCRYPTO_OK
    );
    assert_eq!(
        unsafe { gmcrypto_sm2_hasher_update(hasher, empty.as_ptr(), 0) },
        GMCRYPTO_OK
    );
    for chunk in chunks {
        assert_eq!(
            unsafe { gmcrypto_sm2_hasher_update(hasher, chunk.as_ptr(), chunk.len()) },
            GMCRYPTO_OK
        );
    }
    let mut digest = [0u8; GMCRYPTO_SM3_DIGEST_SIZE];
    assert_eq!(
        unsafe { gmcrypto_sm2_hasher_finalize(hasher, digest.as_mut_ptr()) },
        GMCRYPTO_OK
    );
    digest
}

#[test]
fn sm2_hasher_and_digest_cross_verify_default_and_custom_id() {
    let (sk, pk) = fresh_sm2_keys();
    let msg = b"streaming SM2 digest message across arbitrary chunks";
    let custom_id = b"custom-signer-id-alice";

    for id in [None, Some(custom_id.as_slice())] {
        let digest =
            unsafe { compute_stream_digest_c(pk, id, &[&msg[..11], &msg[11..30], &msg[30..]]) };
        let mut sig_from_digest = [0u8; 128];
        let mut sig_from_digest_len = 0usize;
        assert_eq!(
            unsafe {
                gmcrypto_sm2_sign_digest(
                    sk,
                    digest.as_ptr(),
                    sig_from_digest.as_mut_ptr(),
                    sig_from_digest.len(),
                    &mut sig_from_digest_len,
                )
            },
            GMCRYPTO_OK
        );
        let (id_ptr, id_len) = match id {
            None => (ptr::null(), 0),
            Some(bytes) => (bytes.as_ptr(), bytes.len()),
        };
        assert_eq!(
            unsafe {
                gmcrypto_sm2_verify(
                    pk,
                    id_ptr,
                    id_len,
                    msg.as_ptr(),
                    msg.len(),
                    sig_from_digest.as_ptr(),
                    sig_from_digest_len,
                )
            },
            GMCRYPTO_OK
        );

        let mut sig_oneshot = [0u8; 128];
        let mut sig_oneshot_len = 0usize;
        assert_eq!(
            unsafe {
                gmcrypto_sm2_sign(
                    sk,
                    id_ptr,
                    id_len,
                    msg.as_ptr(),
                    msg.len(),
                    sig_oneshot.as_mut_ptr(),
                    sig_oneshot.len(),
                    &mut sig_oneshot_len,
                )
            },
            GMCRYPTO_OK
        );
        assert_eq!(
            unsafe {
                gmcrypto_sm2_verify_digest(
                    pk,
                    digest.as_ptr(),
                    sig_oneshot.as_ptr(),
                    sig_oneshot_len,
                )
            },
            GMCRYPTO_OK
        );
    }

    unsafe {
        gmcrypto_sm2_privkey_free(sk);
        gmcrypto_sm2_pubkey_free(pk);
    }
}

#[test]
fn sm2_sign_digest_with_rng_matches_message_sign_under_fixed_nonce() {
    let (sk, pk) = fresh_sm2_keys();
    let msg = b"deterministic nonce equality check";
    let digest = unsafe { compute_stream_digest_c(pk, None, &[msg]) };

    let mut rng_msg = ByteRng {
        pool: vec![0x42u8; 512],
        cursor: 0,
    };
    let mut rng_dig = ByteRng {
        pool: vec![0x42u8; 512],
        cursor: 0,
    };
    let mut sig_msg = [0u8; 128];
    let mut sig_msg_len = 0usize;
    let mut sig_dig = [0u8; 128];
    let mut sig_dig_len = 0usize;

    assert_eq!(
        unsafe {
            gmcrypto_sm2_sign_with_rng(
                sk,
                ptr::null(),
                0,
                msg.as_ptr(),
                msg.len(),
                Some(byte_rng_callback),
                (&raw mut rng_msg).cast::<core::ffi::c_void>(),
                sig_msg.as_mut_ptr(),
                sig_msg.len(),
                &mut sig_msg_len,
            )
        },
        GMCRYPTO_OK
    );
    assert_eq!(
        unsafe {
            gmcrypto_sm2_sign_digest_with_rng(
                sk,
                digest.as_ptr(),
                Some(byte_rng_callback),
                (&raw mut rng_dig).cast::<core::ffi::c_void>(),
                sig_dig.as_mut_ptr(),
                sig_dig.len(),
                &mut sig_dig_len,
            )
        },
        GMCRYPTO_OK
    );
    assert_eq!(&sig_msg[..sig_msg_len], &sig_dig[..sig_dig_len]);
    assert_eq!(rng_msg.cursor, rng_dig.cursor);

    // Undersized output buffer reports required length without mutating buffer.
    let mut tiny = [0xA5u8; 8];
    let mut required = 0usize;
    let mut rng_short = ByteRng {
        pool: vec![0x42u8; 512],
        cursor: 0,
    };
    assert_eq!(
        unsafe {
            gmcrypto_sm2_sign_digest_with_rng(
                sk,
                digest.as_ptr(),
                Some(byte_rng_callback),
                (&raw mut rng_short).cast::<core::ffi::c_void>(),
                tiny.as_mut_ptr(),
                tiny.len(),
                &mut required,
            )
        },
        GMCRYPTO_ERR
    );
    assert_eq!(required, sig_dig_len);
    assert_eq!(tiny, [0xA5u8; 8]);

    unsafe {
        gmcrypto_sm2_privkey_free(sk);
        gmcrypto_sm2_pubkey_free(pk);
    }
}

#[test]
fn sm2_sign_digest_with_rng_rejects_bad_callbacks() {
    let (sk, pk) = fresh_sm2_keys();
    let digest = unsafe { compute_stream_digest_c(pk, None, &[b"msg"]) };
    let mut out = [0u8; 128];
    let mut out_len = 0usize;

    assert_eq!(
        unsafe {
            gmcrypto_sm2_sign_digest_with_rng(
                sk,
                digest.as_ptr(),
                None,
                ptr::null_mut(),
                out.as_mut_ptr(),
                out.len(),
                &mut out_len,
            )
        },
        GMCRYPTO_ERR
    );
    assert_eq!(
        unsafe {
            gmcrypto_sm2_sign_digest_with_rng(
                sk,
                digest.as_ptr(),
                Some(always_fail_rng_callback),
                ptr::null_mut(),
                out.as_mut_ptr(),
                out.len(),
                &mut out_len,
            )
        },
        GMCRYPTO_ERR
    );
    // Exhaust retry budget (K=2 draws of all-zero invalid scalars).
    let mut zero_rng = ByteRng {
        pool: vec![0u8; 64],
        cursor: 0,
    };
    assert_eq!(
        unsafe {
            gmcrypto_sm2_sign_digest_with_rng(
                sk,
                digest.as_ptr(),
                Some(byte_rng_callback),
                (&raw mut zero_rng).cast::<core::ffi::c_void>(),
                out.as_mut_ptr(),
                out.len(),
                &mut out_len,
            )
        },
        GMCRYPTO_ERR
    );

    unsafe {
        gmcrypto_sm2_privkey_free(sk);
        gmcrypto_sm2_pubkey_free(pk);
    }
}

#[test]
fn sm2_hasher_empty_id_and_id_len_boundary() {
    let (sk, pk) = fresh_sm2_keys();
    let mut pub_bytes = [0u8; GMCRYPTO_SM2_SEC1_UNCOMPRESSED_SIZE];
    assert_eq!(
        unsafe { gmcrypto_sm2_pubkey_to_sec1_uncompressed(pk, pub_bytes.as_mut_ptr()) },
        GMCRYPTO_OK
    );
    let core_pk = gmcrypto_core::sm2::Sm2PublicKey::from_sec1_bytes(&pub_bytes).expect("pubkey");
    let msg = b"literal empty signer id test";

    let mut rust_empty = gmcrypto_core::sm2::Sm2Hasher::new(&core_pk, b"").expect("empty id");
    rust_empty.update(msg);
    let expected_empty = *rust_empty.finalize().as_bytes();

    let h_null = unsafe { gmcrypto_sm2_hasher_new_with_id(pk, ptr::null(), 0) };
    let empty_buf: [u8; 0] = [];
    let h_nonnull = unsafe { gmcrypto_sm2_hasher_new_with_id(pk, empty_buf.as_ptr(), 0) };
    assert!(!h_null.is_null() && !h_nonnull.is_null());
    assert_eq!(
        unsafe { gmcrypto_sm2_hasher_update(h_null, msg.as_ptr(), msg.len()) },
        GMCRYPTO_OK
    );
    assert_eq!(
        unsafe { gmcrypto_sm2_hasher_update(h_nonnull, msg.as_ptr(), msg.len()) },
        GMCRYPTO_OK
    );

    let mut dig_null = [0u8; 32];
    let mut dig_nonnull = [0u8; 32];
    assert_eq!(
        unsafe { gmcrypto_sm2_hasher_finalize(h_null, dig_null.as_mut_ptr()) },
        GMCRYPTO_OK
    );
    assert_eq!(
        unsafe { gmcrypto_sm2_hasher_finalize(h_nonnull, dig_nonnull.as_mut_ptr()) },
        GMCRYPTO_OK
    );
    assert_eq!(dig_null, expected_empty);
    assert_eq!(dig_nonnull, expected_empty);

    // Distinct from DEFAULT_SIGNER_ID ("1234567812345678"), and rejected by
    // message-level verify with (NULL, 0) which maps empty ID to DEFAULT_SIGNER_ID.
    let dig_default = unsafe { compute_stream_digest_c(pk, None, &[msg]) };
    assert_ne!(dig_null, dig_default);
    let mut sig = [0u8; 128];
    let mut sig_len = 0usize;
    assert_eq!(
        unsafe {
            gmcrypto_sm2_sign_digest(
                sk,
                dig_null.as_ptr(),
                sig.as_mut_ptr(),
                sig.len(),
                &mut sig_len,
            )
        },
        GMCRYPTO_OK
    );
    assert!(gmcrypto_core::sm2::verify_with_id(
        &core_pk,
        b"",
        msg,
        &sig[..sig_len]
    ));
    assert_eq!(
        unsafe {
            gmcrypto_sm2_verify(
                pk,
                ptr::null(),
                0,
                msg.as_ptr(),
                msg.len(),
                sig.as_ptr(),
                sig_len,
            )
        },
        GMCRYPTO_ERR
    );

    // MAX_ID_LEN = 8191 accepted; 8192 rejected with NULL.
    let ok_id = vec![0x5Au8; 8191];
    let h_ok = unsafe { gmcrypto_sm2_hasher_new_with_id(pk, ok_id.as_ptr(), ok_id.len()) };
    assert!(!h_ok.is_null());
    unsafe { gmcrypto_sm2_hasher_free(h_ok) };
    let bad_id = vec![0x5Au8; 8192];
    assert!(
        unsafe { gmcrypto_sm2_hasher_new_with_id(pk, bad_id.as_ptr(), bad_id.len()) }.is_null()
    );

    unsafe {
        gmcrypto_sm2_privkey_free(sk);
        gmcrypto_sm2_pubkey_free(pk);
    }
}

#[test]
fn sm2_digest_rejects_wrong_id_key_plain_sm3_and_malformed_der() {
    let (sk, pk) = fresh_sm2_keys();
    let other_d = [0x22u8; GMCRYPTO_SM2_SCALAR_SIZE];
    let _sk2 = unsafe { gmcrypto_sm2_privkey_new(other_d.as_ptr()) };
    assert!(!_sk2.is_null());
    let pk2 = unsafe { gmcrypto_sm2_privkey_public_key(_sk2) };
    assert!(!pk2.is_null());
    let msg = b"reject wrong id, key, plain SM3, and malformed DER";

    let d_def = unsafe { compute_stream_digest_c(pk, None, &[msg]) };
    let d_other_id = unsafe { compute_stream_digest_c(pk, Some(b"other-id"), &[msg]) };
    let mut sig = [0u8; 128];
    let mut sig_len = 0usize;
    assert_eq!(
        unsafe {
            gmcrypto_sm2_sign_digest(
                sk,
                d_def.as_ptr(),
                sig.as_mut_ptr(),
                sig.len(),
                &mut sig_len,
            )
        },
        GMCRYPTO_OK
    );

    assert_eq!(
        unsafe { gmcrypto_sm2_verify_digest(pk, d_other_id.as_ptr(), sig.as_ptr(), sig_len) },
        GMCRYPTO_ERR
    );
    assert_eq!(
        unsafe { gmcrypto_sm2_verify_digest(pk2, d_def.as_ptr(), sig.as_ptr(), sig_len) },
        GMCRYPTO_ERR
    );

    // Signing plain SM3(M) instead of e = SM3(Z_A || M) fails message-level verify.
    let mut plain_sm3 = [0u8; 32];
    assert_eq!(
        unsafe { gmcrypto_sm3_hash(msg.as_ptr(), msg.len(), plain_sm3.as_mut_ptr()) },
        GMCRYPTO_OK
    );
    let mut plain_sig = [0u8; 128];
    let mut plain_sig_len = 0usize;
    assert_eq!(
        unsafe {
            gmcrypto_sm2_sign_digest(
                sk,
                plain_sm3.as_ptr(),
                plain_sig.as_mut_ptr(),
                plain_sig.len(),
                &mut plain_sig_len,
            )
        },
        GMCRYPTO_OK
    );
    assert_eq!(
        unsafe {
            gmcrypto_sm2_verify(
                pk,
                ptr::null(),
                0,
                msg.as_ptr(),
                msg.len(),
                plain_sig.as_ptr(),
                plain_sig_len,
            )
        },
        GMCRYPTO_ERR
    );

    // Malformed / truncated DER and bit-flip rejected with GMCRYPTO_ERR.
    let mut flipped = sig[..sig_len].to_vec();
    let flip_idx = flipped.len() - 1;
    flipped[flip_idx] ^= 0x01;
    assert_eq!(
        unsafe { gmcrypto_sm2_verify_digest(pk, d_def.as_ptr(), flipped.as_ptr(), flipped.len()) },
        GMCRYPTO_ERR
    );
    assert_eq!(
        unsafe { gmcrypto_sm2_verify_digest(pk, d_def.as_ptr(), sig.as_ptr(), sig_len - 1) },
        GMCRYPTO_ERR
    );
    assert_eq!(
        unsafe { gmcrypto_sm2_verify_digest(pk, d_def.as_ptr(), [].as_ptr(), 0) },
        GMCRYPTO_ERR
    );

    unsafe {
        gmcrypto_sm2_privkey_free(sk);
        gmcrypto_sm2_pubkey_free(pk);
        gmcrypto_sm2_privkey_free(_sk2);
        gmcrypto_sm2_pubkey_free(pk2);
    }
}

#[test]
fn sm2_hasher_and_digest_null_error_finalize_free_contracts() {
    let (sk, pk) = fresh_sm2_keys();
    let msg = b"finalize-error frees handle cleanly";
    let mut out = [0u8; 128];
    let mut out_len = 0usize;
    let d = [0u8; 32];

    assert!(unsafe { gmcrypto_sm2_hasher_new(ptr::null()) }.is_null());
    assert!(unsafe { gmcrypto_sm2_hasher_new_with_id(ptr::null(), b"a".as_ptr(), 1) }.is_null());
    assert!(unsafe { gmcrypto_sm2_hasher_new_with_id(pk, ptr::null(), 1) }.is_null());
    assert_eq!(
        unsafe { gmcrypto_sm2_hasher_update(ptr::null_mut(), msg.as_ptr(), 1) },
        GMCRYPTO_ERR
    );
    assert_eq!(
        unsafe { gmcrypto_sm2_hasher_finalize(ptr::null_mut(), out.as_mut_ptr()) },
        GMCRYPTO_ERR
    );
    unsafe { gmcrypto_sm2_hasher_free(ptr::null_mut()) };

    // Invalid update preserves live state; finalize(h, NULL) returns GMCRYPTO_ERR and frees `h`.
    let h1 = unsafe { gmcrypto_sm2_hasher_new(pk) };
    assert!(!h1.is_null());
    assert_eq!(
        unsafe { gmcrypto_sm2_hasher_update(h1, ptr::null(), 5) },
        GMCRYPTO_ERR
    );
    assert_eq!(
        unsafe { gmcrypto_sm2_hasher_update(h1, msg.as_ptr(), msg.len()) },
        GMCRYPTO_OK
    );
    assert_eq!(
        unsafe { gmcrypto_sm2_hasher_finalize(h1, ptr::null_mut()) },
        GMCRYPTO_ERR
    );

    // Abort mid-stream with `_free`.
    let h2 = unsafe { gmcrypto_sm2_hasher_new(pk) };
    assert!(!h2.is_null());
    assert_eq!(
        unsafe { gmcrypto_sm2_hasher_update(h2, msg.as_ptr(), 4) },
        GMCRYPTO_OK
    );
    unsafe { gmcrypto_sm2_hasher_free(h2) };

    assert_eq!(
        unsafe {
            gmcrypto_sm2_sign_digest(
                ptr::null(),
                d.as_ptr(),
                out.as_mut_ptr(),
                out.len(),
                &mut out_len,
            )
        },
        GMCRYPTO_ERR
    );
    assert_eq!(
        unsafe {
            gmcrypto_sm2_sign_digest(sk, ptr::null(), out.as_mut_ptr(), out.len(), &mut out_len)
        },
        GMCRYPTO_ERR
    );
    assert_eq!(
        unsafe { gmcrypto_sm2_verify_digest(ptr::null(), d.as_ptr(), out.as_ptr(), 1) },
        GMCRYPTO_ERR
    );
    assert_eq!(
        unsafe { gmcrypto_sm2_verify_digest(pk, ptr::null(), out.as_ptr(), 1) },
        GMCRYPTO_ERR
    );
    assert_eq!(
        unsafe { gmcrypto_sm2_verify_digest(pk, d.as_ptr(), ptr::null(), 1) },
        GMCRYPTO_ERR
    );

    unsafe {
        gmcrypto_sm2_privkey_free(sk);
        gmcrypto_sm2_pubkey_free(pk);
    }
}

// ============================================================
// Version
// ============================================================

#[test]
fn version_string_matches_crate() {
    let p = gmcrypto_c::gmcrypto_version();
    assert!(!p.is_null());
    // SAFETY: gmcrypto_version returns a static NUL-terminated CStr.
    let s = unsafe { core::ffi::CStr::from_ptr(p) };
    // gmcrypto_version() is derived from CARGO_PKG_VERSION, so it must track
    // the crate version exactly (the literal previously drifted to "0.4.0").
    let v = s.to_str().expect("ASCII version string");
    assert_eq!(
        v,
        env!("CARGO_PKG_VERSION"),
        "FFI version {v} must equal the crate version",
    );
}

// ============================================================
// SM4 AEAD — single-shot (v0.9 W4). Gated on `sm4-aead`.
// ============================================================

use gmcrypto_c::{
    gmcrypto_sm4_ccm_decrypt, gmcrypto_sm4_ccm_decryptor_finalize_verify,
    gmcrypto_sm4_ccm_decryptor_free, gmcrypto_sm4_ccm_decryptor_new, gmcrypto_sm4_ccm_decryptor_t,
    gmcrypto_sm4_ccm_decryptor_update, gmcrypto_sm4_ccm_encrypt,
    gmcrypto_sm4_ccm_encryptor_finalize, gmcrypto_sm4_ccm_encryptor_free,
    gmcrypto_sm4_ccm_encryptor_new, gmcrypto_sm4_ccm_encryptor_t,
    gmcrypto_sm4_ccm_encryptor_update, gmcrypto_sm4_gcm_decrypt,
    gmcrypto_sm4_gcm_decrypt_with_tag_len, gmcrypto_sm4_gcm_decryptor_finalize_verify,
    gmcrypto_sm4_gcm_decryptor_free, gmcrypto_sm4_gcm_decryptor_new,
    gmcrypto_sm4_gcm_decryptor_update, gmcrypto_sm4_gcm_encrypt,
    gmcrypto_sm4_gcm_encrypt_with_tag_len, gmcrypto_sm4_gcm_encryptor_finalize,
    gmcrypto_sm4_gcm_encryptor_finalize_with_tag_len, gmcrypto_sm4_gcm_encryptor_free,
    gmcrypto_sm4_gcm_encryptor_new, gmcrypto_sm4_gcm_encryptor_update,
};

#[test]
fn sm4_gcm_round_trip_matches_core() {
    let key = [0x42u8; 16];
    let nonce = [0x01u8; 12];
    let aad = b"associated header";
    let pt = b"the quick brown fox jumps over the lazy dog"; // 43 bytes

    let mut ct = vec![0u8; pt.len()];
    let mut ct_actual = 0usize;
    let mut tag = [0u8; 16];
    let r = unsafe {
        gmcrypto_sm4_gcm_encrypt(
            key.as_ptr(),
            nonce.as_ptr(),
            nonce.len(),
            aad.as_ptr(),
            aad.len(),
            pt.as_ptr(),
            pt.len(),
            ct.as_mut_ptr(),
            ct.len(),
            &mut ct_actual,
            tag.as_mut_ptr(),
        )
    };
    assert_eq!(r, GMCRYPTO_OK);
    assert_eq!(ct_actual, pt.len());

    // Byte-equivalence with the core API.
    let (core_ct, core_tag) =
        gmcrypto_core::sm4::mode_gcm::encrypt(&key, &nonce, aad, pt).expect("under ceiling");
    assert_eq!(ct, core_ct);
    assert_eq!(tag, core_tag);

    // Round-trip decrypt through the FFI.
    let mut pt_back = vec![0u8; ct.len()];
    let mut pt_actual = 0usize;
    let r = unsafe {
        gmcrypto_sm4_gcm_decrypt(
            key.as_ptr(),
            nonce.as_ptr(),
            nonce.len(),
            aad.as_ptr(),
            aad.len(),
            ct.as_ptr(),
            ct.len(),
            tag.as_ptr(),
            pt_back.as_mut_ptr(),
            pt_back.len(),
            &mut pt_actual,
        )
    };
    assert_eq!(r, GMCRYPTO_OK);
    pt_back.truncate(pt_actual);
    assert_eq!(pt_back.as_slice(), pt.as_slice());
}

#[test]
fn sm4_gcm_tampered_tag_returns_err() {
    let key = [0x42u8; 16];
    let nonce = [0x01u8; 12];
    let aad = b"h";
    let pt = b"tamper target";
    let (ct, mut tag) =
        gmcrypto_core::sm4::mode_gcm::encrypt(&key, &nonce, aad, pt).expect("under ceiling");
    tag[0] ^= 0x01;
    let mut pt_back = vec![0u8; ct.len()];
    let mut pt_actual = 0usize;
    let r = unsafe {
        gmcrypto_sm4_gcm_decrypt(
            key.as_ptr(),
            nonce.as_ptr(),
            nonce.len(),
            aad.as_ptr(),
            aad.len(),
            ct.as_ptr(),
            ct.len(),
            tag.as_ptr(),
            pt_back.as_mut_ptr(),
            pt_back.len(),
            &mut pt_actual,
        )
    };
    assert_eq!(r, GMCRYPTO_ERR);
}

#[test]
fn sm4_gcm_tag_len_12_round_trip_matches_core() {
    let key = [0x42u8; 16];
    let nonce = [0x01u8; 12];
    let aad = b"hdr";
    let pt = b"truncated tag round trip";
    let tag_len = 12usize;

    let mut ct = vec![0u8; pt.len()];
    let mut ct_actual = 0usize;
    let mut tag = vec![0u8; tag_len];
    let r = unsafe {
        gmcrypto_sm4_gcm_encrypt_with_tag_len(
            key.as_ptr(),
            nonce.as_ptr(),
            nonce.len(),
            aad.as_ptr(),
            aad.len(),
            pt.as_ptr(),
            pt.len(),
            tag_len,
            ct.as_mut_ptr(),
            ct.len(),
            &mut ct_actual,
            tag.as_mut_ptr(),
        )
    };
    assert_eq!(r, GMCRYPTO_OK);

    let tl = gmcrypto_core::sm4::GcmTagLen::new(tag_len).unwrap();
    let (core_ct, core_tag) =
        gmcrypto_core::sm4::mode_gcm::encrypt_with_tag_len(&key, &nonce, aad, pt, tl)
            .expect("under ceiling");
    assert_eq!(ct, core_ct);
    assert_eq!(tag, core_tag);

    let mut pt_back = vec![0u8; ct.len()];
    let mut pt_actual = 0usize;
    let r = unsafe {
        gmcrypto_sm4_gcm_decrypt_with_tag_len(
            key.as_ptr(),
            nonce.as_ptr(),
            nonce.len(),
            aad.as_ptr(),
            aad.len(),
            ct.as_ptr(),
            ct.len(),
            tag.as_ptr(),
            tag_len,
            pt_back.as_mut_ptr(),
            pt_back.len(),
            &mut pt_actual,
        )
    };
    assert_eq!(r, GMCRYPTO_OK);
    pt_back.truncate(pt_actual);
    assert_eq!(pt_back.as_slice(), pt.as_slice());
}

#[test]
fn sm4_gcm_invalid_tag_len_returns_err() {
    let key = [0x42u8; 16];
    let nonce = [0x01u8; 12];
    let aad = b"h";
    let pt = b"x";
    let mut ct = vec![0u8; pt.len()];
    let mut ct_actual = 0usize;
    let mut tag = vec![0u8; 5];
    // tag_len = 5 is not in {4,8,12,13,14,15,16}.
    let r = unsafe {
        gmcrypto_sm4_gcm_encrypt_with_tag_len(
            key.as_ptr(),
            nonce.as_ptr(),
            nonce.len(),
            aad.as_ptr(),
            aad.len(),
            pt.as_ptr(),
            pt.len(),
            5,
            ct.as_mut_ptr(),
            ct.len(),
            &mut ct_actual,
            tag.as_mut_ptr(),
        )
    };
    assert_eq!(r, GMCRYPTO_ERR);
}

#[test]
fn sm4_gcm_empty_nonce_rejected_across_oneshot_and_streaming() {
    let key = [0x42u8; 16];
    let mut h = [0u8; 16];
    gmcrypto_core::sm4::Sm4Cipher::new(&key).encrypt_block(&mut h);
    let aad = b"";
    let pt = b"";
    let non_null_empty = [0u8; 1];

    for nonce_ptr in [core::ptr::null(), non_null_empty.as_ptr()] {
        let mut ct = [0u8; 16];
        let mut actual = 99usize;
        let mut tag = [0u8; 16];
        assert_eq!(
            unsafe {
                gmcrypto_sm4_gcm_encrypt(
                    key.as_ptr(),
                    nonce_ptr,
                    0,
                    aad.as_ptr(),
                    0,
                    pt.as_ptr(),
                    0,
                    ct.as_mut_ptr(),
                    ct.len(),
                    &mut actual,
                    tag.as_mut_ptr(),
                )
            },
            GMCRYPTO_ERR
        );
        assert_eq!(
            unsafe {
                gmcrypto_sm4_gcm_decrypt(
                    key.as_ptr(),
                    nonce_ptr,
                    0,
                    aad.as_ptr(),
                    0,
                    ct.as_ptr(),
                    0,
                    h.as_ptr(),
                    ct.as_mut_ptr(),
                    ct.len(),
                    &mut actual,
                )
            },
            GMCRYPTO_ERR
        );
        assert_eq!(
            unsafe {
                gmcrypto_sm4_gcm_encrypt_with_tag_len(
                    key.as_ptr(),
                    nonce_ptr,
                    0,
                    aad.as_ptr(),
                    0,
                    pt.as_ptr(),
                    0,
                    12,
                    ct.as_mut_ptr(),
                    ct.len(),
                    &mut actual,
                    tag.as_mut_ptr(),
                )
            },
            GMCRYPTO_ERR
        );
        assert_eq!(
            unsafe {
                gmcrypto_sm4_gcm_decrypt_with_tag_len(
                    key.as_ptr(),
                    nonce_ptr,
                    0,
                    aad.as_ptr(),
                    0,
                    ct.as_ptr(),
                    0,
                    h.as_ptr(),
                    12,
                    ct.as_mut_ptr(),
                    ct.len(),
                    &mut actual,
                )
            },
            GMCRYPTO_ERR
        );
        assert!(
            unsafe { gmcrypto_sm4_gcm_encryptor_new(key.as_ptr(), nonce_ptr, 0, aad.as_ptr(), 0) }
                .is_null()
        );
        assert!(
            unsafe { gmcrypto_sm4_gcm_decryptor_new(key.as_ptr(), nonce_ptr, 0, aad.as_ptr(), 0) }
                .is_null()
        );
    }
}

#[test]
fn sm4_ccm_round_trip_matches_core() {
    let key = [0x42u8; 16];
    let nonce = [0x01u8; 12];
    let aad = b"associated header";
    let pt = b"the quick brown fox"; // 19 bytes
    let tag_len = 16usize;

    // Output is ciphertext ‖ tag = pt.len() + tag_len.
    let mut out = vec![0u8; pt.len() + tag_len];
    let mut out_actual = 0usize;
    let r = unsafe {
        gmcrypto_sm4_ccm_encrypt(
            key.as_ptr(),
            nonce.as_ptr(),
            nonce.len(),
            aad.as_ptr(),
            aad.len(),
            pt.as_ptr(),
            pt.len(),
            tag_len,
            out.as_mut_ptr(),
            out.len(),
            &mut out_actual,
        )
    };
    assert_eq!(r, GMCRYPTO_OK);
    assert_eq!(out_actual, pt.len() + tag_len);

    let core_out = gmcrypto_core::sm4::mode_ccm::encrypt(&key, &nonce, aad, pt, tag_len)
        .expect("valid params");
    assert_eq!(out, core_out);

    // Round-trip decrypt through the FFI.
    let mut pt_back = vec![0u8; pt.len()];
    let mut pt_actual = 0usize;
    let r = unsafe {
        gmcrypto_sm4_ccm_decrypt(
            key.as_ptr(),
            nonce.as_ptr(),
            nonce.len(),
            aad.as_ptr(),
            aad.len(),
            out.as_ptr(),
            out.len(),
            tag_len,
            pt_back.as_mut_ptr(),
            pt_back.len(),
            &mut pt_actual,
        )
    };
    assert_eq!(r, GMCRYPTO_OK);
    pt_back.truncate(pt_actual);
    assert_eq!(pt_back.as_slice(), pt.as_slice());
}

#[test]
fn sm4_ccm_invalid_nonce_len_returns_err() {
    let key = [0x42u8; 16];
    let nonce = [0x01u8; 6]; // 6 < 7, out of range
    let aad = b"h";
    let pt = b"x";
    let tag_len = 16usize;
    let mut out = vec![0u8; pt.len() + tag_len];
    let mut out_actual = 0usize;
    let r = unsafe {
        gmcrypto_sm4_ccm_encrypt(
            key.as_ptr(),
            nonce.as_ptr(),
            nonce.len(),
            aad.as_ptr(),
            aad.len(),
            pt.as_ptr(),
            pt.len(),
            tag_len,
            out.as_mut_ptr(),
            out.len(),
            &mut out_actual,
        )
    };
    assert_eq!(r, GMCRYPTO_ERR);
}

// ============================================================
// SM4-GCM AEAD — streaming / incremental-input (v0.10). Gated on
// `sm4-aead`.
// ============================================================

#[test]
fn sm4_gcm_encryptor_new_then_free_is_clean() {
    let key = [0x42u8; 16];
    let nonce = [0x01u8; 12];
    let aad = b"hdr";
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
    // free without finalizing (abort path) must not leak / crash.
    unsafe { gmcrypto_sm4_gcm_encryptor_free(enc) };
    // free(NULL) is a no-op.
    unsafe { gmcrypto_sm4_gcm_encryptor_free(core::ptr::null_mut()) };
}

#[test]
fn sm4_gcm_encryptor_chunked_matches_core() {
    let key = [0x42u8; 16];
    let nonce = [0x01u8; 12];
    let aad = b"associated header";
    let pt: Vec<u8> = (0..200u8).map(|i| i ^ (i >> 3)).collect();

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

    let mut ct = Vec::new();
    for chunk in pt.chunks(17) {
        let mut buf = vec![0u8; chunk.len()];
        let mut actual = 0usize;
        let r = unsafe {
            gmcrypto_sm4_gcm_encryptor_update(
                enc,
                chunk.as_ptr(),
                chunk.len(),
                buf.as_mut_ptr(),
                buf.len(),
                &mut actual,
            )
        };
        assert_eq!(r, GMCRYPTO_OK);
        assert_eq!(actual, chunk.len()); // GCM ct len == pt len
        ct.extend_from_slice(&buf[..actual]);
    }
    // free here (update-only test): finalize would consume the handle,
    // but we are not exercising the tag in this test.
    unsafe { gmcrypto_sm4_gcm_encryptor_free(enc) };

    let (core_ct, _core_tag) =
        gmcrypto_core::sm4::mode_gcm::encrypt(&key, &nonce, aad, &pt).expect("under ceiling");
    assert_eq!(ct, core_ct);
}

#[test]
fn sm4_gcm_encryptor_finalize_matches_core() {
    let key = [0x42u8; 16];
    let nonce = [0x01u8; 12];
    let aad = b"hdr";
    let pt = b"finalize emits the tag";

    // full 16-byte tag
    let enc = unsafe {
        gmcrypto_sm4_gcm_encryptor_new(
            key.as_ptr(),
            nonce.as_ptr(),
            nonce.len(),
            aad.as_ptr(),
            aad.len(),
        )
    };
    let mut ct = vec![0u8; pt.len()];
    let mut actual = 0usize;
    assert_eq!(
        unsafe {
            gmcrypto_sm4_gcm_encryptor_update(
                enc,
                pt.as_ptr(),
                pt.len(),
                ct.as_mut_ptr(),
                ct.len(),
                &mut actual,
            )
        },
        GMCRYPTO_OK
    );
    let mut tag = [0u8; 16];
    assert_eq!(
        unsafe { gmcrypto_sm4_gcm_encryptor_finalize(enc, tag.as_mut_ptr()) },
        GMCRYPTO_OK
    );
    let (core_ct, core_tag) =
        gmcrypto_core::sm4::mode_gcm::encrypt(&key, &nonce, aad, pt).expect("under ceiling");
    assert_eq!(ct, core_ct);
    assert_eq!(tag, core_tag);

    // truncated 12-byte tag
    let enc = unsafe {
        gmcrypto_sm4_gcm_encryptor_new(
            key.as_ptr(),
            nonce.as_ptr(),
            nonce.len(),
            aad.as_ptr(),
            aad.len(),
        )
    };
    let mut ct2 = vec![0u8; pt.len()];
    let mut a2 = 0usize;
    assert_eq!(
        unsafe {
            gmcrypto_sm4_gcm_encryptor_update(
                enc,
                pt.as_ptr(),
                pt.len(),
                ct2.as_mut_ptr(),
                ct2.len(),
                &mut a2,
            )
        },
        GMCRYPTO_OK
    );
    let mut tag12 = vec![0u8; 12];
    let mut tl_actual = 0usize;
    assert_eq!(
        unsafe {
            gmcrypto_sm4_gcm_encryptor_finalize_with_tag_len(
                enc,
                12,
                tag12.as_mut_ptr(),
                tag12.len(),
                &mut tl_actual,
            )
        },
        GMCRYPTO_OK
    );
    assert_eq!(tl_actual, 12);
    assert_eq!(tag12.as_slice(), &core_tag[..12]);
}

unsafe fn assert_gcm_preflight_errors(
    enc: *mut gmcrypto_c::gmcrypto_sm4_gcm_encryptor_t,
    chunk: &[u8],
) {
    let mut scratch = vec![0xA5u8; chunk.len()];
    let mut actual = 77usize;
    let mut short = vec![0x5Au8; chunk.len() - 1];
    unsafe {
        assert_eq!(
            gmcrypto_sm4_gcm_encryptor_update(
                enc,
                chunk.as_ptr(),
                chunk.len(),
                scratch.as_mut_ptr(),
                scratch.len(),
                core::ptr::null_mut(),
            ),
            GMCRYPTO_ERR
        );
        assert!(scratch.iter().all(|&b| b == 0xA5));
        assert_eq!(
            gmcrypto_sm4_gcm_encryptor_update(
                enc,
                core::ptr::null(),
                chunk.len(),
                scratch.as_mut_ptr(),
                scratch.len(),
                &raw mut actual,
            ),
            GMCRYPTO_ERR
        );
        assert_eq!(actual, 77);
        actual = 0;
        assert_eq!(
            gmcrypto_sm4_gcm_encryptor_update(
                enc,
                chunk.as_ptr(),
                chunk.len(),
                short.as_mut_ptr(),
                short.len(),
                &raw mut actual,
            ),
            GMCRYPTO_ERR
        );
        assert_eq!(actual, chunk.len());
        assert!(short.iter().all(|&b| b == 0x5A));
        actual = 0;
        assert_eq!(
            gmcrypto_sm4_gcm_encryptor_update(
                enc,
                chunk.as_ptr(),
                chunk.len(),
                core::ptr::null_mut(),
                chunk.len(),
                &raw mut actual,
            ),
            GMCRYPTO_ERR
        );
        assert_eq!(actual, chunk.len());
        actual = 99;
        assert_eq!(
            gmcrypto_sm4_gcm_encryptor_update(
                enc,
                core::ptr::null(),
                0,
                core::ptr::null_mut(),
                0,
                &raw mut actual,
            ),
            GMCRYPTO_OK
        );
        assert_eq!(actual, 0);
    }
}

#[test]
fn sm4_gcm_encryptor_update_preflight_preserves_stream() {
    let (key, nonce, aad) = ([0x42u8; 16], [0x01u8; 12], b"preflight aad");
    let (c1, c2, c3) = (
        &b"five!"[..],
        &b"second chunk spanning block boundary cleanly"[..],
        &b"tail"[..],
    );
    let full_pt = [c1, c2, c3].concat();
    let (core_ct, core_tag) =
        gmcrypto_core::sm4::mode_gcm::encrypt(&key, &nonce, aad, &full_pt).expect("under ceiling");

    for truncated in [false, true] {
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

        let mut ct = Vec::new();
        for (idx, chunk) in [c1, c2, c3].into_iter().enumerate() {
            if idx == 1 {
                unsafe { assert_gcm_preflight_errors(enc, chunk) };
            }
            let (mut buf, mut actual) = (vec![0u8; chunk.len()], 0usize);
            let rc = unsafe {
                gmcrypto_sm4_gcm_encryptor_update(
                    enc,
                    chunk.as_ptr(),
                    chunk.len(),
                    buf.as_mut_ptr(),
                    buf.len(),
                    &raw mut actual,
                )
            };
            assert_eq!((rc, actual), (GMCRYPTO_OK, chunk.len()));
            ct.extend_from_slice(&buf);
        }
        assert_eq!(ct, core_ct);

        if truncated {
            let (mut tag12, mut tag_actual) = ([0u8; 12], 0usize);
            let rc = unsafe {
                gmcrypto_sm4_gcm_encryptor_finalize_with_tag_len(
                    enc,
                    12,
                    tag12.as_mut_ptr(),
                    tag12.len(),
                    &raw mut tag_actual,
                )
            };
            assert_eq!((rc, tag_actual), (GMCRYPTO_OK, 12));
            assert_eq!(&tag12[..], &core_tag[..12]);
        } else {
            let mut tag = [0u8; 16];
            assert_eq!(
                unsafe { gmcrypto_sm4_gcm_encryptor_finalize(enc, tag.as_mut_ptr()) },
                GMCRYPTO_OK
            );
            assert_eq!(tag, core_tag);
        }
    }
}

#[test]
fn sm4_gcm_decryptor_new_then_free_is_clean() {
    let key = [0x42u8; 16];
    let nonce = [0x01u8; 12];
    let aad = b"hdr";
    let dec = unsafe {
        gmcrypto_sm4_gcm_decryptor_new(
            key.as_ptr(),
            nonce.as_ptr(),
            nonce.len(),
            aad.as_ptr(),
            aad.len(),
        )
    };
    assert!(!dec.is_null());
    // abort path: free without verifying must not leak / crash.
    unsafe { gmcrypto_sm4_gcm_decryptor_free(dec) };
    // free(NULL) is a no-op.
    unsafe { gmcrypto_sm4_gcm_decryptor_free(core::ptr::null_mut()) };
}

#[test]
fn sm4_gcm_decryptor_chunked_round_trip() {
    let key = [0x42u8; 16];
    let nonce = [0x01u8; 12];
    let aad = b"associated header";
    let pt: Vec<u8> = (0..200u8).map(|i| i ^ (i >> 3)).collect();
    let (ct, tag) =
        gmcrypto_core::sm4::mode_gcm::encrypt(&key, &nonce, aad, &pt).expect("under ceiling");

    let dec = unsafe {
        gmcrypto_sm4_gcm_decryptor_new(
            key.as_ptr(),
            nonce.as_ptr(),
            nonce.len(),
            aad.as_ptr(),
            aad.len(),
        )
    };
    assert!(!dec.is_null());
    for chunk in ct.chunks(11) {
        let r = unsafe { gmcrypto_sm4_gcm_decryptor_update(dec, chunk.as_ptr(), chunk.len()) };
        assert_eq!(r, GMCRYPTO_OK);
    }
    let mut out = vec![0u8; ct.len()];
    let mut actual = 0usize;
    let r = unsafe {
        gmcrypto_sm4_gcm_decryptor_finalize_verify(
            dec,
            tag.as_ptr(),
            tag.len(),
            out.as_mut_ptr(),
            out.len(),
            &mut actual,
        )
    };
    assert_eq!(r, GMCRYPTO_OK);
    out.truncate(actual);
    assert_eq!(out, pt);
}

#[test]
fn sm4_gcm_decryptor_tamper_and_bad_len_return_err() {
    let key = [0x42u8; 16];
    let nonce = [0x01u8; 12];
    let aad = b"h";
    let pt = b"tamper target across the c boundary";
    let (ct, mut tag) =
        gmcrypto_core::sm4::mode_gcm::encrypt(&key, &nonce, aad, pt).expect("under ceiling");

    // tampered tag → ERR, out_actual_len zeroed, no plaintext.
    tag[0] ^= 0x01;
    let dec = unsafe {
        gmcrypto_sm4_gcm_decryptor_new(
            key.as_ptr(),
            nonce.as_ptr(),
            nonce.len(),
            aad.as_ptr(),
            aad.len(),
        )
    };
    unsafe { gmcrypto_sm4_gcm_decryptor_update(dec, ct.as_ptr(), ct.len()) };
    let mut out = vec![0u8; ct.len()];
    let mut actual = 7usize; // sentinel; must be overwritten to 0
    let r = unsafe {
        gmcrypto_sm4_gcm_decryptor_finalize_verify(
            dec,
            tag.as_ptr(),
            tag.len(),
            out.as_mut_ptr(),
            out.len(),
            &mut actual,
        )
    };
    assert_eq!(r, GMCRYPTO_ERR);
    assert_eq!(actual, 0);

    // invalid tag_len (5 ∉ valid set) → ERR.
    let (ct2, tag2) =
        gmcrypto_core::sm4::mode_gcm::encrypt(&key, &nonce, aad, pt).expect("under ceiling");
    let dec2 = unsafe {
        gmcrypto_sm4_gcm_decryptor_new(
            key.as_ptr(),
            nonce.as_ptr(),
            nonce.len(),
            aad.as_ptr(),
            aad.len(),
        )
    };
    unsafe { gmcrypto_sm4_gcm_decryptor_update(dec2, ct2.as_ptr(), ct2.len()) };
    let mut out2 = vec![0u8; ct2.len()];
    let mut a2 = 0usize;
    let r2 = unsafe {
        gmcrypto_sm4_gcm_decryptor_finalize_verify(
            dec2,
            tag2.as_ptr(),
            5,
            out2.as_mut_ptr(),
            out2.len(),
            &mut a2,
        )
    };
    assert_eq!(r2, GMCRYPTO_ERR);
}

// ============================================================
// SM4-CCM — length-committed streaming encryptor (v1.13, spec Q13.2–Q13.6).
// ============================================================

const CCM_KEY: [u8; 16] = [0x42u8; 16];
const CCM_NONCE_12: [u8; 12] = [0x01u8; 12];
const CCM_AAD: &[u8] = b"associated header";

#[allow(clippy::cast_possible_truncation)]
fn ccm_payload(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i as u8) ^ ((i as u8) >> 3)).collect()
}

/// Construct an encryptor over the shared fixtures; panics on NULL.
unsafe fn ccm_enc(
    nonce: &[u8],
    plaintext_len: usize,
    tag_len: usize,
) -> *mut gmcrypto_sm4_ccm_encryptor_t {
    let enc = unsafe {
        gmcrypto_sm4_ccm_encryptor_new(
            CCM_KEY.as_ptr(),
            nonce.as_ptr(),
            nonce.len(),
            CCM_AAD.as_ptr(),
            CCM_AAD.len(),
            plaintext_len,
            tag_len,
        )
    };
    assert!(!enc.is_null(), "encryptor_new must accept valid params");
    enc
}

#[test]
fn sm4_ccm_encryptor_new_then_free_is_clean() {
    let enc = unsafe { ccm_enc(&CCM_NONCE_12, 32, 16) };
    unsafe { gmcrypto_sm4_ccm_encryptor_free(enc) };
    unsafe { gmcrypto_sm4_ccm_encryptor_free(core::ptr::null_mut()) };
}

#[test]
fn sm4_ccm_encryptor_new_rejects_invalid_params() {
    let bad_nonce_6 = [0x01u8; 6];
    let bad_nonce_14 = [0x01u8; 14];
    let nonce_13 = [0x01u8; 13];
    let cases: [(&[u8], usize, usize, *const u8, usize); 5] = [
        (&bad_nonce_6, 32, 16, CCM_AAD.as_ptr(), CCM_AAD.len()),
        (&bad_nonce_14, 32, 16, CCM_AAD.as_ptr(), CCM_AAD.len()),
        (&CCM_NONCE_12, 32, 5, CCM_AAD.as_ptr(), CCM_AAD.len()), // tag_len ∉ {4,6,..,16}
        (&nonce_13, 65_536, 16, CCM_AAD.as_ptr(), CCM_AAD.len()), // q = 2 → ceiling 65 535
        (&CCM_NONCE_12, 32, 16, core::ptr::null(), 3),           // NULL aad with aad_len > 0
    ];
    for (nonce, pt_len, tag_len, aad, aad_len) in cases {
        let enc = unsafe {
            gmcrypto_sm4_ccm_encryptor_new(
                CCM_KEY.as_ptr(),
                nonce.as_ptr(),
                nonce.len(),
                aad,
                aad_len,
                pt_len,
                tag_len,
            )
        };
        assert!(
            enc.is_null(),
            "nonce_len={} pt_len={pt_len} tag_len={tag_len}",
            nonce.len()
        );
    }
}

#[test]
fn sm4_ccm_encryptor_chunked_matches_core() {
    let pt = ccm_payload(200);
    let enc = unsafe { ccm_enc(&CCM_NONCE_12, pt.len(), 16) };
    let mut ct = Vec::new();
    for chunk in pt.chunks(17) {
        let mut buf = vec![0u8; chunk.len()];
        let mut actual = 0usize;
        let r = unsafe {
            gmcrypto_sm4_ccm_encryptor_update(
                enc,
                chunk.as_ptr(),
                chunk.len(),
                buf.as_mut_ptr(),
                buf.len(),
                &mut actual,
            )
        };
        assert_eq!(r, GMCRYPTO_OK);
        assert_eq!(actual, chunk.len());
        ct.extend_from_slice(&buf[..actual]);
    }
    unsafe { gmcrypto_sm4_ccm_encryptor_free(enc) };

    let core_out = gmcrypto_core::sm4::mode_ccm::encrypt(&CCM_KEY, &CCM_NONCE_12, CCM_AAD, &pt, 16)
        .expect("valid params");
    assert_eq!(ct, core_out[..pt.len()]);
}

#[test]
fn sm4_ccm_encryptor_finalize_matches_core() {
    let pt = ccm_payload(45);
    for tag_len in [4usize, 16] {
        let enc = unsafe { ccm_enc(&CCM_NONCE_12, pt.len(), tag_len) };
        let mut buf = vec![0u8; pt.len()];
        let mut actual = 0usize;
        let r = unsafe {
            gmcrypto_sm4_ccm_encryptor_update(
                enc,
                pt.as_ptr(),
                pt.len(),
                buf.as_mut_ptr(),
                buf.len(),
                &mut actual,
            )
        };
        assert_eq!(r, GMCRYPTO_OK);
        let mut tag = vec![0u8; 16];
        let mut tag_actual = 0usize;
        let r = unsafe {
            gmcrypto_sm4_ccm_encryptor_finalize(enc, tag.as_mut_ptr(), tag.len(), &mut tag_actual)
        };
        assert_eq!(r, GMCRYPTO_OK);
        assert_eq!(tag_actual, tag_len);
        let core_out =
            gmcrypto_core::sm4::mode_ccm::encrypt(&CCM_KEY, &CCM_NONCE_12, CCM_AAD, &pt, tag_len)
                .expect("valid params");
        assert_eq!(&buf[..actual], &core_out[..pt.len()]);
        assert_eq!(&tag[..tag_actual], &core_out[pt.len()..]);
        // finalize consumed the handle: no free.
    }
}

#[test]
fn sm4_ccm_encryptor_overfeed_poisons() {
    let enc = unsafe { ccm_enc(&CCM_NONCE_12, 32, 16) };
    let too_many = [0x11u8; 33];
    let mut buf = vec![0u8; 64];
    let mut actual = 7usize; // sentinel; must be overwritten to 0
    let r = unsafe {
        gmcrypto_sm4_ccm_encryptor_update(
            enc,
            too_many.as_ptr(),
            too_many.len(),
            buf.as_mut_ptr(),
            buf.len(),
            &mut actual,
        )
    };
    assert_eq!(r, GMCRYPTO_ERR);
    assert_eq!(actual, 0);
    // Poisoned: a following in-budget update also fails and reports 0.
    let one = [0x22u8; 1];
    let mut actual2 = 7usize;
    let r = unsafe {
        gmcrypto_sm4_ccm_encryptor_update(
            enc,
            one.as_ptr(),
            1,
            buf.as_mut_ptr(),
            buf.len(),
            &mut actual2,
        )
    };
    assert_eq!(r, GMCRYPTO_ERR);
    assert_eq!(actual2, 0);
    // finalize on a poisoned handle: ERR, 0 bytes, handle consumed.
    let mut tag = [0u8; 16];
    let mut tag_actual = 7usize;
    let r =
        unsafe { gmcrypto_sm4_ccm_encryptor_finalize(enc, tag.as_mut_ptr(), 16, &mut tag_actual) };
    assert_eq!(r, GMCRYPTO_ERR);
    assert_eq!(tag_actual, 0);
}

#[test]
fn sm4_ccm_encryptor_underfeed_finalize_is_err() {
    let enc = unsafe { ccm_enc(&CCM_NONCE_12, 32, 16) };
    let half = [0x33u8; 16];
    let mut buf = vec![0u8; 16];
    let mut actual = 0usize;
    let r = unsafe {
        gmcrypto_sm4_ccm_encryptor_update(enc, half.as_ptr(), 16, buf.as_mut_ptr(), 16, &mut actual)
    };
    assert_eq!(r, GMCRYPTO_OK);
    assert_eq!(actual, 16);
    let mut tag = [0u8; 16];
    let mut tag_actual = 7usize;
    let r =
        unsafe { gmcrypto_sm4_ccm_encryptor_finalize(enc, tag.as_mut_ptr(), 16, &mut tag_actual) };
    assert_eq!(r, GMCRYPTO_ERR);
    assert_eq!(tag_actual, 0);
}

#[test]
fn sm4_ccm_encryptor_update_short_out_reports_required_len() {
    let enc = unsafe { ccm_enc(&CCM_NONCE_12, 17, 16) };
    let chunk = [0x44u8; 17];
    let mut small = [0u8; 3];
    let mut actual = 0usize;
    let r = unsafe {
        gmcrypto_sm4_ccm_encryptor_update(
            enc,
            chunk.as_ptr(),
            17,
            small.as_mut_ptr(),
            3,
            &mut actual,
        )
    };
    assert_eq!(r, GMCRYPTO_ERR);
    assert_eq!(actual, 17);
    unsafe { gmcrypto_sm4_ccm_encryptor_free(enc) }; // _update does not consume
}

// ============================================================
// SM4-CCM — incremental-input buffered decryptor (v1.13, spec Q13.4–Q13.6).
// ============================================================

unsafe fn ccm_dec(nonce: &[u8]) -> *mut gmcrypto_sm4_ccm_decryptor_t {
    let dec = unsafe {
        gmcrypto_sm4_ccm_decryptor_new(
            CCM_KEY.as_ptr(),
            nonce.as_ptr(),
            nonce.len(),
            CCM_AAD.as_ptr(),
            CCM_AAD.len(),
        )
    };
    assert!(!dec.is_null(), "decryptor_new must accept a valid nonce");
    dec
}

#[test]
fn sm4_ccm_decryptor_new_then_free_is_clean() {
    let dec = unsafe { ccm_dec(&CCM_NONCE_12) };
    unsafe { gmcrypto_sm4_ccm_decryptor_free(dec) };
    unsafe { gmcrypto_sm4_ccm_decryptor_free(core::ptr::null_mut()) };
    let bad_nonce = [0x01u8; 6];
    let dec = unsafe {
        gmcrypto_sm4_ccm_decryptor_new(
            CCM_KEY.as_ptr(),
            bad_nonce.as_ptr(),
            bad_nonce.len(),
            CCM_AAD.as_ptr(),
            CCM_AAD.len(),
        )
    };
    assert!(dec.is_null());
}

#[test]
fn sm4_ccm_decryptor_chunked_round_trip() {
    let pt = ccm_payload(200);
    let core_out = gmcrypto_core::sm4::mode_ccm::encrypt(&CCM_KEY, &CCM_NONCE_12, CCM_AAD, &pt, 16)
        .expect("valid params");
    let (ct, tag) = core_out.split_at(pt.len());

    // (a) single-shot ciphertext, fed in 7-byte chunks.
    let dec = unsafe { ccm_dec(&CCM_NONCE_12) };
    for chunk in ct.chunks(7) {
        let r = unsafe { gmcrypto_sm4_ccm_decryptor_update(dec, chunk.as_ptr(), chunk.len()) };
        assert_eq!(r, GMCRYPTO_OK);
    }
    let mut out = vec![0u8; ct.len()];
    let mut actual = 0usize;
    let r = unsafe {
        gmcrypto_sm4_ccm_decryptor_finalize_verify(
            dec,
            tag.as_ptr(),
            tag.len(),
            out.as_mut_ptr(),
            out.len(),
            &mut actual,
        )
    };
    assert_eq!(r, GMCRYPTO_OK);
    assert_eq!(&out[..actual], &pt[..]);

    // (b) the streaming encryptor's own output, fed in 11-byte chunks.
    let enc = unsafe { ccm_enc(&CCM_NONCE_12, pt.len(), 8) };
    let mut sct = vec![0u8; pt.len()];
    let mut sct_len = 0usize;
    let r = unsafe {
        gmcrypto_sm4_ccm_encryptor_update(
            enc,
            pt.as_ptr(),
            pt.len(),
            sct.as_mut_ptr(),
            sct.len(),
            &mut sct_len,
        )
    };
    assert_eq!(r, GMCRYPTO_OK);
    let mut stag = [0u8; 16];
    let mut stag_len = 0usize;
    let r =
        unsafe { gmcrypto_sm4_ccm_encryptor_finalize(enc, stag.as_mut_ptr(), 16, &mut stag_len) };
    assert_eq!(r, GMCRYPTO_OK);
    assert_eq!(stag_len, 8);

    let dec = unsafe { ccm_dec(&CCM_NONCE_12) };
    for chunk in sct[..sct_len].chunks(11) {
        let r = unsafe { gmcrypto_sm4_ccm_decryptor_update(dec, chunk.as_ptr(), chunk.len()) };
        assert_eq!(r, GMCRYPTO_OK);
    }
    let mut out2 = vec![0u8; sct_len];
    let mut actual2 = 0usize;
    let r = unsafe {
        gmcrypto_sm4_ccm_decryptor_finalize_verify(
            dec,
            stag.as_ptr(),
            stag_len,
            out2.as_mut_ptr(),
            out2.len(),
            &mut actual2,
        )
    };
    assert_eq!(r, GMCRYPTO_OK);
    assert_eq!(&out2[..actual2], &pt[..]);
}

#[test]
fn sm4_ccm_decryptor_tamper_and_bad_len_return_err() {
    let pt = ccm_payload(64);
    let core_out = gmcrypto_core::sm4::mode_ccm::encrypt(&CCM_KEY, &CCM_NONCE_12, CCM_AAD, &pt, 16)
        .expect("valid params");
    let (ct, tag) = core_out.split_at(pt.len());

    // flipped tag byte → ERR, *out_actual_len == 0, no plaintext.
    let mut bad_tag = tag.to_vec();
    bad_tag[0] ^= 0x01;
    let dec = unsafe { ccm_dec(&CCM_NONCE_12) };
    unsafe { gmcrypto_sm4_ccm_decryptor_update(dec, ct.as_ptr(), ct.len()) };
    let mut out = vec![0xEEu8; ct.len()];
    let mut actual = 7usize;
    let r = unsafe {
        gmcrypto_sm4_ccm_decryptor_finalize_verify(
            dec,
            bad_tag.as_ptr(),
            bad_tag.len(),
            out.as_mut_ptr(),
            out.len(),
            &mut actual,
        )
    };
    assert_eq!(r, GMCRYPTO_ERR);
    assert_eq!(actual, 0);
    assert!(
        out.iter().all(|&b| b == 0xEE),
        "no plaintext may be written on failure"
    );

    // tag_len = 5 (not in {4,6,8,10,12,14,16}) → ERR.
    let dec = unsafe { ccm_dec(&CCM_NONCE_12) };
    unsafe { gmcrypto_sm4_ccm_decryptor_update(dec, ct.as_ptr(), ct.len()) };
    let mut actual = 7usize;
    let r = unsafe {
        gmcrypto_sm4_ccm_decryptor_finalize_verify(
            dec,
            tag.as_ptr(),
            5,
            out.as_mut_ptr(),
            out.len(),
            &mut actual,
        )
    };
    assert_eq!(r, GMCRYPTO_ERR);
    assert_eq!(actual, 0);
}

#[test]
fn sm4_ccm_decryptor_short_out_reports_required_len() {
    let pt = ccm_payload(40);
    let core_out = gmcrypto_core::sm4::mode_ccm::encrypt(&CCM_KEY, &CCM_NONCE_12, CCM_AAD, &pt, 16)
        .expect("valid params");
    let (ct, tag) = core_out.split_at(pt.len());
    let dec = unsafe { ccm_dec(&CCM_NONCE_12) };
    unsafe { gmcrypto_sm4_ccm_decryptor_update(dec, ct.as_ptr(), ct.len()) };
    let mut small = [0u8; 8];
    let mut actual = 0usize;
    let r = unsafe {
        gmcrypto_sm4_ccm_decryptor_finalize_verify(
            dec,
            tag.as_ptr(),
            tag.len(),
            small.as_mut_ptr(),
            8,
            &mut actual,
        )
    };
    assert_eq!(r, GMCRYPTO_ERR);
    assert_eq!(actual, ct.len()); // verified, but the handle is gone — size up-front
}

#[test]
fn sm4_ccm_decryptor_latch_surfaces_at_finalize() {
    // 13-byte nonce → q = 2 → payload ceiling 65 535 bytes. First prove the
    // boundary is fine: exactly 65 535 bytes with the real tag verifies. Then
    // one byte more, with that same (valid) tag, fails — so the ERR is the
    // latch surfacing at _finalize_verify, not a tag mismatch (spec Q13.4).
    let nonce_13 = [0x05u8; 13];
    let pt = vec![0x99u8; 65_535];
    let core_out = gmcrypto_core::sm4::mode_ccm::encrypt(&CCM_KEY, &nonce_13, CCM_AAD, &pt, 16)
        .expect("65 535 bytes fits q = 2");
    let (ct, tag) = core_out.split_at(pt.len());

    // (a) at the ceiling: OK.
    let dec = unsafe { ccm_dec(&nonce_13) };
    for chunk in ct.chunks(16_384) {
        let r = unsafe { gmcrypto_sm4_ccm_decryptor_update(dec, chunk.as_ptr(), chunk.len()) };
        assert_eq!(r, GMCRYPTO_OK);
    }
    let mut out = vec![0u8; ct.len()];
    let mut actual = 0usize;
    let r = unsafe {
        gmcrypto_sm4_ccm_decryptor_finalize_verify(
            dec,
            tag.as_ptr(),
            tag.len(),
            out.as_mut_ptr(),
            out.len(),
            &mut actual,
        )
    };
    assert_eq!(r, GMCRYPTO_OK);
    assert_eq!(&out[..actual], &pt[..]);

    // (b) one byte past the ceiling: every _update still OK, finalize ERR + 0.
    let dec = unsafe { ccm_dec(&nonce_13) };
    for chunk in ct.chunks(16_384) {
        let r = unsafe { gmcrypto_sm4_ccm_decryptor_update(dec, chunk.as_ptr(), chunk.len()) };
        assert_eq!(r, GMCRYPTO_OK);
    }
    let extra = [0x99u8; 1];
    let r = unsafe { gmcrypto_sm4_ccm_decryptor_update(dec, extra.as_ptr(), 1) };
    assert_eq!(r, GMCRYPTO_OK);
    let mut out2 = vec![0u8; ct.len() + 1];
    let mut actual2 = 7usize;
    let r = unsafe {
        gmcrypto_sm4_ccm_decryptor_finalize_verify(
            dec,
            tag.as_ptr(),
            tag.len(),
            out2.as_mut_ptr(),
            out2.len(),
            &mut actual2,
        )
    };
    assert_eq!(r, GMCRYPTO_ERR);
    assert_eq!(actual2, 0);
}

#[test]
fn sm4_gcm_streaming_c_encrypt_c_decrypt_with_truncated_tag() {
    let key = [0x42u8; 16];
    let nonce = [0x07u8; 12];
    let aad = b"cross direction";
    let pt: Vec<u8> = (0..137u8).map(|i| i.wrapping_mul(31)).collect();

    // Encrypt via C streaming with a 12-byte tag, chunked by 13.
    let enc = unsafe {
        gmcrypto_sm4_gcm_encryptor_new(
            key.as_ptr(),
            nonce.as_ptr(),
            nonce.len(),
            aad.as_ptr(),
            aad.len(),
        )
    };
    let mut ct = Vec::new();
    for chunk in pt.chunks(13) {
        let mut buf = vec![0u8; chunk.len()];
        let mut a = 0usize;
        assert_eq!(
            unsafe {
                gmcrypto_sm4_gcm_encryptor_update(
                    enc,
                    chunk.as_ptr(),
                    chunk.len(),
                    buf.as_mut_ptr(),
                    buf.len(),
                    &mut a,
                )
            },
            GMCRYPTO_OK
        );
        ct.extend_from_slice(&buf[..a]);
    }
    let mut tag = vec![0u8; 12];
    let mut tl = 0usize;
    assert_eq!(
        unsafe {
            gmcrypto_sm4_gcm_encryptor_finalize_with_tag_len(
                enc,
                12,
                tag.as_mut_ptr(),
                tag.len(),
                &mut tl,
            )
        },
        GMCRYPTO_OK
    );

    // Decrypt via C streaming, different chunking (16).
    let dec = unsafe {
        gmcrypto_sm4_gcm_decryptor_new(
            key.as_ptr(),
            nonce.as_ptr(),
            nonce.len(),
            aad.as_ptr(),
            aad.len(),
        )
    };
    for chunk in ct.chunks(16) {
        assert_eq!(
            unsafe { gmcrypto_sm4_gcm_decryptor_update(dec, chunk.as_ptr(), chunk.len()) },
            GMCRYPTO_OK
        );
    }
    let mut out = vec![0u8; ct.len()];
    let mut actual = 0usize;
    assert_eq!(
        unsafe {
            gmcrypto_sm4_gcm_decryptor_finalize_verify(
                dec,
                tag.as_ptr(),
                tag.len(),
                out.as_mut_ptr(),
                out.len(),
                &mut actual,
            )
        },
        GMCRYPTO_OK
    );
    out.truncate(actual);
    assert_eq!(out, pt);
}

#[test]
fn sm4_gcm_streaming_empty_plaintext() {
    let key = [0x42u8; 16];
    let nonce = [0x09u8; 12];
    let aad = b"aad only";
    let enc = unsafe {
        gmcrypto_sm4_gcm_encryptor_new(
            key.as_ptr(),
            nonce.as_ptr(),
            nonce.len(),
            aad.as_ptr(),
            aad.len(),
        )
    };
    let mut tag = [0u8; 16];
    assert_eq!(
        unsafe { gmcrypto_sm4_gcm_encryptor_finalize(enc, tag.as_mut_ptr()) },
        GMCRYPTO_OK
    );
    let dec = unsafe {
        gmcrypto_sm4_gcm_decryptor_new(
            key.as_ptr(),
            nonce.as_ptr(),
            nonce.len(),
            aad.as_ptr(),
            aad.len(),
        )
    };
    let mut out = [0u8; 1];
    let mut actual = 9usize;
    assert_eq!(
        unsafe {
            gmcrypto_sm4_gcm_decryptor_finalize_verify(
                dec,
                tag.as_ptr(),
                tag.len(),
                out.as_mut_ptr(),
                out.len(),
                &mut actual,
            )
        },
        GMCRYPTO_OK
    );
    assert_eq!(actual, 0);

    // cross-check the tag matches core single-shot on empty plaintext.
    let (_core_ct, core_tag) =
        gmcrypto_core::sm4::mode_gcm::encrypt(&key, &nonce, aad, &[]).expect("under ceiling");
    assert_eq!(tag, core_tag);
}

// ============================================================
// v0.13 — SM4-XTS single-shot FFI (cfg-gated on `sm4-xts`).
// ============================================================

use gmcrypto_c::{GMCRYPTO_SM4_XTS_KEY_SIZE, gmcrypto_sm4_xts_decrypt, gmcrypto_sm4_xts_encrypt};

fn xts_key() -> [u8; GMCRYPTO_SM4_XTS_KEY_SIZE] {
    let mut k = [0u8; GMCRYPTO_SM4_XTS_KEY_SIZE];
    k[..16].fill(0x11);
    k[16..].fill(0x22);
    k
}

/// Encrypt via FFI == core `mode_xts::encrypt`, then FFI decrypt round-trips,
/// on a whole-block (48-byte = 3-block) data unit.
#[test]
fn sm4_xts_round_trip_whole_block_matches_core() {
    let key = xts_key();
    let tweak = [0x33u8; 16];
    let pt: Vec<u8> = (0u8..48).collect();

    let mut ct = vec![0u8; pt.len()];
    let mut ct_actual = 0usize;
    let r = unsafe {
        gmcrypto_sm4_xts_encrypt(
            key.as_ptr(),
            tweak.as_ptr(),
            pt.as_ptr(),
            pt.len(),
            ct.as_mut_ptr(),
            ct.len(),
            &mut ct_actual,
        )
    };
    assert_eq!(r, GMCRYPTO_OK);
    assert_eq!(ct_actual, pt.len());

    let core_ct = gmcrypto_core::sm4::mode_xts::encrypt(&key, &tweak, &pt).expect("valid params");
    assert_eq!(ct, core_ct);

    let mut pt_back = vec![0u8; ct.len()];
    let mut pt_actual = 0usize;
    let r = unsafe {
        gmcrypto_sm4_xts_decrypt(
            key.as_ptr(),
            tweak.as_ptr(),
            ct.as_ptr(),
            ct.len(),
            pt_back.as_mut_ptr(),
            pt_back.len(),
            &mut pt_actual,
        )
    };
    assert_eq!(r, GMCRYPTO_OK);
    pt_back.truncate(pt_actual);
    assert_eq!(pt_back, pt);
}

/// Same equivalence + round-trip on a CTS (non-block-multiple, 50-byte) data
/// unit — exercises the ciphertext-stealing tail across the FFI boundary.
#[test]
fn sm4_xts_round_trip_cts_matches_core() {
    let key = xts_key();
    let tweak = [0x33u8; 16];
    let pt: Vec<u8> = (0u8..50).collect();

    let mut ct = vec![0u8; pt.len()];
    let mut ct_actual = 0usize;
    let r = unsafe {
        gmcrypto_sm4_xts_encrypt(
            key.as_ptr(),
            tweak.as_ptr(),
            pt.as_ptr(),
            pt.len(),
            ct.as_mut_ptr(),
            ct.len(),
            &mut ct_actual,
        )
    };
    assert_eq!(r, GMCRYPTO_OK);
    assert_eq!(ct_actual, pt.len());

    let core_ct = gmcrypto_core::sm4::mode_xts::encrypt(&key, &tweak, &pt).expect("valid params");
    assert_eq!(ct, core_ct);

    let mut pt_back = vec![0u8; ct.len()];
    let mut pt_actual = 0usize;
    let r = unsafe {
        gmcrypto_sm4_xts_decrypt(
            key.as_ptr(),
            tweak.as_ptr(),
            ct.as_ptr(),
            ct.len(),
            pt_back.as_mut_ptr(),
            pt_back.len(),
            &mut pt_actual,
        )
    };
    assert_eq!(r, GMCRYPTO_OK);
    pt_back.truncate(pt_actual);
    assert_eq!(pt_back, pt);
}

/// Data unit shorter than one block (15 bytes) → single `GMCRYPTO_ERR`.
#[test]
fn sm4_xts_short_data_returns_err() {
    let key = xts_key();
    let tweak = [0x33u8; 16];
    let pt = [0u8; 15];
    let mut out = [0u8; 15];
    let mut actual = 0usize;
    let r = unsafe {
        gmcrypto_sm4_xts_encrypt(
            key.as_ptr(),
            tweak.as_ptr(),
            pt.as_ptr(),
            pt.len(),
            out.as_mut_ptr(),
            out.len(),
            &mut actual,
        )
    };
    assert_eq!(r, GMCRYPTO_ERR);
}

/// Weak key (`Key1 == Key2`) → single `GMCRYPTO_ERR` (stricter than OpenSSL's
/// default provider; matches the core GB/T 17964 guard).
#[test]
fn sm4_xts_weak_key_returns_err() {
    let key = [0x11u8; GMCRYPTO_SM4_XTS_KEY_SIZE]; // both halves identical
    let tweak = [0x33u8; 16];
    let pt = [0u8; 32];
    let mut out = [0u8; 32];
    let mut actual = 0usize;
    let r = unsafe {
        gmcrypto_sm4_xts_encrypt(
            key.as_ptr(),
            tweak.as_ptr(),
            pt.as_ptr(),
            pt.len(),
            out.as_mut_ptr(),
            out.len(),
            &mut actual,
        )
    };
    assert_eq!(r, GMCRYPTO_ERR);
}

/// Too-small output buffer → `GMCRYPTO_ERR`, with `*out_actual_len` set to the
/// required (== data) length.
#[test]
fn sm4_xts_small_buffer_returns_err_with_required_len() {
    let key = xts_key();
    let tweak = [0x33u8; 16];
    let pt = [0u8; 32];
    let mut actual = 0usize;
    let r = unsafe {
        gmcrypto_sm4_xts_encrypt(
            key.as_ptr(),
            tweak.as_ptr(),
            pt.as_ptr(),
            pt.len(),
            ptr::null_mut(),
            0,
            &mut actual,
        )
    };
    assert_eq!(r, GMCRYPTO_ERR);
    assert_eq!(actual, pt.len());
}

// ============================================================
// v0.16 — SM4-XTS multi-sector (disk) FFI (cfg-gated on `sm4-xts`).
//
// In-place over a contiguous run of equal-size sectors; sector i under
// tweak = LE-128(start_sector + i). Byte-identical to core
// mode_xts::{encrypt_sectors,decrypt_sectors}. Distinct shape from the
// single-shot XTS FFI above: no out/out_capacity/out_actual_len (the
// transform is in place + length-preserving), start_sector is uint64_t.
// ============================================================

use gmcrypto_c::{gmcrypto_sm4_xts_decrypt_sectors, gmcrypto_sm4_xts_encrypt_sectors};

/// Deterministic test pattern of `len` bytes (mirrors the v0.15 core sector
/// test). The `i as u8` truncation is the intended byte-cycling pattern.
#[allow(clippy::cast_possible_truncation)]
fn xts_pattern(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31) ^ 0xA5)
        .collect()
}

/// Multi-sector (3 × 512 B) in-place encrypt via FFI == core
/// `encrypt_sectors`; FFI decrypt restores the original in place.
#[test]
fn sm4_xts_sectors_round_trip_matches_core() {
    let key = xts_key();
    let sector_size = 512usize;
    let start_sector = 42u64;
    let plain = xts_pattern(sector_size * 3);

    // FFI encrypt in place.
    let mut buf = plain.clone();
    let r = unsafe {
        gmcrypto_sm4_xts_encrypt_sectors(
            key.as_ptr(),
            sector_size,
            start_sector,
            buf.as_mut_ptr(),
            buf.len(),
        )
    };
    assert_eq!(r, GMCRYPTO_OK);

    // == core encrypt_sectors on an identical clone.
    let mut core_buf = plain.clone();
    gmcrypto_core::sm4::mode_xts::encrypt_sectors(
        &key,
        sector_size,
        u128::from(start_sector),
        &mut core_buf,
    )
    .expect("valid params");
    assert_eq!(buf, core_buf);

    // FFI decrypt restores the plaintext in place.
    let r = unsafe {
        gmcrypto_sm4_xts_decrypt_sectors(
            key.as_ptr(),
            sector_size,
            start_sector,
            buf.as_mut_ptr(),
            buf.len(),
        )
    };
    assert_eq!(r, GMCRYPTO_OK);
    assert_eq!(buf, plain);
}

/// Small sectors (3 × 32 B) at `start_sector = 0xfe` so the LE counter crosses
/// a byte boundary (0xfe → 0xff → 0x100) mid-run; FFI == core.
#[test]
fn sm4_xts_sectors_byte_boundary_matches_core() {
    let key = xts_key();
    let sector_size = 32usize;
    let start_sector = 0xfeu64;
    let plain = xts_pattern(sector_size * 3);

    let mut buf = plain.clone();
    let r = unsafe {
        gmcrypto_sm4_xts_encrypt_sectors(
            key.as_ptr(),
            sector_size,
            start_sector,
            buf.as_mut_ptr(),
            buf.len(),
        )
    };
    assert_eq!(r, GMCRYPTO_OK);

    // `plain` is unused after this, so move it into the core buffer.
    let mut core_buf = plain;
    gmcrypto_core::sm4::mode_xts::encrypt_sectors(
        &key,
        sector_size,
        u128::from(start_sector),
        &mut core_buf,
    )
    .expect("valid params");
    assert_eq!(buf, core_buf);
}

/// A high 64-bit starting LBA (crosses the 2^32 boundary in the LE tweak
/// counter) round-trips — exercises the `uint64_t → u128` widening with no
/// overflow (the overflow `None` is unreachable through this FFI).
#[test]
fn sm4_xts_sectors_high_lba_round_trip() {
    let key = xts_key();
    let sector_size = 512usize;
    let start_sector = 0xFFFF_FFFF_FFFF_0000u64;
    let plain = xts_pattern(sector_size * 2);

    let mut buf = plain.clone();
    let r = unsafe {
        gmcrypto_sm4_xts_encrypt_sectors(
            key.as_ptr(),
            sector_size,
            start_sector,
            buf.as_mut_ptr(),
            buf.len(),
        )
    };
    assert_eq!(r, GMCRYPTO_OK);

    let mut core_buf = plain.clone();
    gmcrypto_core::sm4::mode_xts::encrypt_sectors(
        &key,
        sector_size,
        u128::from(start_sector),
        &mut core_buf,
    )
    .expect("valid params");
    assert_eq!(buf, core_buf);

    let r = unsafe {
        gmcrypto_sm4_xts_decrypt_sectors(
            key.as_ptr(),
            sector_size,
            start_sector,
            buf.as_mut_ptr(),
            buf.len(),
        )
    };
    assert_eq!(r, GMCRYPTO_OK);
    assert_eq!(buf, plain);
}

/// `sector_size` not a multiple of 16 → `GMCRYPTO_ERR`; `buf` untouched.
#[test]
fn sm4_xts_sectors_bad_sector_size_buf_untouched() {
    let key = xts_key();
    let mut buf = [0xABu8; 40];
    let before = buf;
    let r = unsafe {
        gmcrypto_sm4_xts_encrypt_sectors(key.as_ptr(), 20, 0, buf.as_mut_ptr(), buf.len())
    };
    assert_eq!(r, GMCRYPTO_ERR);
    assert_eq!(buf, before, "buf must be untouched on validation failure");
}

/// `buf_len` not a whole multiple of `sector_size` → `GMCRYPTO_ERR`; `buf`
/// untouched.
#[test]
fn sm4_xts_sectors_non_multiple_buf_untouched() {
    let key = xts_key();
    let mut buf = [0xCDu8; 24]; // 24 is not a multiple of the 16-byte sector
    let before = buf;
    let r = unsafe {
        gmcrypto_sm4_xts_encrypt_sectors(key.as_ptr(), 16, 0, buf.as_mut_ptr(), buf.len())
    };
    assert_eq!(r, GMCRYPTO_ERR);
    assert_eq!(buf, before, "buf must be untouched on validation failure");
}

/// Weak key (`Key1 == Key2`) → `GMCRYPTO_ERR`; `buf` untouched.
#[test]
fn sm4_xts_sectors_weak_key_buf_untouched() {
    let key = [0x11u8; GMCRYPTO_SM4_XTS_KEY_SIZE]; // both halves identical
    let mut buf = [0xEFu8; 32];
    let before = buf;
    let r = unsafe {
        gmcrypto_sm4_xts_encrypt_sectors(key.as_ptr(), 16, 0, buf.as_mut_ptr(), buf.len())
    };
    assert_eq!(r, GMCRYPTO_ERR);
    assert_eq!(buf, before, "buf must be untouched on weak-key reject");
}

/// Empty `buf` passed as `(NULL, 0)` (the natural C "no data" call) is a vacuous
/// `GMCRYPTO_OK`; but the key is still validated, so an empty run under a weak
/// key is still `GMCRYPTO_ERR`.
#[test]
fn sm4_xts_sectors_empty_buf_ok_weak_err() {
    let key = xts_key();
    let r = unsafe { gmcrypto_sm4_xts_encrypt_sectors(key.as_ptr(), 512, 0, ptr::null_mut(), 0) };
    assert_eq!(r, GMCRYPTO_OK);

    let weak = [0x11u8; GMCRYPTO_SM4_XTS_KEY_SIZE];
    let r = unsafe { gmcrypto_sm4_xts_encrypt_sectors(weak.as_ptr(), 512, 0, ptr::null_mut(), 0) };
    assert_eq!(r, GMCRYPTO_ERR);
}

/// Null `buf` with non-zero `buf_len` → `GMCRYPTO_ERR`.
#[test]
fn sm4_xts_sectors_null_buf_returns_err() {
    let key = xts_key();
    let r = unsafe { gmcrypto_sm4_xts_encrypt_sectors(key.as_ptr(), 16, 0, ptr::null_mut(), 32) };
    assert_eq!(r, GMCRYPTO_ERR);
}

/// Null `key` → `GMCRYPTO_ERR`; `buf` untouched (reject before any mutation).
#[test]
fn sm4_xts_sectors_null_key_buf_untouched() {
    let mut buf = [0x5Cu8; 32];
    let before = buf;
    let r = unsafe { gmcrypto_sm4_xts_encrypt_sectors(ptr::null(), 16, 0, buf.as_mut_ptr(), 32) };
    assert_eq!(r, GMCRYPTO_ERR);
    assert_eq!(buf, before, "buf must be untouched on null-key reject");
}

/// Decrypt-side error path (guards against encrypt/decrypt copy-paste
/// asymmetry): weak key + bad `sector_size` both → `GMCRYPTO_ERR`, buf
/// untouched, via `gmcrypto_sm4_xts_decrypt_sectors`.
#[test]
fn sm4_xts_sectors_decrypt_errors_buf_untouched() {
    let weak = [0x11u8; GMCRYPTO_SM4_XTS_KEY_SIZE];
    let mut buf = [0x9Au8; 32];
    let before = buf;
    let r = unsafe { gmcrypto_sm4_xts_decrypt_sectors(weak.as_ptr(), 16, 0, buf.as_mut_ptr(), 32) };
    assert_eq!(r, GMCRYPTO_ERR);
    assert_eq!(
        buf, before,
        "buf must be untouched on weak-key decrypt reject"
    );

    // Bad sector_size (20, not a multiple of 16) on a correctly-sized 40-byte
    // buffer → ERR, buf untouched.
    let key = xts_key();
    let mut buf2 = [0x9Au8; 40];
    let before2 = buf2;
    let r = unsafe { gmcrypto_sm4_xts_decrypt_sectors(key.as_ptr(), 20, 0, buf2.as_mut_ptr(), 40) };
    assert_eq!(r, GMCRYPTO_ERR);
    assert_eq!(
        buf2, before2,
        "buf must be untouched on bad sector_size decrypt reject"
    );
}

/// Regression test for the W0 key/buf aliasing fix: pass `key` and `buf` as
/// **overlapping** views into one backing buffer (a caller error, but it must
/// not be UB). The shim copies the 32-byte key into an owned array before
/// constructing `&mut buf`, so the result equals encrypting the original
/// plaintext under the original key — captured here from non-overlapping
/// copies taken before the call.
#[test]
fn sm4_xts_sectors_key_buf_overlap_ok() {
    // backing[0..32] is the key view (Key1 = [0..16], Key2 = [16..32], which
    // differ under this pattern); backing[16..48] is the buf view (2 × 16-byte
    // sectors). The two views overlap on bytes [16..32].
    let mut backing = [0u8; 48];
    backing.copy_from_slice(&xts_pattern(48));
    let start_sector = 7u64;

    // Reference under NON-overlapping copies, captured before any mutation.
    let key_ref: [u8; GMCRYPTO_SM4_XTS_KEY_SIZE] = backing[0..32].try_into().unwrap();
    let mut buf_ref = backing[16..48].to_vec();
    gmcrypto_core::sm4::mode_xts::encrypt_sectors(
        &key_ref,
        16,
        u128::from(start_sector),
        &mut buf_ref,
    )
    .expect("valid params");

    // FFI with overlapping key/buf views into `backing` (both raw pointers are
    // derived from one base; the shim copies the key before mutating buf).
    let base = backing.as_mut_ptr();
    let key_ptr: *const u8 = base;
    let buf_ptr: *mut u8 = unsafe { base.add(16) };
    let r = unsafe { gmcrypto_sm4_xts_encrypt_sectors(key_ptr, 16, start_sector, buf_ptr, 32) };
    assert_eq!(r, GMCRYPTO_OK);
    assert_eq!(
        &backing[16..48],
        &buf_ref[..],
        "overlap result must match the non-overlap reference"
    );
}

// ============================================================
// SM2 key exchange (GM/T 0003.3) — v1.2 FFI
// ============================================================

use gmcrypto_c::{
    GMCRYPTO_SM2_KX_CONFIRM_SIZE, gmcrypto_sm2_kx_initiator_confirm,
    gmcrypto_sm2_kx_initiator_free, gmcrypto_sm2_kx_initiator_new,
    gmcrypto_sm2_kx_initiator_new_with_rng, gmcrypto_sm2_kx_responder_finish,
    gmcrypto_sm2_kx_responder_free, gmcrypto_sm2_kx_responder_new,
    gmcrypto_sm2_kx_responder_respond, gmcrypto_sm2_kx_responder_respond_with_rng,
};
use gmcrypto_core::sm2::key_exchange::{
    Sm2KxConfirm, Sm2KxEphemeralPoint, Sm2KxInitiator, Sm2KxResponder,
};

const KX_PT: usize = GMCRYPTO_SM2_SEC1_UNCOMPRESSED_SIZE; // R_A / R_B (65)
const KX_CT: usize = GMCRYPTO_SM2_KX_CONFIRM_SIZE; // S_A / S_B (32)
/// The FFI's `id_len == 0` default — also the GM/T 0003.5 KAT ID.
const KX_ID: &[u8] = b"1234567812345678";

// GM/T 0003.5 / GB/T 32918.5 recommended-curve worked example — the
// same vectors as crates/gmcrypto-core/tests/sm2_kx_kat.rs.
const KX_D_A: [u8; 32] = hex!("81EB26E941BB5AF16DF116495F90695272AE2CD63D6C4AE1678418BE48230029");
const KX_D_B: [u8; 32] = hex!("785129917D45A9EA5437A59356B82338EAADDA6CEB199088F14AE10DEFA229B5");
const KX_R_A_EPH: [u8; 32] =
    hex!("D4DE15474DB74D06491C440D305E012400990F3E390C7E87153C12DB2EA60BB3");
const KX_R_B_EPH: [u8; 32] =
    hex!("7E07124814B309489125EAED101113164EBF0F3458C5BD88335C1F9D596243D6");
const KX_R_A_SEC1: [u8; 65] = hex!(
    "0464CED1BDBC99D590049B434D0FD73428CF608A5DB8FE5CE07F15026940BAE40E376629C7AB21E7DB260922499DDB118F07CE8EAAE3E7720AFEF6A5CC062070C0"
);
const KX_R_B_SEC1: [u8; 65] = hex!(
    "04ACC27688A6F7B706098BC91FF3AD1BFF7DC2802CDB14CCCCDB0A90471F9BD7072FEDAC0494B2FFC4D6853876C79B8F301C6573AD0AA50F39FC87181E1A1B46FE"
);
const KX_EXPECT_K: [u8; 16] = hex!("6C89347354DE2484C60B4AB1FDE4C6E5");
const KX_EXPECT_S_B: [u8; 32] =
    hex!("D3A0FE15DEE185CEAE907A6B595CC32A266ED7B3367E9983A896DC32FA20F8EB");
const KX_EXPECT_S_A: [u8; 32] =
    hex!("18C7894B3816DF16CF07B05C5EC0BEF5D655D58F779CC1B400A4F3884644DB88");

/// Build `(priv, pub)` FFI handles for a big-endian scalar.
fn kx_keypair(d_be: &[u8; 32]) -> (*mut gmcrypto_sm2_privkey_t, *mut gmcrypto_sm2_pubkey_t) {
    use gmcrypto_core::sm2::Sm2PrivateKey;
    let key = Sm2PrivateKey::from_bytes_be(d_be).expect("valid d");
    let pub_bytes: [u8; 65] = key.public_key().to_sec1_uncompressed();
    let priv_ptr = unsafe { gmcrypto_sm2_privkey_new(d_be.as_ptr()) };
    let pub_ptr = unsafe { gmcrypto_sm2_pubkey_new(pub_bytes.as_ptr()) };
    assert!(!priv_ptr.is_null());
    assert!(!pub_ptr.is_null());
    (priv_ptr, pub_ptr)
}

fn kx_free_keys(handles: &[(*mut gmcrypto_sm2_privkey_t, *mut gmcrypto_sm2_pubkey_t)]) {
    for &(d, p) in handles {
        unsafe {
            gmcrypto_sm2_privkey_free(d);
            gmcrypto_sm2_pubkey_free(p);
        }
    }
}

/// Trampoline that fills EVERY draw with the same 32 bytes (context =
/// `*mut [u8; 32]`) — the FFI twin of the core KAT's `FixedScalarRng`,
/// so a fixed standard ephemeral can be driven through `_with_rng`.
unsafe extern "C" fn fixed32_rng_callback(
    context: *mut core::ffi::c_void,
    buf: *mut u8,
    buf_len: usize,
) -> core::ffi::c_int {
    if context.is_null() || buf.is_null() || buf_len != 32 {
        return -1;
    }
    // SAFETY: caller asserts context is *mut [u8; 32].
    let bytes = unsafe { &*(context.cast::<[u8; 32]>()) };
    // SAFETY: buf is valid for buf_len bytes per the FFI contract.
    let dst = unsafe { core::slice::from_raw_parts_mut(buf, buf_len) };
    dst.copy_from_slice(bytes);
    0
}

/// FFI initiator ↔ FFI responder full handshake (OS RNG): both sides
/// must agree on a non-degenerate key and both tags must verify.
#[test]
fn sm2_kx_ffi_handshake_keys_match() {
    const KLEN: usize = 32;
    let a = kx_keypair(&[0x21u8; 32]);
    let b = kx_keypair(&[0x47u8; 32]);

    let mut r_a = [0u8; KX_PT];
    let init = unsafe {
        gmcrypto_sm2_kx_initiator_new(
            a.0,
            b.1,
            ptr::null(),
            0,
            ptr::null(),
            0,
            KLEN,
            r_a.as_mut_ptr(),
        )
    };
    assert!(!init.is_null());

    let resp =
        unsafe { gmcrypto_sm2_kx_responder_new(b.0, a.1, ptr::null(), 0, ptr::null(), 0, KLEN) };
    assert!(!resp.is_null());

    let mut r_b = [0u8; KX_PT];
    let mut s_b = [0u8; KX_CT];
    let r = unsafe {
        gmcrypto_sm2_kx_responder_respond(resp, r_a.as_ptr(), r_b.as_mut_ptr(), s_b.as_mut_ptr())
    };
    assert_eq!(r, GMCRYPTO_OK);

    let mut key_a = [0u8; KLEN];
    let mut s_a = [0u8; KX_CT];
    let r = unsafe {
        gmcrypto_sm2_kx_initiator_confirm(
            init,
            r_b.as_ptr(),
            s_b.as_ptr(),
            key_a.as_mut_ptr(),
            s_a.as_mut_ptr(),
        )
    };
    assert_eq!(r, GMCRYPTO_OK);

    let mut key_b = [0u8; KLEN];
    let r = unsafe { gmcrypto_sm2_kx_responder_finish(resp, s_a.as_ptr(), key_b.as_mut_ptr()) };
    assert_eq!(r, GMCRYPTO_OK);

    assert_eq!(key_a, key_b, "FFI initiator and responder keys differ");
    assert!(key_a.iter().any(|&x| x != 0), "degenerate all-zero key");
    kx_free_keys(&[a, b]);
}

/// FFI initiator ↔ PURE-RUST core responder: a C caller and a Rust
/// caller must interoperate byte-for-byte on the wire.
#[test]
fn sm2_kx_ffi_initiator_against_rust_responder() {
    use gmcrypto_core::sm2::Sm2PrivateKey;
    const KLEN: usize = 16;
    let a = kx_keypair(&[0x33u8; 32]);
    let db = Sm2PrivateKey::from_bytes_be(&[0x55u8; 32]).unwrap();
    let (b_priv_ffi, b_pub_ffi) = kx_keypair(&[0x55u8; 32]);
    let pa_rust = Sm2PrivateKey::from_bytes_be(&[0x33u8; 32])
        .unwrap()
        .public_key();

    let mut r_a = [0u8; KX_PT];
    let init = unsafe {
        gmcrypto_sm2_kx_initiator_new(
            a.0,
            b_pub_ffi,
            ptr::null(),
            0,
            ptr::null(),
            0,
            KLEN,
            r_a.as_mut_ptr(),
        )
    };
    assert!(!init.is_null());

    // Pure-Rust responder consumes the FFI initiator's wire bytes.
    let resp = Sm2KxResponder::new(&db, &pa_rust, KX_ID, KX_ID, KLEN).unwrap();
    let (rb, sb, waiting) = resp
        .respond(
            &Sm2KxEphemeralPoint::from_bytes(&r_a),
            &mut getrandom::SysRng,
        )
        .unwrap();

    let mut key_a = [0u8; KLEN];
    let mut s_a = [0u8; KX_CT];
    let r = unsafe {
        gmcrypto_sm2_kx_initiator_confirm(
            init,
            rb.to_bytes().as_ptr(),
            sb.to_bytes().as_ptr(),
            key_a.as_mut_ptr(),
            s_a.as_mut_ptr(),
        )
    };
    assert_eq!(r, GMCRYPTO_OK, "FFI initiator rejected the Rust responder");

    let key_b = waiting
        .finish(&Sm2KxConfirm::from_bytes(&s_a))
        .expect("Rust responder rejected the FFI initiator's S_A");
    assert_eq!(key_a.as_slice(), key_b.as_bytes());
    kx_free_keys(&[a, (b_priv_ffi, b_pub_ffi)]);
}

/// PURE-RUST core initiator ↔ FFI responder (the reverse direction).
#[test]
fn sm2_kx_rust_initiator_against_ffi_responder() {
    use gmcrypto_core::sm2::Sm2PrivateKey;
    const KLEN: usize = 16;
    let da = Sm2PrivateKey::from_bytes_be(&[0x66u8; 32]).unwrap();
    let pb_rust = Sm2PrivateKey::from_bytes_be(&[0x77u8; 32])
        .unwrap()
        .public_key();
    let a = kx_keypair(&[0x66u8; 32]);
    let b = kx_keypair(&[0x77u8; 32]);

    let init = Sm2KxInitiator::new(&da, &pb_rust, KX_ID, KX_ID, KLEN).unwrap();
    let (ra, init_waiting) = init.produce_ephemeral(&mut getrandom::SysRng).unwrap();

    let resp =
        unsafe { gmcrypto_sm2_kx_responder_new(b.0, a.1, ptr::null(), 0, ptr::null(), 0, KLEN) };
    assert!(!resp.is_null());
    let mut r_b = [0u8; KX_PT];
    let mut s_b = [0u8; KX_CT];
    let r = unsafe {
        gmcrypto_sm2_kx_responder_respond(
            resp,
            ra.to_bytes().as_ptr(),
            r_b.as_mut_ptr(),
            s_b.as_mut_ptr(),
        )
    };
    assert_eq!(
        r, GMCRYPTO_OK,
        "FFI responder rejected the Rust initiator's R_A"
    );

    let (key_a, sa) = init_waiting
        .confirm(
            &Sm2KxEphemeralPoint::from_bytes(&r_b),
            &Sm2KxConfirm::from_bytes(&s_b),
        )
        .expect("Rust initiator rejected the FFI responder's reply");

    let mut key_b = [0u8; KLEN];
    let r = unsafe {
        gmcrypto_sm2_kx_responder_finish(resp, sa.to_bytes().as_ptr(), key_b.as_mut_ptr())
    };
    assert_eq!(
        r, GMCRYPTO_OK,
        "FFI responder rejected the Rust initiator's S_A"
    );
    assert_eq!(key_a.as_bytes(), key_b.as_slice());
    kx_free_keys(&[a, b]);
}

/// THE HEADLINE (scope Q2.3): the GM/T 0003.5 recommended-curve worked
/// example reproduced byte-for-byte THROUGH THE C ABI — fixed standard
/// ephemerals via `_with_rng`, every wire value asserted against the
/// standard (`R_A`, `R_B`, `S_B`, `S_A`, `K` on both sides). The ids
/// ride the FFI default (`len == 0` → `"1234567812345678"`), which is
/// exactly the worked example's ID for both parties.
#[test]
fn sm2_kx_kat_through_ffi() {
    const KLEN: usize = 16;
    let a = kx_keypair(&KX_D_A);
    let b = kx_keypair(&KX_D_B);

    let mut eph_a = KX_R_A_EPH;
    let mut r_a = [0u8; KX_PT];
    let init = unsafe {
        gmcrypto_sm2_kx_initiator_new_with_rng(
            a.0,
            b.1,
            ptr::null(),
            0,
            ptr::null(),
            0,
            KLEN,
            Some(fixed32_rng_callback),
            (&raw mut eph_a).cast::<core::ffi::c_void>(),
            r_a.as_mut_ptr(),
        )
    };
    assert!(!init.is_null());
    assert_eq!(r_a, KX_R_A_SEC1, "R_A != standard through the FFI");

    let resp =
        unsafe { gmcrypto_sm2_kx_responder_new(b.0, a.1, ptr::null(), 0, ptr::null(), 0, KLEN) };
    assert!(!resp.is_null());
    let mut eph_b = KX_R_B_EPH;
    let mut r_b = [0u8; KX_PT];
    let mut s_b = [0u8; KX_CT];
    let r = unsafe {
        gmcrypto_sm2_kx_responder_respond_with_rng(
            resp,
            r_a.as_ptr(),
            Some(fixed32_rng_callback),
            (&raw mut eph_b).cast::<core::ffi::c_void>(),
            r_b.as_mut_ptr(),
            s_b.as_mut_ptr(),
        )
    };
    assert_eq!(r, GMCRYPTO_OK);
    assert_eq!(r_b, KX_R_B_SEC1, "R_B != standard through the FFI");
    assert_eq!(s_b, KX_EXPECT_S_B, "S_B != standard through the FFI");

    let mut key_a = [0u8; KLEN];
    let mut s_a = [0u8; KX_CT];
    let r = unsafe {
        gmcrypto_sm2_kx_initiator_confirm(
            init,
            r_b.as_ptr(),
            s_b.as_ptr(),
            key_a.as_mut_ptr(),
            s_a.as_mut_ptr(),
        )
    };
    assert_eq!(r, GMCRYPTO_OK);
    assert_eq!(
        key_a, KX_EXPECT_K,
        "K (initiator) != standard through the FFI"
    );
    assert_eq!(s_a, KX_EXPECT_S_A, "S_A != standard through the FFI");

    let mut key_b = [0u8; KLEN];
    let r = unsafe { gmcrypto_sm2_kx_responder_finish(resp, s_a.as_ptr(), key_b.as_mut_ptr()) };
    assert_eq!(r, GMCRYPTO_OK);
    assert_eq!(
        key_b, KX_EXPECT_K,
        "K (responder) != standard through the FFI"
    );
    kx_free_keys(&[a, b]);
}

/// Tampered `S_B` at confirm → ERR (handle consumed either way).
#[test]
fn sm2_kx_confirm_rejects_tampered_s_b() {
    const KLEN: usize = 16;
    let a = kx_keypair(&[0x21u8; 32]);
    let b = kx_keypair(&[0x47u8; 32]);
    let mut r_a = [0u8; KX_PT];
    let init = unsafe {
        gmcrypto_sm2_kx_initiator_new(
            a.0,
            b.1,
            ptr::null(),
            0,
            ptr::null(),
            0,
            KLEN,
            r_a.as_mut_ptr(),
        )
    };
    let resp =
        unsafe { gmcrypto_sm2_kx_responder_new(b.0, a.1, ptr::null(), 0, ptr::null(), 0, KLEN) };
    let mut r_b = [0u8; KX_PT];
    let mut s_b = [0u8; KX_CT];
    assert_eq!(
        unsafe {
            gmcrypto_sm2_kx_responder_respond(
                resp,
                r_a.as_ptr(),
                r_b.as_mut_ptr(),
                s_b.as_mut_ptr(),
            )
        },
        GMCRYPTO_OK
    );
    s_b[0] ^= 1; // tamper
    let mut key_a = [0u8; KLEN];
    let mut s_a = [0u8; KX_CT];
    assert_eq!(
        unsafe {
            gmcrypto_sm2_kx_initiator_confirm(
                init,
                r_b.as_ptr(),
                s_b.as_ptr(),
                key_a.as_mut_ptr(),
                s_a.as_mut_ptr(),
            )
        },
        GMCRYPTO_ERR,
        "tampered S_B accepted by the FFI"
    );
    unsafe { gmcrypto_sm2_kx_responder_free(resp) };
    kx_free_keys(&[a, b]);
}

/// Tampered `S_A` at finish → ERR; the responder never releases K.
#[test]
fn sm2_kx_finish_rejects_tampered_s_a() {
    const KLEN: usize = 16;
    let a = kx_keypair(&[0x21u8; 32]);
    let b = kx_keypair(&[0x47u8; 32]);
    let mut r_a = [0u8; KX_PT];
    let init = unsafe {
        gmcrypto_sm2_kx_initiator_new(
            a.0,
            b.1,
            ptr::null(),
            0,
            ptr::null(),
            0,
            KLEN,
            r_a.as_mut_ptr(),
        )
    };
    let resp =
        unsafe { gmcrypto_sm2_kx_responder_new(b.0, a.1, ptr::null(), 0, ptr::null(), 0, KLEN) };
    let mut r_b = [0u8; KX_PT];
    let mut s_b = [0u8; KX_CT];
    assert_eq!(
        unsafe {
            gmcrypto_sm2_kx_responder_respond(
                resp,
                r_a.as_ptr(),
                r_b.as_mut_ptr(),
                s_b.as_mut_ptr(),
            )
        },
        GMCRYPTO_OK
    );
    let mut key_a = [0u8; KLEN];
    let mut s_a = [0u8; KX_CT];
    assert_eq!(
        unsafe {
            gmcrypto_sm2_kx_initiator_confirm(
                init,
                r_b.as_ptr(),
                s_b.as_ptr(),
                key_a.as_mut_ptr(),
                s_a.as_mut_ptr(),
            )
        },
        GMCRYPTO_OK
    );
    s_a[31] ^= 0x80; // tamper
    let mut key_b = [0u8; KLEN];
    assert_eq!(
        unsafe { gmcrypto_sm2_kx_responder_finish(resp, s_a.as_ptr(), key_b.as_mut_ptr()) },
        GMCRYPTO_ERR,
        "tampered S_A accepted by the FFI"
    );
    kx_free_keys(&[a, b]);
}

/// Corrupt (off-curve) `R_A` → respond fails AND spends the handle:
/// a retry with the GOOD bytes must also fail (the Rust responder was
/// consumed by the failed attempt — documented `Spent` semantics).
#[test]
fn sm2_kx_respond_rejects_corrupt_r_a_and_spends_handle() {
    const KLEN: usize = 16;
    let a = kx_keypair(&[0x21u8; 32]);
    let b = kx_keypair(&[0x47u8; 32]);
    let mut r_a = [0u8; KX_PT];
    let init = unsafe {
        gmcrypto_sm2_kx_initiator_new(
            a.0,
            b.1,
            ptr::null(),
            0,
            ptr::null(),
            0,
            KLEN,
            r_a.as_mut_ptr(),
        )
    };
    assert!(!init.is_null());
    let resp =
        unsafe { gmcrypto_sm2_kx_responder_new(b.0, a.1, ptr::null(), 0, ptr::null(), 0, KLEN) };
    let mut bad = r_a;
    bad[10] ^= 1; // off-curve x
    let mut r_b = [0u8; KX_PT];
    let mut s_b = [0u8; KX_CT];
    assert_eq!(
        unsafe {
            gmcrypto_sm2_kx_responder_respond(
                resp,
                bad.as_ptr(),
                r_b.as_mut_ptr(),
                s_b.as_mut_ptr(),
            )
        },
        GMCRYPTO_ERR,
        "off-curve R_A accepted"
    );
    // Spent: the good bytes can no longer succeed on this handle.
    assert_eq!(
        unsafe {
            gmcrypto_sm2_kx_responder_respond(
                resp,
                r_a.as_ptr(),
                r_b.as_mut_ptr(),
                s_b.as_mut_ptr(),
            )
        },
        GMCRYPTO_ERR,
        "spent responder accepted a retry"
    );
    unsafe {
        gmcrypto_sm2_kx_responder_free(resp);
        gmcrypto_sm2_kx_initiator_free(init);
    }
    kx_free_keys(&[a, b]);
}

/// A stray second `_respond` returns ERR WITHOUT disturbing the
/// in-flight state: the handshake still completes afterwards.
#[test]
fn sm2_kx_double_respond_rejected_but_preserves_state() {
    const KLEN: usize = 16;
    let a = kx_keypair(&[0x21u8; 32]);
    let b = kx_keypair(&[0x47u8; 32]);
    let mut r_a = [0u8; KX_PT];
    let init = unsafe {
        gmcrypto_sm2_kx_initiator_new(
            a.0,
            b.1,
            ptr::null(),
            0,
            ptr::null(),
            0,
            KLEN,
            r_a.as_mut_ptr(),
        )
    };
    let resp =
        unsafe { gmcrypto_sm2_kx_responder_new(b.0, a.1, ptr::null(), 0, ptr::null(), 0, KLEN) };
    let mut r_b = [0u8; KX_PT];
    let mut s_b = [0u8; KX_CT];
    assert_eq!(
        unsafe {
            gmcrypto_sm2_kx_responder_respond(
                resp,
                r_a.as_ptr(),
                r_b.as_mut_ptr(),
                s_b.as_mut_ptr(),
            )
        },
        GMCRYPTO_OK
    );
    // Misuse: second respond → ERR, state preserved.
    let mut r_b2 = [0u8; KX_PT];
    let mut s_b2 = [0u8; KX_CT];
    assert_eq!(
        unsafe {
            gmcrypto_sm2_kx_responder_respond(
                resp,
                r_a.as_ptr(),
                r_b2.as_mut_ptr(),
                s_b2.as_mut_ptr(),
            )
        },
        GMCRYPTO_ERR,
        "double respond accepted"
    );
    // The original transcript still confirms + finishes.
    let mut key_a = [0u8; KLEN];
    let mut s_a = [0u8; KX_CT];
    assert_eq!(
        unsafe {
            gmcrypto_sm2_kx_initiator_confirm(
                init,
                r_b.as_ptr(),
                s_b.as_ptr(),
                key_a.as_mut_ptr(),
                s_a.as_mut_ptr(),
            )
        },
        GMCRYPTO_OK
    );
    let mut key_b = [0u8; KLEN];
    assert_eq!(
        unsafe { gmcrypto_sm2_kx_responder_finish(resp, s_a.as_ptr(), key_b.as_mut_ptr()) },
        GMCRYPTO_OK,
        "in-flight state was destroyed by the misuse call"
    );
    assert_eq!(key_a, key_b);
    kx_free_keys(&[a, b]);
}

/// `_finish` before a successful `_respond` → ERR (handle consumed).
#[test]
fn sm2_kx_finish_before_respond_rejected() {
    const KLEN: usize = 16;
    let a = kx_keypair(&[0x21u8; 32]);
    let b = kx_keypair(&[0x47u8; 32]);
    let resp =
        unsafe { gmcrypto_sm2_kx_responder_new(b.0, a.1, ptr::null(), 0, ptr::null(), 0, KLEN) };
    assert!(!resp.is_null());
    let s_a = [0u8; KX_CT];
    let mut key_b = [0u8; KLEN];
    assert_eq!(
        unsafe { gmcrypto_sm2_kx_responder_finish(resp, s_a.as_ptr(), key_b.as_mut_ptr()) },
        GMCRYPTO_ERR,
        "finish before respond accepted"
    );
    kx_free_keys(&[a, b]);
}

/// Null pointers → NULL handle, never a crash.
#[test]
fn sm2_kx_null_inputs_rejected() {
    const KLEN: usize = 16;
    let a = kx_keypair(&[0x21u8; 32]);
    let b = kx_keypair(&[0x47u8; 32]);
    let mut r_a = [0u8; KX_PT];

    // Null key handles.
    assert!(
        unsafe {
            gmcrypto_sm2_kx_initiator_new(
                ptr::null(),
                b.1,
                ptr::null(),
                0,
                ptr::null(),
                0,
                KLEN,
                r_a.as_mut_ptr(),
            )
        }
        .is_null()
    );
    assert!(
        unsafe {
            gmcrypto_sm2_kx_initiator_new(
                a.0,
                ptr::null(),
                ptr::null(),
                0,
                ptr::null(),
                0,
                KLEN,
                r_a.as_mut_ptr(),
            )
        }
        .is_null()
    );
    assert!(
        unsafe {
            gmcrypto_sm2_kx_responder_new(ptr::null(), a.1, ptr::null(), 0, ptr::null(), 0, KLEN)
        }
        .is_null()
    );

    // Null R_A out-buffer.
    assert!(
        unsafe {
            gmcrypto_sm2_kx_initiator_new(
                a.0,
                b.1,
                ptr::null(),
                0,
                ptr::null(),
                0,
                KLEN,
                ptr::null_mut(),
            )
        }
        .is_null()
    );

    // Free on NULL is a no-op.
    unsafe {
        gmcrypto_sm2_kx_initiator_free(ptr::null_mut());
        gmcrypto_sm2_kx_responder_free(ptr::null_mut());
    }
    kx_free_keys(&[a, b]);
}

/// Bad `klen` and null / failing RNG callbacks → NULL handle.
#[test]
fn sm2_kx_bad_klen_and_rng_callback_rejected() {
    const KLEN: usize = 16;
    let a = kx_keypair(&[0x21u8; 32]);
    let b = kx_keypair(&[0x47u8; 32]);
    let mut r_a = [0u8; KX_PT];

    // klen == 0 (core validate_params reject).
    assert!(
        unsafe {
            gmcrypto_sm2_kx_initiator_new(
                a.0,
                b.1,
                ptr::null(),
                0,
                ptr::null(),
                0,
                0,
                r_a.as_mut_ptr(),
            )
        }
        .is_null()
    );
    assert!(
        unsafe { gmcrypto_sm2_kx_responder_new(b.0, a.1, ptr::null(), 0, ptr::null(), 0, 0) }
            .is_null()
    );

    // Null / failing RNG callback on the _with_rng variants.
    assert!(
        unsafe {
            gmcrypto_sm2_kx_initiator_new_with_rng(
                a.0,
                b.1,
                ptr::null(),
                0,
                ptr::null(),
                0,
                KLEN,
                None,
                ptr::null_mut(),
                r_a.as_mut_ptr(),
            )
        }
        .is_null()
    );
    assert!(
        unsafe {
            gmcrypto_sm2_kx_initiator_new_with_rng(
                a.0,
                b.1,
                ptr::null(),
                0,
                ptr::null(),
                0,
                KLEN,
                Some(always_fail_rng_callback),
                ptr::null_mut(),
                r_a.as_mut_ptr(),
            )
        }
        .is_null()
    );
    kx_free_keys(&[a, b]);
}

// ============================================================
// v1.4 — X.509-with-SM2 certificate FFI (Q4.1–Q4.15 in
// docs/v1.4-scope.md). Fixtures are the committed gmssl 3.1.1
// CA + leaf from the v1.3 core KAT; every assertion is
// structural/relational vs the Rust core, never specific bytes.
// ============================================================

use gmcrypto_c::{
    gmcrypto_x509_certificate_extensions_raw, gmcrypto_x509_certificate_free,
    gmcrypto_x509_certificate_from_der, gmcrypto_x509_certificate_is_self_issued,
    gmcrypto_x509_certificate_issuer_raw, gmcrypto_x509_certificate_not_after,
    gmcrypto_x509_certificate_not_before, gmcrypto_x509_certificate_serial_raw,
    gmcrypto_x509_certificate_subject_public_key, gmcrypto_x509_certificate_subject_raw,
    gmcrypto_x509_certificate_t, gmcrypto_x509_certificate_tbs_raw,
    gmcrypto_x509_certificate_verify_signature, gmcrypto_x509_certificate_verify_signature_with_id,
    gmcrypto_x509_time_t,
};
use gmcrypto_core::x509::Certificate;

const X509_CA_DER: &[u8] = include_bytes!("../../gmcrypto-core/tests/data/x509_ca.der");
const X509_LEAF_DER: &[u8] = include_bytes!("../../gmcrypto-core/tests/data/x509_leaf.der");

/// Parse a fixture through the FFI; panics on NULL.
fn x509_parse(der: &[u8]) -> *mut gmcrypto_x509_certificate_t {
    let cert = unsafe { gmcrypto_x509_certificate_from_der(der.as_ptr(), der.len()) };
    assert!(!cert.is_null(), "fixture must parse through the FFI");
    cert
}

/// Drive one copy-out accessor with the two-call discovery convention.
fn x509_copy_out_helper(
    f: unsafe extern "C" fn(
        *const gmcrypto_x509_certificate_t,
        *mut u8,
        usize,
        *mut usize,
    ) -> core::ffi::c_int,
    cert: *const gmcrypto_x509_certificate_t,
) -> Vec<u8> {
    let mut needed = 0usize;
    // Length discovery: zero capacity reports the required length.
    unsafe { f(cert, ptr::null_mut(), 0, &mut needed) };
    let mut buf = vec![0u8; needed.max(1)];
    let mut actual = 0usize;
    let rc = unsafe { f(cert, buf.as_mut_ptr(), buf.len(), &mut actual) };
    assert_eq!(rc, GMCRYPTO_OK);
    buf.truncate(actual);
    buf
}

#[test]
fn x509_ffi_accessors_match_core() {
    // Both fixtures: the CA carries the real serial pad-strip pin (13 wire
    // bytes -> 12 stripped, high bit set); the leaf serial was never padded.
    for der in [X509_CA_DER, X509_LEAF_DER] {
        let core = Certificate::from_der(der).unwrap();
        let cert = x509_parse(der);
        assert_eq!(
            x509_copy_out_helper(gmcrypto_x509_certificate_tbs_raw, cert),
            core.tbs_raw()
        );
        assert_eq!(
            x509_copy_out_helper(gmcrypto_x509_certificate_serial_raw, cert),
            core.serial_raw()
        );
        assert_eq!(
            x509_copy_out_helper(gmcrypto_x509_certificate_issuer_raw, cert),
            core.issuer_raw()
        );
        assert_eq!(
            x509_copy_out_helper(gmcrypto_x509_certificate_subject_raw, cert),
            core.subject_raw()
        );
        // gmssl emits v3 extensions — present, non-empty, byte-equal.
        let ext = x509_copy_out_helper(gmcrypto_x509_certificate_extensions_raw, cert);
        assert_ne!(ext, [] as [u8; 0]);
        assert_eq!(ext, core.extensions_raw().unwrap());
        unsafe { gmcrypto_x509_certificate_free(cert) };
    }
    // The pad-strip pin through the ABI (mirrors the v1.3 core KAT).
    let ca = x509_parse(X509_CA_DER);
    let serial = x509_copy_out_helper(gmcrypto_x509_certificate_serial_raw, ca);
    assert_eq!(serial.len(), 12);
    assert_ne!(serial[0] & 0x80, 0, "stripped first byte has the high bit");
    unsafe { gmcrypto_x509_certificate_free(ca) };
}

/// Q4.6: surgically remove the `[3]` extensions block from the leaf and
/// patch the two enclosing SEQUENCE lengths. The now-invalid signature is
/// irrelevant — `from_der` never verifies.
fn leaf_without_extensions() -> Vec<u8> {
    let core = Certificate::from_der(X509_LEAF_DER).unwrap();
    let ext_seq = core.extensions_raw().unwrap();
    let pos = X509_LEAF_DER
        .windows(ext_seq.len())
        .position(|w| w == ext_seq)
        .unwrap();
    // The [3] EXPLICIT wrapper (0xA3 + DER length) directly precedes it.
    let wrap_start = if X509_LEAF_DER[pos - 2] == 0xA3 {
        pos - 2
    } else if X509_LEAF_DER[pos - 3] == 0xA3 && X509_LEAF_DER[pos - 2] == 0x81 {
        pos - 3
    } else {
        assert_eq!(X509_LEAF_DER[pos - 4], 0xA3, "unexpected [3] length form");
        pos - 4
    };
    let removed = (pos + ext_seq.len()) - wrap_start;
    let mut t = X509_LEAF_DER[..wrap_start].to_vec();
    t.extend_from_slice(&X509_LEAF_DER[pos + ext_seq.len()..]);
    // Patch the outer Certificate SEQUENCE and tbs SEQUENCE lengths (both
    // long-form 0x82 for these fixtures; asserted).
    assert_eq!((t[0], t[1]), (0x30, 0x82));
    assert_eq!((t[4], t[5]), (0x30, 0x82));
    for len_at in [2usize, 6] {
        let old = (usize::from(t[len_at]) << 8) | usize::from(t[len_at + 1]);
        let new = old - removed;
        t[len_at] = u8::try_from(new >> 8).unwrap();
        t[len_at + 1] = u8::try_from(new & 0xff).unwrap();
    }
    t
}

#[test]
fn x509_ffi_extensions_absent_reports_zero_len() {
    let stripped = leaf_without_extensions();
    // Core agrees the surgery produced an extensionless parse.
    assert!(
        Certificate::from_der(&stripped)
            .expect("stripped leaf must still parse")
            .extensions_raw()
            .is_none()
    );
    let cert = x509_parse(&stripped);
    let mut buf = [0u8; 4];
    let mut actual = 7usize;
    let rc = unsafe {
        gmcrypto_x509_certificate_extensions_raw(cert, buf.as_mut_ptr(), buf.len(), &mut actual)
    };
    assert_eq!(rc, GMCRYPTO_OK);
    assert_eq!(actual, 0, "absent extensions == actual_len 0 (Q4.6)");
    unsafe { gmcrypto_x509_certificate_free(cert) };
}

#[test]
fn x509_ffi_rejects_malformed_der_and_null_args() {
    for bad in [
        &[][..],
        &[0x30, 0x00][..],
        &X509_LEAF_DER[..X509_LEAF_DER.len() - 1],
    ] {
        let p = unsafe { gmcrypto_x509_certificate_from_der(bad.as_ptr(), bad.len()) };
        assert!(p.is_null());
    }
    assert!(unsafe { gmcrypto_x509_certificate_from_der(ptr::null(), 7) }.is_null());
    // NULL-argument sweep on the copy-out shape: NULL cert and NULL
    // out_actual_len both collapse to the single error.
    let mut buf = [0u8; 64];
    let mut actual = 0usize;
    assert_eq!(
        unsafe {
            gmcrypto_x509_certificate_serial_raw(
                ptr::null(),
                buf.as_mut_ptr(),
                buf.len(),
                &mut actual,
            )
        },
        GMCRYPTO_ERR
    );
    let cert = x509_parse(X509_LEAF_DER);
    assert_eq!(
        unsafe {
            gmcrypto_x509_certificate_serial_raw(cert, buf.as_mut_ptr(), buf.len(), ptr::null_mut())
        },
        GMCRYPTO_ERR
    );
    unsafe { gmcrypto_x509_certificate_free(cert) };
    // free(NULL) is a no-op.
    unsafe { gmcrypto_x509_certificate_free(ptr::null_mut()) };
}

#[test]
fn x509_ffi_copy_out_too_small_reports_required_len() {
    let cert = x509_parse(X509_CA_DER);
    let mut small = [0u8; 4];
    let mut actual = 0usize;
    let rc = unsafe {
        gmcrypto_x509_certificate_issuer_raw(cert, small.as_mut_ptr(), small.len(), &mut actual)
    };
    assert_eq!(rc, GMCRYPTO_ERR);
    let core = Certificate::from_der(X509_CA_DER).unwrap();
    assert_eq!(actual, core.issuer_raw().len());
    unsafe { gmcrypto_x509_certificate_free(cert) };
}

/// Build a `gmcrypto_sm2_pubkey_t` handle from a fixture certificate's
/// subject key (via the core parse + the existing pubkey FFI).
fn x509_subject_key_handle(der: &[u8]) -> *mut gmcrypto_sm2_pubkey_t {
    let core = Certificate::from_der(der).unwrap();
    let sec1 = core.subject_public_key().to_sec1_uncompressed();
    let key = unsafe { gmcrypto_sm2_pubkey_new(sec1.as_ptr()) };
    assert!(!key.is_null());
    key
}

#[test]
fn x509_ffi_verify_matrix() {
    let ca = x509_parse(X509_CA_DER);
    let leaf = x509_parse(X509_LEAF_DER);
    // Issuer key handles via the existing pubkey FFI, from the core parse.
    let ca_key = x509_subject_key_handle(X509_CA_DER);
    let leaf_key = x509_subject_key_handle(X509_LEAF_DER);

    // CA is self-signed; leaf verifies under the CA key only.
    assert_eq!(
        unsafe { gmcrypto_x509_certificate_verify_signature(ca, ca_key) },
        GMCRYPTO_OK
    );
    assert_eq!(
        unsafe { gmcrypto_x509_certificate_verify_signature(leaf, ca_key) },
        GMCRYPTO_OK
    );
    assert_eq!(
        unsafe { gmcrypto_x509_certificate_verify_signature(leaf, leaf_key) },
        GMCRYPTO_ERR
    );
    // Explicit default ID == id_len 0 == the no-id symbol.
    assert_eq!(
        unsafe {
            gmcrypto_x509_certificate_verify_signature_with_id(
                leaf,
                ca_key,
                b"1234567812345678".as_ptr(),
                16,
            )
        },
        GMCRYPTO_OK
    );
    // Wrong ID fails; NULL args fail.
    assert_eq!(
        unsafe {
            gmcrypto_x509_certificate_verify_signature_with_id(
                leaf,
                ca_key,
                b"WRONG-ID".as_ptr(),
                8,
            )
        },
        GMCRYPTO_ERR
    );
    assert_eq!(
        unsafe { gmcrypto_x509_certificate_verify_signature(ptr::null(), ca_key) },
        GMCRYPTO_ERR
    );
    assert_eq!(
        unsafe { gmcrypto_x509_certificate_verify_signature(leaf, ptr::null()) },
        GMCRYPTO_ERR
    );

    unsafe {
        gmcrypto_sm2_pubkey_free(ca_key);
        gmcrypto_sm2_pubkey_free(leaf_key);
        gmcrypto_x509_certificate_free(ca);
        gmcrypto_x509_certificate_free(leaf);
    }
}

#[test]
fn x509_ffi_tampered_tbs_fails_verify() {
    // Flip one bit inside the tbs span (offset 20 is inside the serial for
    // these fixtures); parse may fail OR verify must fail — never both
    // succeed (the signature covers the exact wire bytes).
    let mut t = X509_LEAF_DER.to_vec();
    t[20] ^= 0x01;
    let cert = unsafe { gmcrypto_x509_certificate_from_der(t.as_ptr(), t.len()) };
    if !cert.is_null() {
        let ca_key = x509_subject_key_handle(X509_CA_DER);
        assert_eq!(
            unsafe { gmcrypto_x509_certificate_verify_signature(cert, ca_key) },
            GMCRYPTO_ERR
        );
        unsafe { gmcrypto_sm2_pubkey_free(ca_key) };
        unsafe { gmcrypto_x509_certificate_free(cert) };
    }
}

#[test]
fn x509_ffi_times_and_self_issued_match_core() {
    let cert = x509_parse(X509_LEAF_DER);
    let core = Certificate::from_der(X509_LEAF_DER).unwrap();

    let mut t = gmcrypto_x509_time_t {
        year: 0,
        month: 0,
        day: 0,
        hour: 0,
        minute: 0,
        second: 0,
    };
    assert_eq!(
        unsafe { gmcrypto_x509_certificate_not_before(cert, &mut t) },
        GMCRYPTO_OK
    );
    let nb = core.not_before();
    assert_eq!(
        (t.year, t.month, t.day, t.hour, t.minute, t.second),
        (nb.year, nb.month, nb.day, nb.hour, nb.minute, nb.second)
    );
    assert_eq!(
        unsafe { gmcrypto_x509_certificate_not_after(cert, &mut t) },
        GMCRYPTO_OK
    );
    let na = core.not_after();
    assert_eq!(
        (t.year, t.month, t.day, t.hour, t.minute, t.second),
        (na.year, na.month, na.day, na.hour, na.minute, na.second)
    );
    assert_eq!(
        unsafe { gmcrypto_x509_certificate_not_before(cert, ptr::null_mut()) },
        GMCRYPTO_ERR
    );

    // Self-issued: out-param + status (Q4.9). Leaf no, CA yes; NULL cert
    // and NULL out-param both ERR with the out-param untouched.
    let mut flag = -1;
    assert_eq!(
        unsafe { gmcrypto_x509_certificate_is_self_issued(cert, &mut flag) },
        GMCRYPTO_OK
    );
    assert_eq!(flag, 0);
    let ca = x509_parse(X509_CA_DER);
    assert_eq!(
        unsafe { gmcrypto_x509_certificate_is_self_issued(ca, &mut flag) },
        GMCRYPTO_OK
    );
    assert_eq!(flag, 1);
    let mut untouched = -1;
    assert_eq!(
        unsafe { gmcrypto_x509_certificate_is_self_issued(ptr::null(), &mut untouched) },
        GMCRYPTO_ERR
    );
    assert_eq!(untouched, -1);
    assert_eq!(
        unsafe { gmcrypto_x509_certificate_is_self_issued(ca, ptr::null_mut()) },
        GMCRYPTO_ERR
    );

    unsafe { gmcrypto_x509_certificate_free(ca) };
    unsafe { gmcrypto_x509_certificate_free(cert) };
}

#[test]
fn x509_ffi_subject_key_handle_composes() {
    let cert = x509_parse(X509_LEAF_DER);
    let key = unsafe { gmcrypto_x509_certificate_subject_public_key(cert) };
    assert!(!key.is_null());
    // SEC1 export through the existing pubkey FFI equals the core's.
    let mut sec1 = [0u8; 65];
    assert_eq!(
        unsafe { gmcrypto_sm2_pubkey_to_sec1_uncompressed(key, sec1.as_mut_ptr()) },
        GMCRYPTO_OK
    );
    let core = Certificate::from_der(X509_LEAF_DER).unwrap();
    assert_eq!(sec1, core.subject_public_key().to_sec1_uncompressed());
    assert!(unsafe { gmcrypto_x509_certificate_subject_public_key(ptr::null()) }.is_null());
    unsafe { gmcrypto_sm2_pubkey_free(key) };
    unsafe { gmcrypto_x509_certificate_free(cert) };
}

// ============================================================
// TLCP toolkit (v1.9) — key schedule, no-confirm KX, record, chain/pair.
// ============================================================

mod tlcp_v1_9 {
    use super::*;
    use gmcrypto_c::{
        gmcrypto_sm2_kx_initiator_derive_unconfirmed, gmcrypto_sm2_kx_initiator_new,
        gmcrypto_sm2_kx_responder_new, gmcrypto_sm2_kx_responder_respond,
        gmcrypto_sm2_kx_responder_respond_unconfirmed,
        gmcrypto_sm2_kx_responder_respond_unconfirmed_with_rng, gmcrypto_tlcp_deprotect_cbc,
        gmcrypto_tlcp_deprotect_gcm, gmcrypto_tlcp_derive_key_block,
        gmcrypto_tlcp_derive_master_secret, gmcrypto_tlcp_finished_verify_data,
        gmcrypto_tlcp_protect_cbc, gmcrypto_tlcp_protect_cbc_with_rng, gmcrypto_tlcp_protect_gcm,
        gmcrypto_tlcp_record_keys_cbc_free, gmcrypto_tlcp_record_keys_cbc_new,
        gmcrypto_tlcp_record_keys_gcm_free, gmcrypto_tlcp_record_keys_gcm_new,
        gmcrypto_tlcp_verify_pair, gmcrypto_x509_certificate_basic_constraints,
        gmcrypto_x509_certificate_key_usage, gmcrypto_x509_verify_chain,
    };
    use gmcrypto_core::tlcp::key_schedule::{self, TlcpRole};
    use gmcrypto_core::tlcp::record::{self, RecordKeysCbc};

    const ROOT: &[u8] = include_bytes!("../../gmcrypto-core/tests/data/x509_chain_root.der");
    const INT: &[u8] = include_bytes!("../../gmcrypto-core/tests/data/x509_chain_int.der");
    const SIGN: &[u8] = include_bytes!("../../gmcrypto-core/tests/data/x509_chain_sign.der");
    const ENC: &[u8] = include_bytes!("../../gmcrypto-core/tests/data/x509_chain_enc.der");

    // ----- key schedule -----

    #[test]
    fn key_schedule_matches_core() {
        let pm = [0x11u8; 48];
        let cr = [0x22u8; 32];
        let sr = [0x33u8; 32];

        // master secret
        let mut ms = [0u8; 48];
        assert_eq!(
            unsafe {
                gmcrypto_tlcp_derive_master_secret(
                    pm.as_ptr(),
                    cr.as_ptr(),
                    sr.as_ptr(),
                    ms.as_mut_ptr(),
                )
            },
            GMCRYPTO_OK
        );
        let mut core_ms = [0u8; 48];
        key_schedule::derive_master_secret(&pm, &cr, &sr, &mut core_ms);
        assert_eq!(ms, core_ms);

        // key block (128 for CBC, then 40 for GCM)
        for len in [128usize, 40] {
            let mut kb = vec![0u8; len];
            assert_eq!(
                unsafe {
                    gmcrypto_tlcp_derive_key_block(
                        ms.as_ptr(),
                        cr.as_ptr(),
                        sr.as_ptr(),
                        kb.as_mut_ptr(),
                        kb.len(),
                    )
                },
                GMCRYPTO_OK
            );
            let mut core_kb = vec![0u8; len];
            key_schedule::derive_key_block(&ms, &cr, &sr, &mut core_kb);
            assert_eq!(kb, core_kb, "key block len {len}");
        }

        // Finished, both roles — and role-separation.
        let th = [0x44u8; 32];
        let mut client_vd = [0u8; 12];
        let mut server_vd = [0u8; 12];
        assert_eq!(
            unsafe {
                gmcrypto_tlcp_finished_verify_data(
                    ms.as_ptr(),
                    0,
                    th.as_ptr(),
                    client_vd.as_mut_ptr(),
                )
            },
            GMCRYPTO_OK
        );
        assert_eq!(
            unsafe {
                gmcrypto_tlcp_finished_verify_data(
                    ms.as_ptr(),
                    1,
                    th.as_ptr(),
                    server_vd.as_mut_ptr(),
                )
            },
            GMCRYPTO_OK
        );
        let mut core_client = [0u8; 12];
        let mut core_server = [0u8; 12];
        key_schedule::finished_verify_data(&ms, TlcpRole::Client, &th, &mut core_client);
        key_schedule::finished_verify_data(&ms, TlcpRole::Server, &th, &mut core_server);
        assert_eq!(client_vd, core_client);
        assert_eq!(server_vd, core_server);
        assert_ne!(client_vd, server_vd, "role separation");
    }

    #[test]
    fn key_schedule_bad_role_and_null_rejected() {
        let ms = [0u8; 48];
        let th = [0u8; 32];
        let mut vd = [0u8; 12];
        // role = 2 is invalid.
        assert_eq!(
            unsafe {
                gmcrypto_tlcp_finished_verify_data(ms.as_ptr(), 2, th.as_ptr(), vd.as_mut_ptr())
            },
            GMCRYPTO_ERR
        );
        // NULL pre_master.
        let mut out = [0u8; 48];
        assert_eq!(
            unsafe {
                gmcrypto_tlcp_derive_master_secret(
                    ptr::null(),
                    th.as_ptr(),
                    th.as_ptr(),
                    out.as_mut_ptr(),
                )
            },
            GMCRYPTO_ERR
        );
    }

    // ----- no-confirmation SM2-KX -----

    fn free_keys(
        a_priv: *mut gmcrypto_sm2_privkey_t,
        a_pub: *mut gmcrypto_sm2_pubkey_t,
        b_priv: *mut gmcrypto_sm2_privkey_t,
        b_pub: *mut gmcrypto_sm2_pubkey_t,
    ) {
        unsafe {
            gmcrypto_sm2_privkey_free(a_priv);
            gmcrypto_sm2_pubkey_free(a_pub);
            gmcrypto_sm2_privkey_free(b_priv);
            gmcrypto_sm2_pubkey_free(b_pub);
        }
    }

    #[test]
    fn kx_unconfirmed_ffi_handshake_agrees() {
        let (a_priv, a_pub) = fresh_sm2_keys();
        let (b_priv, b_pub) = fresh_sm2_keys();
        let klen = 48usize;
        let mut r_a = [0u8; 65];
        let init = unsafe {
            gmcrypto_sm2_kx_initiator_new(
                a_priv,
                b_pub,
                ptr::null(),
                0,
                ptr::null(),
                0,
                klen,
                r_a.as_mut_ptr(),
            )
        };
        assert!(!init.is_null());
        let resp = unsafe {
            gmcrypto_sm2_kx_responder_new(b_priv, a_pub, ptr::null(), 0, ptr::null(), 0, klen)
        };
        assert!(!resp.is_null());

        let mut r_b = [0u8; 65];
        let mut key_b = vec![0u8; klen];
        assert_eq!(
            unsafe {
                gmcrypto_sm2_kx_responder_respond_unconfirmed(
                    resp,
                    r_a.as_ptr(),
                    r_b.as_mut_ptr(),
                    key_b.as_mut_ptr(),
                )
            },
            GMCRYPTO_OK
        );
        let mut key_a = vec![0u8; klen];
        assert_eq!(
            unsafe {
                gmcrypto_sm2_kx_initiator_derive_unconfirmed(init, r_b.as_ptr(), key_a.as_mut_ptr())
            },
            GMCRYPTO_OK
        );
        assert_eq!(key_a, key_b, "unconfirmed completers agree through the ABI");
        assert_ne!(key_a, vec![0u8; klen]);
        // init + resp were consumed + freed by the completers.
        free_keys(a_priv, a_pub, b_priv, b_pub);
    }

    #[test]
    fn kx_unconfirmed_with_rng_path_agrees() {
        let (a_priv, a_pub) = fresh_sm2_keys();
        let (b_priv, b_pub) = fresh_sm2_keys();
        let klen = 32usize;
        let mut r_a = [0u8; 65];
        let init = unsafe {
            gmcrypto_sm2_kx_initiator_new(
                a_priv,
                b_pub,
                ptr::null(),
                0,
                ptr::null(),
                0,
                klen,
                r_a.as_mut_ptr(),
            )
        };
        let resp = unsafe {
            gmcrypto_sm2_kx_responder_new(b_priv, a_pub, ptr::null(), 0, ptr::null(), 0, klen)
        };
        // _with_rng draws the responder ephemeral from a byte pool.
        let mut rng = ByteRng {
            pool: vec![0x5cu8; 4096],
            cursor: 0,
        };
        let mut r_b = [0u8; 65];
        let mut key_b = vec![0u8; klen];
        assert_eq!(
            unsafe {
                gmcrypto_sm2_kx_responder_respond_unconfirmed_with_rng(
                    resp,
                    r_a.as_ptr(),
                    Some(byte_rng_callback),
                    (&raw mut rng).cast::<core::ffi::c_void>(),
                    r_b.as_mut_ptr(),
                    key_b.as_mut_ptr(),
                )
            },
            GMCRYPTO_OK
        );
        assert!(rng.cursor > 0, "callback used");
        let mut key_a = vec![0u8; klen];
        assert_eq!(
            unsafe {
                gmcrypto_sm2_kx_initiator_derive_unconfirmed(init, r_b.as_ptr(), key_a.as_mut_ptr())
            },
            GMCRYPTO_OK
        );
        assert_eq!(key_a, key_b);
        free_keys(a_priv, a_pub, b_priv, b_pub);
    }

    #[test]
    fn kx_unconfirmed_negatives() {
        // NULL handles.
        let mut out65 = [0u8; 65];
        let mut key = [0u8; 48];
        assert_eq!(
            unsafe {
                gmcrypto_sm2_kx_initiator_derive_unconfirmed(
                    ptr::null_mut(),
                    out65.as_ptr(),
                    key.as_mut_ptr(),
                )
            },
            GMCRYPTO_ERR
        );
        assert_eq!(
            unsafe {
                gmcrypto_sm2_kx_responder_respond_unconfirmed(
                    ptr::null_mut(),
                    out65.as_ptr(),
                    out65.as_mut_ptr(),
                    key.as_mut_ptr(),
                )
            },
            GMCRYPTO_ERR
        );

        // A responder that already ran the CONFIRMED _respond is in Waiting,
        // not Fresh — respond_unconfirmed must single-ERR (and free it).
        let (a_priv, a_pub) = fresh_sm2_keys();
        let (b_priv, b_pub) = fresh_sm2_keys();
        let klen = 48usize;
        let mut r_a = [0u8; 65];
        let init = unsafe {
            gmcrypto_sm2_kx_initiator_new(
                a_priv,
                b_pub,
                ptr::null(),
                0,
                ptr::null(),
                0,
                klen,
                r_a.as_mut_ptr(),
            )
        };
        let resp = unsafe {
            gmcrypto_sm2_kx_responder_new(b_priv, a_pub, ptr::null(), 0, ptr::null(), 0, klen)
        };
        let mut r_b = [0u8; 65];
        let mut s_b = [0u8; 32];
        assert_eq!(
            unsafe {
                gmcrypto_sm2_kx_responder_respond(
                    resp,
                    r_a.as_ptr(),
                    r_b.as_mut_ptr(),
                    s_b.as_mut_ptr(),
                )
            },
            GMCRYPTO_OK
        );
        // Now Waiting → respond_unconfirmed rejects + frees.
        let mut key_b = vec![0u8; klen];
        assert_eq!(
            unsafe {
                gmcrypto_sm2_kx_responder_respond_unconfirmed(
                    resp,
                    r_a.as_ptr(),
                    r_b.as_mut_ptr(),
                    key_b.as_mut_ptr(),
                )
            },
            GMCRYPTO_ERR
        );
        // init still live → abandon it.
        unsafe { gmcrypto_c::gmcrypto_sm2_kx_initiator_free(init) };
        free_keys(a_priv, a_pub, b_priv, b_pub);
    }

    // ----- record protection -----

    fn cbc_carrier(
        block: &[u8; 128],
        role: core::ffi::c_int,
    ) -> *mut gmcrypto_c::gmcrypto_tlcp_record_keys_cbc_t {
        let k = unsafe { gmcrypto_tlcp_record_keys_cbc_new(role, block.as_ptr()) };
        assert!(!k.is_null());
        k
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn record_cbc_protect_round_trips_and_cross_checks_core() {
        let block = [0x11u8; 128];
        let keys = cbc_carrier(&block, 0);
        let core_keys = RecordKeysCbc::from_key_block(TlcpRole::Client, &block);
        let seq = 7u64;
        let ctype = 23u8;
        let version = [0x01u8, 0x01];
        let pt = b"tlcp record over the C ABI";

        // FFI protect (fixed IV via callback) → record core can deprotect.
        let iv = [0xABu8; 16];
        let mut rng = ByteRng {
            pool: iv.to_vec(),
            cursor: 0,
        };
        let mut out = vec![0u8; pt.len() + 16 + 32 + 32];
        let mut out_len = 0usize;
        assert_eq!(
            unsafe {
                gmcrypto_tlcp_protect_cbc_with_rng(
                    keys,
                    seq,
                    ctype,
                    version.as_ptr(),
                    pt.as_ptr(),
                    pt.len(),
                    Some(byte_rng_callback),
                    (&raw mut rng).cast::<core::ffi::c_void>(),
                    out.as_mut_ptr(),
                    out.len(),
                    &mut out_len,
                )
            },
            GMCRYPTO_OK
        );
        out.truncate(out_len);
        assert_eq!(&out[..16], &iv, "explicit IV is the callback's bytes");
        let core_pt = record::deprotect_cbc(&core_keys, seq, ctype, version, &out)
            .expect("core deprotects the FFI record");
        assert_eq!(core_pt, pt);

        // FFI deprotect of the FFI record.
        let mut back = vec![0u8; out.len()];
        let mut back_len = 0usize;
        assert_eq!(
            unsafe {
                gmcrypto_tlcp_deprotect_cbc(
                    keys,
                    seq,
                    ctype,
                    version.as_ptr(),
                    out.as_ptr(),
                    out.len(),
                    back.as_mut_ptr(),
                    back.len(),
                    &mut back_len,
                )
            },
            GMCRYPTO_OK
        );
        back.truncate(back_len);
        assert_eq!(back, pt);

        // A core-built record (SysRng IV) deprotects through the FFI too.
        let core_rec =
            record::protect_cbc(&core_keys, seq, ctype, version, pt, &mut getrandom::SysRng)
                .expect("core protect");
        let mut back2 = vec![0u8; core_rec.len()];
        let mut back2_len = 0usize;
        assert_eq!(
            unsafe {
                gmcrypto_tlcp_deprotect_cbc(
                    keys,
                    seq,
                    ctype,
                    version.as_ptr(),
                    core_rec.as_ptr(),
                    core_rec.len(),
                    back2.as_mut_ptr(),
                    back2.len(),
                    &mut back2_len,
                )
            },
            GMCRYPTO_OK
        );
        back2.truncate(back2_len);
        assert_eq!(back2, pt);

        // The SysRng protect variant also round-trips through FFI deprotect.
        let mut sys_rec = vec![0u8; pt.len() + 16 + 32 + 32];
        let mut sys_len = 0usize;
        assert_eq!(
            unsafe {
                gmcrypto_tlcp_protect_cbc(
                    keys,
                    seq,
                    ctype,
                    version.as_ptr(),
                    pt.as_ptr(),
                    pt.len(),
                    sys_rec.as_mut_ptr(),
                    sys_rec.len(),
                    &mut sys_len,
                )
            },
            GMCRYPTO_OK
        );
        sys_rec.truncate(sys_len);
        let core_back = record::deprotect_cbc(&core_keys, seq, ctype, version, &sys_rec)
            .expect("core deprotects the SysRng FFI record");
        assert_eq!(core_back, pt);

        unsafe { gmcrypto_tlcp_record_keys_cbc_free(keys) };
    }

    #[test]
    fn record_cbc_deprotect_bad_pad_and_bad_mac_both_single_err() {
        let block = [0x22u8; 128];
        let keys = cbc_carrier(&block, 0);
        let core_keys = RecordKeysCbc::from_key_block(TlcpRole::Client, &block);
        let seq = 5u64;
        let ctype = 23u8;
        let version = [0x01u8, 0x01];
        let pt = b"oracle indistinguishability";
        let record =
            record::protect_cbc(&core_keys, seq, ctype, version, pt, &mut getrandom::SysRng)
                .expect("protect");

        // (a) bad-pad leg: flip the LAST ciphertext byte → corrupt final block.
        let mut bad_pad = record.clone();
        *bad_pad.last_mut().unwrap() ^= 0x01;

        // (b) valid-pad-bad-MAC leg: deprotect with a DIFFERENT seq. The body
        // decrypts to the identical valid padding; only the MAC-over-header
        // (which includes seq) mismatches — the robust valid-pad construction.
        let bad_mac = record; // deprotected below with seq + 1.

        let mut out = vec![0xCCu8; 4096];
        for (rec, dseq, label) in [
            (&bad_pad, seq, "bad-pad"),
            (&bad_mac, seq + 1, "valid-pad-bad-MAC"),
        ] {
            let sentinel = 0xDEAD_BEEFusize;
            let mut out_len = sentinel;
            let before = out.clone();
            let rc = unsafe {
                gmcrypto_tlcp_deprotect_cbc(
                    keys,
                    dseq,
                    ctype,
                    version.as_ptr(),
                    rec.as_ptr(),
                    rec.len(),
                    out.as_mut_ptr(),
                    out.len(),
                    &mut out_len,
                )
            };
            assert_eq!(rc, GMCRYPTO_ERR, "{label} → single ERR");
            assert_eq!(
                out_len, sentinel,
                "{label}: out_actual_len untouched (not zeroed)"
            );
            assert_eq!(
                out, before,
                "{label}: output buffer untouched (no plaintext leaked)"
            );
        }
        unsafe { gmcrypto_tlcp_record_keys_cbc_free(keys) };
    }

    #[test]
    fn record_gcm_round_trip_and_tamper() {
        let block = [0x33u8; 40];
        let keys = unsafe { gmcrypto_tlcp_record_keys_gcm_new(0, block.as_ptr()) };
        assert!(!keys.is_null());
        let seq = 9u64;
        let ctype = 23u8;
        let version = [0x01u8, 0x01];
        let pt = b"gcm record via the C ABI";
        let mut rec = vec![0u8; pt.len() + 8 + 16];
        let mut rec_len = 0usize;
        assert_eq!(
            unsafe {
                gmcrypto_tlcp_protect_gcm(
                    keys,
                    seq,
                    ctype,
                    version.as_ptr(),
                    pt.as_ptr(),
                    pt.len(),
                    rec.as_mut_ptr(),
                    rec.len(),
                    &mut rec_len,
                )
            },
            GMCRYPTO_OK
        );
        rec.truncate(rec_len);

        let mut back = vec![0u8; rec.len()];
        let mut back_len = 0usize;
        assert_eq!(
            unsafe {
                gmcrypto_tlcp_deprotect_gcm(
                    keys,
                    seq,
                    ctype,
                    version.as_ptr(),
                    rec.as_ptr(),
                    rec.len(),
                    back.as_mut_ptr(),
                    back.len(),
                    &mut back_len,
                )
            },
            GMCRYPTO_OK
        );
        back.truncate(back_len);
        assert_eq!(back, pt);

        // Tamper the tag → single ERR.
        let mut tampered = rec.clone();
        *tampered.last_mut().unwrap() ^= 0x01;
        let mut out = vec![0u8; rec.len()];
        let mut out_len = 0usize;
        assert_eq!(
            unsafe {
                gmcrypto_tlcp_deprotect_gcm(
                    keys,
                    seq,
                    ctype,
                    version.as_ptr(),
                    tampered.as_ptr(),
                    tampered.len(),
                    out.as_mut_ptr(),
                    out.len(),
                    &mut out_len,
                )
            },
            GMCRYPTO_ERR
        );
        unsafe { gmcrypto_tlcp_record_keys_gcm_free(keys) };
    }

    #[test]
    fn record_keys_new_rejects_bad_role_and_null() {
        let block = [0u8; 128];
        assert!(unsafe { gmcrypto_tlcp_record_keys_cbc_new(2, block.as_ptr()) }.is_null());
        assert!(unsafe { gmcrypto_tlcp_record_keys_cbc_new(0, ptr::null()) }.is_null());
        // free(NULL) is safe.
        unsafe { gmcrypto_tlcp_record_keys_cbc_free(ptr::null_mut()) };
        unsafe { gmcrypto_tlcp_record_keys_gcm_free(ptr::null_mut()) };
    }

    // ----- chain / pair verification -----

    #[test]
    fn verify_chain_through_abi_matches_core() {
        let sign = x509_parse(SIGN);
        let int = x509_parse(INT);
        let root = x509_parse(ROOT);
        let chain = [sign.cast_const(), int.cast_const()];
        let anchors = [root.cast_const()];

        let mut verified = -1;
        assert_eq!(
            unsafe {
                gmcrypto_x509_verify_chain(
                    chain.as_ptr(),
                    chain.len(),
                    anchors.as_ptr(),
                    anchors.len(),
                    ptr::null(),
                    &mut verified,
                )
            },
            GMCRYPTO_OK
        );
        assert_eq!(verified, 1);
        // == core
        assert!(gmcrypto_core::x509::verify_chain(
            &[
                Certificate::from_der(SIGN).unwrap(),
                Certificate::from_der(INT).unwrap(),
            ],
            &[Certificate::from_der(ROOT).unwrap()],
            None,
        ));

        // Wrong anchor (the intermediate is not its own anchor) → verdict 0.
        let mut v2 = -1;
        let bad_anchor = [int.cast_const()];
        assert_eq!(
            unsafe {
                gmcrypto_x509_verify_chain(
                    chain.as_ptr(),
                    chain.len(),
                    bad_anchor.as_ptr(),
                    bad_anchor.len(),
                    ptr::null(),
                    &mut v2,
                )
            },
            GMCRYPTO_OK
        );
        assert_eq!(v2, 0, "over-depth/bad-chain is a verdict, not an error");

        for h in [sign, int, root] {
            unsafe { gmcrypto_x509_certificate_free(h) };
        }
    }

    #[test]
    fn verify_chain_null_semantics() {
        let sign = x509_parse(SIGN);
        let chain = [sign.cast_const()];
        // NULL out_verified → ERR.
        assert_eq!(
            unsafe {
                gmcrypto_x509_verify_chain(
                    chain.as_ptr(),
                    1,
                    chain.as_ptr(),
                    1,
                    ptr::null(),
                    ptr::null_mut(),
                )
            },
            GMCRYPTO_ERR
        );
        // (NULL, 2) → ERR, out_verified untouched.
        let mut verified = 7;
        assert_eq!(
            unsafe {
                gmcrypto_x509_verify_chain(
                    ptr::null(),
                    2,
                    chain.as_ptr(),
                    1,
                    ptr::null(),
                    &mut verified,
                )
            },
            GMCRYPTO_ERR
        );
        assert_eq!(verified, 7, "untouched on ERR");
        // A NULL element in an n>0 array → ERR.
        let with_null = [sign.cast_const(), ptr::null()];
        assert_eq!(
            unsafe {
                gmcrypto_x509_verify_chain(
                    with_null.as_ptr(),
                    2,
                    chain.as_ptr(),
                    1,
                    ptr::null(),
                    &mut verified,
                )
            },
            GMCRYPTO_ERR
        );
        // (NULL, 0) chain → OK + verdict 0 (empty chain does not verify).
        verified = 7;
        assert_eq!(
            unsafe {
                gmcrypto_x509_verify_chain(
                    ptr::null(),
                    0,
                    chain.as_ptr(),
                    1,
                    ptr::null(),
                    &mut verified,
                )
            },
            GMCRYPTO_OK
        );
        assert_eq!(verified, 0);
        unsafe { gmcrypto_x509_certificate_free(sign) };
    }

    #[test]
    fn verify_pair_through_abi() {
        let sign = x509_parse(SIGN);
        let enc = x509_parse(ENC);
        let int = x509_parse(INT);
        let root = x509_parse(ROOT);
        let sign_chain = [sign.cast_const(), int.cast_const()];
        let enc_chain = [enc.cast_const(), int.cast_const()];
        let anchors = [root.cast_const()];

        let mut verified = -1;
        assert_eq!(
            unsafe {
                gmcrypto_tlcp_verify_pair(
                    sign_chain.as_ptr(),
                    sign_chain.len(),
                    enc_chain.as_ptr(),
                    enc_chain.len(),
                    anchors.as_ptr(),
                    anchors.len(),
                    ptr::null(),
                    &mut verified,
                )
            },
            GMCRYPTO_OK
        );
        assert_eq!(verified, 1, "real TLCP pair verifies end-to-end");

        // Swapping the roles (enc cert as the sign leaf) breaks role keyUsage.
        let mut v2 = -1;
        let swapped_sign = [enc.cast_const(), int.cast_const()];
        assert_eq!(
            unsafe {
                gmcrypto_tlcp_verify_pair(
                    swapped_sign.as_ptr(),
                    swapped_sign.len(),
                    enc_chain.as_ptr(),
                    enc_chain.len(),
                    anchors.as_ptr(),
                    anchors.len(),
                    ptr::null(),
                    &mut v2,
                )
            },
            GMCRYPTO_OK
        );
        assert_eq!(
            v2, 0,
            "enc cert lacks digitalSignature → not a valid sign leaf"
        );

        for h in [sign, enc, int, root] {
            unsafe { gmcrypto_x509_certificate_free(h) };
        }
    }

    #[test]
    fn readers_match_core() {
        let sign = x509_parse(SIGN);
        let int = x509_parse(INT);

        let mut present = -1;
        let mut bits = 0u16;
        assert_eq!(
            unsafe { gmcrypto_x509_certificate_key_usage(sign, &mut present, &mut bits) },
            GMCRYPTO_OK
        );
        assert_eq!(present, 1);
        let core_ku = Certificate::from_der(SIGN).unwrap().key_usage().unwrap();
        assert_eq!(bits, core_ku.bits());
        assert!(bits & 1 == 1, "digitalSignature bit set");

        let mut p2 = -1;
        let mut is_ca = -1;
        let mut has_pl = -1;
        let mut pl = 0u32;
        assert_eq!(
            unsafe {
                gmcrypto_x509_certificate_basic_constraints(
                    int,
                    &mut p2,
                    &mut is_ca,
                    &mut has_pl,
                    &mut pl,
                )
            },
            GMCRYPTO_OK
        );
        assert_eq!(p2, 1);
        assert_eq!(is_ca, 1, "intermediate is a CA");

        // NULL → ERR.
        assert_eq!(
            unsafe { gmcrypto_x509_certificate_key_usage(ptr::null(), &mut present, &mut bits) },
            GMCRYPTO_ERR
        );

        unsafe { gmcrypto_x509_certificate_free(sign) };
        unsafe { gmcrypto_x509_certificate_free(int) };
    }
}

// =========================================================================
// v1.21 — Compressed SEC1 SM2 public keys + PKCS#10 CSR handle C ABI tests
// =========================================================================

mod sec1_compressed_c_abi {
    use super::*;
    use gmcrypto_c::*;
    use gmcrypto_core::sm2::{Sm2PrivateKey, Sm2PublicKey};

    #[test]
    fn compressed_sec1_round_trip_g_and_neg_g() {
        // Scalar d = 2 → 2G, d = n - 2 → -2G (both valid SM2 signing keys in [1, n - 2],
        // same X coordinate and opposite Y parity); also test G and -G directly via SEC1.
        let d_two = [
            0u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 2,
        ];
        // SM2 curve order n - 2:
        // n = FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123
        let d_neg_two = hex!("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54121");

        let sk_g = Sm2PrivateKey::from_bytes_be(&d_two).expect("d = 2");
        let sk_ng = Sm2PrivateKey::from_bytes_be(&d_neg_two).expect("d = n - 2");
        let pk_g_core = sk_g.public_key();
        let pk_ng_core = sk_ng.public_key();

        let pk_g = unsafe { gmcrypto_sm2_pubkey_new(pk_g_core.to_sec1_uncompressed().as_ptr()) };
        let pk_ng = unsafe { gmcrypto_sm2_pubkey_new(pk_ng_core.to_sec1_uncompressed().as_ptr()) };
        assert!(!pk_g.is_null());
        assert!(!pk_ng.is_null());

        let mut comp_g = [0u8; GMCRYPTO_SM2_SEC1_COMPRESSED_SIZE];
        let mut comp_ng = [0u8; GMCRYPTO_SM2_SEC1_COMPRESSED_SIZE];
        assert_eq!(
            unsafe { gmcrypto_sm2_pubkey_to_sec1_compressed(pk_g, comp_g.as_mut_ptr()) },
            GMCRYPTO_OK
        );
        assert_eq!(
            unsafe { gmcrypto_sm2_pubkey_to_sec1_compressed(pk_ng, comp_ng.as_mut_ptr()) },
            GMCRYPTO_OK
        );

        assert_eq!(comp_g, pk_g_core.to_sec1_compressed());
        assert_eq!(comp_ng, pk_ng_core.to_sec1_compressed());
        // 2G and -2G share X and have opposite parity prefixes (0x02 vs 0x03).
        assert_eq!(&comp_g[1..], &comp_ng[1..]);
        assert_eq!(comp_g[0] ^ comp_ng[0], 0x01);

        // Also pin generator G (d = 1) and -G (flipped parity prefix).
        let d_one = [
            0u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 1,
        ];
        let g_comp = Sm2PrivateKey::from_bytes_be(&d_one)
            .unwrap()
            .public_key()
            .to_sec1_compressed();
        let mut neg_g_comp = g_comp;
        neg_g_comp[0] ^= 0x01;
        let h_g = unsafe { gmcrypto_sm2_pubkey_from_sec1_compressed(g_comp.as_ptr()) };
        let h_neg_g = unsafe { gmcrypto_sm2_pubkey_from_sec1_compressed(neg_g_comp.as_ptr()) };
        assert!(!h_g.is_null());
        assert!(!h_neg_g.is_null());
        let mut g_rt = [0u8; GMCRYPTO_SM2_SEC1_COMPRESSED_SIZE];
        let mut neg_g_rt = [0u8; GMCRYPTO_SM2_SEC1_COMPRESSED_SIZE];
        assert_eq!(
            unsafe { gmcrypto_sm2_pubkey_to_sec1_compressed(h_g, g_rt.as_mut_ptr()) },
            GMCRYPTO_OK
        );
        assert_eq!(
            unsafe { gmcrypto_sm2_pubkey_to_sec1_compressed(h_neg_g, neg_g_rt.as_mut_ptr()) },
            GMCRYPTO_OK
        );
        assert_eq!(g_rt, g_comp);
        assert_eq!(neg_g_rt, neg_g_comp);
        unsafe {
            gmcrypto_sm2_pubkey_free(h_g);
            gmcrypto_sm2_pubkey_free(h_neg_g);
        }

        // Round-trip both compressed encodings back through C and compare uncompressed.
        let dec_g = unsafe { gmcrypto_sm2_pubkey_from_sec1_compressed(comp_g.as_ptr()) };
        let dec_ng = unsafe { gmcrypto_sm2_pubkey_from_sec1_compressed(comp_ng.as_ptr()) };
        assert!(!dec_g.is_null());
        assert!(!dec_ng.is_null());

        let mut uncomp_g = [0u8; GMCRYPTO_SM2_SEC1_UNCOMPRESSED_SIZE];
        let mut uncomp_ng = [0u8; GMCRYPTO_SM2_SEC1_UNCOMPRESSED_SIZE];
        assert_eq!(
            unsafe { gmcrypto_sm2_pubkey_to_sec1_uncompressed(dec_g, uncomp_g.as_mut_ptr()) },
            GMCRYPTO_OK
        );
        assert_eq!(
            unsafe { gmcrypto_sm2_pubkey_to_sec1_uncompressed(dec_ng, uncomp_ng.as_mut_ptr()) },
            GMCRYPTO_OK
        );
        assert_eq!(uncomp_g, pk_g_core.to_sec1_uncompressed());
        assert_eq!(uncomp_ng, pk_ng_core.to_sec1_uncompressed());

        unsafe {
            gmcrypto_sm2_pubkey_free(pk_g);
            gmcrypto_sm2_pubkey_free(pk_ng);
            gmcrypto_sm2_pubkey_free(dec_g);
            gmcrypto_sm2_pubkey_free(dec_ng);
        }
    }

    #[test]
    fn compressed_sec1_generated_key_verifies_signature() {
        // Generated key round-trips compressed form and verifies an SM2 signature.
        let gen_sk = gmcrypto_sm2_privkey_generate();
        assert!(!gen_sk.is_null());
        let gen_pk = unsafe { gmcrypto_sm2_privkey_public_key(gen_sk) };
        assert!(!gen_pk.is_null());
        let mut gen_comp = [0u8; GMCRYPTO_SM2_SEC1_COMPRESSED_SIZE];
        assert_eq!(
            unsafe { gmcrypto_sm2_pubkey_to_sec1_compressed(gen_pk, gen_comp.as_mut_ptr()) },
            GMCRYPTO_OK
        );
        let gen_pk2 = unsafe { gmcrypto_sm2_pubkey_from_sec1_compressed(gen_comp.as_ptr()) };
        assert!(!gen_pk2.is_null());

        let msg = b"v1.21 compressed SEC1 signature check";
        let mut sig = [0u8; 80];
        let mut sig_len = 0usize;
        assert_eq!(
            unsafe {
                gmcrypto_sm2_sign(
                    gen_sk,
                    ptr::null(),
                    0,
                    msg.as_ptr(),
                    msg.len(),
                    sig.as_mut_ptr(),
                    sig.len(),
                    &mut sig_len,
                )
            },
            GMCRYPTO_OK
        );
        assert_eq!(
            unsafe {
                gmcrypto_sm2_verify(
                    gen_pk2,
                    ptr::null(),
                    0,
                    msg.as_ptr(),
                    msg.len(),
                    sig.as_ptr(),
                    sig_len,
                )
            },
            GMCRYPTO_OK
        );

        unsafe {
            gmcrypto_sm2_pubkey_free(gen_pk);
            gmcrypto_sm2_pubkey_free(gen_pk2);
            gmcrypto_sm2_privkey_free(gen_sk);
        }
    }

    #[test]
    fn compressed_sec1_rejects_invalid_and_preserves_uncompressed_new() {
        // NULL pointers.
        assert!(unsafe { gmcrypto_sm2_pubkey_from_sec1_compressed(ptr::null()) }.is_null());
        let mut buf33 = [0u8; GMCRYPTO_SM2_SEC1_COMPRESSED_SIZE];
        assert_eq!(
            unsafe { gmcrypto_sm2_pubkey_to_sec1_compressed(ptr::null(), buf33.as_mut_ptr()) },
            GMCRYPTO_ERR
        );

        let d_one = [
            0u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 1,
        ];
        let pk_core = Sm2PrivateKey::from_bytes_be(&d_one).unwrap().public_key();
        let valid_comp = pk_core.to_sec1_compressed();
        let pk = unsafe { gmcrypto_sm2_pubkey_from_sec1_compressed(valid_comp.as_ptr()) };
        assert!(!pk.is_null());
        assert_eq!(
            unsafe { gmcrypto_sm2_pubkey_to_sec1_compressed(pk, ptr::null_mut()) },
            GMCRYPTO_ERR
        );

        // Wrong prefix tags (0x00, 0x04, 0x06, 0x07, 0xFF).
        for bad_tag in [0x00u8, 0x04, 0x06, 0x07, 0xFF] {
            let mut bad = valid_comp;
            bad[0] = bad_tag;
            assert!(
                unsafe { gmcrypto_sm2_pubkey_from_sec1_compressed(bad.as_ptr()) }.is_null(),
                "prefix 0x{bad_tag:02X} must be rejected"
            );
        }

        // X >= p (all 0xFF).
        let mut x_ge_p = [0xFFu8; GMCRYPTO_SM2_SEC1_COMPRESSED_SIZE];
        x_ge_p[0] = 0x02;
        assert!(unsafe { gmcrypto_sm2_pubkey_from_sec1_compressed(x_ge_p.as_ptr()) }.is_null());

        // Find a definite non-residue X via core oracle and verify C rejects it.
        let mut non_res = [0u8; GMCRYPTO_SM2_SEC1_COMPRESSED_SIZE];
        non_res[0] = 0x02;
        let mut found_non_res = false;
        for byte in 0u8..=255 {
            non_res[32] = byte;
            if Sm2PublicKey::from_sec1_compressed(&non_res).is_none() {
                assert!(
                    unsafe { gmcrypto_sm2_pubkey_from_sec1_compressed(non_res.as_ptr()) }.is_null()
                );
                found_non_res = true;
                break;
            }
        }
        assert!(found_non_res, "must exercise a quadratic non-residue X");

        // Legacy `gmcrypto_sm2_pubkey_new` remains strictly 65-byte uncompressed (0x04).
        let mut padded_comp = [0u8; GMCRYPTO_SM2_SEC1_UNCOMPRESSED_SIZE];
        padded_comp[..GMCRYPTO_SM2_SEC1_COMPRESSED_SIZE].copy_from_slice(&valid_comp);
        assert!(unsafe { gmcrypto_sm2_pubkey_new(padded_comp.as_ptr()) }.is_null());

        unsafe { gmcrypto_sm2_pubkey_free(pk) };
    }
}

mod x509_csr_c_abi {
    use super::*;
    use gmcrypto_c::*;
    use gmcrypto_core::sm2::Sm2PrivateKey;
    use gmcrypto_core::x509::csr::{CertificationRequest, CsrBuilder, SubjectName};

    const OPENSSL_4_1_0_EXT_CSR_PEM: &[u8] = b"\
-----BEGIN CERTIFICATE REQUEST-----\n\
MIIBkTCCATgCAQAwbjELMAkGA1UEBhMCQ04xEDAOBgNVBAgMB0JlaWppbmcxEDAO\n\
BgNVBAcMB0hhaWRpYW4xEzARBgNVBAoMCk9wZW5TU0xLQVQxDDAKBgNVBAsMA1BL\n\
STEYMBYGA1UEAwwPa2F0LmV4YW1wbGUuY29tMFkwEwYHKoZIzj0CAQYIKoEcz1UB\n\
gi0DQgAETv+KcvuQG5dEbTKQmbVZh49eREXjoO1G1+SnvGwe03gjjJPOOq6b6oh2\n\
K5k6BisvhMguV+TBivy7KQ2iYy5u4KBoMGYGCSqGSIb3DQEJDjFZMFcwDgYDVR0P\n\
AQH/BAQDAgOoMEUGA1UdEQQ+MDyCD2thdC5leGFtcGxlLmNvbYIRKi5rYXQuZXhh\n\
bXBsZS5jb22HBMAAAiqHEAAAAAAAAAAAAAAAAAAAAAEwCgYIKoEcz1UBg3UDRwAw\n\
RAIgH9q1e1CgbtakVpTyvDTDTDH6ckn7FoByTCra54+GZ8oCIGiQGYJ70tFqrj2q\n\
zIeUkUqsSsH/UGVJXpoesqCGsyoW\n\
-----END CERTIFICATE REQUEST-----\n";

    const GMSSL_3_2_0_BARE_CSR_PEM: &[u8] = b"\
-----BEGIN CERTIFICATE REQUEST-----\n\
MIIBHzCBxgIBADBkMQswCQYDVQQGEwJDTjEQMA4GA1UECBMHQmVpamluZzEQMA4G\n\
A1UEBxMHSGFpZGlhbjENMAsGA1UEChMEQWNtZTEMMAoGA1UECxMDRW5nMRQwEgYD\n\
VQQDEwtleGFtcGxlLmNvbTBZMBMGByqGSM49AgEGCCqBHM9VAYItA0IABF9IVjd3\n\
92QCei42s9n6qpyohYuKPXN9E7ntf4AfMTet/DWaLkBqW/1Pu0WW9A75m0p4VMT6\n\
y49t2HiNnw6TjoKgADAKBggqgRzPVQGDdQNIADBFAiB95O12VGt8GHjI1Hs/bcMm\n\
n4j9398Xuwp4mvdA4wQjLAIhAPxldeX2Y5U2271d6RZY3lVSeoqbfbXcNniBTLPQ\n\
JVR2\n\
-----END CERTIFICATE REQUEST-----\n";

    unsafe fn copy_out(
        f: unsafe extern "C" fn(
            *const gmcrypto_x509_csr_t,
            *mut u8,
            usize,
            *mut usize,
        ) -> core::ffi::c_int,
        csr: *const gmcrypto_x509_csr_t,
    ) -> Vec<u8> {
        let mut need = 0usize;
        let rc = unsafe { f(csr, ptr::null_mut(), 0, &mut need) };
        if need == 0 {
            assert_eq!(rc, GMCRYPTO_OK);
            return Vec::new();
        }
        assert_eq!(rc, GMCRYPTO_ERR);
        // Short buffer (need - 1) must leave sentinel bytes untouched.
        let mut short = vec![0xAAu8; need - 1];
        let mut need2 = 0usize;
        assert_eq!(
            unsafe { f(csr, short.as_mut_ptr(), short.len(), &mut need2) },
            GMCRYPTO_ERR
        );
        assert_eq!(need2, need);
        assert!(short.iter().all(|&b| b == 0xAA));

        let mut buf = vec![0u8; need];
        let mut actual = 0usize;
        assert_eq!(
            unsafe { f(csr, buf.as_mut_ptr(), buf.len(), &mut actual) },
            GMCRYPTO_OK
        );
        assert_eq!(actual, need);
        buf
    }

    #[test]
    fn openssl_4_1_0_kat_parse_verify_and_accessors() {
        let core_csr = CertificationRequest::from_pem(
            core::str::from_utf8(OPENSSL_4_1_0_EXT_CSR_PEM).unwrap(),
        )
        .expect("core parse OpenSSL KAT");

        let csr = unsafe {
            gmcrypto_x509_csr_from_pem(
                OPENSSL_4_1_0_EXT_CSR_PEM.as_ptr(),
                OPENSSL_4_1_0_EXT_CSR_PEM.len(),
            )
        };
        assert!(!csr.is_null());

        // Self-signature verifies under default ID and rejects wrong ID.
        assert_eq!(
            unsafe { gmcrypto_x509_csr_verify_signature(csr) },
            GMCRYPTO_OK
        );
        let wrong_id = b"wrong-sm2-id";
        assert_eq!(
            unsafe {
                gmcrypto_x509_csr_verify_signature_with_id(csr, wrong_id.as_ptr(), wrong_id.len())
            },
            GMCRYPTO_ERR
        );

        // to_der / to_pem round-trip byte-identically with core.
        let der = unsafe { copy_out(gmcrypto_x509_csr_to_der, csr) };
        assert_eq!(der.as_slice(), core_csr.to_der());
        let pem = unsafe { copy_out(gmcrypto_x509_csr_to_pem, csr) };
        assert_eq!(pem.as_slice(), core_csr.to_pem().as_bytes());

        // Re-parse from DER matches identically.
        let csr_from_der = unsafe { gmcrypto_x509_csr_from_der(der.as_ptr(), der.len()) };
        assert!(!csr_from_der.is_null());
        assert_eq!(
            unsafe { gmcrypto_x509_csr_verify_signature(csr_from_der) },
            GMCRYPTO_OK
        );
        assert_eq!(
            unsafe { copy_out(gmcrypto_x509_csr_to_der, csr_from_der) },
            der
        );

        // Raw byte accessors match gmcrypto-core byte-for-byte.
        assert_eq!(
            unsafe { copy_out(gmcrypto_x509_csr_cri_raw, csr) }.as_slice(),
            core_csr.cri_raw()
        );
        assert_eq!(
            unsafe { copy_out(gmcrypto_x509_csr_subject_raw, csr) }.as_slice(),
            core_csr.subject_raw()
        );
        let attrs = unsafe { copy_out(gmcrypto_x509_csr_attributes_raw, csr) };
        assert_ne!(attrs, []);
        assert_eq!(attrs.as_slice(), core_csr.attributes_raw());
        let ext_req = unsafe { copy_out(gmcrypto_x509_csr_extension_request_raw, csr) };
        assert_eq!(
            ext_req.as_slice(),
            core_csr.extension_request_raw().expect("ext_req present")
        );
        assert_eq!(
            unsafe { copy_out(gmcrypto_x509_csr_signature_raw, csr) }.as_slice(),
            core_csr.signature_raw()
        );

        // keyUsage matches exported bitmask constants.
        let mut present = -1;
        let mut bits = 0u16;
        assert_eq!(
            unsafe { gmcrypto_x509_csr_key_usage(csr, &mut present, &mut bits) },
            GMCRYPTO_OK
        );
        assert_eq!(present, 1);
        assert_eq!(
            bits,
            GMCRYPTO_X509_KEY_USAGE_DIGITAL_SIGNATURE
                | GMCRYPTO_X509_KEY_USAGE_KEY_ENCIPHERMENT
                | GMCRYPTO_X509_KEY_USAGE_KEY_AGREEMENT
        );

        // Extracted subject public key is independent of CSR handle lifetime.
        let pk = unsafe { gmcrypto_x509_csr_subject_public_key(csr) };
        assert!(!pk.is_null());
        unsafe { gmcrypto_x509_csr_free(csr) };
        unsafe { gmcrypto_x509_csr_free(csr_from_der) };

        let mut uncomp = [0u8; GMCRYPTO_SM2_SEC1_UNCOMPRESSED_SIZE];
        let mut comp = [0u8; GMCRYPTO_SM2_SEC1_COMPRESSED_SIZE];
        assert_eq!(
            unsafe { gmcrypto_sm2_pubkey_to_sec1_uncompressed(pk, uncomp.as_mut_ptr()) },
            GMCRYPTO_OK
        );
        assert_eq!(
            unsafe { gmcrypto_sm2_pubkey_to_sec1_compressed(pk, comp.as_mut_ptr()) },
            GMCRYPTO_OK
        );
        assert_eq!(uncomp, core_csr.subject_public_key().to_sec1_uncompressed());
        assert_eq!(comp, core_csr.subject_public_key().to_sec1_compressed());
        unsafe { gmcrypto_sm2_pubkey_free(pk) };
    }

    #[test]
    fn gmssl_3_2_0_bare_kat_absent_attributes_and_extensions() {
        let csr = unsafe {
            gmcrypto_x509_csr_from_pem(
                GMSSL_3_2_0_BARE_CSR_PEM.as_ptr(),
                GMSSL_3_2_0_BARE_CSR_PEM.len(),
            )
        };
        assert!(!csr.is_null());
        assert_eq!(
            unsafe { gmcrypto_x509_csr_verify_signature(csr) },
            GMCRYPTO_OK
        );

        // Empty attributes and absent extensionRequest report len 0 + GMCRYPTO_OK.
        let attrs = unsafe { copy_out(gmcrypto_x509_csr_attributes_raw, csr) };
        assert_eq!(attrs, []);
        let ext_req = unsafe { copy_out(gmcrypto_x509_csr_extension_request_raw, csr) };
        assert_eq!(ext_req, []);

        let mut present = -1;
        let mut bits = 0xFFFFu16;
        assert_eq!(
            unsafe { gmcrypto_x509_csr_key_usage(csr, &mut present, &mut bits) },
            GMCRYPTO_OK
        );
        assert_eq!(present, 0);
        assert_eq!(bits, 0);

        unsafe { gmcrypto_x509_csr_free(csr) };
    }

    #[test]
    fn verify_signature_with_id_exact_empty_id_semantics() {
        let mut rng = getrandom::SysRng;
        let sk = Sm2PrivateKey::generate(&mut rng).expect("gen key");
        let builder = CsrBuilder::new(SubjectName::new().common_name("id-test.example.com"));

        // 1. Default-ID CSR.
        let csr_def = builder.sign(&sk, &mut rng).expect("sign default");
        let h_def = unsafe {
            gmcrypto_x509_csr_from_der(csr_def.to_der().as_ptr(), csr_def.to_der().len())
        };
        assert!(!h_def.is_null());
        assert_eq!(
            unsafe { gmcrypto_x509_csr_verify_signature(h_def) },
            GMCRYPTO_OK
        );
        let default_id = b"1234567812345678";
        assert_eq!(
            unsafe {
                gmcrypto_x509_csr_verify_signature_with_id(
                    h_def,
                    default_id.as_ptr(),
                    default_id.len(),
                )
            },
            GMCRYPTO_OK
        );
        // Q21.4: (NULL, 0) and (non-null, 0) test literal empty ID "", NOT default ID.
        let dummy = [0u8; 1];
        assert_eq!(
            unsafe { gmcrypto_x509_csr_verify_signature_with_id(h_def, ptr::null(), 0) },
            GMCRYPTO_ERR
        );
        assert_eq!(
            unsafe { gmcrypto_x509_csr_verify_signature_with_id(h_def, dummy.as_ptr(), 0) },
            GMCRYPTO_ERR
        );

        // 2. Literal empty-ID CSR.
        let csr_empty = builder
            .sign_with_id(&sk, b"", &mut rng)
            .expect("sign empty id");
        let h_empty = unsafe {
            gmcrypto_x509_csr_from_der(csr_empty.to_der().as_ptr(), csr_empty.to_der().len())
        };
        assert!(!h_empty.is_null());
        assert_eq!(
            unsafe { gmcrypto_x509_csr_verify_signature(h_empty) },
            GMCRYPTO_ERR
        );
        assert_eq!(
            unsafe { gmcrypto_x509_csr_verify_signature_with_id(h_empty, ptr::null(), 0) },
            GMCRYPTO_OK
        );
        assert_eq!(
            unsafe { gmcrypto_x509_csr_verify_signature_with_id(h_empty, dummy.as_ptr(), 0) },
            GMCRYPTO_OK
        );

        // 3. Custom signer-ID CSR.
        let custom_id = b"custom-sm2-signer-id";
        let csr_custom = builder
            .sign_with_id(&sk, custom_id, &mut rng)
            .expect("sign custom id");
        let h_custom = unsafe {
            gmcrypto_x509_csr_from_der(csr_custom.to_der().as_ptr(), csr_custom.to_der().len())
        };
        assert!(!h_custom.is_null());
        assert_eq!(
            unsafe { gmcrypto_x509_csr_verify_signature(h_custom) },
            GMCRYPTO_ERR
        );
        assert_eq!(
            unsafe {
                gmcrypto_x509_csr_verify_signature_with_id(
                    h_custom,
                    custom_id.as_ptr(),
                    custom_id.len(),
                )
            },
            GMCRYPTO_OK
        );
        // NULL with non-zero length and over-length (> 8191 bytes) IDs both fail.
        assert_eq!(
            unsafe { gmcrypto_x509_csr_verify_signature_with_id(h_custom, ptr::null(), 5) },
            GMCRYPTO_ERR
        );
        let too_long = vec![b'a'; 8192];
        assert_eq!(
            unsafe {
                gmcrypto_x509_csr_verify_signature_with_id(
                    h_custom,
                    too_long.as_ptr(),
                    too_long.len(),
                )
            },
            GMCRYPTO_ERR
        );

        unsafe {
            gmcrypto_x509_csr_free(h_def);
            gmcrypto_x509_csr_free(h_empty);
            gmcrypto_x509_csr_free(h_custom);
        }
    }

    #[test]
    fn csr_tamper_and_malformed_rejections() {
        let core_csr =
            CertificationRequest::from_pem(core::str::from_utf8(GMSSL_3_2_0_BARE_CSR_PEM).unwrap())
                .unwrap();

        // Flip last byte of DER (inside signature): parses structurally, fails verify.
        let mut tampered_sig = core_csr.to_der().to_vec();
        *tampered_sig.last_mut().unwrap() ^= 0x01;
        let h_bad_sig =
            unsafe { gmcrypto_x509_csr_from_der(tampered_sig.as_ptr(), tampered_sig.len()) };
        assert!(!h_bad_sig.is_null(), "parse must not verify signature");
        assert_eq!(
            unsafe { gmcrypto_x509_csr_verify_signature(h_bad_sig) },
            GMCRYPTO_ERR
        );
        unsafe { gmcrypto_x509_csr_free(h_bad_sig) };

        // Flip a subject ASCII byte inside CertificationRequestInfo: parses, fails verify.
        let mut tampered_cri = core_csr.to_der().to_vec();
        let pos = tampered_cri
            .windows(b"Acme".len())
            .position(|w| w == b"Acme")
            .expect("locate Acme in CSR DER");
        tampered_cri[pos] = b'B';
        let h_bad_cri =
            unsafe { gmcrypto_x509_csr_from_der(tampered_cri.as_ptr(), tampered_cri.len()) };
        assert!(!h_bad_cri.is_null());
        assert_eq!(
            unsafe { gmcrypto_x509_csr_verify_signature(h_bad_cri) },
            GMCRYPTO_ERR
        );
        unsafe { gmcrypto_x509_csr_free(h_bad_cri) };

        // Trailing byte after valid DER rejected at parse.
        let mut trailing = core_csr.to_der().to_vec();
        trailing.push(0x00);
        assert!(unsafe { gmcrypto_x509_csr_from_der(trailing.as_ptr(), trailing.len()) }.is_null());

        // Empty DER, NULL/nonzero DER, invalid UTF-8 PEM, wrong PEM label.
        assert!(unsafe { gmcrypto_x509_csr_from_der(ptr::null(), 0) }.is_null());
        assert!(unsafe { gmcrypto_x509_csr_from_der(ptr::null(), 10) }.is_null());
        assert!(unsafe { gmcrypto_x509_csr_from_pem(ptr::null(), 0) }.is_null());
        assert!(unsafe { gmcrypto_x509_csr_from_pem(ptr::null(), 10) }.is_null());
        let bad_utf8 = [0xFFu8, 0xFE, 0x00];
        assert!(unsafe { gmcrypto_x509_csr_from_pem(bad_utf8.as_ptr(), bad_utf8.len()) }.is_null());
        let legacy_pem = String::from_utf8(GMSSL_3_2_0_BARE_CSR_PEM.to_vec())
            .unwrap()
            .replace("CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST");
        assert!(
            unsafe { gmcrypto_x509_csr_from_pem(legacy_pem.as_ptr(), legacy_pem.len()) }.is_null()
        );
    }

    #[test]
    fn csr_null_argument_rejections() {
        // NULL handle rejections on every accessor + free(NULL) no-op.
        unsafe { gmcrypto_x509_csr_free(ptr::null_mut()) };
        let mut out = [0u8; 16];
        let mut actual = 0usize;
        let mut present = 0;
        let mut bits = 0u16;
        assert!(unsafe { gmcrypto_x509_csr_subject_public_key(ptr::null()) }.is_null());
        assert_eq!(
            unsafe { gmcrypto_x509_csr_verify_signature(ptr::null()) },
            GMCRYPTO_ERR
        );
        assert_eq!(
            unsafe { gmcrypto_x509_csr_verify_signature_with_id(ptr::null(), ptr::null(), 0) },
            GMCRYPTO_ERR
        );
        assert_eq!(
            unsafe { gmcrypto_x509_csr_key_usage(ptr::null(), &mut present, &mut bits) },
            GMCRYPTO_ERR
        );

        let copy_fns: [unsafe extern "C" fn(
            *const gmcrypto_x509_csr_t,
            *mut u8,
            usize,
            *mut usize,
        ) -> core::ffi::c_int; 7] = [
            gmcrypto_x509_csr_to_der,
            gmcrypto_x509_csr_to_pem,
            gmcrypto_x509_csr_cri_raw,
            gmcrypto_x509_csr_subject_raw,
            gmcrypto_x509_csr_attributes_raw,
            gmcrypto_x509_csr_extension_request_raw,
            gmcrypto_x509_csr_signature_raw,
        ];
        for f in copy_fns {
            assert_eq!(
                unsafe { f(ptr::null(), out.as_mut_ptr(), out.len(), &mut actual) },
                GMCRYPTO_ERR
            );
        }

        // Valid handle with NULL out pointers → ERR.
        let valid = unsafe {
            gmcrypto_x509_csr_from_pem(
                GMSSL_3_2_0_BARE_CSR_PEM.as_ptr(),
                GMSSL_3_2_0_BARE_CSR_PEM.len(),
            )
        };
        assert!(!valid.is_null());
        assert_eq!(
            unsafe { gmcrypto_x509_csr_key_usage(valid, ptr::null_mut(), &mut bits) },
            GMCRYPTO_ERR
        );
        assert_eq!(
            unsafe { gmcrypto_x509_csr_key_usage(valid, &mut present, ptr::null_mut()) },
            GMCRYPTO_ERR
        );
        for f in copy_fns {
            assert_eq!(
                unsafe { f(valid, out.as_mut_ptr(), out.len(), ptr::null_mut()) },
                GMCRYPTO_ERR
            );
        }
        unsafe { gmcrypto_x509_csr_free(valid) };
    }

    struct ScriptedRngCtx {
        fill_byte: u8,
        fail: bool,
    }

    unsafe extern "C" fn scripted_rng_cb(
        ctx: *mut core::ffi::c_void,
        out: *mut u8,
        len: usize,
    ) -> core::ffi::c_int {
        let state = unsafe { &*(ctx as *const ScriptedRngCtx) };
        if state.fail {
            return GMCRYPTO_ERR;
        }
        if len > 0 {
            let dst = unsafe { core::slice::from_raw_parts_mut(out, len) };
            dst.fill(state.fill_byte);
        }
        GMCRYPTO_OK
    }

    struct CoreConstRng(u8);
    impl rand_core::TryRng for CoreConstRng {
        type Error = core::convert::Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok(u32::from_be_bytes([self.0; 4]))
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Ok(u64::from_be_bytes([self.0; 8]))
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
            dest.fill(self.0);
            Ok(())
        }
    }
    impl rand_core::TryCryptoRng for CoreConstRng {}

    unsafe fn populate_full_csr_builder(
        b: *mut gmcrypto_x509_csr_builder_t,
        ku_bits: u16,
        ipv4: &[u8; 4],
        ipv6: &[u8; 16],
    ) {
        let attrs: [(u32, &[u8]); 7] = [
            (GMCRYPTO_X509_SUBJECT_COUNTRY, b"CN"),
            (GMCRYPTO_X509_SUBJECT_STATE, b"Beijing"),
            (GMCRYPTO_X509_SUBJECT_LOCALITY, b"Haidian"),
            (
                GMCRYPTO_X509_SUBJECT_ORGANIZATION,
                "国密示例组织".as_bytes(),
            ),
            (GMCRYPTO_X509_SUBJECT_ORGANIZATIONAL_UNIT, b"PKI"),
            (GMCRYPTO_X509_SUBJECT_COMMON_NAME, b"old.example.com"),
            (GMCRYPTO_X509_SUBJECT_COMMON_NAME, b"tls.example.com"),
        ];
        for (id, val) in attrs {
            assert_eq!(
                unsafe {
                    gmcrypto_x509_csr_builder_set_subject_attr(b, id, val.as_ptr(), val.len())
                },
                GMCRYPTO_OK
            );
        }
        assert_eq!(
            unsafe {
                gmcrypto_x509_csr_builder_set_key_usage(b, GMCRYPTO_X509_KEY_USAGE_CRL_SIGN, 0)
            },
            GMCRYPTO_OK
        );
        assert_eq!(
            unsafe { gmcrypto_x509_csr_builder_set_key_usage(b, ku_bits, 1) },
            GMCRYPTO_OK
        );
        for dns in [
            b"tls.example.com".as_slice(),
            b"*.tls.example.com".as_slice(),
        ] {
            assert_eq!(
                unsafe { gmcrypto_x509_csr_builder_add_san_dns(b, dns.as_ptr(), dns.len()) },
                GMCRYPTO_OK
            );
        }
        for ip in [ipv4.as_slice(), ipv6.as_slice()] {
            assert_eq!(
                unsafe { gmcrypto_x509_csr_builder_add_san_ip(b, ip.as_ptr(), ip.len()) },
                GMCRYPTO_OK
            );
        }
    }

    #[test]
    fn csr_builder_deterministic_parity_with_core_all_fields() {
        let d_be = hex!("3945208F7B2144B13F36E38AC6D39F95889393692860B51A42FB81EF4DF7C5B8");
        let sk_core = Sm2PrivateKey::from_bytes_be(&d_be).unwrap();
        let sk_c = unsafe { gmcrypto_sm2_privkey_new(d_be.as_ptr()) };
        let b = gmcrypto_x509_csr_builder_new();
        assert!(!sk_c.is_null() && !b.is_null());

        let ku_bits =
            GMCRYPTO_X509_KEY_USAGE_DIGITAL_SIGNATURE | GMCRYPTO_X509_KEY_USAGE_KEY_ENCIPHERMENT;
        let ipv4 = [192u8, 0, 2, 10];
        let ipv6 = [0x20u8, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        unsafe { populate_full_csr_builder(b, ku_bits, &ipv4, &ipv6) };

        let mut rng_ctx = ScriptedRngCtx {
            fill_byte: 0x3A,
            fail: false,
        };
        let csr_c = unsafe {
            gmcrypto_x509_csr_builder_sign_with_rng(
                b,
                sk_c,
                Some(scripted_rng_cb),
                (&raw mut rng_ctx).cast(),
            )
        };
        assert!(!csr_c.is_null());
        assert_eq!(
            unsafe { gmcrypto_x509_csr_verify_signature(csr_c) },
            GMCRYPTO_OK
        );

        let core_csr = CsrBuilder::new(
            SubjectName::new()
                .country("CN")
                .state("Beijing")
                .locality("Haidian")
                .organization("国密示例组织")
                .organizational_unit("PKI")
                .common_name("tls.example.com"),
        )
        .key_usage(
            gmcrypto_core::x509::KeyUsage::DIGITAL_SIGNATURE
                .union(gmcrypto_core::x509::KeyUsage::KEY_ENCIPHERMENT),
            true,
        )
        .san_dns("tls.example.com")
        .san_dns("*.tls.example.com")
        .san_ip(core::net::IpAddr::V4(core::net::Ipv4Addr::from(ipv4)))
        .san_ip(core::net::IpAddr::V6(core::net::Ipv6Addr::from(ipv6)))
        .sign(&sk_core, &mut CoreConstRng(0x3A))
        .expect("core sign");

        assert_eq!(
            unsafe { copy_out(gmcrypto_x509_csr_to_der, csr_c) }.as_slice(),
            core_csr.to_der()
        );
        let (mut present, mut bits) = (0, 0u16);
        assert_eq!(
            unsafe { gmcrypto_x509_csr_key_usage(csr_c, &mut present, &mut bits) },
            GMCRYPTO_OK
        );
        assert_eq!((present, bits), (1, ku_bits));

        unsafe {
            gmcrypto_x509_csr_free(csr_c);
            gmcrypto_x509_csr_builder_free(b);
            gmcrypto_sm2_privkey_free(sk_c);
        }
    }

    #[test]
    fn csr_builder_bare_raw_subject_and_non_consuming_reuse() {
        let sk1 = gmcrypto_sm2_privkey_generate();
        let sk2 = gmcrypto_sm2_privkey_generate();
        assert!(!sk1.is_null() && !sk2.is_null());

        // 1. Bare builder (empty Name `30 00`) with SAN DNS, signed twice cleanly.
        let bare = gmcrypto_x509_csr_builder_new();
        assert!(!bare.is_null());
        let san = b"bare.example.com";
        assert_eq!(
            unsafe { gmcrypto_x509_csr_builder_add_san_dns(bare, san.as_ptr(), san.len()) },
            GMCRYPTO_OK
        );
        let c1 = unsafe { gmcrypto_x509_csr_builder_sign(bare, sk1) };
        let c2 = unsafe { gmcrypto_x509_csr_builder_sign(bare, sk2) };
        assert!(!c1.is_null() && !c2.is_null());
        assert_eq!(
            unsafe { gmcrypto_x509_csr_verify_signature(c1) },
            GMCRYPTO_OK
        );
        assert_eq!(
            unsafe { gmcrypto_x509_csr_verify_signature(c2) },
            GMCRYPTO_OK
        );
        assert_eq!(
            unsafe { copy_out(gmcrypto_x509_csr_subject_raw, c1) },
            vec![0x30u8, 0x00]
        );

        // 2. Raw DER subject builder: rejects set_subject_attr, signs cleanly.
        let raw_subj = SubjectName::new()
            .organization("RawOrg")
            .common_name("raw.example.com")
            .to_der()
            .unwrap();
        let raw_b = unsafe {
            gmcrypto_x509_csr_builder_new_from_subject_raw(raw_subj.as_ptr(), raw_subj.len())
        };
        assert!(!raw_b.is_null());
        let cn = b"blocked.example.com";
        assert_eq!(
            unsafe {
                gmcrypto_x509_csr_builder_set_subject_attr(
                    raw_b,
                    GMCRYPTO_X509_SUBJECT_COMMON_NAME,
                    cn.as_ptr(),
                    cn.len(),
                )
            },
            GMCRYPTO_ERR
        );
        let c_raw = unsafe { gmcrypto_x509_csr_builder_sign(raw_b, sk1) };
        assert!(!c_raw.is_null());
        assert_eq!(
            unsafe { gmcrypto_x509_csr_verify_signature(c_raw) },
            GMCRYPTO_OK
        );
        assert_eq!(
            unsafe { copy_out(gmcrypto_x509_csr_subject_raw, c_raw) },
            raw_subj
        );

        // 3. Malformed raw subject DER (non-SEQUENCE or trailing byte) fails at sign time.
        let bad_der = [0x04u8, 0x02, 0x01, 0x02];
        let bad_b = unsafe {
            gmcrypto_x509_csr_builder_new_from_subject_raw(bad_der.as_ptr(), bad_der.len())
        };
        assert!(!bad_b.is_null());
        assert!(unsafe { gmcrypto_x509_csr_builder_sign(bad_b, sk1) }.is_null());

        unsafe {
            gmcrypto_x509_csr_free(c1);
            gmcrypto_x509_csr_free(c2);
            gmcrypto_x509_csr_free(c_raw);
            gmcrypto_x509_csr_builder_free(bare);
            gmcrypto_x509_csr_builder_free(raw_b);
            gmcrypto_x509_csr_builder_free(bad_b);
            gmcrypto_sm2_privkey_free(sk1);
            gmcrypto_sm2_privkey_free(sk2);
        }
    }

    #[test]
    fn csr_builder_sign_exact_empty_and_custom_id() {
        let d_be = hex!("3945208F7B2144B13F36E38AC6D39F95889393692860B51A42FB81EF4DF7C5B8");
        let sk_core = Sm2PrivateKey::from_bytes_be(&d_be).unwrap();
        let sk_c = unsafe { gmcrypto_sm2_privkey_new(d_be.as_ptr()) };
        let b = gmcrypto_x509_csr_builder_new();
        let cn = b"sign-id.example.com";
        assert_eq!(
            unsafe {
                gmcrypto_x509_csr_builder_set_subject_attr(
                    b,
                    GMCRYPTO_X509_SUBJECT_COMMON_NAME,
                    cn.as_ptr(),
                    cn.len(),
                )
            },
            GMCRYPTO_OK
        );

        // sign_with_id with (NULL, 0) signs literal empty ID "", NOT default ID.
        let csr_empty = unsafe { gmcrypto_x509_csr_builder_sign_with_id(b, sk_c, ptr::null(), 0) };
        assert!(!csr_empty.is_null());
        assert_eq!(
            unsafe { gmcrypto_x509_csr_verify_signature(csr_empty) },
            GMCRYPTO_ERR
        );
        let dummy = [0u8; 1];
        assert_eq!(
            unsafe { gmcrypto_x509_csr_verify_signature_with_id(csr_empty, ptr::null(), 0) },
            GMCRYPTO_OK
        );
        assert_eq!(
            unsafe { gmcrypto_x509_csr_verify_signature_with_id(csr_empty, dummy.as_ptr(), 0) },
            GMCRYPTO_OK
        );

        // sign_with_id_and_rng matches Rust core byte-for-byte on custom ID.
        let custom_id = b"custom-sm2-signer-id";
        let mut ok_ctx = ScriptedRngCtx {
            fill_byte: 0x5C,
            fail: false,
        };
        let csr_custom = unsafe {
            gmcrypto_x509_csr_builder_sign_with_id_and_rng(
                b,
                sk_c,
                custom_id.as_ptr(),
                custom_id.len(),
                Some(scripted_rng_cb),
                (&raw mut ok_ctx).cast(),
            )
        };
        assert!(!csr_custom.is_null());
        assert_eq!(
            unsafe {
                gmcrypto_x509_csr_verify_signature_with_id(
                    csr_custom,
                    custom_id.as_ptr(),
                    custom_id.len(),
                )
            },
            GMCRYPTO_OK
        );
        let core_custom = CsrBuilder::new(SubjectName::new().common_name("sign-id.example.com"))
            .sign_with_id(&sk_core, custom_id, &mut CoreConstRng(0x5C))
            .unwrap();
        assert_eq!(
            unsafe { copy_out(gmcrypto_x509_csr_to_der, csr_custom) }.as_slice(),
            core_custom.to_der()
        );

        unsafe {
            gmcrypto_x509_csr_free(csr_empty);
            gmcrypto_x509_csr_free(csr_custom);
            gmcrypto_x509_csr_builder_free(b);
            gmcrypto_sm2_privkey_free(sk_c);
        }
    }

    #[test]
    fn csr_builder_sign_rng_and_id_failures() {
        let sk_c = gmcrypto_sm2_privkey_generate();
        let b = gmcrypto_x509_csr_builder_new();
        let custom_id = b"custom-sm2-signer-id";
        let mut fail_ctx = ScriptedRngCtx {
            fill_byte: 0x5C,
            fail: true,
        };
        assert!(
            unsafe {
                gmcrypto_x509_csr_builder_sign_with_rng(
                    b,
                    sk_c,
                    Some(scripted_rng_cb),
                    (&raw mut fail_ctx).cast(),
                )
            }
            .is_null()
        );
        assert!(
            unsafe { gmcrypto_x509_csr_builder_sign_with_rng(b, sk_c, None, ptr::null_mut()) }
                .is_null()
        );
        assert!(
            unsafe {
                gmcrypto_x509_csr_builder_sign_with_id_and_rng(
                    b,
                    sk_c,
                    custom_id.as_ptr(),
                    custom_id.len(),
                    None,
                    ptr::null_mut(),
                )
            }
            .is_null()
        );
        assert!(
            unsafe { gmcrypto_x509_csr_builder_sign_with_id(b, sk_c, ptr::null(), 4) }.is_null()
        );
        let too_long = vec![b'x'; 8192];
        assert!(
            unsafe {
                gmcrypto_x509_csr_builder_sign_with_id(b, sk_c, too_long.as_ptr(), too_long.len())
            }
            .is_null()
        );
        unsafe {
            gmcrypto_x509_csr_builder_free(b);
            gmcrypto_sm2_privkey_free(sk_c);
        }
    }

    #[test]
    fn csr_builder_subject_attr_validation() {
        unsafe { gmcrypto_x509_csr_builder_free(ptr::null_mut()) };
        assert!(
            unsafe { gmcrypto_x509_csr_builder_new_from_subject_raw(ptr::null(), 0) }.is_null()
        );
        assert!(
            unsafe { gmcrypto_x509_csr_builder_new_from_subject_raw(ptr::null(), 4) }.is_null()
        );
        let valid_seq = [0x30u8, 0x00];
        assert!(
            unsafe { gmcrypto_x509_csr_builder_new_from_subject_raw(valid_seq.as_ptr(), 0) }
                .is_null()
        );

        let b = gmcrypto_x509_csr_builder_new();
        let ok_val = b"CN";
        assert_eq!(
            unsafe {
                gmcrypto_x509_csr_builder_set_subject_attr(
                    ptr::null_mut(),
                    GMCRYPTO_X509_SUBJECT_COUNTRY,
                    ok_val.as_ptr(),
                    ok_val.len(),
                )
            },
            GMCRYPTO_ERR
        );
        for bad_id in [0u32, 7, 999] {
            assert_eq!(
                unsafe {
                    gmcrypto_x509_csr_builder_set_subject_attr(
                        b,
                        bad_id,
                        ok_val.as_ptr(),
                        ok_val.len(),
                    )
                },
                GMCRYPTO_ERR
            );
        }
        assert_eq!(
            unsafe {
                gmcrypto_x509_csr_builder_set_subject_attr(
                    b,
                    GMCRYPTO_X509_SUBJECT_COMMON_NAME,
                    ptr::null(),
                    0,
                )
            },
            GMCRYPTO_ERR
        );
        assert_eq!(
            unsafe {
                gmcrypto_x509_csr_builder_set_subject_attr(
                    b,
                    GMCRYPTO_X509_SUBJECT_COMMON_NAME,
                    ptr::null(),
                    3,
                )
            },
            GMCRYPTO_ERR
        );
        let bad_utf8 = [0xFFu8, 0xFE];
        assert_eq!(
            unsafe {
                gmcrypto_x509_csr_builder_set_subject_attr(
                    b,
                    GMCRYPTO_X509_SUBJECT_COMMON_NAME,
                    bad_utf8.as_ptr(),
                    bad_utf8.len(),
                )
            },
            GMCRYPTO_ERR
        );
        for bad_c in [b"C".as_slice(), b"USA".as_slice(), b"12".as_slice()] {
            assert_eq!(
                unsafe {
                    gmcrypto_x509_csr_builder_set_subject_attr(
                        b,
                        GMCRYPTO_X509_SUBJECT_COUNTRY,
                        bad_c.as_ptr(),
                        bad_c.len(),
                    )
                },
                GMCRYPTO_ERR
            );
        }
        unsafe { gmcrypto_x509_csr_builder_free(b) };
    }

    #[test]
    fn csr_builder_extension_validation_and_null_sign() {
        let b = gmcrypto_x509_csr_builder_new();
        assert_eq!(
            unsafe {
                gmcrypto_x509_csr_builder_set_key_usage(
                    ptr::null_mut(),
                    GMCRYPTO_X509_KEY_USAGE_DIGITAL_SIGNATURE,
                    0,
                )
            },
            GMCRYPTO_ERR
        );
        for bad_bits in [0u16, 1 << 9, 0x8000, 0xFFFF] {
            assert_eq!(
                unsafe { gmcrypto_x509_csr_builder_set_key_usage(b, bad_bits, 0) },
                GMCRYPTO_ERR
            );
        }

        let good_dns = b"ok.example.com";
        assert_eq!(
            unsafe {
                gmcrypto_x509_csr_builder_add_san_dns(
                    ptr::null_mut(),
                    good_dns.as_ptr(),
                    good_dns.len(),
                )
            },
            GMCRYPTO_ERR
        );
        assert_eq!(
            unsafe { gmcrypto_x509_csr_builder_add_san_dns(b, ptr::null(), 0) },
            GMCRYPTO_ERR
        );
        assert_eq!(
            unsafe { gmcrypto_x509_csr_builder_add_san_dns(b, ptr::null(), 4) },
            GMCRYPTO_ERR
        );
        let bad_dns = b"bad\x1f.example.com";
        assert_eq!(
            unsafe { gmcrypto_x509_csr_builder_add_san_dns(b, bad_dns.as_ptr(), bad_dns.len()) },
            GMCRYPTO_ERR
        );
        let huge_dns = vec![b'a'; 65_536];
        assert_eq!(
            unsafe { gmcrypto_x509_csr_builder_add_san_dns(b, huge_dns.as_ptr(), huge_dns.len()) },
            GMCRYPTO_ERR
        );

        let ip17 = [0u8; 17];
        assert_eq!(
            unsafe { gmcrypto_x509_csr_builder_add_san_ip(ptr::null_mut(), ip17.as_ptr(), 4) },
            GMCRYPTO_ERR
        );
        assert_eq!(
            unsafe { gmcrypto_x509_csr_builder_add_san_ip(b, ptr::null(), 4) },
            GMCRYPTO_ERR
        );
        for bad_len in [0usize, 3, 5, 15, 17] {
            assert_eq!(
                unsafe { gmcrypto_x509_csr_builder_add_san_ip(b, ip17.as_ptr(), bad_len) },
                GMCRYPTO_ERR
            );
        }

        // NULL sign arguments + verify builder stays intact and signable after errors.
        let sk = gmcrypto_sm2_privkey_generate();
        assert!(unsafe { gmcrypto_x509_csr_builder_sign(ptr::null(), sk) }.is_null());
        assert!(unsafe { gmcrypto_x509_csr_builder_sign(b, ptr::null()) }.is_null());
        assert!(
            unsafe { gmcrypto_x509_csr_builder_sign_with_id(ptr::null(), sk, ptr::null(), 0) }
                .is_null()
        );
        assert!(
            unsafe { gmcrypto_x509_csr_builder_sign_with_id(b, ptr::null(), ptr::null(), 0) }
                .is_null()
        );
        let csr_after_errors = unsafe { gmcrypto_x509_csr_builder_sign(b, sk) };
        assert!(!csr_after_errors.is_null());
        assert_eq!(
            unsafe { gmcrypto_x509_csr_verify_signature(csr_after_errors) },
            GMCRYPTO_OK
        );

        unsafe {
            gmcrypto_x509_csr_free(csr_after_errors);
            gmcrypto_x509_csr_builder_free(b);
            gmcrypto_sm2_privkey_free(sk);
        }
    }
}

// =========================================================================
// v1.21 pre-release hardening — uninitialized C output buffers & KeyUsage DER
// =========================================================================

mod v1_21_hardening_c_abi {
    use core::alloc::Layout;
    use core::ptr;
    use core::slice;

    use gmcrypto_c::*;
    use gmcrypto_core::asn1::{oid, writer};
    use gmcrypto_core::sm2::{DEFAULT_SIGNER_ID, Sm2PrivateKey, sign_with_id};
    use gmcrypto_core::spki;

    /// Raw heap allocation obtained via `std::alloc::alloc` — genuinely
    /// uninitialized (like C `malloc`) and never wrapped in `&mut [u8]`.
    struct UninitAlloc {
        ptr: *mut u8,
        layout: Layout,
    }

    impl UninitAlloc {
        fn new(len: usize) -> Self {
            assert!(len > 0);
            let layout = Layout::from_size_align(len, 1).expect("valid layout");
            // SAFETY: `layout.size() > 0`.
            let ptr = unsafe { std::alloc::alloc(layout) };
            assert!(!ptr.is_null(), "allocation failed");
            Self { ptr, layout }
        }

        /// Read `n` bytes ONLY after an FFI call has initialized them.
        unsafe fn as_init_slice(&self, n: usize) -> &[u8] {
            assert!(n <= self.layout.size());
            // SAFETY: caller guarantees the first `n` bytes were written.
            unsafe { slice::from_raw_parts(self.ptr, n) }
        }
    }

    impl Drop for UninitAlloc {
        fn drop(&mut self) {
            // SAFETY: `self.ptr` came from `std::alloc::alloc(self.layout)`.
            unsafe { std::alloc::dealloc(self.ptr, self.layout) };
        }
    }

    fn probe_and_copy_uninit(
        f: unsafe extern "C" fn(*const gmcrypto_x509_csr_t, *mut u8, usize, *mut usize) -> i32,
        csr: *const gmcrypto_x509_csr_t,
    ) -> Vec<u8> {
        let mut req_len = 0usize;
        let rc = unsafe { f(csr, ptr::null_mut(), 0, &mut req_len) };
        if req_len == 0 {
            assert_eq!(rc, GMCRYPTO_OK);
            return Vec::new();
        }
        assert_eq!(rc, GMCRYPTO_ERR);
        // Short buffer must report required length without touching sentinel bytes.
        let mut sentinel = vec![0xA5u8; req_len - 1];
        let mut short_len = 0usize;
        assert_eq!(
            unsafe { f(csr, sentinel.as_mut_ptr(), sentinel.len(), &mut short_len) },
            GMCRYPTO_ERR
        );
        assert_eq!(short_len, req_len);
        assert!(sentinel.iter().all(|&b| b == 0xA5));

        let buf = UninitAlloc::new(req_len);
        let mut actual = 0usize;
        assert_eq!(
            unsafe { f(csr, buf.ptr, req_len, &mut actual) },
            GMCRYPTO_OK
        );
        assert_eq!(actual, req_len);
        unsafe { buf.as_init_slice(actual) }.to_vec()
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn uninitialized_heap_outputs_and_inplace_preservation() {
        // 1. All 8 new v1.21 byte-output functions into uninitialized heap buffers.
        let sk = gmcrypto_sm2_privkey_generate();
        assert!(!sk.is_null());
        let pk = unsafe { gmcrypto_sm2_privkey_public_key(sk) };
        assert!(!pk.is_null());

        let uninit_comp = UninitAlloc::new(GMCRYPTO_SM2_SEC1_COMPRESSED_SIZE);
        assert_eq!(
            unsafe { gmcrypto_sm2_pubkey_to_sec1_compressed(pk, uninit_comp.ptr) },
            GMCRYPTO_OK
        );
        let comp_bytes = unsafe { uninit_comp.as_init_slice(GMCRYPTO_SM2_SEC1_COMPRESSED_SIZE) };
        assert!(matches!(comp_bytes[0], 0x02 | 0x03));

        let uninit_uncomp = UninitAlloc::new(GMCRYPTO_SM2_SEC1_UNCOMPRESSED_SIZE);
        assert_eq!(
            unsafe { gmcrypto_sm2_pubkey_to_sec1_uncompressed(pk, uninit_uncomp.ptr) },
            GMCRYPTO_OK
        );
        assert_eq!(unsafe { uninit_uncomp.as_init_slice(1) }[0], 0x04);

        let uninit_scalar = UninitAlloc::new(GMCRYPTO_SM2_SCALAR_SIZE);
        assert_eq!(
            unsafe { gmcrypto_sm2_privkey_to_sec1_be(sk, uninit_scalar.ptr) },
            GMCRYPTO_OK
        );
        assert!(
            unsafe { uninit_scalar.as_init_slice(GMCRYPTO_SM2_SCALAR_SIZE) }
                .iter()
                .any(|&b| b != 0)
        );

        let builder = gmcrypto_x509_csr_builder_new();
        assert!(!builder.is_null());
        let bare_csr = unsafe { gmcrypto_x509_csr_builder_sign(builder, sk) };
        assert!(!bare_csr.is_null());
        // Empty attributes and absent extensionRequest succeed with (NULL, 0).
        assert_eq!(
            probe_and_copy_uninit(gmcrypto_x509_csr_attributes_raw, bare_csr),
            [] as [u8; 0]
        );
        assert_eq!(
            probe_and_copy_uninit(gmcrypto_x509_csr_extension_request_raw, bare_csr),
            [] as [u8; 0]
        );

        let cn = b"uninit.example.com";
        assert_eq!(
            unsafe {
                gmcrypto_x509_csr_builder_set_subject_attr(
                    builder,
                    GMCRYPTO_X509_SUBJECT_COMMON_NAME,
                    cn.as_ptr(),
                    cn.len(),
                )
            },
            GMCRYPTO_OK
        );
        assert_eq!(
            unsafe {
                gmcrypto_x509_csr_builder_set_key_usage(
                    builder,
                    GMCRYPTO_X509_KEY_USAGE_DIGITAL_SIGNATURE,
                    1,
                )
            },
            GMCRYPTO_OK
        );
        let csr = unsafe { gmcrypto_x509_csr_builder_sign(builder, sk) };
        assert!(!csr.is_null());

        let der = probe_and_copy_uninit(gmcrypto_x509_csr_to_der, csr);
        let pem = probe_and_copy_uninit(gmcrypto_x509_csr_to_pem, csr);
        let cri = probe_and_copy_uninit(gmcrypto_x509_csr_cri_raw, csr);
        let subj = probe_and_copy_uninit(gmcrypto_x509_csr_subject_raw, csr);
        let attrs = probe_and_copy_uninit(gmcrypto_x509_csr_attributes_raw, csr);
        let ext_req = probe_and_copy_uninit(gmcrypto_x509_csr_extension_request_raw, csr);
        let sig = probe_and_copy_uninit(gmcrypto_x509_csr_signature_raw, csr);
        assert!(pem.starts_with(b"-----BEGIN CERTIFICATE REQUEST-----"));
        assert!(!der.is_empty() && !cri.is_empty() && !subj.is_empty());
        assert!(!attrs.is_empty() && !ext_req.is_empty() && !sig.is_empty());

        // 2. Pre-existing direct & staged write-only outputs into uninitialized buffers.
        let msg = b"uninit output test message";
        let key16 = [0x11u8; 16];
        let iv16 = [0x22u8; 16];
        let nonce12 = [0x33u8; 12];

        let uninit_sm3 = UninitAlloc::new(GMCRYPTO_SM3_DIGEST_SIZE);
        assert_eq!(
            unsafe { gmcrypto_sm3_hash(msg.as_ptr(), msg.len(), uninit_sm3.ptr) },
            GMCRYPTO_OK
        );
        let uninit_hmac = UninitAlloc::new(GMCRYPTO_SM3_DIGEST_SIZE);
        assert_eq!(
            unsafe {
                gmcrypto_hmac_sm3(
                    key16.as_ptr(),
                    key16.len(),
                    msg.as_ptr(),
                    msg.len(),
                    uninit_hmac.ptr,
                )
            },
            GMCRYPTO_OK
        );
        let uninit_pbkdf2 = UninitAlloc::new(32);
        assert_eq!(
            unsafe {
                gmcrypto_pbkdf2_hmac_sm3(
                    b"pw".as_ptr(),
                    2,
                    b"salt".as_ptr(),
                    4,
                    2,
                    uninit_pbkdf2.ptr,
                    32,
                )
            },
            GMCRYPTO_OK
        );
        let uninit_prk = UninitAlloc::new(GMCRYPTO_SM3_DIGEST_SIZE);
        assert_eq!(
            unsafe {
                gmcrypto_hkdf_sm3_extract(b"salt".as_ptr(), 4, b"ikm".as_ptr(), 3, uninit_prk.ptr)
            },
            GMCRYPTO_OK
        );
        let uninit_okm = UninitAlloc::new(42);
        assert_eq!(
            unsafe {
                gmcrypto_hkdf_sm3_expand(uninit_prk.ptr, b"info".as_ptr(), 4, uninit_okm.ptr, 42)
            },
            GMCRYPTO_OK
        );
        let uninit_hkdf = UninitAlloc::new(42);
        assert_eq!(
            unsafe {
                gmcrypto_hkdf_sm3(
                    b"salt".as_ptr(),
                    4,
                    b"ikm".as_ptr(),
                    3,
                    b"info".as_ptr(),
                    4,
                    uninit_hkdf.ptr,
                    42,
                )
            },
            GMCRYPTO_OK
        );
        assert_eq!(unsafe { uninit_okm.as_init_slice(42) }, unsafe {
            uninit_hkdf.as_init_slice(42)
        });

        let uninit_ctr = UninitAlloc::new(msg.len());
        let mut ctr_len = 0usize;
        assert_eq!(
            unsafe {
                gmcrypto_sm4_ctr_encrypt(
                    key16.as_ptr(),
                    iv16.as_ptr(),
                    msg.as_ptr(),
                    msg.len(),
                    uninit_ctr.ptr,
                    msg.len(),
                    &mut ctr_len,
                )
            },
            GMCRYPTO_OK
        );
        assert_eq!(ctr_len, msg.len());

        let ctr_stream = unsafe { gmcrypto_sm4_ctr_cipher_new(key16.as_ptr(), iv16.as_ptr()) };
        assert!(!ctr_stream.is_null());
        let uninit_stream = UninitAlloc::new(msg.len());
        let mut stream_len = 0usize;
        assert_eq!(
            unsafe {
                gmcrypto_sm4_ctr_cipher_update(
                    ctr_stream,
                    msg.as_ptr(),
                    msg.len(),
                    uninit_stream.ptr,
                    msg.len(),
                    &mut stream_len,
                )
            },
            GMCRYPTO_OK
        );
        assert_eq!(unsafe { uninit_stream.as_init_slice(stream_len) }, unsafe {
            uninit_ctr.as_init_slice(ctr_len)
        });
        unsafe { gmcrypto_sm4_ctr_cipher_free(ctr_stream) };

        let uninit_gcm_ct = UninitAlloc::new(msg.len());
        let uninit_gcm_tag = UninitAlloc::new(GMCRYPTO_SM4_BLOCK_SIZE);
        let mut gcm_len = 0usize;
        assert_eq!(
            unsafe {
                gmcrypto_sm4_gcm_encrypt(
                    key16.as_ptr(),
                    nonce12.as_ptr(),
                    nonce12.len(),
                    ptr::null(),
                    0,
                    msg.as_ptr(),
                    msg.len(),
                    uninit_gcm_ct.ptr,
                    msg.len(),
                    &mut gcm_len,
                    uninit_gcm_tag.ptr,
                )
            },
            GMCRYPTO_OK
        );
        assert_eq!(gcm_len, msg.len());

        let sm2_hasher = unsafe { gmcrypto_sm2_hasher_new(pk) };
        assert!(!sm2_hasher.is_null());
        assert_eq!(
            unsafe { gmcrypto_sm2_hasher_update(sm2_hasher, msg.as_ptr(), msg.len()) },
            GMCRYPTO_OK
        );
        let uninit_e = UninitAlloc::new(GMCRYPTO_SM3_DIGEST_SIZE);
        assert_eq!(
            unsafe { gmcrypto_sm2_hasher_finalize(sm2_hasher, uninit_e.ptr) },
            GMCRYPTO_OK
        );

        // SM2-KX + TLCP key schedule into uninitialized heap buffers.
        let sk_b = gmcrypto_sm2_privkey_generate();
        let pk_b = unsafe { gmcrypto_sm2_privkey_public_key(sk_b) };
        let uninit_ra = UninitAlloc::new(GMCRYPTO_SM2_SEC1_UNCOMPRESSED_SIZE);
        let uninit_rb = UninitAlloc::new(GMCRYPTO_SM2_SEC1_UNCOMPRESSED_SIZE);
        let uninit_sa = UninitAlloc::new(GMCRYPTO_SM2_KX_CONFIRM_SIZE);
        let uninit_sb = UninitAlloc::new(GMCRYPTO_SM2_KX_CONFIRM_SIZE);
        let uninit_ka = UninitAlloc::new(48);
        let uninit_kb = UninitAlloc::new(48);
        let init = unsafe {
            gmcrypto_sm2_kx_initiator_new(
                sk,
                pk_b,
                ptr::null(),
                0,
                ptr::null(),
                0,
                48,
                uninit_ra.ptr,
            )
        };
        let resp =
            unsafe { gmcrypto_sm2_kx_responder_new(sk_b, pk, ptr::null(), 0, ptr::null(), 0, 48) };
        assert!(!init.is_null() && !resp.is_null());
        assert_eq!(
            unsafe {
                gmcrypto_sm2_kx_responder_respond(resp, uninit_ra.ptr, uninit_rb.ptr, uninit_sb.ptr)
            },
            GMCRYPTO_OK
        );
        assert_eq!(
            unsafe {
                gmcrypto_sm2_kx_initiator_confirm(
                    init,
                    uninit_rb.ptr,
                    uninit_sb.ptr,
                    uninit_ka.ptr,
                    uninit_sa.ptr,
                )
            },
            GMCRYPTO_OK
        );
        assert_eq!(
            unsafe { gmcrypto_sm2_kx_responder_finish(resp, uninit_sa.ptr, uninit_kb.ptr) },
            GMCRYPTO_OK
        );
        assert_eq!(unsafe { uninit_ka.as_init_slice(48) }, unsafe {
            uninit_kb.as_init_slice(48)
        });

        let cr = [0x44u8; 32];
        let sr = [0x55u8; 32];
        let th = [0x66u8; 32];
        let uninit_ms = UninitAlloc::new(48);
        assert_eq!(
            unsafe {
                gmcrypto_tlcp_derive_master_secret(
                    uninit_ka.ptr,
                    cr.as_ptr(),
                    sr.as_ptr(),
                    uninit_ms.ptr,
                )
            },
            GMCRYPTO_OK
        );
        // Zero-length key block stays vacuously OK even with NULL out.
        assert_eq!(
            unsafe {
                gmcrypto_tlcp_derive_key_block(
                    uninit_ms.ptr,
                    cr.as_ptr(),
                    sr.as_ptr(),
                    ptr::null_mut(),
                    0,
                )
            },
            GMCRYPTO_OK
        );
        let uninit_keyblock = UninitAlloc::new(128);
        assert_eq!(
            unsafe {
                gmcrypto_tlcp_derive_key_block(
                    uninit_ms.ptr,
                    cr.as_ptr(),
                    sr.as_ptr(),
                    uninit_keyblock.ptr,
                    128,
                )
            },
            GMCRYPTO_OK
        );
        let uninit_vd = UninitAlloc::new(12);
        assert_eq!(
            unsafe {
                gmcrypto_tlcp_finished_verify_data(uninit_ms.ptr, 0, th.as_ptr(), uninit_vd.ptr)
            },
            GMCRYPTO_OK
        );

        // 3. In-place SM4 block & XTS multi-sector still read and transform caller data.
        let cipher = unsafe { gmcrypto_sm4_new(key16.as_ptr()) };
        assert!(!cipher.is_null());
        let orig_block = [
            0x01u8, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ];
        let mut block = orig_block;
        assert_eq!(
            unsafe { gmcrypto_sm4_encrypt_block(cipher, block.as_mut_ptr()) },
            GMCRYPTO_OK
        );
        assert_ne!(block, orig_block);
        assert_eq!(
            unsafe { gmcrypto_sm4_decrypt_block(cipher, block.as_mut_ptr()) },
            GMCRYPTO_OK
        );
        assert_eq!(block, orig_block);
        unsafe { gmcrypto_sm4_free(cipher) };

        let xts_key = [
            0x01u8, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
            0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C,
            0x1D, 0x1E, 0x1F, 0x20,
        ];
        let orig_sector = [0x5Au8; 32];
        let mut sector = orig_sector;
        assert_eq!(
            unsafe {
                gmcrypto_sm4_xts_encrypt_sectors(
                    xts_key.as_ptr(),
                    32,
                    0,
                    sector.as_mut_ptr(),
                    sector.len(),
                )
            },
            GMCRYPTO_OK
        );
        assert_ne!(sector, orig_sector);
        assert_eq!(
            unsafe {
                gmcrypto_sm4_xts_decrypt_sectors(
                    xts_key.as_ptr(),
                    32,
                    0,
                    sector.as_mut_ptr(),
                    sector.len(),
                )
            },
            GMCRYPTO_OK
        );
        assert_eq!(sector, orig_sector);

        unsafe {
            gmcrypto_sm2_pubkey_free(pk_b);
            gmcrypto_sm2_privkey_free(sk_b);
            gmcrypto_x509_csr_free(csr);
            gmcrypto_x509_csr_free(bare_csr);
            gmcrypto_x509_csr_builder_free(builder);
            gmcrypto_sm2_pubkey_free(pk);
            gmcrypto_sm2_privkey_free(sk);
        }
    }

    #[test]
    fn key_usage_malformed_bit_string_padding_reports_absent_in_c() {
        let mut rng = getrandom::SysRng;
        let key = Sm2PrivateKey::generate(&mut rng).expect("gen key");
        let spki_der = spki::encode(&key.public_key());

        // Malformed keyUsage extension: 03 02 07 FF (unused=7, illegal non-zero padding bits).
        let mut ext_inner = Vec::new();
        writer::write_oid(&mut ext_inner, oid::KEY_USAGE);
        writer::write_boolean(&mut ext_inner, true);
        writer::write_octet_string(&mut ext_inner, &[0x03, 0x02, 0x07, 0xFF]);
        let mut ext_tlv = Vec::new();
        writer::write_sequence(&mut ext_tlv, &ext_inner);
        let mut exts_seq = Vec::new();
        writer::write_sequence(&mut exts_seq, &ext_tlv);

        let mut alg_body = Vec::new();
        writer::write_oid(&mut alg_body, oid::SM2_SIGN_WITH_SM3);
        let mut alg_tlv = Vec::new();
        writer::write_sequence(&mut alg_tlv, &alg_body);

        // 1. Certificate carrying malformed keyUsage padding.
        let mut tbs_body = Vec::new();
        let mut v3 = Vec::new();
        writer::write_integer(&mut v3, &[2]);
        writer::write_context_tagged_explicit(&mut tbs_body, 0, &v3);
        writer::write_integer(&mut tbs_body, &[1]);
        tbs_body.extend_from_slice(&alg_tlv);
        writer::write_sequence(&mut tbs_body, &[]); // issuer
        let mut validity = Vec::new();
        validity.push(0x17);
        validity.push(13);
        validity.extend_from_slice(b"260101000000Z");
        validity.push(0x17);
        validity.push(13);
        validity.extend_from_slice(b"270101000000Z");
        writer::write_sequence(&mut tbs_body, &validity);
        writer::write_sequence(&mut tbs_body, &[]); // subject
        tbs_body.extend_from_slice(&spki_der);
        writer::write_context_tagged_explicit(&mut tbs_body, 3, &exts_seq);
        let mut tbs_tlv = Vec::new();
        writer::write_sequence(&mut tbs_tlv, &tbs_body);
        let cert_sig = sign_with_id(&key, DEFAULT_SIGNER_ID, &tbs_tlv, &mut rng).expect("sign");
        let mut cert_body = Vec::new();
        cert_body.extend_from_slice(&tbs_tlv);
        cert_body.extend_from_slice(&alg_tlv);
        writer::write_bit_string(&mut cert_body, 0, &cert_sig);
        let mut cert_der = Vec::new();
        writer::write_sequence(&mut cert_der, &cert_body);

        let cert = unsafe { gmcrypto_x509_certificate_from_der(cert_der.as_ptr(), cert_der.len()) };
        assert!(!cert.is_null());
        let mut present = 1;
        let mut bits = 0xFFFFu16;
        assert_eq!(
            unsafe { gmcrypto_x509_certificate_key_usage(cert, &mut present, &mut bits) },
            GMCRYPTO_OK
        );
        assert_eq!((present, bits), (0, 0));
        unsafe { gmcrypto_x509_certificate_free(cert) };

        // 2. CSR carrying the same malformed keyUsage padding inside extensionRequest.
        let mut attr_body = Vec::new();
        writer::write_oid(&mut attr_body, oid::EXTENSION_REQUEST);
        writer::write_set(&mut attr_body, &exts_seq);
        let mut attrs_content = Vec::new();
        writer::write_sequence(&mut attrs_content, &attr_body);
        let mut cri_body = Vec::new();
        writer::write_integer(&mut cri_body, &[0]);
        writer::write_sequence(&mut cri_body, &[]);
        cri_body.extend_from_slice(&spki_der);
        writer::write_context_tagged_explicit(&mut cri_body, 0, &attrs_content);
        let mut cri_tlv = Vec::new();
        writer::write_sequence(&mut cri_tlv, &cri_body);
        let csr_sig = sign_with_id(&key, DEFAULT_SIGNER_ID, &cri_tlv, &mut rng).expect("sign");
        let mut csr_body = Vec::new();
        csr_body.extend_from_slice(&cri_tlv);
        csr_body.extend_from_slice(&alg_tlv);
        writer::write_bit_string(&mut csr_body, 0, &csr_sig);
        let mut csr_der = Vec::new();
        writer::write_sequence(&mut csr_der, &csr_body);

        let csr = unsafe { gmcrypto_x509_csr_from_der(csr_der.as_ptr(), csr_der.len()) };
        assert!(!csr.is_null());
        present = 1;
        bits = 0xFFFF;
        assert_eq!(
            unsafe { gmcrypto_x509_csr_key_usage(csr, &mut present, &mut bits) },
            GMCRYPTO_OK
        );
        assert_eq!((present, bits), (0, 0));
        unsafe { gmcrypto_x509_csr_free(csr) };
    }
}
