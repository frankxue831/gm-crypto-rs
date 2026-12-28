//! SM4 in CCM mode (Counter with CBC-MAC) per NIST SP 800-38C and
//! RFC 3610, with the underlying block cipher swapped from AES to
//! SM4 per GM/T 0009 (OID `1.2.156.10197.1.104.9`).
//!
//! # Authenticated encryption with associated data (AEAD)
//!
//! SM4-CCM is an authenticated AEAD mode. Unlike GCM (which composes
//! CTR with GHASH), CCM composes CTR with CBC-MAC under the same
//! block cipher — no separate hash subkey, no GHASH primitive.
//!
//! Compared to [`super::mode_gcm`], CCM:
//!
//! - Uses the same SM4 cipher for both confidentiality and
//!   authentication (no GHASH), so the algorithm reads only from the
//!   existing block cipher path.
//! - Requires the caller to commit to plaintext length up front (the
//!   length is encoded in the first CBC-MAC block `B0`). That rules out
//!   streaming an *unknown*-length plaintext, not streaming as such:
//!   [`super::ccm_streaming`] (v1.12) streams encryption once the length
//!   is declared. This module stays the single-shot path.
//! - Parameterizes tag length (4/6/8/10/12/14/16 bytes per RFC 3610).
//!
//! # Nonce contract
//!
//! Per NIST SP 800-38C §5.1: SM4-CCM nonces must be **unique-per-key**.
//! Caller-supplied; this module does not generate nonces. Reusing a
//! `(key, nonce)` pair is catastrophic — same warning as
//! [`super::mode_gcm`].
//!
//! Nonce length must be in `[7, 13]` bytes; the remaining
//! `15 - nonce.len()` bytes of the 16-byte CCM block hold the
//! payload-length field, which limits maximum plaintext size to
//! `2^(8 * (15 - nonce.len()))` bytes. The most common configurations:
//!
//! | `nonce.len()` | Max plaintext bytes |
//! |---|---|
//! | 7  | 2^64 (effectively unbounded) |
//! | 12 | 2^24 ≈ 16 MiB |
//! | 13 | 2^16 = 65 535 bytes |
//!
//! 13-byte nonces are common in IEEE 802.15.4 / Zigbee / TLS-CCM
//! profiles; 12-byte nonces match the SM4-GCM canonical shape and are
//! a reasonable default for new applications.
//!
//! # Tag length
//!
//! Caller-specified, one of `{4, 6, 8, 10, 12, 14, 16}`. Shorter tags
//! reduce ciphertext expansion at the cost of weaker forgery
//! resistance (`2^(8 * tag_len)` work for a single forgery; the
//! standard advisory is `tag_len >= 8`). v0.8 W3 surfaces all seven
//! permitted lengths; callers are responsible for choosing a value
//! appropriate to their threat model.
//!
//! # Failure mode invariant
//!
//! Both [`encrypt`] and [`decrypt`] return `Option<Vec<u8>>`. `None`
//! covers all failure paths uniformly:
//!
//! - Invalid nonce length (outside `[7, 13]`).
//! - Invalid tag length (not in `{4, 6, 8, 10, 12, 14, 16}`).
//! - AAD length too large to encode in CCM's length-prefix
//!   (≥ `2^64` bytes — a hypothetical bound that's never hit on
//!   practical inputs).
//! - Plaintext length too large for the chosen nonce length.
//! - On `decrypt` only: tag mismatch.
//! - On `decrypt` only: ciphertext-with-tag input shorter than
//!   `tag_len` bytes.
//!
//! No distinguishing variants per the workspace failure-mode
//! invariant (`CLAUDE.md` "Hard constraints").
//!
//! # Throughput
//!
//! CCM encrypt and forged decrypt each pay two serial SM4 passes
//! (CBC-MAC then CTR). `sm4-bitsliced-simd` accelerates that serial
//! `tau` path with a four-byte packed S-box. Measured 1 MiB figures
//! for `sm4-aead` / `sm4-aead,sm4-bitsliced` /
//! `sm4-aead,sm4-bitsliced-simd` are in CHANGELOG Unreleased (issue
//! #163).
//!
//! # KAT sourcing
//!
//! gmssl 3.1.1 does not ship `sm4 -ccm`. KAT vectors for this module
//! come from OpenSSL 3.x EVP `SM4-CCM` (vendor-neutral GM/T 0009 OID
//! `1.2.156.10197.1.104.9`). See `docs/v0.8-ccm-kat-sourcing.md` for
//! the sourcing rationale and reference-oracle C harness.
//!
//! # API
//!
//! ```rust
//! # #[cfg(feature = "sm4-aead")]
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use gmcrypto_core::sm4::{KEY_SIZE, mode_ccm};
//!
//! let key: [u8; KEY_SIZE] = [0x42; KEY_SIZE];
//! let nonce: &[u8] = &[0x01; 12];   // 12-byte nonce
//! let aad = b"associated data";
//! let plaintext = b"hello world";
//! let tag_len = 16;
//!
//! let ct_with_tag = mode_ccm::encrypt(&key, nonce, aad, plaintext, tag_len)
//!     .ok_or("nonce or tag length outside RFC 3610 §2.1")?;
//! assert_eq!(ct_with_tag.len(), plaintext.len() + tag_len);
//!
//! let recovered = mode_ccm::decrypt(&key, nonce, aad, &ct_with_tag, tag_len)
//!     .ok_or("authentication failed")?;
//! assert_eq!(recovered, plaintext);
//! # Ok(()) }
//! # #[cfg(not(feature = "sm4-aead"))] fn main() {}
//! ```

// The CCM control bytes (flags, q, q-1, length encodings) are
// constrained by the validation gates to small ranges (q ∈ 2..=9,
// tag_len/2 ∈ 1..=8, etc.). Suppressing the per-site truncation
// warnings keeps the algorithmic flow readable; the casts are
// invariant-guarded.
#![allow(clippy::cast_possible_truncation)]

use alloc::vec;
use alloc::vec::Vec;

use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use super::cipher::{BLOCK_SIZE, KEY_SIZE, Sm4Cipher};

/// Valid CCM tag lengths in bytes per RFC 3610 §2.1.
pub(super) const VALID_TAG_LENS: [usize; 7] = [4, 6, 8, 10, 12, 14, 16];

/// Valid CCM nonce lengths in bytes per RFC 3610 §2.1.
pub(super) const MIN_NONCE_LEN: usize = 7;
pub(super) const MAX_NONCE_LEN: usize = 13;

/// Encrypt `plaintext` under `(key, nonce)` with `aad` authenticated,
/// producing `ciphertext ‖ tag` in a single output buffer.
///
/// Returns `None` if any of the input-validation gates fail (see the
/// module docstring for the full list).
#[must_use]
pub fn encrypt(
    key: &[u8; KEY_SIZE],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    tag_len: usize,
) -> Option<Vec<u8>> {
    validate_params(nonce, plaintext.len(), aad.len(), tag_len)?;

    let cipher = Sm4Cipher::new(key);
    let q = 15 - nonce.len();

    // Step 1 & 2: streaming CBC-MAC over (B0 || formatted AAD || padded plaintext)
    // to obtain the raw 16-byte tag T without copying plaintext onto the heap.
    let b0 = build_b0(nonce, plaintext.len(), !aad.is_empty(), tag_len, q);
    let mut t = cbc_mac_message(&cipher, &b0, aad, plaintext);

    // Step 3: CTR encryption with A_0 = (q-1 flags) || nonce || 0_q_bytes.
    // The keystream block for counter i is SM4_E(key, A_i), where A_i
    // increments the trailing q-byte counter. The encrypted A_0 is
    // XOR'd into the leading tag_len bytes of T to produce the final
    // tag.
    let a0 = build_a0(nonce);

    let mut s0 = a0;
    cipher.encrypt_block(&mut s0);

    // Tag: take first tag_len bytes of (s0 XOR t).
    let mut tag = [0u8; 16];
    for i in 0..tag_len {
        tag[i] = s0[i] ^ t[i];
    }
    s0.zeroize();
    t.zeroize();

    // CTR encryption starts at counter 1 (A_1 has trailing bytes = 1).
    let mut ct = vec![0u8; plaintext.len()];
    ccm_ctr_xor(&cipher, &a0, plaintext, &mut ct);

    // Output: ciphertext || tag_len bytes of tag.
    let mut output = Vec::with_capacity(ct.len() + tag_len);
    output.extend_from_slice(&ct);
    output.extend_from_slice(&tag[..tag_len]);
    tag.zeroize();
    Some(output)
}

/// Decrypt `ciphertext_with_tag` (≡ `ciphertext ‖ tag`) under
/// `(key, nonce)` with `aad` authenticated. Returns `Some(plaintext)`
/// on tag verification, `None` otherwise.
///
/// CCM's CBC-MAC pass requires the plaintext to compute the
/// authentication tag, so the CTR decryption must happen before tag
/// verification (unlike SM4-GCM, where verify-before-decrypt is
/// possible because GHASH operates on ciphertext bytes). The
/// tentative plaintext buffer is dropped on the failure path; the
/// `None` return never exposes it.
#[must_use]
pub fn decrypt(
    key: &[u8; KEY_SIZE],
    nonce: &[u8],
    aad: &[u8],
    ciphertext_with_tag: &[u8],
    tag_len: usize,
) -> Option<Vec<u8>> {
    if !VALID_TAG_LENS.contains(&tag_len) {
        return None;
    }
    if ciphertext_with_tag.len() < tag_len {
        return None;
    }
    let split = ciphertext_with_tag.len() - tag_len;
    let cipher = Sm4Cipher::new(key);
    decrypt_with_cipher(
        &cipher,
        nonce,
        aad,
        &ciphertext_with_tag[..split],
        &ciphertext_with_tag[split..],
    )
}

/// The `decrypt` body over an already-scheduled cipher and an
/// already-split `(ct, tag)`. `tag.len()` is the tag length. `pub(super)`
/// so `Sm4CcmDecryptor` delegates here without re-running the key schedule
/// or concatenating its buffer (v1.12 Q12.4 / Q12.5). This function IS the
/// single-shot decrypt — the decryptor adds nothing over it, which is what
/// lets that type ride `ct_sm4_ccm_decrypt` instead of a new dudect target.
pub(super) fn decrypt_with_cipher(
    cipher: &Sm4Cipher,
    nonce: &[u8],
    aad: &[u8],
    ct: &[u8],
    wire_tag: &[u8],
) -> Option<Vec<u8>> {
    let tag_len = wire_tag.len();
    validate_params(nonce, ct.len(), aad.len(), tag_len)?;
    let q = 15 - nonce.len();

    // Step 1: CTR-decrypt the ciphertext into a tentative plaintext.
    // We need the plaintext to recompute the MAC, so unlike GCM we
    // can't verify-before-decrypt purely. CCM is decrypt-before-verify
    // by construction, so the tentative plaintext materializes before
    // the tag check; on a tag mismatch it is wiped via `zeroize()`
    // before `return None` (B-3, v0.23 — a `Vec` drop frees but does
    // not scrub, and SM2-decrypt / the GCM-decrypt comment both hold
    // this same posture).
    let a0 = build_a0(nonce);

    let mut tentative_pt = vec![0u8; ct.len()];
    ccm_ctr_xor(cipher, &a0, ct, &mut tentative_pt);

    // Step 2: recompute the MAC over the tentative plaintext directly (no
    // unzeroized heap copy of `tentative_pt`).
    let b0 = build_b0(nonce, tentative_pt.len(), !aad.is_empty(), tag_len, q);
    let mut t = cbc_mac_message(cipher, &b0, aad, &tentative_pt);

    // Step 3: compute the expected tag bytes.
    let mut s0 = a0;
    cipher.encrypt_block(&mut s0);
    let mut expected_tag = [0u8; 16];
    for i in 0..tag_len {
        expected_tag[i] = s0[i] ^ t[i];
    }

    // Step 4: constant-time compare against wire tag. Wipe MAC/keystream
    // intermediates unconditionally before branching on the verdict.
    let tag_ok = expected_tag[..tag_len].ct_eq(wire_tag);
    t.zeroize();
    s0.zeroize();
    expected_tag.zeroize();
    if !bool::from(tag_ok) {
        // B-3 (v0.23): wipe the unverified plaintext before dropping it.
        tentative_pt.zeroize();
        return None;
    }

    Some(tentative_pt)
}

// ============================================================
// CCM internals
// ============================================================

/// Validate caller-supplied parameters per RFC 3610 §2.1. `pub(super)` so
/// `ccm_streaming` runs the identical gate at construction (v1.12 Q12.5).
pub(super) fn validate_params(
    nonce: &[u8],
    pt_len: usize,
    aad_len: usize,
    tag_len: usize,
) -> Option<()> {
    if !VALID_TAG_LENS.contains(&tag_len) {
        return None;
    }
    if nonce.len() < MIN_NONCE_LEN || nonce.len() > MAX_NONCE_LEN {
        return None;
    }
    let q = 15 - nonce.len();
    // Plaintext length must fit in the q-byte length field of B0.
    if u64::try_from(pt_len).ok()? > payload_ceiling(q) {
        return None;
    }
    // AAD length encoding limits: spec allows up to 2^64-1 via the
    // 8-byte FFFF prefix, which exceeds practical input sizes. We
    // accept anything `usize` allows (validated transitively by the
    // length-prefix encoder).
    let _ = aad_len;
    Some(())
}

/// Largest payload length representable in CCM's `q`-byte length field:
/// `2^(8q) − 1` for `q < 8`, unbounded (`u64::MAX`) at `q = 8`. The
/// `ccm_streaming` decryptor latches on this during `update` (v1.12 Q12.4).
pub(super) const fn payload_ceiling(q: usize) -> u64 {
    if q >= 8 {
        u64::MAX
    } else {
        (1u64 << (8 * q)) - 1
    }
}

/// The CTR pre-counter block `A0`: `(q − 1) ‖ nonce ‖ 0^q`. The Adata bit
/// is never set in `A_i` blocks (only in `B_i`). Shared by the single-shot
/// paths and `ccm_streaming` (v1.12 Q12.5).
pub(super) fn build_a0(nonce: &[u8]) -> [u8; BLOCK_SIZE] {
    let q = 15 - nonce.len();
    let mut a0 = [0u8; BLOCK_SIZE];
    a0[0] = (q - 1) as u8;
    a0[1..=nonce.len()].copy_from_slice(nonce);
    a0
}

/// `A_i` for CTR block index `i`: `a0` with its trailing `q` bytes replaced
/// by `i` as a `q`-byte big-endian integer, `q` read back from `a0[0] + 1`.
///
/// This is CCM's counter, **not** GCM's `inc32` — even the 12-byte default
/// nonce is `q = 3`, not a 32-bit field. Width argument: every caller
/// enforces `payload_len ≤ payload_ceiling(q)` before generating keystream
/// (`validate_params` for the single-shot, `Sm4CcmEncryptor::new` for the
/// stream), so the largest index ever requested is
/// `ceil(payload_ceiling(q) / 16) < 2^(8q)` and the field cannot overflow.
pub(super) fn counter_block(a0: &[u8; BLOCK_SIZE], i: u64) -> [u8; BLOCK_SIZE] {
    let q = a0[0] as usize + 1;
    let counter_start = BLOCK_SIZE - q;
    let mut a_i = *a0;
    let be = i.to_be_bytes();
    a_i[counter_start..].copy_from_slice(&be[8 - q..]);
    a_i
}

/// Construct the first authentication block `B0` per RFC 3610 §2.2.
pub(super) fn build_b0(
    nonce: &[u8],
    pt_len: usize,
    has_aad: bool,
    tag_len: usize,
    q: usize,
) -> [u8; BLOCK_SIZE] {
    let mut b0 = [0u8; BLOCK_SIZE];
    // Flags byte: reserved(1)=0 || Adata(1) || ((t-2)/2)(3 bits) || (q-1)(3 bits)
    let adata_bit: u8 = if has_aad { 0x40 } else { 0 };
    let t_field: u8 = (((tag_len - 2) / 2) as u8) << 3;
    let q_field: u8 = (q - 1) as u8;
    b0[0] = adata_bit | t_field | q_field;
    b0[1..=nonce.len()].copy_from_slice(nonce);
    // Encode pt_len as q-byte big-endian integer.
    let pt_len_bytes = (pt_len as u64).to_be_bytes(); // 8 bytes BE
    // Copy the low q bytes into positions [16 - q .. 16].
    let start = 16 - q;
    if q <= 8 {
        b0[start..16].copy_from_slice(&pt_len_bytes[8 - q..8]);
    } else {
        // q > 8 should be unreachable since nonce.len() >= 7 forces q <= 8.
        debug_assert!(q <= 8);
    }
    b0
}

/// Append the formatted AAD to `out` per RFC 3610 §2.2 (zero-padded
/// to a block boundary).
pub(super) fn format_aad_into(out: &mut Vec<u8>, aad: &[u8]) {
    // Length-prefix encoding per the spec:
    let alen = aad.len();
    if alen < 0xFF00 {
        // 2-byte BE length prefix.
        let l = alen as u16;
        out.extend_from_slice(&l.to_be_bytes());
    } else if alen <= 0xFFFF_FFFF {
        // 0xFFFE + 4-byte BE length prefix.
        out.push(0xFF);
        out.push(0xFE);
        out.extend_from_slice(&(alen as u32).to_be_bytes());
    } else {
        // 0xFFFF + 8-byte BE length prefix. usize on 64-bit hosts can
        // hit this; on 32-bit hosts it's unreachable.
        out.push(0xFF);
        out.push(0xFF);
        out.extend_from_slice(&(alen as u64).to_be_bytes());
    }
    out.extend_from_slice(aad);
    while !out.len().is_multiple_of(BLOCK_SIZE) {
        out.push(0);
    }
}

/// Streaming CBC-MAC over `B0 ‖ format(aad) ‖ pad(payload)` per RFC 3610 §2.2
/// with zero heap allocation and no duplicate copy of `payload`.
fn cbc_mac_message(
    cipher: &Sm4Cipher,
    b0: &[u8; BLOCK_SIZE],
    aad: &[u8],
    payload: &[u8],
) -> [u8; BLOCK_SIZE] {
    let mut t = *b0;
    cipher.encrypt_block(&mut t);

    if !aad.is_empty() {
        let mut blk = [0u8; BLOCK_SIZE];
        let mut blk_len = 0usize;

        let mut absorb = |bytes: &[u8]| {
            for &b in bytes {
                blk[blk_len] = b;
                blk_len += 1;
                if blk_len == BLOCK_SIZE {
                    for k in 0..BLOCK_SIZE {
                        t[k] ^= blk[k];
                    }
                    cipher.encrypt_block(&mut t);
                    blk_len = 0;
                }
            }
        };

        let alen = aad.len();
        if alen < 0xFF00 {
            absorb(&(alen as u16).to_be_bytes());
        } else if alen <= 0xFFFF_FFFF {
            let mut prefix = [0u8; 6];
            prefix[0] = 0xFF;
            prefix[1] = 0xFE;
            prefix[2..6].copy_from_slice(&(alen as u32).to_be_bytes());
            absorb(&prefix);
        } else {
            let mut prefix = [0u8; 10];
            prefix[0] = 0xFF;
            prefix[1] = 0xFF;
            prefix[2..10].copy_from_slice(&(alen as u64).to_be_bytes());
            absorb(&prefix);
        }
        absorb(aad);

        if blk_len != 0 {
            for b in &mut blk[blk_len..] {
                *b = 0;
            }
            for k in 0..BLOCK_SIZE {
                t[k] ^= blk[k];
            }
            cipher.encrypt_block(&mut t);
        }
        blk.zeroize();
    }

    // `B0` and formatted AAD are block-aligned, so `payload` starts on a fresh
    // block boundary. XORing a partial final chunk directly into `t[..rem.len()]`
    // is identical to zero-padding it to 16 bytes (since `x ^ 0 == x`).
    let mut chunks = payload.chunks_exact(BLOCK_SIZE);
    for chunk in &mut chunks {
        for (tk, &pk) in t.iter_mut().zip(chunk) {
            *tk ^= pk;
        }
        cipher.encrypt_block(&mut t);
    }
    let rem = chunks.remainder();
    if !rem.is_empty() {
        for (tk, &pk) in t.iter_mut().zip(rem) {
            *tk ^= pk;
        }
        cipher.encrypt_block(&mut t);
    }
    t
}

/// CCM CTR-mode XOR: keystream is `SM4_E(key, A_i)` for `i = 1, 2,
/// ...` where `A_i` increments the trailing `q` bytes of `a0`.
fn ccm_ctr_xor(cipher: &Sm4Cipher, a0: &[u8; BLOCK_SIZE], input: &[u8], output: &mut [u8]) {
    debug_assert_eq!(input.len(), output.len());
    if input.is_empty() {
        return;
    }
    let block_count = input.len().div_ceil(BLOCK_SIZE);

    // Build A_1 .. A_block_count through the shared encoder.
    let mut keystream: Vec<[u8; BLOCK_SIZE]> = (1..=block_count)
        .map(|i| counter_block(a0, i as u64))
        .collect();
    cipher.encrypt_blocks(&mut keystream);

    for j in 0..input.len() {
        let block_idx = j / BLOCK_SIZE;
        let lane = j % BLOCK_SIZE;
        output[j] = input[j] ^ keystream[block_idx][lane];
    }
    keystream.zeroize();
}

#[cfg(feature = "aead-traits")]
mod aead_impl {
    //! v1.11 — `RustCrypto` `aead` 0.6 trait fit for SM4-CCM (Q11.1–Q11.9).
    //!
    //! [`Sm4Ccm`] is a **thin wrapper** over the inherent
    //! [`encrypt`](super::encrypt) / [`decrypt`](super::decrypt); it adds no
    //! cryptography, which is what lets this surface ride the existing
    //! `ct_sm4_ccm_decrypt` dudect target instead of needing its own.
    //!
    //! **Why generic (Q11.2).** `AeadCore` fixes one nonce length and one tag
    //! length per type, but CCM deployments genuinely disagree: 13-byte nonces
    //! in 802.15.4/Zigbee, 12 bytes for GM interop, short tags in constrained
    //! links. So the sizes are type parameters, defaulting to the canonical
    //! `Sm4Ccm` = 16-byte tag, 12-byte nonce. The bounds are **sealed** traits
    //! admitting exactly the RFC 3610 §2.1 sets, so an invalid combination is a
    //! compile error rather than a runtime `None`. Const-generic `usize`
    //! parameters cannot work here: the associated types must *be* `ArraySize`
    //! types.
    //!
    //! As with GCM, `AeadInOut` is the entry point — `aead` 0.6
    //! blanket-implements `Aead` over it, so a direct `Aead` impl would
    //! conflict. Each call runs a fresh key schedule (the struct holds key
    //! bytes) and allocates; the inherent API remains the fast path.
    //!
    //! **Why the `copy_from_slice` calls below cannot panic** — same reasoning
    //! as the GCM module: `InOutBuf` carries a single `len` and its checked
    //! constructor rejects unequal halves, so the two halves always match, and
    //! the split/join arithmetic here is bounded by `checked_sub`. See
    //! [`super::super::mode_gcm`]'s `aead_impl` for the full note.

    use core::marker::PhantomData;

    use aead::array::{Array, ArraySize};
    use aead::consts::{U4, U6, U7, U8, U9, U10, U11, U12, U13, U14, U16};
    use aead::inout::InOutBuf;
    use aead::{AeadCore, AeadInOut, Error, KeyInit, KeySizeUser, Nonce, Result, Tag, TagPosition};
    use zeroize::{Zeroize, ZeroizeOnDrop};

    use super::{
        KEY_SIZE, MAX_NONCE_LEN, MIN_NONCE_LEN, Sm4Cipher, VALID_TAG_LENS, decrypt_with_cipher,
        encrypt,
    };

    const _: () = assert!(KEY_SIZE == 16, "Sm4Ccm declares KeySize = U16");
    const _: () = assert!(
        VALID_TAG_LENS.len() == 7 && VALID_TAG_LENS[0] == 4 && VALID_TAG_LENS[6] == 16,
        "CcmTagSize impls must mirror VALID_TAG_LENS"
    );
    const _: () = assert!(
        MIN_NONCE_LEN == 7 && MAX_NONCE_LEN == 13,
        "CcmNonceSize impls must mirror the nonce bounds"
    );

    mod sealed {
        pub trait Sealed {}
    }

    /// Tag lengths CCM permits: 4, 6, 8, 10, 12, 14, 16 bytes (RFC 3610 §2.1).
    ///
    /// Sealed — the set is fixed by the standard, not extensible.
    pub trait CcmTagSize: ArraySize + sealed::Sealed {}

    /// Nonce lengths CCM permits: 7..=13 bytes (RFC 3610 §2.1).
    ///
    /// Sealed. A shorter nonce buys a larger length field and so a larger
    /// maximum message; 12 is the common interop choice.
    pub trait CcmNonceSize: ArraySize + sealed::Sealed {}

    macro_rules! impl_tag_sizes {
        ($($n:ty),+ $(,)?) => { $(
            impl sealed::Sealed for $n {}
            impl CcmTagSize for $n {}
        )+ };
    }
    macro_rules! impl_nonce_sizes {
        ($($n:ty),+ $(,)?) => { $(
            impl CcmNonceSize for $n {}
        )+ };
    }

    // U12 and U16 are both a valid tag size and a valid nonce size, so `Sealed`
    // is implemented once here for the union and the two marker traits layer on
    // top — implementing it in both macros would collide.
    impl_tag_sizes!(U4, U6, U8, U10, U12, U14, U16);
    impl sealed::Sealed for U7 {}
    impl sealed::Sealed for U9 {}
    impl sealed::Sealed for U11 {}
    impl sealed::Sealed for U13 {}
    impl_nonce_sizes!(U7, U8, U9, U10, U11, U12, U13);

    /// SM4-CCM as a `RustCrypto` [`aead`] cipher, parameterized by tag size `M`
    /// and nonce size `N`.
    ///
    /// Defaults give the canonical profile: `Sm4Ccm` = 16-byte tag, 12-byte
    /// nonce. Wire format is `ciphertext ‖ tag`, byte-identical to
    /// [`mode_ccm::encrypt`](super::encrypt).
    ///
    /// As with every AEAD here, `(key, nonce)` uniqueness is the caller's
    /// contract.
    #[derive(Clone, Zeroize, ZeroizeOnDrop)]
    pub struct Sm4Ccm<M = U16, N = U12>
    where
        M: CcmTagSize,
        N: CcmNonceSize,
    {
        key: [u8; KEY_SIZE],
        #[zeroize(skip)]
        _sizes: PhantomData<(M, N)>,
    }

    impl<M: CcmTagSize, N: CcmNonceSize> KeySizeUser for Sm4Ccm<M, N> {
        type KeySize = U16;
    }

    impl<M: CcmTagSize, N: CcmNonceSize> KeyInit for Sm4Ccm<M, N> {
        fn new(key: &aead::Key<Self>) -> Self {
            let mut k = [0u8; KEY_SIZE];
            k.copy_from_slice(key.as_slice());
            Self {
                key: k,
                _sizes: PhantomData,
            }
        }
    }

    impl<M: CcmTagSize, N: CcmNonceSize> AeadCore for Sm4Ccm<M, N> {
        type NonceSize = N;
        type TagSize = M;
        const TAG_POSITION: TagPosition = TagPosition::Postfix;
    }

    impl<M: CcmTagSize, N: CcmNonceSize> AeadInOut for Sm4Ccm<M, N> {
        fn encrypt_inout_detached(
            &self,
            nonce: &Nonce<Self>,
            associated_data: &[u8],
            mut buffer: InOutBuf<'_, '_, u8>,
        ) -> Result<Tag<Self>> {
            let tag_len = M::USIZE;
            // The inherent API returns ct‖tag in one buffer; the trait wants
            // them detached, so split at the plaintext length.
            let joined = encrypt(
                &self.key,
                nonce.as_slice(),
                associated_data,
                buffer.get_in(),
                tag_len,
            )
            .ok_or(Error)?;
            let split = joined.len().checked_sub(tag_len).ok_or(Error)?;
            let (ct, tag) = joined.split_at(split);
            buffer.get_out().copy_from_slice(ct);
            // try_from, never expect: a length mismatch must surface as the
            // ordinary opaque error, not a panic.
            Array::try_from(tag).map_err(|_| Error)
        }

        fn decrypt_inout_detached(
            &self,
            nonce: &Nonce<Self>,
            associated_data: &[u8],
            mut buffer: InOutBuf<'_, '_, u8>,
            tag: &Tag<Self>,
        ) -> Result<()> {
            let cipher = Sm4Cipher::new(&self.key);
            let mut pt = decrypt_with_cipher(
                &cipher,
                nonce.as_slice(),
                associated_data,
                buffer.get_in(),
                tag.as_slice(),
            )
            .ok_or(Error)?;
            buffer.get_out().copy_from_slice(&pt);
            // CCM decrypts before verifying, but the tentative-plaintext wipe
            // on tag failure already lives in `decrypt_with_cipher`. This wipes
            // only our transient copy of a successfully verified plaintext.
            pt.zeroize();
            Ok(())
        }
    }
}

#[cfg(feature = "aead-traits")]
pub use aead_impl::{CcmNonceSize, CcmTagSize, Sm4Ccm};

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 16] = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32,
        0x10,
    ];

    #[test]
    fn round_trip_canonical() {
        let nonce = [0x00u8; 12];
        let aad = b"associated data";
        let pt = b"v0.8 W3 SM4-CCM smoke";
        let ct = encrypt(&KEY, &nonce, aad, pt, 16).expect("valid params");
        let recovered = decrypt(&KEY, &nonce, aad, &ct, 16).expect("tag verifies");
        assert_eq!(recovered, pt);
    }

    #[test]
    fn round_trip_short_tag() {
        let nonce = [0x00u8; 12];
        for &tag_len in &[4, 6, 8, 10, 12, 14, 16] {
            let pt = b"varying tag length";
            let ct = encrypt(&KEY, &nonce, b"aad", pt, tag_len).expect("valid params");
            assert_eq!(ct.len(), pt.len() + tag_len);
            let recovered = decrypt(&KEY, &nonce, b"aad", &ct, tag_len).expect("tag verifies");
            assert_eq!(recovered, pt);
        }
    }

    #[test]
    fn round_trip_nonce_length_sweep() {
        for nonce_len in 7..=13 {
            let nonce = vec![0x42u8; nonce_len];
            let ct = encrypt(&KEY, &nonce, b"x", b"hi", 16).expect("valid params");
            let recovered = decrypt(&KEY, &nonce, b"x", &ct, 16).expect("tag verifies");
            assert_eq!(recovered, b"hi");
        }
    }

    #[test]
    fn round_trip_empty_pt() {
        let nonce = [0x42u8; 12];
        let ct = encrypt(&KEY, &nonce, b"aad", &[], 16).expect("valid params");
        assert_eq!(ct.len(), 16);
        let recovered = decrypt(&KEY, &nonce, b"aad", &ct, 16).expect("tag verifies");
        assert_eq!(recovered, [] as [u8; 0]);
    }

    #[test]
    fn round_trip_empty_aad() {
        let nonce = [0x42u8; 12];
        let pt = b"hello";
        let ct = encrypt(&KEY, &nonce, &[], pt, 16).expect("valid params");
        let recovered = decrypt(&KEY, &nonce, &[], &ct, 16).expect("tag verifies");
        assert_eq!(recovered, pt);
    }

    #[test]
    fn tampered_tag_fails() {
        let nonce = [0x42u8; 12];
        let mut ct = encrypt(&KEY, &nonce, b"aad", b"hello", 16).expect("valid params");
        let len = ct.len();
        ct[len - 1] ^= 0x01;
        assert!(decrypt(&KEY, &nonce, b"aad", &ct, 16).is_none());
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let nonce = [0x42u8; 12];
        let mut ct = encrypt(&KEY, &nonce, b"aad", b"hello", 16).expect("valid params");
        ct[0] ^= 0x01;
        assert!(decrypt(&KEY, &nonce, b"aad", &ct, 16).is_none());
    }

    #[test]
    fn tampered_aad_fails() {
        let nonce = [0x42u8; 12];
        let ct = encrypt(&KEY, &nonce, b"correct-aad", b"hello", 16).expect("valid params");
        assert!(decrypt(&KEY, &nonce, b"wrong-aad", &ct, 16).is_none());
    }

    #[test]
    fn invalid_nonce_length_rejected() {
        assert!(encrypt(&KEY, &[0u8; 6], &[], &[], 16).is_none());
        assert!(encrypt(&KEY, &[0u8; 14], &[], &[], 16).is_none());
        assert!(decrypt(&KEY, &[0u8; 6], &[], &[0u8; 16], 16).is_none());
    }

    #[test]
    fn invalid_tag_length_rejected() {
        let nonce = [0x42u8; 12];
        for tag_len in [0usize, 3, 5, 7, 9, 11, 13, 15, 17, 32] {
            assert!(
                encrypt(&KEY, &nonce, &[], &[], tag_len).is_none(),
                "encrypt accepted invalid tag_len={tag_len}",
            );
        }
    }

    #[test]
    fn ct_with_tag_shorter_than_tag_len_rejected() {
        let nonce = [0x42u8; 12];
        // Decrypt with tag_len=16 but only 8 bytes of input → None.
        assert!(decrypt(&KEY, &nonce, b"aad", &[0u8; 8], 16).is_none());
    }

    #[test]
    fn payload_ceiling_matches_rfc3610_q_field() {
        assert_eq!(payload_ceiling(2), 65_535);
        assert_eq!(payload_ceiling(3), 16_777_215);
        assert_eq!(payload_ceiling(7), (1u64 << 56) - 1);
        assert_eq!(payload_ceiling(8), u64::MAX);
    }

    #[test]
    fn build_a0_layout_is_flags_nonce_zero_counter() {
        let nonce = [0x11u8; 12]; // q = 3
        let a0 = build_a0(&nonce);
        assert_eq!(a0[0], 2, "flags byte is q - 1");
        assert_eq!(&a0[1..13], &nonce[..]);
        assert_eq!(&a0[13..], &[0u8; 3], "counter field starts at zero");
    }

    #[test]
    fn counter_block_encodes_q_byte_big_endian_index() {
        // For every nonce length, the trailing q bytes of A_i must be i as a
        // q-byte big-endian integer and the rest of the block must equal A0.
        for nonce_len in MIN_NONCE_LEN..=MAX_NONCE_LEN {
            let q = 15 - nonce_len;
            let nonce = vec![0x5au8; nonce_len];
            let a0 = build_a0(&nonce);
            let max_i = if q >= 8 {
                u64::MAX
            } else {
                (1u64 << (8 * q)) - 1
            };
            for &i in &[1u64, 2, 255, 256, 65_535, 65_536, max_i] {
                if i > max_i {
                    continue;
                }
                let got = counter_block(&a0, i);
                assert_eq!(&got[..16 - q], &a0[..16 - q], "q={q} i={i}: prefix altered");
                let be = i.to_be_bytes();
                assert_eq!(&got[16 - q..], &be[8 - q..], "q={q} i={i}: counter field");
            }
        }
    }

    #[test]
    fn decrypt_with_cipher_matches_public_decrypt() {
        let nonce = [0x42u8; 12];
        let aad = b"aad";
        let ct_with_tag = encrypt(&KEY, &nonce, aad, b"split path", 8).expect("valid params");
        let split = ct_with_tag.len() - 8;
        let cipher = Sm4Cipher::new(&KEY);
        let via_cipher = decrypt_with_cipher(
            &cipher,
            &nonce,
            aad,
            &ct_with_tag[..split],
            &ct_with_tag[split..],
        );
        let via_public = decrypt(&KEY, &nonce, aad, &ct_with_tag, 8);
        assert_eq!(via_cipher, via_public);
        assert_eq!(via_cipher.as_deref(), Some(&b"split path"[..]));
    }
}
