//! Fuzz target: PKCS#10 SM2 CSR decode + verify + round-trip (v1.20).
//!
//! Feeds arbitrary bytes to `CertificationRequest::from_der` (and valid UTF-8
//! inputs to `CertificationRequest::from_pem`). On a successful parse, runs
//! both verify entry points, exercises every accessor, and asserts exact DER
//! and PEM round-trip preservation. Invariant: no panic / no OOM / no hang —
//! every malformed input collapses to the single safe `None` (and verify
//! returns a plain `bool`).
#![no_main]

use gmcrypto_core::x509::csr::CertificationRequest;
use libfuzzer_sys::fuzz_target;

fn exercise_csr(csr: &CertificationRequest, expected_der: Option<&[u8]>) {
    if let Some(der) = expected_der {
        assert_eq!(csr.to_der(), der);
    }
    let _ = csr.verify_signature();
    let _ = csr.verify_signature_with_id(b"fuzz-id");
    let _ = (
        csr.subject_public_key(),
        csr.cri_raw().len(),
        csr.subject_raw().len(),
        csr.attributes_raw().len(),
        csr.extension_request_raw().map(<[u8]>::len),
        csr.signature_raw().len(),
        csr.key_usage(),
    );

    // Byte-idempotent DER and PEM re-parse on every accepted CSR.
    let reparsed = CertificationRequest::from_der(csr.to_der()).expect("re-parse accepted DER");
    assert_eq!(reparsed.to_der(), csr.to_der());
    assert_eq!(reparsed.cri_raw(), csr.cri_raw());
    assert_eq!(reparsed.subject_raw(), csr.subject_raw());
    assert_eq!(reparsed.attributes_raw(), csr.attributes_raw());
    assert_eq!(
        reparsed.extension_request_raw(),
        csr.extension_request_raw()
    );
    assert_eq!(reparsed.signature_raw(), csr.signature_raw());
    assert_eq!(reparsed.key_usage(), csr.key_usage());

    let pem = csr.to_pem();
    let from_pem = CertificationRequest::from_pem(&pem).expect("re-parse emitted PEM");
    assert_eq!(from_pem.to_der(), csr.to_der());
}

fuzz_target!(|data: &[u8]| {
    if let Some(csr) = CertificationRequest::from_der(data) {
        exercise_csr(&csr, Some(data));
    }
    if let Ok(s) = std::str::from_utf8(data) {
        if let Some(csr) = CertificationRequest::from_pem(s) {
            exercise_csr(&csr, None);
        }
    }
});
