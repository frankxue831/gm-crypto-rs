//! Offline PKCS#10 SM2 CSR Known-Answer Tests (v1.20).
//!
//! Independently generated external SM2 CSRs verifying strict-DER + PEM parsing,
//! self-signature verification, `SubjectName` DER parity, and RFC 2985
//! `extensionRequest` (`KeyUsage` + `SubjectAltName`) decoding with zero
//! runtime dependency on `openssl` or `gmssl`:
//!
//! 1. **`OpenSSL` 4.1.0** (`openssl genpkey -algorithm SM2` + `openssl req -new
//!    -sm3 -addext keyUsage=... -addext subjectAltName=...`): carries
//!    `extensionRequest` (`1.2.840.113549.1.9.14`) with critical `KeyUsage`
//!    (`digitalSignature | keyEncipherment | keyAgreement`) and `SAN`
//!    (two DNS names + IPv4 + IPv6).
//! 2. **`GmSSL` 3.2.0** (`gmssl reqgen`): bare CSR (`attributes` empty `A0 00`).
#![cfg(feature = "x509")]

use core::net::{Ipv4Addr, Ipv6Addr};
use gmcrypto_core::asn1::{oid, reader};
use gmcrypto_core::x509::KeyUsage;
use gmcrypto_core::x509::csr::{CertificationRequest, SubjectName};

const OPENSSL_4_1_0_EXT_CSR_PEM: &str = "\
-----BEGIN CERTIFICATE REQUEST-----
MIIBkTCCATgCAQAwbjELMAkGA1UEBhMCQ04xEDAOBgNVBAgMB0JlaWppbmcxEDAO
BgNVBAcMB0hhaWRpYW4xEzARBgNVBAoMCk9wZW5TU0xLQVQxDDAKBgNVBAsMA1BL
STEYMBYGA1UEAwwPa2F0LmV4YW1wbGUuY29tMFkwEwYHKoZIzj0CAQYIKoEcz1UB
gi0DQgAETv+KcvuQG5dEbTKQmbVZh49eREXjoO1G1+SnvGwe03gjjJPOOq6b6oh2
K5k6BisvhMguV+TBivy7KQ2iYy5u4KBoMGYGCSqGSIb3DQEJDjFZMFcwDgYDVR0P
AQH/BAQDAgOoMEUGA1UdEQQ+MDyCD2thdC5leGFtcGxlLmNvbYIRKi5rYXQuZXhh
bXBsZS5jb22HBMAAAiqHEAAAAAAAAAAAAAAAAAAAAAEwCgYIKoEcz1UBg3UDRwAw
RAIgH9q1e1CgbtakVpTyvDTDTDH6ckn7FoByTCra54+GZ8oCIGiQGYJ70tFqrj2q
zIeUkUqsSsH/UGVJXpoesqCGsyoW
-----END CERTIFICATE REQUEST-----
";

const GMSSL_3_2_0_BARE_CSR_PEM: &str = "\
-----BEGIN CERTIFICATE REQUEST-----
MIIBHzCBxgIBADBkMQswCQYDVQQGEwJDTjEQMA4GA1UECBMHQmVpamluZzEQMA4G
A1UEBxMHSGFpZGlhbjENMAsGA1UEChMEQWNtZTEMMAoGA1UECxMDRW5nMRQwEgYD
VQQDEwtleGFtcGxlLmNvbTBZMBMGByqGSM49AgEGCCqBHM9VAYItA0IABF9IVjd3
92QCei42s9n6qpyohYuKPXN9E7ntf4AfMTet/DWaLkBqW/1Pu0WW9A75m0p4VMT6
y49t2HiNnw6TjoKgADAKBggqgRzPVQGDdQNIADBFAiB95O12VGt8GHjI1Hs/bcMm
n4j9398Xuwp4mvdA4wQjLAIhAPxldeX2Y5U2271d6RZY3lVSeoqbfbXcNniBTLPQ
JVR2
-----END CERTIFICATE REQUEST-----
";

/// Extract the value OCTET STRING of an extension with `target_oid` from an
/// `Extensions` SEQUENCE TLV (matching `extension_request_raw()`).
fn find_ext_value<'a>(exts_seq_tlv: &'a [u8], target_oid: &[u8]) -> Option<&'a [u8]> {
    let (mut cur, rest) = reader::read_sequence(exts_seq_tlv)?;
    if !rest.is_empty() {
        return None;
    }
    while !cur.is_empty() {
        let (ext_body, next) = reader::read_sequence(cur)?;
        let (ext_oid, after_oid) = reader::read_oid(ext_body)?;
        // Optional critical BOOLEAN (tag 0x01).
        let after_crit = if after_oid.first() == Some(&reader::TAG_BOOLEAN) {
            let (_, after_bool) = reader::read_any_tlv(after_oid)?;
            after_bool
        } else {
            after_oid
        };
        let (val, trailing) = reader::read_octet_string(after_crit)?;
        if !trailing.is_empty() {
            return None;
        }
        if ext_oid == target_oid {
            return Some(val);
        }
        cur = next;
    }
    None
}

#[test]
fn openssl_4_1_0_extension_request_csr_kat() {
    let csr = CertificationRequest::from_pem(OPENSSL_4_1_0_EXT_CSR_PEM)
        .expect("parse OpenSSL 4.1.0 SM2 CSR");

    // 1. Self-signature verifies under default SM2 ID and rejects wrong ID.
    assert!(csr.verify_signature());
    assert!(!csr.verify_signature_with_id(b"wrong-sm2-id"));

    // 2. Public key matches OpenSSL/GmSSL parsed uncompressed SEC1 point.
    let pk = csr.subject_public_key().to_sec1_uncompressed();
    assert_eq!(pk[0], 0x04);
    assert_eq!(pk[1], 0x4E);
    assert_eq!(pk[2], 0xFF);
    assert_eq!(pk[64], 0xE0);

    // 3. SubjectName DER encoding matches OpenSSL 4.1.0 byte-for-byte.
    let expected_subject = SubjectName::new()
        .country("CN")
        .state("Beijing")
        .locality("Haidian")
        .organization("OpenSSLKAT")
        .organizational_unit("PKI")
        .common_name("kat.example.com")
        .to_der()
        .expect("encode SubjectName");
    assert_eq!(csr.subject_raw(), expected_subject.as_slice());

    // 4. extensionRequest carries critical KeyUsage + SAN (DNS + IPv4 + IPv6).
    assert_ne!(csr.attributes_raw(), []);
    let ext_req = csr
        .extension_request_raw()
        .expect("extensionRequest present");
    let expected_ku = KeyUsage::DIGITAL_SIGNATURE
        .union(KeyUsage::KEY_ENCIPHERMENT)
        .union(KeyUsage::KEY_AGREEMENT);
    assert_eq!(csr.key_usage(), Some(expected_ku));

    let san_der = find_ext_value(ext_req, oid::SUBJECT_ALT_NAME).expect("SAN present");
    let (san_body, rest) = reader::read_sequence(san_der).expect("SAN SEQUENCE");
    assert_eq!(rest, []);
    let (dns1, r) = reader::read_context_tagged_implicit(san_body, 2).expect("DNS 1");
    assert_eq!(dns1, b"kat.example.com");
    let (dns2, r) = reader::read_context_tagged_implicit(r, 2).expect("DNS 2");
    assert_eq!(dns2, b"*.kat.example.com");
    let (ip4, r) = reader::read_context_tagged_implicit(r, 7).expect("IPv4");
    assert_eq!(ip4, &Ipv4Addr::new(192, 0, 2, 42).octets());
    let (ip6, r) = reader::read_context_tagged_implicit(r, 7).expect("IPv6");
    assert_eq!(ip6, &Ipv6Addr::LOCALHOST.octets());
    assert_eq!(r, []);

    // 5. Exact DER & PEM round-trip preservation.
    let reparsed = CertificationRequest::from_der(csr.to_der()).expect("re-parse DER");
    assert_eq!(reparsed.to_der(), csr.to_der());
    assert_eq!(reparsed.to_pem(), OPENSSL_4_1_0_EXT_CSR_PEM);
    assert!(reparsed.verify_signature());
}

#[test]
fn openssl_kat_rejects_tampered_cri_and_signature() {
    let orig = CertificationRequest::from_pem(OPENSSL_4_1_0_EXT_CSR_PEM).expect("parse");

    // Flip a byte inside the DNS SAN string (preserves valid DER framing).
    let mut tampered_cri = orig.to_der().to_vec();
    let needle = b"kat.example.com";
    let pos = tampered_cri
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("CN present in DER");
    tampered_cri[pos] ^= 0x01;
    let parsed_bad_cri =
        CertificationRequest::from_der(&tampered_cri).expect("tampered CRI remains valid DER");
    assert!(!parsed_bad_cri.verify_signature());

    // Flip the final byte of the signature BIT STRING payload.
    let mut tampered_sig = orig.to_der().to_vec();
    let last = tampered_sig.len() - 1;
    tampered_sig[last] ^= 0x01;
    let parsed_bad_sig =
        CertificationRequest::from_der(&tampered_sig).expect("tampered sig remains valid DER");
    assert!(!parsed_bad_sig.verify_signature());
}

#[test]
fn gmssl_3_2_0_bare_csr_kat() {
    let csr = CertificationRequest::from_pem(GMSSL_3_2_0_BARE_CSR_PEM)
        .expect("parse GmSSL 3.2.0 bare CSR");
    assert!(csr.verify_signature());
    assert!(!csr.verify_signature_with_id(b"wrong-sm2-id"));
    assert_eq!(csr.attributes_raw(), []);
    assert!(csr.extension_request_raw().is_none());
    assert!(csr.key_usage().is_none());
    assert_eq!(csr.to_pem(), GMSSL_3_2_0_BARE_CSR_PEM);
}
