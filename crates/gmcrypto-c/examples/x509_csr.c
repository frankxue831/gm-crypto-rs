/*
 * x509_csr.c — PKCS#10 SM2 Certificate Signing Request (build, PEM export,
 * parse, verify) and compressed SEC1 public-key round-trip through the
 * gmcrypto C ABI (v1.21).
 *
 * CI syntax-checks this example; compile, link, and run it locally:
 *
 *   cargo build -p gmcrypto-c --release
 *   cc -std=c11 -Wall -Wextra -Werror -o x509_csr \
 *      crates/gmcrypto-c/examples/x509_csr.c \
 *      -Icrates/gmcrypto-c/include -Ltarget/release -lgmcrypto_c
 * Linux:
 *   LD_LIBRARY_PATH=target/release ./x509_csr
 * macOS:
 *   DYLD_LIBRARY_PATH=target/release ./x509_csr
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "gmcrypto.h"

int main(void) {
    int rc = 1;
    gmcrypto_sm2_privkey_t *sk = NULL;
    gmcrypto_x509_csr_builder_t *builder = NULL;
    gmcrypto_x509_csr_t *csr = NULL;
    gmcrypto_x509_csr_t *parsed = NULL;
    gmcrypto_sm2_pubkey_t *pk = NULL;
    gmcrypto_sm2_pubkey_t *pk_from_comp = NULL;
    uint8_t *pem_buf = NULL;

    /* 1. Generate an SM2 signing key via the system CSPRNG. */
    sk = gmcrypto_sm2_privkey_generate();
    if (sk == NULL) {
        fprintf(stderr, "error: SM2 key generation failed\n");
        goto out;
    }

    /* 2. Build a PKCS#10 CSR with subject DN, KeyUsage, and SANs. */
    builder = gmcrypto_x509_csr_builder_new();
    if (builder == NULL) {
        fprintf(stderr, "error: CSR builder allocation failed\n");
        goto out;
    }

    const uint8_t country[] = "CN";
    const uint8_t org[] = "Example Org";
    const uint8_t cn[] = "tls.example.com";
    const uint8_t ipv4[4] = {192, 0, 2, 1};
    const uint8_t ipv6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
                              0,    0,    0,    0,    0, 0, 0, 1};
    uint16_t ku = (uint16_t)(GMCRYPTO_X509_KEY_USAGE_DIGITAL_SIGNATURE |
                             GMCRYPTO_X509_KEY_USAGE_KEY_ENCIPHERMENT);

    if (gmcrypto_x509_csr_builder_set_subject_attr(
            builder, GMCRYPTO_X509_SUBJECT_COUNTRY, country, sizeof country - 1) != GMCRYPTO_OK ||
        gmcrypto_x509_csr_builder_set_subject_attr(
            builder, GMCRYPTO_X509_SUBJECT_ORGANIZATION, org, sizeof org - 1) != GMCRYPTO_OK ||
        gmcrypto_x509_csr_builder_set_subject_attr(
            builder, GMCRYPTO_X509_SUBJECT_COMMON_NAME, cn, sizeof cn - 1) != GMCRYPTO_OK ||
        gmcrypto_x509_csr_builder_set_key_usage(builder, ku, 1) != GMCRYPTO_OK ||
        gmcrypto_x509_csr_builder_add_san_dns(builder, cn, sizeof cn - 1) != GMCRYPTO_OK ||
        gmcrypto_x509_csr_builder_add_san_ip(builder, ipv4, sizeof ipv4) != GMCRYPTO_OK ||
        gmcrypto_x509_csr_builder_add_san_ip(builder, ipv6, sizeof ipv6) != GMCRYPTO_OK) {
        fprintf(stderr, "error: CSR builder configuration failed\n");
        goto out;
    }

    /* Sign (borrows `builder` without consuming it). */
    csr = gmcrypto_x509_csr_builder_sign(builder, sk);
    if (csr == NULL) {
        fprintf(stderr, "error: CSR signing failed\n");
        goto out;
    }

    /* 3. Export PEM using the two-call size-discovery convention. */
    size_t pem_len = 0;
    (void)gmcrypto_x509_csr_to_pem(csr, NULL, 0, &pem_len);
    if (pem_len == 0) {
        fprintf(stderr, "error: PEM size probe failed\n");
        goto out;
    }
    pem_buf = malloc(pem_len);
    if (pem_buf == NULL ||
        gmcrypto_x509_csr_to_pem(csr, pem_buf, pem_len, &pem_len) != GMCRYPTO_OK) {
        fprintf(stderr, "error: CSR PEM export failed\n");
        goto out;
    }

    /* 4. Parse the PEM back and verify proof of possession. */
    parsed = gmcrypto_x509_csr_from_pem(pem_buf, pem_len);
    if (parsed == NULL || gmcrypto_x509_csr_verify_signature(parsed) != GMCRYPTO_OK) {
        fprintf(stderr, "error: CSR parse or signature verification failed\n");
        goto out;
    }

    int ku_present = 0;
    uint16_t ku_bits = 0;
    if (gmcrypto_x509_csr_key_usage(parsed, &ku_present, &ku_bits) != GMCRYPTO_OK ||
        ku_present != 1 || ku_bits != ku) {
        fprintf(stderr, "error: CSR keyUsage mismatch\n");
        goto out;
    }

    /* 5. Extract subject public key and round-trip compressed SEC1 (33 bytes). */
    pk = gmcrypto_x509_csr_subject_public_key(parsed);
    if (pk == NULL) {
        fprintf(stderr, "error: subject public key extraction failed\n");
        goto out;
    }
    uint8_t comp[GMCRYPTO_SM2_SEC1_COMPRESSED_SIZE];
    if (gmcrypto_sm2_pubkey_to_sec1_compressed(pk, comp) != GMCRYPTO_OK) {
        fprintf(stderr, "error: compressed SEC1 export failed\n");
        goto out;
    }
    pk_from_comp = gmcrypto_sm2_pubkey_from_sec1_compressed(comp);
    if (pk_from_comp == NULL) {
        fprintf(stderr, "error: compressed SEC1 import failed\n");
        goto out;
    }

    printf("CSR verified OK (%zu bytes PEM); subject pubkey compressed SEC1: ", pem_len);
    for (size_t i = 0; i < sizeof comp; i++) {
        printf("%02x", comp[i]);
    }
    printf("\n%.*s", (int)pem_len, (const char *)pem_buf);
    rc = 0;

out:
    free(pem_buf);
    gmcrypto_sm2_pubkey_free(pk_from_comp);
    gmcrypto_sm2_pubkey_free(pk);
    gmcrypto_x509_csr_free(parsed);
    gmcrypto_x509_csr_free(csr);
    gmcrypto_x509_csr_builder_free(builder);
    gmcrypto_sm2_privkey_free(sk);
    return rc;
}
