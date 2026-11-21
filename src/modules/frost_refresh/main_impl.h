/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_FROST_REFRESH_MAIN_H
#define SECP256K1_MODULE_FROST_REFRESH_MAIN_H

#include <string.h>

#include "../../../include/secp256k1.h"
#include "../../../include/secp256k1_chilldkg.h"
#include "../../../include/secp256k1_frost_refresh.h"

/* The refresh is EncPedPop and CertEq from ChillDKG with the constant term
 * removed, so it reuses that module's internals in place: the multi-recipient
 * KEM (encpedpop), the VSS evaluation of a commitment at an identifier, point
 * (de)serialization and the CertEq signature. secp256k1.c includes the chilldkg
 * module before this one, which is what makes its static functions visible
 * here. See src/modules/frost_refresh/frost_refresh.md. */
#include "../chilldkg/util.h"
#include "../chilldkg/vss.h"
#include "../chilldkg/encpedpop.h"
#include "../chilldkg/certeq.h"

#include "../../hash.h"
#include "../../scalar.h"
#include "../../group.h"
#include "../../ecmult.h"
#include "../../ecmult_gen.h"
#include "../../util.h"

#define SECP256K1_FROST_REFRESH_N_MAX SECP256K1_FROST_REFRESH_MAX_PARTICIPANTS

/* The internal form of secp256k1_frost_refresh_params. Plain bytes and
 * integers, so it is saved and loaded with memcpy behind a magic. */
typedef struct {
    unsigned char magic[4];
    uint32_t n;
    uint32_t t;
    uint32_t generation;
    uint32_t r;
    unsigned char thresh_pk33[33];
    unsigned char hostpubkeys33[33 * SECP256K1_FROST_REFRESH_N_MAX];
    unsigned char pubshares33[33 * SECP256K1_FROST_REFRESH_N_MAX];
    uint32_t recipient_ids[SECP256K1_FROST_REFRESH_N_MAX];
    unsigned char refresh_id32[32];
    unsigned char params_hash32[32];
} secp256k1_frost_refresh_params_internal;

/* The public opaque object has to be able to hold the internal one. */
typedef char secp256k1_frost_refresh_params_fits[
    sizeof(secp256k1_frost_refresh_params_internal) <= sizeof(((secp256k1_frost_refresh_params *)0)->data) ? 1 : -1];

static const unsigned char secp256k1_frost_refresh_params_magic[4] = { 0x5f, 0x72, 0x65, 0x66 };

/* pad33("FROST refresh/eq_input"): the first 33 bytes of every eq_input. A
 * ChillDKG eq_input begins with u32be(t), t <= 128, so its first byte is zero
 * and the two can never be confused under the shared CertEq message. */
#define SECP256K1_FROST_REFRESH_EQ_TAG "FROST refresh/eq_input"

/* ---- tagged hashes ---------------------------------------------------- */

static void secp256k1_frost_refresh_sha256_tagged(const secp256k1_hash_ctx *hash_ctx, secp256k1_sha256 *sha, const char *tag) {
    secp256k1_sha256_initialize_tagged(hash_ctx, sha, (const unsigned char *)tag, strlen(tag));
}

/* ---- parameters --------------------------------------------------------- */

static size_t secp256k1_frost_refresh_params_ser_len(size_t n, size_t r) {
    return 12 + 33 + 66 * n + 4 + 4 * r + 32;
}

static void secp256k1_frost_refresh_params_ser(unsigned char *out, const secp256k1_frost_refresh_params_internal *p) {
    size_t i;
    unsigned char *w = out;

    secp256k1_write_be32(w, p->n); w += 4;
    secp256k1_write_be32(w, p->t); w += 4;
    secp256k1_write_be32(w, p->generation); w += 4;
    memcpy(w, p->thresh_pk33, 33); w += 33;
    memcpy(w, p->hostpubkeys33, 33 * (size_t)p->n); w += 33 * (size_t)p->n;
    memcpy(w, p->pubshares33, 33 * (size_t)p->n); w += 33 * (size_t)p->n;
    secp256k1_write_be32(w, p->r); w += 4;
    for (i = 0; i < p->r; i++) {
        secp256k1_write_be32(w, p->recipient_ids[i]); w += 4;
    }
    memcpy(w, p->refresh_id32, 32);
}

static int secp256k1_frost_refresh_params_build(const secp256k1_context *ctx, secp256k1_frost_refresh_params_internal *p, const unsigned char *thresh_pk33, const unsigned char *hostpubkeys33, const unsigned char *pubshares33, size_t n, uint32_t t, uint32_t generation, const uint32_t *recipient_ids, size_t r, const unsigned char *refresh_id32) {
    unsigned char ser[12 + 33 + 66 * SECP256K1_FROST_REFRESH_N_MAX + 4 + 4 * SECP256K1_FROST_REFRESH_N_MAX + 32];
    secp256k1_sha256 sha;
    secp256k1_ge ge;
    size_t i;

    memset(p, 0, sizeof(*p));
    /* t >= 2: with t = 1 there is no non-constant coefficient, so there is
     * nothing to refresh. */
    if (n < 2 || n > SECP256K1_FROST_REFRESH_N_MAX || t < 2 || t > n || r < t || r > n) {
        return 0;
    }
    if (!secp256k1_chilldkg_point_load(&ge, thresh_pk33) || secp256k1_ge_is_infinity(&ge)) {
        return 0;
    }
    /* The same host key rules ChillDKG applies: valid, not infinity, distinct. */
    if (!secp256k1_chilldkg_params_validate(hostpubkeys33, n, t)) {
        return 0;
    }
    for (i = 0; i < n; i++) {
        if (!secp256k1_chilldkg_point_load(&ge, pubshares33 + 33 * i) || secp256k1_ge_is_infinity(&ge)) {
            return 0;
        }
    }
    for (i = 0; i < r; i++) {
        if (recipient_ids[i] >= n || (i > 0 && recipient_ids[i] <= recipient_ids[i - 1])) {
            return 0;
        }
    }

    memcpy(p->magic, secp256k1_frost_refresh_params_magic, 4);
    p->n = (uint32_t)n;
    p->t = t;
    p->generation = generation;
    p->r = (uint32_t)r;
    memcpy(p->thresh_pk33, thresh_pk33, 33);
    memcpy(p->hostpubkeys33, hostpubkeys33, 33 * n);
    memcpy(p->pubshares33, pubshares33, 33 * n);
    memcpy(p->recipient_ids, recipient_ids, sizeof(uint32_t) * r);
    memcpy(p->refresh_id32, refresh_id32, 32);

    secp256k1_frost_refresh_params_ser(ser, p);
    secp256k1_frost_refresh_sha256_tagged(secp256k1_get_hash_context(ctx), &sha, "FROST refresh/params");
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, ser, secp256k1_frost_refresh_params_ser_len(n, r));
    secp256k1_sha256_finalize(secp256k1_get_hash_context(ctx), &sha, p->params_hash32);
    return 1;
}

static int secp256k1_frost_refresh_params_load(secp256k1_frost_refresh_params_internal *p, const secp256k1_frost_refresh_params *params) {
    memcpy(p, params->data, sizeof(*p));
    return secp256k1_memcmp_var(p->magic, secp256k1_frost_refresh_params_magic, 4) == 0;
}

/* The position of id in the recipient list, or -1. */
static int secp256k1_frost_refresh_position(const secp256k1_frost_refresh_params_internal *p, uint32_t id) {
    uint32_t i;
    for (i = 0; i < p->r; i++) {
        if (p->recipient_ids[i] == id) {
            return (int)i;
        }
    }
    return -1;
}

/* The recipients' host public keys, in recipient order: the encryption keys
 * and the keys the certificate is checked against. */
static void secp256k1_frost_refresh_recipient_keys(unsigned char *out33, const secp256k1_frost_refresh_params_internal *p) {
    uint32_t i;
    for (i = 0; i < p->r; i++) {
        memcpy(out33 + 33 * i, p->hostpubkeys33 + 33 * (size_t)p->recipient_ids[i], 33);
    }
}

/* Whether hostseckey32 is the secret key of participant id's host key. */
static int secp256k1_frost_refresh_host_matches(const secp256k1_context *ctx, const unsigned char *hostseckey32, const secp256k1_frost_refresh_params_internal *p, uint32_t id) {
    unsigned char hostpubkey33[33];
    if (!secp256k1_chilldkg_hostpubkey_gen(ctx, hostpubkey33, hostseckey32)) {
        return 0;
    }
    return secp256k1_memcmp_var(hostpubkey33, p->hostpubkeys33 + 33 * (size_t)id, 33) == 0;
}

/* ---- lengths ------------------------------------------------------------ */

size_t secp256k1_frost_refresh_params_serialized_len(size_t n_participants, size_t n_recipients) {
    return secp256k1_frost_refresh_params_ser_len(n_participants, n_recipients);
}

size_t secp256k1_frost_refresh_participant_msg1_len(size_t n_recipients, uint32_t threshold) {
    return 33 * ((size_t)threshold - 1) + 33 + 32 * n_recipients;
}

size_t secp256k1_frost_refresh_coordinator_msg1_len(size_t n_recipients, uint32_t threshold) {
    return 33 * ((size_t)threshold - 1) + 33 * n_recipients + 32 * n_recipients;
}

size_t secp256k1_frost_refresh_participant_msg2_len(void) {
    return 64;
}

size_t secp256k1_frost_refresh_coordinator_msg2_len(size_t n_recipients) {
    return 64 * n_recipients;
}

size_t secp256k1_frost_refresh_recovery_data_len(size_t n_participants, size_t n_recipients, uint32_t threshold) {
    return secp256k1_frost_refresh_params_ser_len(n_participants, n_recipients)
        + secp256k1_frost_refresh_coordinator_msg1_len(n_recipients, threshold)
        + secp256k1_frost_refresh_coordinator_msg2_len(n_recipients);
}

/* ---- public parameter functions ---------------------------------------- */

int secp256k1_frost_refresh_params_init(const secp256k1_context *ctx, secp256k1_frost_refresh_params *params, const unsigned char *thresh_pk33, const unsigned char *hostpubkeys33, const unsigned char *pubshares33, size_t n_participants, uint32_t threshold, uint32_t generation, const uint32_t *recipient_ids, size_t n_recipients, const unsigned char *refresh_id32) {
    secp256k1_frost_refresh_params_internal p;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(params != NULL);
    memset(params, 0, sizeof(*params));
    ARG_CHECK(thresh_pk33 != NULL);
    ARG_CHECK(hostpubkeys33 != NULL);
    ARG_CHECK(pubshares33 != NULL);
    ARG_CHECK(recipient_ids != NULL);
    ARG_CHECK(refresh_id32 != NULL);

    if (!secp256k1_frost_refresh_params_build(ctx, &p, thresh_pk33, hostpubkeys33, pubshares33, n_participants, threshold, generation, recipient_ids, n_recipients, refresh_id32)) {
        return 0;
    }
    memcpy(params->data, &p, sizeof(p));
    return 1;
}

int secp256k1_frost_refresh_params_hash(const secp256k1_context *ctx, unsigned char *hash32, const secp256k1_frost_refresh_params *params) {
    secp256k1_frost_refresh_params_internal p;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(hash32 != NULL);
    ARG_CHECK(params != NULL);
    if (!secp256k1_frost_refresh_params_load(&p, params)) {
        return 0;
    }
    memcpy(hash32, p.params_hash32, 32);
    return 1;
}

int secp256k1_frost_refresh_params_serialize(const secp256k1_context *ctx, unsigned char *out, const secp256k1_frost_refresh_params *params) {
    secp256k1_frost_refresh_params_internal p;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out != NULL);
    ARG_CHECK(params != NULL);
    if (!secp256k1_frost_refresh_params_load(&p, params)) {
        return 0;
    }
    secp256k1_frost_refresh_params_ser(out, &p);
    return 1;
}

/* ---- round 1 ------------------------------------------------------------ */

int secp256k1_frost_refresh_participant_step1(const secp256k1_context *ctx, unsigned char *pmsg1, const unsigned char *hostseckey32, const secp256k1_frost_refresh_params *params, uint32_t participant_id, const unsigned char *random32) {
    secp256k1_frost_refresh_params_internal p;
    const secp256k1_hash_ctx *hash_ctx;
    unsigned char enckeys33[33 * SECP256K1_FROST_REFRESH_N_MAX];
    unsigned char seed32[32];
    unsigned char hash32[32];
    unsigned char buf[4];
    unsigned char pubnonce33[33];
    secp256k1_scalar coeffs[SECP256K1_FROST_REFRESH_N_MAX];
    secp256k1_scalar plaintexts[SECP256K1_FROST_REFRESH_N_MAX];
    secp256k1_scalar ciphertexts[SECP256K1_FROST_REFRESH_N_MAX];
    secp256k1_scalar secnonce;
    secp256k1_ge coms[SECP256K1_FROST_REFRESH_N_MAX];
    secp256k1_gej pubnoncej;
    secp256k1_ge pubnonce;
    secp256k1_sha256 sha;
    size_t m, j, len;
    int pos, overflow, random_is_zero, ok = 1;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(pmsg1 != NULL);
    ARG_CHECK(hostseckey32 != NULL);
    ARG_CHECK(params != NULL);
    ARG_CHECK(random32 != NULL);
    hash_ctx = secp256k1_get_hash_context(ctx);

    if (!secp256k1_frost_refresh_params_load(&p, params)) {
        return 0;
    }
    len = secp256k1_frost_refresh_participant_msg1_len(p.r, p.t);
    memset(pmsg1, 0, len);
    pos = secp256k1_frost_refresh_position(&p, participant_id);
    /* The randomness is secret, so it is compared in constant time and only
     * the verdict is declassified: all-zero randomness is a broken RNG. */
    random_is_zero = secp256k1_is_zero_array(random32, 32);
    secp256k1_declassify(ctx, &random_is_zero, sizeof(random_is_zero));
    if (pos < 0 || random_is_zero || !secp256k1_frost_refresh_host_matches(ctx, hostseckey32, &p, participant_id)) {
        return 0;
    }

    /* Everything this dealer derives comes from one seed, which binds the host
     * secret key, the fresh randomness and the session. The encryption nonce
     * is derived from the same seed as the coefficients, so two different
     * polynomials are never encrypted under the same pads. */
    secp256k1_frost_refresh_sha256_tagged(hash_ctx, &sha, "FROST refresh/seed");
    secp256k1_sha256_write(hash_ctx, &sha, hostseckey32, 32);
    secp256k1_sha256_write(hash_ctx, &sha, random32, 32);
    secp256k1_sha256_write(hash_ctx, &sha, p.params_hash32, 32);
    secp256k1_sha256_finalize(hash_ctx, &sha, seed32);

    /* coeffs[0] is the constant term, and it is zero: that is the refresh. */
    secp256k1_scalar_set_int(&coeffs[0], 0);
    for (m = 1; m < p.t; m++) {
        secp256k1_frost_refresh_sha256_tagged(hash_ctx, &sha, "FROST refresh/coeffs");
        secp256k1_sha256_write(hash_ctx, &sha, seed32, 32);
        secp256k1_write_be32(buf, (uint32_t)m);
        secp256k1_sha256_write(hash_ctx, &sha, buf, 4);
        secp256k1_sha256_finalize(hash_ctx, &sha, hash32);
        secp256k1_scalar_set_b32(&coeffs[m], hash32, &overflow);
        ok &= !overflow & !secp256k1_scalar_is_zero(&coeffs[m]);
    }
    secp256k1_frost_refresh_sha256_tagged(hash_ctx, &sha, "FROST refresh/secnonce");
    secp256k1_sha256_write(hash_ctx, &sha, seed32, 32);
    secp256k1_sha256_finalize(hash_ctx, &sha, hash32);
    secp256k1_scalar_set_b32(&secnonce, hash32, &overflow);
    ok &= !overflow & !secp256k1_scalar_is_zero(&secnonce);
    secp256k1_sha256_clear(&sha);
    /* Whether a hash landed outside the group order is negligible and does not
     * depend on anything an attacker can see. */
    secp256k1_declassify(ctx, &ok, sizeof(ok));
    if (!ok) {
        goto cleanup;
    }

    /* Commitments to the t-1 non-constant coefficients. The constant term's
     * commitment would be the point at infinity, and is not sent. */
    secp256k1_chilldkg_vss_commit(ctx, coms, coeffs + 1, p.t - 1);
    for (m = 0; m + 1 < p.t; m++) {
        secp256k1_chilldkg_point_save(pmsg1 + 33 * m, &coms[m]);
    }

    secp256k1_ecmult_gen_gej(&ctx->ecmult_gen_ctx, &pubnoncej, &secnonce);
    secp256k1_ge_set_gej(&pubnonce, &pubnoncej);
    secp256k1_declassify(ctx, &pubnonce, sizeof(pubnonce));
    secp256k1_chilldkg_point_save(pubnonce33, &pubnonce);
    memcpy(pmsg1 + 33 * (p.t - 1), pubnonce33, 33);

    /* delta(x_j) for every recipient, encrypted to its host key. */
    for (j = 0; j < p.r; j++) {
        secp256k1_chilldkg_vss_secshare_for(&plaintexts[j], coeffs, p.t, p.recipient_ids[j]);
    }
    secp256k1_frost_refresh_recipient_keys(enckeys33, &p);
    if (!secp256k1_chilldkg_encpedpop_encrypt_multi(ctx, ciphertexts, &secnonce, pubnonce33, hostseckey32, enckeys33, p.params_hash32, 32, (uint32_t)pos, plaintexts, p.r)) {
        ok = 0;
        goto cleanup;
    }
    for (j = 0; j < p.r; j++) {
        secp256k1_scalar_get_b32(pmsg1 + 33 * p.t + 32 * j, &ciphertexts[j]);
    }

cleanup:
    if (!ok) {
        memset(pmsg1, 0, len);
    }
    for (m = 0; m < p.t; m++) {
        secp256k1_scalar_clear(&coeffs[m]);
    }
    for (j = 0; j < p.r; j++) {
        secp256k1_scalar_clear(&plaintexts[j]);
    }
    secp256k1_scalar_clear(&secnonce);
    secp256k1_gej_clear(&pubnoncej);
    secp256k1_memclear_explicit(seed32, sizeof(seed32));
    secp256k1_memclear_explicit(hash32, sizeof(hash32));
    return ok;
}

/* ---- coordinator round 1 ------------------------------------------------ */

secp256k1_chilldkg_fault secp256k1_frost_refresh_coordinator_step1(const secp256k1_context *ctx, unsigned char *cmsg1, uint32_t *fault_index, const unsigned char *const *pmsgs1, const secp256k1_frost_refresh_params *params) {
    secp256k1_frost_refresh_params_internal p;
    secp256k1_gej sum_coms[SECP256K1_FROST_REFRESH_N_MAX];
    secp256k1_scalar sum_cts[SECP256K1_FROST_REFRESH_N_MAX];
    secp256k1_ge ge;
    size_t i, j, m, tm1;

    VERIFY_CHECK(ctx != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(cmsg1 != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(fault_index != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(pmsgs1 != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(params != NULL);
    *fault_index = 0;

    if (!secp256k1_frost_refresh_params_load(&p, params)) {
        return SECP256K1_CHILLDKG_INVALID_INPUT;
    }
    memset(cmsg1, 0, secp256k1_frost_refresh_coordinator_msg1_len(p.r, p.t));
    tm1 = p.t - 1;
    for (m = 0; m < tm1; m++) {
        secp256k1_gej_set_infinity(&sum_coms[m]);
    }
    for (j = 0; j < p.r; j++) {
        secp256k1_scalar_set_int(&sum_cts[j], 0);
    }

    for (i = 0; i < p.r; i++) {
        const unsigned char *pmsg = pmsgs1[i];
        SECP256K1_CHILLDKG_ARG_CHECK(pmsg != NULL);
        for (m = 0; m < tm1; m++) {
            if (!secp256k1_chilldkg_point_load(&ge, pmsg + 33 * m)) {
                *fault_index = (uint32_t)i;
                return SECP256K1_CHILLDKG_FAULTY_PARTICIPANT;
            }
            secp256k1_gej_add_ge_var(&sum_coms[m], &sum_coms[m], &ge, NULL);
        }
        if (!secp256k1_chilldkg_point_load(&ge, pmsg + 33 * tm1) || secp256k1_ge_is_infinity(&ge)) {
            *fault_index = (uint32_t)i;
            return SECP256K1_CHILLDKG_FAULTY_PARTICIPANT;
        }
        memcpy(cmsg1 + 33 * tm1 + 33 * i, pmsg + 33 * tm1, 33);
        for (j = 0; j < p.r; j++) {
            secp256k1_scalar ct;
            int overflow;
            secp256k1_scalar_set_b32(&ct, pmsg + 33 * p.t + 32 * j, &overflow);
            if (overflow) {
                *fault_index = (uint32_t)i;
                return SECP256K1_CHILLDKG_FAULTY_PARTICIPANT;
            }
            secp256k1_scalar_add(&sum_cts[j], &sum_cts[j], &ct);
        }
    }

    for (m = 0; m < tm1; m++) {
        secp256k1_ge_set_gej_var(&ge, &sum_coms[m]);
        secp256k1_chilldkg_point_save(cmsg1 + 33 * m, &ge);
    }
    for (j = 0; j < p.r; j++) {
        secp256k1_scalar_get_b32(cmsg1 + 33 * tm1 + 33 * p.r + 32 * j, &sum_cts[j]);
    }
    return SECP256K1_CHILLDKG_OK;
}

/* ---- the shared core of round 2 and recovery ---------------------------- */

/* Parses the summed commitments of cmsg1 into coms_full, with the constant
 * term's commitment (infinity) at index 0, so that the chilldkg VSS helpers
 * evaluate delta itself. Returns 0 on a malformed point. */
static int secp256k1_frost_refresh_load_coms(secp256k1_ge *coms_full, const secp256k1_frost_refresh_params_internal *p, const unsigned char *cmsg1) {
    size_t m;
    secp256k1_ge_set_infinity(&coms_full[0]);
    for (m = 1; m < p->t; m++) {
        if (!secp256k1_chilldkg_point_load(&coms_full[m], cmsg1 + 33 * (m - 1))) {
            return 0;
        }
    }
    return 1;
}

/* The new public-share table: P'_k = P_k + delta(x_k)*G, every k. Returns 0 if
 * any entry lands on infinity, which the coordinator could force. */
static int secp256k1_frost_refresh_new_pubshares(unsigned char *new_pubshares33, const secp256k1_frost_refresh_params_internal *p, const secp256k1_ge *coms_full) {
    uint32_t k;
    for (k = 0; k < p->n; k++) {
        secp256k1_gej d, sum;
        secp256k1_ge old, out;
        secp256k1_chilldkg_vss_pubshare(&d, coms_full, p->t, k);
        if (!secp256k1_chilldkg_point_load(&old, p->pubshares33 + 33 * (size_t)k)) {
            return 0;
        }
        secp256k1_gej_add_ge_var(&sum, &d, &old, NULL);
        secp256k1_ge_set_gej_var(&out, &sum);
        if (secp256k1_ge_is_infinity(&out)) {
            return 0;
        }
        secp256k1_chilldkg_point_save(new_pubshares33 + 33 * (size_t)k, &out);
    }
    return 1;
}

/* Decrypts what recipient id was dealt, checks it against the commitments,
 * and writes the new secret share and table. */
static secp256k1_chilldkg_fault secp256k1_frost_refresh_apply(const secp256k1_context *ctx, unsigned char *new_secshare32, unsigned char *new_pubshares33, uint32_t *fault_index, const unsigned char *hostseckey32, const unsigned char *secshare32, const secp256k1_frost_refresh_params_internal *p, uint32_t id, const unsigned char *cmsg1) {
    unsigned char enckeys33[33 * SECP256K1_FROST_REFRESH_N_MAX];
    secp256k1_ge coms_full[SECP256K1_FROST_REFRESH_N_MAX];
    secp256k1_scalar s, d, sum_ct;
    secp256k1_gej expectedj;
    secp256k1_ge expected, mine;
    secp256k1_chilldkg_fault fault;
    size_t tm1 = p->t - 1;
    int pos, overflow;

    pos = secp256k1_frost_refresh_position(p, id);
    if (pos < 0 || !secp256k1_frost_refresh_host_matches(ctx, hostseckey32, p, id)) {
        return SECP256K1_CHILLDKG_INVALID_INPUT;
    }
    secp256k1_scalar_set_b32(&s, secshare32, &overflow);
    secp256k1_declassify(ctx, &overflow, sizeof(overflow));
    if (overflow || !secp256k1_chilldkg_point_load(&mine, p->pubshares33 + 33 * (size_t)id)
        || !secp256k1_chilldkg_vss_verify_secshare(ctx, &s, &mine)) {
        /* The share is not this participant's share of the generation being
         * refreshed: a caller error, not anybody's fault. */
        secp256k1_scalar_clear(&s);
        return SECP256K1_CHILLDKG_INVALID_INPUT;
    }

    if (!secp256k1_frost_refresh_load_coms(coms_full, p, cmsg1)) {
        secp256k1_scalar_clear(&s);
        return SECP256K1_CHILLDKG_FAULTY_COORDINATOR;
    }
    secp256k1_scalar_set_b32(&sum_ct, cmsg1 + 33 * tm1 + 33 * p->r + 32 * (size_t)pos, &overflow);
    if (overflow) {
        secp256k1_scalar_clear(&s);
        return SECP256K1_CHILLDKG_FAULTY_COORDINATOR;
    }

    secp256k1_frost_refresh_recipient_keys(enckeys33, p);
    fault = secp256k1_chilldkg_encpedpop_decrypt_sum(ctx, &d, fault_index, hostseckey32, enckeys33 + 33 * (size_t)pos, cmsg1 + 33 * tm1, p->params_hash32, 32, (uint32_t)pos, &sum_ct, p->r);
    if (fault != SECP256K1_CHILLDKG_OK) {
        secp256k1_scalar_clear(&s);
        return fault;
    }

    /* Feldman: what was dealt to us has to be what the commitments say. */
    secp256k1_chilldkg_vss_pubshare(&expectedj, coms_full, p->t, id);
    secp256k1_ge_set_gej_var(&expected, &expectedj);
    if (!secp256k1_chilldkg_vss_verify_secshare(ctx, &d, &expected)) {
        secp256k1_scalar_clear(&s);
        secp256k1_scalar_clear(&d);
        return SECP256K1_CHILLDKG_UNKNOWN_FAULTY_PARTICIPANT_OR_COORDINATOR;
    }

    if (!secp256k1_frost_refresh_new_pubshares(new_pubshares33, p, coms_full)) {
        secp256k1_scalar_clear(&s);
        secp256k1_scalar_clear(&d);
        return SECP256K1_CHILLDKG_UNKNOWN_FAULTY_PARTICIPANT_OR_COORDINATOR;
    }

    secp256k1_scalar_add(&s, &s, &d);
    secp256k1_chilldkg_point_load(&mine, new_pubshares33 + 33 * (size_t)id);
    /* Follows from the two checks above; kept because it is the property
     * everything after this rests on. */
    if (!secp256k1_chilldkg_vss_verify_secshare(ctx, &s, &mine)) {
        secp256k1_scalar_clear(&s);
        secp256k1_scalar_clear(&d);
        return SECP256K1_CHILLDKG_UNKNOWN_FAULTY_PARTICIPANT_OR_COORDINATOR;
    }
    secp256k1_scalar_get_b32(new_secshare32, &s);
    secp256k1_scalar_clear(&s);
    secp256k1_scalar_clear(&d);
    return SECP256K1_CHILLDKG_OK;
}

/* eq_input = pad33("FROST refresh/eq_input") || params_hash || cmsg1. */
static size_t secp256k1_frost_refresh_eq_input(unsigned char *out, const secp256k1_frost_refresh_params_internal *p, const unsigned char *cmsg1) {
    size_t cmsg1_len = secp256k1_frost_refresh_coordinator_msg1_len(p->r, p->t);
    secp256k1_chilldkg_pad33(out, SECP256K1_FROST_REFRESH_EQ_TAG);
    memcpy(out + 33, p->params_hash32, 32);
    memcpy(out + 65, cmsg1, cmsg1_len);
    return 65 + cmsg1_len;
}

#define SECP256K1_FROST_REFRESH_MAX_EQ_INPUT_LEN (65 + 33 * SECP256K1_FROST_REFRESH_N_MAX + 65 * SECP256K1_FROST_REFRESH_N_MAX)

/* ---- round 2 ------------------------------------------------------------ */

secp256k1_chilldkg_fault secp256k1_frost_refresh_participant_step2(const secp256k1_context *ctx, unsigned char *new_secshare32, unsigned char *new_pubshares33, unsigned char *sig64, uint32_t *fault_index, const unsigned char *hostseckey32, const unsigned char *secshare32, const secp256k1_frost_refresh_params *params, uint32_t participant_id, const unsigned char *cmsg1, const unsigned char *aux_rand32) {
    secp256k1_frost_refresh_params_internal p;
    unsigned char eq_input[SECP256K1_FROST_REFRESH_MAX_EQ_INPUT_LEN];
    secp256k1_chilldkg_fault fault;
    size_t eq_len;

    VERIFY_CHECK(ctx != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    SECP256K1_CHILLDKG_ARG_CHECK(new_secshare32 != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(new_pubshares33 != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(sig64 != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(fault_index != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(hostseckey32 != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(secshare32 != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(params != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(cmsg1 != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(aux_rand32 != NULL);
    memset(new_secshare32, 0, 32);
    memset(sig64, 0, 64);
    *fault_index = 0;

    if (!secp256k1_frost_refresh_params_load(&p, params)) {
        return SECP256K1_CHILLDKG_INVALID_INPUT;
    }
    memset(new_pubshares33, 0, 33 * (size_t)p.n);

    fault = secp256k1_frost_refresh_apply(ctx, new_secshare32, new_pubshares33, fault_index, hostseckey32, secshare32, &p, participant_id, cmsg1);
    if (fault != SECP256K1_CHILLDKG_OK) {
        memset(new_secshare32, 0, 32);
        memset(new_pubshares33, 0, 33 * (size_t)p.n);
        return fault;
    }

    eq_len = secp256k1_frost_refresh_eq_input(eq_input, &p, cmsg1);
    if (!secp256k1_chilldkg_certeq_participant_step(ctx, sig64, hostseckey32, (uint32_t)secp256k1_frost_refresh_position(&p, participant_id), eq_input, eq_len, aux_rand32)) {
        secp256k1_memclear_explicit(new_secshare32, 32);
        memset(new_pubshares33, 0, 33 * (size_t)p.n);
        return SECP256K1_CHILLDKG_INVALID_INPUT;
    }
    return SECP256K1_CHILLDKG_OK;
}

/* ---- certificate --------------------------------------------------------- */

static int secp256k1_frost_refresh_verify_cert(const secp256k1_context *ctx, const secp256k1_frost_refresh_params_internal *p, const unsigned char *cmsg1, const unsigned char *cert, uint32_t *fault_index) {
    unsigned char eq_input[SECP256K1_FROST_REFRESH_MAX_EQ_INPUT_LEN];
    unsigned char keys33[33 * SECP256K1_FROST_REFRESH_N_MAX];
    size_t eq_len = secp256k1_frost_refresh_eq_input(eq_input, p, cmsg1);
    secp256k1_frost_refresh_recipient_keys(keys33, p);
    return secp256k1_chilldkg_certeq_verify(ctx, keys33, p->r, eq_input, eq_len, cert, fault_index);
}

secp256k1_chilldkg_fault secp256k1_frost_refresh_coordinator_finalize(const secp256k1_context *ctx, unsigned char *cmsg2, uint32_t *fault_index, const secp256k1_frost_refresh_params *params, const unsigned char *cmsg1, const unsigned char *const *pmsgs2) {
    secp256k1_frost_refresh_params_internal p;
    size_t i;

    VERIFY_CHECK(ctx != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(cmsg2 != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(fault_index != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(params != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(cmsg1 != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(pmsgs2 != NULL);
    *fault_index = 0;

    if (!secp256k1_frost_refresh_params_load(&p, params)) {
        return SECP256K1_CHILLDKG_INVALID_INPUT;
    }
    for (i = 0; i < p.r; i++) {
        SECP256K1_CHILLDKG_ARG_CHECK(pmsgs2[i] != NULL);
        memcpy(cmsg2 + 64 * i, pmsgs2[i], 64);
    }
    if (!secp256k1_frost_refresh_verify_cert(ctx, &p, cmsg1, cmsg2, fault_index)) {
        memset(cmsg2, 0, 64 * (size_t)p.r);
        return SECP256K1_CHILLDKG_FAULTY_PARTICIPANT;
    }
    return SECP256K1_CHILLDKG_OK;
}

secp256k1_chilldkg_fault secp256k1_frost_refresh_participant_finalize(const secp256k1_context *ctx, unsigned char *recovery, uint32_t *fault_index, const secp256k1_frost_refresh_params *params, const unsigned char *cmsg1, const unsigned char *cmsg2) {
    secp256k1_frost_refresh_params_internal p;
    size_t ser_len, cmsg1_len;

    VERIFY_CHECK(ctx != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(recovery != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(fault_index != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(params != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(cmsg1 != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(cmsg2 != NULL);
    *fault_index = 0;

    if (!secp256k1_frost_refresh_params_load(&p, params)) {
        return SECP256K1_CHILLDKG_INVALID_INPUT;
    }
    ser_len = secp256k1_frost_refresh_params_ser_len(p.n, p.r);
    cmsg1_len = secp256k1_frost_refresh_coordinator_msg1_len(p.r, p.t);
    memset(recovery, 0, ser_len + cmsg1_len + 64 * (size_t)p.r);
    if (!secp256k1_frost_refresh_verify_cert(ctx, &p, cmsg1, cmsg2, fault_index)) {
        return SECP256K1_CHILLDKG_FAULTY_PARTICIPANT_OR_COORDINATOR;
    }
    secp256k1_frost_refresh_params_ser(recovery, &p);
    memcpy(recovery + ser_len, cmsg1, cmsg1_len);
    memcpy(recovery + ser_len + cmsg1_len, cmsg2, 64 * (size_t)p.r);
    return SECP256K1_CHILLDKG_OK;
}

/* ---- recovery ------------------------------------------------------------ */

/* Parses and certifies recovery data. On success p holds the parameters and
 * *cmsg1 points into recovery. */
/* Parses serialized parameters from the front of in, validating them as
 * params_init does. On success *ser_len is how many bytes they took. */
static int secp256k1_frost_refresh_params_parse_prefix(const secp256k1_context *ctx, secp256k1_frost_refresh_params_internal *p, size_t *ser_len, const unsigned char *in, size_t in_len) {
    uint32_t ids[SECP256K1_FROST_REFRESH_N_MAX];
    uint32_t n, t, generation, nr, i;

    if (in_len < 12) {
        return 0;
    }
    n = secp256k1_read_be32(in);
    t = secp256k1_read_be32(in + 4);
    generation = secp256k1_read_be32(in + 8);
    if (n < 2 || n > SECP256K1_FROST_REFRESH_N_MAX || t < 2 || t > n) {
        return 0;
    }
    if (in_len < 12 + 33 + 66 * (size_t)n + 4) {
        return 0;
    }
    nr = secp256k1_read_be32(in + 12 + 33 + 66 * (size_t)n);
    if (nr < t || nr > n) {
        return 0;
    }
    *ser_len = secp256k1_frost_refresh_params_ser_len(n, nr);
    if (in_len < *ser_len) {
        return 0;
    }
    for (i = 0; i < nr; i++) {
        ids[i] = secp256k1_read_be32(in + 12 + 33 + 66 * (size_t)n + 4 + 4 * (size_t)i);
    }
    return secp256k1_frost_refresh_params_build(ctx, p, in + 12, in + 12 + 33, in + 12 + 33 + 33 * (size_t)n, n, t, generation, ids, nr, in + *ser_len - 32);
}

static int secp256k1_frost_refresh_recovery_load(const secp256k1_context *ctx, secp256k1_frost_refresh_params_internal *p, const unsigned char **cmsg1, const unsigned char *recovery, size_t recovery_len) {
    size_t ser_len, cmsg1_len;
    uint32_t fault_index;

    if (!secp256k1_frost_refresh_params_parse_prefix(ctx, p, &ser_len, recovery, recovery_len)) {
        return 0;
    }
    cmsg1_len = secp256k1_frost_refresh_coordinator_msg1_len(p->r, p->t);
    if (recovery_len != ser_len + cmsg1_len + 64 * (size_t)p->r) {
        return 0;
    }
    *cmsg1 = recovery + ser_len;
    return secp256k1_frost_refresh_verify_cert(ctx, p, *cmsg1, recovery + ser_len + cmsg1_len, &fault_index);
}

int secp256k1_frost_refresh_params_parse(const secp256k1_context *ctx, secp256k1_frost_refresh_params *params, const unsigned char *in, size_t in_len) {
    secp256k1_frost_refresh_params_internal p;
    size_t ser_len;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(params != NULL);
    memset(params, 0, sizeof(*params));
    ARG_CHECK(in != NULL);
    if (!secp256k1_frost_refresh_params_parse_prefix(ctx, &p, &ser_len, in, in_len) || ser_len != in_len) {
        return 0;
    }
    memcpy(params->data, &p, sizeof(p));
    return 1;
}

secp256k1_chilldkg_fault secp256k1_frost_refresh_participant_recover(const secp256k1_context *ctx, unsigned char *new_secshare32, unsigned char *new_pubshares33, uint32_t *participant_id, const unsigned char *hostseckey32, const unsigned char *secshare32, const unsigned char *recovery, size_t recovery_len) {
    secp256k1_frost_refresh_params_internal p;
    const unsigned char *cmsg1;
    unsigned char hostpubkey33[33];
    secp256k1_chilldkg_fault fault;
    uint32_t i, fault_index;

    VERIFY_CHECK(ctx != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    SECP256K1_CHILLDKG_ARG_CHECK(new_secshare32 != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(new_pubshares33 != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(participant_id != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(hostseckey32 != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(secshare32 != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(recovery != NULL);
    memset(new_secshare32, 0, 32);
    *participant_id = 0;

    if (!secp256k1_frost_refresh_recovery_load(ctx, &p, &cmsg1, recovery, recovery_len)) {
        return SECP256K1_CHILLDKG_INVALID_INPUT;
    }
    memset(new_pubshares33, 0, 33 * (size_t)p.n);
    if (!secp256k1_chilldkg_hostpubkey_gen(ctx, hostpubkey33, hostseckey32)) {
        return SECP256K1_CHILLDKG_INVALID_INPUT;
    }
    for (i = 0; i < p.n; i++) {
        if (secp256k1_memcmp_var(hostpubkey33, p.hostpubkeys33 + 33 * (size_t)i, 33) == 0) {
            break;
        }
    }
    if (i == p.n) {
        return SECP256K1_CHILLDKG_INVALID_INPUT;
    }
    fault = secp256k1_frost_refresh_apply(ctx, new_secshare32, new_pubshares33, &fault_index, hostseckey32, secshare32, &p, i, cmsg1);
    if (fault != SECP256K1_CHILLDKG_OK) {
        /* The data is certified, so every recipient checked it: a failure here
         * means the inputs are not what this participant held. */
        memset(new_secshare32, 0, 32);
        memset(new_pubshares33, 0, 33 * (size_t)p.n);
        return SECP256K1_CHILLDKG_INVALID_INPUT;
    }
    *participant_id = i;
    return SECP256K1_CHILLDKG_OK;
}

secp256k1_chilldkg_fault secp256k1_frost_refresh_public_recover(const secp256k1_context *ctx, secp256k1_frost_refresh_params *params, unsigned char *new_pubshares33, const unsigned char *recovery, size_t recovery_len) {
    secp256k1_frost_refresh_params_internal p;
    secp256k1_ge coms_full[SECP256K1_FROST_REFRESH_N_MAX];
    const unsigned char *cmsg1;

    VERIFY_CHECK(ctx != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(new_pubshares33 != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(recovery != NULL);
    if (params != NULL) {
        memset(params, 0, sizeof(*params));
    }

    if (!secp256k1_frost_refresh_recovery_load(ctx, &p, &cmsg1, recovery, recovery_len)) {
        return SECP256K1_CHILLDKG_INVALID_INPUT;
    }
    if (!secp256k1_frost_refresh_load_coms(coms_full, &p, cmsg1) || !secp256k1_frost_refresh_new_pubshares(new_pubshares33, &p, coms_full)) {
        memset(new_pubshares33, 0, 33 * (size_t)p.n);
        return SECP256K1_CHILLDKG_INVALID_INPUT;
    }
    if (params != NULL) {
        memcpy(params->data, &p, sizeof(p));
    }
    return SECP256K1_CHILLDKG_OK;
}

#endif /* SECP256K1_MODULE_FROST_REFRESH_MAIN_H */
