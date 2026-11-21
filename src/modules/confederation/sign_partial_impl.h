/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_CONFEDERATION_SIGN_PARTIAL_IMPL_H
#define SECP256K1_MODULE_CONFEDERATION_SIGN_PARTIAL_IMPL_H

#include "sign.h"
#include "../../eckey.h"
#include "../../hash.h"
#include "../../util.h"

typedef struct {
    secp256k1_frost_session_internal frost;
    secp256k1_ge nonces[2 * SECP256K1_CONFEDERATION_MAX_ROLES];
    secp256k1_ge group_nonces[2 * SECP256K1_CONFEDERATION_MAX_GROUPS];
    secp256k1_ge outer_nonces[2];
} secp256k1_confederation_sign_values;

static int secp256k1_confederation_sign_compute_values(const secp256k1_context *ctx, secp256k1_confederation_sign_values *out, const secp256k1_confederation_sign_session_internal *session, const secp256k1_confederation_rpd *rpd, const secp256k1_confederation_ksd *ksd, const unsigned char *d_sign, size_t d_sign_len, const unsigned char *nonce_transcript, size_t nonce_transcript_len, const unsigned char *message32) {
    secp256k1_gej group_acc[2 * SECP256K1_CONFEDERATION_MAX_GROUPS];
    secp256k1_gej outer_acc[2];
    secp256k1_gej effectivej;
    secp256k1_ge effective;
    secp256k1_sha256 sha;
    unsigned char q32[32], hash32[32];
    uint32_t offset = 0;
    uint32_t i, j, g;
    int pk_odd;
    if (!secp256k1_confederation_d_sign_check(ctx, session, rpd, ksd, d_sign, d_sign_len)
            || !secp256k1_confederation_nonce_transcript_parse(ctx, out->nonces, session, nonce_transcript, nonce_transcript_len)) {
        return 0;
    }
    for (i = 0; i < 2 * session->outer_count; i++) {
        secp256k1_gej_set_infinity(&group_acc[i]);
    }
    secp256k1_gej_set_infinity(&outer_acc[0]);
    secp256k1_gej_set_infinity(&outer_acc[1]);
    for (g = 0; g < session->outer_count; g++) {
        for (j = 0; j < session->inner_counts[g]; j++) {
            i = offset + j;
            secp256k1_gej_add_ge_var(&group_acc[2 * g], &group_acc[2 * g], &out->nonces[2 * i], NULL);
            secp256k1_gej_add_ge_var(&group_acc[2 * g + 1], &group_acc[2 * g + 1], &out->nonces[2 * i + 1], NULL);
        }
        secp256k1_ge_set_gej_var(&out->group_nonces[2 * g], &group_acc[2 * g]);
        secp256k1_ge_set_gej_var(&out->group_nonces[2 * g + 1], &group_acc[2 * g + 1]);
        secp256k1_gej_add_ge_var(&outer_acc[0], &outer_acc[0], &out->group_nonces[2 * g], NULL);
        secp256k1_gej_add_ge_var(&outer_acc[1], &outer_acc[1], &out->group_nonces[2 * g + 1], NULL);
        offset += session->inner_counts[g];
    }
    secp256k1_ge_set_gej_var(&out->outer_nonces[0], &outer_acc[0]);
    secp256k1_ge_set_gej_var(&out->outer_nonces[1], &outer_acc[1]);
    secp256k1_fe_get_b32(q32, &session->tweak.pk.x);
    secp256k1_sha256_initialize_tagged(secp256k1_get_hash_context(ctx), &sha, (const unsigned char *)"Confederation/sign/noncecoef", sizeof("Confederation/sign/noncecoef") - 1);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, d_sign, d_sign_len);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, nonce_transcript, nonce_transcript_len);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, q32, 32);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, message32, 32);
    secp256k1_sha256_finalize(secp256k1_get_hash_context(ctx), &sha, hash32);
    secp256k1_scalar_set_b32(&out->frost.noncecoef, hash32, NULL);
    if (secp256k1_scalar_is_zero(&out->frost.noncecoef)) {
        return 0;
    }
    if (secp256k1_ge_is_infinity(&out->outer_nonces[1])) {
        secp256k1_gej_set_infinity(&effectivej);
    } else {
        secp256k1_gej_set_ge(&effectivej, &out->outer_nonces[1]);
        secp256k1_ecmult(&effectivej, &effectivej, &out->frost.noncecoef, NULL);
    }
    secp256k1_gej_add_ge_var(&effectivej, &effectivej, &out->outer_nonces[0], NULL);
    secp256k1_ge_set_gej_var(&effective, &effectivej);
    if (secp256k1_ge_is_infinity(&effective)) {
        effective = secp256k1_ge_const_g;
    }
    secp256k1_fe_normalize_var(&effective.x);
    secp256k1_fe_normalize_var(&effective.y);
    secp256k1_fe_get_b32(out->frost.fin_nonce, &effective.x);
    out->frost.fin_nonce_parity = secp256k1_fe_is_odd(&effective.y);
    secp256k1_schnorrsig_challenge(secp256k1_get_hash_context(ctx), &out->frost.challenge, out->frost.fin_nonce, message32, 32, q32);
    if (secp256k1_scalar_is_zero(&out->frost.challenge)) {
        return 0;
    }
    pk_odd = secp256k1_fe_is_odd(&session->tweak.pk.y);
    secp256k1_scalar_mul(&out->frost.s_part, &out->frost.challenge, &session->tweak.tacc);
    if (pk_odd) {
        secp256k1_scalar_negate(&out->frost.s_part, &out->frost.s_part);
    }
    out->frost.g_times_gacc_parity = session->tweak.gacc_parity ^ pk_odd;
    out->frost.n_signers = session->signer_count;
    return 1;
}

static int secp256k1_confederation_sign_coefficients(secp256k1_scalar *product, secp256k1_scalar *outer, const secp256k1_confederation_sign_session_internal *session, uint32_t selected_index) {
    uint32_t outer_coordinates[SECP256K1_CONFEDERATION_MAX_GROUPS];
    uint32_t inner_coordinates[SECP256K1_CONFEDERATION_MAX_ROLES];
    secp256k1_scalar at, inner;
    uint32_t offset = 0;
    uint32_t g;
    if (selected_index >= session->signer_count) {
        return 0;
    }
    secp256k1_scalar_set_int(&at, 0);
    for (g = 0; g < session->outer_count; g++) {
        outer_coordinates[g] = session->group_ids[g] + 1;
    }
    for (g = 0; g < session->outer_count; g++) {
        if (selected_index < offset + session->inner_counts[g]) {
            uint32_t j;
            if (!secp256k1_confederation_lagrange(outer, outer_coordinates, session->outer_count, session->group_ids[g] + 1, &at)) {
                return 0;
            }
            for (j = 0; j < session->inner_counts[g]; j++) {
                inner_coordinates[j] = session->admin_ids[offset + j] + 1;
            }
            if (!secp256k1_confederation_lagrange(&inner, inner_coordinates, session->inner_counts[g], session->admin_ids[selected_index] + 1, &at)) {
                return 0;
            }
            secp256k1_scalar_mul(product, outer, &inner);
            return 1;
        }
        offset += session->inner_counts[g];
    }
    return 0;
}

static int secp256k1_confederation_sign_verify_equation(const secp256k1_scalar *s, const secp256k1_ge *nonce_pts, const secp256k1_ge *pubshare, const secp256k1_scalar *lambda, const secp256k1_frost_session_internal *session_i) {
    secp256k1_scalar e, s_neg;
    secp256k1_gej rj, pkj, tmp;
    if (secp256k1_ge_is_infinity(&nonce_pts[1])) {
        secp256k1_gej_set_infinity(&rj);
    } else {
        secp256k1_gej_set_ge(&rj, &nonce_pts[1]);
        secp256k1_ecmult(&rj, &rj, &session_i->noncecoef, NULL);
    }
    secp256k1_gej_add_ge_var(&rj, &rj, &nonce_pts[0], NULL);
    if (session_i->fin_nonce_parity) {
        secp256k1_gej_neg(&rj, &rj);
    }
    secp256k1_scalar_mul(&e, &session_i->challenge, lambda);
    if (session_i->g_times_gacc_parity) {
        secp256k1_scalar_negate(&e, &e);
    }
    secp256k1_scalar_negate(&s_neg, s);
    secp256k1_gej_set_ge(&pkj, pubshare);
    secp256k1_ecmult(&tmp, &pkj, &e, &s_neg);
    secp256k1_gej_add_var(&tmp, &tmp, &rj, NULL);
    return secp256k1_gej_is_infinity(&tmp);
}

static int secp256k1_confederation_member_partial_verify_internal(const secp256k1_context *ctx, const secp256k1_frost_partial_sig *partial_sig, const secp256k1_confederation_sign_session_internal *session, const secp256k1_confederation_rpd *rpd, const secp256k1_confederation_ksd *ksd, const unsigned char *d_sign, size_t d_sign_len, const unsigned char *nonce_transcript, size_t nonce_transcript_len, const unsigned char *message32, const unsigned char *certificate, size_t certificate_len, uint32_t selected_index) {
    const secp256k1_confederation_ksd_internal *ksd_internal = secp256k1_confederation_ksd_get(ksd);
    secp256k1_confederation_sign_values values;
    secp256k1_scalar s, lambda;
    if (selected_index >= session->signer_count
            || !secp256k1_confederation_confirmation_verify_internal(ctx, session, rpd, ksd, d_sign, d_sign_len, nonce_transcript, nonce_transcript_len, message32, certificate, certificate_len)
            || !secp256k1_confederation_sign_compute_values(ctx, &values, session, rpd, ksd, d_sign, d_sign_len, nonce_transcript, nonce_transcript_len, message32)
            || !secp256k1_confederation_sign_coefficients(&lambda, &s, session, selected_index)
            || !secp256k1_frost_partial_sig_load(ctx, &s, partial_sig)) {
        return 0;
    }
    return secp256k1_confederation_sign_verify_equation(&s, &values.nonces[2 * selected_index], &ksd_internal->pubshares[session->role_indices[selected_index]], &lambda, &values.frost);
}

static int secp256k1_confederation_signer_partial_internal(const secp256k1_context *ctx, secp256k1_frost_partial_sig *out, secp256k1_confederation_signer_internal *signer, const secp256k1_confederation_sign_session_internal *session, const secp256k1_confederation_rpd *rpd_pub, const secp256k1_confederation_ksd *ksd_pub, const secp256k1_confederation_share *share, const unsigned char *d_sign, size_t d_sign_len, const unsigned char *nonce_transcript, size_t nonce_transcript_len, const unsigned char *message32, const unsigned char *certificate, size_t certificate_len) {
    const secp256k1_confederation_rpd_internal *rpd = secp256k1_confederation_rpd_get(rpd_pub);
    const secp256k1_confederation_ksd_internal *ksd = secp256k1_confederation_ksd_get(ksd_pub);
    const secp256k1_confederation_share_internal *share_internal = secp256k1_confederation_share_get(share);
    secp256k1_confederation_sign_values values;
    secp256k1_scalar k[2], d, lambda, s, tmp;
    secp256k1_ge own_nonce[2];
    unsigned char confirmation_hash[32];
    uint32_t role_index = signer->role_index;
    uint32_t selected_index = session->signer_count;
    uint32_t i;
    int ret = 0;
    memset(out, 0, sizeof(*out));
    if (signer->magic != SECP256K1_CONFEDERATION_SIGNER_MAGIC
            || signer->state != SECP256K1_CONFEDERATION_SIGNER_CONFIRMED
            || secp256k1_memcmp_var(signer->d_sign_hash, session->d_sign_hash, 32) != 0) {
        secp256k1_confederation_signer_abort_internal(signer);
        return 0;
    }
    if (!secp256k1_confederation_confirmation_verify_internal(ctx, session, rpd_pub, ksd_pub, d_sign, d_sign_len, nonce_transcript, nonce_transcript_len, message32, certificate, certificate_len)
            || !secp256k1_confederation_share_validate(ctx, share, ksd_pub, rpd_pub)
            || !secp256k1_confederation_sign_compute_values(ctx, &values, session, rpd_pub, ksd_pub, d_sign, d_sign_len, nonce_transcript, nonce_transcript_len, message32)) {
        secp256k1_confederation_signer_abort_internal(signer);
        return 0;
    }
    secp256k1_confederation_sign_confirmation_hash(ctx, confirmation_hash, d_sign, d_sign_len, nonce_transcript, nonce_transcript_len, message32);
    if (secp256k1_memcmp_var(confirmation_hash, signer->confirmation_hash, 32) != 0) {
        secp256k1_confederation_signer_abort_internal(signer);
        return 0;
    }
    for (i = 0; i < session->signer_count; i++) {
        if (session->role_indices[i] == signer->role_index) {
            selected_index = i;
            break;
        }
    }
    if (selected_index == session->signer_count
            || rpd->roles[signer->role_index].group_id != share_internal->role.group_id
            || rpd->roles[signer->role_index].admin_id != share_internal->role.admin_id
            || !secp256k1_frost_pubnonce_load(ctx, own_nonce, &signer->pubnonce)
            || !secp256k1_ge_eq_var(&own_nonce[0], &values.nonces[2 * selected_index])
            || !secp256k1_ge_eq_var(&own_nonce[1], &values.nonces[2 * selected_index + 1])
            || secp256k1_memcmp_var(&signer->secnonce.data[0], secp256k1_frost_secnonce_magic, 4) != 0) {
        secp256k1_confederation_signer_abort_internal(signer);
        return 0;
    }
    if (!secp256k1_frost_secnonce_load(ctx, k, &signer->secnonce)) {
        secp256k1_confederation_signer_abort_internal(signer);
        secp256k1_scalar_clear(&k[0]);
        secp256k1_scalar_clear(&k[1]);
        return 0;
    }
    secp256k1_confederation_signer_abort_internal(signer);
    {
        int valid = secp256k1_scalar_set_b32_seckey(&d, share_internal->scalar);
        secp256k1_declassify(ctx, &valid, sizeof(valid));
        if (!valid || !secp256k1_confederation_sign_coefficients(&lambda, &tmp, session, selected_index)) {
            secp256k1_scalar_clear(&d);
            goto cleanup;
        }
    }
    if (values.frost.g_times_gacc_parity) {
        secp256k1_scalar_negate(&d, &d);
    }
    if (values.frost.fin_nonce_parity) {
        secp256k1_scalar_negate(&k[0], &k[0]);
        secp256k1_scalar_negate(&k[1], &k[1]);
    }
    secp256k1_scalar_mul(&s, &values.frost.challenge, &lambda);
    secp256k1_scalar_mul(&s, &s, &d);
    secp256k1_scalar_mul(&tmp, &values.frost.noncecoef, &k[1]);
    secp256k1_scalar_add(&k[0], &k[0], &tmp);
    secp256k1_scalar_add(&s, &s, &k[0]);
    secp256k1_declassify(ctx, &s, sizeof(s));
    if (!secp256k1_confederation_sign_verify_equation(&s, &values.nonces[2 * selected_index], &ksd->pubshares[role_index], &lambda, &values.frost)) {
        secp256k1_scalar_clear(&d);
        goto cleanup;
    }
    secp256k1_frost_partial_sig_save(out, &s);
    ret = 1;
cleanup:
    secp256k1_scalar_clear(&k[0]);
    secp256k1_scalar_clear(&k[1]);
    secp256k1_scalar_clear(&d);
    secp256k1_scalar_clear(&lambda);
    secp256k1_scalar_clear(&s);
    secp256k1_scalar_clear(&tmp);
    return ret;
}

static int secp256k1_confederation_group_partial_verify_internal(const secp256k1_context *ctx, const secp256k1_confederation_group_partial *partial, const secp256k1_confederation_sign_session_internal *session, const secp256k1_confederation_rpd *rpd, const secp256k1_confederation_ksd *ksd, const unsigned char *d_sign, size_t d_sign_len, const unsigned char *nonce_transcript, size_t nonce_transcript_len, const unsigned char *message32, const unsigned char *certificate, size_t certificate_len, uint32_t outer_index) {
    const secp256k1_confederation_ksd_internal *ksd_internal = secp256k1_confederation_ksd_get(ksd);
    const secp256k1_confederation_rpd_internal *rpd_internal = secp256k1_confederation_rpd_get(rpd);
    secp256k1_confederation_sign_values values;
    secp256k1_scalar s, lambda;
    uint32_t inner_offset = 0;
    uint32_t i;
    int overflow;
    if (outer_index >= session->outer_count || partial->group_id != session->group_ids[outer_index]) {
        return 0;
    }
    for (i = 0; i < session->group_ids[outer_index]; i++) {
        inner_offset += rpd_internal->groups[i].threshold;
    }
    secp256k1_scalar_set_b32(&s, partial->scalar, &overflow);
    if (overflow
            || !secp256k1_confederation_confirmation_verify_internal(ctx, session, rpd, ksd, d_sign, d_sign_len, nonce_transcript, nonce_transcript_len, message32, certificate, certificate_len)
            || !secp256k1_confederation_sign_compute_values(ctx, &values, session, rpd, ksd, d_sign, d_sign_len, nonce_transcript, nonce_transcript_len, message32)) {
        return 0;
    }
    {
        uint32_t coordinates[SECP256K1_CONFEDERATION_MAX_GROUPS];
        secp256k1_scalar at;
        secp256k1_scalar_set_int(&at, 0);
        for (i = 0; i < session->outer_count; i++) {
            coordinates[i] = session->group_ids[i] + 1;
        }
        if (!secp256k1_confederation_lagrange(&lambda, coordinates, session->outer_count, partial->group_id + 1, &at)) {
            return 0;
        }
    }
    return secp256k1_confederation_sign_verify_equation(&s, &values.group_nonces[2 * outer_index], &ksd_internal->inner[inner_offset], &lambda, &values.frost);
}

static int secp256k1_confederation_group_partial_aggregate_internal(const secp256k1_context *ctx, secp256k1_confederation_group_partial *out, const secp256k1_confederation_sign_session_internal *session, const secp256k1_confederation_rpd *rpd, const secp256k1_confederation_ksd *ksd, const unsigned char *d_sign, size_t d_sign_len, const unsigned char *nonce_transcript, size_t nonce_transcript_len, const unsigned char *message32, const unsigned char *certificate, size_t certificate_len, uint32_t outer_index, const secp256k1_frost_partial_sig *const *partials) {
    secp256k1_confederation_sign_values values;
    secp256k1_scalar sum, lambda, outer_lambda;
    uint32_t offset = 0;
    uint32_t i, g;
    memset(out, 0, sizeof(*out));
    if (outer_index >= session->outer_count
            || !secp256k1_confederation_confirmation_verify_internal(ctx, session, rpd, ksd, d_sign, d_sign_len, nonce_transcript, nonce_transcript_len, message32, certificate, certificate_len)
            || !secp256k1_confederation_sign_compute_values(ctx, &values, session, rpd, ksd, d_sign, d_sign_len, nonce_transcript, nonce_transcript_len, message32)) {
        return 0;
    }
    for (g = 0; g < outer_index; g++) {
        offset += session->inner_counts[g];
    }
    secp256k1_scalar_set_int(&sum, 0);
    for (i = 0; i < session->inner_counts[outer_index]; i++) {
        secp256k1_scalar s;
        if (!secp256k1_confederation_sign_coefficients(&lambda, &outer_lambda, session, offset + i)
                || !secp256k1_frost_partial_sig_load(ctx, &s, partials[i])
                || !secp256k1_confederation_sign_verify_equation(&s, &values.nonces[2 * (offset + i)], &secp256k1_confederation_ksd_get(ksd)->pubshares[session->role_indices[offset + i]], &lambda, &values.frost)) {
            return 0;
        }
        secp256k1_scalar_add(&sum, &sum, &s);
    }
    out->group_id = session->group_ids[outer_index];
    secp256k1_scalar_get_b32(out->scalar, &sum);
    return secp256k1_confederation_group_partial_verify_internal(ctx, out, session, rpd, ksd, d_sign, d_sign_len, nonce_transcript, nonce_transcript_len, message32, certificate, certificate_len, outer_index);
}

static int secp256k1_confederation_outer_aggregate_internal(const secp256k1_context *ctx, unsigned char *sig64, const secp256k1_confederation_sign_session_internal *session, const secp256k1_confederation_rpd *rpd, const secp256k1_confederation_ksd *ksd, const unsigned char *d_sign, size_t d_sign_len, const unsigned char *nonce_transcript, size_t nonce_transcript_len, const unsigned char *message32, const unsigned char *certificate, size_t certificate_len, const secp256k1_confederation_group_partial *group_partials) {
    secp256k1_confederation_sign_values values;
    secp256k1_xonly_pubkey q;
    secp256k1_scalar z;
    unsigned char q32[32];
    uint32_t i;
    memset(sig64, 0, 64);
    if (!secp256k1_confederation_confirmation_verify_internal(ctx, session, rpd, ksd, d_sign, d_sign_len, nonce_transcript, nonce_transcript_len, message32, certificate, certificate_len)
            || !secp256k1_confederation_sign_compute_values(ctx, &values, session, rpd, ksd, d_sign, d_sign_len, nonce_transcript, nonce_transcript_len, message32)) {
        return 0;
    }
    z = values.frost.s_part;
    for (i = 0; i < session->outer_count; i++) {
        if (!secp256k1_confederation_group_partial_verify_internal(ctx, &group_partials[i], session, rpd, ksd, d_sign, d_sign_len, nonce_transcript, nonce_transcript_len, message32, certificate, certificate_len, i)) {
            return 0;
        }
        {
            secp256k1_scalar partial;
            int overflow;
            secp256k1_scalar_set_b32(&partial, group_partials[i].scalar, &overflow);
            if (overflow) {
                return 0;
            }
            secp256k1_scalar_add(&z, &z, &partial);
        }
    }
    memcpy(sig64, values.frost.fin_nonce, 32);
    secp256k1_scalar_get_b32(sig64 + 32, &z);
    secp256k1_fe_get_b32(q32, &session->tweak.pk.x);
    return secp256k1_xonly_pubkey_parse(ctx, &q, q32)
        && secp256k1_schnorrsig_verify(ctx, sig64, message32, 32, &q);
}

#endif /* SECP256K1_MODULE_CONFEDERATION_SIGN_PARTIAL_IMPL_H */
