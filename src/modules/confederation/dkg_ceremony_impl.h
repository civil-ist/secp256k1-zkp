/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_CONFEDERATION_DKG_CEREMONY_IMPL_H
#define SECP256K1_MODULE_CONFEDERATION_DKG_CEREMONY_IMPL_H

#include "dkg.h"

typedef struct {
    const unsigned char *data;
    size_t len;
    uint32_t dealer_count;
    uint32_t recipient_count;
} secp256k1_confederation_dkg_broadcast;

static size_t secp256k1_confederation_dkg_broadcast_size(const secp256k1_confederation_rpd_internal *rpd) {
    size_t role_count = secp256k1_confederation_rpd_role_count(rpd);
    return 72 + role_count * (secp256k1_confederation_dkg_record_size(rpd) + 32);
}

static int secp256k1_confederation_dkg_broadcast_parse(secp256k1_confederation_dkg_broadcast *out, const secp256k1_confederation_rpd_internal *rpd, const unsigned char *in, size_t inlen) {
    size_t record_len = secp256k1_confederation_dkg_record_size(rpd);
    size_t role_count = secp256k1_confederation_rpd_role_count(rpd);
    uint32_t dealer_count, recipient_count;
    memset(out, 0, sizeof(*out));
    if (inlen < 72) {
        return 0;
    }
    dealer_count = secp256k1_read_be32(in + 64);
    if (dealer_count != role_count) {
        return 0;
    }
    recipient_count = secp256k1_read_be32(in + 68 + (size_t)dealer_count * record_len);
    if (recipient_count != role_count || inlen != secp256k1_confederation_dkg_broadcast_size(rpd)) {
        return 0;
    }
    out->data = in;
    out->len = inlen;
    out->dealer_count = dealer_count;
    out->recipient_count = recipient_count;
    return 1;
}

static int secp256k1_confederation_dkg_broadcast_record(secp256k1_confederation_dkg_record *out, const secp256k1_confederation_dkg_broadcast *broadcast, const secp256k1_confederation_rpd_internal *rpd, uint32_t index) {
    size_t record_len = secp256k1_confederation_dkg_record_size(rpd);
    size_t consumed = 0;
    if (index >= broadcast->dealer_count) {
        return 0;
    }
    return secp256k1_confederation_dkg_record_parse(out, &consumed, rpd, broadcast->data + 68 + index * record_len, record_len)
        && consumed == record_len;
}

static void secp256k1_confederation_dkg_transcript_hash(const secp256k1_context *ctx, unsigned char *out32, const secp256k1_confederation_dkg_broadcast *broadcast) {
    secp256k1_confederation_hash_tagged(ctx, "Confederation/dkg/transcript", broadcast->data, broadcast->len, out32);
}

static int secp256k1_confederation_dkg_coordinator_step1_internal(const secp256k1_context *ctx, unsigned char *out, size_t *outlen, const secp256k1_confederation_rpd *rpd_pub, const unsigned char *session_seed32, const unsigned char *dealer_records, size_t dealer_records_len, const unsigned char *ciphertexts32, size_t ciphertexts_len) {
    const secp256k1_confederation_rpd_internal *rpd = secp256k1_confederation_rpd_get(rpd_pub);
    secp256k1_confederation_writer writer = {NULL, NULL, NULL, NULL};
    unsigned char rpd_hash[32], digest[32];
    size_t record_len = secp256k1_confederation_dkg_record_size(rpd);
    size_t role_count = secp256k1_confederation_rpd_role_count(rpd);
    size_t required = secp256k1_confederation_dkg_broadcast_size(rpd);
    uint32_t i, j;
    if (!secp256k1_confederation_rpd_validate(ctx, rpd_pub)
            || dealer_records_len != role_count * record_len
            || ciphertexts_len != role_count * role_count * 32
            || !secp256k1_confederation_rpd_hash(ctx, rpd_hash, rpd_pub)) {
        return 0;
    }
    for (j = 0; j < role_count; j++) {
        secp256k1_confederation_dkg_record record;
        size_t consumed = 0;
        if (!secp256k1_confederation_dkg_record_parse(&record, &consumed, rpd, dealer_records + j * record_len, record_len)
                || consumed != record_len
                || record.role.group_id != rpd->roles[j].group_id
                || record.role.admin_id != rpd->roles[j].admin_id
                || !secp256k1_confederation_dkg_record_verify(ctx, rpd, rpd_hash, &record, session_seed32)) {
            return 0;
        }
        secp256k1_confederation_dkg_evaluation_digest(ctx, digest, rpd_hash, session_seed32, record.role, ciphertexts32 + j * role_count * 32, role_count);
        if (secp256k1_memcmp_var(digest, record.evaluation_digest, 32) != 0) {
            return 0;
        }
        for (i = 0; i < role_count; i++) {
            secp256k1_scalar ciphertext;
            int overflow;
            secp256k1_scalar_set_b32(&ciphertext, ciphertexts32 + (j * role_count + i) * 32, &overflow);
            if (overflow) {
                return 0;
            }
        }
    }
    if (*outlen < required) {
        *outlen = required;
        return 0;
    }
    writer.p = out;
    writer.end = out + *outlen;
    if (!secp256k1_confederation_write(&writer, rpd_hash, 32)
            || !secp256k1_confederation_write(&writer, session_seed32, 32)
            || !secp256k1_confederation_write_u32(&writer, role_count)
            || !secp256k1_confederation_write(&writer, dealer_records, dealer_records_len)
            || !secp256k1_confederation_write_u32(&writer, role_count)) {
        return 0;
    }
    for (i = 0; i < role_count; i++) {
        secp256k1_scalar sum;
        unsigned char sum32[32];
        secp256k1_scalar_set_int(&sum, 0);
        for (j = 0; j < role_count; j++) {
            secp256k1_scalar ciphertext;
            int overflow;
            secp256k1_scalar_set_b32(&ciphertext, ciphertexts32 + (j * role_count + i) * 32, &overflow);
            secp256k1_scalar_add(&sum, &sum, &ciphertext);
        }
        secp256k1_scalar_get_b32(sum32, &sum);
        if (!secp256k1_confederation_write(&writer, sum32, 32)) {
            return 0;
        }
    }
    *outlen = (size_t)(writer.p - out);
    secp256k1_declassify(ctx, out, *outlen);
    return *outlen == required;
}

static int secp256k1_confederation_dkg_derive_ksd_internal(const secp256k1_context *ctx, secp256k1_confederation_ksd *out, const secp256k1_confederation_rpd *rpd_pub, const secp256k1_confederation_dkg_broadcast *broadcast) {
    const secp256k1_confederation_rpd_internal *rpd = secp256k1_confederation_rpd_get(rpd_pub);
    secp256k1_confederation_ksd_internal *ksd = secp256k1_confederation_ksd_mut(out);
    secp256k1_gej outer_acc[SECP256K1_CONFEDERATION_MAX_OUTER_COEFFICIENTS];
    uint32_t i, j, k;
    uint32_t inner_offset = 0;
    uint32_t record_inner_offset = 0;
    uint32_t role_index = 0;
    unsigned char session_seed[32], rpd_hash[32];
    memset(out, 0, sizeof(*out));
    if (!secp256k1_confederation_rpd_validate(ctx, rpd_pub)
            || broadcast->dealer_count != secp256k1_confederation_rpd_role_count(rpd)
            || broadcast->recipient_count != broadcast->dealer_count
            || broadcast->len != secp256k1_confederation_dkg_broadcast_size(rpd)
            || !secp256k1_confederation_rpd_hash(ctx, rpd_hash, rpd_pub)
            || secp256k1_memcmp_var(rpd_hash, broadcast->data, 32) != 0) {
        return 0;
    }
    ksd->magic = SECP256K1_CONFEDERATION_KSD_STRUCT_MAGIC;
    ksd->outer_count = rpd->threshold;
    memcpy(session_seed, broadcast->data + 32, 32);
    for (k = 0; k < rpd->threshold; k++) {
        secp256k1_gej_set_infinity(&outer_acc[k]);
    }
    for (j = 0; j < broadcast->dealer_count; j++) {
        secp256k1_confederation_dkg_record record;
        if (!secp256k1_confederation_dkg_broadcast_record(&record, broadcast, rpd, j)
                || record.role.group_id != rpd->roles[j].group_id
                || record.role.admin_id != rpd->roles[j].admin_id
                || !secp256k1_confederation_dkg_record_verify(ctx, rpd, rpd_hash, &record, session_seed)) {
            goto fail;
        }
        for (k = 0; k < rpd->threshold; k++) {
            secp256k1_gej_add_ge_var(&outer_acc[k], &outer_acc[k], &record.outer[k], NULL);
        }
    }
    for (k = 0; k < rpd->threshold; k++) {
        secp256k1_ge_set_gej_var(&ksd->outer[k], &outer_acc[k]);
    }
    ksd->x = ksd->outer[0];
    for (i = 0; i < rpd->n_groups; i++) {
        secp256k1_gej constant_acc, nonconst_acc[SECP256K1_CONFEDERATION_MAX_ROLES];
        secp256k1_gej_set_infinity(&constant_acc);
        for (k = 0; k < rpd->groups[i].threshold - 1; k++) {
            secp256k1_gej_set_infinity(&nonconst_acc[k]);
        }
        for (j = 0; j < broadcast->dealer_count; j++) {
            secp256k1_confederation_dkg_record record;
            secp256k1_ge derived;
            if (!secp256k1_confederation_dkg_broadcast_record(&record, broadcast, rpd, j)
                    || !secp256k1_confederation_dkg_record_verify(ctx, rpd, rpd_hash, &record, session_seed)
                    || !secp256k1_confederation_derive_inner_constant(&derived, record.outer, record.outer_count, i)) {
                goto fail;
            }
            secp256k1_gej_add_ge_var(&constant_acc, &constant_acc, &derived, NULL);
            for (k = 0; k < rpd->groups[i].threshold - 1; k++) {
                secp256k1_gej_add_ge_var(&nonconst_acc[k], &nonconst_acc[k], &record.inner[record_inner_offset + k], NULL);
            }
        }
        record_inner_offset += rpd->groups[i].threshold - 1;
        secp256k1_ge_set_gej_var(&ksd->inner[inner_offset], &constant_acc);
        for (k = 0; k < rpd->groups[i].threshold - 1; k++) {
            secp256k1_ge_set_gej_var(&ksd->inner[inner_offset + 1 + k], &nonconst_acc[k]);
        }
        for (j = 0; j < rpd->groups[i].n_roles; j++) {
            secp256k1_scalar beta;
            secp256k1_scalar_set_int(&beta, j + 1);
            secp256k1_confederation_eval_commitment(&ksd->pubshares[role_index + j], &ksd->inner[inner_offset], rpd->groups[i].threshold, &beta);
        }
        inner_offset += rpd->groups[i].threshold;
        role_index += rpd->groups[i].n_roles;
    }
    secp256k1_confederation_dkg_transcript_hash(ctx, ksd->session_id, broadcast);
    memcpy(ksd->rpd_hash, rpd_hash, 32);
    if (!secp256k1_confederation_ksd_validate(ctx, out, rpd_pub)) {
        goto fail;
    }
    secp256k1_declassify(ctx, out, sizeof(*out));
    return 1;
fail:
    memset(out, 0, sizeof(*out));
    return 0;
}

static int secp256k1_confederation_dkg_recipient_verify(const secp256k1_context *ctx, unsigned char *out32, const secp256k1_confederation_rpd *rpd_pub, const secp256k1_confederation_dkg_broadcast *broadcast, secp256k1_confederation_role_id recipient, const unsigned char *own_record, const unsigned char *recipient_seckey32) {
    const secp256k1_confederation_rpd_internal *rpd = secp256k1_confederation_rpd_get(rpd_pub);
    secp256k1_scalar pad_sum, share, beta, power;
    secp256k1_gej expectedj;
    secp256k1_ge expected, actual;
    size_t record_len = secp256k1_confederation_dkg_record_size(rpd);
    uint32_t index, i, k;
    uint32_t record_inner_offset = 0;
    unsigned char session_seed[32], rpd_hash[32];
    int overflow;
    memset(out32, 0, 32);
    secp256k1_scalar_set_int(&pad_sum, 0);
    secp256k1_scalar_set_int(&share, 0);
    secp256k1_scalar_set_int(&beta, recipient.admin_id + 1);
    secp256k1_scalar_set_int(&power, 1);
    secp256k1_gej_set_infinity(&expectedj);
    if (!secp256k1_confederation_rpd_validate(ctx, rpd_pub)
            || !secp256k1_confederation_role_index(rpd, recipient, &index)
            || broadcast->dealer_count != secp256k1_confederation_rpd_role_count(rpd)
            || broadcast->recipient_count != broadcast->dealer_count
            || broadcast->len != secp256k1_confederation_dkg_broadcast_size(rpd)
            || !secp256k1_confederation_rpd_hash(ctx, rpd_hash, rpd_pub)
            || secp256k1_memcmp_var(rpd_hash, broadcast->data, 32) != 0
            || secp256k1_memcmp_var(own_record, broadcast->data + 68 + index * record_len, record_len) != 0) {
        goto fail;
    }
    for (i = 0; i < recipient.group_id; i++) {
        record_inner_offset += rpd->groups[i].threshold - 1;
    }
    memcpy(session_seed, broadcast->data + 32, 32);
    for (i = 0; i < broadcast->dealer_count; i++) {
        secp256k1_confederation_dkg_record record;
        secp256k1_scalar pad;
        secp256k1_ge nonce, derived;
        if (!secp256k1_confederation_dkg_broadcast_record(&record, broadcast, rpd, i)
                || record.role.group_id != rpd->roles[i].group_id
                || record.role.admin_id != rpd->roles[i].admin_id
                || !secp256k1_confederation_dkg_record_verify(ctx, rpd, rpd_hash, &record, session_seed)
                || !secp256k1_eckey_pubkey_parse(&nonce, record.ephemeral_pubnonce, 33)
                || !secp256k1_confederation_derive_inner_constant(&derived, record.outer, record.outer_count, recipient.group_id)) {
            goto fail;
        }
        secp256k1_gej_add_ge_var(&expectedj, &expectedj, &derived, NULL);
        secp256k1_scalar_set_int(&power, recipient.admin_id + 1);
        for (k = 0; k < rpd->groups[recipient.group_id].threshold - 1; k++) {
            secp256k1_gej term;
            secp256k1_gej_set_ge(&term, &record.inner[record_inner_offset + k]);
            secp256k1_ecmult(&term, &term, &power, NULL);
            secp256k1_gej_add_var(&expectedj, &expectedj, &term, NULL);
            secp256k1_scalar_mul(&power, &power, &beta);
        }
        if (!secp256k1_confederation_dkg_recipient_pad(ctx, &pad, rpd, rpd_hash, record.role, recipient, &nonce, recipient_seckey32, session_seed, 0)) {
            goto fail;
        }
        secp256k1_scalar_add(&pad_sum, &pad_sum, &pad);
        secp256k1_scalar_clear(&pad);
    }
    secp256k1_ge_set_gej_var(&expected, &expectedj);
    secp256k1_scalar_set_b32(&share, broadcast->data + 68 + broadcast->dealer_count * record_len + 4 + index * 32, &overflow);
    if (overflow) {
        goto fail;
    }
    secp256k1_scalar_negate(&pad_sum, &pad_sum);
    secp256k1_scalar_add(&share, &share, &pad_sum);
    {
        int valid = !secp256k1_scalar_is_zero(&share);
        secp256k1_declassify(ctx, &valid, sizeof(valid));
        if (!valid) {
            goto fail;
        }
    }
    {
        secp256k1_gej actualj;
        secp256k1_ecmult_gen_gej(&ctx->ecmult_gen_ctx, &actualj, &share);
        secp256k1_ge_set_gej(&actual, &actualj);
        secp256k1_gej_clear(&actualj);
    }
    secp256k1_declassify(ctx, &actual, sizeof(actual));
    if (!secp256k1_ge_eq_var(&actual, &expected)) {
        goto fail;
    }
    secp256k1_scalar_get_b32(out32, &share);
    secp256k1_scalar_clear(&pad_sum);
    secp256k1_scalar_clear(&share);
    return 1;
fail:
    secp256k1_memzero_explicit(out32, 32);
    secp256k1_scalar_clear(&pad_sum);
    secp256k1_scalar_clear(&share);
    return 0;
}

#endif /* SECP256K1_MODULE_CONFEDERATION_DKG_CEREMONY_IMPL_H */
