/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_CONFEDERATION_REFRESH_IMPL_H
#define SECP256K1_MODULE_CONFEDERATION_REFRESH_IMPL_H

#include "channel.h"
#include "../../eckey.h"
#include "../../hash.h"
#include "../../util.h"

typedef struct {
    secp256k1_confederation_role_id role;
    uint32_t coefficient_count;
    secp256k1_ge inner[SECP256K1_CONFEDERATION_MAX_ROLES];
    unsigned char ephemeral_pubnonce[33];
    unsigned char evaluation_digest[32];
    unsigned char signature[64];
} secp256k1_confederation_refresh_record;

typedef struct {
    const unsigned char *data;
    size_t len;
    uint32_t dealer_count;
    uint32_t recipient_count;
} secp256k1_confederation_refresh_broadcast;

static size_t secp256k1_confederation_refresh_record_size(const secp256k1_confederation_rpd_internal *rpd, uint32_t group_id) {
    return 141 + 33 * (size_t)(rpd->groups[group_id].threshold - 1);
}

static int secp256k1_confederation_refresh_prepare_rpd(const secp256k1_context *ctx, secp256k1_confederation_rpd *out, const secp256k1_confederation_rpd *old_rpd, uint32_t target) {
    const secp256k1_confederation_rpd_internal *old_internal = secp256k1_confederation_rpd_get(old_rpd);
    secp256k1_confederation_rpd_internal *new_internal = secp256k1_confederation_rpd_mut(out);
    *out = *old_rpd;
    if (!secp256k1_confederation_rpd_validate(ctx, old_rpd)
            || target >= old_internal->n_groups
            || old_internal->config_seq == UINT64_MAX
            || old_internal->groups[target].share_epoch == UINT64_MAX) {
        return 0;
    }
    new_internal->config_seq++;
    new_internal->groups[target].share_epoch++;
    if (!secp256k1_confederation_rpd_hash(ctx, new_internal->previous_rpd_hash, old_rpd)) {
        return 0;
    }
    return secp256k1_confederation_rpd_validate(ctx, out);
}

static int secp256k1_confederation_refresh_helpers_valid(const secp256k1_confederation_rpd_internal *rpd, uint32_t target, const secp256k1_confederation_role_id *helpers, uint32_t count) {
    uint32_t previous = 0;
    uint32_t i;
    if (target >= rpd->n_groups || count < rpd->groups[target].threshold) {
        return 0;
    }
    for (i = 0; i < count; i++) {
        uint32_t index;
        if (helpers[i].group_id != target
                || !secp256k1_confederation_role_index(rpd, helpers[i], &index)
                || (i > 0 && index <= previous)) {
            return 0;
        }
        previous = index;
    }
    return 1;
}

static void secp256k1_confederation_refresh_evaluation_digest(const secp256k1_context *ctx, unsigned char *out32, const unsigned char *old_rpd_hash, const unsigned char *old_ksd_hash, const unsigned char *new_rpd_hash, const unsigned char *session_id32, secp256k1_confederation_role_id dealer, const unsigned char *ciphertexts32, uint32_t count) {
    secp256k1_sha256 sha;
    unsigned char role[8], count32[4];
    secp256k1_write_be32(role, dealer.group_id);
    secp256k1_write_be32(role + 4, dealer.admin_id);
    secp256k1_write_be32(count32, count);
    secp256k1_sha256_initialize_tagged(secp256k1_get_hash_context(ctx), &sha, (const unsigned char *)"Confederation/refresh/evaluations", sizeof("Confederation/refresh/evaluations") - 1);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, old_rpd_hash, 32);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, old_ksd_hash, 32);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, new_rpd_hash, 32);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, session_id32, 32);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, role, 8);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, count32, 4);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, ciphertexts32, 32 * (size_t)count);
    secp256k1_sha256_finalize(secp256k1_get_hash_context(ctx), &sha, out32);
}

static int secp256k1_confederation_refresh_record_write(const secp256k1_confederation_refresh_record *record, secp256k1_confederation_writer *writer, int include_signature) {
    uint32_t i;
    if (!secp256k1_confederation_write_role(writer, record->role)
            || !secp256k1_confederation_write_u32(writer, record->coefficient_count)) {
        return 0;
    }
    for (i = 0; i < record->coefficient_count; i++) {
        if (!secp256k1_confederation_write_point(writer, &record->inner[i])) {
            return 0;
        }
    }
    return secp256k1_confederation_write(writer, record->ephemeral_pubnonce, 33)
        && secp256k1_confederation_write(writer, record->evaluation_digest, 32)
        && (!include_signature || secp256k1_confederation_write(writer, record->signature, 64));
}

static int secp256k1_confederation_refresh_record_parse(secp256k1_confederation_refresh_record *out, const secp256k1_confederation_rpd_internal *rpd, uint32_t target, const unsigned char *in, size_t inlen) {
    secp256k1_confederation_reader reader;
    uint32_t i;
    if (inlen != secp256k1_confederation_refresh_record_size(rpd, target)) {
        return 0;
    }
    memset(out, 0, sizeof(*out));
    reader.p = in;
    reader.end = in + inlen;
    if (!secp256k1_confederation_read_role(&reader, &out->role)
            || !secp256k1_confederation_read_u32(&reader, &out->coefficient_count)
            || out->coefficient_count != rpd->groups[target].threshold - 1) {
        return 0;
    }
    for (i = 0; i < out->coefficient_count; i++) {
        if (!secp256k1_confederation_read_point(&reader, &out->inner[i])) {
            return 0;
        }
    }
    return secp256k1_confederation_read(&reader, out->ephemeral_pubnonce, 33)
        && secp256k1_confederation_read(&reader, out->evaluation_digest, 32)
        && secp256k1_confederation_read(&reader, out->signature, 64)
        && reader.p == reader.end;
}

static void secp256k1_confederation_refresh_record_hash(const secp256k1_context *ctx, unsigned char *out32, const secp256k1_confederation_refresh_record *record, const unsigned char *old_rpd_hash, const unsigned char *old_ksd_hash, const unsigned char *new_rpd_hash, const unsigned char *session_id32) {
    unsigned char encoded[141 + 33 * SECP256K1_CONFEDERATION_MAX_ROLES];
    secp256k1_confederation_writer writer = {NULL, NULL, NULL, NULL};
    secp256k1_sha256 sha;
    int write_ok;
    writer.p = encoded;
    writer.end = encoded + sizeof(encoded);
    write_ok = secp256k1_confederation_refresh_record_write(record, &writer, 0);
    VERIFY_CHECK(write_ok);
    (void)write_ok;
    secp256k1_sha256_initialize_tagged(secp256k1_get_hash_context(ctx), &sha, (const unsigned char *)"Confederation/refresh/record", sizeof("Confederation/refresh/record") - 1);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, old_rpd_hash, 32);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, old_ksd_hash, 32);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, new_rpd_hash, 32);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, session_id32, 32);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, encoded, (size_t)(writer.p - encoded));
    secp256k1_sha256_finalize(secp256k1_get_hash_context(ctx), &sha, out32);
}

static int secp256k1_confederation_refresh_record_sign(const secp256k1_context *ctx, secp256k1_confederation_refresh_record *record, const secp256k1_confederation_rpd_internal *rpd, const unsigned char *old_rpd_hash, const unsigned char *old_ksd_hash, const unsigned char *new_rpd_hash, const unsigned char *session_id32, const unsigned char *hostseckey32) {
    unsigned char hash[32];
    secp256k1_confederation_refresh_record_hash(ctx, hash, record, old_rpd_hash, old_ksd_hash, new_rpd_hash, session_id32);
    return secp256k1_confederation_sign_raw_host(ctx, record->signature, rpd, record->role, hostseckey32, hash);
}

static int secp256k1_confederation_refresh_record_verify(const secp256k1_context *ctx, const secp256k1_confederation_refresh_record *record, const secp256k1_confederation_rpd_internal *rpd, const unsigned char *old_rpd_hash, const unsigned char *old_ksd_hash, const unsigned char *new_rpd_hash, const unsigned char *session_id32) {
    unsigned char hash[32];
    uint32_t index;
    secp256k1_ge nonce;
    if (!secp256k1_confederation_role_index(rpd, record->role, &index)
            || !secp256k1_eckey_pubkey_parse(&nonce, record->ephemeral_pubnonce, 33)) {
        return 0;
    }
    secp256k1_confederation_refresh_record_hash(ctx, hash, record, old_rpd_hash, old_ksd_hash, new_rpd_hash, session_id32);
    return secp256k1_confederation_verify_raw_host_signature(ctx, rpd->roles[index].host_pubkey, record->signature, hash);
}

static void secp256k1_confederation_refresh_channel(secp256k1_confederation_channel_context *context, const secp256k1_confederation_rpd_internal *old_rpd, const secp256k1_confederation_rpd_internal *new_rpd, const unsigned char *old_rpd_hash, const unsigned char *old_ksd_hash, const unsigned char *new_rpd_hash, uint32_t target, const secp256k1_confederation_role_id *helpers, uint32_t helper_count, const unsigned char *session_id32, secp256k1_confederation_role_id sender, secp256k1_confederation_role_id recipient, const secp256k1_ge *ephemeral_pub) {
    uint32_t index = 0;
    int valid;
    memset(context, 0, sizeof(*context));
    context->operation = 12;
    memcpy(context->old_rpd_hash, old_rpd_hash, 32);
    memcpy(context->old_ksd_hash, old_ksd_hash, 32);
    memcpy(context->new_rpd_hash, new_rpd_hash, 32);
    context->old_config_seq = old_rpd->config_seq;
    context->old_outer_epoch = old_rpd->outer_epoch;
    context->target_share_epoch = new_rpd->groups[target].share_epoch;
    memcpy(context->session_context, session_id32, 32);
    context->target_group_id = target;
    context->target_coordinate = target + 1;
    context->helpers = helpers;
    context->helper_count = helper_count;
    context->sender = sender;
    context->recipient = recipient;
    context->ephemeral_pub = *ephemeral_pub;
    valid = secp256k1_confederation_role_index(new_rpd, recipient, &index);
    VERIFY_CHECK(valid);
    (void)valid;
    context->recipient_index = index;
    context->message_index = 0;
}

static int secp256k1_confederation_refresh_dealer_step(const secp256k1_context *ctx, unsigned char *record_out, size_t *record_outlen, unsigned char *ciphertexts_out, const secp256k1_confederation_rpd *old_rpd, const secp256k1_confederation_ksd *old_ksd, const secp256k1_confederation_rpd *new_rpd, uint32_t target, const secp256k1_confederation_role_id *helpers, uint32_t helper_count, secp256k1_confederation_role_id dealer, const unsigned char *hostseckey32, const unsigned char *dealer_seed32, const unsigned char *session_id32) {
    const secp256k1_confederation_rpd_internal *old_internal = secp256k1_confederation_rpd_get(old_rpd);
    const secp256k1_confederation_rpd_internal *new_internal = secp256k1_confederation_rpd_get(new_rpd);
    secp256k1_confederation_refresh_record record;
    secp256k1_scalar coefficients[SECP256K1_CONFEDERATION_MAX_ROLES];
    secp256k1_scalar ephemeral_sec;
    secp256k1_ge ephemeral_pub;
    unsigned char old_rpd_hash[32], old_ksd_hash[32], new_rpd_hash[32];
    uint32_t n_recipients = old_internal->groups[target].n_roles;
    size_t required = secp256k1_confederation_refresh_record_size(old_internal, target);
    uint32_t i, j;
    int ret = 0;
    memset(&record, 0, sizeof(record));
    secp256k1_scalar_clear(&ephemeral_sec);
    if (!secp256k1_confederation_ksd_validate(ctx, old_ksd, old_rpd)
            || !secp256k1_confederation_rpd_validate(ctx, new_rpd)
            || !secp256k1_confederation_refresh_helpers_valid(old_internal, target, helpers, helper_count)
            || !secp256k1_confederation_host_matches_bytes(ctx, old_internal, dealer, hostseckey32)
            || !secp256k1_confederation_rpd_hash(ctx, old_rpd_hash, old_rpd)
            || !secp256k1_confederation_ksd_hash(ctx, old_ksd_hash, old_ksd, old_rpd)
            || !secp256k1_confederation_rpd_hash(ctx, new_rpd_hash, new_rpd)) {
        goto cleanup;
    }
    for (i = 0; i < helper_count; i++) {
        if (helpers[i].group_id == dealer.group_id && helpers[i].admin_id == dealer.admin_id) {
            break;
        }
    }
    if (i == helper_count) {
        goto cleanup;
    }
    if (*record_outlen < required) {
        *record_outlen = required;
        goto cleanup;
    }
    record.role = dealer;
    record.coefficient_count = old_internal->groups[target].threshold - 1;
    {
        secp256k1_gej pubj;
        if (!secp256k1_confederation_channel_dealer_scalar(ctx, &ephemeral_sec, dealer_seed32, (const unsigned char *)"nonce", 5, "refresh")) {
            goto cleanup;
        }
        secp256k1_ecmult_gen_gej(&ctx->ecmult_gen_ctx, &pubj, &ephemeral_sec);
        secp256k1_ge_set_gej(&ephemeral_pub, &pubj);
        secp256k1_eckey_pubkey_serialize33(&ephemeral_pub, record.ephemeral_pubnonce);
        secp256k1_gej_clear(&pubj);
    }
    for (i = 0; i < record.coefficient_count; i++) {
        unsigned char label[14];
        secp256k1_gej commitment;
        memcpy(label, "inner/", 6);
        secp256k1_write_be32(label + 6, target);
        secp256k1_write_be32(label + 10, i + 1);
        if (!secp256k1_confederation_channel_dealer_scalar(ctx, &coefficients[i], dealer_seed32, label, sizeof(label), "refresh")) {
            goto cleanup;
        }
        secp256k1_ecmult_gen_gej(&ctx->ecmult_gen_ctx, &commitment, &coefficients[i]);
        secp256k1_ge_set_gej(&record.inner[i], &commitment);
        secp256k1_gej_clear(&commitment);
    }
    for (j = 0; j < n_recipients; j++) {
        secp256k1_confederation_role_id recipient;
        secp256k1_confederation_channel_context channel;
        secp256k1_scalar beta, power, plaintext, pad, ciphertext;
        recipient.group_id = target;
        recipient.admin_id = j;
        secp256k1_confederation_refresh_channel(&channel, old_internal, new_internal, old_rpd_hash, old_ksd_hash, new_rpd_hash, target, helpers, helper_count, session_id32, dealer, recipient, &ephemeral_pub);
        secp256k1_scalar_set_int(&beta, j + 1);
        power = beta;
        secp256k1_scalar_set_int(&plaintext, 0);
        for (i = 0; i < record.coefficient_count; i++) {
            secp256k1_scalar term;
            secp256k1_scalar_mul(&term, &coefficients[i], &power);
            secp256k1_scalar_add(&plaintext, &plaintext, &term);
            secp256k1_scalar_mul(&power, &power, &beta);
        }
        if (!secp256k1_confederation_channel_pad(ctx, &pad, old_internal, old_internal, &channel, &ephemeral_sec, hostseckey32, "refresh")) {
            secp256k1_scalar_clear(&plaintext);
            goto cleanup;
        }
        secp256k1_scalar_add(&ciphertext, &plaintext, &pad);
        secp256k1_scalar_get_b32(ciphertexts_out + 32 * j, &ciphertext);
        secp256k1_scalar_clear(&plaintext);
        secp256k1_scalar_clear(&pad);
        secp256k1_scalar_clear(&ciphertext);
    }
    secp256k1_confederation_refresh_evaluation_digest(ctx, record.evaluation_digest, old_rpd_hash, old_ksd_hash, new_rpd_hash, session_id32, dealer, ciphertexts_out, n_recipients);
    if (!secp256k1_confederation_refresh_record_sign(ctx, &record, old_internal, old_rpd_hash, old_ksd_hash, new_rpd_hash, session_id32, hostseckey32)
            || !secp256k1_confederation_refresh_record_verify(ctx, &record, old_internal, old_rpd_hash, old_ksd_hash, new_rpd_hash, session_id32)) {
        goto cleanup;
    }
    {
        secp256k1_confederation_writer writer = {NULL, NULL, NULL, NULL};
        writer.p = record_out;
        writer.end = record_out + *record_outlen;
        if (!secp256k1_confederation_refresh_record_write(&record, &writer, 1)) {
            goto cleanup;
        }
        *record_outlen = (size_t)(writer.p - record_out);
    }
    ret = 1;
cleanup:
    for (i = 0; i < SECP256K1_CONFEDERATION_MAX_ROLES; i++) {
        secp256k1_scalar_clear(&coefficients[i]);
    }
    secp256k1_scalar_clear(&ephemeral_sec);
    if (!ret) {
        secp256k1_memzero_explicit(ciphertexts_out, 32 * (size_t)n_recipients);
    }
    return ret;
}

static int secp256k1_confederation_refresh_coordinator_step(const secp256k1_context *ctx, unsigned char *out, size_t *outlen, const secp256k1_confederation_rpd *old_rpd, const secp256k1_confederation_ksd *old_ksd, const secp256k1_confederation_rpd *new_rpd, uint32_t target, const secp256k1_confederation_role_id *helpers, uint32_t helper_count, const unsigned char *session_id32, const unsigned char *records, const unsigned char *ciphertexts32) {
    const secp256k1_confederation_rpd_internal *old_internal = secp256k1_confederation_rpd_get(old_rpd);
    secp256k1_confederation_writer writer = {NULL, NULL, NULL, NULL};
    unsigned char old_rpd_hash[32], old_ksd_hash[32], new_rpd_hash[32], digest[32];
    size_t record_len = secp256k1_confederation_refresh_record_size(old_internal, target);
    size_t recipient_count = old_internal->groups[target].n_roles;
    size_t required = 132 + helper_count * record_len + 4 + recipient_count * 32;
    uint32_t i, j;
    if (!secp256k1_confederation_ksd_validate(ctx, old_ksd, old_rpd)
            || !secp256k1_confederation_refresh_helpers_valid(old_internal, target, helpers, helper_count)
            || !secp256k1_confederation_rpd_hash(ctx, old_rpd_hash, old_rpd)
            || !secp256k1_confederation_ksd_hash(ctx, old_ksd_hash, old_ksd, old_rpd)
            || !secp256k1_confederation_rpd_hash(ctx, new_rpd_hash, new_rpd)) {
        return 0;
    }
    for (i = 0; i < helper_count; i++) {
        secp256k1_confederation_refresh_record record;
        if (!secp256k1_confederation_refresh_record_parse(&record, old_internal, target, records + i * record_len, record_len)
                || record.role.group_id != helpers[i].group_id || record.role.admin_id != helpers[i].admin_id
                || !secp256k1_confederation_refresh_record_verify(ctx, &record, old_internal, old_rpd_hash, old_ksd_hash, new_rpd_hash, session_id32)) {
            return 0;
        }
        secp256k1_confederation_refresh_evaluation_digest(ctx, digest, old_rpd_hash, old_ksd_hash, new_rpd_hash, session_id32, record.role, ciphertexts32 + i * recipient_count * 32, recipient_count);
        if (secp256k1_memcmp_var(digest, record.evaluation_digest, 32) != 0) {
            return 0;
        }
    }
    if (*outlen < required) {
        *outlen = required;
        return 0;
    }
    writer.p = out;
    writer.end = out + *outlen;
    if (!secp256k1_confederation_write(&writer, old_rpd_hash, 32)
            || !secp256k1_confederation_write(&writer, old_ksd_hash, 32)
            || !secp256k1_confederation_write(&writer, new_rpd_hash, 32)
            || !secp256k1_confederation_write(&writer, session_id32, 32)
            || !secp256k1_confederation_write_u32(&writer, helper_count)
            || !secp256k1_confederation_write(&writer, records, helper_count * record_len)
            || !secp256k1_confederation_write_u32(&writer, recipient_count)) {
        return 0;
    }
    for (j = 0; j < recipient_count; j++) {
        secp256k1_scalar sum;
        unsigned char sum32[32];
        secp256k1_scalar_set_int(&sum, 0);
        for (i = 0; i < helper_count; i++) {
            secp256k1_scalar ciphertext;
            int overflow;
            secp256k1_scalar_set_b32(&ciphertext, ciphertexts32 + (i * recipient_count + j) * 32, &overflow);
            if (overflow) {
                return 0;
            }
            secp256k1_scalar_add(&sum, &sum, &ciphertext);
        }
        secp256k1_scalar_get_b32(sum32, &sum);
        if (!secp256k1_confederation_write(&writer, sum32, 32)) {
            return 0;
        }
    }
    *outlen = (size_t)(writer.p - out);
    return *outlen == required;
}

static int secp256k1_confederation_refresh_broadcast_parse(secp256k1_confederation_refresh_broadcast *out, const secp256k1_confederation_rpd_internal *rpd, uint32_t target, const unsigned char *in, size_t inlen) {
    size_t record_len = secp256k1_confederation_refresh_record_size(rpd, target);
    size_t recipient_count = rpd->groups[target].n_roles;
    memset(out, 0, sizeof(*out));
    if (inlen < 136) {
        return 0;
    }
    out->dealer_count = secp256k1_read_be32(in + 128);
    if (out->dealer_count < rpd->groups[target].threshold
            || inlen != 132 + out->dealer_count * record_len + 4 + recipient_count * 32) {
        memset(out, 0, sizeof(*out));
        return 0;
    }
    out->recipient_count = secp256k1_read_be32(in + 132 + out->dealer_count * record_len);
    if (out->recipient_count != recipient_count) {
        memset(out, 0, sizeof(*out));
        return 0;
    }
    out->data = in;
    out->len = inlen;
    return 1;
}

static int secp256k1_confederation_refresh_derive_ksd(const secp256k1_context *ctx, secp256k1_confederation_ksd *out, const secp256k1_confederation_rpd *old_rpd, const secp256k1_confederation_ksd *old_ksd, const secp256k1_confederation_rpd *new_rpd, uint32_t target, const secp256k1_confederation_role_id *helpers, uint32_t helper_count, const secp256k1_confederation_refresh_broadcast *broadcast) {
    const secp256k1_confederation_rpd_internal *old_internal = secp256k1_confederation_rpd_get(old_rpd);
    secp256k1_confederation_ksd_internal *new_ksd = secp256k1_confederation_ksd_mut(out);
    unsigned char old_rpd_hash[32], old_ksd_hash[32], new_rpd_hash[32];
    size_t record_len = secp256k1_confederation_refresh_record_size(old_internal, target);
    uint32_t inner_offset = 0, role_offset = 0;
    uint32_t i, j;
    *out = *old_ksd;
    if (!secp256k1_confederation_ksd_validate(ctx, old_ksd, old_rpd)
            || !secp256k1_confederation_refresh_helpers_valid(old_internal, target, helpers, helper_count)
            || broadcast->dealer_count != helper_count
            || !secp256k1_confederation_rpd_hash(ctx, old_rpd_hash, old_rpd)
            || !secp256k1_confederation_ksd_hash(ctx, old_ksd_hash, old_ksd, old_rpd)
            || !secp256k1_confederation_rpd_hash(ctx, new_rpd_hash, new_rpd)
            || secp256k1_memcmp_var(broadcast->data, old_rpd_hash, 32) != 0
            || secp256k1_memcmp_var(broadcast->data + 32, old_ksd_hash, 32) != 0
            || secp256k1_memcmp_var(broadcast->data + 64, new_rpd_hash, 32) != 0) {
        return 0;
    }
    for (i = 0; i < target; i++) {
        inner_offset += old_internal->groups[i].threshold;
        role_offset += old_internal->groups[i].n_roles;
    }
    for (j = 0; j < old_internal->groups[target].threshold - 1; j++) {
        secp256k1_gej sum;
        secp256k1_ge point;
        secp256k1_gej_set_infinity(&sum);
        for (i = 0; i < helper_count; i++) {
            secp256k1_confederation_refresh_record record;
            if (!secp256k1_confederation_refresh_record_parse(&record, old_internal, target, broadcast->data + 132 + i * record_len, record_len)
                    || record.role.group_id != helpers[i].group_id || record.role.admin_id != helpers[i].admin_id
                    || !secp256k1_confederation_refresh_record_verify(ctx, &record, old_internal, old_rpd_hash, old_ksd_hash, new_rpd_hash, broadcast->data + 96)) {
                return 0;
            }
            secp256k1_gej_add_ge_var(&sum, &sum, &record.inner[j], NULL);
        }
        secp256k1_ge_set_gej_var(&point, &sum);
        secp256k1_gej_set_ge(&sum, &new_ksd->inner[inner_offset + j + 1]);
        secp256k1_gej_add_ge_var(&sum, &sum, &point, NULL);
        secp256k1_ge_set_gej_var(&new_ksd->inner[inner_offset + j + 1], &sum);
    }
    for (j = 0; j < old_internal->groups[target].n_roles; j++) {
        secp256k1_scalar beta;
        secp256k1_ge delta;
        secp256k1_gej sum;
        secp256k1_scalar_set_int(&beta, j + 1);
        secp256k1_gej_set_infinity(&sum);
        for (i = 0; i < helper_count; i++) {
            secp256k1_confederation_refresh_record record;
            secp256k1_scalar power;
            uint32_t k;
            if (!secp256k1_confederation_refresh_record_parse(&record, old_internal, target, broadcast->data + 132 + i * record_len, record_len)) {
                return 0;
            }
            secp256k1_scalar_set_int(&power, 1);
            for (k = 0; k < record.coefficient_count; k++) {
                secp256k1_gej evaluated;
                secp256k1_scalar_mul(&power, &power, &beta);
                secp256k1_gej_set_ge(&evaluated, &record.inner[k]);
                secp256k1_ecmult(&evaluated, &evaluated, &power, NULL);
                secp256k1_gej_add_var(&sum, &sum, &evaluated, NULL);
            }
        }
        secp256k1_ge_set_gej_var(&delta, &sum);
        secp256k1_gej_set_ge(&sum, &new_ksd->pubshares[role_offset + j]);
        secp256k1_gej_add_ge_var(&sum, &sum, &delta, NULL);
        secp256k1_ge_set_gej_var(&new_ksd->pubshares[role_offset + j], &sum);
    }
    secp256k1_confederation_hash_tagged(ctx, "Confederation/refresh/transcript", broadcast->data, broadcast->len, new_ksd->session_id);
    memcpy(new_ksd->rpd_hash, new_rpd_hash, 32);
    return secp256k1_confederation_ksd_validate(ctx, out, new_rpd);
}

static int secp256k1_confederation_refresh_recipient_verify(const secp256k1_context *ctx, unsigned char *out32, secp256k1_confederation_ksd *new_ksd, const secp256k1_confederation_rpd *old_rpd, const secp256k1_confederation_ksd *old_ksd, const secp256k1_confederation_rpd *new_rpd, uint32_t target, const secp256k1_confederation_role_id *helpers, uint32_t helper_count, const secp256k1_confederation_refresh_broadcast *broadcast, const secp256k1_confederation_share *old_share, const unsigned char *own_record, const unsigned char *hostseckey32) {
    const secp256k1_confederation_rpd_internal *old_internal = secp256k1_confederation_rpd_get(old_rpd);
    const secp256k1_confederation_rpd_internal *new_internal = secp256k1_confederation_rpd_get(new_rpd);
    const secp256k1_confederation_share_internal *share_internal = secp256k1_confederation_share_get(old_share);
    secp256k1_confederation_ksd_internal *new_internal_ksd = secp256k1_confederation_ksd_mut(new_ksd);
    unsigned char old_rpd_hash[32], old_ksd_hash[32], new_rpd_hash[32];
    size_t record_len = secp256k1_confederation_refresh_record_size(old_internal, target);
    uint32_t role_index;
    uint32_t i;
    secp256k1_scalar old_scalar, delta, pad_sum;
    memset(out32, 0, 32);
    if (!secp256k1_confederation_share_validate(ctx, old_share, old_ksd, old_rpd)
            || share_internal->role.group_id != target
            || !secp256k1_confederation_role_index(old_internal, share_internal->role, &role_index)
            || !secp256k1_confederation_rpd_hash(ctx, old_rpd_hash, old_rpd)
            || !secp256k1_confederation_ksd_hash(ctx, old_ksd_hash, old_ksd, old_rpd)
            || !secp256k1_confederation_rpd_hash(ctx, new_rpd_hash, new_rpd)
            || !secp256k1_confederation_refresh_derive_ksd(ctx, new_ksd, old_rpd, old_ksd, new_rpd, target, helpers, helper_count, broadcast)) {
        return 0;
    }
    if (own_record != NULL) {
        int found = 0;
        for (i = 0; i < helper_count; i++) {
            if (helpers[i].group_id == share_internal->role.group_id && helpers[i].admin_id == share_internal->role.admin_id) {
                found = 1;
                break;
            }
        }
        if (!found || secp256k1_memcmp_var(own_record, broadcast->data + 132 + i * record_len, record_len) != 0) {
            return 0;
        }
    }
    if (!secp256k1_scalar_set_b32_seckey(&old_scalar, share_internal->scalar)) {
        return 0;
    }
    secp256k1_scalar_set_int(&pad_sum, 0);
    secp256k1_scalar_set_int(&delta, 0);
    for (i = 0; i < helper_count; i++) {
        secp256k1_confederation_refresh_record record;
        secp256k1_confederation_channel_context channel;
        secp256k1_ge nonce;
        secp256k1_scalar pad;
        if (!secp256k1_confederation_refresh_record_parse(&record, old_internal, target, broadcast->data + 132 + i * record_len, record_len)
                || !secp256k1_eckey_pubkey_parse(&nonce, record.ephemeral_pubnonce, 33)) {
            secp256k1_scalar_clear(&old_scalar);
            return 0;
        }
        secp256k1_confederation_refresh_channel(&channel, old_internal, new_internal, old_rpd_hash, old_ksd_hash, new_rpd_hash, target, helpers, helper_count, broadcast->data + 96, record.role, share_internal->role, &nonce);
        if (!secp256k1_confederation_channel_recipient_pad(ctx, &pad, old_internal, old_internal, &channel, hostseckey32, "refresh")) {
            secp256k1_scalar_clear(&old_scalar);
            return 0;
        }
        secp256k1_scalar_add(&pad_sum, &pad_sum, &pad);
        secp256k1_scalar_clear(&pad);
    }
    {
        secp256k1_scalar ciphertext;
        int overflow;
        secp256k1_scalar_set_b32(&ciphertext, broadcast->data + 132 + helper_count * record_len + 4 + share_internal->role.admin_id * 32, &overflow);
        if (overflow) {
            secp256k1_scalar_clear(&old_scalar);
            secp256k1_scalar_clear(&pad_sum);
            return 0;
        }
        secp256k1_scalar_negate(&pad_sum, &pad_sum);
        secp256k1_scalar_add(&delta, &ciphertext, &pad_sum);
    }
    secp256k1_scalar_add(&delta, &delta, &old_scalar);
    secp256k1_scalar_clear(&pad_sum);
    secp256k1_scalar_get_b32(out32, &delta);
    if (!secp256k1_confederation_scalar_matches_pubshare(ctx, new_internal_ksd, role_index, out32)) {
        secp256k1_memzero_explicit(out32, 32);
        secp256k1_scalar_clear(&old_scalar);
        secp256k1_scalar_clear(&delta);
        return 0;
    }
    secp256k1_scalar_clear(&old_scalar);
    secp256k1_scalar_clear(&delta);
    return 1;
}

static int secp256k1_confederation_refresh_transition_prepare(const secp256k1_context *ctx, secp256k1_confederation_transition *out, unsigned char *transition_hash32, const secp256k1_confederation_rpd *old_rpd, const secp256k1_confederation_ksd *old_ksd, const secp256k1_confederation_rpd *new_rpd, const secp256k1_confederation_ksd *new_ksd, uint32_t target, const secp256k1_confederation_role_id *helpers, uint32_t helper_count) {
    const secp256k1_confederation_rpd_internal *old_internal = secp256k1_confederation_rpd_get(old_rpd);
    const secp256k1_confederation_rpd_internal *new_internal = secp256k1_confederation_rpd_get(new_rpd);
    secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_mut(out);
    uint32_t i;
    memset(out, 0, sizeof(*out));
    t->magic = SECP256K1_CONFEDERATION_TRANSITION_STRUCT_MAGIC;
    t->operation = 3;
    if (!secp256k1_confederation_rpd_hash(ctx, t->old_rpd_hash, old_rpd)
            || !secp256k1_confederation_ksd_hash(ctx, t->old_ksd_hash, old_ksd, old_rpd)
            || !secp256k1_confederation_rpd_hash(ctx, t->new_rpd_hash, new_rpd)
            || !secp256k1_confederation_ksd_hash(ctx, t->new_ksd_hash, new_ksd, new_rpd)) {
        return 0;
    }
    t->old_config_seq = old_internal->config_seq;
    t->new_config_seq = new_internal->config_seq;
    t->old_outer_epoch = old_internal->outer_epoch;
    t->new_outer_epoch = new_internal->outer_epoch;
    t->old_epoch_count = old_internal->n_groups;
    t->new_epoch_count = new_internal->n_groups;
    for (i = 0; i < old_internal->n_groups; i++) {
        t->old_epochs[i].group_id = i;
        t->old_epochs[i].share_epoch = old_internal->groups[i].share_epoch;
        t->new_epochs[i].group_id = i;
        t->new_epochs[i].share_epoch = new_internal->groups[i].share_epoch;
    }
    memcpy(t->session_id, secp256k1_confederation_ksd_get(new_ksd)->session_id, 32);
    memcpy(t->attestation_ref, new_internal->attestation_ref, 32);
    t->helper_count = helper_count;
    for (i = 0; i < helper_count; i++) {
        t->helpers[i] = helpers[i];
    }
    t->recipient_count = old_internal->groups[target].n_roles;
    for (i = 0; i < t->recipient_count; i++) {
        t->recipients[i].group_id = target;
        t->recipients[i].admin_id = i;
    }
    if (!secp256k1_confederation_transition_hash(ctx, transition_hash32, out)) {
        return 0;
    }
    memcpy(t->transcript_hash, transition_hash32, 32);
    return 1;
}

static int secp256k1_confederation_refresh_coordinator_finalize(const secp256k1_context *ctx, secp256k1_confederation_transition *transition, const secp256k1_confederation_rpd *old_rpd, const secp256k1_confederation_ksd *old_ksd, const secp256k1_confederation_rpd *new_rpd, const secp256k1_confederation_ksd *new_ksd, uint32_t target, const secp256k1_confederation_signature *authorizations, uint32_t authorization_count, const secp256k1_confederation_signature *acknowledgments, uint32_t acknowledgment_count) {
    secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_mut(transition);
    const secp256k1_confederation_rpd_internal *old_internal = secp256k1_confederation_rpd_get(old_rpd);
    const secp256k1_confederation_rpd_internal *new_internal = secp256k1_confederation_rpd_get(new_rpd);
    uint32_t i;
    (void)target;
    if (t->magic != SECP256K1_CONFEDERATION_TRANSITION_STRUCT_MAGIC || t->operation != 3 || t->signature_count != 0
            || authorization_count != t->helper_count || acknowledgment_count != t->recipient_count) {
        return 0;
    }
    for (i = 0; i < authorization_count; i++) {
        if (authorizations[i].role.group_id != t->helpers[i].group_id || authorizations[i].role.admin_id != t->helpers[i].admin_id
                || !secp256k1_confederation_verify_host_signature(ctx, old_internal, authorizations[i].role, authorizations[i].signature, t->transcript_hash, "Confederation/transition/authorize")) {
            return 0;
        }
        t->signatures[i] = authorizations[i];
    }
    for (i = 0; i < acknowledgment_count; i++) {
        if (acknowledgments[i].role.group_id != t->recipients[i].group_id || acknowledgments[i].role.admin_id != t->recipients[i].admin_id
                || !secp256k1_confederation_verify_host_signature(ctx, new_internal, acknowledgments[i].role, acknowledgments[i].signature, t->transcript_hash, "Confederation/transition/acknowledge")) {
            return 0;
        }
        t->signatures[authorization_count + i] = acknowledgments[i];
    }
    t->signature_count = authorization_count + acknowledgment_count;
    if (!secp256k1_confederation_transition_validate(ctx, transition, old_rpd, old_ksd, new_rpd, new_ksd)) {
        t->signature_count = 0;
        return 0;
    }
    return 1;
}

static int secp256k1_confederation_refresh_participant_finalize(const secp256k1_context *ctx, secp256k1_confederation_share *out_share, secp256k1_confederation_recovery *out_recovery, const secp256k1_confederation_transition *transition, const secp256k1_confederation_rpd *old_rpd, const secp256k1_confederation_ksd *old_ksd, const secp256k1_confederation_rpd *new_rpd, const secp256k1_confederation_ksd *new_ksd, secp256k1_confederation_role_id role, const unsigned char *secshare32, const unsigned char *hostseckey32, const unsigned char *recovery_nonce32) {
    secp256k1_confederation_share share;
    secp256k1_confederation_recovery recovery;
    const secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_get(transition);
    unsigned char transition_hash[32];
    uint32_t i;
    int eligible = 0;
    memset(out_share, 0, sizeof(*out_share));
    memset(out_recovery, 0, sizeof(*out_recovery));
    memset(&share, 0, sizeof(share));
    memset(&recovery, 0, sizeof(recovery));
    for (i = 0; i < t->recipient_count; i++) {
        if (t->recipients[i].group_id == role.group_id && t->recipients[i].admin_id == role.admin_id) {
            eligible = 1;
            break;
        }
    }
    if (!eligible) {
        return 0;
    }
    if (!secp256k1_confederation_transition_validate(ctx, transition, old_rpd, old_ksd, new_rpd, new_ksd)
            || !secp256k1_confederation_transition_hash(ctx, transition_hash, transition)
            || !secp256k1_confederation_share_wrap(ctx, &share, role.group_id, role.admin_id, secshare32, new_ksd, new_rpd)
            || !secp256k1_confederation_recovery_issue(ctx, &recovery, &share, hostseckey32, new_ksd, new_rpd, 3, transition_hash, recovery_nonce32)) {
        secp256k1_memclear_explicit(&share, sizeof(share));
        secp256k1_memclear_explicit(&recovery, sizeof(recovery));
        return 0;
    }
    *out_share = share;
    *out_recovery = recovery;
    secp256k1_memclear_explicit(&share, sizeof(share));
    secp256k1_memclear_explicit(&recovery, sizeof(recovery));
    return 1;
}

#endif /* SECP256K1_MODULE_CONFEDERATION_REFRESH_IMPL_H */
