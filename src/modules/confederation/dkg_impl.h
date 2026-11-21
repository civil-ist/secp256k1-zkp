/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_CONFEDERATION_DKG_IMPL_H
#define SECP256K1_MODULE_CONFEDERATION_DKG_IMPL_H

#include "dkg.h"
#include "../../eckey.h"
#include "../../ecmult_const.h"
#include "../../hash.h"
#include "../../util.h"
#include "../../../include/secp256k1_extrakeys.h"
#include "../../../include/secp256k1_schnorrsig.h"

static int secp256k1_confederation_dkg_dealer_scalar(const secp256k1_context *ctx, secp256k1_scalar *out, const unsigned char *seed32, const unsigned char *label, size_t label_len) {
    unsigned char buf[SECP256K1_CONFEDERATION_DKG_EVALUATION_DIGEST_SIZE];
    unsigned char hash[32];
    int overflow;
    if (label_len > sizeof(buf) - 32) {
        return 0;
    }
    memcpy(buf, seed32, 32);
    memcpy(buf + 32, label, label_len);
    secp256k1_confederation_hash_tagged(ctx, "Confederation/dkg/dealer_seed", buf, 32 + label_len, hash);
    secp256k1_scalar_set_b32(out, hash, &overflow);
    secp256k1_memclear_explicit(buf, sizeof(buf));
    secp256k1_memclear_explicit(hash, sizeof(hash));
    {
        int valid = !secp256k1_scalar_is_zero(out);
        secp256k1_declassify(ctx, &valid, sizeof(valid));
        return valid;
    }
}

static int secp256k1_confederation_dkg_pad_context(const secp256k1_confederation_rpd_internal *rpd, const unsigned char *rpd_hash32, secp256k1_confederation_role_id sender, secp256k1_confederation_role_id recipient, const secp256k1_ge *ephemeral_pub, const unsigned char *session_seed32, uint32_t message_index, unsigned char *out, size_t *outlen) {
    static const unsigned char zeros[32] = {0};
    secp256k1_confederation_writer writer = {NULL, NULL, NULL, NULL};
    secp256k1_ge nonce_copy = *ephemeral_pub;
    unsigned char nonce33[33];
    uint32_t sender_index, recipient_index;
    if (!secp256k1_confederation_role_index(rpd, sender, &sender_index)
            || !secp256k1_confederation_role_index(rpd, recipient, &recipient_index)) {
        return 0;
    }
    secp256k1_eckey_pubkey_serialize33(&nonce_copy, nonce33);
    writer.p = out;
    writer.end = out + *outlen;
    if (!secp256k1_confederation_write_u32(&writer, SECP256K1_CONFEDERATION_DESCRIPTOR_VERSION)
            || !secp256k1_confederation_write_u32(&writer, 0)
            || !secp256k1_confederation_write(&writer, rpd_hash32, 32)
            || !secp256k1_confederation_write(&writer, zeros, 32)
            || !secp256k1_confederation_write(&writer, zeros, 32)
            || !secp256k1_confederation_write(&writer, zeros, 32)
            || !secp256k1_confederation_write_u64(&writer, 0)
            || !secp256k1_confederation_write_u64(&writer, 0)
            || !secp256k1_confederation_write_u64(&writer, 0)
            || !secp256k1_confederation_write(&writer, session_seed32, 32)
            || !secp256k1_confederation_write(&writer, zeros, 32)
            || !secp256k1_confederation_write_u32(&writer, UINT32_MAX)
            || !secp256k1_confederation_write_u32(&writer, 0)
            || !secp256k1_confederation_write_u32(&writer, 0)
            || !secp256k1_confederation_write_u32(&writer, sender.group_id)
            || !secp256k1_confederation_write_u32(&writer, sender.admin_id)
            || !secp256k1_confederation_write_u32(&writer, recipient.group_id)
            || !secp256k1_confederation_write_u32(&writer, recipient.admin_id)
            || !secp256k1_confederation_write(&writer, rpd->roles[sender_index].host_pubkey, 33)
            || !secp256k1_confederation_write(&writer, rpd->roles[recipient_index].host_pubkey, 33)
            || !secp256k1_confederation_write(&writer, nonce33, 33)
            || !secp256k1_confederation_write_u32(&writer, recipient_index)
            || !secp256k1_confederation_write_u32(&writer, message_index)) {
        return 0;
    }
    *outlen = (size_t)(writer.p - out);
    return 1;
}

static int secp256k1_confederation_dkg_pad_from_shared(const secp256k1_context *ctx, secp256k1_scalar *out, const secp256k1_confederation_rpd_internal *rpd, const unsigned char *rpd_hash32, secp256k1_confederation_role_id sender, secp256k1_confederation_role_id recipient, const secp256k1_ge *shared, const secp256k1_ge *ephemeral_pub, const unsigned char *session_seed32, uint32_t message_index) {
    unsigned char context[512], x32[32], hash[32];
    size_t context_len = sizeof(context);
    int overflow;
    if (!secp256k1_confederation_dkg_pad_context(rpd, rpd_hash32, sender, recipient, ephemeral_pub, session_seed32, message_index, context, &context_len)) {
        return 0;
    }
    {
        secp256k1_fe x = shared->x;
        secp256k1_fe_normalize(&x);
        secp256k1_fe_get_b32(x32, &x);
    }
    {
        secp256k1_sha256 sha;
        secp256k1_sha256_initialize_tagged(secp256k1_get_hash_context(ctx), &sha, (const unsigned char *)"Confederation/dkg/pad", sizeof("Confederation/dkg/pad") - 1);
        secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, x32, 32);
        secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, context, context_len);
        secp256k1_sha256_finalize(secp256k1_get_hash_context(ctx), &sha, hash);
    }
    secp256k1_scalar_set_b32(out, hash, &overflow);
    secp256k1_memclear_explicit(context, sizeof(context));
    secp256k1_memclear_explicit(x32, sizeof(x32));
    secp256k1_memclear_explicit(hash, sizeof(hash));
    return 1;
}

static int secp256k1_confederation_dkg_self_pad(const secp256k1_context *ctx, secp256k1_scalar *out, const secp256k1_confederation_rpd_internal *rpd, const unsigned char *rpd_hash32, secp256k1_confederation_role_id sender, secp256k1_confederation_role_id recipient, const unsigned char *hostseckey32, const secp256k1_ge *ephemeral_pub, const unsigned char *session_seed32, uint32_t message_index) {
    unsigned char context[512], hash[32];
    size_t context_len = sizeof(context);
    int overflow;
    if (!secp256k1_confederation_dkg_pad_context(rpd, rpd_hash32, sender, recipient, ephemeral_pub, session_seed32, message_index, context, &context_len)) {
        return 0;
    }
    {
        secp256k1_sha256 sha;
        secp256k1_sha256_initialize_tagged(secp256k1_get_hash_context(ctx), &sha, (const unsigned char *)"Confederation/dkg/self_pad", sizeof("Confederation/dkg/self_pad") - 1);
        secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, hostseckey32, 32);
        secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, context, context_len);
        secp256k1_sha256_finalize(secp256k1_get_hash_context(ctx), &sha, hash);
    }
    secp256k1_scalar_set_b32(out, hash, &overflow);
    secp256k1_memclear_explicit(context, sizeof(context));
    secp256k1_memclear_explicit(hash, sizeof(hash));
    return 1;
}

static int secp256k1_confederation_dkg_pad(const secp256k1_context *ctx, secp256k1_scalar *out, const secp256k1_confederation_rpd_internal *rpd, const unsigned char *rpd_hash32, secp256k1_confederation_role_id sender, secp256k1_confederation_role_id recipient, const secp256k1_scalar *ephemeral_sec, const unsigned char *sender_hostseckey32, const secp256k1_ge *ephemeral_pub, const unsigned char *session_seed32, uint32_t message_index) {
    uint32_t recipient_index;
    secp256k1_ge recipient_pub, shared;
    secp256k1_gej shared_j;
    if (sender.group_id == recipient.group_id && sender.admin_id == recipient.admin_id) {
        return secp256k1_confederation_dkg_self_pad(ctx, out, rpd, rpd_hash32, sender, recipient, sender_hostseckey32, ephemeral_pub, session_seed32, message_index);
    }
    if (!secp256k1_confederation_role_index(rpd, recipient, &recipient_index)
            || !secp256k1_eckey_pubkey_parse(&recipient_pub, rpd->roles[recipient_index].host_pubkey, 33)) {
        return 0;
    }
    secp256k1_ecmult_const(&shared_j, &recipient_pub, ephemeral_sec);
    secp256k1_ge_set_gej(&shared, &shared_j);
    {
        int ret = secp256k1_confederation_dkg_pad_from_shared(ctx, out, rpd, rpd_hash32, sender, recipient, &shared, ephemeral_pub, session_seed32, message_index);
        secp256k1_gej_clear(&shared_j);
        secp256k1_ge_clear(&shared);
        return ret;
    }
}

static int secp256k1_confederation_dkg_recipient_pad(const secp256k1_context *ctx, secp256k1_scalar *out, const secp256k1_confederation_rpd_internal *rpd, const unsigned char *rpd_hash32, secp256k1_confederation_role_id sender, secp256k1_confederation_role_id recipient, const secp256k1_ge *ephemeral_pub, const unsigned char *recipient_seckey32, const unsigned char *session_seed32, uint32_t message_index) {
    secp256k1_scalar recipient_sec;
    secp256k1_gej shared_j;
    secp256k1_ge shared;
    int valid = secp256k1_scalar_set_b32_seckey(&recipient_sec, recipient_seckey32);
    secp256k1_declassify(ctx, &valid, sizeof(valid));
    if (!valid) {
        secp256k1_scalar_clear(&recipient_sec);
        return 0;
    }
    if (sender.group_id == recipient.group_id && sender.admin_id == recipient.admin_id) {
        int ret = secp256k1_confederation_dkg_self_pad(ctx, out, rpd, rpd_hash32, sender, recipient, recipient_seckey32, ephemeral_pub, session_seed32, message_index);
        secp256k1_scalar_clear(&recipient_sec);
        return ret;
    }
    secp256k1_ecmult_const(&shared_j, ephemeral_pub, &recipient_sec);
    secp256k1_ge_set_gej(&shared, &shared_j);
    {
        int ret = secp256k1_confederation_dkg_pad_from_shared(ctx, out, rpd, rpd_hash32, sender, recipient, &shared, ephemeral_pub, session_seed32, message_index);
        secp256k1_scalar_clear(&recipient_sec);
        secp256k1_gej_clear(&shared_j);
        secp256k1_ge_clear(&shared);
        return ret;
    }
}

static size_t secp256k1_confederation_dkg_record_size(const secp256k1_confederation_rpd_internal *rpd) {
    size_t size = 205 + 33 * (size_t)rpd->threshold + 4 * (size_t)rpd->n_groups;
    uint32_t i;
    for (i = 0; i < rpd->n_groups; i++) {
        size += 33 * (size_t)(rpd->groups[i].threshold - 1);
    }
    return size;
}

static int secp256k1_confederation_dkg_record_write(const secp256k1_confederation_rpd_internal *rpd, const secp256k1_confederation_dkg_record *record, secp256k1_confederation_writer *writer, int include_signature) {
    uint32_t i, j, offset = 0;
    if (!secp256k1_confederation_write_role(writer, record->role)
            || !secp256k1_confederation_write_u32(writer, record->outer_count)) {
        return 0;
    }
    for (i = 0; i < record->outer_count; i++) {
        if (!secp256k1_confederation_write_point(writer, &record->outer[i])) {
            return 0;
        }
    }
    for (i = 0; i < rpd->n_groups; i++) {
        if (!secp256k1_confederation_write_u32(writer, rpd->groups[i].threshold - 1)) {
            return 0;
        }
        for (j = 0; j < rpd->groups[i].threshold - 1; j++) {
            if (!secp256k1_confederation_write_point(writer, &record->inner[offset + j])) {
                return 0;
            }
        }
        offset += rpd->groups[i].threshold - 1;
    }
    if (!secp256k1_confederation_write(writer, record->pop, 64)
            || !secp256k1_confederation_write(writer, record->ephemeral_pubnonce, 33)
            || !secp256k1_confederation_write(writer, record->evaluation_digest, 32)
            || (include_signature && !secp256k1_confederation_write(writer, record->record_signature, 64))) {
        return 0;
    }
    return 1;
}

static int secp256k1_confederation_dkg_record_serialize(const secp256k1_context *ctx, unsigned char *out, size_t *outlen, const secp256k1_confederation_rpd_internal *rpd, const secp256k1_confederation_dkg_record *record, int include_signature) {
    secp256k1_confederation_writer writer = {NULL, NULL, NULL, NULL};
    (void)ctx;
    writer.p = out;
    writer.end = out + *outlen;
    if (!secp256k1_confederation_dkg_record_write(rpd, record, &writer, include_signature)) {
        return 0;
    }
    *outlen = (size_t)(writer.p - out);
    return 1;
}

static int secp256k1_confederation_dkg_record_parse(secp256k1_confederation_dkg_record *out, size_t *consumed, const secp256k1_confederation_rpd_internal *rpd, const unsigned char *in, size_t inlen) {
    secp256k1_confederation_reader reader;
    uint32_t i, j, offset = 0;
    memset(out, 0, sizeof(*out));
    reader.p = in;
    reader.end = in + inlen;
    if (!secp256k1_confederation_read_role(&reader, &out->role)
            || !secp256k1_confederation_read_u32(&reader, &out->outer_count)
            || out->outer_count != rpd->threshold) {
        return 0;
    }
    for (i = 0; i < out->outer_count; i++) {
        if (!secp256k1_confederation_read_point(&reader, &out->outer[i])) {
            return 0;
        }
    }
    for (i = 0; i < rpd->n_groups; i++) {
        uint32_t count;
        if (!secp256k1_confederation_read_u32(&reader, &count) || count != rpd->groups[i].threshold - 1) {
            return 0;
        }
        for (j = 0; j < count; j++) {
            if (!secp256k1_confederation_read_point(&reader, &out->inner[offset + j])) {
                return 0;
            }
        }
        offset += count;
    }
    if (!secp256k1_confederation_read(&reader, out->pop, 64)
            || !secp256k1_confederation_read(&reader, out->ephemeral_pubnonce, 33)
            || !secp256k1_confederation_read(&reader, out->evaluation_digest, 32)
            || !secp256k1_confederation_read(&reader, out->record_signature, 64)
            || reader.p != reader.end) {
        return 0;
    }
    *consumed = (size_t)(reader.p - in);
    return 1;
}

static void secp256k1_confederation_dkg_evaluation_digest(const secp256k1_context *ctx, unsigned char *out32, const unsigned char *rpd_hash32, const unsigned char *session_seed32, secp256k1_confederation_role_id role, const unsigned char *ciphertexts32, uint32_t count) {
    secp256k1_sha256 sha;
    secp256k1_sha256_initialize_tagged(secp256k1_get_hash_context(ctx), &sha, (const unsigned char *)"Confederation/dkg/evaluations", sizeof("Confederation/dkg/evaluations") - 1);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, rpd_hash32, 32);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, session_seed32, 32);
    {
        unsigned char role_bytes[8], count_bytes[4];
        secp256k1_write_be32(role_bytes, role.group_id);
        secp256k1_write_be32(role_bytes + 4, role.admin_id);
        secp256k1_write_be32(count_bytes, count);
        secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, role_bytes, 8);
        secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, count_bytes, 4);
    }
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, ciphertexts32, 32 * (size_t)count);
    secp256k1_sha256_finalize(secp256k1_get_hash_context(ctx), &sha, out32);
}

static void secp256k1_confederation_dkg_record_hash(const secp256k1_context *ctx, unsigned char *out32, const secp256k1_confederation_rpd_internal *rpd, const unsigned char *rpd_hash32, const secp256k1_confederation_dkg_record *record, const unsigned char *session_seed32) {
    unsigned char encoded[SECP256K1_CONFEDERATION_DKG_RECORD_MAX_SIZE];
    size_t len = sizeof(encoded);
    if (secp256k1_confederation_dkg_record_serialize(ctx, encoded, &len, rpd, record, 0)) {
        secp256k1_sha256 sha;
        secp256k1_sha256_initialize_tagged(secp256k1_get_hash_context(ctx), &sha, (const unsigned char *)"Confederation/dkg/record", sizeof("Confederation/dkg/record") - 1);
        secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, rpd_hash32, 32);
        secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, session_seed32, 32);
        secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, encoded, len);
        secp256k1_sha256_finalize(secp256k1_get_hash_context(ctx), &sha, out32);
    }
}

static void secp256k1_confederation_dkg_pop_hash(const secp256k1_context *ctx, unsigned char *out32, const unsigned char *rpd_hash32, const unsigned char *session_seed32, secp256k1_confederation_role_id role, const unsigned char *a0_bytes33) {
    unsigned char preimage[105];
    memcpy(preimage, rpd_hash32, 32);
    memcpy(preimage + 32, session_seed32, 32);
    secp256k1_write_be32(preimage + 64, role.group_id);
    secp256k1_write_be32(preimage + 68, role.admin_id);
    memcpy(preimage + 72, a0_bytes33, 33);
    secp256k1_confederation_hash_tagged(ctx, "Confederation/dkg/pop", preimage, sizeof(preimage), out32);
}

static int secp256k1_confederation_dkg_record_verify(const secp256k1_context *ctx, const secp256k1_confederation_rpd_internal *rpd, const unsigned char *rpd_hash32, const secp256k1_confederation_dkg_record *record, const unsigned char *session_seed32) {
    unsigned char record_hash[32], pop_hash[32];
    secp256k1_ge a0 = record->outer[0];
    secp256k1_ge ephemeral_pub;
    unsigned char a0_bytes[33];
    secp256k1_xonly_pubkey a0_xonly;
    uint32_t index;
    if (record->outer_count != rpd->threshold
            || !secp256k1_confederation_role_index(rpd, record->role, &index)
            || !secp256k1_eckey_pubkey_parse(&ephemeral_pub, record->ephemeral_pubnonce, 33)) {
        return 0;
    }
    secp256k1_confederation_dkg_record_hash(ctx, record_hash, rpd, rpd_hash32, record, session_seed32);
    if (!secp256k1_confederation_verify_raw_host_signature(ctx, rpd->roles[index].host_pubkey, record->record_signature, record_hash)) {
        return 0;
    }
    secp256k1_eckey_pubkey_serialize33(&a0, a0_bytes);
    if (!secp256k1_xonly_pubkey_parse(ctx, &a0_xonly, a0_bytes + 1)) {
        return 0;
    }
    secp256k1_confederation_dkg_pop_hash(ctx, pop_hash, rpd_hash32, session_seed32, record->role, a0_bytes);
    return secp256k1_schnorrsig_verify(ctx, record->pop, pop_hash, 32, &a0_xonly);
}

static int secp256k1_confederation_dkg_record_sign(const secp256k1_context *ctx, secp256k1_confederation_dkg_record *record, const secp256k1_confederation_rpd_internal *rpd, const unsigned char *rpd_hash32, const unsigned char *hostseckey32, const unsigned char *session_seed32) {
    unsigned char record_hash[32];
    secp256k1_keypair keypair;
    int ret;
    secp256k1_declassify(ctx, record, sizeof(*record));
    ret = secp256k1_keypair_create(ctx, &keypair, hostseckey32);
    secp256k1_declassify(ctx, &ret, sizeof(ret));
    if (!ret) {
        return 0;
    }
    secp256k1_confederation_dkg_record_hash(ctx, record_hash, rpd, rpd_hash32, record, session_seed32);
    ret = secp256k1_schnorrsig_sign32(ctx, record->record_signature, record_hash, &keypair, NULL);
    secp256k1_memclear_explicit(&keypair, sizeof(keypair));
    secp256k1_declassify(ctx, &ret, sizeof(ret));
    if (ret) {
        secp256k1_declassify(ctx, record->record_signature, sizeof(record->record_signature));
    }
    return ret;
}

#endif /* SECP256K1_MODULE_CONFEDERATION_DKG_IMPL_H */
