/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_CONFEDERATION_CHANNEL_IMPL_H
#define SECP256K1_MODULE_CONFEDERATION_CHANNEL_IMPL_H

#include "channel.h"
#include "../../eckey.h"
#include "../../ecmult_const.h"
#include "../../hash.h"
#include "../../util.h"

#define SECP256K1_CONFEDERATION_CHANNEL_CONTEXT_MAX_SIZE 2048

static int secp256k1_confederation_channel_write_context(const secp256k1_confederation_rpd_internal *sender_rpd, const secp256k1_confederation_rpd_internal *recipient_rpd, const secp256k1_confederation_channel_context *context, unsigned char *out, size_t *outlen) {
    secp256k1_confederation_writer writer = {NULL, NULL, NULL, NULL};
    uint32_t sender_index;
    uint32_t i;
    writer.p = out;
    writer.end = out + *outlen;
    if (!secp256k1_confederation_role_index(sender_rpd, context->sender, &sender_index)
            || context->recipient_index >= secp256k1_confederation_rpd_role_count(recipient_rpd)
            || recipient_rpd->roles[context->recipient_index].group_id != context->recipient.group_id
            || recipient_rpd->roles[context->recipient_index].admin_id != context->recipient.admin_id
            || !secp256k1_confederation_write_u32(&writer, SECP256K1_CONFEDERATION_DESCRIPTOR_VERSION)
            || !secp256k1_confederation_write_u32(&writer, context->operation)
            || !secp256k1_confederation_write(&writer, context->old_rpd_hash, 32)
            || !secp256k1_confederation_write(&writer, context->old_ksd_hash, 32)
            || !secp256k1_confederation_write(&writer, context->new_rpd_hash, 32)
            || !secp256k1_confederation_write(&writer, context->new_ksd_hash, 32)
            || !secp256k1_confederation_write_u64(&writer, context->old_config_seq)
            || !secp256k1_confederation_write_u64(&writer, context->old_outer_epoch)
            || !secp256k1_confederation_write_u64(&writer, context->target_share_epoch)
            || !secp256k1_confederation_write(&writer, context->session_context, 32)
            || !secp256k1_confederation_write(&writer, context->params_hash, 32)
            || !secp256k1_confederation_write_u32(&writer, context->target_group_id)
            || !secp256k1_confederation_write_u32(&writer, context->target_coordinate)
            || !secp256k1_confederation_write_u32(&writer, context->helper_count)) {
        return 0;
    }
    for (i = 0; i < context->helper_count; i++) {
        if (!secp256k1_confederation_write_role(&writer, context->helpers[i])) {
            return 0;
        }
    }
    {
        secp256k1_ge nonce = context->ephemeral_pub;
        unsigned char nonce33[33];
        secp256k1_eckey_pubkey_serialize33(&nonce, nonce33);
        if (!secp256k1_confederation_write_role(&writer, context->sender)
                || !secp256k1_confederation_write_role(&writer, context->recipient)
                || !secp256k1_confederation_write(&writer, sender_rpd->roles[sender_index].host_pubkey, 33)
                || !secp256k1_confederation_write(&writer, recipient_rpd->roles[context->recipient_index].host_pubkey, 33)
                || !secp256k1_confederation_write(&writer, nonce33, 33)
                || !secp256k1_confederation_write_u32(&writer, context->recipient_index)
                || !secp256k1_confederation_write_u32(&writer, context->message_index)) {
            return 0;
        }
    }
    *outlen = (size_t)(writer.p - out);
    return 1;
}

static int secp256k1_confederation_channel_pad_from_shared(const secp256k1_context *ctx, secp256k1_scalar *out, const secp256k1_confederation_rpd_internal *sender_rpd, const secp256k1_confederation_rpd_internal *recipient_rpd, const secp256k1_confederation_channel_context *context, const secp256k1_ge *shared, const char *operation_name) {
    unsigned char encoded[SECP256K1_CONFEDERATION_CHANNEL_CONTEXT_MAX_SIZE];
    unsigned char x32[32], hash[32], tag[96];
    size_t encoded_len = sizeof(encoded);
    int overflow;
    int name_len = strlen(operation_name);
    if (!secp256k1_confederation_channel_write_context(sender_rpd, recipient_rpd, context, encoded, &encoded_len)
            || name_len > 80) {
        return 0;
    }
    memcpy(tag, "Confederation/", 14);
    memcpy(tag + 14, operation_name, name_len);
    memcpy(tag + 14 + name_len, "/pad", 5);
    {
        secp256k1_fe x = shared->x;
        secp256k1_fe_normalize(&x);
        secp256k1_fe_get_b32(x32, &x);
    }
    {
        secp256k1_sha256 sha;
        secp256k1_sha256_initialize_tagged(secp256k1_get_hash_context(ctx), &sha, tag, strlen((const char *)tag));
        secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, x32, 32);
        secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, encoded, encoded_len);
        secp256k1_sha256_finalize(secp256k1_get_hash_context(ctx), &sha, hash);
    }
    secp256k1_scalar_set_b32(out, hash, &overflow);
    secp256k1_memclear_explicit(encoded, sizeof(encoded));
    secp256k1_memclear_explicit(x32, sizeof(x32));
    secp256k1_memclear_explicit(hash, sizeof(hash));
    secp256k1_memclear_explicit(tag, sizeof(tag));
    return 1;
}

static int secp256k1_confederation_channel_self_pad(const secp256k1_context *ctx, secp256k1_scalar *out, const secp256k1_confederation_rpd_internal *sender_rpd, const secp256k1_confederation_rpd_internal *recipient_rpd, const secp256k1_confederation_channel_context *context, const unsigned char *hostseckey32, const char *operation_name) {
    unsigned char encoded[SECP256K1_CONFEDERATION_CHANNEL_CONTEXT_MAX_SIZE];
    unsigned char hash[32], tag[96];
    size_t encoded_len = sizeof(encoded);
    int overflow;
    int name_len = strlen(operation_name);
    if (!secp256k1_confederation_channel_write_context(sender_rpd, recipient_rpd, context, encoded, &encoded_len)
            || name_len > 80) {
        return 0;
    }
    memcpy(tag, "Confederation/", 14);
    memcpy(tag + 14, operation_name, name_len);
    memcpy(tag + 14 + name_len, "/self_pad", 10);
    {
        secp256k1_sha256 sha;
        secp256k1_sha256_initialize_tagged(secp256k1_get_hash_context(ctx), &sha, tag, strlen((const char *)tag));
        secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, hostseckey32, 32);
        secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, encoded, encoded_len);
        secp256k1_sha256_finalize(secp256k1_get_hash_context(ctx), &sha, hash);
    }
    secp256k1_scalar_set_b32(out, hash, &overflow);
    secp256k1_memclear_explicit(encoded, sizeof(encoded));
    secp256k1_memclear_explicit(hash, sizeof(hash));
    secp256k1_memclear_explicit(tag, sizeof(tag));
    return 1;
}

static int secp256k1_confederation_channel_pad(const secp256k1_context *ctx, secp256k1_scalar *out, const secp256k1_confederation_rpd_internal *sender_rpd, const secp256k1_confederation_rpd_internal *recipient_rpd, const secp256k1_confederation_channel_context *context, const secp256k1_scalar *ephemeral_sec, const unsigned char *hostseckey32, const char *operation_name) {
    secp256k1_ge recipient_pub, shared;
    secp256k1_gej shared_j;
    int ret;
    if (sender_rpd == recipient_rpd
            && context->sender.group_id == context->recipient.group_id
            && context->sender.admin_id == context->recipient.admin_id) {
        return secp256k1_confederation_channel_self_pad(ctx, out, sender_rpd, recipient_rpd, context, hostseckey32, operation_name);
    }
    if (!secp256k1_eckey_pubkey_parse(&recipient_pub, recipient_rpd->roles[context->recipient_index].host_pubkey, 33)) {
        return 0;
    }
    secp256k1_ecmult_const(&shared_j, &recipient_pub, ephemeral_sec);
    secp256k1_ge_set_gej(&shared, &shared_j);
    ret = secp256k1_confederation_channel_pad_from_shared(ctx, out, sender_rpd, recipient_rpd, context, &shared, operation_name);
    secp256k1_gej_clear(&shared_j);
    secp256k1_ge_clear(&shared);
    return ret;
}

static int secp256k1_confederation_channel_recipient_pad(const secp256k1_context *ctx, secp256k1_scalar *out, const secp256k1_confederation_rpd_internal *sender_rpd, const secp256k1_confederation_rpd_internal *recipient_rpd, const secp256k1_confederation_channel_context *context, const unsigned char *recipient_seckey32, const char *operation_name) {
    secp256k1_scalar recipient_sec;
    secp256k1_ge shared;
    secp256k1_gej shared_j;
    int valid = secp256k1_scalar_set_b32_seckey(&recipient_sec, recipient_seckey32);
    int ret;
    secp256k1_declassify(ctx, &valid, sizeof(valid));
    if (!valid) {
        secp256k1_scalar_clear(&recipient_sec);
        return 0;
    }
    if (sender_rpd == recipient_rpd
            && context->sender.group_id == context->recipient.group_id
            && context->sender.admin_id == context->recipient.admin_id) {
        ret = secp256k1_confederation_channel_self_pad(ctx, out, sender_rpd, recipient_rpd, context, recipient_seckey32, operation_name);
        secp256k1_scalar_clear(&recipient_sec);
        return ret;
    }
    secp256k1_ecmult_const(&shared_j, &context->ephemeral_pub, &recipient_sec);
    secp256k1_ge_set_gej(&shared, &shared_j);
    ret = secp256k1_confederation_channel_pad_from_shared(ctx, out, sender_rpd, recipient_rpd, context, &shared, operation_name);
    secp256k1_scalar_clear(&recipient_sec);
    secp256k1_gej_clear(&shared_j);
    secp256k1_ge_clear(&shared);
    return ret;
}

static int secp256k1_confederation_channel_dealer_scalar(const secp256k1_context *ctx, secp256k1_scalar *out, const unsigned char *seed32, const unsigned char *label, size_t label_len, const char *operation_name) {
    unsigned char buf[288], hash[32], tag[112];
    int overflow;
    int name_len = strlen(operation_name);
    if (label_len > 256 || name_len > 80) {
        return 0;
    }
    memcpy(buf, seed32, 32);
    memcpy(buf + 32, label, label_len);
    memcpy(tag, "Confederation/", 14);
    memcpy(tag + 14, operation_name, name_len);
    memcpy(tag + 14 + name_len, "/dealer_seed", 13);
    secp256k1_confederation_hash_tagged(ctx, (const char *)tag, buf, 32 + label_len, hash);
    secp256k1_scalar_set_b32(out, hash, &overflow);
    secp256k1_memclear_explicit(buf, sizeof(buf));
    secp256k1_memclear_explicit(hash, sizeof(hash));
    secp256k1_memclear_explicit(tag, sizeof(tag));
    return !secp256k1_scalar_is_zero(out);
}

#endif /* SECP256K1_MODULE_CONFEDERATION_CHANNEL_IMPL_H */
