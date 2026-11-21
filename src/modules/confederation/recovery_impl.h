/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_CONFEDERATION_RECOVERY_IMPL_H
#define SECP256K1_MODULE_CONFEDERATION_RECOVERY_IMPL_H

#include <string.h>

#include "recovery.h"
#include "../../eckey.h"
#include "../../hash.h"
#include "../../util.h"

static int secp256k1_confederation_recovery_write(const secp256k1_confederation_recovery_internal *recovery, secp256k1_confederation_writer *writer, int include_tag) {
    static const unsigned char zeros[32] = {0};
    if (!secp256k1_confederation_write(writer, (const unsigned char *)"CREC", 4)
            || !secp256k1_confederation_write_u32(writer, SECP256K1_CONFEDERATION_DESCRIPTOR_VERSION)
            || !secp256k1_confederation_write_role(writer, recovery->role)
            || !secp256k1_confederation_write(writer, recovery->rpd_hash, 32)
            || !secp256k1_confederation_write(writer, recovery->ksd_hash, 32)
            || !secp256k1_confederation_write_u64(writer, recovery->config_seq)
            || !secp256k1_confederation_write_u64(writer, recovery->outer_epoch)
            || !secp256k1_confederation_write_u64(writer, recovery->share_epoch)
            || !secp256k1_confederation_write_u32(writer, recovery->operation)
            || !secp256k1_confederation_write(writer, recovery->transition_hash, 32)
            || !secp256k1_confederation_write(writer, recovery->expected_pubshare, 33)
            || !secp256k1_confederation_write(writer, recovery->nonce, 32)
            || !secp256k1_confederation_write(writer, recovery->ciphertext, 32)
            || !secp256k1_confederation_write(writer, include_tag ? recovery->tag : zeros, 32)) {
        return 0;
    }
    return 1;
}

static void secp256k1_confederation_recovery_mac(const secp256k1_context *ctx, unsigned char *out32, const secp256k1_confederation_recovery_internal *recovery, const unsigned char *mac_key) {
    secp256k1_confederation_recovery_internal copy = *recovery;
    secp256k1_confederation_writer writer = {NULL, NULL, NULL, NULL};
    unsigned char encoded[SECP256K1_CONFEDERATION_RECOVERY_SIZE];
    secp256k1_hmac_sha256 hmac;
    int ret;
    memset(copy.tag, 0, 32);
    writer.p = encoded;
    writer.end = encoded + sizeof(encoded);
    ret = secp256k1_confederation_recovery_write(&copy, &writer, 0);
    VERIFY_CHECK(ret == 1);
    (void)ret;
    secp256k1_hmac_sha256_initialize(secp256k1_get_hash_context(ctx), &hmac, mac_key, 32);
    secp256k1_hmac_sha256_write(secp256k1_get_hash_context(ctx), &hmac, encoded, SECP256K1_CONFEDERATION_RECOVERY_SIZE);
    secp256k1_hmac_sha256_finalize(secp256k1_get_hash_context(ctx), &hmac, out32);
    secp256k1_hmac_sha256_clear(&hmac);
    secp256k1_memclear_explicit(encoded, sizeof(encoded));
    secp256k1_memclear_explicit(&copy, sizeof(copy));
}

static int secp256k1_confederation_recovery_tag_equal(const unsigned char *expected, const unsigned char *actual) {
    unsigned char difference[32];
    size_t i;
    int ret;
    for (i = 0; i < 32; i++) {
        difference[i] = expected[i] ^ actual[i];
    }
    ret = secp256k1_is_zero_array(difference, sizeof(difference));
    secp256k1_memclear_explicit(difference, sizeof(difference));
    return ret;
}

static void secp256k1_confederation_recovery_derive(const secp256k1_context *ctx, const char *tag, const unsigned char *master, const char *label, unsigned char *out32) {
    unsigned char input[64];
    size_t label_len = strlen(label);
    memcpy(input, master, 32);
    memcpy(input + 32, label, label_len);
    secp256k1_confederation_hash_tagged(ctx, tag, input, 32 + label_len, out32);
    secp256k1_memclear_explicit(input, sizeof(input));
}

static void secp256k1_confederation_recovery_keys(const secp256k1_context *ctx, unsigned char *enc_key, unsigned char *mac_key, const unsigned char *hostseckey32, const secp256k1_confederation_recovery_internal *recovery) {
    unsigned char master[32];
    unsigned char role[8];
    secp256k1_sha256 sha;
    secp256k1_write_be32(role, recovery->role.group_id);
    secp256k1_write_be32(role + 4, recovery->role.admin_id);
    secp256k1_sha256_initialize_tagged(secp256k1_get_hash_context(ctx), &sha, (const unsigned char *)"Confederation/recovery/kdf", sizeof("Confederation/recovery/kdf") - 1);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, hostseckey32, 32);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, recovery->nonce, 32);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, recovery->rpd_hash, 32);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, recovery->ksd_hash, 32);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, role, sizeof(role));
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, recovery->transition_hash, 32);
    secp256k1_sha256_finalize(secp256k1_get_hash_context(ctx), &sha, master);
    secp256k1_confederation_recovery_derive(ctx, "Confederation/recovery/stream", master, "encryption", enc_key);
    secp256k1_confederation_recovery_derive(ctx, "Confederation/recovery/mac", master, "authentication", mac_key);
    secp256k1_memclear_explicit(master, sizeof(master));
    secp256k1_sha256_clear(&sha);
}

static void secp256k1_confederation_recovery_stream(const secp256k1_context *ctx, unsigned char *out32, const unsigned char *enc_key, const unsigned char *nonce, uint32_t counter) {
    unsigned char input[68];
    memcpy(input, enc_key, 32);
    memcpy(input + 32, nonce, 32);
    secp256k1_write_be32(input + 64, counter);
    secp256k1_confederation_hash_tagged(ctx, "Confederation/recovery/stream", input, sizeof(input), out32);
    secp256k1_memclear_explicit(input, sizeof(input));
}

int secp256k1_confederation_recovery_issue(const secp256k1_context *ctx, secp256k1_confederation_recovery *out, const secp256k1_confederation_share *share, const unsigned char *hostseckey32, const secp256k1_confederation_ksd *ksd, const secp256k1_confederation_rpd *rpd, uint32_t operation, const unsigned char *transition_hash32, const unsigned char *recovery_nonce32) {
    const secp256k1_confederation_share_internal *share_internal = secp256k1_confederation_share_get(share);
    const secp256k1_confederation_rpd_internal *rpd_internal = secp256k1_confederation_rpd_get(rpd);
    secp256k1_confederation_recovery_internal *recovery = secp256k1_confederation_recovery_mut(out);
    unsigned char enc_key[32], mac_key[32];
    uint32_t index;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out != NULL);
    ARG_CHECK(share != NULL);
    ARG_CHECK(hostseckey32 != NULL);
    ARG_CHECK(ksd != NULL);
    ARG_CHECK(rpd != NULL);
    ARG_CHECK(transition_hash32 != NULL);
    ARG_CHECK(recovery_nonce32 != NULL);
    ARG_CHECK(secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    memset(out, 0, sizeof(*out));
    if (operation > 7 || secp256k1_is_zero_array(transition_hash32, 32)) {
        return 0;
    }
    if (!secp256k1_confederation_share_validate(ctx, share, ksd, rpd)
            || !secp256k1_confederation_role_index(rpd_internal, share_internal->role, &index)
            || !secp256k1_confederation_host_matches_bytes(ctx, rpd_internal, share_internal->role, hostseckey32)) {
        return 0;
    }
    recovery->magic = SECP256K1_CONFEDERATION_RECOVERY_STRUCT_MAGIC;
    recovery->role = share_internal->role;
    memcpy(recovery->rpd_hash, share_internal->rpd_hash, 32);
    memcpy(recovery->ksd_hash, share_internal->ksd_hash, 32);
    recovery->config_seq = share_internal->config_seq;
    recovery->outer_epoch = share_internal->outer_epoch;
    recovery->share_epoch = share_internal->share_epoch;
    recovery->operation = operation;
    memcpy(recovery->transition_hash, transition_hash32, 32);
    {
        secp256k1_ge pubshare = secp256k1_confederation_ksd_get(ksd)->pubshares[index];
        secp256k1_eckey_pubkey_serialize33(&pubshare, recovery->expected_pubshare);
    }
    memcpy(recovery->nonce, recovery_nonce32, 32);
    secp256k1_confederation_recovery_keys(ctx, enc_key, mac_key, hostseckey32, recovery);
    {
        unsigned char block[32];
        size_t i;
        secp256k1_confederation_recovery_stream(ctx, block, enc_key, recovery->nonce, 0);
        for (i = 0; i < 32; i++) {
            recovery->ciphertext[i] = share_internal->scalar[i] ^ block[i];
        }
        secp256k1_memclear_explicit(block, sizeof(block));
    }
    secp256k1_confederation_recovery_mac(ctx, recovery->tag, recovery, mac_key);
    secp256k1_memclear_explicit(enc_key, sizeof(enc_key));
    secp256k1_memclear_explicit(mac_key, sizeof(mac_key));
    return 1;
}

int secp256k1_confederation_recovery_open(const secp256k1_context *ctx, secp256k1_confederation_share *out, const secp256k1_confederation_recovery *recovery, const unsigned char *hostseckey32, const secp256k1_confederation_ksd *current_ksd, const secp256k1_confederation_rpd *current_rpd) {
    secp256k1_confederation_recovery_internal package = *secp256k1_confederation_recovery_get(recovery);
    const secp256k1_confederation_rpd_internal *rpd = secp256k1_confederation_rpd_get(current_rpd);
    unsigned char enc_key[32], mac_key[32], expected_tag[32], plaintext[32], expected_pubshare[33];
    uint32_t index;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out != NULL);
    ARG_CHECK(recovery != NULL);
    ARG_CHECK(hostseckey32 != NULL);
    ARG_CHECK(current_ksd != NULL);
    ARG_CHECK(current_rpd != NULL);
    ARG_CHECK(secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    memset(out, 0, sizeof(*out));
    if (package.magic != SECP256K1_CONFEDERATION_RECOVERY_STRUCT_MAGIC
            || !secp256k1_confederation_ksd_validate(ctx, current_ksd, current_rpd)
            || !secp256k1_confederation_role_index(rpd, package.role, &index)) {
        return 0;
    }
    secp256k1_confederation_recovery_keys(ctx, enc_key, mac_key, hostseckey32, &package);
    secp256k1_confederation_recovery_mac(ctx, expected_tag, &package, mac_key);
    {
        int tag_valid = secp256k1_confederation_recovery_tag_equal(expected_tag, package.tag);
        secp256k1_declassify(ctx, &tag_valid, sizeof(tag_valid));
        secp256k1_memclear_explicit(expected_tag, sizeof(expected_tag));
        if (!tag_valid) {
            secp256k1_memclear_explicit(enc_key, sizeof(enc_key));
            secp256k1_memclear_explicit(mac_key, sizeof(mac_key));
            return 0;
        }
    }
    {
        secp256k1_ge pubshare = secp256k1_confederation_ksd_get(current_ksd)->pubshares[index];
        secp256k1_eckey_pubkey_serialize33(&pubshare, expected_pubshare);
    }
    if (secp256k1_memcmp_var(expected_pubshare, package.expected_pubshare, 33) != 0
            || !secp256k1_confederation_host_matches_bytes(ctx, rpd, package.role, hostseckey32)) {
        secp256k1_memclear_explicit(enc_key, sizeof(enc_key));
        secp256k1_memclear_explicit(mac_key, sizeof(mac_key));
        return 0;
    }
    {
        unsigned char block[32];
        size_t i;
        secp256k1_confederation_recovery_stream(ctx, block, enc_key, package.nonce, 0);
        for (i = 0; i < 32; i++) {
            plaintext[i] = package.ciphertext[i] ^ block[i];
        }
        secp256k1_memclear_explicit(block, sizeof(block));
    }
    secp256k1_memclear_explicit(enc_key, sizeof(enc_key));
    secp256k1_memclear_explicit(mac_key, sizeof(mac_key));
    if (!secp256k1_confederation_share_wrap(ctx, out, package.role.group_id, package.role.admin_id, plaintext, current_ksd, current_rpd)) {
        secp256k1_memclear_explicit(plaintext, sizeof(plaintext));
        return 0;
    }
    secp256k1_memclear_explicit(plaintext, sizeof(plaintext));
    return 1;
}

int secp256k1_confederation_recovery_serialize(const secp256k1_context *ctx, unsigned char *out, size_t *outlen, const secp256k1_confederation_recovery *recovery) {
    secp256k1_confederation_writer writer = {NULL, NULL, NULL, NULL};
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out != NULL);
    ARG_CHECK(outlen != NULL);
    ARG_CHECK(recovery != NULL);
    if (secp256k1_confederation_recovery_get(recovery)->magic != SECP256K1_CONFEDERATION_RECOVERY_STRUCT_MAGIC) {
        return 0;
    }
    if (*outlen < SECP256K1_CONFEDERATION_RECOVERY_SIZE) {
        *outlen = SECP256K1_CONFEDERATION_RECOVERY_SIZE;
        return 0;
    }
    writer.p = out;
    writer.end = out + *outlen;
    if (!secp256k1_confederation_recovery_write(secp256k1_confederation_recovery_get(recovery), &writer, 1)) {
        return 0;
    }
    *outlen = (size_t)(writer.p - out);
    return 1;
}

size_t secp256k1_confederation_recovery_serialized_size(const secp256k1_context *ctx, const secp256k1_confederation_recovery *recovery) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(recovery != NULL);
    return secp256k1_confederation_recovery_get(recovery)->magic == SECP256K1_CONFEDERATION_RECOVERY_STRUCT_MAGIC
        ? SECP256K1_CONFEDERATION_RECOVERY_SIZE : 0;
}

int secp256k1_confederation_recovery_parse(const secp256k1_context *ctx, secp256k1_confederation_recovery *out, const unsigned char *in, size_t inlen, const unsigned char *hostseckey32) {
    secp256k1_confederation_reader reader;
    secp256k1_confederation_recovery_internal *package = secp256k1_confederation_recovery_mut(out);
    uint32_t version;
    int ret = 0;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out != NULL);
    ARG_CHECK(in != NULL);
    ARG_CHECK(hostseckey32 != NULL);
    memset(out, 0, sizeof(*out));
    if (inlen != SECP256K1_CONFEDERATION_RECOVERY_SIZE) {
        goto fail;
    }
    reader.p = in + 4;
    reader.end = in + inlen;
    package->magic = SECP256K1_CONFEDERATION_RECOVERY_STRUCT_MAGIC;

    if (memcmp(in, "CREC", 4) != 0
            || !secp256k1_confederation_read_u32(&reader, &version)) {
        goto fail;
    }
    if (version != SECP256K1_CONFEDERATION_DESCRIPTOR_VERSION
            || !secp256k1_confederation_read_role(&reader, &package->role)
            || !secp256k1_confederation_read(&reader, package->rpd_hash, 32)
            || !secp256k1_confederation_read(&reader, package->ksd_hash, 32)
            || !secp256k1_confederation_read_u64(&reader, &package->config_seq)
            || !secp256k1_confederation_read_u64(&reader, &package->outer_epoch)
            || !secp256k1_confederation_read_u64(&reader, &package->share_epoch)
            || !secp256k1_confederation_read_u32(&reader, &package->operation)
            || !secp256k1_confederation_read(&reader, package->transition_hash, 32)
            || !secp256k1_confederation_read(&reader, package->expected_pubshare, 33)
            || !secp256k1_confederation_read(&reader, package->nonce, 32)
            || !secp256k1_confederation_read(&reader, package->ciphertext, 32)
            || !secp256k1_confederation_read(&reader, package->tag, 32)
            || reader.p != reader.end) {
        goto fail;
    }
    {
        unsigned char enc_key[32], mac_key[32], expected_tag[32];
        secp256k1_confederation_recovery_keys(ctx, enc_key, mac_key, hostseckey32, package);
        secp256k1_confederation_recovery_mac(ctx, expected_tag, package, mac_key);
        ret = secp256k1_confederation_recovery_tag_equal(expected_tag, package->tag);
        secp256k1_declassify(ctx, &ret, sizeof(ret));
        secp256k1_memclear_explicit(expected_tag, sizeof(expected_tag));
        secp256k1_memclear_explicit(enc_key, sizeof(enc_key));
        secp256k1_memclear_explicit(mac_key, sizeof(mac_key));
    }
    if (ret) {
        return 1;
    }
fail:
    memset(out, 0, sizeof(*out));
    return 0;
}

#endif /* SECP256K1_MODULE_CONFEDERATION_RECOVERY_IMPL_H */
