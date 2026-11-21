/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_CONFEDERATION_SHARE_IMPL_H
#define SECP256K1_MODULE_CONFEDERATION_SHARE_IMPL_H

#include <stddef.h>
#include <string.h>

#include "transition.h"
#include "../../eckey.h"
#include "../../ecmult.h"
#include "../../scalar.h"
#include "../../util.h"

static int secp256k1_confederation_role_index(const secp256k1_confederation_rpd_internal *rpd, secp256k1_confederation_role_id role, uint32_t *index) {
    uint32_t i;
    for (i = 0; i < secp256k1_confederation_rpd_role_count(rpd); i++) {
        if (rpd->roles[i].group_id == role.group_id && rpd->roles[i].admin_id == role.admin_id) {
            *index = i;
            return 1;
        }
    }
    return 0;
}

static int secp256k1_confederation_hostpubkey_from_secret(const secp256k1_context *ctx, secp256k1_ge *out, const unsigned char *hostseckey32) {
    secp256k1_scalar secret;
    secp256k1_gej pubj;
    int valid;
    valid = secp256k1_scalar_set_b32_seckey(&secret, hostseckey32);
    secp256k1_declassify(ctx, &valid, sizeof(valid));
    if (!valid) {
        secp256k1_scalar_clear(&secret);
        return 0;
    }
    secp256k1_ecmult_gen_gej(&ctx->ecmult_gen_ctx, &pubj, &secret);
    secp256k1_ge_set_gej(out, &pubj);
    secp256k1_scalar_clear(&secret);
    secp256k1_gej_clear(&pubj);
    return 1;
}

static int secp256k1_confederation_host_matches_bytes(const secp256k1_context *ctx, const secp256k1_confederation_rpd_internal *rpd, secp256k1_confederation_role_id role, const unsigned char *hostseckey32) {
    secp256k1_ge expected;
    unsigned char encoded[33];
    uint32_t index;
    if (!secp256k1_confederation_role_index(rpd, role, &index)
            || !secp256k1_confederation_hostpubkey_from_secret(ctx, &expected, hostseckey32)) {
        return 0;
    }
    secp256k1_declassify(ctx, &expected, sizeof(expected));
    secp256k1_eckey_pubkey_serialize33(&expected, encoded);
    secp256k1_declassify(ctx, encoded, sizeof(encoded));
    return secp256k1_memcmp_var(encoded, rpd->roles[index].host_pubkey, 33) == 0;
}

static int secp256k1_confederation_scalar_matches_pubshare(const secp256k1_context *ctx, const secp256k1_confederation_ksd_internal *ksd, uint32_t role_index, const unsigned char *scalar32) {
    secp256k1_scalar scalar;
    secp256k1_ge actual;
    secp256k1_gej actualj;
    int valid = secp256k1_scalar_set_b32_seckey(&scalar, scalar32);
    secp256k1_declassify(ctx, &valid, sizeof(valid));
    if (!valid) {
        secp256k1_scalar_clear(&scalar);
        return 0;
    }
    secp256k1_ecmult_gen_gej(&ctx->ecmult_gen_ctx, &actualj, &scalar);
    secp256k1_ge_set_gej(&actual, &actualj);
    secp256k1_scalar_clear(&scalar);
    secp256k1_gej_clear(&actualj);
    secp256k1_declassify(ctx, &actual, sizeof(actual));
    return secp256k1_ge_eq_var(&actual, &ksd->pubshares[role_index]);
}

static void secp256k1_confederation_share_declassify_metadata(const secp256k1_context *ctx, const secp256k1_confederation_share *share) {
    const secp256k1_confederation_share_internal *internal = secp256k1_confederation_share_get(share);
    secp256k1_declassify(ctx, internal, offsetof(secp256k1_confederation_share_internal, scalar));
}

int secp256k1_confederation_share_validate(const secp256k1_context *ctx, const secp256k1_confederation_share *share, const secp256k1_confederation_ksd *current_ksd, const secp256k1_confederation_rpd *current_rpd) {
    const secp256k1_confederation_share_internal *internal = secp256k1_confederation_share_get(share);
    const secp256k1_confederation_ksd_internal *ksd = secp256k1_confederation_ksd_get(current_ksd);
    const secp256k1_confederation_rpd_internal *rpd = secp256k1_confederation_rpd_get(current_rpd);
    uint32_t index;
    unsigned char rpd_hash[32];
    unsigned char ksd_hash[32];
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(share != NULL);
    ARG_CHECK(current_ksd != NULL);
    ARG_CHECK(current_rpd != NULL);
    ARG_CHECK(secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    secp256k1_confederation_share_declassify_metadata(ctx, share);
    if (!secp256k1_confederation_ksd_validate(ctx, current_ksd, current_rpd)
            || internal->magic != SECP256K1_CONFEDERATION_SHARE_STRUCT_MAGIC
            || !secp256k1_confederation_role_index(rpd, internal->role, &index)
            || internal->config_seq != rpd->config_seq
            || internal->outer_epoch != rpd->outer_epoch
            || internal->share_epoch != rpd->groups[internal->role.group_id].share_epoch) {
        return 0;
    }
    if (!secp256k1_confederation_rpd_hash(ctx, rpd_hash, current_rpd)
            || !secp256k1_confederation_ksd_hash(ctx, ksd_hash, current_ksd, current_rpd)
            || secp256k1_memcmp_var(internal->rpd_hash, rpd_hash, 32) != 0
            || secp256k1_memcmp_var(internal->ksd_hash, ksd_hash, 32) != 0) {
        return 0;
    }
    return secp256k1_confederation_scalar_matches_pubshare(ctx, ksd, index, internal->scalar);
}

int secp256k1_confederation_share_wrap(const secp256k1_context *ctx, secp256k1_confederation_share *out, uint32_t group_id, uint32_t admin_id, const unsigned char *secshare32, const secp256k1_confederation_ksd *ksd, const secp256k1_confederation_rpd *rpd) {
    secp256k1_confederation_share_internal *internal = secp256k1_confederation_share_mut(out);
    const secp256k1_confederation_ksd_internal *ksd_internal = secp256k1_confederation_ksd_get(ksd);
    const secp256k1_confederation_rpd_internal *rpd_internal = secp256k1_confederation_rpd_get(rpd);
    secp256k1_confederation_role_id role;
    uint32_t index;
    int ret;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out != NULL);
    ARG_CHECK(secshare32 != NULL);
    ARG_CHECK(ksd != NULL);
    ARG_CHECK(rpd != NULL);
    ARG_CHECK(secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    memset(out, 0, sizeof(*out));
    role.group_id = group_id;
    role.admin_id = admin_id;
    if (!secp256k1_confederation_ksd_validate(ctx, ksd, rpd)
            || !secp256k1_confederation_role_index(rpd_internal, role, &index)
            || !secp256k1_confederation_scalar_matches_pubshare(ctx, ksd_internal, index, secshare32)) {
        return 0;
    }
    memset(out, 0, sizeof(*out));
    internal->magic = SECP256K1_CONFEDERATION_SHARE_STRUCT_MAGIC;
    internal->role = role;
    if (!secp256k1_confederation_rpd_hash(ctx, internal->rpd_hash, rpd)
            || !secp256k1_confederation_ksd_hash(ctx, internal->ksd_hash, ksd, rpd)) {
        secp256k1_memzero_explicit(out, sizeof(*out));
        return 0;
    }
    internal->config_seq = rpd_internal->config_seq;
    internal->outer_epoch = rpd_internal->outer_epoch;
    internal->share_epoch = rpd_internal->groups[group_id].share_epoch;
    memcpy(internal->scalar, secshare32, 32);
    ret = secp256k1_confederation_share_validate(ctx, out, ksd, rpd);
    if (!ret) {
        secp256k1_memzero_explicit(out, sizeof(*out));
    }
    return ret;
}

int secp256k1_confederation_share_rebind(const secp256k1_context *ctx, secp256k1_confederation_share *share, const unsigned char *hostseckey32, const secp256k1_confederation_ksd *current_ksd, const secp256k1_confederation_rpd *current_rpd) {
    secp256k1_confederation_share_internal *internal = secp256k1_confederation_share_mut(share);
    const secp256k1_confederation_ksd_internal *ksd = secp256k1_confederation_ksd_get(current_ksd);
    const secp256k1_confederation_rpd_internal *rpd = secp256k1_confederation_rpd_get(current_rpd);
    uint32_t index;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(share != NULL);
    ARG_CHECK(hostseckey32 != NULL);
    ARG_CHECK(current_ksd != NULL);
    ARG_CHECK(current_rpd != NULL);
    ARG_CHECK(secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    secp256k1_confederation_share_declassify_metadata(ctx, share);
    if (internal->magic != SECP256K1_CONFEDERATION_SHARE_STRUCT_MAGIC
            || !secp256k1_confederation_ksd_validate(ctx, current_ksd, current_rpd)
            || !secp256k1_confederation_role_index(rpd, internal->role, &index)
            || !secp256k1_confederation_host_matches_bytes(ctx, rpd, internal->role, hostseckey32)
            || !secp256k1_confederation_scalar_matches_pubshare(ctx, ksd, index, internal->scalar)) {
        return 0;
    }
    if (!secp256k1_confederation_rpd_hash(ctx, internal->rpd_hash, current_rpd)
            || !secp256k1_confederation_ksd_hash(ctx, internal->ksd_hash, current_ksd, current_rpd)) {
        return 0;
    }
    internal->config_seq = rpd->config_seq;
    internal->outer_epoch = rpd->outer_epoch;
    internal->share_epoch = rpd->groups[internal->role.group_id].share_epoch;
    return secp256k1_confederation_share_validate(ctx, share, current_ksd, current_rpd);
}

#endif /* SECP256K1_MODULE_CONFEDERATION_SHARE_IMPL_H */
