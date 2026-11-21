/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_CONFEDERATION_SIGN_IMPL_H
#define SECP256K1_MODULE_CONFEDERATION_SIGN_IMPL_H

#include "sign.h"
#include "../../eckey.h"
#include "../../hash.h"
#include "../../util.h"
#include "../../../include/secp256k1_schnorrsig.h"

static void secp256k1_confederation_sign_sha256(const secp256k1_context *ctx, unsigned char *out32, const unsigned char *data, size_t len) {
    secp256k1_sha256 sha;
    (void)ctx;
    secp256k1_sha256_initialize(&sha);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, data, len);
    secp256k1_sha256_finalize(secp256k1_get_hash_context(ctx), &sha, out32);
}

static int secp256k1_confederation_d_sign_write(const secp256k1_confederation_sign_session_internal *session, unsigned char *out, size_t *outlen) {
    secp256k1_confederation_writer writer = {NULL, NULL, NULL, NULL};
    uint32_t i, j;
    uint32_t offset = 0;
    writer.p = out;
    writer.end = out + *outlen;
    if (!secp256k1_confederation_write(&writer, (const unsigned char *)"CSGN", 4)
            || !secp256k1_confederation_write_u32(&writer, SECP256K1_CONFEDERATION_DESCRIPTOR_VERSION)
            || !secp256k1_confederation_write(&writer, session->session_id, 32)
            || !secp256k1_confederation_write(&writer, session->rpd_hash, 32)
            || !secp256k1_confederation_write(&writer, session->ksd_hash, 32)
            || !secp256k1_confederation_write_u64(&writer, session->config_seq)
            || !secp256k1_confederation_write_u64(&writer, session->outer_epoch)
            || !secp256k1_confederation_write_u32(&writer, session->group_count)) {
        return 0;
    }
    for (i = 0; i < session->group_count; i++) {
        if (!secp256k1_confederation_write_u32(&writer, i)
                || !secp256k1_confederation_write_u64(&writer, session->share_epochs[i])) {
            return 0;
        }
    }
    if (!secp256k1_confederation_write(&writer, session->tweak_cache_hash, 32)
            || !secp256k1_confederation_write_point(&writer, &session->tweak.pk)
            || !secp256k1_confederation_write_u32(&writer, session->outer_count)) {
        return 0;
    }
    for (i = 0; i < session->outer_count; i++) {
        if (!secp256k1_confederation_write_u32(&writer, session->group_ids[i])) {
            return 0;
        }
    }
    if (!secp256k1_confederation_write_u32(&writer, session->inner_count)) {
        return 0;
    }
    for (i = 0; i < session->inner_count; i++) {
        if (!secp256k1_confederation_write_u32(&writer, session->group_ids[i])
                || !secp256k1_confederation_write_u32(&writer, session->inner_counts[i])) {
            return 0;
        }
        for (j = 0; j < session->inner_counts[i]; j++) {
            if (!secp256k1_confederation_write_u32(&writer, session->admin_ids[offset + j])) {
                return 0;
            }
        }
        offset += session->inner_counts[i];
    }
    *outlen = (size_t)(writer.p - out);
    return 1;
}

static size_t secp256k1_confederation_d_sign_size(const secp256k1_confederation_rpd_internal *rpd, uint32_t outer_count, uint32_t signer_count) {
    return 4 + 4 + 3 * 32 + 2 * 8 + 4 + 12 * (size_t)rpd->n_groups + 32 + 33 + 4
        + 4 * (size_t)outer_count + 4 + 8 * (size_t)outer_count + 4 * (size_t)signer_count;
}

static int secp256k1_confederation_sign_selection_valid(const secp256k1_confederation_sign_session_internal *session, const secp256k1_confederation_rpd_internal *rpd) {
    uint32_t offset = 0;
    uint32_t i, j;
    if (session->outer_count != session->inner_count
            || session->outer_count < rpd->threshold
            || session->outer_count > rpd->n_groups) {
        return 0;
    }
    for (i = 0; i < session->outer_count; i++) {
        uint32_t group = session->group_ids[i];
        if (group >= rpd->n_groups || (i > 0 && group <= session->group_ids[i - 1])
                || session->inner_counts[i] < rpd->groups[group].threshold
                || session->inner_counts[i] > rpd->groups[group].n_roles
                || offset > SECP256K1_CONFEDERATION_MAX_ROLES - session->inner_counts[i]) {
            return 0;
        }
        for (j = 0; j < session->inner_counts[i]; j++) {
            uint32_t admin = session->admin_ids[offset + j];
            uint32_t role_index = session->role_indices[offset + j];
            if (admin >= rpd->groups[group].n_roles
                    || (j > 0 && admin <= session->admin_ids[offset + j - 1])
                    || role_index >= secp256k1_confederation_rpd_role_count(rpd)
                    || rpd->roles[role_index].group_id != group
                    || rpd->roles[role_index].admin_id != admin) {
                return 0;
            }
        }
        offset += session->inner_counts[i];
    }
    return offset == session->signer_count && offset <= SECP256K1_CONFEDERATION_MAX_ROLES;
}

static int secp256k1_confederation_sign_session_init_internal(const secp256k1_context *ctx, secp256k1_confederation_sign_session_internal *out, unsigned char *d_sign_out, size_t *d_sign_outlen, const secp256k1_confederation_rpd *rpd_pub, const secp256k1_confederation_ksd *ksd_pub, const unsigned char *session_id32, const uint32_t *group_ids, uint32_t outer_count, const uint32_t *inner_counts, const uint32_t *admin_ids, uint32_t signer_count, const unsigned char *tweak_sequence, size_t tweak_sequence_len) {
    const secp256k1_confederation_rpd_internal *rpd = secp256k1_confederation_rpd_get(rpd_pub);
    const secp256k1_confederation_ksd_internal *ksd = secp256k1_confederation_ksd_get(ksd_pub);
    secp256k1_frost_tweak_cache cache;
    secp256k1_pubkey base_key;
    unsigned char base33[33], encoded[SECP256K1_CONFEDERATION_MAX_D_SIGN_SIZE];
    size_t encoded_len = sizeof(encoded);
    size_t required;
    uint32_t offset = 0;
    uint32_t i, j;
    uint32_t tweak_count;
    memset(out, 0, sizeof(*out));
    secp256k1_declassify(ctx, session_id32, 32);
    if (!secp256k1_confederation_ksd_validate(ctx, ksd_pub, rpd_pub)
            || secp256k1_is_zero_array(session_id32, 32)
            || outer_count == 0 || outer_count > rpd->n_groups || signer_count > SECP256K1_CONFEDERATION_MAX_ROLES
            || group_ids == NULL || inner_counts == NULL || admin_ids == NULL) {
        return 0;
    }
    out->magic = SECP256K1_CONFEDERATION_SIGN_SESSION_MAGIC;
    out->outer_count = outer_count;
    out->inner_count = outer_count;
    out->signer_count = signer_count;
    memcpy(out->session_id, session_id32, 32);
    out->config_seq = rpd->config_seq;
    out->outer_epoch = rpd->outer_epoch;
    out->group_count = rpd->n_groups;
    for (i = 0; i < rpd->n_groups; i++) {
        out->share_epochs[i] = rpd->groups[i].share_epoch;
    }
    for (i = 0; i < outer_count; i++) {
        out->group_ids[i] = group_ids[i];
        out->inner_counts[i] = inner_counts[i];
        for (j = 0; j < inner_counts[i]; j++) {
            secp256k1_confederation_role_id role;
            if (offset >= signer_count || offset >= SECP256K1_CONFEDERATION_MAX_ROLES) {
                goto fail;
            }
            role.group_id = group_ids[i];
            role.admin_id = admin_ids[offset];
            out->admin_ids[offset] = admin_ids[offset];
            if (!secp256k1_confederation_role_index(rpd, role, &out->role_indices[offset])) {
                goto fail;
            }
            offset++;
        }
    }
    if (offset != signer_count || !secp256k1_confederation_sign_selection_valid(out, rpd)
            || !secp256k1_confederation_rpd_hash(ctx, out->rpd_hash, rpd_pub)
            || !secp256k1_confederation_ksd_hash(ctx, out->ksd_hash, ksd_pub, rpd_pub)
            || tweak_sequence_len < 4 || tweak_sequence_len > SECP256K1_CONFEDERATION_MAX_TWEAK_SEQUENCE_SIZE) {
        goto fail;
    }
    tweak_count = secp256k1_read_be32(tweak_sequence);
    if (tweak_count > SECP256K1_CONFEDERATION_MAX_TWEAKS || tweak_sequence_len != 4 + 33 * (size_t)tweak_count) {
        goto fail;
    }
    {
        secp256k1_ge base = ksd->x;
        secp256k1_eckey_pubkey_serialize33(&base, base33);
    }
    if (!secp256k1_ec_pubkey_parse(ctx, &base_key, base33, sizeof(base33))
            || !secp256k1_frost_tweak_cache_init(ctx, &cache, &base_key)) {
        goto fail;
    }
    for (i = 0; i < tweak_count; i++) {
        const unsigned char *tweak = tweak_sequence + 4 + 33 * (size_t)i;
        int is_xonly = tweak[32];
        if ((is_xonly != 0 && is_xonly != 1)
                || !secp256k1_frost_pubkey_tweak_add_internal(ctx, NULL, &cache, tweak, is_xonly)) {
            goto fail;
        }
    }
    if (!secp256k1_frost_tweak_cache_load(ctx, &out->tweak, &cache)) {
        goto fail;
    }
    {
        secp256k1_sha256 sha;
        secp256k1_sha256_initialize_tagged(secp256k1_get_hash_context(ctx), &sha, (const unsigned char *)"Confederation/sign/tweak_cache", sizeof("Confederation/sign/tweak_cache") - 1);
        secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, base33, 33);
        secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, tweak_sequence, tweak_sequence_len);
        secp256k1_sha256_finalize(secp256k1_get_hash_context(ctx), &sha, out->tweak_cache_hash);
    }
    secp256k1_declassify(ctx, out, sizeof(*out));
    if (!secp256k1_confederation_d_sign_write(out, encoded, &encoded_len)) {
        goto fail;
    }
    required = secp256k1_confederation_d_sign_size(rpd, outer_count, signer_count);
    if (encoded_len != required) {
        goto fail;
    }
    if (*d_sign_outlen < required) {
        *d_sign_outlen = required;
        goto fail;
    }
    memcpy(d_sign_out, encoded, required);
    *d_sign_outlen = required;
    out->d_sign_len = required;
    secp256k1_confederation_sign_sha256(ctx, out->d_sign_hash, encoded, required);
    secp256k1_declassify(ctx, out, sizeof(*out));
    secp256k1_declassify(ctx, d_sign_out, required);
    return 1;
fail:
    memset(out, 0, sizeof(*out));
    return 0;
}

static int secp256k1_confederation_sign_session_valid(const secp256k1_context *ctx, const secp256k1_confederation_sign_session_internal *session, const secp256k1_confederation_rpd *rpd_pub, const secp256k1_confederation_ksd *ksd_pub) {
    const secp256k1_confederation_rpd_internal *rpd = secp256k1_confederation_rpd_get(rpd_pub);
    const secp256k1_confederation_ksd_internal *ksd = secp256k1_confederation_ksd_get(ksd_pub);
    unsigned char rpd_hash[32], ksd_hash[32];
    uint32_t i;
    if (session->magic != SECP256K1_CONFEDERATION_SIGN_SESSION_MAGIC
            || !secp256k1_confederation_ksd_validate(ctx, ksd_pub, rpd_pub)
            || session->group_count != rpd->n_groups
            || session->config_seq != rpd->config_seq || session->outer_epoch != rpd->outer_epoch
            || session->d_sign_len == 0 || session->d_sign_len > SECP256K1_CONFEDERATION_MAX_D_SIGN_SIZE
            || secp256k1_ge_is_infinity(&session->tweak.pk)
            || !secp256k1_ge_eq_var(&session->tweak.thresh_pk, &ksd->x)
            || !secp256k1_confederation_sign_selection_valid(session, rpd)) {
        return 0;
    }
    for (i = 0; i < rpd->n_groups; i++) {
        if (session->share_epochs[i] != rpd->groups[i].share_epoch) {
            return 0;
        }
    }
    return secp256k1_confederation_rpd_hash(ctx, rpd_hash, rpd_pub)
        && secp256k1_confederation_ksd_hash(ctx, ksd_hash, ksd_pub, rpd_pub)
        && secp256k1_memcmp_var(session->rpd_hash, rpd_hash, 32) == 0
        && secp256k1_memcmp_var(session->ksd_hash, ksd_hash, 32) == 0;
}

static int secp256k1_confederation_d_sign_check(const secp256k1_context *ctx, const secp256k1_confederation_sign_session_internal *session, const secp256k1_confederation_rpd *rpd, const secp256k1_confederation_ksd *ksd, const unsigned char *d_sign, size_t d_sign_len) {
    unsigned char expected[SECP256K1_CONFEDERATION_MAX_D_SIGN_SIZE];
    unsigned char expected_hash[32];
    size_t expected_len = sizeof(expected);
    if (!secp256k1_confederation_sign_session_valid(ctx, session, rpd, ksd)
            || d_sign_len != session->d_sign_len
            || !secp256k1_confederation_d_sign_write(session, expected, &expected_len)
            || expected_len != d_sign_len
            || secp256k1_memcmp_var(expected, d_sign, d_sign_len) != 0) {
        return 0;
    }
    secp256k1_confederation_sign_sha256(ctx, expected_hash, d_sign, d_sign_len);
    return secp256k1_memcmp_var(expected_hash, session->d_sign_hash, 32) == 0;
}

static int secp256k1_confederation_nonce_transcript_write_internal(const secp256k1_context *ctx, unsigned char *out, size_t *outlen, const secp256k1_confederation_sign_session_internal *session, const secp256k1_frost_pubnonce *const *pubnonces) {
    secp256k1_confederation_writer writer = {NULL, NULL, NULL, NULL};
    size_t required = 12 + 74 * (size_t)session->signer_count;
    uint32_t i;
    if (*outlen < required) {
        *outlen = required;
        return 0;
    }
    writer.p = out;
    writer.end = out + *outlen;
    if (!secp256k1_confederation_write(&writer, (const unsigned char *)"CNON", 4)
            || !secp256k1_confederation_write_u32(&writer, SECP256K1_CONFEDERATION_DESCRIPTOR_VERSION)
            || !secp256k1_confederation_write_u32(&writer, session->signer_count)) {
        return 0;
    }
    for (i = 0; i < session->signer_count; i++) {
        secp256k1_ge points[2];
        secp256k1_confederation_role_id role;
        if (!secp256k1_frost_pubnonce_load(ctx, points, pubnonces[i])) {
            return 0;
        }
        role.group_id = 0;
        role.admin_id = session->admin_ids[i];
        {
            uint32_t offset = 0;
            uint32_t g;
            for (g = 0; g < session->outer_count; g++) {
                if (i < offset + session->inner_counts[g]) {
                    role.group_id = session->group_ids[g];
                    break;
                }
                offset += session->inner_counts[g];
            }
        }
        if (!secp256k1_confederation_write_role(&writer, role)
                || !secp256k1_confederation_write_point(&writer, &points[0])
                || !secp256k1_confederation_write_point(&writer, &points[1])) {
            return 0;
        }
    }
    *outlen = (size_t)(writer.p - out);
    return *outlen == required;
}

static int secp256k1_confederation_nonce_transcript_parse(const secp256k1_context *ctx, secp256k1_ge *nonces, const secp256k1_confederation_sign_session_internal *session, const unsigned char *in, size_t inlen) {
    secp256k1_confederation_reader reader;
    uint32_t version, count;
    uint32_t offset = 0;
    uint32_t i, j, g;
    (void)ctx;
    if (inlen != 12 + 74 * (size_t)session->signer_count || inlen < 12 || memcmp(in, "CNON", 4) != 0) {
        return 0;
    }
    reader.p = in + 4;
    reader.end = in + inlen;
    if (!secp256k1_confederation_read_u32(&reader, &version)
            || version != SECP256K1_CONFEDERATION_DESCRIPTOR_VERSION
            || !secp256k1_confederation_read_u32(&reader, &count)
            || count != session->signer_count) {
        return 0;
    }
    for (g = 0; g < session->outer_count; g++) {
        for (j = 0; j < session->inner_counts[g]; j++) {
            secp256k1_confederation_role_id role;
            secp256k1_ge points[2];
            i = offset + j;
            if (!secp256k1_confederation_read_role(&reader, &role)
                    || role.group_id != session->group_ids[g] || role.admin_id != session->admin_ids[i]
                    || !secp256k1_confederation_read_point(&reader, &points[0])
                    || !secp256k1_confederation_read_point(&reader, &points[1])) {
                return 0;
            }
            if (nonces != NULL) {
                nonces[2 * i] = points[0];
                nonces[2 * i + 1] = points[1];
            }
        }
        offset += session->inner_counts[g];
    }
    return reader.p == reader.end;
}

static void secp256k1_confederation_sign_confirmation_hash(const secp256k1_context *ctx, unsigned char *out32, const unsigned char *d_sign, size_t d_sign_len, const unsigned char *nonce_transcript, size_t nonce_transcript_len, const unsigned char *message32) {
    secp256k1_sha256 sha;
    unsigned char transcript_hash[32], message_hash[32];
    secp256k1_confederation_sign_sha256(ctx, transcript_hash, nonce_transcript, nonce_transcript_len);
    secp256k1_confederation_sign_sha256(ctx, message_hash, message32, 32);
    secp256k1_sha256_initialize_tagged(secp256k1_get_hash_context(ctx), &sha, (const unsigned char *)"Confederation/sign/confirmation", sizeof("Confederation/sign/confirmation") - 1);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, d_sign, d_sign_len);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, transcript_hash, 32);
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, message_hash, 32);
    secp256k1_sha256_finalize(secp256k1_get_hash_context(ctx), &sha, out32);
}

static void secp256k1_confederation_signer_abort_internal(secp256k1_confederation_signer_internal *signer) {
    secp256k1_memzero_explicit(signer, sizeof(*signer));
}

static int secp256k1_confederation_signer_nonce_gen_internal(const secp256k1_context *ctx, secp256k1_confederation_signer_internal *out, const secp256k1_confederation_sign_session_internal *session, const secp256k1_confederation_rpd *rpd_pub, const secp256k1_confederation_ksd *ksd_pub, const secp256k1_confederation_share *share, const unsigned char *d_sign, size_t d_sign_len, unsigned char *session_secrand32) {
    const secp256k1_confederation_rpd_internal *rpd = secp256k1_confederation_rpd_get(rpd_pub);
    const secp256k1_confederation_ksd_internal *ksd = secp256k1_confederation_ksd_get(ksd_pub);
    const secp256k1_confederation_share_internal *share_internal = secp256k1_confederation_share_get(share);
    secp256k1_pubkey pubshare;
    secp256k1_ge pubshare_ge;
    unsigned char pubshare33[33], q32[32];
    uint32_t i;
    int selected = 0;
    if (out->magic != 0) {
        secp256k1_confederation_signer_abort_internal(out);
        secp256k1_memzero_explicit(session_secrand32, 32);
        return 0;
    }
    secp256k1_memzero_explicit(out, sizeof(*out));
    if (!secp256k1_confederation_d_sign_check(ctx, session, rpd_pub, ksd_pub, d_sign, d_sign_len)
            || !secp256k1_confederation_share_validate(ctx, share, ksd_pub, rpd_pub)) {
        secp256k1_memzero_explicit(session_secrand32, 32);
        return 0;
    }
    for (i = 0; i < session->signer_count; i++) {
        uint32_t role_index = session->role_indices[i];
        if (rpd->roles[role_index].group_id == share_internal->role.group_id
                && rpd->roles[role_index].admin_id == share_internal->role.admin_id) {
            out->role_index = role_index;
            selected = 1;
            break;
        }
    }
    if (!selected) {
        secp256k1_memzero_explicit(session_secrand32, 32);
        return 0;
    }
    pubshare_ge = ksd->pubshares[out->role_index];
    secp256k1_eckey_pubkey_serialize33(&pubshare_ge, pubshare33);
    secp256k1_fe_get_b32(q32, &session->tweak.pk.x);
    if (!secp256k1_ec_pubkey_parse(ctx, &pubshare, pubshare33, sizeof(pubshare33))) {
        secp256k1_memzero_explicit(session_secrand32, 32);
        return 0;
    }
    out->magic = SECP256K1_CONFEDERATION_SIGNER_MAGIC;
    out->state = SECP256K1_CONFEDERATION_SIGNER_ISSUED;
    memcpy(out->d_sign_hash, session->d_sign_hash, 32);
    if (!secp256k1_frost_nonce_gen(ctx, &out->secnonce, &out->pubnonce, session_secrand32, share_internal->scalar, &pubshare, q32, session->d_sign_hash, 32, NULL, 0)) {
        secp256k1_confederation_signer_abort_internal(out);
        return 0;
    }
    secp256k1_declassify(ctx, &out->pubnonce, sizeof(out->pubnonce));
    return 1;
}

static int secp256k1_confederation_sign_raw_host(const secp256k1_context *ctx, unsigned char *signature64, const secp256k1_confederation_rpd_internal *rpd, secp256k1_confederation_role_id role, const unsigned char *hostseckey32, const unsigned char *hash32) {
    secp256k1_keypair keypair;
    int ret;
    if (!secp256k1_confederation_host_matches_bytes(ctx, rpd, role, hostseckey32)) {
        return 0;
    }
    ret = secp256k1_keypair_create(ctx, &keypair, hostseckey32);
    secp256k1_declassify(ctx, &ret, sizeof(ret));
    if (ret) {
        ret = secp256k1_schnorrsig_sign32(ctx, signature64, hash32, &keypair, NULL);
        secp256k1_declassify(ctx, &ret, sizeof(ret));
    }
    secp256k1_memclear_explicit(&keypair, sizeof(keypair));
    if (ret) {
        secp256k1_declassify(ctx, signature64, 64);
    }
    return ret;
}

static int secp256k1_confederation_signer_confirm_internal(const secp256k1_context *ctx, secp256k1_confederation_signer_internal *signer, const secp256k1_confederation_sign_session_internal *session, const secp256k1_confederation_rpd *rpd_pub, const secp256k1_confederation_ksd *ksd_pub, const unsigned char *d_sign, size_t d_sign_len, const unsigned char *nonce_transcript, size_t nonce_transcript_len, const unsigned char *message32, const unsigned char *hostseckey32) {
    const secp256k1_confederation_rpd_internal *rpd = secp256k1_confederation_rpd_get(rpd_pub);
    secp256k1_ge nonces[2 * SECP256K1_CONFEDERATION_MAX_ROLES];
    secp256k1_ge own[2];
    secp256k1_confederation_role_id role;
    unsigned char confirmation_hash[32];
    uint32_t i;
    if (signer->magic != SECP256K1_CONFEDERATION_SIGNER_MAGIC
            || signer->state != SECP256K1_CONFEDERATION_SIGNER_ISSUED
            || signer->role_index >= secp256k1_confederation_rpd_role_count(rpd)
            || !secp256k1_confederation_d_sign_check(ctx, session, rpd_pub, ksd_pub, d_sign, d_sign_len)
            || secp256k1_memcmp_var(signer->d_sign_hash, session->d_sign_hash, 32) != 0
            || !secp256k1_confederation_nonce_transcript_parse(ctx, nonces, session, nonce_transcript, nonce_transcript_len)
            || !secp256k1_frost_pubnonce_load(ctx, own, &signer->pubnonce)) {
        secp256k1_confederation_signer_abort_internal(signer);
        return 0;
    }
    role.group_id = rpd->roles[signer->role_index].group_id;
    role.admin_id = rpd->roles[signer->role_index].admin_id;
    for (i = 0; i < session->signer_count; i++) {
        if (session->role_indices[i] == signer->role_index) {
            break;
        }
    }
    if (i == session->signer_count
            || !secp256k1_ge_eq_var(&own[0], &nonces[2 * i])
            || !secp256k1_ge_eq_var(&own[1], &nonces[2 * i + 1])) {
        secp256k1_confederation_signer_abort_internal(signer);
        return 0;
    }
    secp256k1_confederation_sign_confirmation_hash(ctx, confirmation_hash, d_sign, d_sign_len, nonce_transcript, nonce_transcript_len, message32);
    if (!secp256k1_confederation_sign_raw_host(ctx, signer->confirmation_signature, rpd, role, hostseckey32, confirmation_hash)) {
        secp256k1_confederation_signer_abort_internal(signer);
        return 0;
    }
    memcpy(signer->confirmation_hash, confirmation_hash, 32);
    signer->state = SECP256K1_CONFEDERATION_SIGNER_CONFIRMED;
    return 1;
}

static int secp256k1_confederation_confirmation_certificate_write_internal(const secp256k1_context *ctx, unsigned char *out, size_t *outlen, const secp256k1_confederation_sign_session_internal *session, const unsigned char *d_sign, size_t d_sign_len, const unsigned char *nonce_transcript, size_t nonce_transcript_len, const unsigned char *message32, const unsigned char *const *signatures64) {
    secp256k1_confederation_writer writer = {NULL, NULL, NULL, NULL};
    unsigned char confirmation_hash[32];
    size_t required = 44 + 72 * (size_t)session->signer_count;
    uint32_t offset = 0;
    uint32_t j, g;
    if (*outlen < required) {
        *outlen = required;
        return 0;
    }
    secp256k1_confederation_sign_confirmation_hash(ctx, confirmation_hash, d_sign, d_sign_len, nonce_transcript, nonce_transcript_len, message32);
    writer.p = out;
    writer.end = out + *outlen;
    if (!secp256k1_confederation_write(&writer, (const unsigned char *)"CCFM", 4)
            || !secp256k1_confederation_write_u32(&writer, SECP256K1_CONFEDERATION_DESCRIPTOR_VERSION)
            || !secp256k1_confederation_write(&writer, confirmation_hash, 32)
            || !secp256k1_confederation_write_u32(&writer, session->signer_count)) {
        return 0;
    }
    for (g = 0; g < session->outer_count; g++) {
        for (j = 0; j < session->inner_counts[g]; j++) {
            secp256k1_confederation_role_id role;
            role.group_id = session->group_ids[g];
            role.admin_id = session->admin_ids[offset + j];
            if (!secp256k1_confederation_write_role(&writer, role)
                    || !secp256k1_confederation_write(&writer, signatures64[offset + j], 64)) {
                return 0;
            }
        }
        offset += session->inner_counts[g];
    }
    *outlen = (size_t)(writer.p - out);
    return *outlen == required;
}

static int secp256k1_confederation_confirmation_verify_internal(const secp256k1_context *ctx, const secp256k1_confederation_sign_session_internal *session, const secp256k1_confederation_rpd *rpd_pub, const secp256k1_confederation_ksd *ksd_pub, const unsigned char *d_sign, size_t d_sign_len, const unsigned char *nonce_transcript, size_t nonce_transcript_len, const unsigned char *message32, const unsigned char *certificate, size_t certificate_len) {
    const secp256k1_confederation_rpd_internal *rpd = secp256k1_confederation_rpd_get(rpd_pub);
    secp256k1_confederation_reader reader;
    unsigned char expected_hash[32], certificate_hash[32];
    uint32_t version, count;
    uint32_t offset = 0;
    uint32_t i, j, g;
    if (!secp256k1_confederation_d_sign_check(ctx, session, rpd_pub, ksd_pub, d_sign, d_sign_len)
            || !secp256k1_confederation_nonce_transcript_parse(ctx, NULL, session, nonce_transcript, nonce_transcript_len)
            || certificate_len != 44 + 72 * (size_t)session->signer_count
            || memcmp(certificate, "CCFM", 4) != 0) {
        return 0;
    }
    secp256k1_confederation_sign_confirmation_hash(ctx, expected_hash, d_sign, d_sign_len, nonce_transcript, nonce_transcript_len, message32);
    reader.p = certificate + 4;
    reader.end = certificate + certificate_len;
    if (!secp256k1_confederation_read_u32(&reader, &version)
            || version != SECP256K1_CONFEDERATION_DESCRIPTOR_VERSION
            || !secp256k1_confederation_read(&reader, certificate_hash, 32)
            || secp256k1_memcmp_var(certificate_hash, expected_hash, 32) != 0) {
        return 0;
    }
    if (!secp256k1_confederation_read_u32(&reader, &count) || count != session->signer_count) {
        return 0;
    }
    for (g = 0; g < session->outer_count; g++) {
        for (j = 0; j < session->inner_counts[g]; j++) {
            secp256k1_confederation_role_id role;
            unsigned char signature[64];
            i = offset + j;
            if (!secp256k1_confederation_read_role(&reader, &role)
                    || role.group_id != session->group_ids[g] || role.admin_id != session->admin_ids[i]
                    || !secp256k1_confederation_read(&reader, signature, 64)
                    || !secp256k1_confederation_verify_raw_host_signature(ctx, rpd->roles[session->role_indices[i]].host_pubkey, signature, expected_hash)) {
                return 0;
            }
        }
        offset += session->inner_counts[g];
    }
    return reader.p == reader.end;
}

#endif /* SECP256K1_MODULE_CONFEDERATION_SIGN_IMPL_H */
