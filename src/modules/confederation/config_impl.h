/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_CONFEDERATION_CONFIG_IMPL_H
#define SECP256K1_MODULE_CONFEDERATION_CONFIG_IMPL_H

#include <string.h>

#include "config.h"
#include "../../eckey.h"
#include "../../ecmult.h"
#include "../../hash.h"
#include "../../util.h"

typedef struct {
    const unsigned char *p;
    const unsigned char *end;
} secp256k1_confederation_reader;

/* A writer either fills [p, end) or, when sha is set, feeds everything to that
 * hash and keeps nothing: the transition and params hashes stream their
 * preimages rather than holding them on the stack (review F-38). Every writer
 * is declared with an initializer so sha starts NULL. */
typedef struct {
    unsigned char *p;
    unsigned char *end;
    secp256k1_sha256 *sha;
    const secp256k1_hash_ctx *hash_ctx;
} secp256k1_confederation_writer;

static int secp256k1_confederation_read(secp256k1_confederation_reader *reader, unsigned char *out, size_t len) {
    if ((size_t)(reader->end - reader->p) < len) {
        return 0;
    }
    memcpy(out, reader->p, len);
    reader->p += len;
    return 1;
}

static int secp256k1_confederation_read_u32(secp256k1_confederation_reader *reader, uint32_t *out) {
    unsigned char buf[4];
    if (!secp256k1_confederation_read(reader, buf, sizeof(buf))) {
        return 0;
    }
    *out = secp256k1_read_be32(buf);
    return 1;
}

static int secp256k1_confederation_read_u64(secp256k1_confederation_reader *reader, uint64_t *out) {
    unsigned char buf[8];
    if (!secp256k1_confederation_read(reader, buf, sizeof(buf))) {
        return 0;
    }
    *out = secp256k1_read_be64(buf);
    return 1;
}

static int secp256k1_confederation_read_point(secp256k1_confederation_reader *reader, secp256k1_ge *out) {
    unsigned char buf[33];
    if (!secp256k1_confederation_read(reader, buf, sizeof(buf))) {
        return 0;
    }
    if (!secp256k1_eckey_pubkey_parse(out, buf, sizeof(buf))) {
        return 0;
    }
    return !secp256k1_ge_is_infinity(out);
}

static int secp256k1_confederation_write(secp256k1_confederation_writer *writer, const unsigned char *in, size_t len) {
    if (writer->sha != NULL) {
        secp256k1_sha256_write(writer->hash_ctx, writer->sha, in, len);
        return 1;
    }
    if ((size_t)(writer->end - writer->p) < len) {
        return 0;
    }
    memcpy(writer->p, in, len);
    writer->p += len;
    return 1;
}

static int secp256k1_confederation_write_u32(secp256k1_confederation_writer *writer, uint32_t value) {
    unsigned char buf[4];
    secp256k1_write_be32(buf, value);
    return secp256k1_confederation_write(writer, buf, sizeof(buf));
}

static int secp256k1_confederation_write_u64(secp256k1_confederation_writer *writer, uint64_t value) {
    unsigned char buf[8];
    secp256k1_write_be64(buf, value);
    return secp256k1_confederation_write(writer, buf, sizeof(buf));
}

static int secp256k1_confederation_write_point(secp256k1_confederation_writer *writer, const secp256k1_ge *point) {
    secp256k1_ge copy = *point;
    unsigned char buf[33];
    secp256k1_eckey_pubkey_serialize33(&copy, buf);
    return secp256k1_confederation_write(writer, buf, sizeof(buf));
}

static size_t secp256k1_confederation_rpd_size_internal(const secp256k1_confederation_rpd_internal *rpd) {
    size_t size = 4 + 4 + 8 + 8 + 32 + 4 + 4 + 32;
    uint32_t i;
    for (i = 0; i < rpd->n_groups; i++) {
        size += 20 + 69 * (size_t)rpd->groups[i].n_roles;
    }
    return size;
}

static uint32_t secp256k1_confederation_rpd_role_count(const secp256k1_confederation_rpd_internal *rpd);

static size_t secp256k1_confederation_ksd_size_internal(const secp256k1_confederation_ksd_internal *ksd, const secp256k1_confederation_rpd_internal *rpd) {
    size_t size = 4 + 4 + 32 + 32 + 33 + 4 + 33 * (size_t)ksd->outer_count;
    uint32_t i;
    for (i = 0; i < rpd->n_groups; i++) {
        size += 4 + 33 * (size_t)rpd->groups[i].threshold;
    }
    size += 4 + 33 * (size_t)secp256k1_confederation_rpd_role_count(rpd);
    return size;
}

static uint32_t secp256k1_confederation_rpd_role_count(const secp256k1_confederation_rpd_internal *rpd) {
    uint32_t count = 0;
    uint32_t i;
    for (i = 0; i < rpd->n_groups; i++) {
        count += rpd->groups[i].n_roles;
    }
    return count;
}

static secp256k1_confederation_rpd_internal *secp256k1_confederation_rpd_mut(secp256k1_confederation_rpd *rpd) {
    STATIC_ASSERT(sizeof(secp256k1_confederation_rpd_internal) <= sizeof(secp256k1_confederation_rpd));
    return (secp256k1_confederation_rpd_internal *)(void *)rpd->data;
}

static const secp256k1_confederation_rpd_internal *secp256k1_confederation_rpd_get(const secp256k1_confederation_rpd *rpd) {
    STATIC_ASSERT(sizeof(secp256k1_confederation_rpd_internal) <= sizeof(secp256k1_confederation_rpd));
    return (const secp256k1_confederation_rpd_internal *)(const void *)rpd->data;
}

static secp256k1_confederation_ksd_internal *secp256k1_confederation_ksd_mut(secp256k1_confederation_ksd *ksd) {
    STATIC_ASSERT(sizeof(secp256k1_confederation_ksd_internal) <= sizeof(secp256k1_confederation_ksd));
    return (secp256k1_confederation_ksd_internal *)(void *)ksd->data;
}

static const secp256k1_confederation_ksd_internal *secp256k1_confederation_ksd_get(const secp256k1_confederation_ksd *ksd) {
    STATIC_ASSERT(sizeof(secp256k1_confederation_ksd_internal) <= sizeof(secp256k1_confederation_ksd));
    return (const secp256k1_confederation_ksd_internal *)(const void *)ksd->data;
}

int secp256k1_confederation_rpd_validate(const secp256k1_context *ctx, const secp256k1_confederation_rpd *rpd_pub) {
    const secp256k1_confederation_rpd_internal *rpd = secp256k1_confederation_rpd_get(rpd_pub);
    uint32_t i, j, k;
    uint32_t role_index = 0;
    uint32_t total_roles;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(rpd_pub != NULL);
    VERIFY_CHECK(sizeof(secp256k1_confederation_rpd_internal) <= sizeof(secp256k1_confederation_rpd));
    if (rpd->magic != SECP256K1_CONFEDERATION_RPD_STRUCT_MAGIC
            || rpd->config_seq == 0 || rpd->outer_epoch == 0
            || rpd->threshold < 2 || rpd->n_groups == 0
            || rpd->n_groups > SECP256K1_CONFEDERATION_MAX_GROUPS
            || rpd->threshold > rpd->n_groups) {
        return 0;
    }
    total_roles = 0;
    for (i = 0; i < rpd->n_groups; i++) {
        if (rpd->groups[i].n_roles > SECP256K1_CONFEDERATION_MAX_ROLES - total_roles) {
            return 0;
        }
        total_roles += rpd->groups[i].n_roles;
    }
    if (total_roles == 0) {
        return 0;
    }
    for (i = 0; i < rpd->n_groups; i++) {
        const secp256k1_confederation_group *group = &rpd->groups[i];
        if (group->group_id != i || group->share_epoch == 0
                || group->threshold < 2 || group->n_roles < group->threshold) {
            return 0;
        }
        for (j = 0; j < group->n_roles; j++) {
            const secp256k1_confederation_role *role = &rpd->roles[role_index + j];
            secp256k1_ge host_point;
            if (role->group_id != i || role->admin_id != j
                    || !secp256k1_eckey_pubkey_parse(&host_point, role->host_pubkey, 33)) {
                return 0;
            }
            if (secp256k1_ge_is_infinity(&host_point)) {
                return 0;
            }
            for (k = 0; k < role_index + j; k++) {
                if (secp256k1_memcmp_var(role->host_pubkey + 1, rpd->roles[k].host_pubkey + 1, 32) == 0) {
                    return 0;
                }
            }
        }
        role_index += group->n_roles;
    }
    return role_index == total_roles;
}

static int secp256k1_confederation_rpd_write(const secp256k1_confederation_rpd_internal *rpd, secp256k1_confederation_writer *writer) {
    uint32_t i, j;
    uint32_t role_index = 0;
    if (!secp256k1_confederation_write(writer, (const unsigned char *)"CRPD", 4)
            || !secp256k1_confederation_write_u32(writer, SECP256K1_CONFEDERATION_DESCRIPTOR_VERSION)
            || !secp256k1_confederation_write_u64(writer, rpd->config_seq)
            || !secp256k1_confederation_write_u64(writer, rpd->outer_epoch)
            || !secp256k1_confederation_write(writer, rpd->previous_rpd_hash, 32)
            || !secp256k1_confederation_write_u32(writer, rpd->threshold)
            || !secp256k1_confederation_write_u32(writer, rpd->n_groups)
            || !secp256k1_confederation_write(writer, rpd->attestation_ref, 32)) {
        return 0;
    }
    for (i = 0; i < rpd->n_groups; i++) {
        const secp256k1_confederation_group *group = &rpd->groups[i];
        if (!secp256k1_confederation_write_u32(writer, group->group_id)
                || !secp256k1_confederation_write_u64(writer, group->share_epoch)
                || !secp256k1_confederation_write_u32(writer, group->threshold)
                || !secp256k1_confederation_write_u32(writer, group->n_roles)) {
            return 0;
        }
        for (j = 0; j < group->n_roles; j++) {
            const secp256k1_confederation_role *role = &rpd->roles[role_index + j];
            if (!secp256k1_confederation_write_u32(writer, role->admin_id)
                    || !secp256k1_confederation_write(writer, role->entity_id, 32)
                    || !secp256k1_confederation_write(writer, role->host_pubkey, 33)) {
                return 0;
            }
        }
        role_index += group->n_roles;
    }
    return 1;
}

int secp256k1_confederation_rpd_parse(const secp256k1_context *ctx, secp256k1_confederation_rpd *out, const unsigned char *in, size_t inlen) {
    secp256k1_confederation_reader reader;
    secp256k1_confederation_rpd_internal *rpd = secp256k1_confederation_rpd_mut(out);
    uint32_t version;
    uint32_t i, j;
    uint32_t role_index = 0;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out != NULL);
    ARG_CHECK(in != NULL);
    memset(out, 0, sizeof(*out));
    reader.p = in;
    reader.end = in + inlen;
    rpd->magic = SECP256K1_CONFEDERATION_RPD_STRUCT_MAGIC;
    if (inlen < 4 || memcmp(in, "CRPD", 4) != 0) {
        goto fail;
    }
    reader.p = in + 4;
    if (!secp256k1_confederation_read_u32(&reader, &version)
            || version != SECP256K1_CONFEDERATION_DESCRIPTOR_VERSION
            || !secp256k1_confederation_read_u64(&reader, &rpd->config_seq)
            || !secp256k1_confederation_read_u64(&reader, &rpd->outer_epoch)
            || !secp256k1_confederation_read(&reader, rpd->previous_rpd_hash, 32)
            || !secp256k1_confederation_read_u32(&reader, &rpd->threshold)
            || !secp256k1_confederation_read_u32(&reader, &rpd->n_groups)
            || !secp256k1_confederation_read(&reader, rpd->attestation_ref, 32)) {
        goto fail;
    }
    if (rpd->n_groups > SECP256K1_CONFEDERATION_MAX_GROUPS) {
        goto fail;
    }
    for (i = 0; i < rpd->n_groups; i++) {
        secp256k1_confederation_group *group = &rpd->groups[i];
        if (!secp256k1_confederation_read_u32(&reader, &group->group_id)
                || !secp256k1_confederation_read_u64(&reader, &group->share_epoch)
                || !secp256k1_confederation_read_u32(&reader, &group->threshold)
                || !secp256k1_confederation_read_u32(&reader, &group->n_roles)) {
            goto fail;
        }
        if (group->n_roles > SECP256K1_CONFEDERATION_MAX_ROLES
                || role_index > SECP256K1_CONFEDERATION_MAX_ROLES - group->n_roles) {
            goto fail;
        }
        for (j = 0; j < group->n_roles; j++) {
            secp256k1_confederation_role *role = &rpd->roles[role_index + j];
            role->group_id = i;
            if (!secp256k1_confederation_read_u32(&reader, &role->admin_id)
                    || !secp256k1_confederation_read(&reader, role->entity_id, 32)
                    || !secp256k1_confederation_read(&reader, role->host_pubkey, 33)) {
                goto fail;
            }
        }
        role_index += group->n_roles;
    }
    if (reader.p != reader.end || role_index != secp256k1_confederation_rpd_role_count(rpd)
            || !secp256k1_confederation_rpd_validate(ctx, out)) {
        goto fail;
    }
    return 1;
fail:
    memset(out, 0, sizeof(*out));
    return 0;
}

int secp256k1_confederation_rpd_serialize(const secp256k1_context *ctx, unsigned char *out, size_t *outlen, const secp256k1_confederation_rpd *rpd) {
    secp256k1_confederation_writer writer = {NULL, NULL, NULL, NULL};
    size_t required;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out != NULL);
    ARG_CHECK(outlen != NULL);
    ARG_CHECK(rpd != NULL);
    if (!secp256k1_confederation_rpd_validate(ctx, rpd)) {
        return 0;
    }
    required = secp256k1_confederation_rpd_size_internal(secp256k1_confederation_rpd_get(rpd));
    if (*outlen < required) {
        *outlen = required;
        return 0;
    }
    writer.p = out;
    writer.end = out + *outlen;
    if (!secp256k1_confederation_rpd_write(secp256k1_confederation_rpd_get(rpd), &writer)) {
        return 0;
    }
    *outlen = (size_t)(writer.p - out);
    return 1;
}

size_t secp256k1_confederation_rpd_serialized_size(const secp256k1_context *ctx, const secp256k1_confederation_rpd *rpd) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(rpd != NULL);
    if (!secp256k1_confederation_rpd_validate(ctx, rpd)) {
        return 0;
    }
    return secp256k1_confederation_rpd_size_internal(secp256k1_confederation_rpd_get(rpd));
}

static void secp256k1_confederation_hash_tagged(const secp256k1_context *ctx, const char *tag, const unsigned char *data, size_t len, unsigned char *out32) {
    secp256k1_sha256 sha;
    secp256k1_sha256_initialize_tagged(secp256k1_get_hash_context(ctx), &sha, (const unsigned char *)tag, strlen(tag));
    secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, data, len);
    secp256k1_sha256_finalize(secp256k1_get_hash_context(ctx), &sha, out32);
}

int secp256k1_confederation_rpd_hash(const secp256k1_context *ctx, unsigned char *out32, const secp256k1_confederation_rpd *rpd) {
    unsigned char buf[1024 + 69 * SECP256K1_CONFEDERATION_MAX_ROLES + 20 * SECP256K1_CONFEDERATION_MAX_GROUPS];
    size_t len = sizeof(buf);
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out32 != NULL);
    ARG_CHECK(rpd != NULL);
    if (!secp256k1_confederation_rpd_serialize(ctx, buf, &len, rpd)) {
        return 0;
    }
    secp256k1_confederation_hash_tagged(ctx, "Confederation/rpd", buf, len, out32);
    return 1;
}

static void secp256k1_confederation_eval_commitment(secp256k1_ge *out, const secp256k1_ge *points, size_t count, const secp256k1_scalar *x) {
    secp256k1_scalar power;
    secp256k1_gej acc;
    size_t i;
    secp256k1_scalar_set_int(&power, 1);
    secp256k1_gej_set_infinity(&acc);
    for (i = 0; i < count; i++) {
        secp256k1_gej term;
        secp256k1_gej_set_ge(&term, &points[i]);
        secp256k1_ecmult(&term, &term, &power, NULL);
        secp256k1_gej_add_var(&acc, &acc, &term, NULL);
        secp256k1_scalar_mul(&power, &power, x);
    }
    secp256k1_ge_set_gej_var(out, &acc);
}

int secp256k1_confederation_ksd_validate(const secp256k1_context *ctx, const secp256k1_confederation_ksd *ksd_pub, const secp256k1_confederation_rpd *rpd_pub) {
    const secp256k1_confederation_ksd_internal *ksd = secp256k1_confederation_ksd_get(ksd_pub);
    const secp256k1_confederation_rpd_internal *rpd = secp256k1_confederation_rpd_get(rpd_pub);
    unsigned char expected_rpd_hash[32];
    uint32_t i, j;
    uint32_t inner_offset = 0;
    uint32_t role_index = 0;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(ksd_pub != NULL);
    ARG_CHECK(rpd_pub != NULL);
    VERIFY_CHECK(sizeof(secp256k1_confederation_ksd_internal) <= sizeof(secp256k1_confederation_ksd));
    secp256k1_declassify(ctx, ksd_pub, sizeof(*ksd_pub));
    if (!secp256k1_confederation_rpd_validate(ctx, rpd_pub)
            || ksd->magic != SECP256K1_CONFEDERATION_KSD_STRUCT_MAGIC
            || ksd->outer_count != rpd->threshold
            || ksd->outer_count < 2
            || secp256k1_ge_is_infinity(&ksd->x)) {
        return 0;
    }
    if (!secp256k1_confederation_rpd_hash(ctx, expected_rpd_hash, rpd_pub)
            || secp256k1_memcmp_var(expected_rpd_hash, ksd->rpd_hash, 32) != 0) {
        return 0;
    }
    if (!secp256k1_ge_eq_var(&ksd->x, &ksd->outer[0])) {
        return 0;
    }
    for (i = 0; i < rpd->n_groups; i++) {
        secp256k1_scalar alpha;
        secp256k1_ge expected_constant;
        secp256k1_scalar_set_int(&alpha, i + 1);
        secp256k1_confederation_eval_commitment(&expected_constant, ksd->outer, ksd->outer_count, &alpha);
        if (!secp256k1_ge_eq_var(&expected_constant, &ksd->inner[inner_offset])) {
            return 0;
        }
        for (j = 0; j < rpd->groups[i].n_roles; j++) {
            secp256k1_scalar beta;
            secp256k1_ge expected_share;
            secp256k1_scalar_set_int(&beta, j + 1);
            secp256k1_confederation_eval_commitment(&expected_share, &ksd->inner[inner_offset], rpd->groups[i].threshold, &beta);
            if (!secp256k1_ge_eq_var(&expected_share, &ksd->pubshares[role_index + j])) {
                return 0;
            }
        }
        inner_offset += rpd->groups[i].threshold;
        role_index += rpd->groups[i].n_roles;
    }
    return inner_offset <= SECP256K1_CONFEDERATION_MAX_ROLES
        && role_index == secp256k1_confederation_rpd_role_count(rpd);
}

static int secp256k1_confederation_ksd_write(const secp256k1_confederation_ksd_internal *ksd, const secp256k1_confederation_rpd_internal *rpd, secp256k1_confederation_writer *writer) {
    uint32_t i, j;
    uint32_t inner_offset = 0;
    if (!secp256k1_confederation_write(writer, (const unsigned char *)"CKSD", 4)
            || !secp256k1_confederation_write_u32(writer, SECP256K1_CONFEDERATION_DESCRIPTOR_VERSION)
            || !secp256k1_confederation_write(writer, ksd->rpd_hash, 32)
            || !secp256k1_confederation_write(writer, ksd->session_id, 32)
            || !secp256k1_confederation_write_point(writer, &ksd->x)
            || !secp256k1_confederation_write_u32(writer, ksd->outer_count)) {
        return 0;
    }
    for (i = 0; i < ksd->outer_count; i++) {
        if (!secp256k1_confederation_write_point(writer, &ksd->outer[i])) {
            return 0;
        }
    }
    for (i = 0; i < rpd->n_groups; i++) {
        if (!secp256k1_confederation_write_u32(writer, rpd->groups[i].threshold)) {
            return 0;
        }
        for (j = 0; j < rpd->groups[i].threshold; j++) {
            if (!secp256k1_confederation_write_point(writer, &ksd->inner[inner_offset + j])) {
                return 0;
            }
        }
        inner_offset += rpd->groups[i].threshold;
    }
    if (!secp256k1_confederation_write_u32(writer, secp256k1_confederation_rpd_role_count(rpd))) {
        return 0;
    }
    for (i = 0; i < secp256k1_confederation_rpd_role_count(rpd); i++) {
        if (!secp256k1_confederation_write_point(writer, &ksd->pubshares[i])) {
            return 0;
        }
    }
    return 1;
}

int secp256k1_confederation_ksd_parse(const secp256k1_context *ctx, secp256k1_confederation_ksd *out, const unsigned char *in, size_t inlen, const secp256k1_confederation_rpd *rpd_pub) {
    secp256k1_confederation_reader reader;
    secp256k1_confederation_ksd_internal *ksd = secp256k1_confederation_ksd_mut(out);
    const secp256k1_confederation_rpd_internal *rpd = secp256k1_confederation_rpd_get(rpd_pub);
    uint32_t version;
    uint32_t i, j;
    uint32_t inner_offset = 0;
    uint32_t role_count;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out != NULL);
    ARG_CHECK(in != NULL);
    ARG_CHECK(rpd_pub != NULL);
    memset(out, 0, sizeof(*out));
    if (!secp256k1_confederation_rpd_validate(ctx, rpd_pub)) {
        goto fail;
    }
    reader.p = in;
    reader.end = in + inlen;
    ksd->magic = SECP256K1_CONFEDERATION_KSD_STRUCT_MAGIC;
    if (inlen < 4 || memcmp(in, "CKSD", 4) != 0) {
        goto fail;
    }
    reader.p = in + 4;
    role_count = secp256k1_confederation_rpd_role_count(rpd);
    if (!secp256k1_confederation_read_u32(&reader, &version)
            || version != SECP256K1_CONFEDERATION_DESCRIPTOR_VERSION
            || !secp256k1_confederation_read(&reader, ksd->rpd_hash, 32)
            || !secp256k1_confederation_read(&reader, ksd->session_id, 32)
            || !secp256k1_confederation_read_point(&reader, &ksd->x)
            || !secp256k1_confederation_read_u32(&reader, &ksd->outer_count)) {
        goto fail;
    }
    if (ksd->outer_count > SECP256K1_CONFEDERATION_MAX_OUTER_COEFFICIENTS) {
        goto fail;
    }
    for (i = 0; i < ksd->outer_count; i++) {
        if (!secp256k1_confederation_read_point(&reader, &ksd->outer[i])) {
            goto fail;
        }
    }
    for (i = 0; i < rpd->n_groups; i++) {
        uint32_t count;
        if (!secp256k1_confederation_read_u32(&reader, &count)
                || count != rpd->groups[i].threshold
                || inner_offset > SECP256K1_CONFEDERATION_MAX_ROLES - count) {
            goto fail;
        }
        for (j = 0; j < count; j++) {
            if (!secp256k1_confederation_read_point(&reader, &ksd->inner[inner_offset + j])) {
                goto fail;
            }
        }
        inner_offset += count;
    }
    {
        uint32_t count;
        if (!secp256k1_confederation_read_u32(&reader, &count) || count != role_count) {
            goto fail;
        }
        for (i = 0; i < count; i++) {
            if (!secp256k1_confederation_read_point(&reader, &ksd->pubshares[i])) {
                goto fail;
            }
        }
    }
    if (reader.p != reader.end || !secp256k1_confederation_ksd_validate(ctx, out, rpd_pub)) {
        goto fail;
    }
    return 1;
fail:
    memset(out, 0, sizeof(*out));
    return 0;
}

int secp256k1_confederation_ksd_serialize(const secp256k1_context *ctx, unsigned char *out, size_t *outlen, const secp256k1_confederation_ksd *ksd, const secp256k1_confederation_rpd *rpd) {
    secp256k1_confederation_writer writer = {NULL, NULL, NULL, NULL};
    size_t required;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out != NULL);
    ARG_CHECK(outlen != NULL);
    ARG_CHECK(ksd != NULL);
    ARG_CHECK(rpd != NULL);
    if (!secp256k1_confederation_ksd_validate(ctx, ksd, rpd)) {
        return 0;
    }
    required = secp256k1_confederation_ksd_size_internal(secp256k1_confederation_ksd_get(ksd), secp256k1_confederation_rpd_get(rpd));
    if (*outlen < required) {
        *outlen = required;
        return 0;
    }
    writer.p = out;
    writer.end = out + *outlen;
    if (!secp256k1_confederation_ksd_write(secp256k1_confederation_ksd_get(ksd), secp256k1_confederation_rpd_get(rpd), &writer)) {
        return 0;
    }
    *outlen = (size_t)(writer.p - out);
    return 1;
}

size_t secp256k1_confederation_ksd_serialized_size(const secp256k1_context *ctx, const secp256k1_confederation_ksd *ksd, const secp256k1_confederation_rpd *rpd) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(ksd != NULL);
    ARG_CHECK(rpd != NULL);
    if (!secp256k1_confederation_ksd_validate(ctx, ksd, rpd)) {
        return 0;
    }
    return secp256k1_confederation_ksd_size_internal(secp256k1_confederation_ksd_get(ksd), secp256k1_confederation_rpd_get(rpd));
}

int secp256k1_confederation_ksd_hash(const secp256k1_context *ctx, unsigned char *out32, const secp256k1_confederation_ksd *ksd, const secp256k1_confederation_rpd *rpd) {
    unsigned char buf[256 + 33 * (SECP256K1_CONFEDERATION_MAX_OUTER_COEFFICIENTS + 3 * SECP256K1_CONFEDERATION_MAX_ROLES)];
    size_t len = sizeof(buf);
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out32 != NULL);
    ARG_CHECK(ksd != NULL);
    ARG_CHECK(rpd != NULL);
    if (!secp256k1_confederation_ksd_serialize(ctx, buf, &len, ksd, rpd)) {
        return 0;
    }
    secp256k1_confederation_hash_tagged(ctx, "Confederation/ksd", buf, len, out32);
    return 1;
}

#endif /* SECP256K1_MODULE_CONFEDERATION_CONFIG_IMPL_H */
