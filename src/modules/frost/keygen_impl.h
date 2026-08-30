/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_FROST_KEYGEN_IMPL_H
#define SECP256K1_MODULE_FROST_KEYGEN_IMPL_H

#include <string.h>

#include "../../../include/secp256k1.h"
#include "../../../include/secp256k1_frost.h"

#include "keygen.h"
#include "../../ecmult.h"
#include "../../util.h"

static const unsigned char secp256k1_frost_tweak_cache_magic[4] = { 0x8d, 0x86, 0xb5, 0x01 };

/* A tweak cache consists of
 * - 4 byte magic set during initialization to allow detecting an uninitialized
 *   object.
 * - 64 byte untweaked threshold public key (Q_0)
 * - 64 byte current (tweaked) threshold public key (Q)
 * - 32 byte tweak accumulator tacc
 * - 1 byte gacc_parity (1 if the tweak factor accumulator gacc is -1)
 */
/* Requires that cache_i->thresh_pk and cache_i->pk are not infinity. */
static void secp256k1_frost_tweak_cache_save(secp256k1_frost_tweak_cache *cache, const secp256k1_frost_tweak_cache_internal *cache_i) {
    unsigned char *ptr = cache->data;

    VERIFY_CHECK(!secp256k1_ge_is_infinity(&cache_i->thresh_pk));
    VERIFY_CHECK(!secp256k1_ge_is_infinity(&cache_i->pk));
    memcpy(ptr, secp256k1_frost_tweak_cache_magic, 4);
    ptr += 4;
    secp256k1_ge_to_bytes(ptr, &cache_i->thresh_pk);
    ptr += 64;
    secp256k1_ge_to_bytes(ptr, &cache_i->pk);
    ptr += 64;
    secp256k1_scalar_get_b32(ptr, &cache_i->tacc);
    ptr += 32;
    *ptr = cache_i->gacc_parity & 1;
}

static int secp256k1_frost_tweak_cache_load(const secp256k1_context* ctx, secp256k1_frost_tweak_cache_internal *cache_i, const secp256k1_frost_tweak_cache *cache) {
    const unsigned char *ptr = cache->data;

    ARG_CHECK(secp256k1_memcmp_var(ptr, secp256k1_frost_tweak_cache_magic, 4) == 0);
    ptr += 4;
    secp256k1_ge_from_bytes(&cache_i->thresh_pk, ptr);
    ptr += 64;
    secp256k1_ge_from_bytes(&cache_i->pk, ptr);
    ptr += 64;
    secp256k1_scalar_set_b32(&cache_i->tacc, ptr, NULL);
    ptr += 32;
    cache_i->gacc_parity = *ptr & 1;
    return 1;
}

/* Returns 1 if the ids array contains no duplicates and no id equals
 * UINT32_MAX (whose x-coordinate id + 1 would overflow), 0 otherwise. */
static int secp256k1_frost_ids_are_valid(const uint32_t *ids, size_t n_ids) {
    size_t i, j;

    for (i = 0; i < n_ids; i++) {
        if (ids[i] == UINT32_MAX) {
            return 0;
        }
        for (j = i + 1; j < n_ids; j++) {
            if (ids[i] == ids[j]) {
                return 0;
            }
        }
    }
    return 1;
}

static int secp256k1_frost_derive_interpolating_value(secp256k1_scalar *out, const uint32_t *ids, size_t n_ids, uint32_t my_id) {
    secp256k1_scalar num, deno;
    size_t i;
    int found = 0;

    if (!secp256k1_frost_ids_are_valid(ids, n_ids)) {
        return 0;
    }
    for (i = 0; i < n_ids; i++) {
        if (ids[i] == my_id) {
            found = 1;
            break;
        }
    }
    if (!found) {
        return 0;
    }

    /* lambda = product_{j != i} x_j / (x_j - x_i), where the x-coordinate of
     * an identifier id is id + 1. */
    secp256k1_scalar_set_int(&num, 1);
    secp256k1_scalar_set_int(&deno, 1);
    for (i = 0; i < n_ids; i++) {
        secp256k1_scalar x_j, term;
        if (ids[i] == my_id) {
            continue;
        }
        secp256k1_scalar_set_int(&x_j, ids[i] + 1);
        secp256k1_scalar_mul(&num, &num, &x_j);
        /* x_j - x_i = (id_j + 1) - (my_id + 1) = id_j - my_id */
        secp256k1_scalar_set_int(&term, my_id + 1);
        secp256k1_scalar_negate(&term, &term);
        secp256k1_scalar_add(&term, &term, &x_j);
        secp256k1_scalar_mul(&deno, &deno, &term);
    }
    /* deno != 0 because the ids are distinct */
    VERIFY_CHECK(!secp256k1_scalar_is_zero(&deno));
    secp256k1_scalar_inverse_var(&deno, &deno);
    secp256k1_scalar_mul(out, &num, &deno);
    return 1;
}

static int secp256k1_frost_derive_pubshare_at(secp256k1_gej *out, const uint32_t *ids, const secp256k1_ge *pubshares, size_t n_ids, const secp256k1_scalar *x) {
    size_t i, j;

    if (!secp256k1_frost_ids_are_valid(ids, n_ids)) {
        return 0;
    }

    /* out = sum_i lambda_i * pubshares[i] with
     * lambda_i = product_{j != i} (x - id_j) / (id_i - id_j). */
    secp256k1_gej_set_infinity(out);
    for (i = 0; i < n_ids; i++) {
        secp256k1_scalar num, deno, lambda, id_i;
        secp256k1_gej term;

        secp256k1_scalar_set_int(&id_i, ids[i]);
        secp256k1_scalar_set_int(&num, 1);
        secp256k1_scalar_set_int(&deno, 1);
        for (j = 0; j < n_ids; j++) {
            secp256k1_scalar id_j;
            if (j == i) {
                continue;
            }
            secp256k1_scalar_set_int(&id_j, ids[j]);
            /* num *= x - id_j */
            secp256k1_scalar_negate(&id_j, &id_j);
            secp256k1_scalar_add(&id_j, &id_j, x);
            secp256k1_scalar_mul(&num, &num, &id_j);
            /* deno *= id_i - id_j */
            secp256k1_scalar_set_int(&id_j, ids[j]);
            secp256k1_scalar_negate(&id_j, &id_j);
            secp256k1_scalar_add(&id_j, &id_j, &id_i);
            secp256k1_scalar_mul(&deno, &deno, &id_j);
        }
        /* deno != 0 because the ids are distinct */
        VERIFY_CHECK(!secp256k1_scalar_is_zero(&deno));
        secp256k1_scalar_inverse_var(&deno, &deno);
        secp256k1_scalar_mul(&lambda, &num, &deno);

        VERIFY_CHECK(!secp256k1_ge_is_infinity(&pubshares[i]));
        secp256k1_gej_set_ge(&term, &pubshares[i]);
        secp256k1_ecmult(&term, &term, &lambda, NULL);
        secp256k1_gej_add_var(out, out, &term, NULL);
    }
    /* The result may be the point at infinity; the caller must handle it. */
    return 1;
}

static int secp256k1_frost_derive_thresh_pubkey(secp256k1_gej *out, const uint32_t *ids, const secp256k1_ge *pubshares, size_t n_ids) {
    /* Evaluating in identifier space at identifier -1 corresponds to
     * evaluating the polynomial at x-coordinate 0. */
    secp256k1_scalar minus_one;

    secp256k1_scalar_set_int(&minus_one, 1);
    secp256k1_scalar_negate(&minus_one, &minus_one);
    if (!secp256k1_frost_derive_pubshare_at(out, ids, pubshares, n_ids, &minus_one)) {
        return 0;
    }
    /* The threshold public key must not be the point at infinity. */
    return !secp256k1_gej_is_infinity(out);
}

#endif
