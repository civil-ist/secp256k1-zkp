/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_FROST_ENROLLMENT_IMPL_H
#define SECP256K1_MODULE_FROST_ENROLLMENT_IMPL_H

#include <string.h>

#include "../../../include/secp256k1.h"
#include "../../../include/secp256k1_frost_enrollment.h"

/* This module is compiled into the same translation unit as frost and is
 * included after it, so it may use frost's static internals. It adds nothing
 * to them: the identifier conventions, the polynomial evaluation and the id
 * canonicalization all come from there. */
#include "../frost/keygen.h"
#include "../frost/session.h"

#include "../../eckey.h"
#include "../../ecmult_gen.h"
#include "../../group.h"
#include "../../hash.h"
#include "../../scalar.h"
#include "../../util.h"

/* Initializes SHA256 with the "FROST enrollment/params_hash" tag. */
static void secp256k1_frost_enrollment_sha256_tagged_params_hash(const secp256k1_hash_ctx *hash_ctx, secp256k1_sha256 *sha) {
    secp256k1_sha256_initialize_tagged(hash_ctx, sha, (const unsigned char *)"FROST enrollment/params_hash", sizeof("FROST enrollment/params_hash") - 1);
}

/* Initializes SHA256 with the "FROST enrollment/share_split" tag. */
static void secp256k1_frost_enrollment_sha256_tagged_share_split(const secp256k1_hash_ctx *hash_ctx, secp256k1_sha256 *sha) {
    secp256k1_sha256_initialize_tagged(hash_ctx, sha, (const unsigned char *)"FROST enrollment/share_split", sizeof("FROST enrollment/share_split") - 1);
}

static void secp256k1_frost_enrollment_sha256_tagged_reduced_params_hash(const secp256k1_hash_ctx *hash_ctx, secp256k1_sha256 *sha) {
    secp256k1_sha256_initialize_tagged(hash_ctx, sha, (const unsigned char *)"FROST enrollment/reduced/params_hash", sizeof("FROST enrollment/reduced/params_hash") - 1);
}

static void secp256k1_frost_enrollment_sha256_tagged_reduced_share_split(const secp256k1_hash_ctx *hash_ctx, secp256k1_sha256 *sha) {
    secp256k1_sha256_initialize_tagged(hash_ctx, sha, (const unsigned char *)"FROST enrollment/reduced/share_split", sizeof("FROST enrollment/reduced/share_split") - 1);
}

/* Checks the parameter tuple shared by the enrollment entry points. Ids must be
 * unique, in range and distinct from new_id; the helper count must lie between
 * the threshold and the participant count; and new_id must select exactly one
 * of the two modes:
 *
 *   enrollment (new_id == n_participants): the resulting group has n+1
 *     participants, so n must be strictly below the maximum.
 *   repair (new_id < n_participants): n does not change, so the full range is
 *     allowed.
 *
 * threshold >= 2 is a deliberate divergence from the frost module, which
 * accepts threshold >= 1: it is what forces u >= 2 and so keeps the additive
 * split in shares_gen non-degenerate. The argument is given in full in
 * frost_enrollment.md, "Threshold must be at least 2", which is the single
 * place to edit if the policy ever moves.
 *
 * Operates on public data only. Returns 1 if the parameters are valid, 0
 * otherwise. */
static int secp256k1_frost_enrollment_params_are_valid(const uint32_t *ids, size_t n_ids, uint32_t new_id, size_t n_participants, uint32_t threshold) {
    size_t i;

    if (n_participants < 1 || n_participants > SECP256K1_FROST_MAX_PARTICIPANTS) {
        return 0;
    }
    if (threshold < 2 || (size_t)threshold > n_participants) {
        return 0;
    }
    if (n_ids < (size_t)threshold || n_ids > n_participants) {
        return 0;
    }
    if ((size_t)new_id > n_participants) {
        return 0;
    }
    if ((size_t)new_id == n_participants && n_participants >= SECP256K1_FROST_MAX_PARTICIPANTS) {
        /* Enrollment mode would produce a group of n+1 > 128 participants,
         * which the frost module rejects everywhere. */
        return 0;
    }
    for (i = 0; i < n_ids; i++) {
        if ((size_t)ids[i] >= n_participants) {
            return 0;
        }
        if (ids[i] == new_id) {
            /* A helper cannot be the target of its own run. */
            return 0;
        }
    }
    if (!secp256k1_frost_ids_are_valid(ids, n_ids)) {
        return 0;
    }
    return 1;
}

/* Returns the position of my_id in ids, or n_ids if it does not occur. */
static size_t secp256k1_frost_enrollment_id_pos(const uint32_t *ids, size_t n_ids, uint32_t my_id) {
    size_t i;

    for (i = 0; i < n_ids; i++) {
        if (ids[i] == my_id) {
            return i;
        }
    }
    return n_ids;
}

/* Computes the parameters hash
 *
 *   out32 = TH("FROST enrollment/params_hash",
 *              cbytes(thresh_pk) || ser32(n_participants) || ser32(threshold)
 *              || ser32(new_id) || ser32(n_ids) || ser32(sorted_ids[0]) ||
 *              ... || ser32(sorted_ids[n_ids-1]))
 *
 * over the already-validated parameters and the already-loaded group key.
 *
 * The fixed-width u32be fields make the concatenation unambiguous, following
 * chilldkg's params_hash (src/modules/chilldkg/util_impl.h:399); binding
 * cbytes(thresh_pk) follows the same precedent's commitment to key material
 * rather than to integers alone, and is what makes the digest name a group
 * rather than a tuple of numbers.
 *
 * Ids are sorted into a local copy first, so that helpers holding the same
 * set in different orders agree. Every other array in this API stays aligned
 * with the caller's own ids order.
 *
 * Public data only; `thresh_pk` is normalized in place by the serialization,
 * which is why it is not const. */
static void secp256k1_frost_enrollment_params_hash_internal(const secp256k1_hash_ctx *hash_ctx, unsigned char *out32, secp256k1_ge *thresh_pk, const uint32_t *ids, size_t n_ids, uint32_t new_id, size_t n_participants, uint32_t threshold) {
    uint32_t sorted_ids[SECP256K1_FROST_MAX_PARTICIPANTS];
    unsigned char thresh_pk33[33];
    unsigned char buf[4];
    secp256k1_sha256 sha;
    size_t i;

    VERIFY_CHECK(n_ids <= SECP256K1_FROST_MAX_PARTICIPANTS);

    secp256k1_eckey_pubkey_serialize33(thresh_pk, thresh_pk33);
    secp256k1_frost_enrollment_sha256_tagged_params_hash(hash_ctx, &sha);
    secp256k1_sha256_write(hash_ctx, &sha, thresh_pk33, sizeof(thresh_pk33));
    secp256k1_write_be32(buf, (uint32_t)n_participants);
    secp256k1_sha256_write(hash_ctx, &sha, buf, sizeof(buf));
    secp256k1_write_be32(buf, threshold);
    secp256k1_sha256_write(hash_ctx, &sha, buf, sizeof(buf));
    secp256k1_write_be32(buf, new_id);
    secp256k1_sha256_write(hash_ctx, &sha, buf, sizeof(buf));
    secp256k1_write_be32(buf, (uint32_t)n_ids);
    secp256k1_sha256_write(hash_ctx, &sha, buf, sizeof(buf));
    secp256k1_frost_sort_ids(sorted_ids, ids, n_ids);
    for (i = 0; i < n_ids; i++) {
        secp256k1_write_be32(buf, sorted_ids[i]);
        secp256k1_sha256_write(hash_ctx, &sha, buf, sizeof(buf));
    }
    secp256k1_sha256_finalize(hash_ctx, &sha, out32);
    secp256k1_sha256_clear(&sha);
}

/* Validates the parameters, loads thresh_pk and computes the parameters hash.
 * Returns 1 on success and 0 if either step fails, in which case out32 is left
 * as the caller zeroed it. The single place the encoding is produced: every
 * gate in this module goes through here, so there is exactly one
 * implementation to keep in step with the vectors.
 *
 * The validation also bounds n_ids for everything downstream: it requires
 * threshold <= n_ids <= n_participants <= SECP256K1_FROST_MAX_PARTICIPANTS
 * with threshold >= 2, so the fixed-size arrays in this module are always in
 * range. That bound must not ride on the VERIFY_CHECK inside
 * secp256k1_frost_sort_ids (src/modules/frost/session_impl.h:520), which
 * compiles out in production builds. */
static int secp256k1_frost_enrollment_params_hash_checked(const secp256k1_context *ctx, unsigned char *out32, const secp256k1_pubkey *thresh_pk, const uint32_t *ids, size_t n_ids, uint32_t new_id, size_t n_participants, uint32_t threshold) {
    secp256k1_ge pk;

    if (!secp256k1_frost_enrollment_params_are_valid(ids, n_ids, new_id, n_participants, threshold)) {
        return 0;
    }
    if (!secp256k1_pubkey_load(ctx, &pk, thresh_pk)) {
        return 0;
    }
    secp256k1_frost_enrollment_params_hash_internal(secp256k1_get_hash_context(ctx), out32, &pk, ids, n_ids, new_id, n_participants, threshold);
    return 1;
}

static void secp256k1_frost_enrollment_reduced_params_hash_internal(const secp256k1_hash_ctx *hash_ctx, unsigned char *out32, secp256k1_ge *thresh_pk, const uint32_t *ids, size_t n_ids, uint32_t new_id, size_t n_participants, uint32_t threshold, const unsigned char *session_id32) {
    uint32_t sorted_ids[SECP256K1_FROST_MAX_PARTICIPANTS];
    unsigned char thresh_pk33[33];
    unsigned char buf[4];
    secp256k1_sha256 sha;
    size_t i;

    VERIFY_CHECK(n_ids <= SECP256K1_FROST_MAX_PARTICIPANTS);

    secp256k1_eckey_pubkey_serialize33(thresh_pk, thresh_pk33);
    secp256k1_frost_enrollment_sha256_tagged_reduced_params_hash(hash_ctx, &sha);
    secp256k1_sha256_write(hash_ctx, &sha, thresh_pk33, sizeof(thresh_pk33));
    secp256k1_write_be32(buf, (uint32_t)n_participants);
    secp256k1_sha256_write(hash_ctx, &sha, buf, sizeof(buf));
    secp256k1_write_be32(buf, threshold);
    secp256k1_sha256_write(hash_ctx, &sha, buf, sizeof(buf));
    secp256k1_write_be32(buf, new_id);
    secp256k1_sha256_write(hash_ctx, &sha, buf, sizeof(buf));
    secp256k1_write_be32(buf, (uint32_t)n_ids);
    secp256k1_sha256_write(hash_ctx, &sha, buf, sizeof(buf));
    secp256k1_frost_sort_ids(sorted_ids, ids, n_ids);
    for (i = 0; i < n_ids; i++) {
        secp256k1_write_be32(buf, sorted_ids[i]);
        secp256k1_sha256_write(hash_ctx, &sha, buf, sizeof(buf));
    }
    secp256k1_sha256_write(hash_ctx, &sha, session_id32, 32);
    secp256k1_sha256_finalize(hash_ctx, &sha, out32);
    secp256k1_sha256_clear(&sha);
}

static int secp256k1_frost_enrollment_reduced_params_hash_checked(const secp256k1_context *ctx, unsigned char *out32, const secp256k1_pubkey *thresh_pk, const uint32_t *ids, size_t n_ids, uint32_t new_id, size_t n_participants, uint32_t threshold, const unsigned char *session_id32) {
    secp256k1_ge pk;

    if (!secp256k1_frost_enrollment_params_are_valid(ids, n_ids, new_id, n_participants, threshold)) {
        return 0;
    }
    if (!secp256k1_pubkey_load(ctx, &pk, thresh_pk)) {
        return 0;
    }
    secp256k1_frost_enrollment_reduced_params_hash_internal(secp256k1_get_hash_context(ctx), out32, &pk, ids, n_ids, new_id, n_participants, threshold, session_id32);
    return 1;
}

/* Computes the Lagrange basis polynomial of my_id over the helper set,
 * evaluated at the target identifier:
 *
 *   lambda = product_{j != i} (new_id - id_j) / (id_i - id_j)  (mod n)
 *
 * This is the scalar counterpart of the coefficient
 * secp256k1_frost_derive_pubshare_at (src/modules/frost/keygen_impl.h:150)
 * applies to each pubshare, and it works in the same identifier space: the
 * x-coordinate of identifier id is id + 1, so an x-coordinate difference
 * x_j - x_i equals the identifier difference id_j - id_i and the +1 cancels.
 * frost's own secp256k1_frost_derive_interpolating_value cannot be reused
 * here because it evaluates at x-coordinate 0, not at an arbitrary point.
 *
 * All inputs are public, so the variable-time inverse is fine -- it is the
 * same one both frost functions use. Requires ids to contain my_id and no
 * duplicates, which the caller has already checked. */
static void secp256k1_frost_enrollment_lagrange_at(secp256k1_scalar *out, const uint32_t *ids, size_t n_ids, uint32_t my_id, uint32_t new_id) {
    secp256k1_scalar num, deno, id_i, x;
    size_t j;

    secp256k1_scalar_set_int(&id_i, my_id);
    secp256k1_scalar_set_int(&x, new_id);
    secp256k1_scalar_set_int(&num, 1);
    secp256k1_scalar_set_int(&deno, 1);
    for (j = 0; j < n_ids; j++) {
        secp256k1_scalar id_j, term;
        if (ids[j] == my_id) {
            continue;
        }
        secp256k1_scalar_set_int(&id_j, ids[j]);
        secp256k1_scalar_negate(&term, &id_j);
        /* num *= new_id - id_j */
        secp256k1_scalar_add(&term, &term, &x);
        secp256k1_scalar_mul(&num, &num, &term);
        /* deno *= my_id - id_j */
        secp256k1_scalar_negate(&term, &id_j);
        secp256k1_scalar_add(&term, &term, &id_i);
        secp256k1_scalar_mul(&deno, &deno, &term);
    }
    /* deno != 0 because the ids are distinct. (new_id not being among them
     * is what keeps num nonzero, which is not required for correctness --
     * lambda == 0 would simply mean this helper contributes nothing.) */
    VERIFY_CHECK(!secp256k1_scalar_is_zero(&deno));
    secp256k1_scalar_inverse_var(&deno, &deno);
    secp256k1_scalar_mul(out, &num, &deno);
}

/* Derives one masking share as
 *
 *   Scalar.from_bytes_wrapping(
 *       TH(protocol_share_split_tag,
 *          rand32 || params_hash32 || ser32(my_id) || ser32(recipient_id)))
 *
 * where rand32 is the session randomness masked with the secret share. Full
 * and reduced enrollment use separate tags; the reduced parameters hash also
 * binds the caller's session identifier.
 *
 * The reduction wraps rather than rejects, following chilldkg's
 * from_bytes_wrapping (src/modules/chilldkg/util_impl.h:394): the statistical
 * distance of a 256-bit hash taken mod the group order is about 2^-128, and
 * rejection sampling would buy nothing in exchange for a variable-time loop.
 *
 * The recipient's IDENTIFIER indexes the derivation, not its position in the
 * caller's ids array, so the split does not depend on the order a caller
 * happens to list the helper set in. Identifiers are unique, so this is
 * injective, which is all a counter had to be. */
static void secp256k1_frost_enrollment_derive_mask(const secp256k1_hash_ctx *hash_ctx, secp256k1_scalar *out, const unsigned char *rand32, const unsigned char *params_hash32, uint32_t my_id, uint32_t recipient_id, int reduced) {
    unsigned char buf[4];
    unsigned char hash32[32];
    secp256k1_sha256 sha;

    if (reduced) {
        secp256k1_frost_enrollment_sha256_tagged_reduced_share_split(hash_ctx, &sha);
    } else {
        secp256k1_frost_enrollment_sha256_tagged_share_split(hash_ctx, &sha);
    }
    secp256k1_sha256_write(hash_ctx, &sha, rand32, 32);
    secp256k1_sha256_write(hash_ctx, &sha, params_hash32, 32);
    secp256k1_write_be32(buf, my_id);
    secp256k1_sha256_write(hash_ctx, &sha, buf, sizeof(buf));
    secp256k1_write_be32(buf, recipient_id);
    secp256k1_sha256_write(hash_ctx, &sha, buf, sizeof(buf));
    secp256k1_sha256_finalize(hash_ctx, &sha, hash32);

    secp256k1_scalar_set_b32(out, hash32, NULL);
    secp256k1_memclear_explicit(hash32, sizeof(hash32));
    secp256k1_sha256_clear(&sha);
}

int secp256k1_frost_enrollment_params_hash(const secp256k1_context *ctx, unsigned char *out32, const secp256k1_pubkey *thresh_pk, const uint32_t *ids, size_t n_ids, uint32_t new_id, size_t n_participants, uint32_t threshold) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out32 != NULL);
    memset(out32, 0, 32);
    ARG_CHECK(thresh_pk != NULL);
    ARG_CHECK(ids != NULL);

    /* Value ranges return 0 rather than firing the illegal callback, which is
     * the frost module's split (pointers are ARG_CHECKed, ranges are not; see
     * secp256k1_frost_trusted_dealer_keygen, keygen_impl.h:227). The int
     * return matters here: ARG_CHECK_VOID would leave out32 unwritten under a
     * non-aborting illegal callback, and a caller would then compare a buffer
     * that was never computed. */
    return secp256k1_frost_enrollment_params_hash_checked(ctx, out32, thresh_pk, ids, n_ids, new_id, n_participants, threshold);
}

int secp256k1_frost_enrollment_reduced_params_hash(const secp256k1_context *ctx, unsigned char *out32, const secp256k1_pubkey *thresh_pk, const uint32_t *ids, size_t n_ids, uint32_t new_id, size_t n_participants, uint32_t threshold, const unsigned char *session_id32) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out32 != NULL);
    memset(out32, 0, 32);
    ARG_CHECK(thresh_pk != NULL);
    ARG_CHECK(ids != NULL);
    ARG_CHECK(session_id32 != NULL);
    return secp256k1_frost_enrollment_reduced_params_hash_checked(ctx, out32, thresh_pk, ids, n_ids, new_id, n_participants, threshold, session_id32);
}

static int secp256k1_frost_enrollment_shares_gen_internal(const secp256k1_context *ctx, unsigned char *shares32_out, unsigned char *params_hash32_out, unsigned char *session_secrand32, const unsigned char *secshare32, const secp256k1_pubkey *thresh_pk, const uint32_t *ids, size_t n_ids, uint32_t my_id, uint32_t new_id, size_t n_participants, uint32_t threshold, int reduced, const unsigned char *session_id32) {
    const secp256k1_hash_ctx *hash_ctx;
    secp256k1_scalar secshare, lambda, v, mask;
    secp256k1_sha256 sha;
    unsigned char rand32[32];
    size_t my_pos, i;
    int ret = 0;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(shares32_out != NULL);
    ARG_CHECK(params_hash32_out != NULL);
    memset(params_hash32_out, 0, 32);
    ARG_CHECK(session_secrand32 != NULL);
    ARG_CHECK(secshare32 != NULL);
    ARG_CHECK(thresh_pk != NULL);
    ARG_CHECK(ids != NULL);
    ARG_CHECK(!reduced || session_id32 != NULL);

    /* Validate BEFORE touching shares32_out, which is the only output in this
     * module whose size is caller-supplied. A caller that passes a fixed
     * buffer and an out-of-range n_ids -- relying on this API's "invalid
     * ranges return 0" convention -- would otherwise have memory past the
     * buffer zeroed before the call reported failure. The frost module
     * validates counts first for the same reason
     * (secp256k1_frost_trusted_dealer_keygen, keygen_impl.h:228). */
    if (!secp256k1_frost_enrollment_params_are_valid(ids, n_ids, new_id, n_participants, threshold)) {
        /* The seed is consumed on this path too, so that "a failed call
         * cannot be retried with the same randomness" holds without
         * exception. params_hash32_out was zeroed above; shares32_out is
         * deliberately left untouched, which is the whole point of
         * validating here. */
        secp256k1_memzero_explicit(session_secrand32, 32);
        return 0;
    }
    memset(shares32_out, 0, n_ids * 32);

    hash_ctx = secp256k1_get_hash_context(ctx);
    memset(rand32, 0, sizeof(rand32));

    /* Re-validates, which is cheap and selects the appropriate full or reduced
     * hash encoding. */
    if (reduced) {
        if (!secp256k1_frost_enrollment_reduced_params_hash_checked(ctx, params_hash32_out, thresh_pk, ids, n_ids, new_id, n_participants, threshold, session_id32)) {
            goto cleanup;
        }
    } else {
        if (!secp256k1_frost_enrollment_params_hash_checked(ctx, params_hash32_out, thresh_pk, ids, n_ids, new_id, n_participants, threshold)) {
            goto cleanup;
        }
    }
    my_pos = secp256k1_frost_enrollment_id_pos(ids, n_ids, my_id);
    if (my_pos == n_ids) {
        goto cleanup;
    }
    {
        /* Branching on validity only leaks whether the provided share is a
         * valid secret key, which is not secret. */
        int valid = secp256k1_scalar_set_b32_seckey(&secshare, secshare32);
        secp256k1_declassify(ctx, &valid, sizeof(valid));
        if (!valid) {
            goto cleanup;
        }
    }

    /* v = lambda_my_id(x_new) * secshare */
    secp256k1_frost_enrollment_lagrange_at(&lambda, ids, n_ids, my_id, new_id);
    secp256k1_scalar_mul(&v, &lambda, &secshare);

    /* rand32 = TH("FROST enrollment/share_split", session_secrand32) XOR
     * secshare32. Masking the derived randomness with the secret share is the
     * secp256k1_frost_nonce_gen pattern (session_impl.h:340): it means a
     * broken random number generator alone does not reveal the split. */
    if (reduced) {
        secp256k1_frost_enrollment_sha256_tagged_reduced_share_split(hash_ctx, &sha);
    } else {
        secp256k1_frost_enrollment_sha256_tagged_share_split(hash_ctx, &sha);
    }
    secp256k1_sha256_write(hash_ctx, &sha, session_secrand32, 32);
    secp256k1_sha256_finalize(hash_ctx, &sha, rand32);
    secp256k1_sha256_clear(&sha);
    for (i = 0; i < 32; i++) {
        rand32[i] ^= secshare32[i];
    }

    /* Split v into additive shares. In the full protocol every non-kept entry
     * is masking randomness. Reduced enrollment generates randomness only for
     * larger helper identifiers and leaves smaller-identifier entries zero.
     * The kept entry absorbs the remainder, so the whole row sums to v. */
    for (i = 0; i < n_ids; i++) {
        if (i == my_pos || (reduced && ids[i] < my_id)) {
            continue;
        }
        secp256k1_frost_enrollment_derive_mask(hash_ctx, &mask, rand32, params_hash32_out, my_id, ids[i], reduced);
        secp256k1_scalar_get_b32(&shares32_out[32 * i], &mask);
        secp256k1_scalar_negate(&mask, &mask);
        secp256k1_scalar_add(&v, &v, &mask);
    }
    secp256k1_scalar_get_b32(&shares32_out[32 * my_pos], &v);
    ret = 1;

cleanup:
    if (!ret) {
        secp256k1_memzero_explicit(shares32_out, n_ids * 32);
        memset(params_hash32_out, 0, 32);
    }
    /* The seed is consumed either way: a caller must not be able to retry a
     * failed call with the same randomness. */
    secp256k1_memzero_explicit(session_secrand32, 32);
    secp256k1_memclear_explicit(rand32, sizeof(rand32));
    secp256k1_scalar_clear(&secshare);
    secp256k1_scalar_clear(&lambda);
    secp256k1_scalar_clear(&v);
    secp256k1_scalar_clear(&mask);
    return ret;
}

int secp256k1_frost_enrollment_shares_gen(const secp256k1_context *ctx, unsigned char *shares32_out, unsigned char *params_hash32_out, unsigned char *session_secrand32, const unsigned char *secshare32, const secp256k1_pubkey *thresh_pk, const uint32_t *ids, size_t n_ids, uint32_t my_id, uint32_t new_id, size_t n_participants, uint32_t threshold) {
    return secp256k1_frost_enrollment_shares_gen_internal(ctx, shares32_out, params_hash32_out, session_secrand32, secshare32, thresh_pk, ids, n_ids, my_id, new_id, n_participants, threshold, 0, NULL);
}

int secp256k1_frost_enrollment_reduced_shares_gen(const secp256k1_context *ctx, unsigned char *shares32_out, unsigned char *params_hash32_out, unsigned char *session_secrand32, const unsigned char *secshare32, const secp256k1_pubkey *thresh_pk, const uint32_t *ids, size_t n_ids, uint32_t my_id, uint32_t new_id, size_t n_participants, uint32_t threshold, const unsigned char *session_id32) {
    return secp256k1_frost_enrollment_shares_gen_internal(ctx, shares32_out, params_hash32_out, session_secrand32, secshare32, thresh_pk, ids, n_ids, my_id, new_id, n_participants, threshold, 1, session_id32);
}

static int secp256k1_frost_enrollment_share_agg_internal(const secp256k1_context *ctx, unsigned char *sigma32_out, uint32_t *mismatch_id, const unsigned char *all_shares32, const unsigned char *received_params_hashes32, const secp256k1_pubkey *thresh_pk, const uint32_t *ids, size_t n_ids, uint32_t my_id, uint32_t new_id, size_t n_participants, uint32_t threshold, int reduced, const unsigned char *session_id32) {
    secp256k1_scalar sigma, term;
    unsigned char params_hash32[32];
    size_t my_pos, i;
    int ret = 0;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sigma32_out != NULL);
    memset(sigma32_out, 0, 32);
    if (mismatch_id != NULL) {
        *mismatch_id = UINT32_MAX;
    }
    ARG_CHECK(all_shares32 != NULL);
    ARG_CHECK(received_params_hashes32 != NULL);
    ARG_CHECK(thresh_pk != NULL);
    ARG_CHECK(ids != NULL);
    ARG_CHECK(!reduced || session_id32 != NULL);

    /* set_int, not scalar_clear: this accumulator is READ on the first add,
     * and secp256k1_memclear_explicit marks its target undefined in VERIFY
     * builds (src/util.h:295) precisely to catch reads of cleared memory.
     * `term` is always written by set_b32 before it is read, so it needs no
     * initializer -- but it is cleared on the way out. */
    secp256k1_scalar_set_int(&sigma, 0);
    memset(params_hash32, 0, sizeof(params_hash32));

    /* The full parameter tuple is present here, so the mode and bounds are
     * re-validated rather than trusted from the round 1.1 call site. */
    if (reduced) {
        if (!secp256k1_frost_enrollment_reduced_params_hash_checked(ctx, params_hash32, thresh_pk, ids, n_ids, new_id, n_participants, threshold, session_id32)) {
            goto cleanup;
        }
    } else {
        if (!secp256k1_frost_enrollment_params_hash_checked(ctx, params_hash32, thresh_pk, ids, n_ids, new_id, n_participants, threshold)) {
            goto cleanup;
        }
    }
    my_pos = secp256k1_frost_enrollment_id_pos(ids, n_ids, my_id);
    if (my_pos == n_ids) {
        goto cleanup;
    }

    /* Compare every received hash against the one just recomputed. The slot at
     * my own position is never read: the own hash comes from the line above,
     * not from a buffer, so a caller cannot copy a received hash into that
     * slot and launder a mismatch into a pass. Public data, so the
     * variable-time compare and the early exit are fine. */
    for (i = 0; i < n_ids; i++) {
        if (i == my_pos || (reduced && ids[i] > my_id)) {
            continue;
        }
        if (secp256k1_memcmp_var(&received_params_hashes32[32 * i], params_hash32, 32) != 0) {
            if (mismatch_id != NULL) {
                *mismatch_id = ids[i];
            }
            goto cleanup;
        }
    }

    /* sigma = sum over all u entries, including the share kept at my own
     * position. Out-of-range entries are rejected the same way
     * secp256k1_frost_partial_sig_agg rejects an unparseable partial
     * signature. */
    for (i = 0; i < n_ids; i++) {
        int overflow;
        if (reduced && ids[i] > my_id) {
            if (!secp256k1_is_zero_array(&all_shares32[32 * i], 32)) {
                if (mismatch_id != NULL) {
                    *mismatch_id = ids[i];
                }
                goto cleanup;
            }
            continue;
        }
        secp256k1_scalar_set_b32(&term, &all_shares32[32 * i], &overflow);
        secp256k1_declassify(ctx, &overflow, sizeof(overflow));
        if (overflow) {
            if (mismatch_id != NULL) {
                *mismatch_id = ids[i];
            }
            goto cleanup;
        }
        secp256k1_scalar_add(&sigma, &sigma, &term);
    }
    secp256k1_scalar_get_b32(sigma32_out, &sigma);
    ret = 1;

cleanup:
    if (!ret) {
        secp256k1_memzero_explicit(sigma32_out, 32);
    }
    secp256k1_memclear_explicit(params_hash32, sizeof(params_hash32));
    secp256k1_scalar_clear(&sigma);
    secp256k1_scalar_clear(&term);
    return ret;
}

int secp256k1_frost_enrollment_share_agg(const secp256k1_context *ctx, unsigned char *sigma32_out, uint32_t *mismatch_id, const unsigned char *all_shares32, const unsigned char *received_params_hashes32, const secp256k1_pubkey *thresh_pk, const uint32_t *ids, size_t n_ids, uint32_t my_id, uint32_t new_id, size_t n_participants, uint32_t threshold) {
    return secp256k1_frost_enrollment_share_agg_internal(ctx, sigma32_out, mismatch_id, all_shares32, received_params_hashes32, thresh_pk, ids, n_ids, my_id, new_id, n_participants, threshold, 0, NULL);
}

int secp256k1_frost_enrollment_reduced_share_agg(const secp256k1_context *ctx, unsigned char *sigma32_out, uint32_t *mismatch_id, const unsigned char *all_shares32, const unsigned char *received_params_hashes32, const secp256k1_pubkey *thresh_pk, const uint32_t *ids, size_t n_ids, uint32_t my_id, uint32_t new_id, size_t n_participants, uint32_t threshold, const unsigned char *session_id32) {
    return secp256k1_frost_enrollment_share_agg_internal(ctx, sigma32_out, mismatch_id, all_shares32, received_params_hashes32, thresh_pk, ids, n_ids, my_id, new_id, n_participants, threshold, 1, session_id32);
}

int secp256k1_frost_enrollment_pubshare_derive(const secp256k1_context *ctx, secp256k1_pubkey *new_pubshare_out, const secp256k1_pubkey *pubshares, const uint32_t *ids, size_t n_ids, uint32_t new_id, size_t n_participants, uint32_t threshold) {
    secp256k1_ge points[SECP256K1_FROST_MAX_PARTICIPANTS];
    secp256k1_ge result;
    secp256k1_gej resultj;
    secp256k1_scalar x;
    size_t i;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(new_pubshare_out != NULL);
    memset(new_pubshare_out, 0, sizeof(*new_pubshare_out));
    ARG_CHECK(pubshares != NULL);
    ARG_CHECK(ids != NULL);

    if (!secp256k1_frost_enrollment_params_are_valid(ids, n_ids, new_id, n_participants, threshold)) {
        return 0;
    }
    for (i = 0; i < n_ids; i++) {
        if (!secp256k1_pubkey_load(ctx, &points[i], &pubshares[i])) {
            return 0;
        }
    }
    /* The target x-coordinate in identifier space; derive_pubshare_at applies
     * the same +1 convention this module's Lagrange helper does. */
    secp256k1_scalar_set_int(&x, new_id);
    if (!secp256k1_frost_derive_pubshare_at(&resultj, ids, points, n_ids, &x)) {
        return 0;
    }
    if (secp256k1_gej_is_infinity(&resultj)) {
        return 0;
    }
    secp256k1_ge_set_gej_var(&result, &resultj);
    secp256k1_pubkey_save(new_pubshare_out, &result);
    return 1;
}

static int secp256k1_frost_enrollment_commitment_load(secp256k1_ge *out, const unsigned char *in33) {
    static const unsigned char zeros33[33] = { 0 };

    if (secp256k1_memcmp_var(in33, zeros33, 33) == 0) {
        secp256k1_ge_set_infinity(out);
        return 1;
    }
    return secp256k1_eckey_pubkey_parse(out, in33, 33);
}

int secp256k1_frost_enrollment_pubshare_derive_from_commitments(const secp256k1_context *ctx, secp256k1_pubkey *new_pubshare_out, const secp256k1_pubkey *thresh_pk, const unsigned char *commitments33, size_t n_commitments, uint32_t new_id, size_t n_participants) {
    secp256k1_ge expected_pk, result;
    secp256k1_gej resultj;
    secp256k1_scalar x, power;
    size_t j;
    int ret = 0;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(new_pubshare_out != NULL);
    memset(new_pubshare_out, 0, sizeof(*new_pubshare_out));
    ARG_CHECK(thresh_pk != NULL);
    ARG_CHECK(commitments33 != NULL);

    if (n_participants < 1 || n_participants > SECP256K1_FROST_MAX_PARTICIPANTS
            || n_commitments < 2 || n_commitments > n_participants
            || (size_t)new_id > n_participants
            || ((size_t)new_id == n_participants && n_participants >= SECP256K1_FROST_MAX_PARTICIPANTS)) {
        return 0;
    }

    secp256k1_scalar_set_int(&x, new_id);
    secp256k1_scalar_add(&x, &x, &secp256k1_scalar_one);
    secp256k1_scalar_set_int(&power, 1);
    secp256k1_gej_set_infinity(&resultj);

    if (!secp256k1_pubkey_load(ctx, &expected_pk, thresh_pk)) {
        goto cleanup;
    }
    for (j = 0; j < n_commitments; j++) {
        secp256k1_ge com;

        if (!secp256k1_frost_enrollment_commitment_load(&com, &commitments33[33 * j])) {
            goto cleanup;
        }
        if (j == 0) {
            if (secp256k1_ge_is_infinity(&com) || !secp256k1_ge_eq_var(&com, &expected_pk)) {
                goto cleanup;
            }
        }
        if (!secp256k1_ge_is_infinity(&com)) {
            secp256k1_gej term;
            secp256k1_gej_set_ge(&term, &com);
            secp256k1_ecmult(&term, &term, &power, NULL);
            secp256k1_gej_add_var(&resultj, &resultj, &term, NULL);
        }
        secp256k1_scalar_mul(&power, &power, &x);
    }
    if (secp256k1_gej_is_infinity(&resultj)) {
        goto cleanup;
    }
    secp256k1_ge_set_gej_var(&result, &resultj);
    secp256k1_pubkey_save(new_pubshare_out, &result);
    ret = 1;

cleanup:
    secp256k1_scalar_clear(&x);
    secp256k1_scalar_clear(&power);
    return ret;
}

int secp256k1_frost_enrollment_secshare_gen(const secp256k1_context *ctx, unsigned char *secshare32_out, const unsigned char *sigmas32, const secp256k1_pubkey *thresh_pk, const uint32_t *ids, size_t n_ids, uint32_t new_id, size_t n_participants, uint32_t threshold, const unsigned char *expected_params_hash32, const secp256k1_pubkey *expected_pubshare) {
    secp256k1_scalar secshare, term;
    unsigned char params_hash32[32];
    size_t i;
    int ret = 0;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secshare32_out != NULL);
    memset(secshare32_out, 0, 32);
    ARG_CHECK(sigmas32 != NULL);
    ARG_CHECK(thresh_pk != NULL);
    ARG_CHECK(ids != NULL);
    /* The ecmult_gen context is needed only for the public-share check, so it
     * is only required when that check will run: a caller passing
     * expected_pubshare == NULL never reaches a generator multiplication and
     * should not need a context built for one. The check stays here at the
     * top, where returning early cannot skip the cleanup that wipes the
     * secrets below. */
    ARG_CHECK(expected_pubshare == NULL
              || secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));

    /* set_int for the same reason as in share_agg above; `term` likewise
     * needs no initializer. */
    secp256k1_scalar_set_int(&secshare, 0);
    memset(params_hash32, 0, sizeof(params_hash32));

    /* Recomputed from the parameters the target believes and the group key it
     * authenticated, then compared against the helpers'. This is the only
     * check that covers a disagreement between the helpers as a body and the
     * target -- the round 1.2 gate is helper against helper only. */
    if (!secp256k1_frost_enrollment_params_hash_checked(ctx, params_hash32, thresh_pk, ids, n_ids, new_id, n_participants, threshold)) {
        goto cleanup;
    }
    if (expected_params_hash32 != NULL
            && secp256k1_memcmp_var(expected_params_hash32, params_hash32, 32) != 0) {
        goto cleanup;
    }

    for (i = 0; i < n_ids; i++) {
        int overflow;
        secp256k1_scalar_set_b32(&term, &sigmas32[32 * i], &overflow);
        secp256k1_declassify(ctx, &overflow, sizeof(overflow));
        if (overflow) {
            goto cleanup;
        }
        secp256k1_scalar_add(&secshare, &secshare, &term);
    }
    {
        /* A zero share is not a usable secret key. Whether the sum is zero is
         * a property of values the helpers chose, and it can only happen with
         * negligible probability for honest ones. */
        int is_zero = secp256k1_scalar_is_zero(&secshare);
        secp256k1_declassify(ctx, &is_zero, sizeof(is_zero));
        if (is_zero) {
            goto cleanup;
        }
    }

    if (expected_pubshare != NULL) {
        secp256k1_ge expected, derived;
        secp256k1_gej derivedj;
        int eq;

        if (!secp256k1_pubkey_load(ctx, &expected, expected_pubshare)) {
            goto cleanup;
        }
        secp256k1_ecmult_gen_gej(&ctx->ecmult_gen_ctx, &derivedj, &secshare);
        secp256k1_ge_set_gej(&derived, &derivedj);
        /* secshare is nonzero, so the result is never the point at infinity.
         * secshare*G is the participant's public share: a public value, and
         * the one the caller is about to publish. Declassifying it before the
         * comparison is exactly what secp256k1_frost_sign does with the same
         * quantity (src/modules/frost/session_impl.h:770, :789). */
        VERIFY_CHECK(!secp256k1_ge_is_infinity(&derived));
        secp256k1_declassify(ctx, &derived, sizeof(derived));
        eq = secp256k1_ge_eq_var(&derived, &expected);
        secp256k1_ge_clear(&derived);
        secp256k1_gej_clear(&derivedj);
        if (!eq) {
            goto cleanup;
        }
    }

    secp256k1_scalar_get_b32(secshare32_out, &secshare);
    ret = 1;

cleanup:
    if (!ret) {
        secp256k1_memzero_explicit(secshare32_out, 32);
    }
    secp256k1_memclear_explicit(params_hash32, sizeof(params_hash32));
    secp256k1_scalar_clear(&secshare);
    secp256k1_scalar_clear(&term);
    return ret;
}

int secp256k1_frost_enrollment_reduced_secshare_gen(const secp256k1_context *ctx, unsigned char *secshare32_out, const unsigned char *sigmas32, const unsigned char *received_params_hashes32, const secp256k1_pubkey *thresh_pk, const uint32_t *ids, size_t n_ids, uint32_t new_id, size_t n_participants, uint32_t threshold, const unsigned char *session_id32, const secp256k1_pubkey *expected_pubshare) {
    secp256k1_scalar secshare, term;
    unsigned char params_hash32[32];
    size_t i;
    int ret = 0;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secshare32_out != NULL);
    memset(secshare32_out, 0, 32);
    ARG_CHECK(sigmas32 != NULL);
    ARG_CHECK(received_params_hashes32 != NULL);
    ARG_CHECK(thresh_pk != NULL);
    ARG_CHECK(ids != NULL);
    ARG_CHECK(session_id32 != NULL);
    ARG_CHECK(expected_pubshare != NULL);
    ARG_CHECK(secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));

    secp256k1_scalar_set_int(&secshare, 0);
    memset(params_hash32, 0, sizeof(params_hash32));

    if (!secp256k1_frost_enrollment_reduced_params_hash_checked(ctx, params_hash32, thresh_pk, ids, n_ids, new_id, n_participants, threshold, session_id32)) {
        goto cleanup;
    }
    for (i = 0; i < n_ids; i++) {
        if (secp256k1_memcmp_var(&received_params_hashes32[32 * i], params_hash32, 32) != 0) {
            goto cleanup;
        }
    }

    for (i = 0; i < n_ids; i++) {
        int overflow;
        secp256k1_scalar_set_b32(&term, &sigmas32[32 * i], &overflow);
        secp256k1_declassify(ctx, &overflow, sizeof(overflow));
        if (overflow) {
            goto cleanup;
        }
        secp256k1_scalar_add(&secshare, &secshare, &term);
    }
    {
        int is_zero = secp256k1_scalar_is_zero(&secshare);
        secp256k1_declassify(ctx, &is_zero, sizeof(is_zero));
        if (is_zero) {
            goto cleanup;
        }
    }

    {
        secp256k1_ge expected, derived;
        secp256k1_gej derivedj;
        int eq;

        if (!secp256k1_pubkey_load(ctx, &expected, expected_pubshare)) {
            goto cleanup;
        }
        secp256k1_ecmult_gen_gej(&ctx->ecmult_gen_ctx, &derivedj, &secshare);
        secp256k1_ge_set_gej(&derived, &derivedj);
        VERIFY_CHECK(!secp256k1_ge_is_infinity(&derived));
        secp256k1_declassify(ctx, &derived, sizeof(derived));
        eq = secp256k1_ge_eq_var(&derived, &expected);
        secp256k1_ge_clear(&derived);
        secp256k1_gej_clear(&derivedj);
        if (!eq) {
            goto cleanup;
        }
    }

    secp256k1_scalar_get_b32(secshare32_out, &secshare);
    ret = 1;

cleanup:
    if (!ret) {
        secp256k1_memzero_explicit(secshare32_out, 32);
    }
    secp256k1_memclear_explicit(params_hash32, sizeof(params_hash32));
    secp256k1_scalar_clear(&secshare);
    secp256k1_scalar_clear(&term);
    return ret;
}

#endif
