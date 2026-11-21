/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_CONFEDERATION_PRIMITIVES_H
#define SECP256K1_MODULE_CONFEDERATION_PRIMITIVES_H

#include "config.h"
#include "../../ecmult.h"
#include "../../scalar.h"

static void secp256k1_confederation_poly_eval(secp256k1_scalar *out, const secp256k1_scalar *coeffs, size_t count, const secp256k1_scalar *x) {
    secp256k1_scalar power;
    size_t i;
    secp256k1_scalar_set_int(&power, 1);
    secp256k1_scalar_set_int(out, 0);
    for (i = 0; i < count; i++) {
        secp256k1_scalar term;
        secp256k1_scalar_mul(&term, &coeffs[i], &power);
        secp256k1_scalar_add(out, out, &term);
        secp256k1_scalar_mul(&power, &power, x);
    }
    secp256k1_scalar_clear(&power);
}

static int secp256k1_confederation_commit_coefficients(const secp256k1_context *ctx, secp256k1_ge *out, const secp256k1_scalar *coeffs, size_t count) {
    size_t i;
    for (i = 0; i < count; i++) {
        secp256k1_gej point;
        secp256k1_ecmult_gen_gej(&ctx->ecmult_gen_ctx, &point, &coeffs[i]);
        secp256k1_ge_set_gej(&out[i], &point);
        secp256k1_declassify(ctx, &out[i], sizeof(out[i]));
        if (secp256k1_ge_is_infinity(&out[i])) {
            return 0;
        }
    }
    return 1;
}

static int secp256k1_confederation_eval_commitment_checked(secp256k1_ge *out, const secp256k1_ge *points, size_t count, const secp256k1_scalar *x) {
    secp256k1_confederation_eval_commitment(out, points, count, x);
    return !secp256k1_ge_is_infinity(out);
}

static int secp256k1_confederation_derive_inner_constant(secp256k1_ge *out, const secp256k1_ge *outer, size_t count, uint32_t group_id) {
    secp256k1_scalar alpha;
    secp256k1_scalar_set_int(&alpha, group_id + 1);
    return secp256k1_confederation_eval_commitment_checked(out, outer, count, &alpha);
}

static int secp256k1_confederation_lagrange(secp256k1_scalar *out, const uint32_t *coordinates, size_t count, uint32_t role, const secp256k1_scalar *at) {
    secp256k1_scalar numerator, denominator, inverse, role_scalar;
    size_t i;
    int found = 0;
    secp256k1_scalar_set_int(&numerator, 1);
    secp256k1_scalar_set_int(&denominator, 1);
    secp256k1_scalar_set_int(&role_scalar, role);
    for (i = 0; i < count; i++) {
        secp256k1_scalar other, term_n, term_d;
        if (coordinates[i] == role) {
            if (found) {
                return 0;
            }
            found = 1;
            continue;
        }
        secp256k1_scalar_set_int(&other, coordinates[i]);
        secp256k1_scalar_set_int(&term_n, 0);
        secp256k1_scalar_set_int(&term_d, 0);
        secp256k1_scalar_add(&term_n, at, &term_n);
        secp256k1_scalar_add(&term_d, &role_scalar, &term_d);
        secp256k1_scalar_negate(&other, &other);
        secp256k1_scalar_add(&term_n, &term_n, &other);
        secp256k1_scalar_add(&term_d, &term_d, &other);
        secp256k1_scalar_mul(&numerator, &numerator, &term_n);
        secp256k1_scalar_mul(&denominator, &denominator, &term_d);
    }
    if (!found) {
        return 0;
    }
    if (secp256k1_scalar_is_zero(&denominator)) {
        return 0;
    }
    secp256k1_scalar_inverse_var(&inverse, &denominator);
    secp256k1_scalar_mul(out, &numerator, &inverse);
    secp256k1_scalar_clear(&numerator);
    secp256k1_scalar_clear(&denominator);
    secp256k1_scalar_clear(&inverse);
    return 1;
}

#endif /* SECP256K1_MODULE_CONFEDERATION_PRIMITIVES_H */
