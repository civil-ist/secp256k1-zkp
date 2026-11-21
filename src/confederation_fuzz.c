/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#include <stdio.h>
#include <string.h>

#include "secp256k1.c"
#include "bench.h"
#include "modules/confederation/vectors.h"

typedef struct {
    uint64_t state;
} confederation_fuzz_rng;

static uint64_t confederation_fuzz_next(confederation_fuzz_rng *rng) {
    uint64_t x = rng->state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng->state = x;
    return x;
}

static void confederation_fuzz_bytes(confederation_fuzz_rng *rng, unsigned char *out, size_t len) {
    size_t i;
    for (i = 0; i < len; i++) {
        out[i] = (unsigned char)confederation_fuzz_next(rng);
    }
}

static void confederation_fuzz_descriptors(confederation_fuzz_rng *rng, const secp256k1_context *ctx) {
    secp256k1_confederation_rpd rpd, parsed_rpd;
    secp256k1_confederation_ksd ksd, parsed_ksd;
    secp256k1_confederation_transition transition;
    int transition_valid;
    unsigned char input[4096], encoded[65536];
    size_t len = confederation_fuzz_next(rng) % (sizeof(input) + 1);
    size_t outlen;
    confederation_fuzz_bytes(rng, input, len);
    if (secp256k1_confederation_rpd_parse(ctx, &parsed_rpd, input, len)) {
        outlen = sizeof(encoded);
        if (!secp256k1_confederation_rpd_serialize(ctx, encoded, &outlen, &parsed_rpd)) {
            abort();
        }
        if (outlen != len || secp256k1_memcmp_var(encoded, input, len) != 0) {
            abort();
        }
    }
    if (!secp256k1_confederation_rpd_parse(ctx, &rpd, confederation_vec_rpd, sizeof(confederation_vec_rpd))) {
        abort();
    }
    if (secp256k1_confederation_ksd_parse(ctx, &parsed_ksd, input, len, &rpd)) {
        outlen = sizeof(encoded);
        if (!secp256k1_confederation_ksd_serialize(ctx, encoded, &outlen, &parsed_ksd, &rpd)) {
            abort();
        }
        if (outlen != len || secp256k1_memcmp_var(encoded, input, len) != 0) {
            abort();
        }
    }
    if (!secp256k1_confederation_ksd_parse(ctx, &ksd, confederation_vec_ksd, sizeof(confederation_vec_ksd), &rpd)) {
        abort();
    }
    transition_valid = secp256k1_confederation_transition_parse(ctx, &transition, input, len, NULL, NULL, &rpd, &ksd);
    (void)transition_valid;
}

static void confederation_fuzz_dkg(confederation_fuzz_rng *rng, const secp256k1_context *ctx) {
    secp256k1_confederation_rpd rpd;
    secp256k1_confederation_dkg_broadcast broadcast;
    secp256k1_confederation_ksd ksd;
    unsigned char input[sizeof(confederation_vec_dkg_broadcast)];
    size_t len = sizeof(confederation_vec_dkg_broadcast);
    size_t i;
    memcpy(input, confederation_vec_dkg_broadcast, len);
    for (i = 0; i < 4; i++) {
        size_t pos = confederation_fuzz_next(rng) % len;
        input[pos] ^= (unsigned char)(1U << (confederation_fuzz_next(rng) % 8));
    }
    if (confederation_fuzz_next(rng) & 1) {
        len = confederation_fuzz_next(rng) % (sizeof(input) + 1);
    }
    if (!secp256k1_confederation_rpd_parse(ctx, &rpd, confederation_vec_rpd, sizeof(confederation_vec_rpd))) {
        abort();
    }
    if (secp256k1_confederation_dkg_broadcast_parse(&broadcast, secp256k1_confederation_rpd_get(&rpd), input, len)) {
        if (len == sizeof(confederation_vec_dkg_broadcast)) {
            (void)secp256k1_confederation_dkg_derive_ksd_internal(ctx, &ksd, &rpd, &broadcast);
        } else {
            abort();
        }
    }
}

/* The distributed step API's two parsers of messages another party chose: the
 * broadcast a role checks in step 2, and an evidence list. Mutated inputs must
 * never crash, a step that succeeds must report no fault, and an evidence list
 * verifies only when it is the original. */
static void confederation_fuzz_distributed(confederation_fuzz_rng *rng, const secp256k1_context *ctx) {
    secp256k1_confederation_rpd rpd;
    secp256k1_confederation_ksd ksd;
    secp256k1_confederation_fault_code fault;
    uint32_t fault_index;
    unsigned char broadcast[sizeof(confederation_vec_dkg_fixed_broadcast)];
    unsigned char list[sizeof(confederation_vec_dkg_fixed_authorizations)];
    unsigned char hostsec[32] = {0};
    unsigned char hash[32], authorization[64];
    size_t broadcast_len = sizeof(broadcast), list_len = sizeof(list);
    size_t i;
    hostsec[30] = 0x10;
    hostsec[31] = 1;
    if (!secp256k1_confederation_rpd_parse(ctx, &rpd, confederation_vec_rpd, sizeof(confederation_vec_rpd))) {
        abort();
    }
    memcpy(broadcast, confederation_vec_dkg_fixed_broadcast, broadcast_len);
    memcpy(list, confederation_vec_dkg_fixed_authorizations, list_len);
    for (i = 0; i < 2; i++) {
        size_t pos = confederation_fuzz_next(rng) % sizeof(broadcast);
        broadcast[pos] ^= (unsigned char)(1U << (confederation_fuzz_next(rng) % 8));
        pos = confederation_fuzz_next(rng) % sizeof(list);
        list[pos] ^= (unsigned char)(1U << (confederation_fuzz_next(rng) % 8));
    }
    if (confederation_fuzz_next(rng) & 1) {
        broadcast_len = confederation_fuzz_next(rng) % (sizeof(broadcast) + 1);
        list_len = confederation_fuzz_next(rng) % (sizeof(list) + 1);
    }
    if (secp256k1_confederation_dkg_participant_step2(ctx, &fault, &fault_index, &ksd, hash, authorization, &rpd, 0, 0, hostsec, confederation_vec_dkg_session_seed, confederation_vec_dkg_fixed_record_0, sizeof(confederation_vec_dkg_fixed_record_0), broadcast, broadcast_len)) {
        if (fault != SECP256K1_CONFEDERATION_FAULT_NONE) {
            abort();
        }
    } else if (fault == SECP256K1_CONFEDERATION_FAULT_NONE) {
        abort();
    }
    if (secp256k1_confederation_dkg_verify_evidence(ctx, &fault, &fault_index, &rpd, confederation_vec_dkg_fixed_transition_hash, SECP256K1_CONFEDERATION_EVIDENCE_AUTHORIZE, list, list_len)) {
        if (list_len != sizeof(list) || memcmp(list, confederation_vec_dkg_fixed_authorizations, list_len) != 0) {
            abort();
        }
    }
}

int main(int argc, char **argv) {
    secp256k1_context *ctx;
    confederation_fuzz_rng rng;
    int iters = get_iters(128);
    int i;
    (void)argc;
    (void)argv;
    ctx = secp256k1_context_create(SECP256K1_CONTEXT_SIGN | SECP256K1_CONTEXT_VERIFY);
    if (ctx == NULL) {
        return 1;
    }
    rng.state = 0xC0FFEEULL;
    for (i = 0; i < iters; i++) {
        confederation_fuzz_descriptors(&rng, ctx);
        confederation_fuzz_dkg(&rng, ctx);
        confederation_fuzz_distributed(&rng, ctx);
    }
    secp256k1_context_destroy(ctx);
    printf("confederation fuzz: %d iterations passed\n", iters);
    return 0;
}
