/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#include <string.h>

#include "../include/secp256k1_confederation.h"
#include "util.h"
#include "bench.h"
#include "modules/confederation/vectors.h"

typedef struct {
    secp256k1_context *ctx;
    secp256k1_confederation_rpd rpd;
    secp256k1_confederation_ksd ksd;
    secp256k1_confederation_transition transition;
    secp256k1_confederation_share shares[9];
    secp256k1_confederation_recovery recoveries[9];
    unsigned char hostsec[9 * 32];
    unsigned char dealer_seeds[9 * 32];
    unsigned char recovery_nonces[9 * 32];
    unsigned char *work;
    size_t worklen;
    uint32_t attempt;
} bench_confederation_data;

static void bench_confederation_init(bench_confederation_data *data) {
    size_t i;
    memset(data, 0, sizeof(*data));
    data->ctx = secp256k1_context_create(SECP256K1_CONTEXT_SIGN | SECP256K1_CONTEXT_VERIFY);
    if (!secp256k1_confederation_rpd_parse(data->ctx, &data->rpd, confederation_vec_rpd, sizeof(confederation_vec_rpd))) {
        abort();
    }
    data->worklen = secp256k1_confederation_dkg_work_size(data->ctx, &data->rpd);
    data->work = malloc(data->worklen);
    for (i = 0; i < 9; i++) {
        data->hostsec[32 * i + 30] = 0x10;
        data->hostsec[32 * i + 31] = (unsigned char)(i + 1);
        data->dealer_seeds[32 * i] = 0xD0;
        data->dealer_seeds[32 * i + 31] = (unsigned char)(i + 1);
        data->recovery_nonces[32 * i] = 0x42;
        data->recovery_nonces[32 * i + 31] = (unsigned char)(i + 1);
    }
}

static void bench_confederation_dkg_run(void *arg, int iters) {
    bench_confederation_data *data = (bench_confederation_data *)arg;
    int i;
    for (i = 0; i < iters; i++) {
        unsigned char session[32] = {0};
        secp256k1_write_be32(session, ++data->attempt);
        if (!secp256k1_confederation_dkg(data->ctx, &data->ksd, &data->transition, &data->rpd, session, data->hostsec, data->dealer_seeds, data->recovery_nonces, data->shares, data->recoveries, data->work, &data->worklen)) {
            abort();
        }
    }
}

static void bench_confederation_sign_run(void *arg, int iters) {
    static const uint32_t groups[2] = {0, 1};
    static const uint32_t inner_counts[2] = {2, 2};
    static const uint32_t admins[4] = {0, 1, 0, 1};
    static const unsigned char tweak_sequence[4] = {0};
    bench_confederation_data *data = (bench_confederation_data *)arg;
    unsigned char message[32] = {0};
    unsigned char session[32] = {0};
    unsigned char signature[64];
    unsigned char secrands[4 * 32];
    int i, j;
    message[0] = 0xB2;
    for (i = 0; i < iters; i++) {
        secp256k1_write_be32(session, ++data->attempt);
        /* Benchmark randomness, distinct per attempt and signer; an application
         * draws these from a secure source. */
        for (j = 0; j < 4; j++) {
            memset(secrands + 32 * j, 0x5A, 32);
            secp256k1_write_be32(secrands + 32 * j, data->attempt);
            secrands[32 * j + 31] = (unsigned char)j;
        }
        if (!secp256k1_confederation_sign(data->ctx, signature, &data->rpd, &data->ksd, data->shares, data->hostsec, session, groups, 2, inner_counts, admins, 4, tweak_sequence, sizeof(tweak_sequence), message, secrands)) {
            abort();
        }
    }
}

static void bench_confederation_clear(bench_confederation_data *data) {
    secp256k1_memclear_explicit(data->shares, sizeof(data->shares));
    secp256k1_memclear_explicit(data->recoveries, sizeof(data->recoveries));
    secp256k1_memclear_explicit(data->hostsec, sizeof(data->hostsec));
    secp256k1_memclear_explicit(data->dealer_seeds, sizeof(data->dealer_seeds));
    secp256k1_memclear_explicit(data->recovery_nonces, sizeof(data->recovery_nonces));
    free(data->work);
    secp256k1_context_destroy(data->ctx);
}

int main(int argc, char **argv) {
    bench_confederation_data data;
    int iters = get_iters(4);
    (void)argc;
    (void)argv;
    bench_confederation_init(&data);
    run_benchmark("confederation_dkg", bench_confederation_dkg_run, NULL, NULL, &data, 2, iters);
    run_benchmark("confederation_sign", bench_confederation_sign_run, NULL, NULL, &data, 2, iters);
    bench_confederation_clear(&data);
    return 0;
}
