/*************************************************************************
 * To the extent possible under law, the author(s) have dedicated all    *
 * copyright and related and neighboring rights to the software in this  *
 * file to the public domain worldwide. This software is distributed     *
 * without any warranty. For the CC0 Public Domain Dedication, see       *
 * EXAMPLES_COPYING or https://creativecommons.org/publicdomain/zero/1.0 *
 *************************************************************************/

/** Experimental confederation example. All roles run in one process only to
 *  demonstrate the protocol messages. This is not a network driver or a
 *  production key-management example. The deterministic sample secrets are
 *  public and must never be used to protect value. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <secp256k1_confederation.h>
#include <secp256k1_schnorrsig.h>

#include "examples_util.h"
#include "../src/modules/confederation/vectors.h"

#define CHECK_CALL(call) do { if (!(call)) goto cleanup; } while (0)

int main(void) {
    secp256k1_context *ctx = NULL;
    secp256k1_confederation_rpd rpd;
    secp256k1_confederation_ksd ksd;
    secp256k1_confederation_transition transition;
    secp256k1_confederation_share shares[9], recovered;
    secp256k1_confederation_recovery recoveries[9];
    unsigned char hostsec[9 * 32] = {0};
    unsigned char dealer_seeds[9 * 32] = {0};
    unsigned char recovery_nonces[9 * 32] = {0};
    unsigned char *work = NULL;
    size_t worklen;
    size_t i;
    int ok = 0;
    memset(&rpd, 0, sizeof(rpd));
    memset(&ksd, 0, sizeof(ksd));
    memset(&transition, 0, sizeof(transition));
    memset(shares, 0, sizeof(shares));
    memset(&recovered, 0, sizeof(recovered));
    memset(recoveries, 0, sizeof(recoveries));
    ctx = secp256k1_context_create(SECP256K1_CONTEXT_SIGN | SECP256K1_CONTEXT_VERIFY);
    if (ctx == NULL) {
        goto cleanup;
    }
    CHECK_CALL(secp256k1_confederation_rpd_parse(ctx, &rpd, confederation_vec_rpd, sizeof(confederation_vec_rpd)) == 1);
    for (i = 0; i < 9; i++) {
        hostsec[32 * i + 30] = 0x10;
        hostsec[32 * i + 31] = (unsigned char)(i + 1);
        dealer_seeds[32 * i] = 0xD0;
        dealer_seeds[32 * i + 31] = (unsigned char)(i + 1);
        recovery_nonces[32 * i] = 0x42;
        recovery_nonces[32 * i + 31] = (unsigned char)(i + 1);
    }
    worklen = secp256k1_confederation_dkg_work_size(ctx, &rpd);
    if (worklen == 0) {
        goto cleanup;
    }
    work = malloc(worklen);
    if (work == NULL) {
        goto cleanup;
    }
    CHECK_CALL(secp256k1_confederation_dkg(ctx, &ksd, &transition, &rpd, confederation_vec_dkg_session_seed, hostsec, dealer_seeds, recovery_nonces, shares, recoveries, work, &worklen) == 1);
    CHECK_CALL(secp256k1_confederation_transition_validate(ctx, &transition, NULL, NULL, &rpd, &ksd) == 1);
    CHECK_CALL(secp256k1_confederation_recovery_open(ctx, &recovered, &recoveries[0], hostsec, &ksd, &rpd) == 1);
    CHECK_CALL(secp256k1_confederation_share_validate(ctx, &recovered, &ksd, &rpd) == 1);
    {
        const uint32_t groups[2] = {0, 1};
        const uint32_t inner_counts[2] = {2, 2};
        const uint32_t admins[4] = {0, 1, 0, 1};
        unsigned char signing_session[32] = {0};
        unsigned char message[32] = {0};
        unsigned char tweak_sequence[4] = {0};
        unsigned char signature[64];
        unsigned char secrands[4 * 32];
        secp256k1_xonly_pubkey supergroup;
        signing_session[0] = 0xB1;
        message[0] = 0xB2;
        /* One fresh secret per signer. */
        CHECK_CALL(fill_random(secrands, sizeof(secrands)));
        CHECK_CALL(secp256k1_confederation_sign(ctx, signature, &rpd, &ksd, shares, hostsec, signing_session, groups, 2, inner_counts, admins, 4, tweak_sequence, sizeof(tweak_sequence), message, secrands) == 1);
        CHECK_CALL(secp256k1_confederation_ksd_pubkey_get(ctx, &supergroup, &ksd, &rpd) == 1);
        CHECK_CALL(secp256k1_schnorrsig_verify(ctx, signature, message, sizeof(message), &supergroup) == 1);
    }
    printf("Confederation DKG and A/B signature verified; group C was offline.\n");
    ok = 1;
cleanup:
    if (work != NULL) {
        free(work);
    }
    secure_erase(shares, sizeof(shares));
    secure_erase(&recovered, sizeof(recovered));
    secure_erase(recoveries, sizeof(recoveries));
    secure_erase(hostsec, sizeof(hostsec));
    secure_erase(dealer_seeds, sizeof(dealer_seeds));
    secure_erase(recovery_nonces, sizeof(recovery_nonces));
    if (ctx != NULL) {
        secp256k1_context_destroy(ctx);
    }
    return ok ? 0 : 1;
}
