/*************************************************************************
 * To the extent possible under law, the author(s) have dedicated all    *
 * copyright and related and neighboring rights to the software in this  *
 * file to the public domain worldwide. This software is distributed     *
 * without any warranty. For the CC0 Public Domain Dedication, see       *
 * EXAMPLES_COPYING or https://creativecommons.org/publicdomain/zero/1.0 *
 *************************************************************************/

/* The initial confederation DKG run one role at a time, as separate devices
 * would run it: every role keeps only the bytes it would store, and nothing
 * crosses between roles but byte strings. Uses the public header only.
 *
 * EXPERIMENTAL: the module is unreviewed and must not protect anything of
 * value. Seeds are fixed here so the run reproduces; real ones are fresh. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <secp256k1_confederation.h>

#include "examples_util.h"
#include "../src/modules/confederation/vectors.h"

#define ROLES 9
#define CHECK_CALL(call) do { if (!(call)) goto cleanup; } while (0)

/* What one role's device holds. Everything but the secrets is public bytes. */
typedef struct {
    uint32_t group_id, admin_id;
    unsigned char hostseckey[32];
    unsigned char dealer_seed[32];      /* erased once the record is stored */
    unsigned char recovery_nonce[32];
    unsigned char *record;              /* own dealer record */
    unsigned char *ciphertexts;         /* own ciphertext vector, until sent */
    unsigned char transition_hash[32];
    unsigned char authorization[64];
    unsigned char acknowledgment[64];
    secp256k1_confederation_share share;
    secp256k1_confederation_recovery recovery;
} role_device;

typedef struct {
    size_t record, ciphertexts, broadcast, evidence;
} message_sizes;

static int role_step1(const secp256k1_context *ctx, role_device *role, const secp256k1_confederation_rpd *rpd, const message_sizes *sizes, const unsigned char *session_seed) {
    size_t record_len = sizes->record, ciphertexts_len = sizes->ciphertexts;
    if (!secp256k1_confederation_dkg_participant_step1(ctx, role->record, &record_len, role->ciphertexts, &ciphertexts_len, rpd, role->group_id, role->admin_id, role->hostseckey, role->dealer_seed, session_seed)) {
        return 0;
    }
    /* Stored, so the seed goes (protocol section 6.2). */
    secure_erase(role->dealer_seed, sizeof(role->dealer_seed));
    return 1;
}

static int role_step2(const secp256k1_context *ctx, role_device *role, const secp256k1_confederation_rpd *rpd, const message_sizes *sizes, const unsigned char *session_seed, const unsigned char *broadcast) {
    secp256k1_confederation_ksd ksd;
    secp256k1_confederation_fault_code fault;
    uint32_t fault_index;
    if (!secp256k1_confederation_dkg_participant_step2(ctx, &fault, &fault_index, &ksd, role->transition_hash, role->authorization, rpd, role->group_id, role->admin_id, role->hostseckey, session_seed, role->record, sizes->record, broadcast, sizes->broadcast)) {
        printf("role (%u, %u) refused the broadcast: fault %d, index %u\n", role->group_id, role->admin_id, (int)fault, fault_index);
        return 0;
    }
    return 1;
}

static int role_acknowledge(const secp256k1_context *ctx, role_device *role, const secp256k1_confederation_rpd *rpd, const message_sizes *sizes, const unsigned char *authorization_list) {
    secp256k1_confederation_fault_code fault;
    uint32_t fault_index;
    /* A real device durably stores the RPD, the KSD, the broadcast, its record
     * and its recovery nonce before this call (protocol section 7.6 step 3). */
    return secp256k1_confederation_dkg_participant_acknowledge(ctx, &fault, &fault_index, role->acknowledgment, rpd, role->group_id, role->admin_id, role->hostseckey, role->transition_hash, authorization_list, sizes->evidence);
}

static int role_finalize(const secp256k1_context *ctx, role_device *role, const secp256k1_confederation_rpd *rpd, const message_sizes *sizes, const unsigned char *broadcast, const unsigned char *certificate, size_t certificate_len) {
    secp256k1_confederation_ksd ksd;
    secp256k1_confederation_transition transition;
    secp256k1_confederation_fault_code fault;
    uint32_t fault_index;
    unsigned char hash[32], authorization[64];
    /* The role derives its KSD again from what it stored rather than taking
     * one from anybody, then parses the certificate against it. */
    return secp256k1_confederation_dkg_participant_step2(ctx, &fault, &fault_index, &ksd, hash, authorization, rpd, role->group_id, role->admin_id, role->hostseckey, broadcast + 32, role->record, sizes->record, broadcast, sizes->broadcast)
        && memcmp(hash, role->transition_hash, 32) == 0
        && secp256k1_confederation_transition_parse(ctx, &transition, certificate, certificate_len, NULL, NULL, rpd, &ksd)
        && secp256k1_confederation_dkg_participant_finalize(ctx, &role->share, &role->recovery, &transition, rpd, &ksd, role->group_id, role->admin_id, role->hostseckey, role->record, sizes->record, broadcast, sizes->broadcast, role->recovery_nonce);
}

int main(void) {
    secp256k1_context *ctx = NULL;
    secp256k1_confederation_rpd rpd;
    secp256k1_confederation_ksd coordinator_ksd;
    secp256k1_confederation_transition transition;
    secp256k1_confederation_fault_code fault;
    uint32_t fault_index;
    role_device roles[ROLES];
    message_sizes sizes;
    unsigned char *records = NULL, *ciphertexts = NULL, *broadcast = NULL;
    unsigned char *authorization_list = NULL, *acknowledgment_list = NULL;
    unsigned char signatures[ROLES * 64];
    unsigned char certificate[4096];
    size_t certificate_len = sizeof(certificate), len, i;
    int ok = 0;
    memset(roles, 0, sizeof(roles));
    ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    CHECK_CALL(ctx != NULL);
    CHECK_CALL(secp256k1_confederation_rpd_parse(ctx, &rpd, confederation_vec_rpd, sizeof(confederation_vec_rpd)));
    CHECK_CALL(secp256k1_confederation_dkg_message_sizes(ctx, &rpd, &sizes.record, &sizes.ciphertexts, &sizes.broadcast, &sizes.evidence, NULL));
    records = malloc(ROLES * sizes.record);
    ciphertexts = malloc(ROLES * sizes.ciphertexts);
    broadcast = malloc(sizes.broadcast);
    authorization_list = malloc(sizes.evidence);
    acknowledgment_list = malloc(sizes.evidence);
    CHECK_CALL(records != NULL && ciphertexts != NULL && broadcast != NULL && authorization_list != NULL && acknowledgment_list != NULL);
    for (i = 0; i < ROLES; i++) {
        roles[i].group_id = (uint32_t)(i / 3);
        roles[i].admin_id = (uint32_t)(i % 3);
        roles[i].hostseckey[30] = 0x10;
        roles[i].hostseckey[31] = (unsigned char)(i + 1);
        roles[i].dealer_seed[0] = 0xD0;
        roles[i].dealer_seed[31] = (unsigned char)(i + 1);
        roles[i].recovery_nonce[0] = 0x42;
        roles[i].recovery_nonce[31] = (unsigned char)(i + 1);
        roles[i].record = records + i * sizes.record;
        roles[i].ciphertexts = ciphertexts + i * sizes.ciphertexts;
    }

    /* 1. Every role deals. */
    for (i = 0; i < ROLES; i++) {
        CHECK_CALL(role_step1(ctx, &roles[i], &rpd, &sizes, confederation_vec_dkg_session_seed));
    }
    /* 2. The coordinator broadcasts. */
    len = sizes.broadcast;
    CHECK_CALL(secp256k1_confederation_dkg_coordinator_step1(ctx, &fault, &fault_index, broadcast, &len, &rpd, confederation_vec_dkg_session_seed, records, ROLES * sizes.record, ciphertexts, ROLES * sizes.ciphertexts));
    /* 3. Every role checks it, derives the KSD itself and authorizes. */
    for (i = 0; i < ROLES; i++) {
        CHECK_CALL(role_step2(ctx, &roles[i], &rpd, &sizes, confederation_vec_dkg_session_seed, broadcast));
        memcpy(signatures + 64 * i, roles[i].authorization, 64);
    }
    /* 4. The coordinator relays every authorization. */
    len = sizes.evidence;
    CHECK_CALL(secp256k1_confederation_dkg_evidence_list_write(ctx, authorization_list, &len, &rpd, signatures));
    /* 5. Every role verifies them all, stores, and acknowledges. */
    for (i = 0; i < ROLES; i++) {
        CHECK_CALL(role_acknowledge(ctx, &roles[i], &rpd, &sizes, authorization_list));
        memcpy(signatures + 64 * i, roles[i].acknowledgment, 64);
    }
    /* 6. The coordinator certifies the genesis and sends it out as bytes. */
    len = sizes.evidence;
    CHECK_CALL(secp256k1_confederation_dkg_evidence_list_write(ctx, acknowledgment_list, &len, &rpd, signatures));
    CHECK_CALL(secp256k1_confederation_dkg_derive_ksd(ctx, &coordinator_ksd, &rpd, broadcast, sizes.broadcast));
    CHECK_CALL(secp256k1_confederation_dkg_coordinator_finalize(ctx, &fault, &fault_index, &transition, &rpd, &coordinator_ksd, authorization_list, sizes.evidence, acknowledgment_list, sizes.evidence));
    CHECK_CALL(secp256k1_confederation_transition_serialize(ctx, certificate, &certificate_len, &transition, NULL, NULL, &rpd, &coordinator_ksd));
    /* 7. Every role validates the certificate and takes its share. */
    for (i = 0; i < ROLES; i++) {
        CHECK_CALL(role_finalize(ctx, &roles[i], &rpd, &sizes, broadcast, certificate, certificate_len));
        CHECK_CALL(secp256k1_confederation_share_validate(ctx, &roles[i].share, &coordinator_ksd, &rpd));
    }
    printf("Confederation DKG run role by role: 9 roles hold shares of one key.\n");
    ok = 1;
cleanup:
    for (i = 0; i < ROLES; i++) {
        secure_erase(&roles[i], sizeof(roles[i]));
    }
    free(records);
    free(ciphertexts);
    free(broadcast);
    free(authorization_list);
    free(acknowledgment_list);
    if (ctx != NULL) {
        secp256k1_context_destroy(ctx);
    }
    return ok ? 0 : 1;
}
