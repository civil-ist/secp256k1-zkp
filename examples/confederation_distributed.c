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
#include <secp256k1_schnorrsig.h>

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

/* Option A signing by groups 0 and 1, two admins each; group 2 is offline.
 * Each signer's state stays on its own device and is never copied. */
static int distributed_sign(const secp256k1_context *ctx, role_device *roles, const secp256k1_confederation_rpd *rpd, const secp256k1_confederation_ksd *ksd) {
    static const uint32_t groups[2] = {0, 1};
    static const uint32_t counts[2] = {2, 2};
    static const uint32_t admins[4] = {0, 1, 0, 1};
    static const size_t role_of[4] = {0, 1, 3, 4};
    secp256k1_confederation_sign_session session;
    secp256k1_confederation_signer signers[4];
    secp256k1_xonly_pubkey key;
    unsigned char session_id[32] = {0}, message[32] = {0}, no_tweaks[4] = {0};
    unsigned char d_sign[4096], transcript[1024], certificate[1024];
    unsigned char pubnonces[4][66], confirmations[4][64], partials[4][32], group_partials[2 * 36];
    unsigned char secrand[32], sig[64];
    const unsigned char *pointers[4];
    size_t d_sign_len = sizeof(d_sign), transcript_len = sizeof(transcript), certificate_len = sizeof(certificate), i;
    int ok = 0;
    memset(signers, 0, sizeof(signers));
    if (!fill_random(session_id, sizeof(session_id))) {
        return 0;
    }
    message[0] = 0xB2;
    /* Every signer builds the session itself; the coordinator's copy is checked. */
    if (!secp256k1_confederation_sign_session_init(ctx, &session, d_sign, &d_sign_len, rpd, ksd, session_id, groups, 2, counts, admins, 4, no_tweaks, sizeof(no_tweaks))
            || !secp256k1_confederation_sign_session_check(ctx, &session, rpd, ksd, d_sign, d_sign_len)) {
        goto cleanup;
    }
    for (i = 0; i < 4; i++) {
        if (!fill_random(secrand, sizeof(secrand))
                || !secp256k1_confederation_signer_nonce_gen(ctx, &signers[i], pubnonces[i], &session, rpd, ksd, &roles[role_of[i]].share, d_sign, d_sign_len, secrand)) {
            goto cleanup;
        }
        pointers[i] = pubnonces[i];
    }
    if (!secp256k1_confederation_nonce_transcript_write(ctx, transcript, &transcript_len, &session, pointers)) {
        goto cleanup;
    }
    for (i = 0; i < 4; i++) {
        if (!secp256k1_confederation_signer_confirm(ctx, &signers[i], confirmations[i], &session, rpd, ksd, d_sign, d_sign_len, transcript, transcript_len, message, roles[role_of[i]].hostseckey)) {
            goto cleanup;
        }
        pointers[i] = confirmations[i];
    }
    if (!secp256k1_confederation_confirmation_certificate_write(ctx, certificate, &certificate_len, &session, d_sign, d_sign_len, transcript, transcript_len, message, pointers)) {
        goto cleanup;
    }
    for (i = 0; i < 4; i++) {
        if (!secp256k1_confederation_signer_partial(ctx, partials[i], &signers[i], &session, rpd, ksd, &roles[role_of[i]].share, d_sign, d_sign_len, transcript, transcript_len, message, certificate, certificate_len)) {
            goto cleanup;
        }
    }
    for (i = 0; i < 2; i++) {
        pointers[0] = partials[2 * i];
        pointers[1] = partials[2 * i + 1];
        if (!secp256k1_confederation_group_partial_aggregate(ctx, group_partials + 36 * i, &session, rpd, ksd, d_sign, d_sign_len, transcript, transcript_len, message, certificate, certificate_len, (uint32_t)i, pointers)) {
            goto cleanup;
        }
    }
    ok = secp256k1_confederation_outer_aggregate(ctx, sig, &session, rpd, ksd, d_sign, d_sign_len, transcript, transcript_len, message, certificate, certificate_len, group_partials)
        && secp256k1_confederation_ksd_pubkey_get(ctx, &key, ksd, rpd)
        && secp256k1_schnorrsig_verify(ctx, sig, message, sizeof(message), &key);
cleanup:
    for (i = 0; i < 4; i++) {
        secp256k1_confederation_signer_abort(ctx, &signers[i]);
    }
    secure_erase(secrand, sizeof(secrand));
    return ok;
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
    CHECK_CALL(distributed_sign(ctx, roles, &rpd, &coordinator_ksd));
    printf("Confederation DKG and signing run role by role: groups A and B signed, C was offline.\n");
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
