/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_CHILLDKG_MAIN_H
#define SECP256K1_MODULE_CHILLDKG_MAIN_H

#include <string.h>

#include "../../../include/secp256k1_chilldkg.h"

#include "util_impl.h"
#include "vss_impl.h"
#include "simplpedpop_impl.h"
#include "encpedpop_impl.h"
#include "certeq_impl.h"

/* ARG_CHECK returns 0, which would read as SECP256K1_CHILLDKG_OK in the
 * enum-returning public functions of this module. Use this variant there. */
#define SECP256K1_CHILLDKG_ARG_CHECK(cond) do { \
    if (EXPECT(!(cond), 0)) { \
        secp256k1_callback_call(&ctx->illegal_callback, #cond); \
        return SECP256K1_CHILLDKG_INVALID_INPUT; \
    } \
} while(0)

/* Validate the session parameters (params_validate in chilldkg_ref): it must
 * hold that 1 <= t <= n <= SECP256K1_CHILLDKG_MAX_PARTICIPANTS (the reference
 * allows n up to 2^32 - 1), all host public keys must be valid compressed
 * public keys (the infinity encoding is not a valid public key), and there
 * must be no duplicates. */
static int secp256k1_chilldkg_params_validate(const unsigned char *hostpubkeys33, size_t n, uint32_t t) {
    size_t i, j;

    if (t < 1 || n < 1 || t > n || n > SECP256K1_CHILLDKG_MAX_PARTICIPANTS) {
        return 0;
    }
    for (i = 0; i < n; i++) {
        secp256k1_ge hostpubkey;
        if (!secp256k1_chilldkg_point_load(&hostpubkey, hostpubkeys33 + 33 * i)
            || secp256k1_ge_is_infinity(&hostpubkey)) {
            /* InvalidHostPubkeyError(i) in the reference. */
            return 0;
        }
    }
    for (i = 0; i < n; i++) {
        for (j = i + 1; j < n; j++) {
            if (secp256k1_memcmp_var(hostpubkeys33 + 33 * i, hostpubkeys33 + 33 * j, 33) == 0) {
                /* DuplicateHostPubkeyError in the reference. */
                return 0;
            }
        }
    }
    return 1;
}

static const unsigned char secp256k1_chilldkg_participant_state1_magic[4] = { 0x3f, 0x2c, 0x9e, 0x51 };
static const unsigned char secp256k1_chilldkg_participant_state2_magic[4] = { 0x7a, 0xd1, 0x44, 0x0b };
static const unsigned char secp256k1_chilldkg_coordinator_state_magic[4] = { 0x1b, 0x8e, 0x63, 0xa7 };

/* A state1 object consists of
 * - 4 byte magic set during initialization to allow detecting an
 *   uninitialized object
 * - 4 byte threshold t, 4 byte participant count n, 4 byte participant_id
 *   (big-endian)
 * - 33 byte commitment to the secret (compressed encoding with infinity)
 * - 33 byte pubnonce
 * - 33*SECP256K1_CHILLDKG_MAX_PARTICIPANTS byte host public keys (only the
 *   first n entries are meaningful)
 * The state contains no secret key material. */
static void secp256k1_chilldkg_participant_state1_save(secp256k1_chilldkg_participant_state1 *state, const secp256k1_chilldkg_encpedpop_participant_state *state_i) {
    unsigned char *ptr = state->data;

    memcpy(ptr, secp256k1_chilldkg_participant_state1_magic, 4);
    ptr += 4;
    secp256k1_write_be32(ptr, state_i->simpl_state.t);
    ptr += 4;
    secp256k1_write_be32(ptr, state_i->simpl_state.n);
    ptr += 4;
    secp256k1_write_be32(ptr, state_i->simpl_state.participant_id);
    ptr += 4;
    secp256k1_chilldkg_point_save(ptr, &state_i->simpl_state.com_to_secret);
    ptr += 33;
    memcpy(ptr, state_i->pubnonce33, 33);
    ptr += 33;
    memcpy(ptr, &state_i->enckeys33[0][0], 33 * SECP256K1_CHILLDKG_MAX_PARTICIPANTS);
    VERIFY_CHECK(ptr + 33 * SECP256K1_CHILLDKG_MAX_PARTICIPANTS == state->data + sizeof(state->data));
}

static int secp256k1_chilldkg_participant_state1_load(const secp256k1_context *ctx, secp256k1_chilldkg_encpedpop_participant_state *state_i, const secp256k1_chilldkg_participant_state1 *state) {
    const unsigned char *ptr = state->data;

    ARG_CHECK(secp256k1_memcmp_var(ptr, secp256k1_chilldkg_participant_state1_magic, 4) == 0);
    ptr += 4;
    state_i->simpl_state.t = secp256k1_read_be32(ptr);
    ptr += 4;
    state_i->simpl_state.n = secp256k1_read_be32(ptr);
    ptr += 4;
    state_i->simpl_state.participant_id = secp256k1_read_be32(ptr);
    ptr += 4;
    /* The remaining contents were written by state1_save. */
    VERIFY_CHECK(state_i->simpl_state.t >= 1
                 && state_i->simpl_state.t <= state_i->simpl_state.n
                 && state_i->simpl_state.n <= SECP256K1_CHILLDKG_MAX_PARTICIPANTS
                 && state_i->simpl_state.participant_id < state_i->simpl_state.n);
    /* This load always succeeds; call it unconditionally (it must not sit
     * inside VERIFY_CHECK, which is compiled out in noverify builds). */
    if (!secp256k1_chilldkg_point_load(&state_i->simpl_state.com_to_secret, ptr)) {
        VERIFY_CHECK(0);
        secp256k1_ge_set_infinity(&state_i->simpl_state.com_to_secret);
    }
    ptr += 33;
    memcpy(state_i->pubnonce33, ptr, 33);
    ptr += 33;
    memcpy(&state_i->enckeys33[0][0], ptr, 33 * SECP256K1_CHILLDKG_MAX_PARTICIPANTS);
    return 1;
}

typedef struct {
    uint32_t t;
    uint32_t n;
    /* Only the first 4 + 33*t + 98*n bytes are meaningful. */
    unsigned char eq_input[SECP256K1_CHILLDKG_MAX_EQ_INPUT_LEN];
    secp256k1_chilldkg_simplpedpop_dkg_output dkg_output;
} secp256k1_chilldkg_participant_state2_internal;

/* A state2 object consists of
 * - 4 byte magic
 * - 4 byte threshold t, 4 byte participant count n (big-endian)
 * - eq_input (fixed-capacity buffer)
 * - 32 byte (tweaked) secret share
 * - 33 byte threshold public key
 * - 33*SECP256K1_CHILLDKG_MAX_PARTICIPANTS byte public shares (only the first
 *   n entries are meaningful)
 * The state contains the secret share and must be kept secret. */
static void secp256k1_chilldkg_participant_state2_save(secp256k1_chilldkg_participant_state2 *state, const secp256k1_chilldkg_participant_state2_internal *state_i) {
    unsigned char *ptr = state->data;

    memcpy(ptr, secp256k1_chilldkg_participant_state2_magic, 4);
    ptr += 4;
    secp256k1_write_be32(ptr, state_i->t);
    ptr += 4;
    secp256k1_write_be32(ptr, state_i->n);
    ptr += 4;
    memcpy(ptr, state_i->eq_input, sizeof(state_i->eq_input));
    ptr += sizeof(state_i->eq_input);
    memcpy(ptr, state_i->dkg_output.secshare32, 32);
    ptr += 32;
    memcpy(ptr, state_i->dkg_output.thresh_pk33, 33);
    ptr += 33;
    memcpy(ptr, &state_i->dkg_output.pubshares33[0][0], 33 * SECP256K1_CHILLDKG_MAX_PARTICIPANTS);
    VERIFY_CHECK(ptr + 33 * SECP256K1_CHILLDKG_MAX_PARTICIPANTS == state->data + sizeof(state->data));
}

static int secp256k1_chilldkg_participant_state2_load(const secp256k1_context *ctx, secp256k1_chilldkg_participant_state2_internal *state_i, const secp256k1_chilldkg_participant_state2 *state) {
    const unsigned char *ptr = state->data;

    ARG_CHECK(secp256k1_memcmp_var(ptr, secp256k1_chilldkg_participant_state2_magic, 4) == 0);
    ptr += 4;
    state_i->t = secp256k1_read_be32(ptr);
    ptr += 4;
    state_i->n = secp256k1_read_be32(ptr);
    ptr += 4;
    /* The remaining contents were written by state2_save. */
    VERIFY_CHECK(state_i->t >= 1
                 && state_i->t <= state_i->n
                 && state_i->n <= SECP256K1_CHILLDKG_MAX_PARTICIPANTS);
    memcpy(state_i->eq_input, ptr, sizeof(state_i->eq_input));
    ptr += sizeof(state_i->eq_input);
    memcpy(state_i->dkg_output.secshare32, ptr, 32);
    ptr += 32;
    memcpy(state_i->dkg_output.thresh_pk33, ptr, 33);
    ptr += 33;
    memcpy(&state_i->dkg_output.pubshares33[0][0], ptr, 33 * SECP256K1_CHILLDKG_MAX_PARTICIPANTS);
    return 1;
}

int secp256k1_chilldkg_hostpubkey_gen(const secp256k1_context *ctx, unsigned char *hostpubkey33, const unsigned char *hostseckey32) {
    secp256k1_scalar seckey;
    secp256k1_gej pubkeyj;
    secp256k1_ge pubkey;
    int overflow;
    int ret;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(hostpubkey33 != NULL);
    ARG_CHECK(hostseckey32 != NULL);

    memset(hostpubkey33, 0, 33);
    secp256k1_scalar_set_b32(&seckey, hostseckey32, &overflow);
    ret = !overflow & !secp256k1_scalar_is_zero(&seckey);
    /* Branching on the validity of the host secret key is fine: whether the
     * caller's key is in range 1..n-1 is not secret. */
    secp256k1_declassify(ctx, &ret, sizeof(ret));
    if (ret) {
        /* pubkey_gen_plain in the reference (IndividualPubkey of BIP 327). */
        secp256k1_ecmult_gen_gej(&ctx->ecmult_gen_ctx, &pubkeyj, &seckey);
        secp256k1_ge_set_gej(&pubkey, &pubkeyj);
        secp256k1_chilldkg_point_save(hostpubkey33, &pubkey);
        secp256k1_gej_clear(&pubkeyj);
    }
    secp256k1_scalar_clear(&seckey);
    return ret;
}

int secp256k1_chilldkg_params_hash(const secp256k1_context *ctx, unsigned char *hash32, const unsigned char *hostpubkeys33, size_t n_participants, uint32_t threshold) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(hash32 != NULL);
    ARG_CHECK(hostpubkeys33 != NULL);

    memset(hash32, 0, 32);
    if (!secp256k1_chilldkg_params_validate(hostpubkeys33, n_participants, threshold)) {
        return 0;
    }
    secp256k1_chilldkg_params_hash_internal(secp256k1_get_hash_context(ctx), hash32, hostpubkeys33, n_participants, threshold);
    return 1;
}

size_t secp256k1_chilldkg_participant_msg1_len(size_t n_participants, uint32_t threshold) {
    if (threshold < 1 || n_participants < 1 || threshold > n_participants || n_participants > SECP256K1_CHILLDKG_MAX_PARTICIPANTS) {
        return 0;
    }
    return 33 * (size_t)threshold + 32 * n_participants + 97;
}

size_t secp256k1_chilldkg_coordinator_msg1_len(size_t n_participants, uint32_t threshold) {
    if (threshold < 1 || n_participants < 1 || threshold > n_participants || n_participants > SECP256K1_CHILLDKG_MAX_PARTICIPANTS) {
        return 0;
    }
    return 162 * n_participants + 33 * (size_t)(threshold - 1);
}

size_t secp256k1_chilldkg_participant_msg2_len(void) {
    return 64;
}

size_t secp256k1_chilldkg_coordinator_msg2_len(size_t n_participants) {
    if (n_participants < 1 || n_participants > SECP256K1_CHILLDKG_MAX_PARTICIPANTS) {
        return 0;
    }
    return 64 * n_participants;
}

size_t secp256k1_chilldkg_recovery_data_len(size_t n_participants, uint32_t threshold) {
    if (threshold < 1 || n_participants < 1 || threshold > n_participants || n_participants > SECP256K1_CHILLDKG_MAX_PARTICIPANTS) {
        return 0;
    }
    return 4 + 33 * (size_t)threshold + 162 * n_participants;
}

int secp256k1_chilldkg_participant_step1(const secp256k1_context *ctx, secp256k1_chilldkg_participant_state1 *state1, unsigned char *pmsg1, const unsigned char *hostseckey32, const unsigned char *hostpubkeys33, size_t n_participants, uint32_t threshold, const unsigned char *random32) {
    secp256k1_chilldkg_encpedpop_participant_state enc_state;
    unsigned char hostpubkey33[33];
    uint32_t participant_id = 0;
    size_t pmsg1_len;
    size_t i;
    int found = 0;
    int ret = 0;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(state1 != NULL);
    ARG_CHECK(pmsg1 != NULL);
    ARG_CHECK(hostseckey32 != NULL);
    ARG_CHECK(hostpubkeys33 != NULL);
    ARG_CHECK(random32 != NULL);

    memset(state1->data, 0, sizeof(state1->data));
    pmsg1_len = secp256k1_chilldkg_participant_msg1_len(n_participants, threshold);

    /* params_validate, then hostpubkey_gen (HostSeckeyError if invalid). */
    if (secp256k1_chilldkg_params_validate(hostpubkeys33, n_participants, threshold)
        && secp256k1_chilldkg_hostpubkey_gen(ctx, hostpubkey33, hostseckey32)) {
        /* hostpubkeys.index(hostpubkey); the params validation rules out
         * duplicates, so there is at most one match. */
        for (i = 0; i < n_participants; i++) {
            if (secp256k1_memcmp_var(hostpubkeys33 + 33 * i, hostpubkey33, 33) == 0) {
                participant_id = (uint32_t)i;
                found = 1;
                break;
            }
        }
        /* HostSeckeyError if there is no match; RandomnessError if the
         * randomness is all zeroes (guards against a malfunctioning random
         * number generator). */
        if (found && !secp256k1_is_zero_array(random32, 32)) {
            /* In EncPedPop, both the seed and the deckey are the host secret
             * key, and the enckeys are the host public keys (see
             * chilldkg_ref/chilldkg.py participant_step1). */
            ret = secp256k1_chilldkg_encpedpop_participant_step1(ctx, &enc_state, pmsg1, hostseckey32, hostseckey32, hostpubkeys33, threshold, participant_id, random32, n_participants);
        }
    }

    if (ret) {
        secp256k1_chilldkg_participant_state1_save(state1, &enc_state);
    } else {
        memset(state1->data, 0, sizeof(state1->data));
        if (pmsg1_len > 0) {
            memset(pmsg1, 0, pmsg1_len);
        }
    }
    return ret;
}

secp256k1_chilldkg_fault secp256k1_chilldkg_participant_step2(const secp256k1_context *ctx, secp256k1_chilldkg_participant_state2 *state2, unsigned char *sig64, uint32_t *fault_index, const secp256k1_chilldkg_participant_state1 *state1, const unsigned char *hostseckey32, const unsigned char *cmsg1, const unsigned char *aux_rand32) {
    secp256k1_chilldkg_encpedpop_participant_state enc_state;
    secp256k1_chilldkg_participant_state2_internal state2i;
    unsigned char hostpubkey33[33];
    secp256k1_scalar enc_secshares[SECP256K1_CHILLDKG_MAX_PARTICIPANTS];
    secp256k1_chilldkg_fault fault = SECP256K1_CHILLDKG_INVALID_INPUT;
    size_t n, t, enc_cmsg_len, eq_input_len;
    uint32_t participant_id;
    size_t i;
    int overflow;

    VERIFY_CHECK(ctx != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    SECP256K1_CHILLDKG_ARG_CHECK(state2 != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(sig64 != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(fault_index != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(state1 != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(hostseckey32 != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(cmsg1 != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(aux_rand32 != NULL);

    memset(&state2i, 0, sizeof(state2i));
    memset(state2->data, 0, sizeof(state2->data));
    memset(sig64, 0, 64);
    *fault_index = UINT32_MAX;

    if (!secp256k1_chilldkg_participant_state1_load(ctx, &enc_state, state1)) {
        return SECP256K1_CHILLDKG_INVALID_INPUT;
    }
    t = enc_state.simpl_state.t;
    n = enc_state.simpl_state.n;
    participant_id = enc_state.simpl_state.participant_id;

    /* HostSeckeyError if the host secret key is invalid or does not match the
     * one used in participant_step1. */
    if (!secp256k1_chilldkg_hostpubkey_gen(ctx, hostpubkey33, hostseckey32)
        || secp256k1_memcmp_var(hostpubkey33, enc_state.enckeys33[participant_id], 33) != 0) {
        return SECP256K1_CHILLDKG_INVALID_INPUT;
    }

    /* CoordinatorMsg1.from_bytes: cmsg1 = enc_cmsg || enc_secshares, where
     * enc_cmsg has 97*n + 33*(t-1) + 33*n bytes. The encrypted shares are
     * parsed checked; an overflow blames the coordinator (MsgParseError ->
     * FaultyCoordinatorError in the reference). */
    enc_cmsg_len = 97 * n + 33 * (t - 1) + 33 * n;
    for (i = 0; i < n; i++) {
        secp256k1_scalar_set_b32(&enc_secshares[i], cmsg1 + enc_cmsg_len + 32 * i, &overflow);
        if (overflow) {
            fault = SECP256K1_CHILLDKG_FAULTY_COORDINATOR;
            goto cleanup;
        }
    }

    eq_input_len = 4 + 33 * t + 66 * n;
    fault = secp256k1_chilldkg_encpedpop_participant_step2(ctx, &state2i.dkg_output, state2i.eq_input, fault_index, &enc_state, hostseckey32, cmsg1, enc_cmsg_len, &enc_secshares[participant_id]);
    if (fault != SECP256K1_CHILLDKG_OK) {
        goto cleanup;
    }

    /* Include the enc_secshares in eq_input to ensure that participants agree
     * on all shares, which in turn ensures that they have the right recovery
     * data. */
    for (i = 0; i < n; i++) {
        secp256k1_scalar_get_b32(state2i.eq_input + eq_input_len + 32 * i, &enc_secshares[i]);
    }
    eq_input_len += 32 * n;
    state2i.t = (uint32_t)t;
    state2i.n = (uint32_t)n;

    /* pmsg2 = certeq_participant_step(hostseckey, participant_id, eq_input, aux_rand) */
    if (!secp256k1_chilldkg_certeq_participant_step(ctx, sig64, hostseckey32, participant_id, state2i.eq_input, eq_input_len, aux_rand32)) {
        /* Unreachable: the host secret key was validated above. */
        fault = SECP256K1_CHILLDKG_INVALID_INPUT;
        memset(sig64, 0, 64);
        goto cleanup;
    }
    secp256k1_chilldkg_participant_state2_save(state2, &state2i);

cleanup:
    for (i = 0; i < n; i++) {
        secp256k1_scalar_clear(&enc_secshares[i]);
    }
    /* state2i contains the secret share. */
    secp256k1_memclear_explicit(&state2i, sizeof(state2i));
    return fault;
}

secp256k1_chilldkg_fault secp256k1_chilldkg_participant_finalize(const secp256k1_context *ctx, unsigned char *secshare32, unsigned char *thresh_pk33, unsigned char *pubshares33, unsigned char *recovery, uint32_t *fault_index, const secp256k1_chilldkg_participant_state2 *state2, const unsigned char *cmsg2) {
    secp256k1_chilldkg_participant_state2_internal state2i;
    size_t n, t, eq_input_len;

    VERIFY_CHECK(ctx != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    SECP256K1_CHILLDKG_ARG_CHECK(secshare32 != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(thresh_pk33 != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(pubshares33 != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(recovery != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(fault_index != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(state2 != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(cmsg2 != NULL);

    memset(secshare32, 0, 32);
    memset(thresh_pk33, 0, 33);
    *fault_index = UINT32_MAX;

    /* On a state load failure (uninitialized state), only secshare32 and
     * thresh_pk33 are zeroed: the sizes of pubshares33 and recovery depend on
     * the state contents. */
    if (!secp256k1_chilldkg_participant_state2_load(ctx, &state2i, state2)) {
        return SECP256K1_CHILLDKG_INVALID_INPUT;
    }
    t = state2i.t;
    n = state2i.n;
    eq_input_len = 4 + 33 * t + 98 * n;

    memset(pubshares33, 0, 33 * n);
    memset(recovery, 0, 4 + 33 * t + 162 * n);

    /* certeq_verify: the host public keys are part of eq_input (at offset
     * 4 + 33*t). An invalid signature in the certificate blames the
     * coordinator; fault_index receives the index of the first invalid
     * signature as diagnostic information. */
    if (!secp256k1_chilldkg_certeq_verify(ctx, state2i.eq_input + 4 + 33 * t, n, state2i.eq_input, eq_input_len, cmsg2, fault_index)) {
        secp256k1_memclear_explicit(&state2i, sizeof(state2i));
        return SECP256K1_CHILLDKG_FAULTY_COORDINATOR;
    }

    memcpy(secshare32, state2i.dkg_output.secshare32, 32);
    memcpy(thresh_pk33, state2i.dkg_output.thresh_pk33, 33);
    memcpy(pubshares33, &state2i.dkg_output.pubshares33[0][0], 33 * n);
    /* recovery data = eq_input || cert */
    memcpy(recovery, state2i.eq_input, eq_input_len);
    memcpy(recovery + eq_input_len, cmsg2, 64 * n);

    /* state2i contains the secret share. */
    secp256k1_memclear_explicit(&state2i, sizeof(state2i));
    return SECP256K1_CHILLDKG_OK;
}

typedef struct {
    uint32_t t;
    uint32_t n;
    /* Only the first 4 + 33*t + 98*n bytes are meaningful. */
    unsigned char eq_input[SECP256K1_CHILLDKG_MAX_EQ_INPUT_LEN];
    unsigned char thresh_pk33[33];
    unsigned char pubshares33[SECP256K1_CHILLDKG_MAX_PARTICIPANTS][33];
} secp256k1_chilldkg_coordinator_state_internal;

/* A coordinator state object consists of
 * - 4 byte magic
 * - 4 byte threshold t, 4 byte participant count n (big-endian)
 * - eq_input (fixed-capacity buffer)
 * - 33 byte threshold public key
 * - 33*SECP256K1_CHILLDKG_MAX_PARTICIPANTS byte public shares (only the first
 *   n entries are meaningful)
 * The coordinator state contains no secret key material (the coordinator has
 * no secret share). */
static void secp256k1_chilldkg_coordinator_state_save(secp256k1_chilldkg_coordinator_state *state, const secp256k1_chilldkg_coordinator_state_internal *state_i) {
    unsigned char *ptr = state->data;

    memcpy(ptr, secp256k1_chilldkg_coordinator_state_magic, 4);
    ptr += 4;
    secp256k1_write_be32(ptr, state_i->t);
    ptr += 4;
    secp256k1_write_be32(ptr, state_i->n);
    ptr += 4;
    memcpy(ptr, state_i->eq_input, sizeof(state_i->eq_input));
    ptr += sizeof(state_i->eq_input);
    memcpy(ptr, state_i->thresh_pk33, 33);
    ptr += 33;
    memcpy(ptr, &state_i->pubshares33[0][0], 33 * SECP256K1_CHILLDKG_MAX_PARTICIPANTS);
    VERIFY_CHECK(ptr + 33 * SECP256K1_CHILLDKG_MAX_PARTICIPANTS == state->data + sizeof(state->data));
}

static int secp256k1_chilldkg_coordinator_state_load(const secp256k1_context *ctx, secp256k1_chilldkg_coordinator_state_internal *state_i, const secp256k1_chilldkg_coordinator_state *state) {
    const unsigned char *ptr = state->data;

    ARG_CHECK(secp256k1_memcmp_var(ptr, secp256k1_chilldkg_coordinator_state_magic, 4) == 0);
    ptr += 4;
    state_i->t = secp256k1_read_be32(ptr);
    ptr += 4;
    state_i->n = secp256k1_read_be32(ptr);
    ptr += 4;
    /* The remaining contents were written by coordinator_state_save. */
    VERIFY_CHECK(state_i->t >= 1
                 && state_i->t <= state_i->n
                 && state_i->n <= SECP256K1_CHILLDKG_MAX_PARTICIPANTS);
    memcpy(state_i->eq_input, ptr, sizeof(state_i->eq_input));
    ptr += sizeof(state_i->eq_input);
    memcpy(state_i->thresh_pk33, ptr, 33);
    ptr += 33;
    memcpy(&state_i->pubshares33[0][0], ptr, 33 * SECP256K1_CHILLDKG_MAX_PARTICIPANTS);
    return 1;
}

secp256k1_chilldkg_fault secp256k1_chilldkg_coordinator_step1(const secp256k1_context *ctx, secp256k1_chilldkg_coordinator_state *state, unsigned char *cmsg1, uint32_t *fault_index, const unsigned char *const *pmsgs1, const unsigned char *hostpubkeys33, size_t n_participants, uint32_t threshold) {
    secp256k1_chilldkg_coordinator_state_internal state_i;
    secp256k1_chilldkg_simplpedpop_dkg_output dkg_output;
    secp256k1_scalar enc_secshares[SECP256K1_CHILLDKG_MAX_PARTICIPANTS];
    secp256k1_chilldkg_fault fault = SECP256K1_CHILLDKG_INVALID_INPUT;
    size_t cmsg1_len, enc_cmsg_len, eq_input_len;
    size_t i;

    VERIFY_CHECK(ctx != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    SECP256K1_CHILLDKG_ARG_CHECK(state != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(cmsg1 != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(fault_index != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(pmsgs1 != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(hostpubkeys33 != NULL);

    memset(&state_i, 0, sizeof(state_i));
    memset(&dkg_output, 0, sizeof(dkg_output));
    memset(state->data, 0, sizeof(state->data));
    *fault_index = UINT32_MAX;
    cmsg1_len = secp256k1_chilldkg_coordinator_msg1_len(n_participants, threshold);

    if (!secp256k1_chilldkg_params_validate(hostpubkeys33, n_participants, threshold)) {
        if (cmsg1_len > 0) {
            memset(cmsg1, 0, cmsg1_len);
        }
        return SECP256K1_CHILLDKG_INVALID_INPUT;
    }
    memset(cmsg1, 0, cmsg1_len);

    /* Aggregate SimplPedPop + EncPedPop. This parses every pmsg1 (invalid
     * commitment encodings and overflowing encrypted shares blame the
     * sender); the proofs of possession are not verified here (the
     * participants verify them in step 2). */
    fault = secp256k1_chilldkg_encpedpop_coordinator_step(ctx, cmsg1, &dkg_output, state_i.eq_input, enc_secshares, fault_index, pmsgs1, threshold, hostpubkeys33, n_participants);
    if (fault != SECP256K1_CHILLDKG_OK) {
        memset(cmsg1, 0, cmsg1_len);
        goto cleanup;
    }

    /* cmsg1 = enc_cmsg || enc_secshares; the enc_secshares are also appended
     * to eq_input (the participants do the same in participant_step2). */
    enc_cmsg_len = 97 * n_participants + 33 * (size_t)(threshold - 1) + 33 * n_participants;
    eq_input_len = 4 + 33 * (size_t)threshold + 66 * n_participants;
    for (i = 0; i < n_participants; i++) {
        secp256k1_scalar_get_b32(cmsg1 + enc_cmsg_len + 32 * i, &enc_secshares[i]);
        secp256k1_scalar_get_b32(state_i.eq_input + eq_input_len + 32 * i, &enc_secshares[i]);
    }
    state_i.t = threshold;
    state_i.n = (uint32_t)n_participants;
    /* The coordinator's DKG output has no secret share. */
    memcpy(state_i.thresh_pk33, dkg_output.thresh_pk33, 33);
    memcpy(&state_i.pubshares33[0][0], &dkg_output.pubshares33[0][0], 33 * n_participants);
    secp256k1_chilldkg_coordinator_state_save(state, &state_i);

cleanup:
    for (i = 0; i < n_participants; i++) {
        secp256k1_scalar_clear(&enc_secshares[i]);
    }
    return fault;
}

secp256k1_chilldkg_fault secp256k1_chilldkg_coordinator_finalize(const secp256k1_context *ctx, unsigned char *cmsg2, unsigned char *thresh_pk33, unsigned char *pubshares33, unsigned char *recovery, uint32_t *fault_index, const secp256k1_chilldkg_coordinator_state *state, const unsigned char *const *pmsgs2) {
    secp256k1_chilldkg_coordinator_state_internal state_i;
    size_t n, t, eq_input_len;
    size_t i;

    VERIFY_CHECK(ctx != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    SECP256K1_CHILLDKG_ARG_CHECK(cmsg2 != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(thresh_pk33 != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(pubshares33 != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(recovery != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(fault_index != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(state != NULL);
    SECP256K1_CHILLDKG_ARG_CHECK(pmsgs2 != NULL);

    memset(thresh_pk33, 0, 33);
    *fault_index = UINT32_MAX;

    /* On a state load failure (uninitialized state), only thresh_pk33 is
     * zeroed: the sizes of the other outputs depend on the state contents. */
    if (!secp256k1_chilldkg_coordinator_state_load(ctx, &state_i, state)) {
        return SECP256K1_CHILLDKG_INVALID_INPUT;
    }
    t = state_i.t;
    n = state_i.n;
    eq_input_len = 4 + 33 * t + 98 * n;

    memset(cmsg2, 0, 64 * n);
    memset(pubshares33, 0, 33 * n);
    memset(recovery, 0, 4 + 33 * t + 162 * n);

    /* certeq_coordinator_step: the certificate is the concatenation of the
     * pmsg2 signatures. */
    for (i = 0; i < n; i++) {
        memcpy(cmsg2 + 64 * i, pmsgs2[i], 64);
    }
    /* certeq_verify: the host public keys are part of eq_input (at offset
     * 4 + 33*t). An invalid signature in the certificate blames the signer
     * (FaultyParticipantError in the reference, unlike on the participant
     * side, where it blames the coordinator). */
    if (!secp256k1_chilldkg_certeq_verify(ctx, state_i.eq_input + 4 + 33 * t, n, state_i.eq_input, eq_input_len, cmsg2, fault_index)) {
        memset(cmsg2, 0, 64 * n);
        return SECP256K1_CHILLDKG_FAULTY_PARTICIPANT;
    }

    memcpy(thresh_pk33, state_i.thresh_pk33, 33);
    memcpy(pubshares33, &state_i.pubshares33[0][0], 33 * n);
    /* recovery data = eq_input || cert */
    memcpy(recovery, state_i.eq_input, eq_input_len);
    memcpy(recovery + eq_input_len, cmsg2, 64 * n);
    return SECP256K1_CHILLDKG_OK;
}

#endif
