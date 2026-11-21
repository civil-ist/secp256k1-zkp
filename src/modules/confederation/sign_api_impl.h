/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_CONFEDERATION_SIGN_API_IMPL_H
#define SECP256K1_MODULE_CONFEDERATION_SIGN_API_IMPL_H

/* The distributed step interface of Option A signing (implementation plan
 * section 3.8): wrappers over the internal steps. The session is public and
 * recomputable; the signer state holds a secret nonce, is volatile, and is
 * wiped on every exit the internal steps take. */

#include "sign.h"

static secp256k1_confederation_sign_session_internal *secp256k1_confederation_sign_session_mut(secp256k1_confederation_sign_session *session) {
    STATIC_ASSERT(sizeof(secp256k1_confederation_sign_session_internal) <= sizeof(secp256k1_confederation_sign_session));
    return (secp256k1_confederation_sign_session_internal *)(void *)session->data;
}

static const secp256k1_confederation_sign_session_internal *secp256k1_confederation_sign_session_get(const secp256k1_confederation_sign_session *session) {
    return (const secp256k1_confederation_sign_session_internal *)(const void *)session->data;
}

static secp256k1_confederation_signer_internal *secp256k1_confederation_signer_mut(secp256k1_confederation_signer *signer) {
    STATIC_ASSERT(sizeof(secp256k1_confederation_signer_internal) <= sizeof(secp256k1_confederation_signer));
    return (secp256k1_confederation_signer_internal *)(void *)signer->data;
}

static int secp256k1_confederation_sign_session_is_valid(const secp256k1_confederation_sign_session_internal *session) {
    return session->magic == SECP256K1_CONFEDERATION_SIGN_SESSION_MAGIC
        && session->outer_count <= SECP256K1_CONFEDERATION_MAX_GROUPS
        && session->signer_count <= SECP256K1_CONFEDERATION_MAX_ROLES;
}

static void secp256k1_confederation_group_partial_write(unsigned char *out36, const secp256k1_confederation_group_partial *partial) {
    secp256k1_write_be32(out36, partial->group_id);
    memcpy(out36 + 4, partial->scalar, 32);
}

static int secp256k1_confederation_group_partial_read(secp256k1_confederation_group_partial *out, const unsigned char *in36) {
    secp256k1_scalar s;
    int overflow;
    out->group_id = secp256k1_read_be32(in36);
    memcpy(out->scalar, in36 + 4, 32);
    secp256k1_scalar_set_b32(&s, out->scalar, &overflow);
    return !overflow;
}

int secp256k1_confederation_sign_session_init(const secp256k1_context *ctx, secp256k1_confederation_sign_session *out, unsigned char *d_sign_out, size_t *d_sign_outlen, const secp256k1_confederation_rpd *rpd, const secp256k1_confederation_ksd *ksd, const unsigned char *session_id32, const uint32_t *group_ids, uint32_t outer_count, const uint32_t *inner_counts, const uint32_t *admin_ids, uint32_t signer_count, const unsigned char *tweak_sequence, size_t tweak_sequence_len) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out != NULL);
    memset(out, 0, sizeof(*out));
    ARG_CHECK(d_sign_outlen != NULL);
    ARG_CHECK(rpd != NULL);
    ARG_CHECK(ksd != NULL);
    ARG_CHECK(session_id32 != NULL);
    ARG_CHECK(group_ids != NULL);
    ARG_CHECK(inner_counts != NULL);
    ARG_CHECK(admin_ids != NULL);
    ARG_CHECK(tweak_sequence != NULL);
    if (!secp256k1_confederation_sign_session_init_internal(ctx, secp256k1_confederation_sign_session_mut(out), d_sign_out, d_sign_outlen, rpd, ksd, session_id32, group_ids, outer_count, inner_counts, admin_ids, signer_count, tweak_sequence, tweak_sequence_len)) {
        memset(out, 0, sizeof(*out));
        return 0;
    }
    return 1;
}

int secp256k1_confederation_sign_session_check(const secp256k1_context *ctx, const secp256k1_confederation_sign_session *session, const secp256k1_confederation_rpd *rpd, const secp256k1_confederation_ksd *ksd, const unsigned char *d_sign, size_t d_sign_len) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(session != NULL);
    ARG_CHECK(rpd != NULL);
    ARG_CHECK(ksd != NULL);
    ARG_CHECK(d_sign != NULL);
    if (!secp256k1_confederation_sign_session_is_valid(secp256k1_confederation_sign_session_get(session))) {
        return 0;
    }
    return secp256k1_confederation_d_sign_check(ctx, secp256k1_confederation_sign_session_get(session), rpd, ksd, d_sign, d_sign_len);
}

int secp256k1_confederation_sign_message_sizes(const secp256k1_context *ctx, const secp256k1_confederation_sign_session *session, size_t *d_sign_len, size_t *nonce_transcript_len, size_t *certificate_len) {
    const secp256k1_confederation_sign_session_internal *s;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(session != NULL);
    s = secp256k1_confederation_sign_session_get(session);
    if (!secp256k1_confederation_sign_session_is_valid(s)) {
        return 0;
    }
    if (d_sign_len != NULL) {
        *d_sign_len = s->d_sign_len;
    }
    if (nonce_transcript_len != NULL) {
        *nonce_transcript_len = 12 + 74 * (size_t)s->signer_count;
    }
    if (certificate_len != NULL) {
        *certificate_len = 44 + 72 * (size_t)s->signer_count;
    }
    return 1;
}

int secp256k1_confederation_signer_nonce_gen(const secp256k1_context *ctx, secp256k1_confederation_signer *out, unsigned char *pubnonce66, const secp256k1_confederation_sign_session *session, const secp256k1_confederation_rpd *rpd, const secp256k1_confederation_ksd *ksd, const secp256k1_confederation_share *share, const unsigned char *d_sign, size_t d_sign_len, unsigned char *session_secrand32) {
    secp256k1_confederation_signer_internal *signer;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(out != NULL);
    ARG_CHECK(pubnonce66 != NULL);
    memset(pubnonce66, 0, 66);
    ARG_CHECK(session != NULL);
    ARG_CHECK(rpd != NULL);
    ARG_CHECK(ksd != NULL);
    ARG_CHECK(share != NULL);
    ARG_CHECK(d_sign != NULL);
    ARG_CHECK(session_secrand32 != NULL);
    /* A fresh state: the internal step refuses one that was ever used. */
    memset(out, 0, sizeof(*out));
    signer = secp256k1_confederation_signer_mut(out);
    if (!secp256k1_confederation_sign_session_is_valid(secp256k1_confederation_sign_session_get(session))
            || !secp256k1_confederation_signer_nonce_gen_internal(ctx, signer, secp256k1_confederation_sign_session_get(session), rpd, ksd, share, d_sign, d_sign_len, session_secrand32)) {
        secp256k1_memclear_explicit(session_secrand32, 32);
        secp256k1_memclear_explicit(out, sizeof(*out));
        return 0;
    }
    secp256k1_frost_pubnonce_serialize(ctx, pubnonce66, &signer->pubnonce);
    return 1;
}

void secp256k1_confederation_signer_abort(const secp256k1_context *ctx, secp256k1_confederation_signer *signer) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK_VOID(signer != NULL);
    secp256k1_confederation_signer_abort_internal(secp256k1_confederation_signer_mut(signer));
    secp256k1_memclear_explicit(signer, sizeof(*signer));
}

int secp256k1_confederation_nonce_transcript_write(const secp256k1_context *ctx, unsigned char *out, size_t *outlen, const secp256k1_confederation_sign_session *session, const unsigned char *const *pubnonces66) {
    const secp256k1_confederation_sign_session_internal *s;
    secp256k1_frost_pubnonce nonces[SECP256K1_CONFEDERATION_MAX_ROLES];
    const secp256k1_frost_pubnonce *pointers[SECP256K1_CONFEDERATION_MAX_ROLES];
    uint32_t i;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(outlen != NULL);
    ARG_CHECK(session != NULL);
    ARG_CHECK(pubnonces66 != NULL);
    s = secp256k1_confederation_sign_session_get(session);
    if (!secp256k1_confederation_sign_session_is_valid(s)) {
        return 0;
    }
    for (i = 0; i < s->signer_count; i++) {
        if (pubnonces66[i] == NULL || !secp256k1_frost_pubnonce_parse(ctx, &nonces[i], pubnonces66[i])) {
            return 0;
        }
        pointers[i] = &nonces[i];
    }
    return secp256k1_confederation_nonce_transcript_write_internal(ctx, out, outlen, s, pointers);
}

int secp256k1_confederation_signer_confirm(const secp256k1_context *ctx, secp256k1_confederation_signer *signer, unsigned char *confirmation64, const secp256k1_confederation_sign_session *session, const secp256k1_confederation_rpd *rpd, const secp256k1_confederation_ksd *ksd, const unsigned char *d_sign, size_t d_sign_len, const unsigned char *nonce_transcript, size_t nonce_transcript_len, const unsigned char *message32, const unsigned char *hostseckey32) {
    secp256k1_confederation_signer_internal *internal;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(signer != NULL);
    ARG_CHECK(confirmation64 != NULL);
    memset(confirmation64, 0, 64);
    ARG_CHECK(session != NULL);
    ARG_CHECK(rpd != NULL);
    ARG_CHECK(ksd != NULL);
    ARG_CHECK(d_sign != NULL);
    ARG_CHECK(nonce_transcript != NULL);
    ARG_CHECK(message32 != NULL);
    ARG_CHECK(hostseckey32 != NULL);
    internal = secp256k1_confederation_signer_mut(signer);
    if (!secp256k1_confederation_sign_session_is_valid(secp256k1_confederation_sign_session_get(session))) {
        secp256k1_confederation_signer_abort(ctx, signer);
        return 0;
    }
    /* Any failure wipes the state: section 8.3 allows one confirmation. */
    if (!secp256k1_confederation_signer_confirm_internal(ctx, internal, secp256k1_confederation_sign_session_get(session), rpd, ksd, d_sign, d_sign_len, nonce_transcript, nonce_transcript_len, message32, hostseckey32)) {
        secp256k1_memclear_explicit(signer, sizeof(*signer));
        return 0;
    }
    memcpy(confirmation64, internal->confirmation_signature, 64);
    return 1;
}

int secp256k1_confederation_confirmation_certificate_write(const secp256k1_context *ctx, unsigned char *out, size_t *outlen, const secp256k1_confederation_sign_session *session, const unsigned char *d_sign, size_t d_sign_len, const unsigned char *nonce_transcript, size_t nonce_transcript_len, const unsigned char *message32, const unsigned char *const *confirmations64) {
    const secp256k1_confederation_sign_session_internal *s;
    uint32_t i;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(outlen != NULL);
    ARG_CHECK(session != NULL);
    ARG_CHECK(d_sign != NULL);
    ARG_CHECK(nonce_transcript != NULL);
    ARG_CHECK(message32 != NULL);
    ARG_CHECK(confirmations64 != NULL);
    s = secp256k1_confederation_sign_session_get(session);
    if (!secp256k1_confederation_sign_session_is_valid(s)) {
        return 0;
    }
    for (i = 0; i < s->signer_count; i++) {
        if (confirmations64[i] == NULL) {
            return 0;
        }
    }
    return secp256k1_confederation_confirmation_certificate_write_internal(ctx, out, outlen, s, d_sign, d_sign_len, nonce_transcript, nonce_transcript_len, message32, confirmations64);
}

int secp256k1_confederation_confirmation_verify(const secp256k1_context *ctx, const secp256k1_confederation_sign_session *session, const secp256k1_confederation_rpd *rpd, const secp256k1_confederation_ksd *ksd, const unsigned char *d_sign, size_t d_sign_len, const unsigned char *nonce_transcript, size_t nonce_transcript_len, const unsigned char *message32, const unsigned char *certificate, size_t certificate_len) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(session != NULL);
    ARG_CHECK(rpd != NULL);
    ARG_CHECK(ksd != NULL);
    ARG_CHECK(d_sign != NULL);
    ARG_CHECK(nonce_transcript != NULL);
    ARG_CHECK(message32 != NULL);
    ARG_CHECK(certificate != NULL);
    if (!secp256k1_confederation_sign_session_is_valid(secp256k1_confederation_sign_session_get(session))) {
        return 0;
    }
    return secp256k1_confederation_confirmation_verify_internal(ctx, secp256k1_confederation_sign_session_get(session), rpd, ksd, d_sign, d_sign_len, nonce_transcript, nonce_transcript_len, message32, certificate, certificate_len);
}

int secp256k1_confederation_signer_partial(const secp256k1_context *ctx, unsigned char *partial32, secp256k1_confederation_signer *signer, const secp256k1_confederation_sign_session *session, const secp256k1_confederation_rpd *rpd, const secp256k1_confederation_ksd *ksd, const secp256k1_confederation_share *share, const unsigned char *d_sign, size_t d_sign_len, const unsigned char *nonce_transcript, size_t nonce_transcript_len, const unsigned char *message32, const unsigned char *certificate, size_t certificate_len) {
    secp256k1_frost_partial_sig partial;
    int ret;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(partial32 != NULL);
    memset(partial32, 0, 32);
    ARG_CHECK(signer != NULL);
    ARG_CHECK(session != NULL);
    ARG_CHECK(rpd != NULL);
    ARG_CHECK(ksd != NULL);
    ARG_CHECK(share != NULL);
    ARG_CHECK(d_sign != NULL);
    ARG_CHECK(nonce_transcript != NULL);
    ARG_CHECK(message32 != NULL);
    ARG_CHECK(certificate != NULL);
    if (!secp256k1_confederation_sign_session_is_valid(secp256k1_confederation_sign_session_get(session))) {
        secp256k1_confederation_signer_abort(ctx, signer);
        return 0;
    }
    /* The internal step consumes the state before it computes, success or not. */
    ret = secp256k1_confederation_signer_partial_internal(ctx, &partial, secp256k1_confederation_signer_mut(signer), secp256k1_confederation_sign_session_get(session), rpd, ksd, share, d_sign, d_sign_len, nonce_transcript, nonce_transcript_len, message32, certificate, certificate_len);
    secp256k1_memclear_explicit(signer, sizeof(*signer));
    if (ret) {
        secp256k1_frost_partial_sig_serialize(ctx, partial32, &partial);
    }
    return ret;
}

int secp256k1_confederation_member_partial_verify(const secp256k1_context *ctx, const unsigned char *partial32, const secp256k1_confederation_sign_session *session, const secp256k1_confederation_rpd *rpd, const secp256k1_confederation_ksd *ksd, const unsigned char *d_sign, size_t d_sign_len, const unsigned char *nonce_transcript, size_t nonce_transcript_len, const unsigned char *message32, const unsigned char *certificate, size_t certificate_len, uint32_t selected_index) {
    secp256k1_frost_partial_sig partial;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(partial32 != NULL);
    ARG_CHECK(session != NULL);
    ARG_CHECK(rpd != NULL);
    ARG_CHECK(ksd != NULL);
    ARG_CHECK(d_sign != NULL);
    ARG_CHECK(nonce_transcript != NULL);
    ARG_CHECK(message32 != NULL);
    ARG_CHECK(certificate != NULL);
    if (!secp256k1_confederation_sign_session_is_valid(secp256k1_confederation_sign_session_get(session))
            || !secp256k1_frost_partial_sig_parse(ctx, &partial, partial32)) {
        return 0;
    }
    return secp256k1_confederation_member_partial_verify_internal(ctx, &partial, secp256k1_confederation_sign_session_get(session), rpd, ksd, d_sign, d_sign_len, nonce_transcript, nonce_transcript_len, message32, certificate, certificate_len, selected_index);
}

int secp256k1_confederation_group_partial_aggregate(const secp256k1_context *ctx, unsigned char *group_partial36, const secp256k1_confederation_sign_session *session, const secp256k1_confederation_rpd *rpd, const secp256k1_confederation_ksd *ksd, const unsigned char *d_sign, size_t d_sign_len, const unsigned char *nonce_transcript, size_t nonce_transcript_len, const unsigned char *message32, const unsigned char *certificate, size_t certificate_len, uint32_t outer_index, const unsigned char *const *partials32) {
    const secp256k1_confederation_sign_session_internal *s;
    secp256k1_frost_partial_sig partials[SECP256K1_CONFEDERATION_MAX_ROLES];
    const secp256k1_frost_partial_sig *pointers[SECP256K1_CONFEDERATION_MAX_ROLES];
    secp256k1_confederation_group_partial out;
    uint32_t i;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(group_partial36 != NULL);
    memset(group_partial36, 0, 36);
    ARG_CHECK(session != NULL);
    ARG_CHECK(rpd != NULL);
    ARG_CHECK(ksd != NULL);
    ARG_CHECK(d_sign != NULL);
    ARG_CHECK(nonce_transcript != NULL);
    ARG_CHECK(message32 != NULL);
    ARG_CHECK(certificate != NULL);
    ARG_CHECK(partials32 != NULL);
    s = secp256k1_confederation_sign_session_get(session);
    if (!secp256k1_confederation_sign_session_is_valid(s) || outer_index >= s->outer_count) {
        return 0;
    }
    for (i = 0; i < s->inner_counts[outer_index]; i++) {
        if (partials32[i] == NULL || !secp256k1_frost_partial_sig_parse(ctx, &partials[i], partials32[i])) {
            return 0;
        }
        pointers[i] = &partials[i];
    }
    if (!secp256k1_confederation_group_partial_aggregate_internal(ctx, &out, s, rpd, ksd, d_sign, d_sign_len, nonce_transcript, nonce_transcript_len, message32, certificate, certificate_len, outer_index, pointers)) {
        return 0;
    }
    secp256k1_confederation_group_partial_write(group_partial36, &out);
    return 1;
}

int secp256k1_confederation_group_partial_verify(const secp256k1_context *ctx, const unsigned char *group_partial36, const secp256k1_confederation_sign_session *session, const secp256k1_confederation_rpd *rpd, const secp256k1_confederation_ksd *ksd, const unsigned char *d_sign, size_t d_sign_len, const unsigned char *nonce_transcript, size_t nonce_transcript_len, const unsigned char *message32, const unsigned char *certificate, size_t certificate_len, uint32_t outer_index) {
    secp256k1_confederation_group_partial partial;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(group_partial36 != NULL);
    ARG_CHECK(session != NULL);
    ARG_CHECK(rpd != NULL);
    ARG_CHECK(ksd != NULL);
    ARG_CHECK(d_sign != NULL);
    ARG_CHECK(nonce_transcript != NULL);
    ARG_CHECK(message32 != NULL);
    ARG_CHECK(certificate != NULL);
    if (!secp256k1_confederation_sign_session_is_valid(secp256k1_confederation_sign_session_get(session))
            || !secp256k1_confederation_group_partial_read(&partial, group_partial36)) {
        return 0;
    }
    return secp256k1_confederation_group_partial_verify_internal(ctx, &partial, secp256k1_confederation_sign_session_get(session), rpd, ksd, d_sign, d_sign_len, nonce_transcript, nonce_transcript_len, message32, certificate, certificate_len, outer_index);
}

int secp256k1_confederation_outer_aggregate(const secp256k1_context *ctx, unsigned char *sig64, const secp256k1_confederation_sign_session *session, const secp256k1_confederation_rpd *rpd, const secp256k1_confederation_ksd *ksd, const unsigned char *d_sign, size_t d_sign_len, const unsigned char *nonce_transcript, size_t nonce_transcript_len, const unsigned char *message32, const unsigned char *certificate, size_t certificate_len, const unsigned char *group_partials36) {
    const secp256k1_confederation_sign_session_internal *s;
    secp256k1_confederation_group_partial partials[SECP256K1_CONFEDERATION_MAX_GROUPS];
    uint32_t g;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sig64 != NULL);
    memset(sig64, 0, 64);
    ARG_CHECK(session != NULL);
    ARG_CHECK(rpd != NULL);
    ARG_CHECK(ksd != NULL);
    ARG_CHECK(d_sign != NULL);
    ARG_CHECK(nonce_transcript != NULL);
    ARG_CHECK(message32 != NULL);
    ARG_CHECK(certificate != NULL);
    ARG_CHECK(group_partials36 != NULL);
    s = secp256k1_confederation_sign_session_get(session);
    if (!secp256k1_confederation_sign_session_is_valid(s)) {
        return 0;
    }
    for (g = 0; g < s->outer_count; g++) {
        if (!secp256k1_confederation_group_partial_read(&partials[g], group_partials36 + 36 * (size_t)g)) {
            return 0;
        }
    }
    return secp256k1_confederation_outer_aggregate_internal(ctx, sig64, s, rpd, ksd, d_sign, d_sign_len, nonce_transcript, nonce_transcript_len, message32, certificate, certificate_len, partials);
}

#endif /* SECP256K1_MODULE_CONFEDERATION_SIGN_API_IMPL_H */
