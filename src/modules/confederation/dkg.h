/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_CONFEDERATION_DKG_H
#define SECP256K1_MODULE_CONFEDERATION_DKG_H

#include "transition.h"

#define SECP256K1_CONFEDERATION_DKG_RECORD_MAX_SIZE 6797
#define SECP256K1_CONFEDERATION_DKG_EVALUATION_DIGEST_SIZE 4164

typedef struct {
    secp256k1_confederation_role_id role;
    uint32_t outer_count;
    secp256k1_ge outer[SECP256K1_CONFEDERATION_MAX_OUTER_COEFFICIENTS];
    secp256k1_ge inner[SECP256K1_CONFEDERATION_MAX_ROLES];
    unsigned char pop[64];
    unsigned char ephemeral_pubnonce[33];
    unsigned char evaluation_digest[32];
    unsigned char record_signature[64];
} secp256k1_confederation_dkg_record;

static int secp256k1_confederation_dkg_dealer_scalar(const secp256k1_context *ctx, secp256k1_scalar *out, const unsigned char *seed32, const unsigned char *label, size_t label_len);
static int secp256k1_confederation_dkg_pad(const secp256k1_context *ctx, secp256k1_scalar *out, const secp256k1_confederation_rpd_internal *rpd, const unsigned char *rpd_hash32, secp256k1_confederation_role_id sender, secp256k1_confederation_role_id recipient, const secp256k1_scalar *ephemeral_sec, const unsigned char *sender_hostseckey32, const secp256k1_ge *ephemeral_pub, const unsigned char *session_seed32, uint32_t message_index);
static int secp256k1_confederation_dkg_recipient_pad(const secp256k1_context *ctx, secp256k1_scalar *out, const secp256k1_confederation_rpd_internal *rpd, const unsigned char *rpd_hash32, secp256k1_confederation_role_id sender, secp256k1_confederation_role_id recipient, const secp256k1_ge *ephemeral_pub, const unsigned char *recipient_seckey32, const unsigned char *session_seed32, uint32_t message_index);
static int secp256k1_confederation_dkg_record_write(const secp256k1_confederation_rpd_internal *rpd, const secp256k1_confederation_dkg_record *record, secp256k1_confederation_writer *writer, int include_signature);
static int secp256k1_confederation_dkg_record_serialize(const secp256k1_context *ctx, unsigned char *out, size_t *outlen, const secp256k1_confederation_rpd_internal *rpd, const secp256k1_confederation_dkg_record *record, int include_signature);
static int secp256k1_confederation_dkg_record_parse(secp256k1_confederation_dkg_record *out, size_t *consumed, const secp256k1_confederation_rpd_internal *rpd, const unsigned char *in, size_t inlen);
static void secp256k1_confederation_dkg_evaluation_digest(const secp256k1_context *ctx, unsigned char *out32, const unsigned char *rpd_hash32, const unsigned char *session_seed32, secp256k1_confederation_role_id role, const unsigned char *ciphertexts32, uint32_t count);
static int secp256k1_confederation_dkg_record_verify(const secp256k1_context *ctx, const secp256k1_confederation_rpd_internal *rpd, const unsigned char *rpd_hash32, const secp256k1_confederation_dkg_record *record, const unsigned char *session_seed32);
static int secp256k1_confederation_dkg_record_sign(const secp256k1_context *ctx, secp256k1_confederation_dkg_record *record, const secp256k1_confederation_rpd_internal *rpd, const unsigned char *rpd_hash32, const unsigned char *hostseckey32, const unsigned char *session_seed32);

#endif /* SECP256K1_MODULE_CONFEDERATION_DKG_H */
