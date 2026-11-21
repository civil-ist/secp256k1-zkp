/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_CONFEDERATION_TESTS_IMPL_H
#define SECP256K1_MODULE_CONFEDERATION_TESTS_IMPL_H

#include "../../../include/secp256k1_confederation.h"
#include "config_impl.h"
#include "vectors.h"

static void run_confederation_descriptor_vector_test(void) {
    secp256k1_confederation_rpd rpd, bad_rpd;
    secp256k1_confederation_ksd ksd, bad_ksd, immutable_ksd;
    unsigned char buf[2048];
    unsigned char hash[32];
    size_t len;
    uint32_t i;

    CHECK(secp256k1_confederation_rpd_parse(CTX, &rpd, confederation_vec_rpd, sizeof(confederation_vec_rpd)) == 1);
    CHECK(secp256k1_confederation_rpd_validate(CTX, &rpd) == 1);
    CHECK(secp256k1_confederation_rpd_serialized_size(CTX, &rpd) == sizeof(confederation_vec_rpd));
    CHECK(secp256k1_confederation_rpd_hash(CTX, hash, &rpd) == 1);
    CHECK(secp256k1_memcmp_var(hash, confederation_vec_rpd_hash, 32) == 0);
    len = sizeof(buf);
    CHECK(secp256k1_confederation_rpd_serialize(CTX, buf, &len, &rpd) == 1);
    CHECK(len == sizeof(confederation_vec_rpd));
    CHECK(secp256k1_memcmp_var(buf, confederation_vec_rpd, len) == 0);

    CHECK(secp256k1_confederation_ksd_parse(CTX, &ksd, confederation_vec_ksd, sizeof(confederation_vec_ksd), &rpd) == 1);
    CHECK(secp256k1_confederation_ksd_validate(CTX, &ksd, &rpd) == 1);
    immutable_ksd = ksd;
    CHECK(secp256k1_confederation_ksd_serialized_size(CTX, &ksd, &rpd) == sizeof(confederation_vec_ksd));
    CHECK(secp256k1_confederation_ksd_hash(CTX, hash, &ksd, &rpd) == 1);
    CHECK(secp256k1_memcmp_var(hash, confederation_vec_ksd_hash, 32) == 0);
    len = sizeof(buf);
    CHECK(secp256k1_confederation_ksd_serialize(CTX, buf, &len, &ksd, &rpd) == 1);
    CHECK(len == sizeof(confederation_vec_ksd));
    CHECK(secp256k1_memcmp_var(buf, confederation_vec_ksd, len) == 0);
    CHECK(secp256k1_memcmp_var(&immutable_ksd, &ksd, sizeof(ksd)) == 0);

    {
        const secp256k1_confederation_ksd_internal *internal = secp256k1_confederation_ksd_get(&ksd);
        CHECK(secp256k1_ge_eq_var(&internal->x, &internal->outer[0]));
        CHECK(secp256k1_ge_eq_var(&internal->inner[0], &internal->inner[0]));
        for (i = 0; i < 3; i++) {
            secp256k1_ge expected;
            secp256k1_eckey_pubkey_parse(&expected, i == 0 ? confederation_vec_y_0 : (i == 1 ? confederation_vec_y_1 : confederation_vec_y_2), 33);
            CHECK(secp256k1_ge_eq_var(&internal->inner[2 * i], &expected));
        }
        for (i = 0; i < 9; i++) {
            static const unsigned char *const expected_hex[9] = {
                confederation_vec_pubshare_0, confederation_vec_pubshare_1, confederation_vec_pubshare_2,
                confederation_vec_pubshare_3, confederation_vec_pubshare_4, confederation_vec_pubshare_5,
                confederation_vec_pubshare_6, confederation_vec_pubshare_7, confederation_vec_pubshare_8
            };
            secp256k1_ge expected;
            secp256k1_eckey_pubkey_parse(&expected, expected_hex[i], 33);
            CHECK(secp256k1_ge_eq_var(&internal->pubshares[i], &expected));
        }
    }

    bad_rpd = rpd;
    secp256k1_confederation_rpd_mut(&bad_rpd)->groups[0].threshold = 1;
    CHECK(secp256k1_confederation_rpd_validate(CTX, &bad_rpd) == 0);
    CHECK(secp256k1_confederation_rpd_serialized_size(CTX, &bad_rpd) == 0);
    bad_rpd = rpd;
    memcpy(secp256k1_confederation_rpd_mut(&bad_rpd)->roles[1].host_pubkey,
           secp256k1_confederation_rpd_mut(&bad_rpd)->roles[0].host_pubkey, 33);
    CHECK(secp256k1_confederation_rpd_validate(CTX, &bad_rpd) == 0);
    bad_rpd = rpd;
    memcpy(secp256k1_confederation_rpd_mut(&bad_rpd)->roles[1].host_pubkey + 1,
           secp256k1_confederation_rpd_mut(&bad_rpd)->roles[0].host_pubkey + 1, 32);
    secp256k1_confederation_rpd_mut(&bad_rpd)->roles[1].host_pubkey[0] ^= 1;
    CHECK(secp256k1_confederation_rpd_validate(CTX, &bad_rpd) == 0);
    bad_rpd = rpd;
    memcpy(secp256k1_confederation_rpd_mut(&bad_rpd)->roles[3].host_pubkey,
           secp256k1_confederation_rpd_mut(&bad_rpd)->roles[0].host_pubkey, 33);
    CHECK(secp256k1_confederation_rpd_validate(CTX, &bad_rpd) == 0);
    bad_rpd = rpd;
    secp256k1_confederation_rpd_mut(&bad_rpd)->groups[0].group_id = 1;
    CHECK(secp256k1_confederation_rpd_validate(CTX, &bad_rpd) == 0);
    bad_rpd = rpd;
    secp256k1_confederation_rpd_mut(&bad_rpd)->roles[0].admin_id = 2;
    CHECK(secp256k1_confederation_rpd_validate(CTX, &bad_rpd) == 0);
    CHECK(secp256k1_confederation_rpd_parse(CTX, &bad_rpd, confederation_vec_rpd, 3) == 0);
    CHECK(secp256k1_confederation_rpd_get(&bad_rpd)->magic == 0);
    CHECK(secp256k1_confederation_rpd_parse(CTX, &bad_rpd, confederation_vec_rpd, sizeof(confederation_vec_rpd) + 1) == 0);
    memcpy(buf, confederation_vec_rpd, 4);
    buf[0] ^= 1;
    CHECK(secp256k1_confederation_rpd_parse(CTX, &bad_rpd, buf, 4) == 0);

    bad_ksd = ksd;
    secp256k1_confederation_ksd_mut(&bad_ksd)->rpd_hash[0] ^= 1;
    CHECK(secp256k1_confederation_ksd_validate(CTX, &bad_ksd, &rpd) == 0);
    CHECK(secp256k1_confederation_ksd_parse(CTX, &bad_ksd, confederation_vec_ksd, sizeof(confederation_vec_ksd) + 1, &rpd) == 0);
    CHECK(secp256k1_confederation_ksd_get(&bad_ksd)->magic == 0);
    bad_ksd = ksd;
    secp256k1_confederation_ksd_mut(&bad_ksd)->inner[0] = secp256k1_confederation_ksd_mut(&bad_ksd)->inner[1];
    CHECK(secp256k1_confederation_ksd_validate(CTX, &bad_ksd, &rpd) == 0);
    bad_ksd = ksd;
    secp256k1_confederation_ksd_mut(&bad_ksd)->pubshares[0] = secp256k1_confederation_ksd_mut(&bad_ksd)->pubshares[1];
    CHECK(secp256k1_confederation_ksd_validate(CTX, &bad_ksd, &rpd) == 0);
    bad_ksd = ksd;
    secp256k1_confederation_ksd_mut(&bad_ksd)->x = secp256k1_confederation_ksd_mut(&bad_ksd)->outer[1];
    CHECK(secp256k1_confederation_ksd_validate(CTX, &bad_ksd, &rpd) == 0);
    bad_ksd = ksd;
    secp256k1_confederation_ksd_mut(&bad_ksd)->outer_count = 3;
    CHECK(secp256k1_confederation_ksd_validate(CTX, &bad_ksd, &rpd) == 0);
    bad_rpd = rpd;
    secp256k1_confederation_rpd_mut(&bad_rpd)->groups[0].n_roles = UINT32_MAX;
    CHECK(secp256k1_confederation_rpd_validate(CTX, &bad_rpd) == 0);
}

static void confederation_test_sign(const secp256k1_confederation_rpd_internal *rpd, uint32_t role_index, const unsigned char *hash32, unsigned char *sig64) {
    unsigned char hostsec[32] = {0};
    secp256k1_keypair keypair;
    uint32_t candidates[4];
    uint32_t i;
    int found = 0;
    candidates[0] = 0x1000 + role_index + 1;
    candidates[1] = 0x2000;
    candidates[2] = role_index >= 9 ? 0x2000 + role_index - 9 : 0x2000;
    candidates[3] = 0x3000 + role_index;
    for (i = 0; i < 4; i++) {
        secp256k1_ge pub;
        unsigned char encoded[33];
        memset(hostsec, 0, sizeof(hostsec));
        secp256k1_write_be32(hostsec + 28, candidates[i]);
        CHECK(secp256k1_confederation_hostpubkey_from_secret(CTX, &pub, hostsec) == 1);
        secp256k1_eckey_pubkey_serialize33(&pub, encoded);
        if (secp256k1_memcmp_var(encoded, rpd->roles[role_index].host_pubkey, 33) == 0) {
            found = 1;
            break;
        }
    }
    CHECK(found == 1);
    CHECK(secp256k1_keypair_create(CTX, &keypair, hostsec) == 1);
    CHECK(secp256k1_schnorrsig_sign32(CTX, sig64, hash32, &keypair, NULL) == 1);
    secp256k1_memclear_explicit(&keypair, sizeof(keypair));
    secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
}

static void confederation_test_sign_alternate(const secp256k1_confederation_rpd_internal *rpd, uint32_t role_index, const unsigned char *hash32, unsigned char *sig64) {
    unsigned char hostsec[32] = {0};
    unsigned char aux[32] = {0};
    secp256k1_keypair keypair;
    (void)rpd;
    hostsec[30] = 0x10;
    hostsec[31] = (unsigned char)(role_index + 1);
    aux[0] = 1;
    CHECK(secp256k1_keypair_create(CTX, &keypair, hostsec) == 1);
    CHECK(secp256k1_schnorrsig_sign32(CTX, sig64, hash32, &keypair, aux) == 1);
    secp256k1_memclear_explicit(&keypair, sizeof(keypair));
    secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
    secp256k1_memclear_explicit(aux, sizeof(aux));
}

static void confederation_test_cert_sign_with_helpers(secp256k1_confederation_transition *cert, const secp256k1_confederation_rpd_internal *helper_rpd, const secp256k1_confederation_rpd_internal *recipient_rpd) {
    secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_mut(cert);
    uint32_t i;
    CHECK(secp256k1_confederation_transition_hash(CTX, t->transcript_hash, cert) == 1);
    for (i = 0; i < t->helper_count; i++) {
        uint32_t index;
        unsigned char evidence_hash[32];
        CHECK(secp256k1_confederation_role_index(helper_rpd, t->helpers[i], &index) == 1);
        t->signatures[i].role = t->helpers[i];
        secp256k1_confederation_transition_evidence_hash(CTX, evidence_hash, "Confederation/transition/authorize", t->helpers[i], t->transcript_hash);
        confederation_test_sign(helper_rpd, index, evidence_hash, t->signatures[i].signature);
    }
    for (i = 0; i < t->recipient_count; i++) {
        uint32_t index;
        unsigned char evidence_hash[32];
        CHECK(secp256k1_confederation_role_index(recipient_rpd, t->recipients[i], &index) == 1);
        t->signatures[t->helper_count + i].role = t->recipients[i];
        secp256k1_confederation_transition_evidence_hash(CTX, evidence_hash, "Confederation/transition/acknowledge", t->recipients[i], t->transcript_hash);
        confederation_test_sign(recipient_rpd, index, evidence_hash, t->signatures[t->helper_count + i].signature);
    }
}

static void confederation_test_cert_sign(secp256k1_confederation_transition *cert, const secp256k1_confederation_rpd_internal *rpd) {
    confederation_test_cert_sign_with_helpers(cert, rpd, rpd);
}

static void confederation_test_make_masked_evidence(secp256k1_confederation_transition *cert, const secp256k1_confederation_rpd_internal *old_rpd, secp256k1_confederation_rpd *new_rpd, secp256k1_confederation_ksd *new_ksd) {
    secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_mut(cert);
    secp256k1_confederation_rpd_internal *nr = secp256k1_confederation_rpd_mut(new_rpd);
    uint32_t i;
    uint32_t old_count = secp256k1_confederation_rpd_role_count(old_rpd);
    unsigned char params_hash[32];
    if (t->operation < 4 || t->operation > 6) {
        return;
    }
    if (secp256k1_is_zero_array(t->proposal_session_id, 32)) {
        memset(t->proposal_session_id, 0xA0 + t->operation, 32);
    }
    t->rotation_count = t->operation == 6 ? old_count : 0;
    for (i = 0; i < t->rotation_count; i++) {
        secp256k1_confederation_rotation *rotation = &t->rotations[i];
        uint32_t new_index;
        unsigned char rotation_hash[32], proof_hash[32];
        rotation->old_role.group_id = old_rpd->roles[i].group_id;
        rotation->old_role.admin_id = old_rpd->roles[i].admin_id;
        rotation->new_role = rotation->old_role;
        memcpy(rotation->old_rpd_hash, t->old_rpd_hash, 32);
        CHECK(secp256k1_confederation_role_index(nr, rotation->new_role, &new_index) == 1);
        memcpy(rotation->new_host_pubkey, nr->roles[new_index].host_pubkey, 33);
        memcpy(rotation->session_id, t->proposal_session_id, 32);
        secp256k1_confederation_rotation_hash(CTX, rotation_hash, rotation, t->proposal_session_id);
        confederation_test_sign(old_rpd, i, rotation_hash, rotation->old_signature);
        secp256k1_confederation_hash_tagged(CTX, "Confederation/reshare/host-proof", rotation_hash, 32, proof_hash);
        confederation_test_sign(nr, new_index, proof_hash, rotation->new_signature);
    }
    CHECK(secp256k1_confederation_params_hash(CTX, params_hash, t) == 1);
    memcpy(t->session_id, params_hash, 32);
    memcpy(secp256k1_confederation_ksd_mut(new_ksd)->session_id, params_hash, 32);
    CHECK(secp256k1_confederation_ksd_hash(CTX, t->new_ksd_hash, new_ksd, new_rpd) == 1);
    t->proposal_signature_count = old_count;
    for (i = 0; i < old_count; i++) {
        unsigned char evidence_hash[32];
        secp256k1_confederation_role_id role;
        role.group_id = old_rpd->roles[i].group_id;
        role.admin_id = old_rpd->roles[i].admin_id;
        t->proposal_signatures[i].role = role;
        secp256k1_confederation_transition_evidence_hash(CTX, evidence_hash,
            t->operation == 6 ? "Confederation/reshare/proposal" : "Confederation/outer-enroll/proposal",
            role, params_hash);
        confederation_test_sign(old_rpd, i, evidence_hash, t->proposal_signatures[i].signature);
    }
}

static void confederation_test_update_new_state_with_helpers(secp256k1_confederation_transition *cert, const secp256k1_confederation_rpd_internal *helper_rpd, secp256k1_confederation_rpd *new_rpd, secp256k1_confederation_ksd *new_ksd) {
    secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_mut(cert);
    CHECK(secp256k1_confederation_rpd_hash(CTX, secp256k1_confederation_ksd_mut(new_ksd)->rpd_hash, new_rpd) == 1);
    CHECK(secp256k1_confederation_rpd_hash(CTX, t->new_rpd_hash, new_rpd) == 1);
    confederation_test_make_masked_evidence(cert, helper_rpd, new_rpd, new_ksd);
    CHECK(secp256k1_confederation_ksd_hash(CTX, t->new_ksd_hash, new_ksd, new_rpd) == 1);
    memcpy(t->session_id, secp256k1_confederation_ksd_get(new_ksd)->session_id, 32);
    confederation_test_cert_sign_with_helpers(cert, helper_rpd, secp256k1_confederation_rpd_get(new_rpd));
}

static void confederation_test_update_new_state(secp256k1_confederation_transition *cert, secp256k1_confederation_rpd *new_rpd, secp256k1_confederation_ksd *new_ksd) {
    confederation_test_update_new_state_with_helpers(cert, secp256k1_confederation_rpd_get(new_rpd), new_rpd, new_ksd);
}

static void confederation_test_init_cert(secp256k1_confederation_transition *cert, uint32_t operation, const secp256k1_confederation_rpd *old_rpd, const secp256k1_confederation_ksd *old_ksd, const secp256k1_confederation_rpd *new_rpd, const secp256k1_confederation_ksd *new_ksd) {
    secp256k1_confederation_transition_internal *t;
    const secp256k1_confederation_rpd_internal *nr = secp256k1_confederation_rpd_get(new_rpd);
    uint32_t i;
    memset(cert, 0, sizeof(*cert));
    t = secp256k1_confederation_transition_mut(cert);
    t->magic = SECP256K1_CONFEDERATION_TRANSITION_STRUCT_MAGIC;
    t->operation = operation;
    if (old_rpd != NULL) {
        const secp256k1_confederation_rpd_internal *orpd = secp256k1_confederation_rpd_get(old_rpd);
        CHECK(secp256k1_confederation_rpd_hash(CTX, t->old_rpd_hash, old_rpd) == 1);
        CHECK(secp256k1_confederation_ksd_hash(CTX, t->old_ksd_hash, old_ksd, old_rpd) == 1);
        t->old_config_seq = orpd->config_seq;
        t->old_outer_epoch = orpd->outer_epoch;
        t->old_epoch_count = orpd->n_groups;
        for (i = 0; i < orpd->n_groups; i++) {
            t->old_epochs[i].group_id = i;
            t->old_epochs[i].share_epoch = orpd->groups[i].share_epoch;
        }
    }
    CHECK(secp256k1_confederation_rpd_hash(CTX, t->new_rpd_hash, new_rpd) == 1);
    CHECK(secp256k1_confederation_ksd_hash(CTX, t->new_ksd_hash, new_ksd, new_rpd) == 1);
    t->new_config_seq = nr->config_seq;
    t->new_outer_epoch = nr->outer_epoch;
    t->new_epoch_count = nr->n_groups;
    for (i = 0; i < nr->n_groups; i++) {
        t->new_epochs[i].group_id = i;
        t->new_epochs[i].share_epoch = nr->groups[i].share_epoch;
    }
    memcpy(t->session_id, secp256k1_confederation_ksd_get(new_ksd)->session_id, 32);
    memcpy(t->attestation_ref, nr->attestation_ref, 32);
}

static void confederation_test_make_enrollment(const secp256k1_confederation_rpd *rpd, const secp256k1_confederation_ksd *ksd, secp256k1_confederation_rpd *new_rpd, secp256k1_confederation_ksd *new_ksd, secp256k1_confederation_transition *cert) {
    secp256k1_confederation_rpd_internal *nr = secp256k1_confederation_rpd_mut(new_rpd);
    secp256k1_confederation_ksd_internal *nk = secp256k1_confederation_ksd_mut(new_ksd);
    secp256k1_scalar four;
    secp256k1_gej term;
    secp256k1_ge pub;
    unsigned char hostsec[32] = {0};
    uint32_t i;
    secp256k1_confederation_transition_internal *t;

    *new_rpd = *rpd;
    *new_ksd = *ksd;
    nk->session_id[0] ^= 1;
    nr->groups[0].n_roles = 4;
    nr->config_seq = 2;
    CHECK(secp256k1_confederation_rpd_hash(CTX, nr->previous_rpd_hash, rpd) == 1);
    memmove(&nr->roles[4], &nr->roles[3], 9 * sizeof(nr->roles[0]));
    memmove(&nk->pubshares[4], &nk->pubshares[3], 9 * sizeof(nk->pubshares[0]));
    nr->roles[3].group_id = 0;
    nr->roles[3].admin_id = 3;
    memset(nr->roles[3].entity_id, 0x44, 32);
    hostsec[30] = 0x20;
    CHECK(secp256k1_confederation_hostpubkey_from_secret(CTX, &pub, hostsec) == 1);
    secp256k1_eckey_pubkey_serialize33(&pub, nr->roles[3].host_pubkey);
    secp256k1_scalar_set_int(&four, 4);
    secp256k1_gej_set_ge(&term, &nk->inner[1]);
    secp256k1_ecmult(&term, &term, &four, NULL);
    secp256k1_gej_add_ge_var(&term, &term, &nk->inner[0], NULL);
    secp256k1_ge_set_gej_var(&nk->pubshares[3], &term);
    CHECK(secp256k1_confederation_rpd_hash(CTX, nk->rpd_hash, new_rpd) == 1);
    CHECK(secp256k1_confederation_ksd_validate(CTX, new_ksd, new_rpd) == 1);

    t = secp256k1_confederation_transition_mut(cert);
    memset(t, 0, sizeof(*t));
    t->magic = SECP256K1_CONFEDERATION_TRANSITION_STRUCT_MAGIC;
    t->operation = 1;
    CHECK(secp256k1_confederation_rpd_hash(CTX, t->old_rpd_hash, rpd) == 1);
    CHECK(secp256k1_confederation_ksd_hash(CTX, t->old_ksd_hash, ksd, rpd) == 1);
    CHECK(secp256k1_confederation_rpd_hash(CTX, t->new_rpd_hash, new_rpd) == 1);
    CHECK(secp256k1_confederation_ksd_hash(CTX, t->new_ksd_hash, new_ksd, new_rpd) == 1);
    t->old_config_seq = secp256k1_confederation_rpd_get(rpd)->config_seq;
    t->new_config_seq = nr->config_seq;
    t->old_outer_epoch = secp256k1_confederation_rpd_get(rpd)->outer_epoch;
    t->new_outer_epoch = nr->outer_epoch;
    t->old_epoch_count = nr->n_groups;
    t->new_epoch_count = nr->n_groups;
    for (i = 0; i < nr->n_groups; i++) {
        t->old_epochs[i].group_id = i;
        t->old_epochs[i].share_epoch = secp256k1_confederation_rpd_get(rpd)->groups[i].share_epoch;
        t->new_epochs[i].group_id = i;
        t->new_epochs[i].share_epoch = nr->groups[i].share_epoch;
    }
    memcpy(t->session_id, nk->session_id, 32);
    memcpy(t->attestation_ref, nr->attestation_ref, 32);
    t->helper_count = 2;
    t->helpers[0].group_id = 0;
    t->helpers[0].admin_id = 0;
    t->helpers[1].group_id = 0;
    t->helpers[1].admin_id = 1;
    t->recipient_count = 1;
    t->recipients[0].group_id = 0;
    t->recipients[0].admin_id = 3;
    t->signature_count = 3;
    confederation_test_cert_sign(cert, nr);
}

static void run_confederation_transition_reference_test(void) {
    secp256k1_confederation_rpd rpd;
    secp256k1_confederation_ksd ksd;
    secp256k1_confederation_transition cert, bad_cert;
    secp256k1_confederation_role_id role0 = {0, 0};
    unsigned char hash[32];
    unsigned char encoded[sizeof(confederation_vec_genesis_transition)];
    size_t len = sizeof(encoded);
    CHECK(secp256k1_confederation_rpd_parse(CTX, &rpd, confederation_vec_rpd, sizeof(confederation_vec_rpd)) == 1);
    CHECK(secp256k1_confederation_ksd_parse(CTX, &ksd, confederation_vec_ksd, sizeof(confederation_vec_ksd), &rpd) == 1);
    CHECK(secp256k1_confederation_transition_parse(CTX, &cert, confederation_vec_genesis_transition, sizeof(confederation_vec_genesis_transition), NULL, NULL, &rpd, &ksd) == 1);
    CHECK(secp256k1_confederation_transition_validate(CTX, &cert, NULL, NULL, &rpd, &ksd) == 1);
    CHECK(secp256k1_confederation_transition_hash(CTX, hash, &cert) == 1);
    CHECK(secp256k1_memcmp_var(hash, confederation_vec_transition_hash, 32) == 0);
    secp256k1_confederation_transition_evidence_hash(CTX, hash, "Confederation/transition/authorize", role0, confederation_vec_transition_hash);
    CHECK(secp256k1_memcmp_var(hash, confederation_vec_transition_role0_authorization_hash, 32) == 0);
    secp256k1_confederation_transition_evidence_hash(CTX, hash, "Confederation/transition/acknowledge", role0, confederation_vec_transition_hash);
    CHECK(secp256k1_memcmp_var(hash, confederation_vec_transition_role0_acknowledgment_hash, 32) == 0);
    CHECK(secp256k1_confederation_transition_serialized_size(CTX, &cert, NULL, NULL, &rpd, &ksd) == sizeof(encoded));
    CHECK(secp256k1_confederation_transition_serialize(CTX, encoded, &len, &cert, NULL, NULL, &rpd, &ksd) == 1);
    CHECK(len == sizeof(confederation_vec_genesis_transition));
    CHECK(secp256k1_memcmp_var(encoded, confederation_vec_genesis_transition, len) == 0);
    bad_cert = cert;
    memcpy(secp256k1_confederation_transition_mut(&bad_cert)->signatures[9].signature,
           secp256k1_confederation_transition_get(&cert)->signatures[0].signature, 64);
    CHECK(secp256k1_confederation_transition_validate(CTX, &bad_cert, NULL, NULL, &rpd, &ksd) == 0);
}

static void run_confederation_transition_test(void) {
    secp256k1_confederation_rpd rpd, new_rpd;
    secp256k1_confederation_ksd ksd, new_ksd;
    secp256k1_confederation_transition cert, second;
    secp256k1_confederation_transition_internal *t;
    unsigned char buf[4096];
    size_t len;

    CHECK(secp256k1_confederation_rpd_parse(CTX, &rpd, confederation_vec_rpd, sizeof(confederation_vec_rpd)) == 1);
    CHECK(secp256k1_confederation_ksd_parse(CTX, &ksd, confederation_vec_ksd, sizeof(confederation_vec_ksd), &rpd) == 1);
    confederation_test_make_enrollment(&rpd, &ksd, &new_rpd, &new_ksd, &cert);
    {
        unsigned char check_hash[32];
        CHECK(secp256k1_confederation_transition_hash(CTX, check_hash, &cert) == 1);
        CHECK(secp256k1_memcmp_var(check_hash, secp256k1_confederation_transition_get(&cert)->transcript_hash, 32) == 0);
    }
    CHECK(secp256k1_confederation_transition_validate(CTX, &cert, &rpd, &ksd, &new_rpd, &new_ksd) == 1);
    CHECK(secp256k1_confederation_transition_check_successor(CTX, &cert, &rpd, &ksd) == 1);
    second = cert;
    secp256k1_confederation_transition_mut(&second)->session_id[0] ^= 1;
    confederation_test_cert_sign(&second, secp256k1_confederation_rpd_get(&new_rpd));
    CHECK(secp256k1_confederation_transition_validate(CTX, &second, &rpd, &ksd, &new_rpd, &new_ksd) == 0);
    len = sizeof(buf);
    CHECK(secp256k1_confederation_transition_serialize(CTX, buf, &len, &cert, &rpd, &ksd, &new_rpd, &new_ksd) == 1);
    {
        secp256k1_confederation_transition parsed;
        CHECK(secp256k1_confederation_transition_parse(CTX, &parsed, buf, len, &rpd, &ksd, &new_rpd, &new_ksd) == 1);
        CHECK(secp256k1_confederation_transition_validate(CTX, &parsed, &rpd, &ksd, &new_rpd, &new_ksd) == 1);
        CHECK(secp256k1_confederation_transition_parse(CTX, &parsed, buf, len - 1, &rpd, &ksd, &new_rpd, &new_ksd) == 0);
        CHECK(secp256k1_confederation_transition_get(&parsed)->magic == 0);
        CHECK(secp256k1_confederation_transition_check_successor(CTX, &parsed, &rpd, &ksd) == 0);
    }

    second = cert;
    secp256k1_confederation_ksd_mut(&new_ksd)->session_id[0] ^= 2;
    t = secp256k1_confederation_transition_mut(&second);
    CHECK(secp256k1_confederation_ksd_hash(CTX, t->new_ksd_hash, &new_ksd, &new_rpd) == 1);
    memcpy(t->session_id, secp256k1_confederation_ksd_get(&new_ksd)->session_id, 32);
    confederation_test_cert_sign(&second, secp256k1_confederation_rpd_get(&new_rpd));
    CHECK(secp256k1_confederation_transition_validate(CTX, &second, &rpd, &ksd, &new_rpd, &new_ksd) == 1);
    CHECK(secp256k1_confederation_transition_check_successor(CTX, &second, &new_rpd, &new_ksd) == 0);
    CHECK(secp256k1_confederation_transition_conflicts(CTX, &cert, &second) == 1);
    CHECK(secp256k1_confederation_transition_conflicts(CTX, &cert, &cert) == 0);
    CHECK(secp256k1_confederation_transition_serialized_size(CTX, &second, &rpd, &ksd, &new_rpd, &new_ksd) == len);

    t = secp256k1_confederation_transition_mut(&cert);
    t->new_config_seq++;
    CHECK(secp256k1_confederation_transition_validate(CTX, &cert, &rpd, &ksd, &new_rpd, &new_ksd) == 0);
    t->new_config_seq--;
    t->helper_count = 1;
    t->signature_count = 2;
    CHECK(secp256k1_confederation_transition_validate(CTX, &cert, &rpd, &ksd, &new_rpd, &new_ksd) == 0);
    t->helper_count = 2;
    t->signature_count = 3;
    t->signatures[0].signature[0] ^= 1;
    CHECK(secp256k1_confederation_transition_validate(CTX, &cert, &rpd, &ksd, &new_rpd, &new_ksd) == 0);
}

static void confederation_test_set_group_helpers(secp256k1_confederation_transition *cert, uint32_t group_id, uint32_t count) {
    secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_mut(cert);
    uint32_t i;
    t->helper_count = count;
    for (i = 0; i < count; i++) {
        t->helpers[i].group_id = group_id;
        t->helpers[i].admin_id = i;
    }
}

static void confederation_test_set_outer_helpers(const secp256k1_confederation_rpd *rpd, secp256k1_confederation_transition *cert) {
    const secp256k1_confederation_rpd_internal *internal = secp256k1_confederation_rpd_get(rpd);
    secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_mut(cert);
    uint32_t g;
    t->helper_count = 0;
    for (g = 0; g < internal->threshold; g++) {
        uint32_t j;
        for (j = 0; j < internal->groups[g].threshold; j++) {
            t->helpers[t->helper_count].group_id = g;
            t->helpers[t->helper_count].admin_id = j;
            t->helper_count++;
        }
    }
}

static void confederation_test_set_group_recipients(const secp256k1_confederation_rpd *rpd, secp256k1_confederation_transition *cert, uint32_t group_id) {
    const secp256k1_confederation_rpd_internal *internal = secp256k1_confederation_rpd_get(rpd);
    secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_mut(cert);
    uint32_t i;
    t->recipient_count = internal->groups[group_id].n_roles;
    for (i = 0; i < t->recipient_count; i++) {
        t->recipients[i].group_id = group_id;
        t->recipients[i].admin_id = i;
    }
}

static void confederation_test_set_all_recipients(const secp256k1_confederation_rpd *rpd, secp256k1_confederation_transition *cert) {
    const secp256k1_confederation_rpd_internal *internal = secp256k1_confederation_rpd_get(rpd);
    secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_mut(cert);
    uint32_t i;
    t->recipient_count = secp256k1_confederation_rpd_role_count(internal);
    for (i = 0; i < t->recipient_count; i++) {
        t->recipients[i].group_id = internal->roles[i].group_id;
        t->recipients[i].admin_id = internal->roles[i].admin_id;
    }
}

static void confederation_test_finish_cert(secp256k1_confederation_transition *cert, const secp256k1_confederation_rpd *new_rpd) {
    secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_mut(cert);
    t->signature_count = t->helper_count + t->recipient_count;
    confederation_test_cert_sign(cert, secp256k1_confederation_rpd_get(new_rpd));
}

static void confederation_test_prepare_successor(const secp256k1_confederation_rpd *old_rpd, secp256k1_confederation_rpd *new_rpd) {
    secp256k1_confederation_rpd_internal *nr = secp256k1_confederation_rpd_mut(new_rpd);
    nr->config_seq = secp256k1_confederation_rpd_get(old_rpd)->config_seq + 1;
    CHECK(secp256k1_confederation_rpd_hash(CTX, nr->previous_rpd_hash, old_rpd) == 1);
}

static void confederation_test_set_host(secp256k1_confederation_rpd_internal *rpd, uint32_t role_index, uint32_t secret) {
    unsigned char hostsec[32] = {0};
    secp256k1_ge pub;
    secp256k1_write_be32(hostsec + 28, secret);
    CHECK(secp256k1_confederation_hostpubkey_from_secret(CTX, &pub, hostsec) == 1);
    secp256k1_eckey_pubkey_serialize33(&pub, rpd->roles[role_index].host_pubkey);
    secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
}

static void confederation_test_add_generator(secp256k1_ge *point) {
    secp256k1_gej sum;
    secp256k1_gej_set_ge(&sum, point);
    secp256k1_gej_add_ge_var(&sum, &sum, &secp256k1_ge_const_g, NULL);
    secp256k1_ge_set_gej_var(point, &sum);
}

static void run_confederation_transition_regression_test(void) {
    secp256k1_confederation_rpd rpd;
    secp256k1_confederation_ksd ksd;
    CHECK(secp256k1_confederation_rpd_parse(CTX, &rpd, confederation_vec_rpd, sizeof(confederation_vec_rpd)) == 1);
    CHECK(secp256k1_confederation_ksd_parse(CTX, &ksd, confederation_vec_ksd, sizeof(confederation_vec_ksd), &rpd) == 1);

    {
        secp256k1_confederation_rpd new_rpd;
        secp256k1_confederation_ksd new_ksd;
        secp256k1_confederation_transition cert;
        confederation_test_make_enrollment(&rpd, &ksd, &new_rpd, &new_ksd, &cert);
        secp256k1_confederation_rpd_mut(&new_rpd)->roles[4].entity_id[0] ^= 1;
        confederation_test_update_new_state(&cert, &new_rpd, &new_ksd);
        CHECK(secp256k1_confederation_ksd_validate(CTX, &new_ksd, &new_rpd) == 1);
        CHECK(secp256k1_confederation_transition_validate(CTX, &cert, &rpd, &ksd, &new_rpd, &new_ksd) == 0);
    }
    {
        secp256k1_confederation_rpd new_rpd;
        secp256k1_confederation_ksd new_ksd;
        secp256k1_confederation_transition cert;
        confederation_test_make_enrollment(&rpd, &ksd, &new_rpd, &new_ksd, &cert);
        secp256k1_confederation_rpd_mut(&new_rpd)->groups[1].share_epoch++;
        confederation_test_update_new_state(&cert, &new_rpd, &new_ksd);
        CHECK(secp256k1_confederation_transition_validate(CTX, &cert, &rpd, &ksd, &new_rpd, &new_ksd) == 0);
    }
    {
        secp256k1_confederation_rpd new_rpd;
        secp256k1_confederation_ksd new_ksd;
        secp256k1_confederation_transition cert;
        confederation_test_make_enrollment(&rpd, &ksd, &new_rpd, &new_ksd, &cert);
        secp256k1_confederation_rpd_mut(&new_rpd)->attestation_ref[0] ^= 1;
        memcpy(secp256k1_confederation_transition_mut(&cert)->attestation_ref,
               secp256k1_confederation_rpd_get(&new_rpd)->attestation_ref, 32);
        confederation_test_update_new_state(&cert, &new_rpd, &new_ksd);
        CHECK(secp256k1_confederation_transition_validate(CTX, &cert, &rpd, &ksd, &new_rpd, &new_ksd) == 0);
    }
    {
        secp256k1_confederation_rpd new_rpd;
        secp256k1_confederation_ksd new_ksd;
        secp256k1_confederation_transition cert;
        confederation_test_make_enrollment(&rpd, &ksd, &new_rpd, &new_ksd, &cert);
        memset(secp256k1_confederation_rpd_mut(&new_rpd)->previous_rpd_hash, 0, 32);
        confederation_test_update_new_state(&cert, &new_rpd, &new_ksd);
        CHECK(secp256k1_confederation_transition_validate(CTX, &cert, &rpd, &ksd, &new_rpd, &new_ksd) == 0);
    }
    {
        secp256k1_confederation_rpd new_rpd;
        secp256k1_confederation_ksd new_ksd;
        secp256k1_confederation_transition cert;
        secp256k1_confederation_ksd_internal *nk;
        uint32_t i;
        uint32_t inner = 0;
        confederation_test_make_enrollment(&rpd, &ksd, &new_rpd, &new_ksd, &cert);
        nk = secp256k1_confederation_ksd_mut(&new_ksd);
        confederation_test_add_generator(&nk->x);
        confederation_test_add_generator(&nk->outer[0]);
        for (i = 0; i < secp256k1_confederation_rpd_get(&new_rpd)->n_groups; i++) {
            confederation_test_add_generator(&nk->inner[inner]);
            inner += secp256k1_confederation_rpd_get(&new_rpd)->groups[i].threshold;
        }
        for (i = 0; i < secp256k1_confederation_rpd_role_count(secp256k1_confederation_rpd_get(&new_rpd)); i++) {
            confederation_test_add_generator(&nk->pubshares[i]);
        }
        confederation_test_update_new_state(&cert, &new_rpd, &new_ksd);
        CHECK(secp256k1_confederation_ksd_validate(CTX, &new_ksd, &new_rpd) == 1);
        CHECK(secp256k1_confederation_transition_validate(CTX, &cert, &rpd, &ksd, &new_rpd, &new_ksd) == 0);
    }
    {
        secp256k1_confederation_rpd old_rpd, new_rpd;
        secp256k1_confederation_ksd old_ksd, new_ksd;
        secp256k1_confederation_transition cert;
        secp256k1_confederation_transition_internal *t;
        uint32_t i;
        old_rpd = rpd;
        old_ksd = ksd;
        new_rpd = rpd;
        new_ksd = ksd;
        secp256k1_confederation_rpd_mut(&old_rpd)->n_groups = 2;
        CHECK(secp256k1_confederation_rpd_hash(CTX, secp256k1_confederation_ksd_mut(&old_ksd)->rpd_hash, &old_rpd) == 1);
        CHECK(secp256k1_confederation_ksd_validate(CTX, &old_ksd, &old_rpd) == 1);
        secp256k1_confederation_rpd_mut(&new_rpd)->config_seq = 2;
        CHECK(secp256k1_confederation_rpd_hash(CTX, secp256k1_confederation_rpd_mut(&new_rpd)->previous_rpd_hash, &old_rpd) == 1);
        CHECK(secp256k1_confederation_rpd_hash(CTX, secp256k1_confederation_ksd_mut(&new_ksd)->rpd_hash, &new_rpd) == 1);
        CHECK(secp256k1_confederation_ksd_validate(CTX, &new_ksd, &new_rpd) == 1);
        confederation_test_init_cert(&cert, 5, &old_rpd, &old_ksd, &new_rpd, &new_ksd);
        t = secp256k1_confederation_transition_mut(&cert);
        t->helper_count = 4;
        for (i = 0; i < 4; i++) {
            t->helpers[i].group_id = i / 2;
            t->helpers[i].admin_id = i % 2;
        }
        t->recipient_count = 3;
        for (i = 0; i < 3; i++) {
            t->recipients[i].group_id = 2;
            t->recipients[i].admin_id = i;
        }
        t->signature_count = 7;
        confederation_test_cert_sign(&cert, secp256k1_confederation_rpd_get(&new_rpd));
        CHECK(secp256k1_confederation_transition_validate(CTX, &cert, &old_rpd, &old_ksd, &new_rpd, &new_ksd) == 0);
    }
    {
        secp256k1_confederation_transition cert, bad_cert;
        secp256k1_confederation_transition_internal *t;
        uint32_t i;
        uint32_t count = secp256k1_confederation_rpd_role_count(secp256k1_confederation_rpd_get(&rpd));
        confederation_test_init_cert(&cert, 0, NULL, NULL, &rpd, &ksd);
        t = secp256k1_confederation_transition_mut(&cert);
        t->helper_count = count;
        t->recipient_count = count;
        for (i = 0; i < count; i++) {
            t->helpers[i].group_id = secp256k1_confederation_rpd_get(&rpd)->roles[i].group_id;
            t->helpers[i].admin_id = secp256k1_confederation_rpd_get(&rpd)->roles[i].admin_id;
            t->recipients[i] = t->helpers[i];
        }
        t->signature_count = 2 * count;
        confederation_test_cert_sign(&cert, secp256k1_confederation_rpd_get(&rpd));
        CHECK(secp256k1_confederation_transition_validate(CTX, &cert, NULL, NULL, &rpd, &ksd) == 1);
        bad_cert = cert;
        secp256k1_confederation_transition_mut(&bad_cert)->old_config_seq = 1;
        confederation_test_cert_sign(&bad_cert, secp256k1_confederation_rpd_get(&rpd));
        CHECK(secp256k1_confederation_transition_validate(CTX, &bad_cert, NULL, NULL, &rpd, &ksd) == 0);
        bad_cert = cert;
        memcpy(secp256k1_confederation_transition_mut(&bad_cert)->signatures[count].signature,
               secp256k1_confederation_transition_get(&cert)->signatures[0].signature, 64);
        CHECK(secp256k1_confederation_transition_validate(CTX, &bad_cert, NULL, NULL, &rpd, &ksd) == 0);
    }
    {
        secp256k1_confederation_transition cert;
        secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_mut(&cert);
        unsigned char hash[32];
        memset(&cert, 0, sizeof(cert));
        t->magic = SECP256K1_CONFEDERATION_TRANSITION_STRUCT_MAGIC;
        t->old_epoch_count = SECP256K1_CONFEDERATION_MAX_EPOCH_RECORDS;
        t->new_epoch_count = SECP256K1_CONFEDERATION_MAX_EPOCH_RECORDS;
        t->rotation_count = SECP256K1_CONFEDERATION_MAX_ROLES;
        t->proposal_signature_count = SECP256K1_CONFEDERATION_MAX_ROLES;
        t->helper_count = SECP256K1_CONFEDERATION_MAX_ROLES;
        t->recipient_count = SECP256K1_CONFEDERATION_MAX_ROLES;
        CHECK(secp256k1_confederation_transition_size(t, 0) == SECP256K1_CONFEDERATION_TRANSITION_UNSIGNED_SIZE);
        CHECK(secp256k1_confederation_transition_hash(CTX, hash, &cert) == 1);
    }
}

static void run_confederation_transition_operations_test(void) {
    secp256k1_confederation_rpd rpd;
    secp256k1_confederation_ksd ksd;
    CHECK(secp256k1_confederation_rpd_parse(CTX, &rpd, confederation_vec_rpd, sizeof(confederation_vec_rpd)) == 1);
    CHECK(secp256k1_confederation_ksd_parse(CTX, &ksd, confederation_vec_ksd, sizeof(confederation_vec_ksd), &rpd) == 1);

    {
        secp256k1_confederation_transition cert, other, bad_cert;
        secp256k1_confederation_transition_internal *t;
        confederation_test_init_cert(&cert, 2, &rpd, &ksd, &rpd, &ksd);
        confederation_test_set_group_helpers(&cert, 0, 2);
        t = secp256k1_confederation_transition_mut(&cert);
        t->session_id[0] ^= 2;
        t->recipient_count = 1;
        t->recipients[0].group_id = 0;
        t->recipients[0].admin_id = 2;
        confederation_test_finish_cert(&cert, &rpd);
        CHECK(secp256k1_confederation_transition_validate(CTX, &cert, &rpd, &ksd, &rpd, &ksd) == 1);
        bad_cert = cert;
        secp256k1_confederation_transition_mut(&bad_cert)->recipients[0].admin_id = 0;
        confederation_test_finish_cert(&bad_cert, &rpd);
        CHECK(secp256k1_confederation_transition_validate(CTX, &bad_cert, &rpd, &ksd, &rpd, &ksd) == 0);

        confederation_test_init_cert(&other, 2, &rpd, &ksd, &rpd, &ksd);
        t = secp256k1_confederation_transition_mut(&other);
        t->session_id[0] ^= 3;
        t->helper_count = 2;
        t->helpers[0].group_id = 0;
        t->helpers[0].admin_id = 1;
        t->helpers[1].group_id = 0;
        t->helpers[1].admin_id = 2;
        t->recipient_count = 1;
        t->recipients[0].group_id = 0;
        t->recipients[0].admin_id = 0;
        confederation_test_finish_cert(&other, &rpd);
        CHECK(secp256k1_confederation_transition_validate(CTX, &other, &rpd, &ksd, &rpd, &ksd) == 1);
        CHECK(secp256k1_confederation_transition_conflicts(CTX, &cert, &other) == 0);
        {
            secp256k1_confederation_rpd changed_rpd = rpd;
            secp256k1_confederation_ksd changed_ksd = ksd;
            secp256k1_confederation_transition changed = cert;
            secp256k1_confederation_rpd_mut(&changed_rpd)->roles[0].entity_id[0] ^= 1;
            confederation_test_update_new_state(&changed, &changed_rpd, &changed_ksd);
            CHECK(secp256k1_confederation_transition_validate(CTX, &changed, &rpd, &ksd, &changed_rpd, &changed_ksd) == 0);
        }
    }
    {
        secp256k1_confederation_rpd new_rpd = rpd;
        secp256k1_confederation_ksd new_ksd = ksd;
        secp256k1_confederation_ksd_internal *nk = secp256k1_confederation_ksd_mut(&new_ksd);
        secp256k1_confederation_transition cert;
        uint32_t i, j;
        nk->session_id[0] ^= 3;
        confederation_test_prepare_successor(&rpd, &new_rpd);
        secp256k1_confederation_rpd_mut(&new_rpd)->groups[0].share_epoch++;
        confederation_test_add_generator(&nk->inner[1]);
        for (i = 0; i < 3; i++) {
            for (j = 0; j <= i; j++) {
                confederation_test_add_generator(&nk->pubshares[i]);
            }
        }
        CHECK(secp256k1_confederation_rpd_hash(CTX, nk->rpd_hash, &new_rpd) == 1);
        CHECK(secp256k1_confederation_ksd_validate(CTX, &new_ksd, &new_rpd) == 1);
        confederation_test_init_cert(&cert, 3, &rpd, &ksd, &new_rpd, &new_ksd);
        confederation_test_set_group_helpers(&cert, 0, 2);
        confederation_test_set_group_recipients(&new_rpd, &cert, 0);
        confederation_test_finish_cert(&cert, &new_rpd);
        CHECK(secp256k1_confederation_transition_validate(CTX, &cert, &rpd, &ksd, &new_rpd, &new_ksd) == 1);
        {
            secp256k1_confederation_transition changed = cert;
            secp256k1_confederation_rpd_mut(&new_rpd)->roles[3].entity_id[0] ^= 1;
            confederation_test_update_new_state(&changed, &new_rpd, &new_ksd);
            CHECK(secp256k1_confederation_transition_validate(CTX, &changed, &rpd, &ksd, &new_rpd, &new_ksd) == 0);
        }
    }
    {
        secp256k1_confederation_rpd new_rpd = rpd;
        secp256k1_confederation_ksd new_ksd = ksd;
        secp256k1_confederation_rpd_internal *nr = secp256k1_confederation_rpd_mut(&new_rpd);
        secp256k1_confederation_ksd_internal *nk = secp256k1_confederation_ksd_mut(&new_ksd);
        secp256k1_confederation_transition cert;
        secp256k1_scalar scalar;
        secp256k1_gej term;
        uint32_t i;
        nk->session_id[0] ^= 4;
        confederation_test_prepare_successor(&rpd, &new_rpd);
        nr->n_groups = 4;
        nr->groups[3].group_id = 3;
        nr->groups[3].share_epoch = 1;
        nr->groups[3].threshold = 2;
        nr->groups[3].n_roles = 2;
        for (i = 0; i < 2; i++) {
            nr->roles[9 + i].group_id = 3;
            nr->roles[9 + i].admin_id = i;
            memset(nr->roles[9 + i].entity_id, 0x50 + i, 32);
            confederation_test_set_host(nr, 9 + i, 0x2000 + i);
        }
        secp256k1_scalar_set_int(&scalar, 4);
        secp256k1_gej_set_ge(&term, &nk->outer[1]);
        secp256k1_ecmult(&term, &term, &scalar, NULL);
        secp256k1_gej_add_ge_var(&term, &term, &nk->outer[0], NULL);
        secp256k1_ge_set_gej_var(&nk->inner[6], &term);
        nk->inner[7] = nk->inner[1];
        for (i = 0; i < 2; i++) {
            secp256k1_scalar_set_int(&scalar, i + 1);
            secp256k1_confederation_eval_commitment(&nk->pubshares[9 + i], &nk->inner[6], 2, &scalar);
        }
        CHECK(secp256k1_confederation_rpd_hash(CTX, nk->rpd_hash, &new_rpd) == 1);
        CHECK(secp256k1_confederation_ksd_validate(CTX, &new_ksd, &new_rpd) == 1);
        confederation_test_init_cert(&cert, 4, &rpd, &ksd, &new_rpd, &new_ksd);
        confederation_test_set_outer_helpers(&rpd, &cert);
        confederation_test_set_group_recipients(&new_rpd, &cert, 3);
        confederation_test_make_masked_evidence(&cert, secp256k1_confederation_rpd_get(&rpd), &new_rpd, &new_ksd);
        confederation_test_finish_cert(&cert, &new_rpd);
        CHECK(secp256k1_confederation_transition_validate(CTX, &cert, &rpd, &ksd, &new_rpd, &new_ksd) == 1);
        {
            secp256k1_confederation_transition malformed = cert;
            secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_mut(&malformed);
            t->helper_count = 5;
            t->helpers[4].group_id = 2;
            t->helpers[4].admin_id = 0;
            confederation_test_finish_cert(&malformed, &new_rpd);
            CHECK(secp256k1_confederation_transition_validate(CTX, &malformed, &rpd, &ksd, &new_rpd, &new_ksd) == 0);
        }
        {
            secp256k1_confederation_transition changed = cert;
            secp256k1_confederation_rpd_mut(&new_rpd)->roles[0].entity_id[0] ^= 1;
            confederation_test_update_new_state(&changed, &new_rpd, &new_ksd);
            CHECK(secp256k1_confederation_transition_validate(CTX, &changed, &rpd, &ksd, &new_rpd, &new_ksd) == 0);
        }
    }
    {
        secp256k1_confederation_rpd new_rpd = rpd;
        secp256k1_confederation_ksd new_ksd = ksd;
        secp256k1_confederation_rpd_internal *nr = secp256k1_confederation_rpd_mut(&new_rpd);
        secp256k1_confederation_ksd_internal *nk = secp256k1_confederation_ksd_mut(&new_ksd);
        secp256k1_confederation_transition cert;
        secp256k1_confederation_share removed_share;
        unsigned char hostsec[32] = {0};
        nk->session_id[0] ^= 5;
        confederation_test_prepare_successor(&rpd, &new_rpd);
        nr->groups[1].share_epoch++;
        nr->groups[1].n_roles = 2;
        memmove(&nr->roles[5], &nr->roles[6], 3 * sizeof(nr->roles[0]));
        confederation_test_add_generator(&nk->inner[3]);
        confederation_test_add_generator(&nk->pubshares[3]);
        confederation_test_add_generator(&nk->pubshares[4]);
        confederation_test_add_generator(&nk->pubshares[4]);
        memmove(&nk->pubshares[5], &nk->pubshares[6], 3 * sizeof(nk->pubshares[0]));
        CHECK(secp256k1_confederation_rpd_hash(CTX, nk->rpd_hash, &new_rpd) == 1);
        CHECK(secp256k1_confederation_ksd_validate(CTX, &new_ksd, &new_rpd) == 1);
        confederation_test_init_cert(&cert, 5, &rpd, &ksd, &new_rpd, &new_ksd);
        {
            secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_mut(&cert);
            uint32_t i;
            t->helper_count = 4;
            for (i = 0; i < 4; i++) {
                t->helpers[i].group_id = i < 2 ? 0 : 2;
                t->helpers[i].admin_id = i % 2;
            }
        }
        confederation_test_set_group_recipients(&new_rpd, &cert, 1);
        confederation_test_make_masked_evidence(&cert, secp256k1_confederation_rpd_get(&rpd), &new_rpd, &new_ksd);
        secp256k1_confederation_transition_mut(&cert)->signature_count = 6;
        confederation_test_cert_sign_with_helpers(&cert, secp256k1_confederation_rpd_get(&rpd), secp256k1_confederation_rpd_get(&new_rpd));
        CHECK(secp256k1_confederation_transition_validate(CTX, &cert, &rpd, &ksd, &new_rpd, &new_ksd) == 1);
        {
            secp256k1_confederation_transition target_helper = cert;
            confederation_test_set_outer_helpers(&rpd, &target_helper);
            confederation_test_finish_cert(&target_helper, &new_rpd);
            CHECK(secp256k1_confederation_transition_validate(CTX, &target_helper, &rpd, &ksd, &new_rpd, &new_ksd) == 0);
        }
        CHECK(secp256k1_confederation_share_wrap(CTX, &removed_share, 1, 2, confederation_vec_share_1_2, &ksd, &rpd) == 1);
        hostsec[30] = 0x10;
        hostsec[31] = 6;
        CHECK(secp256k1_confederation_share_rebind(CTX, &removed_share, hostsec, &new_ksd, &new_rpd) == 0);
        secp256k1_memclear_explicit(&removed_share, sizeof(removed_share));
        secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
        {
            secp256k1_confederation_transition changed = cert;
            secp256k1_confederation_rpd_mut(&new_rpd)->roles[5].entity_id[0] ^= 1;
            confederation_test_update_new_state_with_helpers(&changed, secp256k1_confederation_rpd_get(&rpd), &new_rpd, &new_ksd);
            CHECK(secp256k1_confederation_transition_validate(CTX, &changed, &rpd, &ksd, &new_rpd, &new_ksd) == 0);
        }
    }
    {
        uint32_t operation;
        for (operation = 6; operation <= 7; operation++) {
            secp256k1_confederation_rpd new_rpd = rpd;
            secp256k1_confederation_ksd new_ksd = ksd;
            secp256k1_confederation_rpd_internal *nr = secp256k1_confederation_rpd_mut(&new_rpd);
            secp256k1_confederation_ksd_internal *nk = secp256k1_confederation_ksd_mut(&new_ksd);
            secp256k1_confederation_transition cert;
            uint32_t g, i, j;
            uint32_t inner = 0;
            uint32_t role = 0;
            nk->session_id[0] ^= operation;
            confederation_test_prepare_successor(&rpd, &new_rpd);
            if (operation == 6) {
                for (i = 0; i < secp256k1_confederation_rpd_role_count(nr); i++) {
                    confederation_test_set_host(nr, i, 0x3000 + i);
                }
            }
            nr->outer_epoch++;
            confederation_test_add_generator(&nk->outer[1]);
            for (g = 0; g < nr->n_groups; g++) {
                nr->groups[g].share_epoch++;
                for (i = 0; i <= g; i++) {
                    confederation_test_add_generator(&nk->inner[inner]);
                }
                for (j = 0; j < nr->groups[g].n_roles; j++) {
                    for (i = 0; i <= g; i++) {
                        confederation_test_add_generator(&nk->pubshares[role + j]);
                    }
                }
                inner += nr->groups[g].threshold;
                role += nr->groups[g].n_roles;
            }
            CHECK(secp256k1_confederation_rpd_hash(CTX, nk->rpd_hash, &new_rpd) == 1);
            CHECK(secp256k1_confederation_ksd_validate(CTX, &new_ksd, &new_rpd) == 1);
            confederation_test_init_cert(&cert, operation, &rpd, &ksd, &new_rpd, &new_ksd);
            confederation_test_set_outer_helpers(&rpd, &cert);
            confederation_test_set_all_recipients(&new_rpd, &cert);
            if (operation == 6) {
                confederation_test_make_masked_evidence(&cert, secp256k1_confederation_rpd_get(&rpd), &new_rpd, &new_ksd);
                secp256k1_confederation_transition_mut(&cert)->signature_count = secp256k1_confederation_transition_get(&cert)->helper_count + secp256k1_confederation_transition_get(&cert)->recipient_count;
                confederation_test_cert_sign_with_helpers(&cert, secp256k1_confederation_rpd_get(&rpd), secp256k1_confederation_rpd_get(&new_rpd));
            } else {
                confederation_test_finish_cert(&cert, &new_rpd);
            }
            CHECK(secp256k1_confederation_transition_validate(CTX, &cert, &rpd, &ksd, &new_rpd, &new_ksd) == 1);
            if (operation == 6) {
                secp256k1_confederation_rpd stale_rpd = new_rpd;
                secp256k1_confederation_ksd stale_ksd = new_ksd;
                secp256k1_confederation_transition stale = cert;
                for (i = 0; i < secp256k1_confederation_rpd_role_count(secp256k1_confederation_rpd_get(&rpd)); i++) {
                    memcpy(secp256k1_confederation_rpd_mut(&stale_rpd)->roles[i].host_pubkey,
                           secp256k1_confederation_rpd_get(&rpd)->roles[i].host_pubkey, 33);
                }
                confederation_test_update_new_state(&stale, &stale_rpd, &stale_ksd);
                CHECK(secp256k1_confederation_transition_validate(CTX, &stale, &rpd, &ksd, &stale_rpd, &stale_ksd) == 0);
            }
            {
                secp256k1_confederation_transition changed = cert;
                if (operation == 6) {
                    nr->groups[0].share_epoch++;
                    secp256k1_confederation_transition_mut(&changed)->new_epochs[0].share_epoch++;
                } else {
                    nr->roles[0].entity_id[0] ^= 1;
                }
                confederation_test_update_new_state(&changed, &new_rpd, &new_ksd);
                CHECK(secp256k1_confederation_transition_validate(CTX, &changed, &rpd, &ksd, &new_rpd, &new_ksd) == 0);
            }
        }
    }
    {
        secp256k1_confederation_rpd new_rpd = rpd;
        secp256k1_confederation_ksd new_ksd = ksd;
        secp256k1_confederation_rpd_internal *nr = secp256k1_confederation_rpd_mut(&new_rpd);
        secp256k1_confederation_ksd_internal *nk = secp256k1_confederation_ksd_mut(&new_ksd);
        secp256k1_confederation_transition cert;
        uint32_t g, j, l;
        uint32_t inner = 0;
        uint32_t role = 0;
        nk->session_id[0] ^= 6;
        confederation_test_prepare_successor(&rpd, &new_rpd);
        nr->outer_epoch++;
        nr->threshold = 3;
        nr->n_groups = 4;
        nr->attestation_ref[0] ^= 1;
        nr->groups[0].threshold = 3;
        for (role = 0; role < 9; role++) {
            confederation_test_set_host(nr, role, 0x3000 + role);
        }
        role = 0;
        for (g = 0; g < 3; g++) {
            nr->groups[g].share_epoch++;
        }
        nr->groups[3].group_id = 3;
        nr->groups[3].share_epoch = 1;
        nr->groups[3].threshold = 2;
        nr->groups[3].n_roles = 2;
        for (j = 0; j < 2; j++) {
            nr->roles[9 + j].group_id = 3;
            nr->roles[9 + j].admin_id = j;
            memset(nr->roles[9 + j].entity_id, 0x60 + j, 32);
            confederation_test_set_host(nr, 9 + j, 0x2000 + j);
        }
        nk->outer_count = 3;
        confederation_test_add_generator(&nk->outer[1]);
        nk->outer[2] = secp256k1_ge_const_g;
        for (g = 0; g < 4; g++) {
            secp256k1_scalar alpha;
            secp256k1_scalar_set_int(&alpha, g + 1);
            secp256k1_confederation_eval_commitment(&nk->inner[inner], nk->outer, 3, &alpha);
            for (l = 1; l < nr->groups[g].threshold; l++) {
                nk->inner[inner + l] = secp256k1_ge_const_g;
            }
            for (j = 0; j < nr->groups[g].n_roles; j++) {
                secp256k1_scalar beta;
                secp256k1_scalar_set_int(&beta, j + 1);
                secp256k1_confederation_eval_commitment(&nk->pubshares[role + j], &nk->inner[inner], nr->groups[g].threshold, &beta);
            }
            inner += nr->groups[g].threshold;
            role += nr->groups[g].n_roles;
        }
        CHECK(secp256k1_confederation_rpd_hash(CTX, nk->rpd_hash, &new_rpd) == 1);
        CHECK(secp256k1_confederation_ksd_validate(CTX, &new_ksd, &new_rpd) == 1);
        confederation_test_init_cert(&cert, 6, &rpd, &ksd, &new_rpd, &new_ksd);
        confederation_test_set_outer_helpers(&rpd, &cert);
        confederation_test_set_all_recipients(&new_rpd, &cert);
        confederation_test_make_masked_evidence(&cert, secp256k1_confederation_rpd_get(&rpd), &new_rpd, &new_ksd);
        secp256k1_confederation_transition_mut(&cert)->signature_count = secp256k1_confederation_transition_get(&cert)->helper_count + secp256k1_confederation_transition_get(&cert)->recipient_count;
        confederation_test_cert_sign_with_helpers(&cert, secp256k1_confederation_rpd_get(&rpd), secp256k1_confederation_rpd_get(&new_rpd));
        CHECK(secp256k1_confederation_transition_validate(CTX, &cert, &rpd, &ksd, &new_rpd, &new_ksd) == 1);
        {
            secp256k1_confederation_transition bad = cert;
            secp256k1_confederation_transition_mut(&bad)->rotations[0].new_host_pubkey[0] ^= 1;
            confederation_test_cert_sign_with_helpers(&bad, secp256k1_confederation_rpd_get(&rpd), secp256k1_confederation_rpd_get(&new_rpd));
            CHECK(secp256k1_confederation_transition_validate(CTX, &bad, &rpd, &ksd, &new_rpd, &new_ksd) == 0);
        }
        {
            secp256k1_confederation_transition bad = cert;
            secp256k1_confederation_transition_mut(&bad)->rotations[0].old_signature[0] ^= 1;
            confederation_test_cert_sign_with_helpers(&bad, secp256k1_confederation_rpd_get(&rpd), secp256k1_confederation_rpd_get(&new_rpd));
            CHECK(secp256k1_confederation_transition_validate(CTX, &bad, &rpd, &ksd, &new_rpd, &new_ksd) == 0);
        }
        {
            secp256k1_confederation_transition bad = cert;
            secp256k1_confederation_transition_mut(&bad)->proposal_signature_count--;
            confederation_test_cert_sign_with_helpers(&bad, secp256k1_confederation_rpd_get(&rpd), secp256k1_confederation_rpd_get(&new_rpd));
            CHECK(secp256k1_confederation_transition_validate(CTX, &bad, &rpd, &ksd, &new_rpd, &new_ksd) == 0);
        }
    }
}

static void run_confederation_conflict_test(void) {
    secp256k1_confederation_rpd rpd, new_rpd;
    secp256k1_confederation_ksd ksd, new_ksd;
    secp256k1_confederation_rpd_internal *nr = secp256k1_confederation_rpd_mut(&rpd);
    secp256k1_confederation_ksd_internal *nk = secp256k1_confederation_ksd_mut(&ksd);
    secp256k1_confederation_transition first, second;
    secp256k1_confederation_transition_internal *t;
    uint32_t g, i, j;
    memset(&rpd, 0, sizeof(rpd));
    memset(&ksd, 0, sizeof(ksd));
    nr->magic = SECP256K1_CONFEDERATION_RPD_STRUCT_MAGIC;
    nr->config_seq = 1;
    nr->outer_epoch = 1;
    nr->threshold = 2;
    nr->n_groups = 4;
    for (g = 0; g < 4; g++) {
        nr->groups[g].group_id = g;
        nr->groups[g].share_epoch = 1;
        nr->groups[g].threshold = 2;
        nr->groups[g].n_roles = 2;
        for (j = 0; j < 2; j++) {
            uint32_t role = 2 * g + j;
            nr->roles[role].group_id = g;
            nr->roles[role].admin_id = j;
            secp256k1_write_be32(nr->roles[role].entity_id + 28, role);
            confederation_test_set_host(nr, role, 0x1000 + role + 1);
        }
    }
    nk->magic = SECP256K1_CONFEDERATION_KSD_STRUCT_MAGIC;
    nk->outer_count = 2;
    nk->x = secp256k1_ge_const_g;
    nk->outer[0] = secp256k1_ge_const_g;
    nk->outer[1] = secp256k1_ge_const_g;
    for (g = 0; g < 4; g++) {
        secp256k1_scalar alpha;
        secp256k1_scalar_set_int(&alpha, g + 1);
        secp256k1_confederation_eval_commitment(&nk->inner[2 * g], nk->outer, 2, &alpha);
        nk->inner[2 * g + 1] = secp256k1_ge_const_g;
        for (j = 0; j < 2; j++) {
            secp256k1_scalar beta;
            secp256k1_scalar_set_int(&beta, j + 1);
            secp256k1_confederation_eval_commitment(&nk->pubshares[2 * g + j], &nk->inner[2 * g], 2, &beta);
        }
    }
    CHECK(secp256k1_confederation_rpd_hash(CTX, nk->rpd_hash, &rpd) == 1);
    CHECK(secp256k1_confederation_ksd_validate(CTX, &ksd, &rpd) == 1);

    new_rpd = rpd;
    new_ksd = ksd;
    secp256k1_confederation_ksd_mut(&new_ksd)->session_id[0] ^= 6;
    confederation_test_prepare_successor(&rpd, &new_rpd);
    nr = secp256k1_confederation_rpd_mut(&new_rpd);
    nk = secp256k1_confederation_ksd_mut(&new_ksd);
    for (i = 0; i < 8; i++) {
        confederation_test_set_host(nr, i, 0x3000 + i);
    }
    nr->outer_epoch++;
    confederation_test_add_generator(&nk->outer[1]);
    for (g = 0; g < 4; g++) {
        nr->groups[g].share_epoch++;
        for (i = 0; i <= g; i++) {
            confederation_test_add_generator(&nk->inner[2 * g]);
        }
        for (j = 0; j < 2; j++) {
            for (i = 0; i <= g; i++) {
                confederation_test_add_generator(&nk->pubshares[2 * g + j]);
            }
        }
    }
    CHECK(secp256k1_confederation_rpd_hash(CTX, nk->rpd_hash, &new_rpd) == 1);
    CHECK(secp256k1_confederation_ksd_validate(CTX, &new_ksd, &new_rpd) == 1);

    confederation_test_init_cert(&first, 6, &rpd, &ksd, &new_rpd, &new_ksd);
    confederation_test_set_outer_helpers(&rpd, &first);
    confederation_test_set_all_recipients(&new_rpd, &first);
    confederation_test_make_masked_evidence(&first, secp256k1_confederation_rpd_get(&rpd), &new_rpd, &new_ksd);
    secp256k1_confederation_transition_mut(&first)->signature_count = secp256k1_confederation_transition_get(&first)->helper_count + secp256k1_confederation_transition_get(&first)->recipient_count;
    confederation_test_cert_sign_with_helpers(&first, secp256k1_confederation_rpd_get(&rpd), secp256k1_confederation_rpd_get(&new_rpd));
    CHECK(secp256k1_confederation_transition_validate(CTX, &first, &rpd, &ksd, &new_rpd, &new_ksd) == 1);

    confederation_test_init_cert(&second, 6, &rpd, &ksd, &new_rpd, &new_ksd);
    t = secp256k1_confederation_transition_mut(&second);
    t->helper_count = 4;
    for (i = 0; i < 4; i++) {
        t->helpers[i].group_id = 2 + i / 2;
        t->helpers[i].admin_id = i % 2;
    }
    confederation_test_set_all_recipients(&new_rpd, &second);
    confederation_test_make_masked_evidence(&second, secp256k1_confederation_rpd_get(&rpd), &new_rpd, &new_ksd);
    secp256k1_confederation_transition_mut(&second)->signature_count = secp256k1_confederation_transition_get(&second)->helper_count + secp256k1_confederation_transition_get(&second)->recipient_count;
    confederation_test_cert_sign_with_helpers(&second, secp256k1_confederation_rpd_get(&rpd), secp256k1_confederation_rpd_get(&new_rpd));
    CHECK(secp256k1_confederation_transition_validate(CTX, &second, &rpd, &ksd, &new_rpd, &new_ksd) == 1);
    for (i = 0; i < 4; i++) {
        for (j = 0; j < 4; j++) {
            CHECK(secp256k1_confederation_transition_get(&first)->helpers[i].group_id
                != secp256k1_confederation_transition_get(&second)->helpers[j].group_id);
        }
    }
    CHECK(secp256k1_confederation_transition_conflicts(CTX, &first, &second) == 1);
    CHECK(secp256k1_confederation_transition_conflicts(CTX, &first, &first) == 0);
    {
        secp256k1_confederation_transition equivalent = first;
        secp256k1_confederation_ksd equivalent_ksd = new_ksd;
        secp256k1_confederation_transition_internal *et = secp256k1_confederation_transition_mut(&equivalent);
        unsigned char evidence_hash[32];
        confederation_test_make_masked_evidence(&equivalent, secp256k1_confederation_rpd_get(&rpd), &new_rpd, &equivalent_ksd);
        secp256k1_confederation_transition_evidence_hash(CTX, evidence_hash, "Confederation/transition/authorize", et->helpers[0], et->transcript_hash);
        confederation_test_sign_alternate(secp256k1_confederation_rpd_get(&rpd), 0, evidence_hash, et->signatures[0].signature);
        CHECK(secp256k1_confederation_transition_validate(CTX, &equivalent, &rpd, &ksd, &new_rpd, &equivalent_ksd) == 1);
        CHECK(secp256k1_confederation_transition_conflicts(CTX, &first, &equivalent) == 0);
    }
    {
        secp256k1_confederation_ksd fork_ksd = new_ksd;
        secp256k1_confederation_transition fork = second;
        secp256k1_confederation_transition_mut(&fork)->proposal_session_id[0] ^= 1;
        confederation_test_update_new_state_with_helpers(&fork, secp256k1_confederation_rpd_get(&rpd), &new_rpd, &fork_ksd);
        CHECK(secp256k1_confederation_transition_validate(CTX, &fork, &rpd, &ksd, &new_rpd, &fork_ksd) == 1);
        CHECK(secp256k1_confederation_transition_conflicts(CTX, &first, &fork) == 1);
        CHECK(secp256k1_confederation_transition_conflicts(CTX, &second, &fork) == 1);
    }
}

static void confederation_test_sign_proposals(const secp256k1_confederation_rpd_internal *rpd, secp256k1_confederation_transition_internal *t, const uint32_t *indices, uint32_t count, const unsigned char *params_hash) {
    uint32_t i;
    t->proposal_signature_count = count;
    for (i = 0; i < count; i++) {
        unsigned char evidence_hash[32];
        secp256k1_confederation_role_id role;
        role.group_id = rpd->roles[indices[i]].group_id;
        role.admin_id = rpd->roles[indices[i]].admin_id;
        t->proposal_signatures[i].role = role;
        secp256k1_confederation_transition_evidence_hash(CTX, evidence_hash, "Confederation/outer-enroll/proposal", role, params_hash);
        confederation_test_sign(rpd, indices[i], evidence_hash, t->proposal_signatures[i].signature);
    }
}

/* Countersigning quorum of protocol section 11.1: four groups of four roles
 * with every threshold 2, so three roles in each of three groups suffice. */
static void run_confederation_proposal_quorum_test(void) {
    static secp256k1_confederation_rpd_internal rpd;
    static secp256k1_confederation_transition_internal t;
    static const uint32_t all[16] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
    static const uint32_t quorum[9] = {0, 1, 2, 4, 5, 6, 8, 9, 11};
    static const uint32_t two_groups[8] = {0, 1, 2, 4, 5, 6, 8, 9};
    static const uint32_t thin_groups[12] = {0, 1, 4, 5, 8, 9, 12, 13, 2, 6, 10, 14};
    static const uint32_t unordered[9] = {0, 2, 1, 4, 5, 6, 8, 9, 11};
    static const uint32_t duplicate[10] = {0, 1, 2, 4, 5, 6, 8, 9, 11, 11};
    static const uint32_t no_helper[9] = {1, 2, 3, 4, 5, 6, 8, 9, 11};
    unsigned char params_hash[32];
    uint32_t i;
    memset(&rpd, 0, sizeof(rpd));
    memset(&t, 0, sizeof(t));
    memset(params_hash, 0x5A, sizeof(params_hash));
    rpd.threshold = 2;
    rpd.n_groups = 4;
    for (i = 0; i < 4; i++) {
        rpd.groups[i].group_id = i;
        rpd.groups[i].share_epoch = 1;
        rpd.groups[i].threshold = 2;
        rpd.groups[i].n_roles = 4;
    }
    for (i = 0; i < 16; i++) {
        rpd.roles[i].group_id = i / 4;
        rpd.roles[i].admin_id = i % 4;
        confederation_test_set_host(&rpd, i, 0x3000 + i);
    }
    t.operation = 4;
    t.helper_count = 4;
    t.helpers[0].group_id = 0;
    t.helpers[0].admin_id = 0;
    t.helpers[1].group_id = 0;
    t.helpers[1].admin_id = 1;
    t.helpers[2].group_id = 1;
    t.helpers[2].admin_id = 0;
    t.helpers[3].group_id = 1;
    t.helpers[3].admin_id = 1;

    confederation_test_sign_proposals(&rpd, &t, all, 16, params_hash);
    CHECK(secp256k1_confederation_proposal_signers_valid(CTX, &t, &rpd, params_hash) == 1);
    /* Three roles in each of three groups: one group and one role per group
     * may be absent. */
    confederation_test_sign_proposals(&rpd, &t, quorum, 9, params_hash);
    CHECK(secp256k1_confederation_proposal_signers_valid(CTX, &t, &rpd, params_hash) == 1);
    /* A bad signature, a signature for another hash, and the reshare tag. */
    t.proposal_signatures[3].signature[0] ^= 1;
    CHECK(secp256k1_confederation_proposal_signers_valid(CTX, &t, &rpd, params_hash) == 0);
    t.proposal_signatures[3].signature[0] ^= 1;
    params_hash[0] ^= 1;
    CHECK(secp256k1_confederation_proposal_signers_valid(CTX, &t, &rpd, params_hash) == 0);
    params_hash[0] ^= 1;
    t.operation = 6;
    CHECK(secp256k1_confederation_proposal_signers_valid(CTX, &t, &rpd, params_hash) == 0);
    t.operation = 4;
    CHECK(secp256k1_confederation_proposal_signers_valid(CTX, &t, &rpd, params_hash) == 1);
    /* Only two groups reach three roles. */
    confederation_test_sign_proposals(&rpd, &t, two_groups, 8, params_hash);
    CHECK(secp256k1_confederation_proposal_signers_valid(CTX, &t, &rpd, params_hash) == 0);
    /* Canonical order is required, so twelve signers given out of order fail
     * before they are counted; given in order, two roles per group in all
     * four groups still do not form a quorum. */
    confederation_test_sign_proposals(&rpd, &t, thin_groups, 12, params_hash);
    CHECK(secp256k1_confederation_proposal_signers_valid(CTX, &t, &rpd, params_hash) == 0);
    {
        static const uint32_t thin_sorted[8] = {0, 1, 4, 5, 8, 9, 12, 13};
        confederation_test_sign_proposals(&rpd, &t, thin_sorted, 8, params_hash);
        CHECK(secp256k1_confederation_proposal_signers_valid(CTX, &t, &rpd, params_hash) == 0);
    }
    confederation_test_sign_proposals(&rpd, &t, unordered, 9, params_hash);
    CHECK(secp256k1_confederation_proposal_signers_valid(CTX, &t, &rpd, params_hash) == 0);
    confederation_test_sign_proposals(&rpd, &t, duplicate, 10, params_hash);
    CHECK(secp256k1_confederation_proposal_signers_valid(CTX, &t, &rpd, params_hash) == 0);
    /* Every helper must be among the signers. */
    confederation_test_sign_proposals(&rpd, &t, no_helper, 9, params_hash);
    CHECK(secp256k1_confederation_proposal_signers_valid(CTX, &t, &rpd, params_hash) == 0);
    /* An unknown role and an empty set. */
    confederation_test_sign_proposals(&rpd, &t, quorum, 9, params_hash);
    t.proposal_signatures[8].role.admin_id = 4;
    CHECK(secp256k1_confederation_proposal_signers_valid(CTX, &t, &rpd, params_hash) == 0);
    t.proposal_signature_count = 0;
    CHECK(secp256k1_confederation_proposal_signers_valid(CTX, &t, &rpd, params_hash) == 0);
    t.proposal_signature_count = 17;
    CHECK(secp256k1_confederation_proposal_signers_valid(CTX, &t, &rpd, params_hash) == 0);
}

/* A reshare may remove a role: its old role has no rotation record and its
 * entity is absent from the new roster (protocol section 12). */
static void run_confederation_rotation_removal_test(void) {
    static secp256k1_confederation_rpd_internal old_rpd, new_rpd;
    static secp256k1_confederation_transition_internal t;
    uint32_t i;
    memset(&old_rpd, 0, sizeof(old_rpd));
    memset(&t, 0, sizeof(t));
    old_rpd.threshold = 2;
    old_rpd.n_groups = 4;
    for (i = 0; i < 4; i++) {
        old_rpd.groups[i].group_id = i;
        old_rpd.groups[i].share_epoch = 1;
        old_rpd.groups[i].threshold = 2;
        old_rpd.groups[i].n_roles = 4;
    }
    for (i = 0; i < 16; i++) {
        old_rpd.roles[i].group_id = i / 4;
        old_rpd.roles[i].admin_id = i % 4;
        memset(old_rpd.roles[i].entity_id, (int)(i + 1), 32);
        confederation_test_set_host(&old_rpd, i, 0x3000 + i);
    }
    /* The last role of the last group is removed. */
    new_rpd = old_rpd;
    new_rpd.groups[3].n_roles = 3;
    memset(&new_rpd.roles[15], 0, sizeof(new_rpd.roles[15]));
    for (i = 0; i < 15; i++) {
        confederation_test_set_host(&new_rpd, i, 0x1000 + i + 1);
    }
    t.operation = 6;
    memset(t.old_rpd_hash, 0x11, 32);
    memset(t.proposal_session_id, 0x22, 32);
    t.rotation_count = 15;
    for (i = 0; i < 15; i++) {
        secp256k1_confederation_rotation *rotation = &t.rotations[i];
        unsigned char rotation_hash[32], proof_hash[32];
        rotation->old_role.group_id = old_rpd.roles[i].group_id;
        rotation->old_role.admin_id = old_rpd.roles[i].admin_id;
        rotation->new_role = rotation->old_role;
        memcpy(rotation->old_rpd_hash, t.old_rpd_hash, 32);
        memcpy(rotation->new_host_pubkey, new_rpd.roles[i].host_pubkey, 33);
        memcpy(rotation->session_id, t.proposal_session_id, 32);
        secp256k1_confederation_rotation_hash(CTX, rotation_hash, rotation, t.proposal_session_id);
        confederation_test_sign(&old_rpd, i, rotation_hash, rotation->old_signature);
        secp256k1_confederation_hash_tagged(CTX, "Confederation/reshare/host-proof", rotation_hash, 32, proof_hash);
        confederation_test_sign(&new_rpd, i, proof_hash, rotation->new_signature);
    }
    CHECK(secp256k1_confederation_rotation_records_valid(CTX, &t, &old_rpd, &new_rpd) == 1);
    /* Each rejection branch, reached directly. */
    t.rotations[2].old_signature[0] ^= 1;
    CHECK(secp256k1_confederation_rotation_records_valid(CTX, &t, &old_rpd, &new_rpd) == 0);
    t.rotations[2].old_signature[0] ^= 1;
    t.rotations[2].new_signature[0] ^= 1;
    CHECK(secp256k1_confederation_rotation_records_valid(CTX, &t, &old_rpd, &new_rpd) == 0);
    t.rotations[2].new_signature[0] ^= 1;
    t.rotations[2].new_host_pubkey[5] ^= 1;
    CHECK(secp256k1_confederation_rotation_records_valid(CTX, &t, &old_rpd, &new_rpd) == 0);
    t.rotations[2].new_host_pubkey[5] ^= 1;
    t.rotations[2].old_rpd_hash[0] ^= 1;
    CHECK(secp256k1_confederation_rotation_records_valid(CTX, &t, &old_rpd, &new_rpd) == 0);
    t.rotations[2].old_rpd_hash[0] ^= 1;
    t.rotations[2].session_id[0] ^= 1;
    CHECK(secp256k1_confederation_rotation_records_valid(CTX, &t, &old_rpd, &new_rpd) == 0);
    t.rotations[2].session_id[0] ^= 1;
    CHECK(secp256k1_confederation_rotation_records_valid(CTX, &t, &old_rpd, &new_rpd) == 1);
    /* An entity mismatch between the mapped roles. */
    new_rpd.roles[2].entity_id[0] ^= 1;
    CHECK(secp256k1_confederation_rotation_records_valid(CTX, &t, &old_rpd, &new_rpd) == 0);
    new_rpd.roles[2].entity_id[0] ^= 1;
    /* A continuing entity cannot be dropped by omitting its record. */
    t.rotation_count = 14;
    CHECK(secp256k1_confederation_rotation_records_valid(CTX, &t, &old_rpd, &new_rpd) == 0);
    t.rotation_count = 15;
    /* A sixteenth new role with a fresh key and no record. A brand-new entity
     * is accepted. The removed entity is rejected, because its old role has
     * no record. An entity that already continues is rejected, because it
     * would gain a role without a record. */
    new_rpd.groups[3].n_roles = 4;
    new_rpd.roles[15].group_id = 3;
    new_rpd.roles[15].admin_id = 3;
    confederation_test_set_host(&new_rpd, 15, 0x2000);
    memset(new_rpd.roles[15].entity_id, 0x77, 32);
    CHECK(secp256k1_confederation_rotation_records_valid(CTX, &t, &old_rpd, &new_rpd) == 1);
    memcpy(new_rpd.roles[15].entity_id, old_rpd.roles[15].entity_id, 32);
    CHECK(secp256k1_confederation_rotation_records_valid(CTX, &t, &old_rpd, &new_rpd) == 0);
    memcpy(new_rpd.roles[15].entity_id, old_rpd.roles[0].entity_id, 32);
    CHECK(secp256k1_confederation_rotation_records_valid(CTX, &t, &old_rpd, &new_rpd) == 0);
    new_rpd.groups[3].n_roles = 3;
    memset(&new_rpd.roles[15], 0, sizeof(new_rpd.roles[15]));
    /* A duplicated old role and more records than old roles. */
    {
        secp256k1_confederation_rotation saved = t.rotations[1];
        t.rotations[1] = t.rotations[0];
        CHECK(secp256k1_confederation_rotation_records_valid(CTX, &t, &old_rpd, &new_rpd) == 0);
        t.rotations[1] = saved;
    }
    t.rotation_count = 17;
    CHECK(secp256k1_confederation_rotation_records_valid(CTX, &t, &old_rpd, &new_rpd) == 0);
    t.rotation_count = 15;
    CHECK(secp256k1_confederation_rotation_records_valid(CTX, &t, &old_rpd, &new_rpd) == 1);
}

static void run_confederation_maximum_configuration_test(void) {
    secp256k1_confederation_rpd rpd;
    secp256k1_confederation_ksd ksd;
    secp256k1_confederation_rpd_internal *nr = secp256k1_confederation_rpd_mut(&rpd);
    secp256k1_confederation_ksd_internal *nk = secp256k1_confederation_ksd_mut(&ksd);
    unsigned char hash[32];
    uint32_t g, i, j;
    memset(&rpd, 0, sizeof(rpd));
    memset(&ksd, 0, sizeof(ksd));
    nr->magic = SECP256K1_CONFEDERATION_RPD_STRUCT_MAGIC;
    nr->config_seq = 1;
    nr->outer_epoch = 1;
    nr->threshold = SECP256K1_CONFEDERATION_MAX_GROUPS;
    nr->n_groups = SECP256K1_CONFEDERATION_MAX_GROUPS;
    for (g = 0; g < nr->n_groups; g++) {
        nr->groups[g].group_id = g;
        nr->groups[g].share_epoch = 1;
        nr->groups[g].threshold = 2;
        nr->groups[g].n_roles = 2;
        for (j = 0; j < 2; j++) {
            uint32_t role = 2 * g + j;
            nr->roles[role].group_id = g;
            nr->roles[role].admin_id = j;
            secp256k1_write_be32(nr->roles[role].entity_id + 28, role);
            confederation_test_set_host(nr, role, 0x1000 + role + 1);
        }
    }
    nk->magic = SECP256K1_CONFEDERATION_KSD_STRUCT_MAGIC;
    nk->outer_count = SECP256K1_CONFEDERATION_MAX_OUTER_COEFFICIENTS;
    nk->x = secp256k1_ge_const_g;
    for (i = 0; i < nk->outer_count; i++) {
        nk->outer[i] = secp256k1_ge_const_g;
    }
    for (g = 0; g < nr->n_groups; g++) {
        secp256k1_scalar alpha;
        secp256k1_scalar_set_int(&alpha, g + 1);
        secp256k1_confederation_eval_commitment(&nk->inner[2 * g], nk->outer, nk->outer_count, &alpha);
        nk->inner[2 * g + 1] = secp256k1_ge_const_g;
        for (j = 0; j < 2; j++) {
            secp256k1_scalar beta;
            secp256k1_scalar_set_int(&beta, j + 1);
            secp256k1_confederation_eval_commitment(&nk->pubshares[2 * g + j], &nk->inner[2 * g], 2, &beta);
        }
    }
    CHECK(secp256k1_confederation_rpd_hash(CTX, nk->rpd_hash, &rpd) == 1);
    CHECK(secp256k1_confederation_rpd_serialized_size(CTX, &rpd) == 10208);
    CHECK(secp256k1_confederation_ksd_validate(CTX, &ksd, &rpd) == 1);
    CHECK(secp256k1_confederation_ksd_serialized_size(CTX, &ksd, &rpd) == 10929);
    CHECK(secp256k1_confederation_rpd_hash(CTX, hash, &rpd) == 1);
    CHECK(secp256k1_confederation_ksd_hash(CTX, hash, &ksd, &rpd) == 1);
    {
        secp256k1_confederation_rpd new_rpd = rpd;
        secp256k1_confederation_transition_internal t;
        memset(&t, 0, sizeof(t));
        t.operation = 4;
        t.old_config_seq = 1;
        t.new_config_seq = 2;
        t.old_outer_epoch = 1;
        t.new_outer_epoch = 1;
        t.recipient_count = 1;
        t.recipients[0].group_id = SECP256K1_CONFEDERATION_MAX_GROUPS;
        new_rpd = rpd;
        secp256k1_confederation_rpd_mut(&new_rpd)->config_seq = 2;
        CHECK(secp256k1_confederation_transition_sequence_valid(&t, nr, secp256k1_confederation_rpd_get(&new_rpd)) == 0);
    }
}

static void run_confederation_access_test(void) {
    secp256k1_confederation_rpd rpd;
    secp256k1_confederation_access access;
    CHECK(secp256k1_confederation_rpd_parse(CTX, &rpd, confederation_vec_rpd, sizeof(confederation_vec_rpd)) == 1);
    CHECK(secp256k1_confederation_access_analyze(CTX, &access, &rpd) == 1);
    CHECK(access.min_signers == 4 && access.min_blockers == 4);
    memcpy(secp256k1_confederation_rpd_mut(&rpd)->roles[3].entity_id,
           secp256k1_confederation_rpd_mut(&rpd)->roles[0].entity_id, 32);
    CHECK(secp256k1_confederation_access_analyze(CTX, &access, &rpd) == 1);
    CHECK(access.min_signers == 3 && access.min_blockers == 3);
    memcpy(secp256k1_confederation_rpd_mut(&rpd)->roles[4].entity_id,
           secp256k1_confederation_rpd_mut(&rpd)->roles[1].entity_id, 32);
    CHECK(secp256k1_confederation_access_analyze(CTX, &access, &rpd) == 1);
    CHECK(access.min_signers == 2 && access.min_blockers == 2);
}

static void run_confederation_share_test(void) {
    secp256k1_confederation_rpd rpd, new_rpd;
    secp256k1_confederation_ksd ksd, new_ksd;
    secp256k1_confederation_transition cert;
    secp256k1_confederation_share share, bad_share;
    unsigned char bad_scalar[32];
    unsigned char hostsec[32] = {0};
    CHECK(secp256k1_confederation_rpd_parse(CTX, &rpd, confederation_vec_rpd, sizeof(confederation_vec_rpd)) == 1);
    CHECK(secp256k1_confederation_ksd_parse(CTX, &ksd, confederation_vec_ksd, sizeof(confederation_vec_ksd), &rpd) == 1);
    CHECK(secp256k1_confederation_share_wrap(CTX, &share, 0, 0, confederation_vec_share_0_0, &ksd, &rpd) == 1);
    CHECK(secp256k1_confederation_share_validate(CTX, &share, &ksd, &rpd) == 1);
    memcpy(bad_scalar, confederation_vec_share_0_0, 32);
    bad_scalar[0] ^= 1;
    CHECK(secp256k1_confederation_share_wrap(CTX, &bad_share, 0, 0, bad_scalar, &ksd, &rpd) == 0);
    CHECK(secp256k1_is_zero_array(bad_share.data, sizeof(bad_share.data)) == 1);
    confederation_test_make_enrollment(&rpd, &ksd, &new_rpd, &new_ksd, &cert);
    hostsec[30] = 0x10;
    hostsec[31] = 1;
    CHECK(secp256k1_confederation_share_rebind(CTX, &share, hostsec, &new_ksd, &new_rpd) == 1);
    CHECK(secp256k1_confederation_share_validate(CTX, &share, &new_ksd, &new_rpd) == 1);
    CHECK_ILLEGAL(STATIC_CTX, secp256k1_confederation_share_wrap(STATIC_CTX, &bad_share, 0, 0, confederation_vec_share_0_0, &ksd, &rpd));
    CHECK_ILLEGAL(STATIC_CTX, secp256k1_confederation_share_validate(STATIC_CTX, &share, &ksd, &rpd));
    CHECK_ILLEGAL(STATIC_CTX, secp256k1_confederation_share_rebind(STATIC_CTX, &share, hostsec, &new_ksd, &new_rpd));
    hostsec[31] = 2;
    CHECK(secp256k1_confederation_share_rebind(CTX, &share, hostsec, &new_ksd, &new_rpd) == 0);
    secp256k1_confederation_ksd_mut(&new_ksd)->pubshares[0] = secp256k1_confederation_ksd_get(&new_ksd)->pubshares[1];
    CHECK(secp256k1_confederation_share_rebind(CTX, &share, hostsec, &new_ksd, &new_rpd) == 0);
}

static void run_confederation_recovery_reference_test(void) {
    secp256k1_confederation_rpd rpd;
    secp256k1_confederation_ksd ksd;
    secp256k1_confederation_share share, recovered;
    secp256k1_confederation_recovery recovery, parsed;
    unsigned char hostsec[32] = {0};
    unsigned char encoded[SECP256K1_CONFEDERATION_RECOVERY_SIZE];
    size_t len = sizeof(encoded);
    CHECK(secp256k1_confederation_rpd_parse(CTX, &rpd, confederation_vec_rpd, sizeof(confederation_vec_rpd)) == 1);
    CHECK(secp256k1_confederation_ksd_parse(CTX, &ksd, confederation_vec_ksd, sizeof(confederation_vec_ksd), &rpd) == 1);
    CHECK(secp256k1_confederation_share_wrap(CTX, &share, 0, 0, confederation_vec_share_0_0, &ksd, &rpd) == 1);
    hostsec[30] = 0x10;
    hostsec[31] = 1;
    CHECK(secp256k1_confederation_recovery_issue(CTX, &recovery, &share, hostsec, &ksd, &rpd, 0, confederation_vec_transition_hash, confederation_vec_recovery_nonce) == 1);
    CHECK(secp256k1_confederation_recovery_serialize(CTX, encoded, &len, &recovery) == 1);
    CHECK(len == sizeof(confederation_vec_recovery_package));
    CHECK(secp256k1_memcmp_var(encoded, confederation_vec_recovery_package, len) == 0);
    CHECK(secp256k1_memcmp_var(secp256k1_confederation_recovery_get(&recovery)->tag, confederation_vec_recovery_tag, 32) == 0);
    CHECK(secp256k1_confederation_recovery_parse(CTX, &parsed, confederation_vec_recovery_package, sizeof(confederation_vec_recovery_package), hostsec) == 1);
    CHECK(secp256k1_confederation_recovery_open(CTX, &recovered, &parsed, hostsec, &ksd, &rpd) == 1);
    CHECK(secp256k1_confederation_share_validate(CTX, &recovered, &ksd, &rpd) == 1);
    CHECK(secp256k1_memcmp_var(secp256k1_confederation_share_get(&recovered)->scalar, confederation_vec_share_0_0, 32) == 0);
    hostsec[31] = 2;
    CHECK(secp256k1_confederation_recovery_parse(CTX, &parsed, confederation_vec_recovery_package, sizeof(confederation_vec_recovery_package), hostsec) == 0);
    encoded[SECP256K1_CONFEDERATION_RECOVERY_SIZE - 1] ^= 1;
    hostsec[31] = 1;
    CHECK(secp256k1_confederation_recovery_parse(CTX, &parsed, encoded, len, hostsec) == 0);
    secp256k1_memclear_explicit(&share, sizeof(share));
    secp256k1_memclear_explicit(&recovered, sizeof(recovered));
    secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
}

static void run_confederation_recovery_test(void) {
    secp256k1_confederation_rpd rpd, new_rpd;
    secp256k1_confederation_ksd ksd, new_ksd;
    secp256k1_confederation_share share, recovered;
    secp256k1_confederation_recovery recovery, parsed;
    secp256k1_confederation_transition cert;
    unsigned char hostsec[32] = {0};
    unsigned char transition_hash[32] = {0};
    unsigned char nonce[32] = {0};
    unsigned char encoded[SECP256K1_CONFEDERATION_RECOVERY_SIZE];
    size_t len;

    CHECK(secp256k1_confederation_rpd_parse(CTX, &rpd, confederation_vec_rpd, sizeof(confederation_vec_rpd)) == 1);
    CHECK(secp256k1_confederation_ksd_parse(CTX, &ksd, confederation_vec_ksd, sizeof(confederation_vec_ksd), &rpd) == 1);
    CHECK(secp256k1_confederation_share_wrap(CTX, &share, 0, 0, confederation_vec_share_0_0, &ksd, &rpd) == 1);
    memset(transition_hash, 0x11, sizeof(transition_hash));
    memset(nonce, 0x22, sizeof(nonce));
    hostsec[30] = 0x10;
    hostsec[31] = 1;
    CHECK(secp256k1_confederation_recovery_issue(CTX, &recovery, &share, hostsec, &ksd, &rpd, 1, transition_hash, nonce) == 1);
    CHECK_ILLEGAL(STATIC_CTX, secp256k1_confederation_recovery_issue(STATIC_CTX, &parsed, &share, hostsec, &ksd, &rpd, 1, transition_hash, nonce));
    CHECK(secp256k1_confederation_recovery_serialized_size(CTX, &recovery) == SECP256K1_CONFEDERATION_RECOVERY_SIZE);
    CHECK(secp256k1_confederation_recovery_issue(CTX, &parsed, &share, hostsec, &ksd, &rpd, 8, transition_hash, nonce) == 0);
    CHECK(secp256k1_is_zero_array(parsed.data, sizeof(parsed.data)) == 1);
    memset(transition_hash, 0, sizeof(transition_hash));
    CHECK(secp256k1_confederation_recovery_issue(CTX, &parsed, &share, hostsec, &ksd, &rpd, 1, transition_hash, nonce) == 0);
    memset(transition_hash, 0x11, sizeof(transition_hash));
    CHECK(secp256k1_memcmp_var(secp256k1_confederation_recovery_get(&recovery)->ciphertext, confederation_vec_share_0_0, 32) != 0);
    len = sizeof(encoded);
    CHECK(secp256k1_confederation_recovery_serialize(CTX, encoded, &len, &recovery) == 1);
    CHECK(len == SECP256K1_CONFEDERATION_RECOVERY_SIZE);
    CHECK(secp256k1_confederation_recovery_parse(CTX, &parsed, encoded, len, hostsec) == 1);
    CHECK(secp256k1_confederation_recovery_open(CTX, &recovered, &parsed, hostsec, &ksd, &rpd) == 1);
    CHECK_ILLEGAL(STATIC_CTX, secp256k1_confederation_recovery_open(STATIC_CTX, &recovered, &parsed, hostsec, &ksd, &rpd));
    CHECK(secp256k1_confederation_share_validate(CTX, &recovered, &ksd, &rpd) == 1);
    CHECK(secp256k1_memcmp_var(secp256k1_confederation_share_get(&recovered)->scalar, confederation_vec_share_0_0, 32) == 0);
    CHECK(secp256k1_confederation_recovery_parse(CTX, &parsed, encoded, len + 1, hostsec) == 0);
    CHECK(secp256k1_confederation_recovery_get(&parsed)->magic == 0);
    CHECK(secp256k1_confederation_recovery_serialized_size(CTX, &parsed) == 0);
    hostsec[31] = 2;
    CHECK(secp256k1_confederation_recovery_parse(CTX, &parsed, encoded, len, hostsec) == 0);
    hostsec[31] = 1;
    encoded[SECP256K1_CONFEDERATION_RECOVERY_SIZE - 1] ^= 1;
    CHECK(secp256k1_confederation_recovery_parse(CTX, &parsed, encoded, len, hostsec) == 0);
    encoded[SECP256K1_CONFEDERATION_RECOVERY_SIZE - 1] ^= 1;
    encoded[SECP256K1_CONFEDERATION_RECOVERY_SIZE - 33] ^= 1;
    {
        secp256k1_confederation_recovery_internal tampered = *secp256k1_confederation_recovery_get(&recovery);
        unsigned char enc_key[32], mac_key[32], expected_tag[32];
        tampered.ciphertext[31] ^= 1;
        secp256k1_confederation_recovery_keys(CTX, enc_key, mac_key, hostsec, &tampered);
        secp256k1_confederation_recovery_mac(CTX, expected_tag, &tampered, mac_key);
        CHECK(secp256k1_memcmp_var(expected_tag, tampered.tag, 32) != 0);
    }
    CHECK(secp256k1_confederation_recovery_parse(CTX, &parsed, encoded, len, hostsec) == 0);

    confederation_test_make_enrollment(&rpd, &ksd, &new_rpd, &new_ksd, &cert);
    CHECK(secp256k1_confederation_recovery_open(CTX, &share, &recovery, hostsec, &new_ksd, &new_rpd) == 1);
    CHECK(secp256k1_confederation_share_validate(CTX, &share, &new_ksd, &new_rpd) == 1);
    secp256k1_confederation_ksd_mut(&new_ksd)->pubshares[0] = secp256k1_confederation_ksd_get(&new_ksd)->pubshares[1];
    CHECK(secp256k1_confederation_recovery_open(CTX, &share, &recovery, hostsec, &new_ksd, &new_rpd) == 0);
    CHECK(secp256k1_is_zero_array(share.data, sizeof(share.data)) == 1);
}

static void run_confederation_dkg_record_test(void) {
    secp256k1_confederation_rpd rpd;
    secp256k1_confederation_dkg_record record;
    unsigned char encoded[SECP256K1_CONFEDERATION_DKG_RECORD_MAX_SIZE];
    unsigned char session_seed[32] = {0};
    size_t consumed = 0;
    size_t len;
    size_t record_len;
    CHECK(secp256k1_confederation_rpd_parse(CTX, &rpd, confederation_vec_rpd, sizeof(confederation_vec_rpd)) == 1);
    record_len = secp256k1_confederation_dkg_record_size(secp256k1_confederation_rpd_get(&rpd));
    memcpy(session_seed, confederation_vec_dkg_session_seed, 32);
    CHECK(secp256k1_confederation_dkg_record_parse(&record, &consumed, secp256k1_confederation_rpd_get(&rpd), confederation_vec_dkg_broadcast + 68, record_len) == 1);
    CHECK(consumed == record_len);
    CHECK(secp256k1_confederation_dkg_record_verify(CTX, secp256k1_confederation_rpd_get(&rpd), confederation_vec_rpd_hash, &record, session_seed) == 1);
    len = sizeof(encoded);
    CHECK(secp256k1_confederation_dkg_record_serialize(CTX, encoded, &len, secp256k1_confederation_rpd_get(&rpd), &record, 1) == 1);
    CHECK(len == 382);
    CHECK(secp256k1_memcmp_var(encoded, confederation_vec_dkg_broadcast + 68, len) == 0);
    {
        secp256k1_scalar dealer_scalar;
        unsigned char seed[32] = {0};
        unsigned char label[SECP256K1_CONFEDERATION_DKG_EVALUATION_DIGEST_SIZE] = {0};
        CHECK(secp256k1_confederation_dkg_dealer_scalar(CTX, &dealer_scalar, seed, label, sizeof(label)) == 0);
        CHECK(secp256k1_confederation_dkg_dealer_scalar(CTX, &dealer_scalar, seed, label, sizeof(label) - 32) == 1);
        secp256k1_scalar_clear(&dealer_scalar);
    }
    record.record_signature[0] ^= 1;
    CHECK(secp256k1_confederation_dkg_record_verify(CTX, secp256k1_confederation_rpd_get(&rpd), confederation_vec_rpd_hash, &record, session_seed) == 0);
    record.record_signature[0] ^= 1;
    memset(record.ephemeral_pubnonce, 0, sizeof(record.ephemeral_pubnonce));
    {
        unsigned char hostsec[32] = {0};
        hostsec[30] = 0x10;
        hostsec[31] = 1;
        CHECK(secp256k1_confederation_dkg_record_sign(CTX, &record, secp256k1_confederation_rpd_get(&rpd), confederation_vec_rpd_hash, hostsec, session_seed) == 1);
        CHECK(secp256k1_confederation_dkg_record_verify(CTX, secp256k1_confederation_rpd_get(&rpd), confederation_vec_rpd_hash, &record, session_seed) == 0);
        secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
    }
    {
        secp256k1_scalar ephemeral_sec, pad_a, pad_b, pad_c, pad_d;
        secp256k1_ge ephemeral_pub;
        secp256k1_gej pub_j;
        unsigned char hostsec[32] = {0};
        secp256k1_confederation_role_id sender = {0, 0}, recipient = {0, 1};
        secp256k1_scalar_set_int(&ephemeral_sec, 7);
        secp256k1_ecmult_gen_gej(&CTX->ecmult_gen_ctx, &pub_j, &ephemeral_sec);
        secp256k1_ge_set_gej(&ephemeral_pub, &pub_j);
        hostsec[30] = 0x10;
        hostsec[31] = 2;
        CHECK(secp256k1_confederation_dkg_pad(CTX, &pad_a, secp256k1_confederation_rpd_get(&rpd), confederation_vec_rpd_hash, sender, recipient, &ephemeral_sec, hostsec, &ephemeral_pub, session_seed, 0) == 1);
        CHECK(secp256k1_confederation_dkg_recipient_pad(CTX, &pad_b, secp256k1_confederation_rpd_get(&rpd), confederation_vec_rpd_hash, sender, recipient, &ephemeral_pub, hostsec, session_seed, 0) == 1);
        CHECK(secp256k1_scalar_eq(&pad_a, &pad_b));
        CHECK(secp256k1_confederation_dkg_pad(CTX, &pad_c, secp256k1_confederation_rpd_get(&rpd), confederation_vec_rpd_hash, sender, recipient, &ephemeral_sec, hostsec, &ephemeral_pub, session_seed, 1) == 1);
        CHECK(!secp256k1_scalar_eq(&pad_a, &pad_c));
        CHECK(secp256k1_confederation_dkg_pad(CTX, &pad_c, secp256k1_confederation_rpd_get(&rpd), confederation_vec_rpd_hash, sender, sender, &ephemeral_sec, hostsec, &ephemeral_pub, session_seed, 0) == 1);
        CHECK(secp256k1_confederation_dkg_recipient_pad(CTX, &pad_d, secp256k1_confederation_rpd_get(&rpd), confederation_vec_rpd_hash, sender, sender, &ephemeral_pub, hostsec, session_seed, 0) == 1);
        CHECK(secp256k1_scalar_eq(&pad_c, &pad_d));
        secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
    }
}

static void run_confederation_dkg_participant_test(void) {
    secp256k1_confederation_rpd rpd;
    secp256k1_confederation_dkg_broadcast broadcast;
    secp256k1_confederation_ksd ksd;
    unsigned char records[sizeof(confederation_vec_dkg_broadcast)];
    unsigned char ciphertexts[sizeof(confederation_vec_dkg_ciphertexts)];
    unsigned char broadcast_bytes[sizeof(confederation_vec_dkg_broadcast)];
    unsigned char ksd_bytes[sizeof(confederation_vec_dkg_fixed_ksd)];
    unsigned char shares[9][32];
    size_t record_len, len, ciphertexts_len, i;
    CHECK(secp256k1_confederation_rpd_parse(CTX, &rpd, confederation_vec_rpd, sizeof(confederation_vec_rpd)) == 1);
    record_len = secp256k1_confederation_dkg_record_size(secp256k1_confederation_rpd_get(&rpd));
    for (i = 0; i < 9; i++) {
        secp256k1_confederation_role_id role;
        unsigned char hostsec[32] = {0};
        unsigned char seed[32] = {0};
        role.group_id = (uint32_t)(i / 3);
        role.admin_id = (uint32_t)(i % 3);
        hostsec[30] = 0x10;
        hostsec[31] = (unsigned char)(i + 1);
        seed[0] = 0xD0;
        seed[31] = (unsigned char)(i + 1);
        len = record_len;
        ciphertexts_len = 9 * 32;
        CHECK(secp256k1_confederation_dkg_participant_step1_internal(CTX, records + i * record_len, &len, ciphertexts + i * 9 * 32, &ciphertexts_len, &rpd, role, hostsec, seed, confederation_vec_dkg_session_seed) == 1);
        CHECK(len == record_len);
        CHECK(ciphertexts_len == 9 * 32);
        secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
        secp256k1_memclear_explicit(seed, sizeof(seed));
    }
    CHECK(secp256k1_memcmp_var(ciphertexts, confederation_vec_dkg_fixed_ciphertexts, sizeof(ciphertexts)) == 0);
    len = sizeof(broadcast_bytes);
    CHECK(secp256k1_confederation_dkg_coordinator_step1_internal(CTX, broadcast_bytes, &len, &rpd, confederation_vec_dkg_session_seed, records, 9 * record_len, ciphertexts, sizeof(ciphertexts)) == 1);
    CHECK(len == sizeof(confederation_vec_dkg_fixed_broadcast));
    CHECK(secp256k1_memcmp_var(broadcast_bytes, confederation_vec_dkg_fixed_broadcast, len) == 0);
    CHECK(secp256k1_confederation_dkg_broadcast_parse(&broadcast, secp256k1_confederation_rpd_get(&rpd), broadcast_bytes, len) == 1);
    CHECK(secp256k1_confederation_dkg_derive_ksd_internal(CTX, &ksd, &rpd, &broadcast) == 1);
    len = sizeof(ksd_bytes);
    CHECK(secp256k1_confederation_ksd_serialize(CTX, ksd_bytes, &len, &ksd, &rpd) == 1);
    CHECK(len == sizeof(confederation_vec_dkg_fixed_ksd));
    CHECK(secp256k1_memcmp_var(ksd_bytes, confederation_vec_dkg_fixed_ksd, len) == 0);
    for (i = 0; i < 9; i++) {
        secp256k1_confederation_role_id role;
        unsigned char hostsec[32] = {0};
        role.group_id = (uint32_t)(i / 3);
        role.admin_id = (uint32_t)(i % 3);
        hostsec[30] = 0x10;
        hostsec[31] = (unsigned char)(i + 1);
        CHECK(secp256k1_confederation_dkg_recipient_verify(CTX, shares[i], &rpd, &broadcast, role, records + i * record_len, hostsec) == 1);
        CHECK(secp256k1_memcmp_var(shares[i], confederation_vec_dkg_fixed_shares + i * 32, 32) == 0);
        CHECK(secp256k1_confederation_scalar_matches_pubshare(CTX, secp256k1_confederation_ksd_get(&ksd), i, shares[i]) == 1);
        secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
    }
    {
        uint32_t coordinates[2] = {1, 2};
        secp256k1_scalar at, group_secrets[2], x;
        secp256k1_gej reconstructedj;
        secp256k1_ge reconstructed;
        secp256k1_scalar_set_int(&at, 0);
        secp256k1_scalar_set_int(&x, 0);
        for (i = 0; i < 2; i++) {
            size_t j;
            secp256k1_scalar_set_int(&group_secrets[i], 0);
            for (j = 0; j < 2; j++) {
                secp256k1_scalar lambda, share, term;
                CHECK(secp256k1_confederation_lagrange(&lambda, coordinates, 2, j + 1, &at) == 1);
                CHECK(secp256k1_scalar_set_b32_seckey(&share, shares[i * 3 + j]) == 1);
                secp256k1_scalar_mul(&term, &lambda, &share);
                secp256k1_scalar_add(&group_secrets[i], &group_secrets[i], &term);
                secp256k1_scalar_clear(&share);
            }
            secp256k1_ecmult_gen_gej(&CTX->ecmult_gen_ctx, &reconstructedj, &group_secrets[i]);
            secp256k1_ge_set_gej(&reconstructed, &reconstructedj);
            CHECK(secp256k1_ge_eq_var(&reconstructed, &secp256k1_confederation_ksd_get(&ksd)->inner[i * 2]) == 1);
        }
        for (i = 0; i < 2; i++) {
            secp256k1_scalar lambda, term;
            CHECK(secp256k1_confederation_lagrange(&lambda, coordinates, 2, i + 1, &at) == 1);
            secp256k1_scalar_mul(&term, &lambda, &group_secrets[i]);
            secp256k1_scalar_add(&x, &x, &term);
            secp256k1_scalar_clear(&group_secrets[i]);
        }
        secp256k1_ecmult_gen_gej(&CTX->ecmult_gen_ctx, &reconstructedj, &x);
        secp256k1_ge_set_gej(&reconstructed, &reconstructedj);
        CHECK(secp256k1_ge_eq_var(&reconstructed, &secp256k1_confederation_ksd_get(&ksd)->x) == 1);
        secp256k1_scalar_clear(&x);
    }
    {
        secp256k1_confederation_role_id role0 = {0, 0};
        unsigned char hostsec[32] = {0};
        unsigned char seed[32] = {0};
        hostsec[30] = 0x10;
        hostsec[31] = 2;
        len = record_len;
        ciphertexts_len = 9 * 32;
        CHECK(secp256k1_confederation_dkg_participant_step1_internal(CTX, records, &len, ciphertexts, &ciphertexts_len, &rpd, role0, hostsec, seed, confederation_vec_dkg_session_seed) == 0);
        CHECK(secp256k1_is_zero_array(records, record_len) == 1);
        CHECK(secp256k1_is_zero_array(ciphertexts, 9 * 32) == 1);
        hostsec[31] = 1;
        len = record_len - 1;
        ciphertexts_len = 9 * 32;
        CHECK(secp256k1_confederation_dkg_participant_step1_internal(CTX, records, &len, ciphertexts, &ciphertexts_len, &rpd, role0, hostsec, seed, confederation_vec_dkg_session_seed) == 0);
        CHECK(len == record_len);
        secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
    }
    {
        secp256k1_confederation_role_id role0 = {0, 0};
        unsigned char hostsec[32] = {0};
        unsigned char signature[64], evidence_hash[32];
        hostsec[30] = 0x10;
        hostsec[31] = 1;
        secp256k1_confederation_transition_evidence_hash(CTX, evidence_hash, "Confederation/transition/authorize", role0, confederation_vec_transition_hash);
        CHECK(secp256k1_memcmp_var(evidence_hash, confederation_vec_transition_role0_authorization_hash, 32) == 0);
        CHECK(secp256k1_confederation_transition_evidence_sign(CTX, signature, &rpd, role0, hostsec, confederation_vec_transition_hash, "Confederation/transition/authorize") == 1);
        CHECK(secp256k1_confederation_verify_host_signature(CTX, secp256k1_confederation_rpd_get(&rpd), role0, signature, confederation_vec_transition_hash, "Confederation/transition/authorize") == 1);
        CHECK(secp256k1_confederation_verify_host_signature(CTX, secp256k1_confederation_rpd_get(&rpd), role0, signature, confederation_vec_transition_hash, "Confederation/transition/acknowledge") == 0);
        CHECK(secp256k1_confederation_transition_evidence_sign(CTX, signature, &rpd, role0, hostsec, confederation_vec_transition_hash, "Confederation/transition/acknowledge") == 1);
        CHECK(secp256k1_confederation_verify_host_signature(CTX, secp256k1_confederation_rpd_get(&rpd), role0, signature, confederation_vec_transition_hash, "Confederation/transition/acknowledge") == 1);
        secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
    }
    secp256k1_memclear_explicit(shares, sizeof(shares));
}

static void run_confederation_dkg_ceremony_test(void) {
    secp256k1_confederation_rpd rpd;
    secp256k1_confederation_dkg_broadcast broadcast;
    secp256k1_confederation_ksd ksd;
    unsigned char encoded[sizeof(confederation_vec_dkg_broadcast)];
    unsigned char share[32];
    size_t record_len, len, i;
    static const unsigned char *const expected_shares[9] = {
        confederation_vec_share_0_0, confederation_vec_share_0_1, confederation_vec_share_0_2,
        confederation_vec_share_1_0, confederation_vec_share_1_1, confederation_vec_share_1_2,
        confederation_vec_share_2_0, confederation_vec_share_2_1, confederation_vec_share_2_2
    };
    CHECK(secp256k1_confederation_rpd_parse(CTX, &rpd, confederation_vec_rpd, sizeof(confederation_vec_rpd)) == 1);
    CHECK(secp256k1_confederation_dkg_broadcast_parse(&broadcast, secp256k1_confederation_rpd_get(&rpd), confederation_vec_dkg_broadcast, sizeof(confederation_vec_dkg_broadcast)) == 1);
    record_len = secp256k1_confederation_dkg_record_size(secp256k1_confederation_rpd_get(&rpd));
    len = sizeof(encoded);
    CHECK(secp256k1_confederation_dkg_coordinator_step1_internal(CTX, encoded, &len, &rpd, confederation_vec_dkg_session_seed, confederation_vec_dkg_broadcast + 68, 9 * record_len, confederation_vec_dkg_ciphertexts, sizeof(confederation_vec_dkg_ciphertexts)) == 1);
    CHECK(len == sizeof(confederation_vec_dkg_broadcast));
    CHECK(secp256k1_memcmp_var(encoded, confederation_vec_dkg_broadcast, len) == 0);
    len = 0;
    CHECK(secp256k1_confederation_dkg_coordinator_step1_internal(CTX, encoded, &len, &rpd, confederation_vec_dkg_session_seed, confederation_vec_dkg_broadcast + 68, 9 * record_len, confederation_vec_dkg_ciphertexts, sizeof(confederation_vec_dkg_ciphertexts)) == 0);
    CHECK(len == sizeof(confederation_vec_dkg_broadcast));
    CHECK(secp256k1_confederation_dkg_derive_ksd_internal(CTX, &ksd, &rpd, &broadcast) == 1);
    len = sizeof(encoded);
    CHECK(secp256k1_confederation_ksd_serialize(CTX, encoded, &len, &ksd, &rpd) == 1);
    CHECK(len == sizeof(confederation_vec_ksd));
    CHECK(secp256k1_memcmp_var(encoded, confederation_vec_ksd, len) == 0);
    for (i = 0; i < 9; i++) {
        unsigned char hostsec[32] = {0};
        secp256k1_confederation_role_id role;
        role.group_id = (uint32_t)(i / 3);
        role.admin_id = (uint32_t)(i % 3);
        hostsec[30] = 0x10;
        hostsec[31] = (unsigned char)(i + 1);
        CHECK(secp256k1_confederation_dkg_recipient_verify(CTX, share, &rpd, &broadcast, role, confederation_vec_dkg_broadcast + 68 + i * record_len, hostsec) == 1);
        CHECK(secp256k1_memcmp_var(share, expected_shares[i], 32) == 0);
        secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
    }
    {
        unsigned char hostsec[32] = {0};
        secp256k1_confederation_role_id role0 = {0, 0};
        hostsec[30] = 0x10;
        hostsec[31] = 1;
        CHECK(secp256k1_confederation_dkg_recipient_verify(CTX, share, &rpd, &broadcast, role0, confederation_vec_dkg_broadcast + 68 + record_len, hostsec) == 0);
        CHECK(secp256k1_is_zero_array(share, sizeof(share)) == 1);
        secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
    }
    {
        unsigned char altered[sizeof(confederation_vec_dkg_broadcast)];
        unsigned char altered_ciphertexts[sizeof(confederation_vec_dkg_ciphertexts)];
        secp256k1_confederation_dkg_broadcast altered_broadcast;
        memcpy(altered, confederation_vec_dkg_broadcast, sizeof(altered));
        secp256k1_write_be32(altered + 64, 8);
        CHECK(secp256k1_confederation_dkg_broadcast_parse(&altered_broadcast, secp256k1_confederation_rpd_get(&rpd), altered, sizeof(altered)) == 0);
        memcpy(altered, confederation_vec_dkg_broadcast, sizeof(altered));
        secp256k1_write_be32(altered + 68 + 9 * record_len, 8);
        CHECK(secp256k1_confederation_dkg_broadcast_parse(&altered_broadcast, secp256k1_confederation_rpd_get(&rpd), altered, sizeof(altered)) == 0);
        CHECK(secp256k1_confederation_dkg_broadcast_parse(&altered_broadcast, secp256k1_confederation_rpd_get(&rpd), confederation_vec_dkg_broadcast, sizeof(confederation_vec_dkg_broadcast) - 1) == 0);
        memcpy(altered, confederation_vec_dkg_broadcast, sizeof(altered));
        memcpy(altered + 68 + record_len, confederation_vec_dkg_broadcast + 68, record_len);
        CHECK(secp256k1_confederation_dkg_broadcast_parse(&altered_broadcast, secp256k1_confederation_rpd_get(&rpd), altered, sizeof(altered)) == 1);
        CHECK(secp256k1_confederation_dkg_derive_ksd_internal(CTX, &ksd, &rpd, &altered_broadcast) == 0);
        len = sizeof(encoded);
        CHECK(secp256k1_confederation_dkg_coordinator_step1_internal(CTX, encoded, &len, &rpd, confederation_vec_dkg_session_seed, altered + 68, 9 * record_len, confederation_vec_dkg_ciphertexts, sizeof(confederation_vec_dkg_ciphertexts)) == 0);
        memcpy(altered, confederation_vec_dkg_broadcast, sizeof(altered));
        altered[68 + record_len - 1] ^= 1;
        CHECK(secp256k1_confederation_dkg_broadcast_parse(&altered_broadcast, secp256k1_confederation_rpd_get(&rpd), altered, sizeof(altered)) == 1);
        CHECK(secp256k1_confederation_dkg_derive_ksd_internal(CTX, &ksd, &rpd, &altered_broadcast) == 0);
        memcpy(altered_ciphertexts, confederation_vec_dkg_ciphertexts, sizeof(altered_ciphertexts));
        altered_ciphertexts[0] ^= 1;
        len = sizeof(encoded);
        CHECK(secp256k1_confederation_dkg_coordinator_step1_internal(CTX, encoded, &len, &rpd, confederation_vec_dkg_session_seed, confederation_vec_dkg_broadcast + 68, 9 * record_len, altered_ciphertexts, sizeof(altered_ciphertexts)) == 0);
    }
    {
        unsigned char altered[sizeof(confederation_vec_dkg_broadcast)];
        unsigned char hostsec[32] = {0};
        secp256k1_confederation_dkg_broadcast altered_broadcast;
        secp256k1_confederation_role_id role8 = {2, 2};
        memcpy(altered, confederation_vec_dkg_broadcast, sizeof(altered));
        altered[sizeof(altered) - 1] ^= 1;
        hostsec[30] = 0x10;
        hostsec[31] = 9;
        CHECK(secp256k1_confederation_dkg_broadcast_parse(&altered_broadcast, secp256k1_confederation_rpd_get(&rpd), altered, sizeof(altered)) == 1);
        CHECK(secp256k1_confederation_dkg_recipient_verify(CTX, share, &rpd, &altered_broadcast, role8, confederation_vec_dkg_broadcast + 68 + 8 * record_len, hostsec) == 0);
        CHECK(secp256k1_is_zero_array(share, sizeof(share)) == 1);
        memset(altered + sizeof(altered) - 32, 0xFF, 32);
        CHECK(secp256k1_confederation_dkg_recipient_verify(CTX, share, &rpd, &altered_broadcast, role8, confederation_vec_dkg_broadcast + 68 + 8 * record_len, hostsec) == 0);
        CHECK(secp256k1_is_zero_array(share, sizeof(share)) == 1);
        secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
    }
}

static void run_confederation_dkg_finalization_test(void) {
    secp256k1_confederation_rpd rpd;
    secp256k1_confederation_ksd ksd;
    secp256k1_confederation_transition transition, parsed_transition;
    secp256k1_confederation_signature authorizations[9], acknowledgments[9];
    unsigned char transition_hash[32], encoded[sizeof(confederation_vec_dkg_fixed_transition)];
    size_t len;
    size_t i;
    CHECK(secp256k1_confederation_rpd_parse(CTX, &rpd, confederation_vec_rpd, sizeof(confederation_vec_rpd)) == 1);
    CHECK(secp256k1_confederation_ksd_parse(CTX, &ksd, confederation_vec_dkg_fixed_ksd, sizeof(confederation_vec_dkg_fixed_ksd), &rpd) == 1);
    CHECK(secp256k1_confederation_dkg_genesis_prepare_internal(CTX, &transition, transition_hash, &rpd, &ksd) == 1);
    CHECK(secp256k1_memcmp_var(transition_hash, confederation_vec_dkg_fixed_transition_hash, 32) == 0);
    for (i = 0; i < 9; i++) {
        unsigned char hostsec[32] = {0};
        authorizations[i].role.group_id = (uint32_t)(i / 3);
        authorizations[i].role.admin_id = (uint32_t)(i % 3);
        hostsec[30] = 0x10;
        hostsec[31] = (unsigned char)(i + 1);
        CHECK(secp256k1_confederation_transition_evidence_sign(CTX, authorizations[i].signature, &rpd, authorizations[i].role, hostsec, transition_hash, "Confederation/transition/authorize") == 1);
        secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
    }
    CHECK(secp256k1_confederation_dkg_verify_authorizations(CTX, &transition, &rpd, authorizations, 9) == 1);
    CHECK(secp256k1_confederation_dkg_verify_authorizations(CTX, &transition, &rpd, authorizations, 8) == 0);
    CHECK(secp256k1_confederation_dkg_coordinator_finalize_internal(CTX, &transition, &rpd, &ksd, authorizations, 9, acknowledgments, 0) == 0);
    for (i = 0; i < 9; i++) {
        unsigned char hostsec[32] = {0};
        acknowledgments[i].role = authorizations[i].role;
        hostsec[30] = 0x10;
        hostsec[31] = (unsigned char)(i + 1);
        CHECK(secp256k1_confederation_transition_evidence_sign(CTX, acknowledgments[i].signature, &rpd, acknowledgments[i].role, hostsec, transition_hash, "Confederation/transition/acknowledge") == 1);
        secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
    }
    authorizations[4].signature[0] ^= 1;
    CHECK(secp256k1_confederation_dkg_verify_authorizations(CTX, &transition, &rpd, authorizations, 9) == 0);
    CHECK(secp256k1_confederation_dkg_coordinator_finalize_internal(CTX, &transition, &rpd, &ksd, authorizations, 9, acknowledgments, 9) == 0);
    authorizations[4].signature[0] ^= 1;
    acknowledgments[7].signature[0] ^= 1;
    CHECK(secp256k1_confederation_dkg_coordinator_finalize_internal(CTX, &transition, &rpd, &ksd, authorizations, 9, acknowledgments, 9) == 0);
    acknowledgments[7].signature[0] ^= 1;
    {
        secp256k1_confederation_share share;
        secp256k1_confederation_recovery recovery;
        secp256k1_confederation_role_id role = {0, 0};
        unsigned char hostsec[32] = {0};
        hostsec[30] = 0x10;
        hostsec[31] = 1;
        CHECK(secp256k1_confederation_dkg_participant_finalize_internal(CTX, &share, &recovery, &transition, &rpd, &ksd, role, confederation_vec_dkg_fixed_shares, hostsec, confederation_vec_dkg_fixed_recovery_nonce) == 0);
        CHECK(secp256k1_is_zero_array(share.data, sizeof(share.data)) == 1);
        CHECK(secp256k1_is_zero_array(recovery.data, sizeof(recovery.data)) == 1);
        secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
    }
    CHECK(secp256k1_confederation_dkg_coordinator_finalize_internal(CTX, &transition, &rpd, &ksd, authorizations, 9, acknowledgments, 9) == 1);
    CHECK(secp256k1_confederation_transition_validate(CTX, &transition, NULL, NULL, &rpd, &ksd) == 1);
    len = sizeof(encoded);
    CHECK(secp256k1_confederation_transition_serialize(CTX, encoded, &len, &transition, NULL, NULL, &rpd, &ksd) == 1);
    CHECK(len == sizeof(confederation_vec_dkg_fixed_transition));
    CHECK(secp256k1_memcmp_var(encoded, confederation_vec_dkg_fixed_transition, len) == 0);
    CHECK(secp256k1_confederation_transition_parse(CTX, &parsed_transition, encoded, len, NULL, NULL, &rpd, &ksd) == 1);
    for (i = 0; i < 9; i++) {
        secp256k1_confederation_share share, recovered;
        secp256k1_confederation_recovery recovery;
        secp256k1_confederation_role_id role;
        unsigned char hostsec[32] = {0};
        unsigned char nonce[32] = {0};
        role.group_id = (uint32_t)(i / 3);
        role.admin_id = (uint32_t)(i % 3);
        hostsec[30] = 0x10;
        hostsec[31] = (unsigned char)(i + 1);
        nonce[0] = 0x42;
        nonce[31] = (unsigned char)(i + 1);
        CHECK(secp256k1_confederation_dkg_participant_finalize_internal(CTX, &share, &recovery, &parsed_transition, &rpd, &ksd, role, confederation_vec_dkg_fixed_shares + i * 32, hostsec, nonce) == 1);
        CHECK(secp256k1_confederation_share_validate(CTX, &share, &ksd, &rpd) == 1);
        CHECK(secp256k1_confederation_recovery_open(CTX, &recovered, &recovery, hostsec, &ksd, &rpd) == 1);
        CHECK(secp256k1_memcmp_var(secp256k1_confederation_share_get(&share)->scalar, confederation_vec_dkg_fixed_shares + i * 32, 32) == 0);
        CHECK(secp256k1_memcmp_var(secp256k1_confederation_share_get(&recovered)->scalar, confederation_vec_dkg_fixed_shares + i * 32, 32) == 0);
        if (i == 0) {
            unsigned char recovery_encoded[SECP256K1_CONFEDERATION_RECOVERY_SIZE];
            size_t recovery_len = sizeof(recovery_encoded);
            CHECK(secp256k1_confederation_recovery_serialize(CTX, recovery_encoded, &recovery_len, &recovery) == 1);
            CHECK(recovery_len == sizeof(confederation_vec_dkg_fixed_recovery));
            CHECK(secp256k1_memcmp_var(recovery_encoded, confederation_vec_dkg_fixed_recovery, recovery_len) == 0);
        }
        secp256k1_memclear_explicit(&share, sizeof(share));
        secp256k1_memclear_explicit(&recovered, sizeof(recovered));
        secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
    }
    {
        secp256k1_confederation_share share;
        secp256k1_confederation_recovery recovery;
        secp256k1_confederation_role_id role = {0, 0};
        unsigned char hostsec[32] = {0};
        unsigned char bad_share[32];
        memcpy(bad_share, confederation_vec_dkg_fixed_shares, 32);
        bad_share[0] ^= 1;
        hostsec[30] = 0x10;
        hostsec[31] = 1;
        CHECK(secp256k1_confederation_dkg_participant_finalize_internal(CTX, &share, &recovery, &parsed_transition, &rpd, &ksd, role, bad_share, hostsec, confederation_vec_dkg_fixed_recovery_nonce) == 0);
        CHECK(secp256k1_is_zero_array(share.data, sizeof(share.data)) == 1);
        CHECK(secp256k1_is_zero_array(recovery.data, sizeof(recovery.data)) == 1);
        secp256k1_memclear_explicit(bad_share, sizeof(bad_share));
        secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
    }
}

static void run_confederation_dkg_investigation_test(void) {
    secp256k1_confederation_rpd rpd;
    secp256k1_confederation_dkg_broadcast broadcast;
    secp256k1_confederation_fault_code fault;
    uint32_t fault_index;
    size_t record_len, response_len = sizeof(confederation_vec_dkg_investigation_response);
    unsigned char responses[9 * sizeof(confederation_vec_dkg_investigation_response)];
    unsigned char hostsec[32] = {0};
    secp256k1_confederation_role_id recipient = {0, 0};
    size_t i;
    CHECK(secp256k1_confederation_rpd_parse(CTX, &rpd, confederation_vec_rpd, sizeof(confederation_vec_rpd)) == 1);
    CHECK(secp256k1_confederation_dkg_broadcast_parse(&broadcast, secp256k1_confederation_rpd_get(&rpd), confederation_vec_dkg_broadcast, sizeof(confederation_vec_dkg_broadcast)) == 1);
    record_len = secp256k1_confederation_dkg_record_size(secp256k1_confederation_rpd_get(&rpd));
    for (i = 0; i < 9; i++) {
        secp256k1_confederation_role_id dealer;
        size_t len = response_len;
        dealer.group_id = (uint32_t)(i / 3);
        dealer.admin_id = (uint32_t)(i % 3);
        CHECK(secp256k1_confederation_dkg_investigation_response_internal(CTX, responses + i * response_len, &len, &rpd, confederation_vec_dkg_session_seed, dealer, confederation_vec_dkg_ciphertexts + i * 9 * 32, 9 * 32) == 1);
        CHECK(len == response_len);
    }
    CHECK(secp256k1_memcmp_var(responses + 3 * response_len, confederation_vec_dkg_investigation_response, response_len) == 0);
    hostsec[30] = 0x10;
    hostsec[31] = 1;
    CHECK(secp256k1_confederation_dkg_investigate_internal(CTX, &fault, &fault_index, &rpd, &broadcast, recipient, hostsec, responses, sizeof(responses)) == 1);
    CHECK(fault == SECP256K1_CONFEDERATION_FAULT_NONE);
    CHECK(fault_index == SECP256K1_CONFEDERATION_NO_SPECIFIC_ROLE);
    responses[0] ^= 1;
    CHECK(secp256k1_confederation_dkg_investigate_internal(CTX, &fault, &fault_index, &rpd, &broadcast, recipient, hostsec, responses, sizeof(responses)) == 0);
    CHECK(fault == SECP256K1_CONFEDERATION_FAULT_UNKNOWN);
    responses[0] ^= 1;
    {
        unsigned char altered_responses[sizeof(responses)];
        unsigned char altered_ciphertexts[sizeof(confederation_vec_dkg_ciphertexts)];
        secp256k1_confederation_role_id dealer = {1, 0};
        size_t len = response_len;
        memcpy(altered_responses, responses, sizeof(altered_responses));
        memcpy(altered_ciphertexts, confederation_vec_dkg_ciphertexts, sizeof(altered_ciphertexts));
        altered_ciphertexts[3 * 9 * 32] ^= 1;
        CHECK(secp256k1_confederation_dkg_investigation_response_internal(CTX, altered_responses + 3 * response_len, &len, &rpd, confederation_vec_dkg_session_seed, dealer, altered_ciphertexts + 3 * 9 * 32, 9 * 32) == 1);
        CHECK(secp256k1_confederation_dkg_investigate_internal(CTX, &fault, &fault_index, &rpd, &broadcast, recipient, hostsec, altered_responses, sizeof(altered_responses)) == 1);
        CHECK(fault == SECP256K1_CONFEDERATION_FAULT_COORDINATOR);
        CHECK(fault_index == SECP256K1_CONFEDERATION_NO_SPECIFIC_ROLE);
        {
            unsigned char altered_broadcast[sizeof(confederation_vec_dkg_broadcast)];
            secp256k1_confederation_dkg_broadcast altered;
            secp256k1_confederation_dkg_record record;
            size_t consumed = 0;
            unsigned char dealer_host[32] = {0};
            memcpy(altered_broadcast, confederation_vec_dkg_broadcast, sizeof(altered_broadcast));
            CHECK(secp256k1_confederation_dkg_record_parse(&record, &consumed, secp256k1_confederation_rpd_get(&rpd), altered_broadcast + 68 + 3 * record_len, record_len) == 1);
            secp256k1_confederation_dkg_evaluation_digest(CTX, record.evaluation_digest, confederation_vec_rpd_hash, confederation_vec_dkg_session_seed, dealer, altered_ciphertexts + 3 * 9 * 32, 9);
            dealer_host[30] = 0x10;
            dealer_host[31] = 4;
            CHECK(secp256k1_confederation_dkg_record_sign(CTX, &record, secp256k1_confederation_rpd_get(&rpd), confederation_vec_rpd_hash, dealer_host, confederation_vec_dkg_session_seed) == 1);
            len = record_len;
            CHECK(secp256k1_confederation_dkg_record_serialize(CTX, altered_broadcast + 68 + 3 * record_len, &len, secp256k1_confederation_rpd_get(&rpd), &record, 1) == 1);
            CHECK(secp256k1_confederation_dkg_broadcast_parse(&altered, secp256k1_confederation_rpd_get(&rpd), altered_broadcast, sizeof(altered_broadcast)) == 1);
            CHECK(secp256k1_confederation_dkg_investigate_internal(CTX, &fault, &fault_index, &rpd, &altered, recipient, hostsec, altered_responses, sizeof(altered_responses)) == 1);
            CHECK(fault == SECP256K1_CONFEDERATION_FAULT_ROLE);
            CHECK(fault_index == 3);
            secp256k1_memclear_explicit(dealer_host, sizeof(dealer_host));
        }
    }
    {
        unsigned char altered_broadcast[sizeof(confederation_vec_dkg_broadcast)];
        secp256k1_confederation_dkg_broadcast altered;
        memcpy(altered_broadcast, confederation_vec_dkg_broadcast, sizeof(altered_broadcast));
        altered_broadcast[68 + 9 * record_len + 4 + 31] ^= 1;
        CHECK(secp256k1_confederation_dkg_broadcast_parse(&altered, secp256k1_confederation_rpd_get(&rpd), altered_broadcast, sizeof(altered_broadcast)) == 1);
        CHECK(secp256k1_confederation_dkg_investigate_internal(CTX, &fault, &fault_index, &rpd, &altered, recipient, hostsec, responses, sizeof(responses)) == 1);
        CHECK(fault == SECP256K1_CONFEDERATION_FAULT_COORDINATOR);
    }
    secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
}

static void run_confederation_sign_session_test(void) {
    secp256k1_confederation_rpd rpd;
    secp256k1_confederation_ksd ksd;
    secp256k1_confederation_sign_session_internal session;
    unsigned char d_sign[SECP256K1_CONFEDERATION_MAX_D_SIGN_SIZE];
    unsigned char transcript[SECP256K1_CONFEDERATION_MAX_NONCE_TRANSCRIPT_SIZE];
    unsigned char certificate[SECP256K1_CONFEDERATION_MAX_CONFIRMATION_SIZE];
    size_t d_sign_len = sizeof(d_sign);
    size_t transcript_len, certificate_len;
    static const uint32_t groups[2] = {0, 1};
    static const uint32_t counts[2] = {2, 2};
    static const uint32_t admins[4] = {0, 1, 0, 2};
    static const uint32_t selected_roles[4] = {0, 1, 3, 5};
    static const unsigned char *const shares[9] = {
        confederation_vec_share_0_0, confederation_vec_share_0_1, confederation_vec_share_0_2,
        confederation_vec_share_1_0, confederation_vec_share_1_1, confederation_vec_share_1_2,
        confederation_vec_share_2_0, confederation_vec_share_2_1, confederation_vec_share_2_2
    };
    CHECK(secp256k1_confederation_rpd_parse(CTX, &rpd, confederation_vec_rpd, sizeof(confederation_vec_rpd)) == 1);
    CHECK(secp256k1_confederation_ksd_parse(CTX, &ksd, confederation_vec_ksd, sizeof(confederation_vec_ksd), &rpd) == 1);
    CHECK(secp256k1_confederation_sign_session_init_internal(CTX, &session, d_sign, &d_sign_len, &rpd, &ksd, confederation_vec_signing_session_id, groups, 2, counts, admins, 4, confederation_vec_signing_tweak_sequence, sizeof(confederation_vec_signing_tweak_sequence)) == 1);
    CHECK(d_sign_len == sizeof(confederation_vec_d_sign));
    CHECK(secp256k1_memcmp_var(d_sign, confederation_vec_d_sign, d_sign_len) == 0);
    {
        secp256k1_ge q = session.tweak.pk;
        unsigned char q33[33];
        secp256k1_eckey_pubkey_serialize33(&q, q33);
        CHECK(secp256k1_memcmp_var(q33, confederation_vec_tweaked_q, 33) == 0);
    }
    {
        secp256k1_ge nonces[8];
        secp256k1_frost_pubnonce pubnonces[4];
        const secp256k1_frost_pubnonce *pubnonce_ptrs[4];
        size_t i;
        CHECK(secp256k1_confederation_nonce_transcript_parse(CTX, nonces, &session, confederation_vec_nonce_transcript, sizeof(confederation_vec_nonce_transcript)) == 1);
        for (i = 0; i < 4; i++) {
            secp256k1_frost_pubnonce_save(&pubnonces[i], &nonces[2 * i]);
            pubnonce_ptrs[i] = &pubnonces[i];
        }
        transcript_len = sizeof(transcript);
        CHECK(secp256k1_confederation_nonce_transcript_write_internal(CTX, transcript, &transcript_len, &session, pubnonce_ptrs) == 1);
        CHECK(transcript_len == sizeof(confederation_vec_nonce_transcript));
        CHECK(secp256k1_memcmp_var(transcript, confederation_vec_nonce_transcript, transcript_len) == 0);
    }
    CHECK(secp256k1_confederation_confirmation_verify_internal(CTX, &session, &rpd, &ksd, d_sign, d_sign_len, confederation_vec_nonce_transcript, sizeof(confederation_vec_nonce_transcript), confederation_vec_message, confederation_vec_confirmation_certificate, sizeof(confederation_vec_confirmation_certificate)) == 1);
    memcpy(certificate, confederation_vec_confirmation_certificate, sizeof(confederation_vec_confirmation_certificate));
    certificate[8] ^= 1;
    CHECK(secp256k1_confederation_confirmation_verify_internal(CTX, &session, &rpd, &ksd, d_sign, d_sign_len, confederation_vec_nonce_transcript, sizeof(confederation_vec_nonce_transcript), confederation_vec_message, certificate, sizeof(confederation_vec_confirmation_certificate)) == 0);
    memcpy(certificate, confederation_vec_confirmation_certificate, sizeof(confederation_vec_confirmation_certificate));
    memcpy(certificate + 44 + 72, certificate + 44, 72);
    CHECK(secp256k1_confederation_confirmation_verify_internal(CTX, &session, &rpd, &ksd, d_sign, d_sign_len, confederation_vec_nonce_transcript, sizeof(confederation_vec_nonce_transcript), confederation_vec_message, certificate, sizeof(confederation_vec_confirmation_certificate)) == 0);
    {
        unsigned char message[32];
        memcpy(message, confederation_vec_message, 32);
        message[0] ^= 1;
        CHECK(secp256k1_confederation_confirmation_verify_internal(CTX, &session, &rpd, &ksd, d_sign, d_sign_len, confederation_vec_nonce_transcript, sizeof(confederation_vec_nonce_transcript), message, confederation_vec_confirmation_certificate, sizeof(confederation_vec_confirmation_certificate)) == 0);
    }
    {
        secp256k1_confederation_signer_internal signers[4];
        secp256k1_confederation_share share_objects[4];
        const secp256k1_frost_pubnonce *pubnonce_ptrs[4];
        const unsigned char *signatures[4];
        size_t i;
        memset(signers, 0, sizeof(signers));
        for (i = 0; i < 4; i++) {
            secp256k1_confederation_role_id role;
            unsigned char randomness[32] = {0};
            role.group_id = secp256k1_confederation_rpd_get(&rpd)->roles[selected_roles[i]].group_id;
            role.admin_id = secp256k1_confederation_rpd_get(&rpd)->roles[selected_roles[i]].admin_id;
            CHECK(secp256k1_confederation_share_wrap(CTX, &share_objects[i], role.group_id, role.admin_id, shares[selected_roles[i]], &ksd, &rpd) == 1);
            randomness[0] = (unsigned char)(0xA0 + i);
            randomness[31] = (unsigned char)(i + 1);
            CHECK(secp256k1_confederation_signer_nonce_gen_internal(CTX, &signers[i], &session, &rpd, &ksd, &share_objects[i], d_sign, d_sign_len, randomness) == 1);
            CHECK(secp256k1_is_zero_array(randomness, sizeof(randomness)) == 1);
            CHECK(signers[i].state == SECP256K1_CONFEDERATION_SIGNER_ISSUED);
            pubnonce_ptrs[i] = &signers[i].pubnonce;
            signatures[i] = signers[i].confirmation_signature;
        }
        transcript_len = sizeof(transcript);
        CHECK(secp256k1_confederation_nonce_transcript_write_internal(CTX, transcript, &transcript_len, &session, pubnonce_ptrs) == 1);
        for (i = 0; i < 4; i++) {
            unsigned char hostsec[32] = {0};
            hostsec[30] = 0x10;
            hostsec[31] = (unsigned char)(selected_roles[i] + 1);
            CHECK(secp256k1_confederation_signer_confirm_internal(CTX, &signers[i], &session, &rpd, &ksd, d_sign, d_sign_len, transcript, transcript_len, confederation_vec_message, hostsec) == 1);
            CHECK(signers[i].state == SECP256K1_CONFEDERATION_SIGNER_CONFIRMED);
            secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
        }
        certificate_len = sizeof(certificate);
        CHECK(secp256k1_confederation_confirmation_certificate_write_internal(CTX, certificate, &certificate_len, &session, d_sign, d_sign_len, transcript, transcript_len, confederation_vec_message, signatures) == 1);
        CHECK(secp256k1_confederation_confirmation_verify_internal(CTX, &session, &rpd, &ksd, d_sign, d_sign_len, transcript, transcript_len, confederation_vec_message, certificate, certificate_len) == 1);
        CHECK(secp256k1_confederation_confirmation_verify_internal(CTX, &session, &rpd, &ksd, d_sign, d_sign_len, transcript, transcript_len, confederation_vec_message, certificate, certificate_len) == 1);
        certificate[certificate_len - 1] ^= 1;
        CHECK(secp256k1_confederation_confirmation_verify_internal(CTX, &session, &rpd, &ksd, d_sign, d_sign_len, transcript, transcript_len, confederation_vec_message, certificate, certificate_len) == 0);
        certificate[certificate_len - 1] ^= 1;
        {
            unsigned char hostsec[32] = {0};
            unsigned char randomness[32] = {0};
            hostsec[30] = 0x10;
            hostsec[31] = 1;
            CHECK(secp256k1_confederation_signer_confirm_internal(CTX, &signers[0], &session, &rpd, &ksd, d_sign, d_sign_len, transcript, transcript_len, confederation_vec_message, hostsec) == 0);
            CHECK(signers[0].magic == 0);
            CHECK(secp256k1_confederation_signer_nonce_gen_internal(CTX, &signers[1], &session, &rpd, &ksd, &share_objects[1], d_sign, d_sign_len, randomness) == 0);
            CHECK(signers[1].magic == 0);
            secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
        }
        for (i = 0; i < 4; i++) {
            secp256k1_confederation_signer_abort_internal(&signers[i]);
            secp256k1_memclear_explicit(&share_objects[i], sizeof(share_objects[i]));
        }
    }
}

static void confederation_test_signer_inject(secp256k1_confederation_signer_internal *signer, const secp256k1_confederation_sign_session_internal *session, uint32_t role_index, const unsigned char *nonce64, const unsigned char *confirmation_hash32, int confirmed) {
    secp256k1_scalar k[2];
    secp256k1_gej pubj[2];
    secp256k1_ge pub[2];
    memset(signer, 0, sizeof(*signer));
    signer->magic = SECP256K1_CONFEDERATION_SIGNER_MAGIC;
    signer->state = confirmed ? SECP256K1_CONFEDERATION_SIGNER_CONFIRMED : SECP256K1_CONFEDERATION_SIGNER_ISSUED;
    signer->role_index = role_index;
    memcpy(signer->d_sign_hash, session->d_sign_hash, 32);
    if (confirmation_hash32 != NULL) {
        memcpy(signer->confirmation_hash, confirmation_hash32, 32);
    }
    CHECK(secp256k1_scalar_set_b32_seckey(&k[0], nonce64) == 1);
    CHECK(secp256k1_scalar_set_b32_seckey(&k[1], nonce64 + 32) == 1);
    secp256k1_frost_secnonce_save(&signer->secnonce, k);
    secp256k1_ecmult_gen_gej(&CTX->ecmult_gen_ctx, &pubj[0], &k[0]);
    secp256k1_ecmult_gen_gej(&CTX->ecmult_gen_ctx, &pubj[1], &k[1]);
    secp256k1_ge_set_gej(&pub[0], &pubj[0]);
    secp256k1_ge_set_gej(&pub[1], &pubj[1]);
    secp256k1_frost_pubnonce_save(&signer->pubnonce, pub);
    secp256k1_scalar_clear(&k[0]);
    secp256k1_scalar_clear(&k[1]);
}

static void run_confederation_sign_partial_test(void) {
    secp256k1_confederation_rpd rpd;
    secp256k1_confederation_ksd ksd;
    secp256k1_confederation_sign_session_internal session;
    secp256k1_confederation_signer_internal signers[4];
    secp256k1_confederation_share share_objects[4];
    secp256k1_frost_partial_sig partials[4];
    secp256k1_confederation_group_partial group_partials[2];
    unsigned char d_sign[SECP256K1_CONFEDERATION_MAX_D_SIGN_SIZE];
    unsigned char signature[64];
    size_t d_sign_len = sizeof(d_sign);
    static const uint32_t groups[2] = {0, 1};
    static const uint32_t counts[2] = {2, 2};
    static const uint32_t admins[4] = {0, 1, 0, 2};
    static const uint32_t selected_roles[4] = {0, 1, 3, 5};
    static const unsigned char *const shares[9] = {
        confederation_vec_share_0_0, confederation_vec_share_0_1, confederation_vec_share_0_2,
        confederation_vec_share_1_0, confederation_vec_share_1_1, confederation_vec_share_1_2,
        confederation_vec_share_2_0, confederation_vec_share_2_1, confederation_vec_share_2_2
    };
    static const unsigned char *const expected_partials[4] = {
        confederation_vec_partial_0_0, confederation_vec_partial_0_1,
        confederation_vec_partial_1_0, confederation_vec_partial_1_2
    };
    size_t i;
    CHECK(secp256k1_confederation_rpd_parse(CTX, &rpd, confederation_vec_rpd, sizeof(confederation_vec_rpd)) == 1);
    CHECK(secp256k1_confederation_ksd_parse(CTX, &ksd, confederation_vec_ksd, sizeof(confederation_vec_ksd), &rpd) == 1);
    CHECK(secp256k1_confederation_sign_session_init_internal(CTX, &session, d_sign, &d_sign_len, &rpd, &ksd, confederation_vec_signing_session_id, groups, 2, counts, admins, 4, confederation_vec_signing_tweak_sequence, sizeof(confederation_vec_signing_tweak_sequence)) == 1);
    CHECK(secp256k1_memcmp_var(d_sign, confederation_vec_d_sign, d_sign_len) == 0);
    {
        secp256k1_confederation_sign_values values;
        unsigned char scalar32[32];
        CHECK(secp256k1_confederation_sign_compute_values(CTX, &values, &session, &rpd, &ksd, d_sign, d_sign_len, confederation_vec_nonce_transcript, sizeof(confederation_vec_nonce_transcript), confederation_vec_message) == 1);
        secp256k1_scalar_get_b32(scalar32, &values.frost.noncecoef);
        CHECK(secp256k1_memcmp_var(scalar32, confederation_vec_b, 32) == 0);
        secp256k1_scalar_get_b32(scalar32, &values.frost.challenge);
        CHECK(secp256k1_memcmp_var(scalar32, confederation_vec_e, 32) == 0);
        CHECK(values.frost.fin_nonce_parity == (confederation_vec_rho == -1));
        {
            secp256k1_scalar product, outer, expected;
            CHECK(secp256k1_confederation_sign_coefficients(&product, &outer, &session, 0) == 1);
            secp256k1_scalar_set_int(&expected, 2);
            CHECK(secp256k1_scalar_eq(&outer, &expected) == 1);
            secp256k1_scalar_set_int(&expected, 4);
            CHECK(secp256k1_scalar_eq(&product, &expected) == 1);
        }
    }
    for (i = 0; i < 4; i++) {
        secp256k1_confederation_role_id role;
        role.group_id = secp256k1_confederation_rpd_get(&rpd)->roles[selected_roles[i]].group_id;
        role.admin_id = secp256k1_confederation_rpd_get(&rpd)->roles[selected_roles[i]].admin_id;
        CHECK(secp256k1_confederation_share_wrap(CTX, &share_objects[i], role.group_id, role.admin_id, shares[selected_roles[i]], &ksd, &rpd) == 1);
        confederation_test_signer_inject(&signers[i], &session, selected_roles[i], confederation_vec_signing_nonce_scalars + 64 * i, confederation_vec_confirmation_hash, 1);
        CHECK(secp256k1_confederation_signer_partial_internal(CTX, &partials[i], &signers[i], &session, &rpd, &ksd, &share_objects[i], d_sign, d_sign_len, confederation_vec_nonce_transcript, sizeof(confederation_vec_nonce_transcript), confederation_vec_message, confederation_vec_confirmation_certificate, sizeof(confederation_vec_confirmation_certificate)) == 1);
        CHECK(signers[i].magic == 0);
        {
            unsigned char encoded[32];
            CHECK(secp256k1_frost_partial_sig_serialize(CTX, encoded, &partials[i]) == 1);
            CHECK(secp256k1_memcmp_var(encoded, expected_partials[i], 32) == 0);
        }
        CHECK(secp256k1_confederation_member_partial_verify_internal(CTX, &partials[i], &session, &rpd, &ksd, d_sign, d_sign_len, confederation_vec_nonce_transcript, sizeof(confederation_vec_nonce_transcript), confederation_vec_message, confederation_vec_confirmation_certificate, sizeof(confederation_vec_confirmation_certificate), i) == 1);
        CHECK(secp256k1_confederation_member_partial_verify_internal(CTX, &partials[i], &session, &rpd, &ksd, d_sign, d_sign_len, confederation_vec_nonce_transcript, sizeof(confederation_vec_nonce_transcript), confederation_vec_message, confederation_vec_confirmation_certificate, 0, i) == 0);
        {
            secp256k1_frost_partial_sig discarded;
            CHECK(secp256k1_confederation_signer_partial_internal(CTX, &discarded, &signers[i], &session, &rpd, &ksd, &share_objects[i], d_sign, d_sign_len, confederation_vec_nonce_transcript, sizeof(confederation_vec_nonce_transcript), confederation_vec_message, confederation_vec_confirmation_certificate, sizeof(confederation_vec_confirmation_certificate)) == 0);
        }
    }
    {
        const secp256k1_frost_partial_sig *group0[2];
        const secp256k1_frost_partial_sig *group1[2];
        group0[0] = &partials[0];
        group0[1] = &partials[1];
        group1[0] = &partials[2];
        group1[1] = &partials[3];
        CHECK(secp256k1_confederation_group_partial_aggregate_internal(CTX, &group_partials[0], &session, &rpd, &ksd, d_sign, d_sign_len, confederation_vec_nonce_transcript, sizeof(confederation_vec_nonce_transcript), confederation_vec_message, confederation_vec_confirmation_certificate, sizeof(confederation_vec_confirmation_certificate), 0, group0) == 1);
        CHECK(secp256k1_confederation_group_partial_aggregate_internal(CTX, &group_partials[1], &session, &rpd, &ksd, d_sign, d_sign_len, confederation_vec_nonce_transcript, sizeof(confederation_vec_nonce_transcript), confederation_vec_message, confederation_vec_confirmation_certificate, sizeof(confederation_vec_confirmation_certificate), 1, group1) == 1);
        CHECK(secp256k1_memcmp_var(group_partials[0].scalar, confederation_vec_group_partial_0, 32) == 0);
        CHECK(secp256k1_memcmp_var(group_partials[1].scalar, confederation_vec_group_partial_1, 32) == 0);
        CHECK(secp256k1_confederation_group_partial_aggregate_internal(CTX, &group_partials[0], &session, &rpd, &ksd, d_sign, d_sign_len, confederation_vec_nonce_transcript, sizeof(confederation_vec_nonce_transcript), confederation_vec_message, confederation_vec_confirmation_certificate, 0, 0, group0) == 0);
        group_partials[0].group_id = 0;
        group_partials[1].group_id = 1;
        memcpy(group_partials[0].scalar, confederation_vec_group_partial_0, 32);
        memcpy(group_partials[1].scalar, confederation_vec_group_partial_1, 32);
    }
    CHECK(secp256k1_confederation_outer_aggregate_internal(CTX, signature, &session, &rpd, &ksd, d_sign, d_sign_len, confederation_vec_nonce_transcript, sizeof(confederation_vec_nonce_transcript), confederation_vec_message, confederation_vec_confirmation_certificate, 0, group_partials) == 0);
    CHECK(secp256k1_confederation_outer_aggregate_internal(CTX, signature, &session, &rpd, &ksd, d_sign, d_sign_len, confederation_vec_nonce_transcript, sizeof(confederation_vec_nonce_transcript), confederation_vec_message, confederation_vec_confirmation_certificate, sizeof(confederation_vec_confirmation_certificate), group_partials) == 1);
    CHECK(secp256k1_memcmp_var(signature, confederation_vec_signature, 64) == 0);
    {
        secp256k1_frost_partial_sig invalid = partials[0];
        const secp256k1_frost_partial_sig *group0[2];
        group0[0] = &invalid;
        group0[1] = &partials[1];
        invalid.data[35] ^= 1;
        CHECK(secp256k1_confederation_group_partial_aggregate_internal(CTX, &group_partials[0], &session, &rpd, &ksd, d_sign, d_sign_len, confederation_vec_nonce_transcript, sizeof(confederation_vec_nonce_transcript), confederation_vec_message, confederation_vec_confirmation_certificate, sizeof(confederation_vec_confirmation_certificate), 0, group0) == 0);
        group_partials[0].scalar[31] ^= 1;
        CHECK(secp256k1_confederation_outer_aggregate_internal(CTX, signature, &session, &rpd, &ksd, d_sign, d_sign_len, confederation_vec_nonce_transcript, sizeof(confederation_vec_nonce_transcript), confederation_vec_message, confederation_vec_confirmation_certificate, sizeof(confederation_vec_confirmation_certificate), group_partials) == 0);
        group_partials[0].scalar[31] ^= 1;
    }
    {
        secp256k1_confederation_signer_internal missing;
        confederation_test_signer_inject(&missing, &session, selected_roles[0], confederation_vec_signing_nonce_scalars, confederation_vec_confirmation_hash, 1);
        CHECK(secp256k1_confederation_signer_partial_internal(CTX, &partials[0], &missing, &session, &rpd, &ksd, &share_objects[0], d_sign, d_sign_len, confederation_vec_nonce_transcript, sizeof(confederation_vec_nonce_transcript), confederation_vec_message, confederation_vec_confirmation_certificate, 0) == 0);
        CHECK(missing.magic == 0);
        confederation_test_signer_inject(&missing, &session, selected_roles[0], confederation_vec_signing_nonce_scalars, confederation_vec_confirmation_hash, 1);
        {
            unsigned char message[32];
            memcpy(message, confederation_vec_message, 32);
            message[0] ^= 1;
            CHECK(secp256k1_confederation_signer_partial_internal(CTX, &partials[0], &missing, &session, &rpd, &ksd, &share_objects[0], d_sign, d_sign_len, confederation_vec_nonce_transcript, sizeof(confederation_vec_nonce_transcript), message, confederation_vec_confirmation_certificate, sizeof(confederation_vec_confirmation_certificate)) == 0);
            CHECK(missing.magic == 0);
        }
    }
    {
        secp256k1_confederation_sign_session_internal invalid_session;
        size_t invalid_len = sizeof(d_sign);
        CHECK(secp256k1_confederation_sign_session_init_internal(CTX, &invalid_session, d_sign, &invalid_len, &rpd, &ksd, confederation_vec_signing_session_id, groups, 1, counts, admins, 2, confederation_vec_signing_tweak_sequence, sizeof(confederation_vec_signing_tweak_sequence)) == 0);
        invalid_len = sizeof(d_sign);
        {
            const uint32_t one_group[1] = {2};
            CHECK(secp256k1_confederation_sign_session_init_internal(CTX, &invalid_session, d_sign, &invalid_len, &rpd, &ksd, confederation_vec_signing_session_id, one_group, 1, counts, admins, 2, confederation_vec_signing_tweak_sequence, sizeof(confederation_vec_signing_tweak_sequence)) == 0);
        }
        invalid_len = sizeof(d_sign);
        {
            const uint32_t one_each[2] = {1, 1};
            const uint32_t two_admins[2] = {0, 0};
            CHECK(secp256k1_confederation_sign_session_init_internal(CTX, &invalid_session, d_sign, &invalid_len, &rpd, &ksd, confederation_vec_signing_session_id, groups, 2, one_each, two_admins, 2, confederation_vec_signing_tweak_sequence, sizeof(confederation_vec_signing_tweak_sequence)) == 0);
        }
    }
    for (i = 0; i < 4; i++) {
        secp256k1_memclear_explicit(&share_objects[i], sizeof(share_objects[i]));
    }
}

static int confederation_test_complete_signing(const secp256k1_confederation_sign_session_internal *session, const unsigned char *d_sign, size_t d_sign_len, const secp256k1_confederation_rpd *rpd, const secp256k1_confederation_ksd *ksd, const unsigned char *const *shares, const unsigned char *message32, unsigned char *sig64) {
    static const uint32_t selected_roles[4] = {0, 1, 3, 5};
    secp256k1_confederation_signer_internal signers[4];
    secp256k1_confederation_share share_objects[4];
    secp256k1_frost_partial_sig partials[4];
    const secp256k1_frost_pubnonce *pubnonces[4];
    const unsigned char *confirmations[4];
    const secp256k1_frost_partial_sig *group0[2];
    const secp256k1_frost_partial_sig *group1[2];
    secp256k1_confederation_group_partial group_partials[2];
    unsigned char transcript[SECP256K1_CONFEDERATION_MAX_NONCE_TRANSCRIPT_SIZE];
    unsigned char certificate[SECP256K1_CONFEDERATION_MAX_CONFIRMATION_SIZE];
    size_t transcript_len, certificate_len;
    size_t i;
    int ret = 0;
    memset(signers, 0, sizeof(signers));
    for (i = 0; i < 4; i++) {
        secp256k1_confederation_role_id role;
        unsigned char randomness[32] = {0};
        role.group_id = secp256k1_confederation_rpd_get(rpd)->roles[selected_roles[i]].group_id;
        role.admin_id = secp256k1_confederation_rpd_get(rpd)->roles[selected_roles[i]].admin_id;
        if (!secp256k1_confederation_share_wrap(CTX, &share_objects[i], role.group_id, role.admin_id, shares[selected_roles[i]], ksd, rpd)) {
            goto cleanup;
        }
        randomness[0] = (unsigned char)(0xB0 + i);
        randomness[1] = session->session_id[0];
        randomness[31] = (unsigned char)(selected_roles[i] + 1);
        if (!secp256k1_confederation_signer_nonce_gen_internal(CTX, &signers[i], session, rpd, ksd, &share_objects[i], d_sign, d_sign_len, randomness)) {
            goto cleanup;
        }
        pubnonces[i] = &signers[i].pubnonce;
        confirmations[i] = signers[i].confirmation_signature;
    }
    transcript_len = sizeof(transcript);
    if (!secp256k1_confederation_nonce_transcript_write_internal(CTX, transcript, &transcript_len, session, pubnonces)) {
        goto cleanup;
    }
    for (i = 0; i < 4; i++) {
        unsigned char hostsec[32] = {0};
        hostsec[30] = 0x10;
        hostsec[31] = (unsigned char)(selected_roles[i] + 1);
        if (!secp256k1_confederation_signer_confirm_internal(CTX, &signers[i], session, rpd, ksd, d_sign, d_sign_len, transcript, transcript_len, message32, hostsec)) {
            secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
            goto cleanup;
        }
        secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
    }
    certificate_len = sizeof(certificate);
    if (!secp256k1_confederation_confirmation_certificate_write_internal(CTX, certificate, &certificate_len, session, d_sign, d_sign_len, transcript, transcript_len, message32, confirmations)) {
        goto cleanup;
    }
    for (i = 0; i < 4; i++) {
        if (!secp256k1_confederation_signer_partial_internal(CTX, &partials[i], &signers[i], session, rpd, ksd, &share_objects[i], d_sign, d_sign_len, transcript, transcript_len, message32, certificate, certificate_len)) {
            goto cleanup;
        }
    }
    group0[0] = &partials[0];
    group0[1] = &partials[1];
    group1[0] = &partials[2];
    group1[1] = &partials[3];
    if (!secp256k1_confederation_group_partial_aggregate_internal(CTX, &group_partials[0], session, rpd, ksd, d_sign, d_sign_len, transcript, transcript_len, message32, certificate, certificate_len, 0, group0)
            || !secp256k1_confederation_group_partial_aggregate_internal(CTX, &group_partials[1], session, rpd, ksd, d_sign, d_sign_len, transcript, transcript_len, message32, certificate, certificate_len, 1, group1)
            || !secp256k1_confederation_outer_aggregate_internal(CTX, sig64, session, rpd, ksd, d_sign, d_sign_len, transcript, transcript_len, message32, certificate, certificate_len, group_partials)) {
        goto cleanup;
    }
    ret = 1;
cleanup:
    for (i = 0; i < 4; i++) {
        secp256k1_confederation_signer_abort_internal(&signers[i]);
        secp256k1_memclear_explicit(&share_objects[i], sizeof(share_objects[i]));
    }
    return ret;
}

static void run_confederation_sign_tweak_test(void) {
    secp256k1_confederation_rpd rpd;
    secp256k1_confederation_ksd ksd;
    secp256k1_confederation_sign_session_internal session;
    unsigned char d_sign[SECP256K1_CONFEDERATION_MAX_D_SIGN_SIZE];
    unsigned char signature[64];
    size_t d_sign_len;
    static const uint32_t groups[2] = {0, 1};
    static const uint32_t counts[2] = {2, 2};
    static const uint32_t admins[4] = {0, 1, 0, 2};
    static const unsigned char *const shares[9] = {
        confederation_vec_share_0_0, confederation_vec_share_0_1, confederation_vec_share_0_2,
        confederation_vec_share_1_0, confederation_vec_share_1_1, confederation_vec_share_1_2,
        confederation_vec_share_2_0, confederation_vec_share_2_1, confederation_vec_share_2_2
    };
    CHECK(secp256k1_confederation_rpd_parse(CTX, &rpd, confederation_vec_rpd, sizeof(confederation_vec_rpd)) == 1);
    CHECK(secp256k1_confederation_ksd_parse(CTX, &ksd, confederation_vec_ksd, sizeof(confederation_vec_ksd), &rpd) == 1);
    {
        unsigned char sequence[4] = {0};
        unsigned char session_id[32];
        memcpy(session_id, confederation_vec_signing_session_id, 32);
        session_id[31] ^= 1;
        d_sign_len = sizeof(d_sign);
        CHECK(secp256k1_confederation_sign_session_init_internal(CTX, &session, d_sign, &d_sign_len, &rpd, &ksd, session_id, groups, 2, counts, admins, 4, sequence, sizeof(sequence)) == 1);
        CHECK(secp256k1_ge_eq_var(&session.tweak.pk, &secp256k1_confederation_ksd_get(&ksd)->x) == 1);
        CHECK(session.tweak.gacc_parity == 0);
        CHECK(secp256k1_scalar_is_zero(&session.tweak.tacc) == 1);
        CHECK(confederation_test_complete_signing(&session, d_sign, d_sign_len, &rpd, &ksd, shares, confederation_vec_message, signature) == 1);
    }
    {
        unsigned char sequence[4 + 2 * 33];
        unsigned char session_id[32];
        memcpy(session_id, confederation_vec_signing_session_id, 32);
        session_id[31] ^= 2;
        secp256k1_write_be32(sequence, 2);
        memcpy(sequence + 4, confederation_vec_signing_tweak_sequence + 4, 33);
        memcpy(sequence + 4 + 33, confederation_vec_signing_tweak_sequence + 4, 33);
        d_sign_len = sizeof(d_sign);
        CHECK(secp256k1_confederation_sign_session_init_internal(CTX, &session, d_sign, &d_sign_len, &rpd, &ksd, session_id, groups, 2, counts, admins, 4, sequence, sizeof(sequence)) == 1);
        CHECK(confederation_test_complete_signing(&session, d_sign, d_sign_len, &rpd, &ksd, shares, confederation_vec_message, signature) == 1);
    }
    {
        unsigned char sequence[4 + 33] = {0};
        unsigned char session_id[32];
        uint32_t counter;
        int found = 0;
        secp256k1_write_be32(sequence, 1);
        sequence[4 + 32] = 1;
        for (counter = 1; counter < 256 && !found; counter++) {
            memcpy(session_id, confederation_vec_signing_session_id, 32);
            session_id[31] ^= (unsigned char)counter;
            memset(sequence + 4, 0, 32);
            sequence[4 + 31] = (unsigned char)counter;
            d_sign_len = sizeof(d_sign);
            CHECK(secp256k1_confederation_sign_session_init_internal(CTX, &session, d_sign, &d_sign_len, &rpd, &ksd, session_id, groups, 2, counts, admins, 4, sequence, sizeof(sequence)) == 1);
            if (secp256k1_fe_is_odd(&session.tweak.pk.y)) {
                found = 1;
            }
        }
        CHECK(found == 1);
        CHECK(session.tweak.gacc_parity == secp256k1_fe_is_odd(&secp256k1_confederation_ksd_get(&ksd)->x.y));
        CHECK(confederation_test_complete_signing(&session, d_sign, d_sign_len, &rpd, &ksd, shares, confederation_vec_message, signature) == 1);
    }
    {
        unsigned char sequence[4 + 33] = {0};
        d_sign_len = sizeof(d_sign);
        secp256k1_write_be32(sequence, 1);
        sequence[4 + 32] = 2;
        CHECK(secp256k1_confederation_sign_session_init_internal(CTX, &session, d_sign, &d_sign_len, &rpd, &ksd, confederation_vec_signing_session_id, groups, 2, counts, admins, 4, sequence, sizeof(sequence)) == 0);
        memset(sequence + 4, 0xFF, 32);
        sequence[4 + 32] = 1;
        d_sign_len = sizeof(d_sign);
        CHECK(secp256k1_confederation_sign_session_init_internal(CTX, &session, d_sign, &d_sign_len, &rpd, &ksd, confederation_vec_signing_session_id, groups, 2, counts, admins, 4, sequence, sizeof(sequence)) == 0);
    }
}

static int confederation_test_enroll_run(const secp256k1_confederation_rpd *old_rpd, const secp256k1_confederation_ksd *old_ksd, uint32_t operation, secp256k1_confederation_role_id target, const secp256k1_confederation_role_id *helpers, const unsigned char *entity_id32, const unsigned char *target_hostsec32, const unsigned char *session_id32, secp256k1_confederation_enroll_request *request, secp256k1_confederation_rpd *new_rpd, secp256k1_confederation_ksd *new_ksd, secp256k1_confederation_transition *transition, unsigned char *new_scalar32) {
    static const unsigned char *const shares[9] = {
        confederation_vec_share_0_0, confederation_vec_share_0_1, confederation_vec_share_0_2,
        confederation_vec_share_1_0, confederation_vec_share_1_1, confederation_vec_share_1_2,
        confederation_vec_share_2_0, confederation_vec_share_2_1, confederation_vec_share_2_2
    };
    secp256k1_confederation_signature consents[9], authorizations[2], acknowledgment;
    unsigned char transition_hash[32];
    unsigned char matrix[2 * 2 * 32] = {0};
    unsigned char hashes[2 * 32] = {0};
    unsigned char sigmas[2 * 32];
    size_t i;
    if (!secp256k1_confederation_enroll_prepare(CTX, request, new_rpd, new_ksd, old_rpd, old_ksd, operation, target, entity_id32, target_hostsec32, session_id32, helpers, 2)) {
        return 0;
    }
    for (i = 0; i < 9; i++) {
        secp256k1_confederation_role_id role;
        unsigned char hostsec[32] = {0};
        role.group_id = (uint32_t)(i / 3);
        role.admin_id = (uint32_t)(i % 3);
        hostsec[30] = 0x10;
        hostsec[31] = (unsigned char)(i + 1);
        if (!secp256k1_confederation_enroll_consent_sign(CTX, &consents[i], request, old_rpd, role, hostsec)) {
            return 0;
        }
        secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
    }
    if (!secp256k1_confederation_enroll_request_valid(CTX, request, old_rpd, old_ksd, new_rpd, consents, 9)) {
        return 0;
    }
    for (i = 0; i < 2; i++) {
        secp256k1_confederation_share share;
        unsigned char randomness[32] = {0};
        if (!secp256k1_confederation_share_wrap(CTX, &share, helpers[i].group_id, helpers[i].admin_id, shares[helpers[i].group_id * 3 + helpers[i].admin_id], old_ksd, old_rpd)) {
            return 0;
        }
        randomness[0] = 0xE0;
        randomness[31] = (unsigned char)(i + 1);
        if (!secp256k1_confederation_enroll_helper_step1(CTX, matrix + i * 2 * 32, hashes + i * 32, randomness, request, old_rpd, old_ksd, new_rpd, consents, 9, &share)) {
            secp256k1_memclear_explicit(&share, sizeof(share));
            return 0;
        }
        secp256k1_memclear_explicit(&share, sizeof(share));
    }
    for (i = 0; i < 2; i++) {
        uint32_t mismatch = UINT32_MAX;
        unsigned char column[2 * 32];
        size_t sender;
        for (sender = 0; sender < 2; sender++) {
            memcpy(column + sender * 32, matrix + (sender * 2 + i) * 32, 32);
        }
        if (!secp256k1_confederation_enroll_helper_step2(CTX, sigmas + i * 32, &mismatch, request, old_rpd, old_ksd, new_rpd, consents, 9, helpers[i], column, hashes)) {
            return 0;
        }
    }
    if (!secp256k1_confederation_enroll_target_share(CTX, new_scalar32, request, old_rpd, old_ksd, new_rpd, new_ksd, consents, 9, sigmas, hashes)
            || !secp256k1_confederation_enroll_transition_prepare(CTX, transition, transition_hash, request, old_rpd, old_ksd, new_rpd, new_ksd)) {
        return 0;
    }
    for (i = 0; i < 2; i++) {
        unsigned char hostsec[32] = {0};
        authorizations[i].role = helpers[i];
        hostsec[30] = 0x10;
        hostsec[31] = (unsigned char)(helpers[i].group_id * 3 + helpers[i].admin_id + 1);
        if (!secp256k1_confederation_transition_evidence_sign(CTX, authorizations[i].signature, old_rpd, helpers[i], hostsec, transition_hash, "Confederation/transition/authorize")) {
            return 0;
        }
        secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
    }
    acknowledgment.role = target;
    if (!secp256k1_confederation_transition_evidence_sign(CTX, acknowledgment.signature, new_rpd, target, target_hostsec32, transition_hash, "Confederation/transition/acknowledge")) {
        return 0;
    }
    return secp256k1_confederation_enroll_coordinator_finalize(CTX, transition, request, old_rpd, old_ksd, new_rpd, new_ksd, authorizations, &acknowledgment);
}

static void run_confederation_enroll_test(void) {
    secp256k1_confederation_rpd rpd, new_rpd;
    secp256k1_confederation_ksd ksd, new_ksd;
    secp256k1_confederation_transition transition;
    secp256k1_confederation_enroll_request request;
    secp256k1_confederation_role_id target = {0, 3};
    secp256k1_confederation_role_id helpers[2];
    unsigned char hostsec[32] = {0};
    unsigned char entity[32] = {0};
    unsigned char session[32] = {0};
    unsigned char scalar[32], nonce[32] = {0};
    helpers[0].group_id = 0;
    helpers[0].admin_id = 0;
    helpers[1].group_id = 0;
    helpers[1].admin_id = 1;
    memset(entity, 0x44, sizeof(entity));
    session[0] = 0x51;
    hostsec[30] = 0x20;
    nonce[0] = 0x61;
    CHECK(secp256k1_confederation_rpd_parse(CTX, &rpd, confederation_vec_rpd, sizeof(confederation_vec_rpd)) == 1);
    CHECK(secp256k1_confederation_ksd_parse(CTX, &ksd, confederation_vec_ksd, sizeof(confederation_vec_ksd), &rpd) == 1);
    CHECK(confederation_test_enroll_run(&rpd, &ksd, 1, target, helpers, entity, hostsec, session, &request, &new_rpd, &new_ksd, &transition, scalar) == 1);
    CHECK(secp256k1_confederation_rpd_get(&new_rpd)->groups[0].n_roles == 4);
    CHECK(secp256k1_confederation_rpd_get(&new_rpd)->config_seq == 2);
    CHECK(secp256k1_confederation_transition_validate(CTX, &transition, &rpd, &ksd, &new_rpd, &new_ksd) == 1);
    CHECK(secp256k1_ge_eq_var(&secp256k1_confederation_ksd_get(&new_ksd)->x, &secp256k1_confederation_ksd_get(&ksd)->x) == 1);
    CHECK(secp256k1_ge_eq_var(&secp256k1_confederation_ksd_get(&new_ksd)->inner[0], &secp256k1_confederation_ksd_get(&ksd)->inner[0]) == 1);
    {
        secp256k1_confederation_transition bad = transition;
        secp256k1_confederation_transition_mut(&bad)->signatures[2].signature[0] ^= 1;
        CHECK(secp256k1_confederation_transition_validate(CTX, &bad, &rpd, &ksd, &new_rpd, &new_ksd) == 0);
    }
    {
        secp256k1_confederation_share share, recovered, rebound;
        secp256k1_confederation_recovery recovery;
        secp256k1_gej actualj;
        secp256k1_ge actual;
        secp256k1_scalar secret;
        CHECK(secp256k1_scalar_set_b32_seckey(&secret, scalar) == 1);
        secp256k1_ecmult_gen_gej(&CTX->ecmult_gen_ctx, &actualj, &secret);
        secp256k1_ge_set_gej(&actual, &actualj);
        CHECK(secp256k1_ge_eq_var(&actual, &secp256k1_confederation_ksd_get(&new_ksd)->pubshares[3]) == 1);
        CHECK(secp256k1_confederation_enroll_target_finalize(CTX, &share, &recovery, &transition, &request, &rpd, &ksd, &new_rpd, &new_ksd, scalar, hostsec, nonce) == 1);
        CHECK(secp256k1_confederation_share_validate(CTX, &share, &new_ksd, &new_rpd) == 1);
        CHECK(secp256k1_confederation_recovery_open(CTX, &recovered, &recovery, hostsec, &new_ksd, &new_rpd) == 1);
        CHECK(secp256k1_memcmp_var(secp256k1_confederation_share_get(&recovered)->scalar, scalar, 32) == 0);
        CHECK(secp256k1_confederation_share_wrap(CTX, &rebound, 0, 0, confederation_vec_share_0_0, &ksd, &rpd) == 1);
        {
            unsigned char old_host[32] = {0};
            old_host[30] = 0x10;
            old_host[31] = 1;
            CHECK(secp256k1_confederation_share_rebind(CTX, &rebound, old_host, &new_ksd, &new_rpd) == 1);
            secp256k1_memclear_explicit(old_host, sizeof(old_host));
        }
        secp256k1_memclear_explicit(&share, sizeof(share));
        secp256k1_memclear_explicit(&recovered, sizeof(recovered));
        secp256k1_memclear_explicit(&rebound, sizeof(rebound));
        secp256k1_scalar_clear(&secret);
    }
    {
        secp256k1_confederation_signature consents[9];
        size_t i;
        for (i = 0; i < 9; i++) {
            secp256k1_confederation_role_id role;
            unsigned char consent_host[32] = {0};
            role.group_id = (uint32_t)(i / 3);
            role.admin_id = (uint32_t)(i % 3);
            consent_host[30] = 0x10;
            consent_host[31] = (unsigned char)(i + 1);
            CHECK(secp256k1_confederation_enroll_consent_sign(CTX, &consents[i], &request, &rpd, role, consent_host) == 1);
            secp256k1_memclear_explicit(consent_host, sizeof(consent_host));
        }
        CHECK(secp256k1_confederation_enroll_request_valid(CTX, &request, &rpd, &ksd, &new_rpd, consents, 8) == 0);
        request.target_signature[0] ^= 1;
        CHECK(secp256k1_confederation_enroll_request_valid(CTX, &request, &rpd, &ksd, &new_rpd, consents, 9) == 0);
        request.target_signature[0] ^= 1;
    }
    {
        secp256k1_confederation_rpd repair_rpd;
        secp256k1_confederation_ksd repair_ksd;
        secp256k1_confederation_transition repair_transition;
        secp256k1_confederation_enroll_request repair_request;
        secp256k1_confederation_role_id repair_target = {0, 0};
        unsigned char repair_host[32] = {0};
        unsigned char repair_entity[32] = {0};
        unsigned char repair_session[32] = {0};
        unsigned char repair_scalar[32];
        repair_host[30] = 0x10;
        repair_host[31] = 1;
        memcpy(repair_entity, secp256k1_confederation_rpd_get(&rpd)->roles[0].entity_id, 32);
        repair_session[0] = 0x52;
        helpers[0].admin_id = 1;
        helpers[1].admin_id = 2;
        CHECK(confederation_test_enroll_run(&rpd, &ksd, 2, repair_target, helpers, repair_entity, repair_host, repair_session, &repair_request, &repair_rpd, &repair_ksd, &repair_transition, repair_scalar) == 1);
        CHECK(secp256k1_memcmp_var(repair_scalar, confederation_vec_share_0_0, 32) == 0);
        CHECK(secp256k1_confederation_transition_validate(CTX, &repair_transition, &rpd, &ksd, &repair_rpd, &repair_ksd) == 1);
        CHECK(secp256k1_memcmp_var(&repair_rpd, &rpd, sizeof(repair_rpd)) == 0);
        CHECK(secp256k1_memcmp_var(&repair_ksd, &ksd, sizeof(repair_ksd)) == 0);
        CHECK(secp256k1_memcmp_var(secp256k1_confederation_rpd_get(&repair_rpd)->previous_rpd_hash, secp256k1_confederation_rpd_get(&rpd)->previous_rpd_hash, 32) == 0);
        {
            secp256k1_confederation_share share;
            secp256k1_confederation_recovery recovery;
            CHECK(secp256k1_confederation_enroll_target_finalize(CTX, &share, &recovery, &repair_transition, &repair_request, &rpd, &ksd, &repair_rpd, &repair_ksd, repair_scalar, repair_host, nonce) == 1);
            CHECK(secp256k1_confederation_share_validate(CTX, &share, &repair_ksd, &repair_rpd) == 1);
            secp256k1_memclear_explicit(&share, sizeof(share));
        }
        repair_request.target_signature[0] ^= 1;
        CHECK(secp256k1_confederation_enroll_request_valid(CTX, &repair_request, &rpd, &ksd, &repair_rpd, NULL, 0) == 0);
        repair_request.target_signature[0] ^= 1;
        helpers[0].admin_id = 0;
        helpers[1].admin_id = 1;
        CHECK(secp256k1_confederation_enroll_prepare(CTX, &repair_request, &repair_rpd, &repair_ksd, &rpd, &ksd, 2, repair_target, repair_entity, repair_host, repair_session, helpers, 2) == 0);
        secp256k1_memclear_explicit(repair_host, sizeof(repair_host));
    }
    secp256k1_memclear_explicit(scalar, sizeof(scalar));
    secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
}

static void run_confederation_refresh_test(void) {
    secp256k1_confederation_rpd rpd, new_rpd;
    secp256k1_confederation_ksd ksd, new_ksd;
    secp256k1_confederation_refresh_broadcast broadcast;
    secp256k1_confederation_transition transition;
    secp256k1_confederation_role_id dealers[2];
    secp256k1_confederation_signature authorizations[2], acknowledgments[3];
    unsigned char records[2 * 256];
    unsigned char ciphertexts[2 * 3 * 32];
    unsigned char broadcast_bytes[1024];
    unsigned char new_scalars[3][32];
    unsigned char transition_hash[32];
    unsigned char session[32] = {0};
    size_t record_len, broadcast_len;
    size_t i;
    static const unsigned char *const old_shares[3] = {
        confederation_vec_share_0_0, confederation_vec_share_0_1, confederation_vec_share_0_2
    };
    dealers[0].group_id = 0;
    dealers[0].admin_id = 0;
    dealers[1].group_id = 0;
    dealers[1].admin_id = 1;
    session[0] = 0x71;
    CHECK(secp256k1_confederation_rpd_parse(CTX, &rpd, confederation_vec_rpd, sizeof(confederation_vec_rpd)) == 1);
    CHECK(secp256k1_confederation_ksd_parse(CTX, &ksd, confederation_vec_ksd, sizeof(confederation_vec_ksd), &rpd) == 1);
    CHECK(secp256k1_confederation_refresh_prepare_rpd(CTX, &new_rpd, &rpd, 0) == 1);
    CHECK(secp256k1_confederation_rpd_get(&new_rpd)->config_seq == 2);
    CHECK(secp256k1_confederation_rpd_get(&new_rpd)->groups[0].share_epoch == 2);
    CHECK(secp256k1_confederation_rpd_get(&new_rpd)->groups[1].share_epoch == 1);
    record_len = secp256k1_confederation_refresh_record_size(secp256k1_confederation_rpd_get(&rpd), 0);
    for (i = 0; i < 2; i++) {
        unsigned char hostsec[32] = {0};
        unsigned char seed[32] = {0};
        size_t len = 256;
        hostsec[30] = 0x10;
        hostsec[31] = (unsigned char)(i + 1);
        seed[0] = 0xD1;
        seed[31] = (unsigned char)(i + 1);
        CHECK(secp256k1_confederation_refresh_dealer_step(CTX, records + i * record_len, &len, ciphertexts + i * 3 * 32, &rpd, &ksd, &new_rpd, 0, dealers, 2, dealers[i], hostsec, seed, session) == 1);
        CHECK(len == record_len);
        secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
        secp256k1_memclear_explicit(seed, sizeof(seed));
    }
    broadcast_len = sizeof(broadcast_bytes);
    CHECK(secp256k1_confederation_refresh_coordinator_step(CTX, broadcast_bytes, &broadcast_len, &rpd, &ksd, &new_rpd, 0, dealers, 2, session, records, ciphertexts) == 1);
    CHECK(secp256k1_confederation_refresh_broadcast_parse(&broadcast, secp256k1_confederation_rpd_get(&rpd), 0, broadcast_bytes, broadcast_len) == 1);
    CHECK(secp256k1_confederation_refresh_derive_ksd(CTX, &new_ksd, &rpd, &ksd, &new_rpd, 0, dealers, 2, &broadcast) == 1);
    CHECK(secp256k1_ge_eq_var(&secp256k1_confederation_ksd_get(&new_ksd)->x, &secp256k1_confederation_ksd_get(&ksd)->x) == 1);
    CHECK(secp256k1_ge_eq_var(&secp256k1_confederation_ksd_get(&new_ksd)->inner[0], &secp256k1_confederation_ksd_get(&ksd)->inner[0]) == 1);
    CHECK(secp256k1_ge_eq_var(&secp256k1_confederation_ksd_get(&new_ksd)->inner[1], &secp256k1_confederation_ksd_get(&ksd)->inner[1]) == 0);
    CHECK(secp256k1_ge_eq_var(&secp256k1_confederation_ksd_get(&new_ksd)->inner[2], &secp256k1_confederation_ksd_get(&ksd)->inner[2]) == 1);
    for (i = 0; i < 3; i++) {
        secp256k1_confederation_share old_share;
        unsigned char hostsec[32] = {0};
        hostsec[30] = 0x10;
        hostsec[31] = (unsigned char)(i + 1);
        CHECK(secp256k1_confederation_share_wrap(CTX, &old_share, 0, i, old_shares[i], &ksd, &rpd) == 1);
        CHECK(secp256k1_confederation_refresh_recipient_verify(CTX, new_scalars[i], &new_ksd, &rpd, &ksd, &new_rpd, 0, dealers, 2, &broadcast, &old_share, i < 2 ? records + i * record_len : NULL, hostsec) == 1);
        CHECK(secp256k1_confederation_scalar_matches_pubshare(CTX, secp256k1_confederation_ksd_get(&new_ksd), i, new_scalars[i]) == 1);
        CHECK(secp256k1_confederation_share_validate(CTX, &old_share, &new_ksd, &new_rpd) == 0);
        secp256k1_memclear_explicit(&old_share, sizeof(old_share));
        secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
    }
    CHECK(secp256k1_confederation_refresh_transition_prepare(CTX, &transition, transition_hash, &rpd, &ksd, &new_rpd, &new_ksd, 0, dealers, 2) == 1);
    for (i = 0; i < 2; i++) {
        unsigned char hostsec[32] = {0};
        authorizations[i].role = dealers[i];
        hostsec[30] = 0x10;
        hostsec[31] = (unsigned char)(i + 1);
        CHECK(secp256k1_confederation_transition_evidence_sign(CTX, authorizations[i].signature, &rpd, dealers[i], hostsec, transition_hash, "Confederation/transition/authorize") == 1);
        secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
    }
    for (i = 0; i < 3; i++) {
        unsigned char hostsec[32] = {0};
        acknowledgments[i].role.group_id = 0;
        acknowledgments[i].role.admin_id = i;
        hostsec[30] = 0x10;
        hostsec[31] = (unsigned char)(i + 1);
        CHECK(secp256k1_confederation_transition_evidence_sign(CTX, acknowledgments[i].signature, &new_rpd, acknowledgments[i].role, hostsec, transition_hash, "Confederation/transition/acknowledge") == 1);
        secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
    }
    CHECK(secp256k1_confederation_refresh_coordinator_finalize(CTX, &transition, &rpd, &ksd, &new_rpd, &new_ksd, 0, authorizations, 2, acknowledgments, 2) == 0);
    CHECK(secp256k1_confederation_refresh_coordinator_finalize(CTX, &transition, &rpd, &ksd, &new_rpd, &new_ksd, 0, authorizations, 2, acknowledgments, 3) == 1);
    for (i = 0; i < 3; i++) {
        secp256k1_confederation_share share, recovered;
        secp256k1_confederation_recovery recovery;
        secp256k1_confederation_role_id role;
        unsigned char hostsec[32] = {0};
        unsigned char nonce[32] = {0};
        role.group_id = 0;
        role.admin_id = (uint32_t)i;
        hostsec[30] = 0x10;
        hostsec[31] = (unsigned char)(i + 1);
        nonce[0] = 0x72;
        nonce[31] = (unsigned char)(i + 1);
        CHECK(secp256k1_confederation_refresh_participant_finalize(CTX, &share, &recovery, &transition, &rpd, &ksd, &new_rpd, &new_ksd, role, new_scalars[i], hostsec, nonce) == 1);
        CHECK(secp256k1_confederation_share_validate(CTX, &share, &new_ksd, &new_rpd) == 1);
        CHECK(secp256k1_confederation_recovery_open(CTX, &recovered, &recovery, hostsec, &new_ksd, &new_rpd) == 1);
        CHECK(secp256k1_memcmp_var(secp256k1_confederation_share_get(&recovered)->scalar, new_scalars[i], 32) == 0);
        secp256k1_memclear_explicit(&share, sizeof(share));
        secp256k1_memclear_explicit(&recovered, sizeof(recovered));
        secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
    }
    {
        unsigned char altered_bytes[sizeof(broadcast_bytes)];
        secp256k1_confederation_refresh_broadcast altered;
        secp256k1_confederation_share old_share;
        unsigned char hostsec[32] = {0};
        unsigned char out[32];
        memcpy(altered_bytes, broadcast_bytes, broadcast_len);
        altered_bytes[broadcast_len - 3 * 32] ^= 1;
        CHECK(secp256k1_confederation_refresh_broadcast_parse(&altered, secp256k1_confederation_rpd_get(&rpd), 0, altered_bytes, broadcast_len) == 1);
        CHECK(secp256k1_confederation_share_wrap(CTX, &old_share, 0, 0, old_shares[0], &ksd, &rpd) == 1);
        hostsec[30] = 0x10;
        hostsec[31] = 1;
        CHECK(secp256k1_confederation_refresh_recipient_verify(CTX, out, &new_ksd, &rpd, &ksd, &new_rpd, 0, dealers, 2, &altered, &old_share, records, hostsec) == 0);
        CHECK(secp256k1_is_zero_array(out, sizeof(out)) == 1);
        secp256k1_memclear_explicit(&old_share, sizeof(old_share));
        secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
    }
    secp256k1_memclear_explicit(new_scalars, sizeof(new_scalars));
}

static void confederation_test_outer_rpd(const secp256k1_confederation_rpd *old_rpd, secp256k1_confederation_rpd *out) {
    const secp256k1_confederation_rpd_internal *old_internal = secp256k1_confederation_rpd_get(old_rpd);
    secp256k1_confederation_rpd_internal *new_internal = secp256k1_confederation_rpd_mut(out);
    uint32_t i;
    *out = *old_rpd;
    new_internal->config_seq = 2;
    new_internal->n_groups = 4;
    new_internal->groups[3].group_id = 3;
    new_internal->groups[3].share_epoch = 1;
    new_internal->groups[3].threshold = 2;
    new_internal->groups[3].n_roles = 3;
    CHECK(secp256k1_confederation_rpd_hash(CTX, new_internal->previous_rpd_hash, old_rpd) == 1);
    for (i = 0; i < 3; i++) {
        secp256k1_ge pub;
        unsigned char hostsec[32] = {0};
        hostsec[0] = 0x20;
        hostsec[31] = (unsigned char)(i + 1);
        CHECK(secp256k1_confederation_hostpubkey_from_secret(CTX, &pub, hostsec) == 1);
        new_internal->roles[9 + i].group_id = 3;
        new_internal->roles[9 + i].admin_id = i;
        memset(new_internal->roles[9 + i].entity_id, 0xD0 + i, 32);
        secp256k1_eckey_pubkey_serialize33(&pub, new_internal->roles[9 + i].host_pubkey);
        secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
    }
    CHECK(old_internal->n_groups == 3);
    CHECK(secp256k1_confederation_rpd_validate(CTX, out) == 1);
}

static void run_confederation_mask_test(void) {
    secp256k1_confederation_rpd rpd, new_rpd;
    secp256k1_confederation_ksd ksd, new_ksd;
    secp256k1_confederation_transition proposal;
    secp256k1_confederation_mask_row rows[4];
    secp256k1_confederation_mask_dealing dealings[4];
    secp256k1_confederation_signature confirmations[4], authorizations[4], acknowledgments[3];
    secp256k1_scalar sigmas[4];
    unsigned char delta_ciphertexts[4 * 4 * 32];
    unsigned char deal_ciphertexts[4 * 12 * 32];
    unsigned char matrix_hash[32], transition_hash[32], session[32] = {0};
    unsigned char new_scalars[3][32];
    secp256k1_confederation_role_id helpers[4];
    size_t i, j;
    static const uint32_t helper_indices[4] = {0, 1, 3, 4};
    static const unsigned char *const shares[9] = {
        confederation_vec_share_0_0, confederation_vec_share_0_1, confederation_vec_share_0_2,
        confederation_vec_share_1_0, confederation_vec_share_1_1, confederation_vec_share_1_2,
        confederation_vec_share_2_0, confederation_vec_share_2_1, confederation_vec_share_2_2
    };
    helpers[0].group_id = 0;
    helpers[0].admin_id = 0;
    helpers[1].group_id = 0;
    helpers[1].admin_id = 1;
    helpers[2].group_id = 1;
    helpers[2].admin_id = 0;
    helpers[3].group_id = 1;
    helpers[3].admin_id = 1;
    session[0] = 0x81;
    CHECK(secp256k1_confederation_rpd_parse(CTX, &rpd, confederation_vec_rpd, sizeof(confederation_vec_rpd)) == 1);
    CHECK(secp256k1_confederation_ksd_parse(CTX, &ksd, confederation_vec_ksd, sizeof(confederation_vec_ksd), &rpd) == 1);
    confederation_test_outer_rpd(&rpd, &new_rpd);
    CHECK(secp256k1_confederation_outer_proposal_prepare(CTX, &proposal, &rpd, &ksd, &new_rpd, helpers, 4, session) == 1);
    {
        secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_mut(&proposal);
        for (i = 0; i < 9; i++) {
            secp256k1_confederation_role_id role;
            unsigned char hostsec[32] = {0};
            role.group_id = (uint32_t)(i / 3);
            role.admin_id = (uint32_t)(i % 3);
            hostsec[30] = 0x10;
            hostsec[31] = (unsigned char)(i + 1);
            CHECK(secp256k1_confederation_mask_proposal_sign(CTX, &t->proposal_signatures[i], &proposal, &rpd, role, hostsec) == 1);
            secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
        }
        t->proposal_signature_count = 9;
    }
    CHECK(secp256k1_confederation_mask_proposal_valid(CTX, &proposal, secp256k1_confederation_rpd_get(&rpd)) == 1);
    {
        secp256k1_scalar weights[4];
        secp256k1_ge expected;
        CHECK(secp256k1_confederation_mask_weights(CTX, weights, &expected, &rpd, &ksd, helpers, 4, 3) == 1);
        for (i = 0; i < 4; i++) {
            secp256k1_confederation_share share;
            unsigned char hostsec[32] = {0};
            unsigned char seed[32] = {0};
            secp256k1_confederation_role_id role;
            role.group_id = secp256k1_confederation_rpd_get(&rpd)->roles[helper_indices[i]].group_id;
            role.admin_id = secp256k1_confederation_rpd_get(&rpd)->roles[helper_indices[i]].admin_id;
            CHECK(secp256k1_confederation_share_wrap(CTX, &share, role.group_id, role.admin_id, shares[helper_indices[i]], &ksd, &rpd) == 1);
            hostsec[30] = 0x10;
            hostsec[31] = (unsigned char)(helper_indices[i] + 1);
            seed[0] = 0x90;
            seed[31] = (unsigned char)(i + 1);
            CHECK(secp256k1_confederation_mask_delta_row(CTX, &rows[i], delta_ciphertexts + i * 4 * 32, &proposal, &rpd, &ksd, &new_rpd, &share, &weights[i], i, hostsec, seed) == 1);
            secp256k1_memclear_explicit(&share, sizeof(share));
            secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
            secp256k1_memclear_explicit(seed, sizeof(seed));
        }
    }
    for (i = 0; i < 4; i++) {
        unsigned char hostsec[32] = {0};
        unsigned char hash[32];
        hostsec[30] = 0x10;
        hostsec[31] = (unsigned char)(helper_indices[i] + 1);
        CHECK(secp256k1_confederation_mask_delta_verify(CTX, &sigmas[i], hash, &proposal, &rpd, &ksd, rows, delta_ciphertexts, helpers[i], hostsec) == 1);
        if (i == 0) {
            memcpy(matrix_hash, hash, 32);
        } else {
            CHECK(secp256k1_memcmp_var(hash, matrix_hash, 32) == 0);
        }
        CHECK(secp256k1_confederation_mask_confirm_sign(CTX, &confirmations[i], &proposal, &rpd, helpers[i], hostsec, matrix_hash) == 1);
        secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
    }
    CHECK(secp256k1_confederation_mask_confirm_valid(CTX, &proposal, &rpd, confirmations, rows, matrix_hash) == 1);
    for (i = 0; i < 4; i++) {
        unsigned char hostsec[32] = {0};
        unsigned char seed[32] = {0};
        hostsec[30] = 0x10;
        hostsec[31] = (unsigned char)(helper_indices[i] + 1);
        seed[0] = 0x90;
        seed[31] = (unsigned char)(i + 1);
        CHECK(secp256k1_confederation_mask_deal(CTX, &dealings[i], deal_ciphertexts + i * 12 * 32, &proposal, &rpd, &new_rpd, rows, confirmations, matrix_hash, &sigmas[i], i, hostsec, seed) == 1);
        secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
        secp256k1_memclear_explicit(seed, sizeof(seed));
    }
    {
        unsigned char encoded[SECP256K1_CONFEDERATION_MASK_DEALING_MAX_SIZE];
        secp256k1_confederation_mask_dealing parsed;
        secp256k1_confederation_writer writer = {NULL, NULL, NULL, NULL};
        writer.p = encoded;
        writer.end = encoded + sizeof(encoded);
        CHECK(secp256k1_confederation_mask_dealing_write(&dealings[0], &writer, 1) == 1);
        CHECK(secp256k1_confederation_mask_dealing_parse(&parsed, secp256k1_confederation_rpd_get(&new_rpd), 3, encoded, (size_t)(writer.p - encoded)) == 1);
        CHECK(secp256k1_memcmp_var(parsed.signature, dealings[0].signature, 64) == 0);
    }
    for (i = 0; i < 3; i++) {
        secp256k1_confederation_role_id recipient;
        unsigned char hostsec[32] = {0};
        recipient.group_id = 3;
        recipient.admin_id = (uint32_t)i;
        hostsec[0] = 0x20;
        hostsec[31] = (unsigned char)(i + 1);
        CHECK(secp256k1_confederation_mask_recipient_share(CTX, new_scalars[i], &new_ksd, &proposal, &rpd, &ksd, &new_rpd, rows, confirmations, matrix_hash, dealings, deal_ciphertexts, recipient, hostsec) == 1);
        CHECK(secp256k1_confederation_scalar_matches_pubshare(CTX, secp256k1_confederation_ksd_get(&new_ksd), 9 + i, new_scalars[i]) == 1);
        secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
    }
    CHECK(secp256k1_ge_eq_var(&secp256k1_confederation_ksd_get(&new_ksd)->x, &secp256k1_confederation_ksd_get(&ksd)->x) == 1);
    CHECK(secp256k1_confederation_outer_transition_prepare(CTX, &proposal, transition_hash, &rpd, &ksd, &new_rpd, &new_ksd) == 1);
    for (i = 0; i < 4; i++) {
        unsigned char hostsec[32] = {0};
        authorizations[i].role = helpers[i];
        hostsec[30] = 0x10;
        hostsec[31] = (unsigned char)(helper_indices[i] + 1);
        CHECK(secp256k1_confederation_transition_evidence_sign(CTX, authorizations[i].signature, &rpd, helpers[i], hostsec, transition_hash, "Confederation/transition/authorize") == 1);
        secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
    }
    for (i = 0; i < 3; i++) {
        unsigned char hostsec[32] = {0};
        acknowledgments[i].role.group_id = 3;
        acknowledgments[i].role.admin_id = i;
        hostsec[0] = 0x20;
        hostsec[31] = (unsigned char)(i + 1);
        CHECK(secp256k1_confederation_transition_evidence_sign(CTX, acknowledgments[i].signature, &new_rpd, acknowledgments[i].role, hostsec, transition_hash, "Confederation/transition/acknowledge") == 1);
        secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
    }
    CHECK(secp256k1_confederation_outer_coordinator_finalize(CTX, &proposal, &rpd, &ksd, &new_rpd, &new_ksd, authorizations, 4, acknowledgments, 3) == 1);
    for (i = 0; i < 3; i++) {
        secp256k1_confederation_share share, recovered;
        secp256k1_confederation_recovery recovery;
        secp256k1_confederation_role_id role;
        unsigned char hostsec[32] = {0};
        unsigned char nonce[32] = {0};
        role.group_id = 3;
        role.admin_id = (uint32_t)i;
        hostsec[0] = 0x20;
        hostsec[31] = (unsigned char)(i + 1);
        nonce[0] = 0x82;
        nonce[31] = (unsigned char)(i + 1);
        CHECK(secp256k1_confederation_outer_participant_finalize(CTX, &share, &recovery, &proposal, &rpd, &ksd, &new_rpd, &new_ksd, role, new_scalars[i], hostsec, nonce) == 1);
        CHECK(secp256k1_confederation_share_validate(CTX, &share, &new_ksd, &new_rpd) == 1);
        CHECK(secp256k1_confederation_recovery_open(CTX, &recovered, &recovery, hostsec, &new_ksd, &new_rpd) == 1);
        CHECK(secp256k1_memcmp_var(secp256k1_confederation_share_get(&recovered)->scalar, new_scalars[i], 32) == 0);
        secp256k1_memclear_explicit(&share, sizeof(share));
        secp256k1_memclear_explicit(&recovered, sizeof(recovered));
        secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
    }
    {
        secp256k1_confederation_mask_row bad_rows[4];
        secp256k1_scalar sigma;
        unsigned char hash[32];
        unsigned char hostsec[32] = {0};
        memcpy(bad_rows, rows, sizeof(bad_rows));
        bad_rows[0].signature[0] ^= 1;
        hostsec[30] = 0x10;
        hostsec[31] = 1;
        CHECK(secp256k1_confederation_mask_delta_verify(CTX, &sigma, hash, &proposal, &rpd, &ksd, bad_rows, delta_ciphertexts, helpers[0], hostsec) == 0);
        confirmations[0].signature[0] ^= 1;
        CHECK(secp256k1_confederation_mask_confirm_valid(CTX, &proposal, &rpd, confirmations, rows, matrix_hash) == 0);
        confirmations[0].signature[0] ^= 1;
        deal_ciphertexts[0] ^= 1;
        {
            secp256k1_confederation_role_id recipient = {3, 0};
            unsigned char out[32];
            hostsec[0] = 0x20;
            hostsec[31] = 1;
            CHECK(secp256k1_confederation_mask_recipient_share(CTX, out, &new_ksd, &proposal, &rpd, &ksd, &new_rpd, rows, confirmations, matrix_hash, dealings, deal_ciphertexts, recipient, hostsec) == 0);
            CHECK(secp256k1_is_zero_array(out, sizeof(out)) == 1);
        }
        secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
    }
    {
        secp256k1_scalar weights[3];
        secp256k1_ge expected;
        CHECK(secp256k1_confederation_mask_weights(CTX, weights, &expected, &rpd, &ksd, helpers, 3, 3) == 0);
    }
    for (i = 0; i < 4; i++) {
        secp256k1_scalar_clear(&sigmas[i]);
    }
    for (j = 0; j < 3; j++) {
        secp256k1_memclear_explicit(new_scalars[j], sizeof(new_scalars[j]));
    }
}

static void confederation_test_reshare_rpd(const secp256k1_confederation_rpd *old_rpd, secp256k1_confederation_rpd *out, int remove_group, int inner_threshold) {
    const secp256k1_confederation_rpd_internal *old_internal = secp256k1_confederation_rpd_get(old_rpd);
    secp256k1_confederation_rpd_internal *new_internal = secp256k1_confederation_rpd_mut(out);
    uint32_t groups = remove_group ? 2 : 3;
    uint32_t count = remove_group ? 6 : 9;
    uint32_t i;
    *out = *old_rpd;
    new_internal->config_seq = 2;
    new_internal->outer_epoch = 2;
    new_internal->n_groups = groups;
    CHECK(secp256k1_confederation_rpd_hash(CTX, new_internal->previous_rpd_hash, old_rpd) == 1);
    for (i = 0; i < groups; i++) {
        new_internal->groups[i].share_epoch = 2;
    }
    new_internal->groups[0].threshold = inner_threshold;
    for (i = 0; i < count; i++) {
        secp256k1_ge pub;
        unsigned char hostsec[32] = {0};
        hostsec[0] = 0x30;
        hostsec[31] = (unsigned char)(i + 1);
        CHECK(secp256k1_confederation_hostpubkey_from_secret(CTX, &pub, hostsec) == 1);
        secp256k1_eckey_pubkey_serialize33(&pub, new_internal->roles[i].host_pubkey);
        secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
    }
    CHECK(old_internal->n_groups == 3);
    CHECK(secp256k1_confederation_rpd_validate(CTX, out) == 1);
}

static int confederation_test_reshare_run(const secp256k1_confederation_rpd *old_rpd, const secp256k1_confederation_ksd *old_ksd, secp256k1_confederation_rpd *new_rpd, secp256k1_confederation_ksd *new_ksd, secp256k1_confederation_transition *proposal, const unsigned char *session_id32, int tamper) {
    static const uint32_t helper_indices[4] = {0, 1, 3, 4};
    static const unsigned char *const shares[9] = {
        confederation_vec_share_0_0, confederation_vec_share_0_1, confederation_vec_share_0_2,
        confederation_vec_share_1_0, confederation_vec_share_1_1, confederation_vec_share_1_2,
        confederation_vec_share_2_0, confederation_vec_share_2_1, confederation_vec_share_2_2
    };
    secp256k1_confederation_rotation rotations[9];
    secp256k1_confederation_mask_row rows[4];
    secp256k1_confederation_reshare_dealing dealings[4];
    secp256k1_confederation_signature confirmations[4], authorizations[4], acknowledgments[9];
    secp256k1_confederation_role_id helpers[4];
    secp256k1_scalar sigmas[4];
    unsigned char delta_ciphertexts[4 * 4 * 32];
    unsigned char deal_ciphertexts[4 * 9 * 32];
    unsigned char new_shares[9 * 32];
    unsigned char matrix_hash[32], transition_hash[32];
    uint32_t old_count = secp256k1_confederation_rpd_role_count(secp256k1_confederation_rpd_get(old_rpd));
    uint32_t new_count = secp256k1_confederation_rpd_role_count(secp256k1_confederation_rpd_get(new_rpd));
    uint32_t i, j;
    helpers[0].group_id = 0;
    helpers[0].admin_id = 0;
    helpers[1].group_id = 0;
    helpers[1].admin_id = 1;
    helpers[2].group_id = 1;
    helpers[2].admin_id = 0;
    helpers[3].group_id = 1;
    helpers[3].admin_id = 1;
    for (i = 0; i < new_count; i++) {
        secp256k1_confederation_role_id role;
        unsigned char old_host[32] = {0}, new_host[32] = {0};
        role.group_id = secp256k1_confederation_rpd_get(old_rpd)->roles[i].group_id;
        role.admin_id = secp256k1_confederation_rpd_get(old_rpd)->roles[i].admin_id;
        old_host[30] = 0x10;
        old_host[31] = (unsigned char)(i + 1);
        new_host[0] = 0x30;
        new_host[31] = (unsigned char)(i + 1);
        if (!secp256k1_confederation_reshare_rotation_sign(CTX, &rotations[i], old_rpd, new_rpd, role, role, old_host, new_host, session_id32)) {
            return 0;
        }
        secp256k1_memclear_explicit(old_host, sizeof(old_host));
        secp256k1_memclear_explicit(new_host, sizeof(new_host));
    }
    if (!secp256k1_confederation_reshare_proposal_prepare(CTX, proposal, old_rpd, old_ksd, new_rpd, helpers, 4, rotations, new_count, session_id32)) {
        return 0;
    }
    {
        secp256k1_confederation_transition_internal *t = secp256k1_confederation_transition_mut(proposal);
        for (i = 0; i < old_count; i++) {
            secp256k1_confederation_role_id role;
            unsigned char hostsec[32] = {0};
            role.group_id = secp256k1_confederation_rpd_get(old_rpd)->roles[i].group_id;
            role.admin_id = secp256k1_confederation_rpd_get(old_rpd)->roles[i].admin_id;
            hostsec[30] = 0x10;
            hostsec[31] = (unsigned char)(i + 1);
            if (!secp256k1_confederation_mask_proposal_sign(CTX, &t->proposal_signatures[i], proposal, old_rpd, role, hostsec)) {
                return 0;
            }
            secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
        }
        t->proposal_signature_count = old_count;
    }
    {
        secp256k1_scalar weights[4];
        secp256k1_ge expected;
        if (!secp256k1_confederation_mask_weights(CTX, weights, &expected, old_rpd, old_ksd, helpers, 4, UINT32_MAX)) {
            return 0;
        }
        for (i = 0; i < 4; i++) {
            secp256k1_confederation_share share;
            unsigned char hostsec[32] = {0}, seed[32] = {0};
            secp256k1_confederation_role_id role;
            role.group_id = secp256k1_confederation_rpd_get(old_rpd)->roles[helper_indices[i]].group_id;
            role.admin_id = secp256k1_confederation_rpd_get(old_rpd)->roles[helper_indices[i]].admin_id;
            if (!secp256k1_confederation_share_wrap(CTX, &share, role.group_id, role.admin_id, shares[helper_indices[i]], old_ksd, old_rpd)) {
                return 0;
            }
            hostsec[30] = 0x10;
            hostsec[31] = (unsigned char)(helper_indices[i] + 1);
            seed[0] = 0xA0;
            seed[31] = (unsigned char)(i + 1);
            if (!secp256k1_confederation_mask_delta_row(CTX, &rows[i], delta_ciphertexts + i * 4 * 32, proposal, old_rpd, old_ksd, new_rpd, &share, &weights[i], i, hostsec, seed)) {
                return 0;
            }
            secp256k1_memclear_explicit(&share, sizeof(share));
            secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
            secp256k1_memclear_explicit(seed, sizeof(seed));
        }
    }
    for (i = 0; i < 4; i++) {
        unsigned char hostsec[32] = {0}, hash[32];
        hostsec[30] = 0x10;
        hostsec[31] = (unsigned char)(helper_indices[i] + 1);
        if (!secp256k1_confederation_mask_delta_verify(CTX, &sigmas[i], hash, proposal, old_rpd, old_ksd, rows, delta_ciphertexts, helpers[i], hostsec)) {
            return 0;
        }
        if (i == 0) {
            memcpy(matrix_hash, hash, 32);
        } else if (secp256k1_memcmp_var(hash, matrix_hash, 32) != 0) {
            return 0;
        }
        if (!secp256k1_confederation_mask_confirm_sign(CTX, &confirmations[i], proposal, old_rpd, helpers[i], hostsec, matrix_hash)) {
            return 0;
        }
        secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
    }
    for (i = 0; i < 4; i++) {
        unsigned char hostsec[32] = {0}, seed[32] = {0};
        hostsec[30] = 0x10;
        hostsec[31] = (unsigned char)(helper_indices[i] + 1);
        seed[0] = 0xA0;
        seed[31] = (unsigned char)(i + 1);
        if (!secp256k1_confederation_reshare_deal(CTX, &dealings[i], deal_ciphertexts + i * new_count * 32, proposal, old_rpd, new_rpd, rows, confirmations, matrix_hash, &sigmas[i], i, hostsec, seed)) {
            return 0;
        }
        {
            secp256k1_gej sigmaj;
            secp256k1_ge sigma_point;
            secp256k1_ecmult_gen_gej(&CTX->ecmult_gen_ctx, &sigmaj, &sigmas[i]);
            secp256k1_ge_set_gej(&sigma_point, &sigmaj);
            if (!secp256k1_ge_eq_var(&sigma_point, &dealings[i].outer[0])) {
                return 0;
            }
        }
        if (i == 0) {
            secp256k1_confederation_channel_context channel;
            secp256k1_confederation_role_id recipient = {0, 0};
            secp256k1_ge nonce;
            secp256k1_scalar ephemeral_sec, pad_sender, pad_recipient;
            unsigned char params_hash[32], new_host[32] = {0};
            CHECK(secp256k1_confederation_params_hash(CTX, params_hash, secp256k1_confederation_transition_get(proposal)) == 1);
            CHECK(secp256k1_eckey_pubkey_parse(&nonce, dealings[i].ephemeral_pubnonce, 33) == 1);
            secp256k1_confederation_mask_channel(&channel, secp256k1_confederation_transition_get(proposal), secp256k1_confederation_rpd_get(old_rpd), secp256k1_confederation_rpd_get(new_rpd), params_hash, 14, dealings[i].role, recipient, &nonce);
            CHECK(secp256k1_confederation_channel_dealer_scalar(CTX, &ephemeral_sec, seed, (const unsigned char *)"nonce", 5, "reshare-delta") == 1);
            new_host[0] = 0x30;
            new_host[31] = 1;
            CHECK(secp256k1_confederation_channel_pad(CTX, &pad_sender, secp256k1_confederation_rpd_get(old_rpd), secp256k1_confederation_rpd_get(new_rpd), &channel, &ephemeral_sec, hostsec, "reshare-deal") == 1);
            CHECK(secp256k1_confederation_channel_recipient_pad(CTX, &pad_recipient, secp256k1_confederation_rpd_get(old_rpd), secp256k1_confederation_rpd_get(new_rpd), &channel, new_host, "reshare-deal") == 1);
            CHECK(secp256k1_scalar_eq(&pad_sender, &pad_recipient) == 1);
            secp256k1_scalar_clear(&ephemeral_sec);
            secp256k1_scalar_clear(&pad_sender);
            secp256k1_scalar_clear(&pad_recipient);
            secp256k1_memclear_explicit(new_host, sizeof(new_host));
        }
        secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
        secp256k1_memclear_explicit(seed, sizeof(seed));
        secp256k1_scalar_clear(&sigmas[i]);
    }
    if (tamper) {
        deal_ciphertexts[0] ^= 1;
    }
    for (i = 0; i < new_count; i++) {
        secp256k1_confederation_role_id recipient;
        unsigned char hostsec[32] = {0};
        recipient.group_id = secp256k1_confederation_rpd_get(new_rpd)->roles[i].group_id;
        recipient.admin_id = secp256k1_confederation_rpd_get(new_rpd)->roles[i].admin_id;
        hostsec[0] = 0x30;
        hostsec[31] = (unsigned char)(i + 1);
        if (!secp256k1_confederation_reshare_recipient_share(CTX, new_shares + i * 32, new_ksd, proposal, old_rpd, old_ksd, new_rpd, rows, confirmations, matrix_hash, dealings, deal_ciphertexts, recipient, hostsec)) {
            return 0;
        }
        secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
    }
    for (i = 0; i < new_count; i++) {
        secp256k1_confederation_role_id role;
        unsigned char hostsec[32] = {0};
        role.group_id = secp256k1_confederation_rpd_get(new_rpd)->roles[i].group_id;
        role.admin_id = secp256k1_confederation_rpd_get(new_rpd)->roles[i].admin_id;
        if (!secp256k1_confederation_scalar_matches_pubshare(CTX, secp256k1_confederation_ksd_get(new_ksd), i, new_shares + i * 32)) {
            return 0;
        }
        acknowledgments[i].role = role;
        hostsec[0] = 0x30;
        hostsec[31] = (unsigned char)(i + 1);
        if (!secp256k1_confederation_reshare_transition_prepare(CTX, proposal, transition_hash, new_rpd, new_ksd)
                || !secp256k1_confederation_transition_evidence_sign(CTX, acknowledgments[i].signature, new_rpd, role, hostsec, transition_hash, "Confederation/transition/acknowledge")) {
            return 0;
        }
        secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
    }
    for (i = 0; i < 4; i++) {
        unsigned char hostsec[32] = {0};
        authorizations[i].role = helpers[i];
        hostsec[30] = 0x10;
        hostsec[31] = (unsigned char)(helper_indices[i] + 1);
        if (!secp256k1_confederation_transition_evidence_sign(CTX, authorizations[i].signature, old_rpd, helpers[i], hostsec, transition_hash, "Confederation/transition/authorize")) {
            return 0;
        }
        secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
    }
    if (!secp256k1_confederation_reshare_coordinator_finalize(CTX, proposal, old_rpd, old_ksd, new_rpd, new_ksd, authorizations, 4, acknowledgments, new_count)) {
        return 0;
    }
    for (j = 0; j < new_count; j++) {
        secp256k1_confederation_role_id role;
        unsigned char hostsec[32] = {0}, nonce[32] = {0};
        secp256k1_confederation_share share;
        secp256k1_confederation_recovery recovery;
        role.group_id = secp256k1_confederation_rpd_get(new_rpd)->roles[j].group_id;
        role.admin_id = secp256k1_confederation_rpd_get(new_rpd)->roles[j].admin_id;
        hostsec[0] = 0x30;
        hostsec[31] = (unsigned char)(j + 1);
        nonce[0] = 0xA1;
        nonce[31] = (unsigned char)(j + 1);
        if (!secp256k1_confederation_reshare_participant_finalize(CTX, &share, &recovery, proposal, old_rpd, old_ksd, new_rpd, new_ksd, role, new_shares + j * 32, hostsec, nonce)) {
            return 0;
        }
        secp256k1_memclear_explicit(&share, sizeof(share));
        secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
    }
    return 1;
}

static void run_confederation_reshare_test(void) {
    secp256k1_confederation_rpd rpd, new_rpd;
    secp256k1_confederation_ksd ksd, new_ksd;
    secp256k1_confederation_transition proposal;
    unsigned char session[32] = {0};
    session[0] = 0x91;
    CHECK(secp256k1_confederation_rpd_parse(CTX, &rpd, confederation_vec_rpd, sizeof(confederation_vec_rpd)) == 1);
    CHECK(secp256k1_confederation_ksd_parse(CTX, &ksd, confederation_vec_ksd, sizeof(confederation_vec_ksd), &rpd) == 1);
    confederation_test_reshare_rpd(&rpd, &new_rpd, 0, 3);
    CHECK(confederation_test_reshare_run(&rpd, &ksd, &new_rpd, &new_ksd, &proposal, session, 0) == 1);
    CHECK(secp256k1_ge_eq_var(&secp256k1_confederation_ksd_get(&new_ksd)->x, &secp256k1_confederation_ksd_get(&ksd)->x) == 1);
    CHECK(secp256k1_confederation_rpd_get(&new_rpd)->groups[0].threshold == 3);
    CHECK(secp256k1_confederation_rpd_get(&new_rpd)->outer_epoch == 2);
    {
        secp256k1_confederation_share old_share;
        CHECK(secp256k1_confederation_share_wrap(CTX, &old_share, 0, 0, confederation_vec_share_0_0, &ksd, &rpd) == 1);
        CHECK(secp256k1_confederation_share_validate(CTX, &old_share, &new_ksd, &new_rpd) == 0);
        secp256k1_memclear_explicit(&old_share, sizeof(old_share));
    }
    session[0] = 0x92;
    confederation_test_reshare_rpd(&rpd, &new_rpd, 1, 2);
    CHECK(confederation_test_reshare_run(&rpd, &ksd, &new_rpd, &new_ksd, &proposal, session, 0) == 1);
    CHECK(secp256k1_confederation_rpd_get(&new_rpd)->n_groups == 2);
    CHECK(secp256k1_confederation_rpd_role_count(secp256k1_confederation_rpd_get(&new_rpd)) == 6);
    CHECK(secp256k1_ge_eq_var(&secp256k1_confederation_ksd_get(&new_ksd)->x, &secp256k1_confederation_ksd_get(&ksd)->x) == 1);
    session[0] = 0x93;
    confederation_test_reshare_rpd(&rpd, &new_rpd, 0, 2);
    CHECK(confederation_test_reshare_run(&rpd, &ksd, &new_rpd, &new_ksd, &proposal, session, 1) == 0);
}

static void run_confederation_api_test(void) {
    secp256k1_confederation_rpd rpd;
    secp256k1_confederation_ksd ksd;
    secp256k1_confederation_transition transition;
    secp256k1_confederation_share shares[9];
    secp256k1_confederation_recovery recoveries[9];
    unsigned char hostsec[9 * 32] = {0};
    unsigned char dealer_seeds[9 * 32] = {0};
    unsigned char recovery_nonces[9 * 32] = {0};
    unsigned char work[16384];
    size_t worklen = sizeof(work);
    size_t i;
    CHECK(secp256k1_confederation_rpd_parse(CTX, &rpd, confederation_vec_rpd, sizeof(confederation_vec_rpd)) == 1);
    CHECK(secp256k1_confederation_dkg_work_size(CTX, &rpd) <= sizeof(work));
    for (i = 0; i < 9; i++) {
        hostsec[32 * i + 30] = 0x10;
        hostsec[32 * i + 31] = (unsigned char)(i + 1);
        dealer_seeds[32 * i] = 0xD0;
        dealer_seeds[32 * i + 31] = (unsigned char)(i + 1);
        recovery_nonces[32 * i] = 0x42;
        recovery_nonces[32 * i + 31] = (unsigned char)(i + 1);
    }
    CHECK(secp256k1_confederation_dkg(CTX, &ksd, &transition, &rpd, confederation_vec_dkg_session_seed, hostsec, dealer_seeds, recovery_nonces, shares, recoveries, work, &worklen) == 1);
    {
        unsigned char encoded[sizeof(confederation_vec_dkg_fixed_ksd)];
        size_t len = sizeof(encoded);
        CHECK(secp256k1_confederation_ksd_serialize(CTX, encoded, &len, &ksd, &rpd) == 1);
        CHECK(secp256k1_memcmp_var(encoded, confederation_vec_dkg_fixed_ksd, len) == 0);
        CHECK(secp256k1_memcmp_var(secp256k1_confederation_share_get(&shares[0])->scalar, confederation_vec_dkg_fixed_shares, 32) == 0);
    }
    {
        unsigned char encoded[sizeof(confederation_vec_dkg_fixed_transition)];
        size_t len = sizeof(encoded);
        CHECK(secp256k1_confederation_transition_serialize(CTX, encoded, &len, &transition, NULL, NULL, &rpd, &ksd) == 1);
        CHECK(secp256k1_memcmp_var(encoded, confederation_vec_dkg_fixed_transition, len) == 0);
        CHECK(secp256k1_confederation_transition_validate(CTX, &transition, NULL, NULL, &rpd, &ksd) == 1);
    }
    {
        unsigned char signature[64];
        unsigned char session_id[32] = {0};
        unsigned char message[32] = {0};
        unsigned char tweak_sequence[4] = {0};
        const uint32_t groups[2] = {0, 1};
        const uint32_t counts[2] = {2, 2};
        const uint32_t admins[4] = {0, 1, 0, 1};
        unsigned char secrands[4 * 32];
        secp256k1_xonly_pubkey pubkey;
        memset(secrands, 0x77, sizeof(secrands));
        session_id[0] = 0xB1;
        message[0] = 0xB2;
        CHECK(secp256k1_confederation_sign(CTX, signature, &rpd, &ksd, shares, hostsec, session_id, groups, 2, counts, admins, 4, tweak_sequence, sizeof(tweak_sequence), message, secrands) == 1);
        CHECK(secp256k1_confederation_ksd_pubkey_get(CTX, &pubkey, &ksd, &rpd) == 1);
        CHECK(secp256k1_schnorrsig_verify(CTX, signature, message, sizeof(message), &pubkey) == 1);
        session_id[0] = 0xB3;
        CHECK(secp256k1_confederation_sign(CTX, signature, &rpd, &ksd, shares, hostsec, session_id, groups, 1, counts, admins, 2, tweak_sequence, sizeof(tweak_sequence), message, secrands) == 0);
        {
            const uint32_t one_each[2] = {1, 1};
            const uint32_t two_admins[2] = {0, 0};
            session_id[0] = 0xB4;
            CHECK(secp256k1_confederation_sign(CTX, signature, &rpd, &ksd, shares, hostsec, session_id, groups, 2, one_each, two_admins, 2, tweak_sequence, sizeof(tweak_sequence), message, secrands) == 0);
        }
    }
    worklen = 1;
    CHECK(secp256k1_confederation_dkg(CTX, &ksd, &transition, &rpd, confederation_vec_dkg_session_seed, hostsec, dealer_seeds, recovery_nonces, shares, recoveries, work, &worklen) == 0);
    CHECK(worklen == secp256k1_confederation_dkg_work_size(CTX, &rpd));
    secp256k1_memclear_explicit(shares, sizeof(shares));
    secp256k1_memclear_explicit(recoveries, sizeof(recoveries));
    secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
    secp256k1_memclear_explicit(dealer_seeds, sizeof(dealer_seeds));
    secp256k1_memclear_explicit(recovery_nonces, sizeof(recovery_nonces));
}

/* The distributed DKG step interface (implementation plan section 3.8): every
 * role driven separately through byte buffers, against the fixed-seed vectors,
 * with restarts and every fault a step reports. */
#define CONF_API_ROLES 9
#define CONF_API_RECORD_LEN 382
#define CONF_API_CIPHERTEXTS_LEN (CONF_API_ROLES * 32)
#define CONF_API_EVIDENCE_LEN (4 + 72 * CONF_API_ROLES)

static void confederation_api_fixed_inputs(unsigned char *hostsec, unsigned char *dealer_seeds, unsigned char *recovery_nonces) {
    size_t i;
    memset(hostsec, 0, 32 * CONF_API_ROLES);
    memset(dealer_seeds, 0, 32 * CONF_API_ROLES);
    memset(recovery_nonces, 0, 32 * CONF_API_ROLES);
    for (i = 0; i < CONF_API_ROLES; i++) {
        hostsec[32 * i + 30] = 0x10;
        hostsec[32 * i + 31] = (unsigned char)(i + 1);
        dealer_seeds[32 * i] = 0xD0;
        dealer_seeds[32 * i + 31] = (unsigned char)(i + 1);
        recovery_nonces[32 * i] = 0x42;
        recovery_nonces[32 * i + 31] = (unsigned char)(i + 1);
    }
}

static void run_confederation_dkg_api_test(void) {
    secp256k1_confederation_rpd rpd;
    secp256k1_confederation_ksd ksd, role_ksd, coordinator_ksd;
    secp256k1_confederation_transition transition;
    secp256k1_confederation_fault_code fault;
    uint32_t fault_index;
    unsigned char hostsec[CONF_API_ROLES * 32], dealer_seeds[CONF_API_ROLES * 32], recovery_nonces[CONF_API_ROLES * 32];
    unsigned char records[CONF_API_ROLES * CONF_API_RECORD_LEN], ciphertexts[CONF_API_ROLES * CONF_API_CIPHERTEXTS_LEN];
    unsigned char broadcast[sizeof(confederation_vec_dkg_fixed_broadcast)], tampered[sizeof(confederation_vec_dkg_fixed_broadcast)];
    unsigned char authorizations[CONF_API_ROLES * 64], acknowledgments[CONF_API_ROLES * 64];
    unsigned char authorization_list[CONF_API_EVIDENCE_LEN], acknowledgment_list[CONF_API_EVIDENCE_LEN], bad_list[CONF_API_EVIDENCE_LEN];
    unsigned char transition_hash[32], role_hash[32], authorization[64], acknowledgment[64];
    unsigned char scratch_record[CONF_API_RECORD_LEN], scratch_ciphertexts[CONF_API_CIPHERTEXTS_LEN];
    unsigned char responses[CONF_API_ROLES * (32 + CONF_API_CIPHERTEXTS_LEN)];
    size_t record_len, ciphertexts_len, broadcast_len, evidence_len, response_len, len, len2;
    size_t i;

    confederation_api_fixed_inputs(hostsec, dealer_seeds, recovery_nonces);
    CHECK(secp256k1_confederation_rpd_parse(CTX, &rpd, confederation_vec_rpd, sizeof(confederation_vec_rpd)) == 1);

    /* Sizes. */
    CHECK(secp256k1_confederation_dkg_message_sizes(CTX, &rpd, &record_len, &ciphertexts_len, &broadcast_len, &evidence_len, &response_len) == 1);
    CHECK(record_len == CONF_API_RECORD_LEN && record_len == sizeof(confederation_vec_dkg_fixed_record_0));
    CHECK(ciphertexts_len == CONF_API_CIPHERTEXTS_LEN);
    CHECK(broadcast_len == sizeof(confederation_vec_dkg_fixed_broadcast));
    CHECK(evidence_len == CONF_API_EVIDENCE_LEN && evidence_len == sizeof(confederation_vec_dkg_fixed_authorizations));
    CHECK(response_len == 32 + CONF_API_CIPHERTEXTS_LEN);

    /* Step 1, every role, against the vectors; a restart reproduces it; a short
     * buffer reports its length. */
    for (i = 0; i < CONF_API_ROLES; i++) {
        len = record_len;
        len2 = ciphertexts_len;
        CHECK(secp256k1_confederation_dkg_participant_step1(CTX, records + i * record_len, &len, ciphertexts + i * ciphertexts_len, &len2, &rpd, i / 3, i % 3, hostsec + 32 * i, dealer_seeds + 32 * i, confederation_vec_dkg_session_seed) == 1);
        CHECK(len == record_len && len2 == ciphertexts_len);
    }
    CHECK(secp256k1_memcmp_var(records, confederation_vec_dkg_fixed_record_0, record_len) == 0);
    CHECK(secp256k1_memcmp_var(ciphertexts, confederation_vec_dkg_fixed_ciphertexts, sizeof(confederation_vec_dkg_fixed_ciphertexts)) == 0);
    len = record_len;
    len2 = ciphertexts_len;
    CHECK(secp256k1_confederation_dkg_participant_step1(CTX, scratch_record, &len, scratch_ciphertexts, &len2, &rpd, 0, 0, hostsec, dealer_seeds, confederation_vec_dkg_session_seed) == 1);
    CHECK(secp256k1_memcmp_var(scratch_record, records, record_len) == 0);
    CHECK(secp256k1_memcmp_var(scratch_ciphertexts, ciphertexts, ciphertexts_len) == 0);
    len = 1;
    len2 = ciphertexts_len;
    CHECK(secp256k1_confederation_dkg_participant_step1(CTX, scratch_record, &len, scratch_ciphertexts, &len2, &rpd, 0, 0, hostsec, dealer_seeds, confederation_vec_dkg_session_seed) == 0);
    CHECK(len == record_len);
    /* Another role's host key is refused. */
    len = record_len;
    len2 = ciphertexts_len;
    CHECK(secp256k1_confederation_dkg_participant_step1(CTX, scratch_record, &len, scratch_ciphertexts, &len2, &rpd, 0, 0, hostsec + 32, dealer_seeds, confederation_vec_dkg_session_seed) == 0);

    /* Step 2, coordinator: the broadcast, and a refused dealer named. */
    len = broadcast_len;
    CHECK(secp256k1_confederation_dkg_coordinator_step1(CTX, &fault, &fault_index, broadcast, &len, &rpd, confederation_vec_dkg_session_seed, records, sizeof(records), ciphertexts, sizeof(ciphertexts)) == 1);
    CHECK(fault == SECP256K1_CONFEDERATION_FAULT_NONE && fault_index == SECP256K1_CONFEDERATION_NO_SPECIFIC_ROLE);
    CHECK(len == broadcast_len);
    CHECK(secp256k1_memcmp_var(broadcast, confederation_vec_dkg_fixed_broadcast, broadcast_len) == 0);
    {
        unsigned char bad_records[sizeof(records)];
        unsigned char bad_ciphertexts[sizeof(ciphertexts)];
        unsigned char out[sizeof(broadcast)];
        memcpy(bad_records, records, sizeof(records));
        bad_records[3 * record_len + record_len - 1] ^= 1;
        len = sizeof(out);
        CHECK(secp256k1_confederation_dkg_coordinator_step1(CTX, &fault, &fault_index, out, &len, &rpd, confederation_vec_dkg_session_seed, bad_records, sizeof(bad_records), ciphertexts, sizeof(ciphertexts)) == 0);
        CHECK(fault == SECP256K1_CONFEDERATION_FAULT_ROLE && fault_index == 3);
        memcpy(bad_ciphertexts, ciphertexts, sizeof(ciphertexts));
        bad_ciphertexts[5 * ciphertexts_len + 40] ^= 1;
        len = sizeof(out);
        CHECK(secp256k1_confederation_dkg_coordinator_step1(CTX, &fault, &fault_index, out, &len, &rpd, confederation_vec_dkg_session_seed, records, sizeof(records), bad_ciphertexts, sizeof(bad_ciphertexts)) == 0);
        CHECK(fault == SECP256K1_CONFEDERATION_FAULT_ROLE && fault_index == 5);
        len = sizeof(out);
        CHECK(secp256k1_confederation_dkg_coordinator_step1(CTX, &fault, &fault_index, out, &len, &rpd, confederation_vec_dkg_session_seed, records, sizeof(records) - 1, ciphertexts, sizeof(ciphertexts)) == 0);
        CHECK(fault == SECP256K1_CONFEDERATION_FAULT_INVALID_INPUT);
    }

    /* Step 3, every role: the role derives the KSD and the genesis itself. */
    for (i = 0; i < CONF_API_ROLES; i++) {
        CHECK(secp256k1_confederation_dkg_participant_step2(CTX, &fault, &fault_index, &role_ksd, role_hash, authorizations + 64 * i, &rpd, i / 3, i % 3, hostsec + 32 * i, confederation_vec_dkg_session_seed, records + i * record_len, record_len, broadcast, broadcast_len) == 1);
        CHECK(fault == SECP256K1_CONFEDERATION_FAULT_NONE);
        CHECK(secp256k1_memcmp_var(role_hash, confederation_vec_dkg_fixed_transition_hash, 32) == 0);
    }
    memcpy(transition_hash, role_hash, 32);
    {
        unsigned char encoded[sizeof(confederation_vec_dkg_fixed_ksd)];
        len = sizeof(encoded);
        CHECK(secp256k1_confederation_ksd_serialize(CTX, encoded, &len, &role_ksd, &rpd) == 1);
        CHECK(len == sizeof(encoded) && secp256k1_memcmp_var(encoded, confederation_vec_dkg_fixed_ksd, len) == 0);
    }
    /* A restart reproduces role 0's step 2. */
    CHECK(secp256k1_confederation_dkg_participant_step2(CTX, &fault, &fault_index, &ksd, role_hash, authorization, &rpd, 0, 0, hostsec, confederation_vec_dkg_session_seed, records, record_len, broadcast, broadcast_len) == 1);
    CHECK(secp256k1_memcmp_var(authorization, authorizations, 64) == 0);
    CHECK(secp256k1_memcmp_var(authorization, confederation_vec_dkg_fixed_authorizations + 4 + 8, 64) == 0);
    /* Rejections, each with the fault section 7.4 assigns. */
    CHECK(secp256k1_confederation_dkg_participant_step2(CTX, &fault, &fault_index, &ksd, role_hash, authorization, &rpd, 0, 0, hostsec, confederation_vec_dkg_session_seed, records, record_len, confederation_vec_dkg_fixed_broadcast_bad_record, sizeof(confederation_vec_dkg_fixed_broadcast_bad_record)) == 0);
    CHECK(fault == SECP256K1_CONFEDERATION_FAULT_COORDINATOR);
    CHECK(secp256k1_confederation_dkg_participant_step2(CTX, &fault, &fault_index, &ksd, role_hash, authorization, &rpd, 0, 1, hostsec + 32, confederation_vec_dkg_session_seed, records + record_len, record_len, confederation_vec_dkg_fixed_broadcast_bad_record, sizeof(confederation_vec_dkg_fixed_broadcast_bad_record)) == 0);
    CHECK(fault == SECP256K1_CONFEDERATION_FAULT_UNKNOWN && fault_index == 0);
    CHECK(secp256k1_confederation_dkg_participant_step2(CTX, &fault, &fault_index, &ksd, role_hash, authorization, &rpd, 0, 0, hostsec, confederation_vec_dkg_session_seed, records, record_len, confederation_vec_dkg_fixed_broadcast_replaced_own_record, sizeof(confederation_vec_dkg_fixed_broadcast_replaced_own_record)) == 0);
    CHECK(fault == SECP256K1_CONFEDERATION_FAULT_COORDINATOR);
    CHECK(secp256k1_confederation_dkg_participant_step2(CTX, &fault, &fault_index, &ksd, role_hash, authorization, &rpd, 0, 1, hostsec + 32, confederation_vec_dkg_session_seed, records + record_len, record_len, confederation_vec_dkg_fixed_broadcast_replaced_own_record, sizeof(confederation_vec_dkg_fixed_broadcast_replaced_own_record)) == 0);
    CHECK(fault == SECP256K1_CONFEDERATION_FAULT_ROLE_OR_COORDINATOR);
    {
        unsigned char other_seed[32];
        memcpy(other_seed, confederation_vec_dkg_session_seed, 32);
        other_seed[0] ^= 1;
        CHECK(secp256k1_confederation_dkg_participant_step2(CTX, &fault, &fault_index, &ksd, role_hash, authorization, &rpd, 0, 0, hostsec, other_seed, records, record_len, broadcast, broadcast_len) == 0);
        CHECK(fault == SECP256K1_CONFEDERATION_FAULT_COORDINATOR);
    }
    CHECK(secp256k1_confederation_dkg_participant_step2(CTX, &fault, &fault_index, &ksd, role_hash, authorization, &rpd, 0, 0, hostsec, confederation_vec_dkg_session_seed, records + record_len, record_len, broadcast, broadcast_len) == 0);
    CHECK(fault == SECP256K1_CONFEDERATION_FAULT_COORDINATOR);
    {
        unsigned char zero[64] = {0};
        CHECK(secp256k1_memcmp_var(authorization, zero, 64) == 0);
    }
    memcpy(tampered, broadcast, broadcast_len);
    tampered[broadcast_len - CONF_API_ROLES * 32 + 31] ^= 1;
    CHECK(secp256k1_confederation_dkg_participant_step2(CTX, &fault, &fault_index, &ksd, role_hash, authorization, &rpd, 0, 0, hostsec, confederation_vec_dkg_session_seed, records, record_len, tampered, broadcast_len) == 0);
    CHECK(fault == SECP256K1_CONFEDERATION_FAULT_ROLE_OR_COORDINATOR);

    /* Investigation of that tampered sum names the coordinator; of the honest
     * broadcast, nobody. */
    for (i = 0; i < CONF_API_ROLES; i++) {
        len = response_len;
        CHECK(secp256k1_confederation_dkg_investigation_response(CTX, responses + i * response_len, &len, &rpd, confederation_vec_dkg_session_seed, i / 3, i % 3, ciphertexts + i * ciphertexts_len, ciphertexts_len) == 1);
    }
    CHECK(secp256k1_confederation_dkg_investigate(CTX, &fault, &fault_index, &rpd, 0, 0, hostsec, tampered, broadcast_len, responses, sizeof(responses)) == 1);
    CHECK(fault == SECP256K1_CONFEDERATION_FAULT_COORDINATOR);
    CHECK(secp256k1_confederation_dkg_investigate(CTX, &fault, &fault_index, &rpd, 0, 0, hostsec, broadcast, broadcast_len, responses, sizeof(responses)) == 1);
    CHECK(fault == SECP256K1_CONFEDERATION_FAULT_NONE);

    /* Step 4: the authorization list, and checking one. */
    len = 1;
    CHECK(secp256k1_confederation_dkg_evidence_list_write(CTX, authorization_list, &len, &rpd, authorizations) == 0);
    CHECK(len == evidence_len);
    CHECK(secp256k1_confederation_dkg_evidence_list_write(CTX, authorization_list, &len, &rpd, authorizations) == 1);
    CHECK(secp256k1_memcmp_var(authorization_list, confederation_vec_dkg_fixed_authorizations, evidence_len) == 0);
    CHECK(secp256k1_confederation_dkg_verify_evidence(CTX, &fault, &fault_index, &rpd, transition_hash, SECP256K1_CONFEDERATION_EVIDENCE_AUTHORIZE, authorization_list, evidence_len) == 1);
    CHECK(fault == SECP256K1_CONFEDERATION_FAULT_NONE);
    CHECK(secp256k1_confederation_dkg_verify_evidence(CTX, &fault, &fault_index, &rpd, transition_hash, SECP256K1_CONFEDERATION_EVIDENCE_ACKNOWLEDGE, authorization_list, evidence_len) == 0);
    CHECK(fault == SECP256K1_CONFEDERATION_FAULT_ROLE_OR_COORDINATOR && fault_index == 0);
    memcpy(bad_list, authorization_list, evidence_len);
    bad_list[4 + 72 * 2 + 8 + 10] ^= 1;
    CHECK(secp256k1_confederation_dkg_verify_evidence(CTX, &fault, &fault_index, &rpd, transition_hash, SECP256K1_CONFEDERATION_EVIDENCE_AUTHORIZE, bad_list, evidence_len) == 0);
    CHECK(fault == SECP256K1_CONFEDERATION_FAULT_ROLE_OR_COORDINATOR && fault_index == 2);
    CHECK(secp256k1_confederation_dkg_verify_evidence(CTX, &fault, &fault_index, &rpd, transition_hash, SECP256K1_CONFEDERATION_EVIDENCE_AUTHORIZE, authorization_list, evidence_len - 72) == 0);
    CHECK(fault == SECP256K1_CONFEDERATION_FAULT_COORDINATOR);
    memcpy(bad_list, authorization_list, evidence_len);
    memcpy(bad_list + 4, authorization_list + 4 + 72, 72);
    memcpy(bad_list + 4 + 72, authorization_list + 4, 72);
    CHECK(secp256k1_confederation_dkg_verify_evidence(CTX, &fault, &fault_index, &rpd, transition_hash, SECP256K1_CONFEDERATION_EVIDENCE_AUTHORIZE, bad_list, evidence_len) == 0);
    CHECK(fault == SECP256K1_CONFEDERATION_FAULT_COORDINATOR);

    /* Step 5: acknowledgment only over a complete, valid authorization list. */
    for (i = 0; i < CONF_API_ROLES; i++) {
        CHECK(secp256k1_confederation_dkg_participant_acknowledge(CTX, &fault, &fault_index, acknowledgments + 64 * i, &rpd, i / 3, i % 3, hostsec + 32 * i, transition_hash, authorization_list, evidence_len) == 1);
    }
    CHECK(secp256k1_confederation_dkg_participant_acknowledge(CTX, &fault, &fault_index, acknowledgment, &rpd, 0, 0, hostsec, transition_hash, authorization_list, evidence_len - 72) == 0);
    {
        unsigned char zero[64] = {0};
        CHECK(secp256k1_memcmp_var(acknowledgment, zero, 64) == 0);
    }
    memcpy(bad_list, authorization_list, evidence_len);
    bad_list[4 + 72 * 7 + 8 + 3] ^= 1;
    CHECK(secp256k1_confederation_dkg_participant_acknowledge(CTX, &fault, &fault_index, acknowledgment, &rpd, 0, 0, hostsec, transition_hash, bad_list, evidence_len) == 0);
    CHECK(fault == SECP256K1_CONFEDERATION_FAULT_ROLE_OR_COORDINATOR && fault_index == 7);
    len = evidence_len;
    CHECK(secp256k1_confederation_dkg_evidence_list_write(CTX, acknowledgment_list, &len, &rpd, acknowledgments) == 1);
    CHECK(secp256k1_memcmp_var(acknowledgment_list, confederation_vec_dkg_fixed_acknowledgments, evidence_len) == 0);

    /* Step 6, coordinator: its own KSD, and the certified genesis. */
    CHECK(secp256k1_confederation_dkg_derive_ksd(CTX, &coordinator_ksd, &rpd, broadcast, broadcast_len) == 1);
    {
        unsigned char a[sizeof(confederation_vec_dkg_fixed_ksd)], b[sizeof(confederation_vec_dkg_fixed_ksd)];
        size_t la = sizeof(a), lb = sizeof(b);
        CHECK(secp256k1_confederation_ksd_serialize(CTX, a, &la, &coordinator_ksd, &rpd) == 1);
        CHECK(secp256k1_confederation_ksd_serialize(CTX, b, &lb, &role_ksd, &rpd) == 1);
        CHECK(la == lb && secp256k1_memcmp_var(a, b, la) == 0);
    }
    memcpy(bad_list, acknowledgment_list, evidence_len);
    bad_list[4 + 72 * 4 + 8 + 20] ^= 1;
    CHECK(secp256k1_confederation_dkg_coordinator_finalize(CTX, &fault, &fault_index, &transition, &rpd, &coordinator_ksd, authorization_list, evidence_len, bad_list, evidence_len) == 0);
    CHECK(fault == SECP256K1_CONFEDERATION_FAULT_ROLE && fault_index == 4);
    CHECK(secp256k1_confederation_dkg_coordinator_finalize(CTX, &fault, &fault_index, &transition, &rpd, &coordinator_ksd, authorization_list, evidence_len, acknowledgment_list, evidence_len) == 1);
    CHECK(fault == SECP256K1_CONFEDERATION_FAULT_NONE);
    {
        unsigned char encoded[sizeof(confederation_vec_dkg_fixed_transition)];
        len = sizeof(encoded);
        CHECK(secp256k1_confederation_transition_serialize(CTX, encoded, &len, &transition, NULL, NULL, &rpd, &coordinator_ksd) == 1);
        CHECK(len == sizeof(encoded) && secp256k1_memcmp_var(encoded, confederation_vec_dkg_fixed_transition, len) == 0);
    }

    /* Step 7, every role: the share is recomputed, never handed in. */
    for (i = 0; i < CONF_API_ROLES; i++) {
        secp256k1_confederation_share share;
        secp256k1_confederation_recovery recovery;
        CHECK(secp256k1_confederation_dkg_participant_finalize(CTX, &share, &recovery, &transition, &rpd, &role_ksd, i / 3, i % 3, hostsec + 32 * i, records + i * record_len, record_len, broadcast, broadcast_len, recovery_nonces + 32 * i) == 1);
        CHECK(secp256k1_memcmp_var(secp256k1_confederation_share_get(&share)->scalar, confederation_vec_dkg_fixed_shares + 32 * i, 32) == 0);
        if (i == 0) {
            unsigned char encoded[SECP256K1_CONFEDERATION_RECOVERY_SIZE];
            len = sizeof(encoded);
            CHECK(secp256k1_confederation_recovery_serialize(CTX, encoded, &len, &recovery) == 1);
            CHECK(len == sizeof(confederation_vec_dkg_fixed_recovery) && secp256k1_memcmp_var(encoded, confederation_vec_dkg_fixed_recovery, len) == 0);
        }
        secp256k1_memclear_explicit(&share, sizeof(share));
        secp256k1_memclear_explicit(&recovery, sizeof(recovery));
    }
    {
        secp256k1_confederation_share share;
        secp256k1_confederation_recovery recovery;
        /* Another role's record, or a broadcast that is not the one certified. */
        CHECK(secp256k1_confederation_dkg_participant_finalize(CTX, &share, &recovery, &transition, &rpd, &role_ksd, 0, 0, hostsec, records + record_len, record_len, broadcast, broadcast_len, recovery_nonces) == 0);
        CHECK(secp256k1_confederation_dkg_participant_finalize(CTX, &share, &recovery, &transition, &rpd, &role_ksd, 0, 0, hostsec, records, record_len, tampered, broadcast_len, recovery_nonces) == 0);
    }
    secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
    secp256k1_memclear_explicit(dealer_seeds, sizeof(dealer_seeds));
    secp256k1_memclear_explicit(recovery_nonces, sizeof(recovery_nonces));
}

/* The distributed signing step interface (implementation plan section 3.8):
 * every signer and both coordinator roles driven separately through bytes,
 * under three x-only tweaks as an application deriving a key would apply, and
 * every misuse the signer state must refuse. */
#define CONF_SIGN_SIGNERS 4

typedef struct {
    secp256k1_confederation_sign_session session;
    unsigned char d_sign[SECP256K1_CONFEDERATION_MAX_D_SIGN_SIZE];
    size_t d_sign_len;
    unsigned char transcript[SECP256K1_CONFEDERATION_MAX_NONCE_TRANSCRIPT_SIZE];
    size_t transcript_len;
    unsigned char certificate[SECP256K1_CONFEDERATION_MAX_CONFIRMATION_SIZE];
    size_t certificate_len;
} confederation_sign_api_round;

static void confederation_sign_api_secrand(unsigned char *out32, unsigned char attempt, unsigned char signer) {
    memset(out32, 0x3C, 32);
    out32[0] = attempt;
    out32[31] = signer;
}

static void run_confederation_sign_api_test(void) {
    static const uint32_t groups[2] = {0, 1};
    static const uint32_t counts[2] = {2, 2};
    static const uint32_t admins[4] = {0, 1, 0, 1};
    static const uint32_t role_of[4] = {0, 1, 3, 4};
    secp256k1_confederation_rpd rpd;
    secp256k1_confederation_ksd ksd;
    secp256k1_confederation_transition transition;
    secp256k1_confederation_share shares[CONF_API_ROLES];
    secp256k1_confederation_recovery recoveries[CONF_API_ROLES];
    secp256k1_confederation_signer signers[CONF_SIGN_SIGNERS], spare;
    confederation_sign_api_round round, other;
    unsigned char hostsec[CONF_API_ROLES * 32], dealer_seeds[CONF_API_ROLES * 32], recovery_nonces[CONF_API_ROLES * 32];
    unsigned char work[16384];
    unsigned char session_id[32] = {0}, message[32] = {0}, other_message[32] = {0};
    unsigned char tweaks[4 + 3 * 33];
    unsigned char pubnonces[CONF_SIGN_SIGNERS][66], confirmations[CONF_SIGN_SIGNERS][64], partials[CONF_SIGN_SIGNERS][32];
    unsigned char group_partials[2 * SECP256K1_CONFEDERATION_GROUP_PARTIAL_SIZE];
    unsigned char secrand[32], zero[32] = {0}, sig[64], spare_nonce[66], spare_confirmation[64], spare_partial[32];
    const unsigned char *pointers[CONF_SIGN_SIGNERS];
    secp256k1_xonly_pubkey key;
    size_t worklen = sizeof(work), transcript_len, certificate_len, i;

    confederation_api_fixed_inputs(hostsec, dealer_seeds, recovery_nonces);
    CHECK(secp256k1_confederation_rpd_parse(CTX, &rpd, confederation_vec_rpd, sizeof(confederation_vec_rpd)) == 1);
    CHECK(secp256k1_confederation_dkg(CTX, &ksd, &transition, &rpd, confederation_vec_dkg_session_seed, hostsec, dealer_seeds, recovery_nonces, shares, recoveries, work, &worklen) == 1);

    /* Three x-only tweaks, and the key they lead to. */
    secp256k1_write_be32(tweaks, 3);
    CHECK(secp256k1_confederation_ksd_pubkey_get(CTX, &key, &ksd, &rpd) == 1);
    for (i = 0; i < 3; i++) {
        unsigned char *t = tweaks + 4 + 33 * i;
        secp256k1_pubkey full;
        memset(t, 0, 32);
        t[0] = 0x11;
        t[31] = (unsigned char)(i + 7);
        t[32] = 1;
        CHECK(secp256k1_xonly_pubkey_tweak_add(CTX, &full, &key, t) == 1);
        CHECK(secp256k1_xonly_pubkey_from_pubkey(CTX, &key, NULL, &full) == 1);
    }
    session_id[0] = 0xC1;
    message[0] = 0xC2;
    other_message[0] = 0xC3;

    /* 1. Every party builds the session; two builds agree byte for byte, and a
     *    D_sign for another selection is refused. */
    round.d_sign_len = sizeof(round.d_sign);
    CHECK(secp256k1_confederation_sign_session_init(CTX, &round.session, round.d_sign, &round.d_sign_len, &rpd, &ksd, session_id, groups, 2, counts, admins, 4, tweaks, sizeof(tweaks)) == 1);
    other.d_sign_len = sizeof(other.d_sign);
    CHECK(secp256k1_confederation_sign_session_init(CTX, &other.session, other.d_sign, &other.d_sign_len, &rpd, &ksd, session_id, groups, 2, counts, admins, 4, tweaks, sizeof(tweaks)) == 1);
    CHECK(round.d_sign_len == other.d_sign_len && secp256k1_memcmp_var(round.d_sign, other.d_sign, round.d_sign_len) == 0);
    CHECK(secp256k1_confederation_sign_session_check(CTX, &round.session, &rpd, &ksd, other.d_sign, other.d_sign_len) == 1);
    {
        static const uint32_t admins_other[4] = {0, 2, 0, 1};
        other.d_sign_len = sizeof(other.d_sign);
        CHECK(secp256k1_confederation_sign_session_init(CTX, &other.session, other.d_sign, &other.d_sign_len, &rpd, &ksd, session_id, groups, 2, counts, admins_other, 4, tweaks, sizeof(tweaks)) == 1);
        CHECK(secp256k1_confederation_sign_session_check(CTX, &round.session, &rpd, &ksd, other.d_sign, other.d_sign_len) == 0);
    }
    CHECK(secp256k1_confederation_sign_message_sizes(CTX, &round.session, NULL, &transcript_len, &certificate_len) == 1);
    CHECK(transcript_len == 12 + 74 * CONF_SIGN_SIGNERS && certificate_len == 44 + 72 * CONF_SIGN_SIGNERS);

    /* 2. Every signer: a nonce, from fresh randomness that is wiped. */
    for (i = 0; i < CONF_SIGN_SIGNERS; i++) {
        confederation_sign_api_secrand(secrand, 1, (unsigned char)i);
        CHECK(secp256k1_confederation_signer_nonce_gen(CTX, &signers[i], pubnonces[i], &round.session, &rpd, &ksd, &shares[role_of[i]], round.d_sign, round.d_sign_len, secrand) == 1);
        CHECK(secp256k1_memcmp_var(secrand, zero, 32) == 0);
        pointers[i] = pubnonces[i];
    }
    /* 3. The outer coordinator's transcript. */
    round.transcript_len = sizeof(round.transcript);
    CHECK(secp256k1_confederation_nonce_transcript_write(CTX, round.transcript, &round.transcript_len, &round.session, pointers) == 1);
    CHECK(round.transcript_len == transcript_len);
    /* A transcript carrying another nonce for signer 0 is not signer 0's to confirm. */
    {
        unsigned char bad_transcript[SECP256K1_CONFEDERATION_MAX_NONCE_TRANSCRIPT_SIZE];
        size_t bad_len = sizeof(bad_transcript);
        confederation_sign_api_secrand(secrand, 9, 0);
        CHECK(secp256k1_confederation_signer_nonce_gen(CTX, &spare, spare_nonce, &round.session, &rpd, &ksd, &shares[0], round.d_sign, round.d_sign_len, secrand) == 1);
        pointers[0] = spare_nonce;
        CHECK(secp256k1_confederation_nonce_transcript_write(CTX, bad_transcript, &bad_len, &round.session, pointers) == 1);
        pointers[0] = pubnonces[0];
        CHECK(secp256k1_confederation_signer_confirm(CTX, &signers[0], spare_confirmation, &round.session, &rpd, &ksd, round.d_sign, round.d_sign_len, bad_transcript, bad_len, message, hostsec) == 0);
        /* ...and the refusal wiped signer 0's state: it is gone for this attempt. */
        CHECK(secp256k1_confederation_signer_confirm(CTX, &signers[0], confirmations[0], &round.session, &rpd, &ksd, round.d_sign, round.d_sign_len, round.transcript, round.transcript_len, message, hostsec) == 0);
        secp256k1_confederation_signer_abort(CTX, &spare);
    }
    /* A fresh attempt, under a new session identifier, as the protocol requires. */
    session_id[0] = 0xC4;
    round.d_sign_len = sizeof(round.d_sign);
    CHECK(secp256k1_confederation_sign_session_init(CTX, &round.session, round.d_sign, &round.d_sign_len, &rpd, &ksd, session_id, groups, 2, counts, admins, 4, tweaks, sizeof(tweaks)) == 1);
    for (i = 0; i < CONF_SIGN_SIGNERS; i++) {
        confederation_sign_api_secrand(secrand, 2, (unsigned char)i);
        CHECK(secp256k1_confederation_signer_nonce_gen(CTX, &signers[i], pubnonces[i], &round.session, &rpd, &ksd, &shares[role_of[i]], round.d_sign, round.d_sign_len, secrand) == 1);
        pointers[i] = pubnonces[i];
    }
    round.transcript_len = sizeof(round.transcript);
    CHECK(secp256k1_confederation_nonce_transcript_write(CTX, round.transcript, &round.transcript_len, &round.session, pointers) == 1);

    /* A partial before confirmation is refused, and costs the state. */
    confederation_sign_api_secrand(secrand, 8, 1);
    CHECK(secp256k1_confederation_signer_nonce_gen(CTX, &spare, spare_nonce, &round.session, &rpd, &ksd, &shares[1], round.d_sign, round.d_sign_len, secrand) == 1);
    CHECK(secp256k1_confederation_signer_partial(CTX, spare_partial, &spare, &round.session, &rpd, &ksd, &shares[1], round.d_sign, round.d_sign_len, round.transcript, round.transcript_len, message, round.certificate, 0) == 0);

    /* 4. Every signer confirms -- once. */
    for (i = 0; i < CONF_SIGN_SIGNERS; i++) {
        CHECK(secp256k1_confederation_signer_confirm(CTX, &signers[i], confirmations[i], &round.session, &rpd, &ksd, round.d_sign, round.d_sign_len, round.transcript, round.transcript_len, message, hostsec + 32 * role_of[i]) == 1);
        pointers[i] = confirmations[i];
    }
    {
        secp256k1_confederation_signer copy = signers[1];
        CHECK(secp256k1_confederation_signer_confirm(CTX, &copy, spare_confirmation, &round.session, &rpd, &ksd, round.d_sign, round.d_sign_len, round.transcript, round.transcript_len, other_message, hostsec + 32 * role_of[1]) == 0);
        secp256k1_memclear_explicit(&copy, sizeof(copy));
    }
    /* 5. The outer coordinator's certificate; anyone can check it. */
    round.certificate_len = sizeof(round.certificate);
    CHECK(secp256k1_confederation_confirmation_certificate_write(CTX, round.certificate, &round.certificate_len, &round.session, round.d_sign, round.d_sign_len, round.transcript, round.transcript_len, message, pointers) == 1);
    CHECK(secp256k1_confederation_confirmation_verify(CTX, &round.session, &rpd, &ksd, round.d_sign, round.d_sign_len, round.transcript, round.transcript_len, message, round.certificate, round.certificate_len) == 1);
    CHECK(secp256k1_confederation_confirmation_verify(CTX, &round.session, &rpd, &ksd, round.d_sign, round.d_sign_len, round.transcript, round.transcript_len, other_message, round.certificate, round.certificate_len) == 0);

    /* A partial under a certificate for another message is refused. */
    {
        secp256k1_confederation_signer copy = signers[2];
        CHECK(secp256k1_confederation_signer_partial(CTX, spare_partial, &copy, &round.session, &rpd, &ksd, &shares[role_of[2]], round.d_sign, round.d_sign_len, round.transcript, round.transcript_len, other_message, round.certificate, round.certificate_len) == 0);
        secp256k1_memclear_explicit(&copy, sizeof(copy));
    }
    /* 6. Every signer's partial; the state is consumed, so a second one fails. */
    for (i = 0; i < CONF_SIGN_SIGNERS; i++) {
        CHECK(secp256k1_confederation_signer_partial(CTX, partials[i], &signers[i], &round.session, &rpd, &ksd, &shares[role_of[i]], round.d_sign, round.d_sign_len, round.transcript, round.transcript_len, message, round.certificate, round.certificate_len) == 1);
        CHECK(secp256k1_confederation_member_partial_verify(CTX, partials[i], &round.session, &rpd, &ksd, round.d_sign, round.d_sign_len, round.transcript, round.transcript_len, message, round.certificate, round.certificate_len, (uint32_t)i) == 1);
        CHECK(secp256k1_confederation_signer_partial(CTX, spare_partial, &signers[i], &round.session, &rpd, &ksd, &shares[role_of[i]], round.d_sign, round.d_sign_len, round.transcript, round.transcript_len, message, round.certificate, round.certificate_len) == 0);
    }
    CHECK(secp256k1_confederation_member_partial_verify(CTX, partials[0], &round.session, &rpd, &ksd, round.d_sign, round.d_sign_len, round.transcript, round.transcript_len, message, round.certificate, round.certificate_len, 1) == 0);
    /* 7. Each group coordinator; 8. the outer coordinator. */
    for (i = 0; i < 2; i++) {
        pointers[0] = partials[2 * i];
        pointers[1] = partials[2 * i + 1];
        CHECK(secp256k1_confederation_group_partial_aggregate(CTX, group_partials + SECP256K1_CONFEDERATION_GROUP_PARTIAL_SIZE * i, &round.session, &rpd, &ksd, round.d_sign, round.d_sign_len, round.transcript, round.transcript_len, message, round.certificate, round.certificate_len, (uint32_t)i, pointers) == 1);
        CHECK(secp256k1_confederation_group_partial_verify(CTX, group_partials + SECP256K1_CONFEDERATION_GROUP_PARTIAL_SIZE * i, &round.session, &rpd, &ksd, round.d_sign, round.d_sign_len, round.transcript, round.transcript_len, message, round.certificate, round.certificate_len, (uint32_t)i) == 1);
    }
    CHECK(secp256k1_read_be32(group_partials) == 0 && secp256k1_read_be32(group_partials + 36) == 1);
    CHECK(secp256k1_confederation_group_partial_verify(CTX, group_partials, &round.session, &rpd, &ksd, round.d_sign, round.d_sign_len, round.transcript, round.transcript_len, message, round.certificate, round.certificate_len, 1) == 0);
    CHECK(secp256k1_confederation_outer_aggregate(CTX, sig, &round.session, &rpd, &ksd, round.d_sign, round.d_sign_len, round.transcript, round.transcript_len, message, round.certificate, round.certificate_len, group_partials) == 1);
    CHECK(secp256k1_schnorrsig_verify(CTX, sig, message, sizeof(message), &key) == 1);

    /* The one-process path signs under the same tweaks, with caller randomness. */
    {
        unsigned char secrands[CONF_SIGN_SIGNERS * 32];
        memset(secrands, 0x4D, sizeof(secrands));
        for (i = 0; i < CONF_SIGN_SIGNERS; i++) {
            secrands[32 * i] = (unsigned char)i;
        }
        session_id[0] = 0xC5;
        CHECK(secp256k1_confederation_sign(CTX, sig, &rpd, &ksd, shares, hostsec, session_id, groups, 2, counts, admins, 4, tweaks, sizeof(tweaks), message, secrands) == 1);
        CHECK(secp256k1_schnorrsig_verify(CTX, sig, message, sizeof(message), &key) == 1);
        CHECK(secp256k1_memcmp_var(secrands, zero, 32) == 0);
    }
    secp256k1_confederation_signer_abort(CTX, &spare);
    secp256k1_memclear_explicit(shares, sizeof(shares));
    secp256k1_memclear_explicit(recoveries, sizeof(recoveries));
    secp256k1_memclear_explicit(hostsec, sizeof(hostsec));
    secp256k1_memclear_explicit(dealer_seeds, sizeof(dealer_seeds));
    secp256k1_memclear_explicit(recovery_nonces, sizeof(recovery_nonces));
}

static void run_confederation_primitives_test(void) {
    secp256k1_scalar coeffs[3], x, value, expected_int;
    secp256k1_ge commitments[3], evaluated, expected;
    uint32_t coordinates[3] = {1, 2, 3};
    uint32_t duplicate[2] = {1, 1};
    size_t i;
    secp256k1_scalar_set_int(&coeffs[0], 5);
    secp256k1_scalar_set_int(&coeffs[1], 7);
    secp256k1_scalar_set_int(&coeffs[2], 11);
    secp256k1_scalar_set_int(&x, 3);
    secp256k1_confederation_poly_eval(&value, coeffs, 3, &x);
    secp256k1_scalar_set_int(&expected_int, 125);
    CHECK(secp256k1_scalar_eq(&value, &expected_int));
    CHECK(secp256k1_confederation_commit_coefficients(CTX, commitments, coeffs, 3) == 1);
    CHECK(secp256k1_confederation_eval_commitment_checked(&evaluated, commitments, 3, &x) == 1);
    {
        secp256k1_gej expected_j;
        secp256k1_ecmult_gen_gej(&CTX->ecmult_gen_ctx, &expected_j, &value);
        secp256k1_ge_set_gej(&expected, &expected_j);
    }
    CHECK(secp256k1_ge_eq_var(&evaluated, &expected) == 1);
    CHECK(secp256k1_confederation_derive_inner_constant(&evaluated, commitments, 2, 2) == 1);
    CHECK(secp256k1_confederation_eval_commitment_checked(&expected, commitments, 2, &x) == 1);
    CHECK(secp256k1_ge_eq_var(&evaluated, &expected) == 1);
    for (i = 0; i < 2; i++) {
        secp256k1_scalar at, total, expected_scalar;
        uint32_t role;
        secp256k1_scalar_set_int(&at, i == 0 ? 0 : 4);
        secp256k1_scalar_set_int(&total, 0);
        for (role = 1; role <= 3; role++) {
            secp256k1_scalar weight, term;
            CHECK(secp256k1_confederation_lagrange(&weight, coordinates, 3, role, &at) == 1);
            secp256k1_scalar_set_int(&term, role);
            secp256k1_confederation_poly_eval(&value, coeffs, 3, &term);
            secp256k1_scalar_mul(&term, &weight, &value);
            secp256k1_scalar_add(&total, &total, &term);
        }
        secp256k1_confederation_poly_eval(&expected_scalar, coeffs, 3, &at);
        CHECK(secp256k1_scalar_eq(&total, &expected_scalar));
    }
    CHECK(secp256k1_confederation_lagrange(&value, duplicate, 2, 1, &x) == 0);
    CHECK(secp256k1_confederation_lagrange(&value, coordinates, 3, 4, &x) == 0);
    secp256k1_ge_set_infinity(&commitments[0]);
    secp256k1_ge_set_infinity(&commitments[1]);
    CHECK(secp256k1_confederation_derive_inner_constant(&evaluated, commitments, 2, 0) == 0);
}

static void run_confederation_smoke_test(void) {
    CHECK(SECP256K1_CONFEDERATION_VERSION == 1);
    CHECK(SECP256K1_CONFEDERATION_MAX_GROUPS == 64);
    CHECK(SECP256K1_CONFEDERATION_MAX_ROLES == 128);
    CHECK(SECP256K1_CONFEDERATION_FAULT_INVALID_INPUT == 1);
    CHECK(SECP256K1_CONFEDERATION_FAULT_INVALID_CONFIGURATION == 2);
    CHECK(SECP256K1_CONFEDERATION_FAULT_COORDINATOR == 3);
    CHECK(SECP256K1_CONFEDERATION_FAULT_ROLE == 4);
    CHECK(SECP256K1_CONFEDERATION_FAULT_ROLE_OR_COORDINATOR == 5);
    CHECK(SECP256K1_CONFEDERATION_FAULT_UNKNOWN == 6);
    CHECK(SECP256K1_CONFEDERATION_NO_SPECIFIC_ROLE == UINT32_MAX);
}

static const struct tf_test_entry tests_confederation[] = {
    CASE1(run_confederation_smoke_test),
    CASE1(run_confederation_dkg_record_test),
    CASE1(run_confederation_dkg_participant_test),
    CASE1(run_confederation_dkg_ceremony_test),
    CASE1(run_confederation_dkg_finalization_test),
    CASE1(run_confederation_dkg_investigation_test),
    CASE1(run_confederation_sign_session_test),
    CASE1(run_confederation_sign_partial_test),
    CASE1(run_confederation_sign_tweak_test),
    CASE1(run_confederation_enroll_test),
    CASE1(run_confederation_refresh_test),
    CASE1(run_confederation_mask_test),
    CASE1(run_confederation_reshare_test),
    CASE1(run_confederation_api_test),
    CASE1(run_confederation_dkg_api_test),
    CASE1(run_confederation_sign_api_test),
    CASE1(run_confederation_primitives_test),
    CASE1(run_confederation_descriptor_vector_test),
    CASE1(run_confederation_transition_reference_test),
    CASE1(run_confederation_transition_test),
    CASE1(run_confederation_transition_regression_test),
    CASE1(run_confederation_transition_operations_test),
    CASE1(run_confederation_conflict_test),
    CASE1(run_confederation_proposal_quorum_test),
    CASE1(run_confederation_rotation_removal_test),
    CASE1(run_confederation_maximum_configuration_test),
    CASE1(run_confederation_access_test),
    CASE1(run_confederation_share_test),
    CASE1(run_confederation_recovery_reference_test),
    CASE1(run_confederation_recovery_test),
};

#endif /* SECP256K1_MODULE_CONFEDERATION_TESTS_IMPL_H */
