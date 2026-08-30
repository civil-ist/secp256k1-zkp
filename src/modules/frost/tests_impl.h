/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_FROST_TESTS_IMPL_H
#define SECP256K1_MODULE_FROST_TESTS_IMPL_H

#include "../../../include/secp256k1_frost.h"

/* Placeholder smoke test keeping the frost test module registered while the
 * BIP 445 re-implementation is in progress. Replaced by real tests in
 * Phases 7-8 of the re-implementation plan. */
static void frost_placeholder_test(void) {
    CHECK(1);
}

static const struct tf_test_entry tests_frost[] = {
    CASE1(frost_placeholder_test),
};

#endif
