/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_CONFEDERATION_TESTS_IMPL_H
#define SECP256K1_MODULE_CONFEDERATION_TESTS_IMPL_H

#include "../../../include/secp256k1_confederation.h"

static void run_confederation_smoke_test(void) {
    CHECK(SECP256K1_CONFEDERATION_VERSION == 1);
    CHECK(SECP256K1_CONFEDERATION_MAX_GROUPS == 64);
    CHECK(SECP256K1_CONFEDERATION_MAX_ROLES == 128);
}

static const struct tf_test_entry tests_confederation[] = {
    CASE1(run_confederation_smoke_test),
};

#endif /* SECP256K1_MODULE_CONFEDERATION_TESTS_IMPL_H */
