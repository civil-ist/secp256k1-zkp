/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_CHILLDKG_TESTS_IMPL_H
#define SECP256K1_MODULE_CHILLDKG_TESTS_IMPL_H

#include "../../../include/secp256k1_chilldkg.h"

/* Placeholder test for the chilldkg module scaffolding. Real tests are added
 * in later implementation phases. */
static void chilldkg_scaffolding_test(void) {
    CHECK(1);
}

static const struct tf_test_entry tests_chilldkg[] = {
    CASE1(chilldkg_scaffolding_test),
};

#endif
