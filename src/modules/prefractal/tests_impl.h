#ifndef SECP256K1_MODULE_PREFRACTAL_TESTS_IMPL_H
#define SECP256K1_MODULE_PREFRACTAL_TESTS_IMPL_H

#include "../../../include/secp256k1_prefractal.h"

static void run_prefractal_smoke_test(void) {
    CHECK(1);
}

static const struct tf_test_entry tests_prefractal[] = {
    CASE1(run_prefractal_smoke_test),
};

#endif /* SECP256K1_MODULE_PREFRACTAL_TESTS_IMPL_H */
