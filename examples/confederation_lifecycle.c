/*************************************************************************
 * To the extent possible under law, the author(s) have dedicated all    *
 * copyright and related and neighboring rights to the software in this  *
 * file to the public domain worldwide. This software is distributed     *
 * without any warranty. For the CC0 Public Domain Dedication, see       *
 * EXAMPLES_COPYING or https://creativecommons.org/publicdomain/zero/1.0 *
 *************************************************************************/

/** Internal confederation lifecycle example. This target compiles the
 *  implementation and its test drivers directly because enrollment, refresh,
 *  masking, and resharing do not have public orchestration APIs. Applications
 *  must not include tests.c or rely on these internal interfaces. */
#include <stdio.h>

#define main confederation_test_suite_main
#include "../src/tests.c"
#undef main

int main(void) {
    static const unsigned char seed[16] = {
        0x43, 0x4f, 0x4e, 0x46, 0x45, 0x44, 0x45, 0x52,
        0x41, 0x54, 0x49, 0x4f, 0x4e, 0x21, 0x21, 0x21
    };

    CTX = secp256k1_context_create(SECP256K1_CONTEXT_SIGN | SECP256K1_CONTEXT_VERIFY);
    if (CTX == NULL) {
        return EXIT_FAILURE;
    }
    testrand_seed(seed);

    run_confederation_enroll_test();
    printf("Inner enrollment and repair verified.\n");
    run_confederation_refresh_test();
    printf("Group-local refresh verified.\n");
    run_confederation_mask_test();
    printf("Full-masked outer enrollment verified.\n");
    run_confederation_reshare_test();
    printf("General nested resharing verified.\n");

    secp256k1_context_destroy(CTX);
    CTX = NULL;
    printf("Confederation lifecycle example completed successfully.\n");
    return EXIT_SUCCESS;
}
