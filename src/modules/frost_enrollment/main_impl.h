/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_FROST_ENROLLMENT_MAIN_H
#define SECP256K1_MODULE_FROST_ENROLLMENT_MAIN_H

/* One layer only. Enrollment is three rounds of scalar arithmetic over key
 * material the frost module already knows how to load and save, so there is
 * no keygen, no serialization and no state of its own here. */
#include "enrollment_impl.h"

#endif
