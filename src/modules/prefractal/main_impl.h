/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_MODULE_PREFRACTAL_MAIN_H
#define SECP256K1_MODULE_PREFRACTAL_MAIN_H

/* One layer only. Everything this module does is a session computation over
 * values the frost and musig modules already know how to load and save, so
 * there is no keygen, no serialization and no state of its own here. */
#include "session_impl.h"

#endif
