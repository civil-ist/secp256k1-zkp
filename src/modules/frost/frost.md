Notes on the frost module API
=============================

**This module is being re-implemented from scratch following BIP 445 ("FROST
Signing Protocol for BIP340 Signatures", FROST3).** The previous draft-era
implementation (including the DKG and adaptor signatures) was removed.

The new API will be documented here as it lands. Until then, see:

- The BIP 445 specification: https://github.com/siv2r/bip-frost-signing
- `include/secp256k1_frost.h` for the public API as it is added.

This module is experimental. Do not use it in production.
