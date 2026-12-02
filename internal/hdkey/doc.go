// Package hdkey derives keys from a BIP-39 mnemonic phrase along a BIP-32 path. It is a library only: no
// command uses it yet, and it reads and writes no key file.
//
// It is written on the module's existing dependencies (PBKDF2 from golang.org/x/crypto, secp256k1 arithmetic
// from dcrd, HMAC and SHA-2 from the standard library). Both algorithms are small and are pinned by published
// test vectors, which the tests run from testdata.
//
// Secrets are byte slices the caller owns and can zero (Zero). No error text and no String method ever
// contains secret bytes.
//
// One deliberate difference from BIP-32: when a derivation step yields a value that is not a valid key (the left
// half of the HMAC output is at least the curve order n, or the resulting key is zero), the derivation returns
// ErrInvalidKey instead of moving on to the next index as the BIP says. Paths here are fixed and chosen by the
// tool, and the chance of hitting this is below 2^-127, so the extra code path would never run.
//
// Not implemented, on purpose: Base58 extended keys (xprv, xpub), public-key-only derivation, wordlists other
// than English, and Unicode normalisation (see Seed and ParseMnemonic).
package hdkey
