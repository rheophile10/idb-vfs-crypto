/* ============================================================================
 * crypto/index.ts — the crypto API this project consumes. Each operation delegates
 * to a functional domain (kdf / hash / aead / sealing / blockcipher), and each
 * domain picks a concrete implementation in its own index.ts, so a protocol can be
 * swapped in one line.
 *
 * The domain layout and every choice below are taken from localRbac, deliberately:
 * the two projects encrypt the same kind of thing in the same browser under the same
 * constraints, and a reader who knows one should not have to learn a second stack.
 *
 *   kdf         -> hash-wasm Argon2id            (passcode → wrapping key)
 *   aead        -> WebCrypto AES-256-GCM         (wrapping the vault key)
 *   sealing     -> WebCrypto X25519 sealed box   (vault key → a keyholder)
 *   hash        -> WebCrypto SHA-256/HKDF        (fingerprints, key expansion)
 *   blockcipher -> noble XChaCha20-Poly1305      (bulk data — the one SYNC cipher)
 *
 * Everything is WebCrypto except two: Argon2id, because WebCrypto has no memory-hard
 * KDF at all, and the block cipher, because it must be synchronous and WebCrypto has
 * no synchronous API. Both exceptions are load-bearing rather than preference — see
 * ./kdf/hashwasm.ts and ./blockcipher/noble.ts.
 * ==========================================================================*/
import * as kdf from './kdf/index.js';
import * as aead from './aead/index.js';
import * as hash from './hash/index.js';
import * as sealing from './sealing/index.js';
import * as blockcipher from './blockcipher/index.js';

export * as util from './util.js';
export { kdf, aead, hash, sealing, blockcipher };

export const PROTOCOLS = {
  kdf: kdf.NAME,
  aead: aead.NAME,
  hash: hash.NAME,
  sealing: sealing.NAME,
  blockcipher: blockcipher.NAME,
} as const;
