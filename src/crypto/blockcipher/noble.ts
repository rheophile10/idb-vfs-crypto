// The block cipher — XChaCha20-Poly1305 (@noble/ciphers), SYNCHRONOUS.
//
// WHY noble, uniquely in this codebase, when everything else here is WebCrypto: block
// encryption MUST be synchronous. wa-sqlite's VFS issues `blocks.put()` fire-and-forget
// inside a synchronous IndexedDB transaction callback. Awaiting anything — and WebCrypto is
// async-only, with no sync API at all — between opening the transaction and issuing the put
// lets the IDB transaction auto-commit, and the next request dies with "transaction
// inactive". So this one spot keeps a sync cipher; every other domain here is native
// WebCrypto. This is the same call localRbac made, for the same reason.
//
// XChaCha20's 24-byte nonce is what makes "just use a random nonce per block, forever" safe:
// at 2^-32 collision risk you would need ~2^80 blocks. AES-GCM's 12-byte nonce would not
// survive the same treatment, and we cannot afford a counter — blocks are rewritten in place
// by a pager that has no idea encryption exists.
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { randomBytes } from '../util.js';

export const NAME = 'noble/xchacha20poly1305';

/** Bytes of nonce prepended to nothing — stored beside the ciphertext, not inside it. */
export const NONCE_BYTES = 24;

/**
 * Encrypt with associated data. The AAD is authenticated but not encrypted: tampering with
 * it makes decryption fail. We bind each block to its own address, so a block cannot be
 * moved to a different offset, a different file, or a different version and still open.
 */
export const seal = (
  key: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array,
): { nonce: Uint8Array; ciphertext: Uint8Array } => {
  const nonce = randomBytes(NONCE_BYTES);
  return { nonce, ciphertext: xchacha20poly1305(key, nonce, aad).encrypt(plaintext) };
};

/** Throws if the tag, the key, or the associated data is wrong. Fails closed. */
export const open = (
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  aad: Uint8Array,
): Uint8Array => xchacha20poly1305(key, nonce, aad).decrypt(ciphertext);
