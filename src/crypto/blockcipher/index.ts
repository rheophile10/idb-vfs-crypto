/* Block-cipher domain — the one SYNCHRONOUS cipher in the project, used at the IndexedDB
 * boundary for both SQLite pages and media chunks. Swap the implementation by changing the
 * re-export line, but any replacement must be sync (see ./noble.ts for why) and should have
 * a nonce large enough to be random-per-write. */
export interface BlockCipherProvider {
  NAME: string;
  NONCE_BYTES: number;
  seal: (
    key: Uint8Array,
    plaintext: Uint8Array,
    aad: Uint8Array,
  ) => { nonce: Uint8Array; ciphertext: Uint8Array };
  open: (key: Uint8Array, nonce: Uint8Array, ciphertext: Uint8Array, aad: Uint8Array) => Uint8Array;
}
export { NAME, NONCE_BYTES, seal, open } from './noble.js';
