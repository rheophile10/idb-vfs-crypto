// The encryption seam. This is the whole integration: a BlockCodec that idb-vfs-store
// accepts, encrypting every block on the way into IndexedDB and decrypting on the way out.
// Nothing in idb-vfs-store is forked or patched to make this work.
//
// WHAT IS ENCRYPTED, AND WHAT IS NOT — read this before trusting it with anything:
//
//   encrypted   block contents (`data`) — SQLite pages and media chunks alike
//   encrypted   per-file metadata (`meta`) — filename, MIME type, mtime
//   CLEARTEXT   `path`, `offset`, `version` — they are the object store's keyPath, so
//               IndexedDB indexes them; encrypting them would break the store outright
//   CLEARTEXT   `fileSize` on block 0 — wa-sqlite's own pager reads and writes this field
//               on database files, and it cannot be handed ciphertext
//
// So an attacker holding the IndexedDB files learns: how many files there are, what they
// are called, how big each one is, and which blocks changed when. They do not learn any
// content. If the *names* matter, see `blindPath` in ./paths.ts.
import type { BlockCodec, FileBlock } from 'idb-vfs-store';
import * as cipher from './crypto/blockcipher/index.js';
import { utf8, fromUtf8 } from './crypto/util.js';

/** Extra fields the codec adds. Kept short — they are written on every single block. */
interface SealedBlock extends FileBlock {
  /** Nonce for `data`. */
  _n?: Uint8Array;
  /** Ciphertext of the JSON-encoded `meta`, when block 0 had one. */
  _m?: Uint8Array;
  /** Nonce for `_m`. */
  _mn?: Uint8Array;
  /** Format marker. Absent means "stored before encryption was on" — see decode(). */
  _e?: number;
}

/**
 * Associated data: the block's own address. Authenticated, not encrypted. Binding it means
 * a block lifted from offset -8192 and dropped at offset -4096, or copied from one file to
 * another, fails its tag instead of silently decrypting into the wrong place. The stock
 * localRbac codec omits this; it is cheap and strictly better to have.
 */
const addressOf = (block: FileBlock): Uint8Array =>
  utf8(`${block.path}|${block.offset}|${block.version}`);

/**
 * Build a codec bound to a 32-byte key. Both hooks are synchronous — that requirement is
 * what forced a non-WebCrypto cipher; see ./crypto/blockcipher/noble.ts.
 */
export function createBlockCodec(key: Uint8Array): BlockCodec {
  if (key.byteLength !== 32) throw new Error(`block key must be 32 bytes, got ${key.byteLength}`);

  return {
    name: cipher.NAME,

    encode(block: FileBlock): FileBlock {
      // wa-sqlite stores one bookkeeping record whose `data` is a Map rather than bytes.
      // Pass anything that is not a byte array straight through, exactly as localRbac does.
      if (!(block.data instanceof Uint8Array)) return block;

      const aad = addressOf(block);
      const { nonce, ciphertext } = cipher.seal(key, block.data, aad);
      const sealed: SealedBlock = { ...block, data: ciphertext, _n: nonce, _e: 1 };

      if (block.meta !== undefined) {
        const meta = cipher.seal(key, utf8(JSON.stringify(block.meta)), aad);
        sealed._m = meta.ciphertext;
        sealed._mn = meta.nonce;
        delete sealed.meta;
      }
      return sealed;
    },

    decode(block: FileBlock): FileBlock {
      const sealed = block as SealedBlock;
      // Not one of ours: either the Map bookkeeping record, or a block written while
      // encryption was off. Returning it untouched is what lets a cleartext store be
      // opened by a keyed reader without exploding — the read simply yields cleartext.
      if (sealed._e !== 1 || !sealed._n) return block;

      const aad = addressOf(block);
      const out: FileBlock = { ...block, data: cipher.open(key, sealed._n, block.data, aad) };

      if (sealed._m && sealed._mn) {
        out.meta = JSON.parse(fromUtf8(cipher.open(key, sealed._mn, sealed._m, aad)));
      }
      const scrub = out as SealedBlock;
      delete scrub._n;
      delete scrub._m;
      delete scrub._mn;
      delete scrub._e;
      return out;
    },
  };
}
