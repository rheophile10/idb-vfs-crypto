// Path blinding — the answer to the one leak ./codec.ts cannot close on its own.
//
// A block's `path` is part of the object store's keyPath, so IndexedDB indexes it and it
// must stay cleartext. Encrypting `meta.name` therefore buys almost nothing on its own: a
// file stored at `/media/dossier.txt` announces its name in the key regardless of how
// carefully the metadata is sealed. (The test suite asserts exactly this, so the gap is
// documented by a failure rather than by a promise.)
//
// So: store under a name derived from the content key instead of the real one.
//
//   stored path = /b/ + HMAC-SHA256(nameKey, logical path)[:16 bytes]
//
// HMAC rather than a random label because it must be deterministic — reopening a vault has
// to find `/media/dossier.txt` again without first consulting an index, and rewriting a
// file must land on the same blocks. The real path lives in an encrypted directory index,
// which is itself an ordinary file in the vault, so it is sealed by the same codec as
// everything else.
//
// WHAT THIS COSTS, because it is not free:
//   * `list(prefix)` can no longer be a prefix scan of the store — it reads the index.
//   * The index is a single record, so it is a write bottleneck and a single point of loss.
//     Lose it and the data is still there and still decryptable, but nothing knows what any
//     of it was called.
//   * Sizes, block counts and write times still leak. Blinding hides names, not shapes.
import type { Vfs, VfsFile, WriteOptions } from 'idb-vfs-store';
import * as hash from './crypto/hash/index.js';
import { toHex, utf8 } from './crypto/util.js';

/** Where the blinded→logical directory lives. Blinded too, so it does not stand out. */
const INDEX_PATH = '/b/index';

/** Derive the blinding key from the vault key. No second secret to manage. */
export const deriveNameKey = (dek: Uint8Array): Promise<Uint8Array> =>
  hash.hkdf(dek, utf8('idb-vfs-crypto/names'), utf8('path-blinding'), 32);

/** HMAC-SHA256(nameKey, path), truncated to 16 bytes — 128 bits is ample against collisions. */
const blind = async (nameKey: Uint8Array, path: string): Promise<string> => {
  const key = await crypto.subtle.importKey(
    'raw',
    nameKey.slice().buffer,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, utf8(path).slice().buffer));
  return `/b/${toHex(mac.subarray(0, 16))}`;
};

type Directory = Record<string, string>; // blinded path -> logical path

/**
 * A file store whose paths reveal nothing. The API mirrors `Vfs`, minus the operations that
 * only make sense over visible names.
 */
export class BlindedVfs {
  #files: Vfs;
  #nameKey: Uint8Array;
  #directory: Directory | null = null;

  private constructor(files: Vfs, nameKey: Uint8Array) {
    this.#files = files;
    this.#nameKey = nameKey;
  }

  /** Wrap a vault's file store. `dek` is the vault key; the blinding key is derived from it. */
  static async open(files: Vfs, dek: Uint8Array): Promise<BlindedVfs> {
    return new BlindedVfs(files, await deriveNameKey(dek));
  }

  async #load(): Promise<Directory> {
    if (this.#directory) return this.#directory;
    const stat = await this.#files.stat(INDEX_PATH);
    this.#directory = stat ? (JSON.parse(await this.#files.text(INDEX_PATH)) as Directory) : {};
    return this.#directory;
  }

  async #save(): Promise<void> {
    await this.#files.write(INDEX_PATH, utf8(JSON.stringify(this.#directory ?? {})), {
      type: 'application/json',
      name: 'index',
    });
  }

  async write(path: string, data: Blob | Uint8Array, options: WriteOptions = {}): Promise<VfsFile> {
    const directory = await this.#load();
    const stored = await blind(this.#nameKey, path);
    // `name` defaults to the last path segment, which would be the blinded hex. Pass the
    // real one through so it survives — sealed — in the encrypted metadata.
    const file = await this.#files.write(stored, data, {
      name: path.split('/').filter(Boolean).pop() ?? path,
      ...options,
    });
    directory[stored] = path;
    await this.#save();
    return { ...file, path };
  }

  async read(path: string): Promise<Uint8Array> {
    return this.#files.read(await blind(this.#nameKey, path));
  }

  async readRange(path: string, start?: number, end?: number): Promise<Uint8Array> {
    return this.#files.readRange(await blind(this.#nameKey, path), start, end);
  }

  async text(path: string): Promise<string> {
    return this.#files.text(await blind(this.#nameKey, path));
  }

  async blob(path: string): Promise<Blob> {
    return this.#files.blob(await blind(this.#nameKey, path));
  }

  async stat(path: string): Promise<VfsFile | null> {
    const file = await this.#files.stat(await blind(this.#nameKey, path));
    return file ? { ...file, path } : null;
  }

  async remove(path: string): Promise<void> {
    const directory = await this.#load();
    const stored = await blind(this.#nameKey, path);
    await this.#files.remove(stored);
    delete directory[stored];
    await this.#save();
  }

  /** Files, by their real names, from the encrypted index. */
  async list(prefix = ''): Promise<VfsFile[]> {
    const directory = await this.#load();
    const files: VfsFile[] = [];
    for (const [stored, logical] of Object.entries(directory)) {
      if (!logical.startsWith(prefix)) continue;
      const file = await this.#files.stat(stored);
      if (file) files.push({ ...file, path: logical });
    }
    return files.sort((a, b) => a.path.localeCompare(b.path));
  }
}
