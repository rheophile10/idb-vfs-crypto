// The vault: one unlocked key, one IndexedDB database, and both consumers of it — the file
// API for media and documents, and a demand-paged SQLite connection — encrypted under the
// same key at the same seam.
//
// This is the answer to "encrypt all VFS content". There is exactly one place where bytes
// become ciphertext (./codec.ts, at the `blocks` boundary) and exactly one key. A photo, a
// PDF and a SQLite page are indistinguishable to it.
import { BlockStore, Vfs } from 'idb-vfs-store';
import { createBlockCodec } from './codec.js';
import {
  createVault,
  readKeyring,
  unlockWithIdentity,
  unlockWithPasscode,
  type Keyring,
  type PublicCard,
  type SessionIdentity,
} from './keyring.js';
import { openEncryptedDatabase, type Db } from './sqlite.js';

export interface Vault {
  /** Files, media and documents. Every block encrypted. */
  readonly files: Vfs;
  /** The keyed block store, if you want to go a layer lower. */
  readonly store: BlockStore;
  readonly keyring: Keyring;
  /** The IndexedDB database name backing this vault. */
  readonly idbName: string;
  /**
   * Open a demand-paged SQLite database inside the vault, through EncryptedIDBVFS. Pages
   * hit IndexedDB as ciphertext; SQLite only ever sees plaintext in wasm memory.
   */
  openDatabase(file?: string): Promise<Db>;
  /** The unlocked data-encryption key. Needed to grant access; do not persist it. */
  readonly dek: Uint8Array;
  close(): void;
}

export interface OpenVaultOptions {
  idbName: string;
}

/** Is there already a vault in this IndexedDB database? */
export const vaultExists = async (idbName: string): Promise<boolean> => {
  const raw = await BlockStore.open(idbName);
  try {
    return (await readKeyring(raw)) !== null;
  } finally {
    raw.close();
  }
};

/**
 * The keyring, without unlocking anything — enough to render "this vault opens with a
 * passcode, or by Alice's key" before asking for credentials.
 */
export const inspect = async (idbName: string): Promise<Keyring | null> => {
  const raw = await BlockStore.open(idbName);
  try {
    return await readKeyring(raw);
  } finally {
    raw.close();
  }
};

/** Assemble a vault around an already-unlocked key. */
const mount = async (idbName: string, dek: Uint8Array, keyring: Keyring): Promise<Vault> => {
  const store = await BlockStore.open(idbName, createBlockCodec(dek));
  return {
    files: Vfs.wrap(store),
    store,
    keyring,
    idbName,
    dek,
    openDatabase: (file = '/main.db') => openEncryptedDatabase({ idbName, file, key: dek }),
    close: () => store.close(),
  };
};

/** Create a new vault. Fails if one already exists — re-keying is a separate, explicit act. */
export const create = async (
  options: OpenVaultOptions & { passcode?: string; recipients?: readonly PublicCard[] },
): Promise<Vault> => {
  const raw = await BlockStore.open(options.idbName);
  try {
    if (await readKeyring(raw)) {
      throw new Error(`${options.idbName} already holds a vault — unlock it instead`);
    }
    const { dek, keyring } = await createVault(raw, options);
    return await mount(options.idbName, dek, keyring);
  } finally {
    raw.close();
  }
};

/** Unlock with a passphrase. Wrong passphrase throws; nothing is opened. */
export const unlock = async (
  options: OpenVaultOptions & { passcode: string },
): Promise<Vault> => {
  const raw = await BlockStore.open(options.idbName);
  try {
    const dek = await unlockWithPasscode(raw, options.passcode);
    const keyring = (await readKeyring(raw))!;
    return await mount(options.idbName, dek, keyring);
  } finally {
    raw.close();
  }
};

/** Unlock by holding the private half of a keypair this vault was sealed to. */
export const unlockAs = async (
  options: OpenVaultOptions & { identity: SessionIdentity },
): Promise<Vault> => {
  const raw = await BlockStore.open(options.idbName);
  try {
    const dek = await unlockWithIdentity(raw, options.identity);
    const keyring = (await readKeyring(raw))!;
    return await mount(options.idbName, dek, keyring);
  } finally {
    raw.close();
  }
};

/**
 * Re-encrypt every block under a fresh key — what "revoke" actually costs.
 *
 * Removing a wrap only takes a name off the keyring; anyone who kept the old DEK can still
 * read every block ever written under it. Genuine revocation means this: a new key, every
 * block rewritten, and a new keyring holding only the wraps you still want. It reads and
 * rewrites the entire store, so it is O(data) rather than O(keys) — the one operation in
 * this library that is.
 *
 * SQLite databases in the store are included: they are just blocks. Close any open
 * connection first — rewriting pages under a live pager will corrupt it.
 */
export const rekey = async (
  vault: Vault,
  options: { passcode?: string; recipients?: readonly PublicCard[] },
): Promise<Vault> => {
  const { idbName, dek: oldDek } = vault;
  const oldStore = await BlockStore.open(idbName, createBlockCodec(oldDek));
  const raw = await BlockStore.open(idbName);
  try {
    const { dek: newDek, keyring } = await createVault(raw, options);
    const newStore = await BlockStore.open(idbName, createBlockCodec(newDek));
    try {
      for (const path of await oldStore.paths()) {
        if (path === '/.keyring') continue;
        // Re-encrypt one file at a time so a large store never has to fit in memory.
        for (const stale of await oldStore.rawBlocks(path)) {
          const plain = oldStore.codec.decode(stale);
          await newStore.put([plain]);
        }
      }
    } finally {
      newStore.close();
    }
    vault.close();
    return await mount(idbName, newDek, keyring);
  } finally {
    oldStore.close();
    raw.close();
  }
};

/** Destroy a vault and everything in it. */
export const destroy = (idbName: string): Promise<void> =>
  new Promise((resolve, reject) => {
    const request = indexedDB.deleteDatabase(idbName);
    request.addEventListener('success', () => resolve());
    request.addEventListener('error', () => reject(request.error));
    request.addEventListener('blocked', () => reject(new Error(`${idbName} is still open elsewhere`)));
  });
