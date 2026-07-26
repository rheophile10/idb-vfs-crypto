// The keyring: one data-encryption key (DEK), wrapped once per way of unlocking it.
//
// The DEK is 32 random bytes and never leaves memory in the clear. Everything in the vault —
// media chunks, document chunks, SQLite pages — is encrypted under it by ./codec.ts. Adding
// a second way to unlock the vault re-wraps the *key*, never the data, so granting access
// to a new passphrase or a new keyholder is instant even over a 4 GB store.
//
// Two wrap kinds, which are genuinely different threat models rather than two flavours of
// the same thing:
//
//   passcode  wrapped under Argon2id(passphrase). Everything needed to open the vault is
//             in the browser; security rests entirely on the passphrase's entropy.
//   keypair   sealed to an X25519 public key whose private half is generated in session and
//             NEVER written to IndexedDB — the user holds it as a downloadable keystore
//             file. Wiping the browser does not lose the vault; losing the file does.
//             Because sealing is public-key, a second holder can be added without anyone
//             revealing the DEK or a passphrase to anyone.
//
// The keyring itself is stored in the clear, at a reserved path in the same `blocks` store.
// That is correct, not an oversight: it holds only wrapped key material, and it must be
// readable *before* you have the key that everything else needs.
import { BlockStore, type FileBlock } from 'idb-vfs-store';
import * as util from './crypto/util.js';
import * as kdf from './crypto/kdf/index.js';
import * as aead from './crypto/aead/index.js';
import * as hash from './crypto/hash/index.js';
import * as sealing from './crypto/sealing/index.js';
import * as blockcipher from './crypto/blockcipher/index.js';

/** Reserved path holding the keyring. Not a file — `Vfs` refuses to touch it. */
export const KEYRING_PATH = '/.keyring';

export interface PasscodeWrap {
  kind: 'passcode';
  label: string;
  /** Per-wrap Argon2id salt, hex. */
  salt: string;
  iv: string;
  /** AES-256-GCM(Argon2id(passphrase, salt), DEK), hex. */
  wrapped: string;
}

export interface KeypairWrap {
  kind: 'keypair';
  label: string;
  /** Recipient's X25519 public key, hex. */
  xPub: string;
  /** Sealed box over the DEK, openable only by that key's private half. */
  box: string;
}

export type Wrap = PasscodeWrap | KeypairWrap;

export interface Keyring {
  v: 1;
  kind: 'idb-vfs-crypto-keyring';
  /** Protocol names, so a future change to any of them is detectable rather than silent. */
  protocols: { blockcipher: string; kdf: string; aead: string; sealing: string };
  /** Short hash of the DEK, for showing which key a vault is locked to. Not a secret. */
  fp: string;
  wraps: Wrap[];
}

/** An in-session X25519 identity. `xPriv` is never persisted by this library. */
export interface SessionIdentity {
  name: string;
  xPub: string;
  xPriv: Uint8Array;
}

/** The shareable half of an identity — hand this to whoever is granting you access. */
export interface PublicCard {
  name: string;
  xPub: string;
}

/** An Argon2id-wrapped identity file. The user downloads and keeps this. */
export interface KeystoreBlob {
  v: 1;
  kind: 'idb-vfs-crypto-keystore';
  name: string;
  xPub: string;
  salt: string;
  iv: string;
  wrapped: string;
}

/* ---- session identity ---------------------------------------------------- */

/**
 * Generate a fresh X25519 keypair for this session. The private scalar exists only in this
 * tab's memory until the caller exports it with `exportKeystore`.
 */
export const createSessionIdentity = async (name: string): Promise<SessionIdentity> => {
  const { scalar, pub } = await sealing.generateKeypair();
  return { name, xPub: pub, xPriv: scalar };
};

export const publicCard = (identity: SessionIdentity): PublicCard => ({
  name: identity.name,
  xPub: identity.xPub,
});

/** Wrap an identity under a passphrase, for the user to download and keep. */
export const exportKeystore = async (
  identity: SessionIdentity,
  passphrase: string,
): Promise<KeystoreBlob> => {
  const salt = util.randomBytes(16);
  const iv = util.randomBytes(12);
  const wrapKey = await kdf.deriveKey(util.utf8(passphrase), salt, 32);
  const key = await crypto.subtle.importKey('raw', wrapKey.slice().buffer, 'AES-GCM', false, [
    'encrypt',
  ]);
  const wrapped = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: iv.slice().buffer },
      key,
      identity.xPriv.slice().buffer,
    ),
  );
  return {
    v: 1,
    kind: 'idb-vfs-crypto-keystore',
    name: identity.name,
    xPub: identity.xPub,
    salt: util.toHex(salt),
    iv: util.toHex(iv),
    wrapped: util.toHex(wrapped),
  };
};

/** Recover an identity from its keystore file. Wrong passphrase → GCM tag fails → throws. */
export const loadKeystore = async (
  blob: KeystoreBlob,
  passphrase: string,
): Promise<SessionIdentity> => {
  const wrapKey = await kdf.deriveKey(util.utf8(passphrase), util.fromHex(blob.salt), 32);
  const key = await crypto.subtle.importKey('raw', wrapKey.slice().buffer, 'AES-GCM', false, [
    'decrypt',
  ]);
  const xPriv = new Uint8Array(
    await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: util.fromHex(blob.iv).slice().buffer },
      key,
      util.fromHex(blob.wrapped).slice().buffer,
    ),
  );
  return { name: blob.name, xPub: blob.xPub, xPriv };
};

/* ---- keyring persistence ------------------------------------------------- */

/**
 * Read the keyring. `store` must be a RAW block store (identity codec) — the keyring is the
 * one thing that has to be readable before the key exists.
 */
export const readKeyring = async (store: BlockStore): Promise<Keyring | null> => {
  const block = await store.get(KEYRING_PATH, 0);
  if (!block) return null;
  return JSON.parse(util.fromUtf8(block.data)) as Keyring;
};

export const writeKeyring = async (store: BlockStore, keyring: Keyring): Promise<void> => {
  const block: FileBlock = {
    path: KEYRING_PATH,
    offset: 0,
    version: 0,
    data: util.utf8(JSON.stringify(keyring)),
  };
  await store.put([block]);
};

/* ---- creating and opening ------------------------------------------------ */

const fingerprintOf = async (dek: Uint8Array): Promise<string> =>
  (await hash.sha256hex(util.toHex(dek))).slice(0, 16);

const wrapForPasscode = async (
  dek: Uint8Array,
  passphrase: string,
  label: string,
): Promise<PasscodeWrap> => {
  const salt = util.randomBytes(16);
  const iv = util.randomBytes(12);
  const wrapKey = await kdf.deriveKey(util.utf8(passphrase), salt, 32);
  const key = await crypto.subtle.importKey('raw', wrapKey.slice().buffer, 'AES-GCM', false, [
    'encrypt',
  ]);
  const wrapped = new Uint8Array(
    await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv.slice().buffer }, key, dek.slice().buffer),
  );
  return {
    kind: 'passcode',
    label,
    salt: util.toHex(salt),
    iv: util.toHex(iv),
    wrapped: util.toHex(wrapped),
  };
};

const wrapForKeypair = async (
  dek: Uint8Array,
  card: PublicCard,
): Promise<KeypairWrap> => ({
  kind: 'keypair',
  label: card.name,
  xPub: card.xPub,
  box: await sealing.seal(card.xPub, dek),
});

export interface CreateVaultOptions {
  /** Unlock by passphrase. */
  passcode?: string;
  /** Unlock by holding this identity's private key. Give the public card, not the identity. */
  recipients?: readonly PublicCard[];
}

/**
 * Mint a new vault key and write the keyring. At least one unlock method is required —
 * a vault nobody can open is a bug, not a feature, so this refuses to create one.
 */
export const createVault = async (
  store: BlockStore,
  options: CreateVaultOptions,
): Promise<{ dek: Uint8Array; keyring: Keyring }> => {
  const dek = util.randomBytes(32);

  const wraps: Wrap[] = [];
  if (options.passcode) wraps.push(await wrapForPasscode(dek, options.passcode, 'passcode'));
  for (const card of options.recipients ?? []) wraps.push(await wrapForKeypair(dek, card));
  if (!wraps.length) {
    throw new Error(
      'createVault needs a passcode or at least one recipient — otherwise nothing could ever open it',
    );
  }

  const keyring: Keyring = {
    v: 1,
    kind: 'idb-vfs-crypto-keyring',
    protocols: {
      blockcipher: blockcipher.NAME,
      kdf: kdf.NAME,
      aead: aead.NAME,
      sealing: sealing.NAME,
    },
    fp: await fingerprintOf(dek),
    wraps,
  };
  await writeKeyring(store, keyring);
  return { dek, keyring };
};

const requireKeyring = async (store: BlockStore): Promise<Keyring> => {
  const keyring = await readKeyring(store);
  if (!keyring) throw new Error('no keyring in this store — it is not an encrypted vault');
  return keyring;
};

/** Unlock with a passphrase. Every passcode wrap is tried; all failing throws. */
export const unlockWithPasscode = async (
  store: BlockStore,
  passphrase: string,
): Promise<Uint8Array> => {
  const keyring = await requireKeyring(store);
  for (const wrap of keyring.wraps) {
    if (wrap.kind !== 'passcode') continue;
    try {
      const wrapKey = await kdf.deriveKey(util.utf8(passphrase), util.fromHex(wrap.salt), 32);
      const key = await crypto.subtle.importKey('raw', wrapKey.slice().buffer, 'AES-GCM', false, [
        'decrypt',
      ]);
      return new Uint8Array(
        await crypto.subtle.decrypt(
          { name: 'AES-GCM', iv: util.fromHex(wrap.iv).slice().buffer },
          key,
          util.fromHex(wrap.wrapped).slice().buffer,
        ),
      );
    } catch {
      // Wrong passphrase for this wrap; a vault may hold several. Fails closed below.
    }
  }
  throw new Error('wrong passcode');
};

/** Unlock by holding the private half of a keypair the vault was sealed to. */
export const unlockWithIdentity = async (
  store: BlockStore,
  identity: SessionIdentity,
): Promise<Uint8Array> => {
  const keyring = await requireKeyring(store);
  const wrap = keyring.wraps.find(
    (w): w is KeypairWrap => w.kind === 'keypair' && w.xPub === identity.xPub,
  );
  if (!wrap) throw new Error(`this vault is not sealed to ${util.short(identity.xPub)}`);
  return sealing.unseal(identity.xPriv, identity.xPub, wrap.box);
};

/* ---- granting ------------------------------------------------------------ */

/** Add a passphrase that also opens this vault. Requires the DEK, so an opener must do it. */
export const addPasscode = async (
  store: BlockStore,
  dek: Uint8Array,
  passphrase: string,
  label = 'passcode',
): Promise<Keyring> => {
  const keyring = await requireKeyring(store);
  keyring.wraps.push(await wrapForPasscode(dek, passphrase, label));
  await writeKeyring(store, keyring);
  return keyring;
};

/**
 * Seal the vault key to another keyholder's public card. Note what does NOT happen: no
 * passphrase is shared, no private key moves, and not one byte of stored data is rewritten.
 */
export const addRecipient = async (
  store: BlockStore,
  dek: Uint8Array,
  card: PublicCard,
): Promise<Keyring> => {
  const keyring = await requireKeyring(store);
  keyring.wraps = keyring.wraps.filter((w) => !(w.kind === 'keypair' && w.xPub === card.xPub));
  keyring.wraps.push(await wrapForKeypair(dek, card));
  await writeKeyring(store, keyring);
  return keyring;
};

/**
 * Drop a way of unlocking the vault.
 *
 * Be clear-eyed about what this does and does not achieve: it removes a wrap, so that
 * passphrase or keyholder can no longer derive the DEK from *this* keyring. It does not
 * rotate the DEK. Anyone who already extracted it, or who kept a copy of the old keyring,
 * still holds a key that decrypts every existing block. Real revocation means re-keying the
 * whole store — see `rekey` in ./vault.ts.
 */
export const removeWrap = async (store: BlockStore, predicate: (w: Wrap) => boolean): Promise<Keyring> => {
  const keyring = await requireKeyring(store);
  const remaining = keyring.wraps.filter((w) => !predicate(w));
  if (!remaining.length) throw new Error('refusing to remove the last way of opening this vault');
  keyring.wraps = remaining;
  await writeKeyring(store, keyring);
  return keyring;
};
