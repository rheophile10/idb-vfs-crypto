// idb-vfs-crypto — encryption at rest for the IndexedDB VFS.
//
// One key covers everything in a vault: media, documents, and a demand-paged SQLite
// database, all encrypted at the same seam by the same codec. Two ways to hold that key —
// a passcode, or a keypair generated in session — and both can be attached to one vault.
//
//   import * as vault from 'idb-vfs-crypto';
//
//   const v = await vault.create({ idbName: 'my-vault', passcode: 'correct horse …' });
//   await v.files.write('/media/clip.mp4', file, { type: 'video/mp4' });
//   const db = await v.openDatabase();
//   await db.exec(`CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)`);
//
// Reopening later:
//
//   const v = await vault.unlock({ idbName: 'my-vault', passcode: '…' });   // or
//   const v = await vault.unlockAs({ idbName: 'my-vault', identity });
//
// Read the boundary note at the top of ./codec.ts before trusting this with anything that
// matters: content is encrypted, but file names, sizes and write times are not.
export { create, unlock, unlockAs, rekey, inspect, vaultExists, destroy } from './vault.js';
export type { Vault, OpenVaultOptions } from './vault.js';

export {
  createSessionIdentity,
  publicCard,
  exportKeystore,
  loadKeystore,
  addPasscode,
  addRecipient,
  removeWrap,
  readKeyring,
  KEYRING_PATH,
} from './keyring.js';
export type {
  Keyring,
  KeypairWrap,
  KeystoreBlob,
  PasscodeWrap,
  PublicCard,
  SessionIdentity,
  Wrap,
} from './keyring.js';

export { createBlockCodec } from './codec.js';
export { openEncryptedDatabase } from './sqlite.js';
export type { Db, OpenEncryptedDbOptions, Row, SqlValue } from './sqlite.js';

/**
 * The protocol each concern resolves to. Useful in a UI, and in a bug report.
 *
 * Deliberately a subset of browser-crypto's own PROTOCOLS: that package also carries
 * Ed25519 signing, which this project has no use for. Reporting a protocol we never invoke
 * would be a small lie in exactly the place someone goes looking for the truth.
 */
export { PROTOCOLS } from './protocols.js';

export { BlindedVfs, deriveNameKey } from './paths.js';
