// The wasm-free entry point, for projects that bring their own SQLite.
//
// The package root (`index.ts`) re-exports `sqlite.ts`, which imports a 1.7 MB base64 wasm.
// A consumer that already embeds its own engine — `offline-browser-apps/chat` does — would
// otherwise carry two copies of it in the built page, and be relying on tree-shaking to
// notice. This entry imports nothing that touches wasm, so the saving is structural rather
// than a bundler's opinion.
//
// What it gives you is everything needed to put an encrypted store together by hand:
// the vault key (keyring), the codec that key implies, and the VFS to open a database
// through. See `chat/src/vault.ts` for the assembly.
export { EncryptedIDBVFS } from './EncryptedIDBVFS.js';
export { createBlockCodec } from './codec.js';
export { BlindedVfs, deriveNameKey } from './paths.js';
export { PROTOCOLS } from './protocols.js';

export {
  KEYRING_PATH,
  addPasscode,
  addRecipient,
  createSessionIdentity,
  createVault,
  exportKeystore,
  loadKeystore,
  publicCard,
  readKeyring,
  removeWrap,
  unlockWithIdentity,
  unlockWithPasscode,
  writeKeyring,
  type Keyring,
  type KeypairWrap,
  type KeystoreBlob,
  type PasscodeWrap,
  type PublicCard,
  type SessionIdentity,
  type Wrap,
} from './keyring.js';
