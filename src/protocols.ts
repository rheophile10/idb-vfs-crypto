// The five protocols this project actually invokes, named for the UI and for bug reports.
//
// browser-crypto ships a sixth (Ed25519 signing) that nothing here calls: an encrypted vault
// authenticates its blocks with the AEAD tag, not with signatures — there is no second party
// whose authorship needs proving. Re-exporting the full list would advertise a protocol that
// never runs.
import { kdf, aead, hash, sealing, blockcipher } from 'browser-crypto';

export const PROTOCOLS = {
  kdf: kdf.NAME,
  aead: aead.NAME,
  hash: hash.NAME,
  sealing: sealing.NAME,
  blockcipher: blockcipher.NAME,
} as const;
