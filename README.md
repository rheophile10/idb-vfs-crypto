# idb-vfs-crypto — an encrypted VFS from `file://`

**One key over everything in an IndexedDB vault** — media, documents, and a demand-paged
SQLite database — encrypted at a single seam, from a double-clicked HTML file. Two ways to
hold that key: a **passcode**, or an **X25519 keypair generated in session** whose private
half never touches IndexedDB. Both can be attached to the same vault.

> **Proof of concept.** No formal security review, threat assessment, or authorization to
> protect anything real. It is a working demonstration of a design, not a product.

## One seam, not two

The temptation with "encrypt the media *and* the database" is to build two things: a record
cipher for files and a page cipher for SQLite. That gets you two formats, two key paths, and
two chances to be wrong.

Instead there is exactly one place where bytes become ciphertext — a `BlockCodec` at the
IndexedDB boundary — and both consumers go through it:

```
SQLite pager ─► EncryptedIDBVFS ─┐
media / docs ─► Vfs (files) ─────┤
                                 ▼
                        createBlockCodec(dek)      ← the only cipher call site
                                 ▼
                    blocks store, [path, offset, version]
```

A SQLite page and a video chunk are indistinguishable to it. `EncryptingIDBContext.js` is
handed *the same codec object* the file layer uses, so divergence between "how we encrypt the
database" and "how we encrypt files" is not possible — there is only one of them.

The database keeps every property it had in the clear: pages faulted in on demand, no
whole-file load, runs from `file://`. Plaintext exists only inside wasm memory, for as long
as a page sits in the pager's cache.

## Crypto

Protocols and folder layout are taken from
[localRbac](https://rheophile.ca/blog/localrbac-crypto-rbac.html) — the same browser, the
same constraints, and a reader who knows one stack should not have to learn a second. Each
concern is a folder whose `index.ts` picks one implementation, so a protocol swaps in a line.

| concern | implementation | used for |
|---|---|---|
| `blockcipher` | **noble XChaCha20-Poly1305** | bulk data — pages and chunks alike |
| `kdf` | **hash-wasm Argon2id** | passcode → wrapping key |
| `aead` | **WebCrypto AES-256-GCM** | wrapping the vault key |
| `sealing` | **WebCrypto X25519 sealed box** | vault key → a keyholder |
| `hash` | **WebCrypto SHA-256 / HKDF** | fingerprints, name-key derivation |

Everything is native WebCrypto except two, and both exceptions are load-bearing:

- **Argon2id**, because WebCrypto has no memory-hard KDF at all. Its parameters are a
  *protocol constant* — kept byte-identical to localRbac's, since changing them changes every
  key a passphrase derives.
- **The block cipher**, because it must be **synchronous**. wa-sqlite's VFS issues
  `blocks.put()` fire-and-forget inside a synchronous IndexedDB transaction callback; awaiting
  async WebCrypto between opening the transaction and issuing the put lets the transaction
  auto-commit and the next request dies with `transaction inactive`.

XChaCha20's 24-byte nonce is what makes "random nonce per block, forever" safe here: blocks
are rewritten in place by a pager that has no idea encryption exists, so a counter is not
available. AES-GCM's 12-byte nonce would not survive the same treatment.

Each block is bound to its own address (`path|offset|version`) as AEAD associated data, so a
block lifted from one offset and dropped at another fails its tag instead of silently
decrypting in the wrong place. That binding is an addition to the localRbac codec, and
`test/crypto.test.mjs` moves a block to prove it.

## Two ways to hold the key

The vault key (DEK) is 32 random bytes, wrapped once per unlock method. Adding a method
rewraps the **key**, never the data — granting access is instant over a 4 GB store.

**Passcode.** `AES-256-GCM(Argon2id(passphrase), DEK)`. Everything needed to open the vault
is in the browser; security rests entirely on the passphrase.

**Session keypair.** An X25519 keypair generated in the session, with the DEK sealed to its
public half. The private scalar is **never written to IndexedDB** — the user downloads it as
an Argon2id-wrapped keystore file and keeps it. Wiping the browser does not lose the vault;
losing the file does. And because sealing is public-key, a second keyholder is added by
sealing to their public card, with no passphrase shared and no private key moved.

```ts
import * as vault from 'idb-vfs-crypto';

const v = await vault.create({ idbName: 'my-vault', passcode: 'correct horse …' });
await v.files.write('/media/clip.mp4', file, { type: 'video/mp4' });
const db = await v.openDatabase();

// later, in a new session
const v2 = await vault.unlock({ idbName: 'my-vault', passcode: '…' });

// or by key, with no passphrase involved
const alice = await vault.createSessionIdentity('alice');
const v3 = await vault.create({ idbName: 'v', recipients: [vault.publicCard(alice)] });
const v4 = await vault.unlockAs({ idbName: 'v', identity: alice });
```

## What is encrypted, and what is not

Read this before trusting it with anything that matters.

| | |
|---|---|
| **encrypted** | block contents — SQLite pages and media chunks |
| **encrypted** | per-file metadata: display name, MIME type, mtime |
| **cleartext** | `path`, `offset`, `version` — the object store's keyPath, which IndexedDB indexes |
| **cleartext** | `fileSize` on block 0 — wa-sqlite's pager reads and writes it and cannot be handed ciphertext |

So an attacker with your profile directory learns how many files there are, how big each one
is, which blocks changed when — and, if you stored a file under its real name, that name,
because the path is a key and cannot be encrypted.

That last one is worth being blunt about: **encrypting `meta.name` buys nothing on its own**,
since `/media/dossier.txt` announces itself in the key regardless. The test suite asserts
exactly this, so the gap is documented by a passing assertion rather than by a promise.

`src/paths.ts` closes it when you need it closed. Paths become
`/b/ + HMAC-SHA256(nameKey, path)[:16]`, with the real names in an encrypted directory index
that is itself an ordinary file in the vault. HMAC rather than a random label because it must
be deterministic — reopening has to find a file again without consulting the index first.
It costs you prefix scans, adds a single-record write bottleneck, and still leaks sizes and
shapes. Blinding hides names, not shapes.

## Revocation is re-keying

`removeWrap` takes a name off the keyring. It does **not** rotate the DEK, so anyone who
already extracted the key, or kept a copy of the old keyring, still decrypts every block ever
written. Genuine revocation is `rekey`: a new key, every block rewritten, a new keyring. It is
the one operation here that is O(data) rather than O(keys), and it includes any SQLite
database in the store — close the connection first, since rewriting pages under a live pager
will corrupt it.

## Repo layout this expects

It depends on siblings by **relative path**, so a lone clone will not install. The paths
assume this arrangement, which mirrors how the shelves sit on disk:

```
projects/
  browser-crypto/                     the shared crypto stack
  browser-vfs/
    idb-vfs-store/                    files and media in IndexedDB
    idb-vfs-crypto/                   encryption at rest over that store
  browser-webrtc/
    rtc-invite/                       peer-to-peer rendezvous
  offline-browser-apps/
    chat/                             typed messages over the lot
```

```sh
mkdir -p projects/browser-vfs projects/browser-webrtc projects/offline-browser-apps
cd projects
git clone https://github.com/rheophile10/browser-crypto.git
git clone https://github.com/rheophile10/idb-vfs-store.git   browser-vfs/idb-vfs-store
git clone https://github.com/rheophile10/idb-vfs-crypto.git  browser-vfs/idb-vfs-crypto
git clone https://github.com/rheophile10/rtc-invite.git      browser-webrtc/rtc-invite
git clone https://github.com/rheophile10/chat.git            offline-browser-apps/chat
```

Each dependency ships as TypeScript and is consumed from a built `dist/`, which is
gitignored — so `npm run dep` builds the siblings before anything here resolves. `npm test`
and `npm run build` run it for you.

## Layout

| file | |
|---|---|
| `src/codec.ts` | the seam: encrypt/decrypt whole block records, with address binding |
| `src/keyring.ts` | the DEK, its wraps, session identities, keystore files |
| `src/vault.ts` | create / unlock / unlockAs / rekey / destroy |
| `src/paths.ts` | HMAC path blinding + the encrypted directory index |
| `src/sqlite.ts` | a demand-paged connection through `EncryptedIDBVFS` |
| `src/crypto/` | one folder per concern; each `index.ts` picks an implementation |
| `src/EncryptedIDBVFS.js` | **vendored** from wa-sqlite (via localRbac) |
| `src/EncryptingIDBContext.js` | **vendored**; the ObjectStore wrapper that calls the codec |

```sh
npm install
npm run dev       # vite dev server
npm run build     # → docs/index.html, one self-contained file
npm test          # 11 tests (Node + fake-indexeddb)
npm run test:e2e  # 5 tests, Chromium, from file://
```

### Why two files are vendored when the file layer needed no fork

`idb-vfs-store` exposes its codec as a parameter, so encryption plugs in with nothing forked.
wa-sqlite offers no such seam — its VFS constructs its own `IDBContext` privately, and there
is no way to interpose on the bytes without editing the file. So those two are vendored, with
the diff from upstream stated at the top of each. Re-vendoring on an upstream bump is
mechanical.

## Verification

The Node suite is not sufficient here and the e2e suite is not optional. The synchronous-codec
requirement exists because of a real-browser IndexedDB behaviour — transactions auto-committing
across an `await` — that `fake-indexeddb` does not reproduce. A green Node run is therefore not
evidence that the encrypted database works.

From `npm run test:e2e`, in Chromium, from a real `file://` URL:

```
file://  8 encrypted pages, header and rows sealed, reopened clean
```

That test asserts the raw IndexedDB contents contain neither the row data nor the string
`SQLite format 3`, which begins every unencrypted SQLite file — and then reloads, unlocks, and
reads the rows back.

## Credits

[localRbac](https://rheophile.ca/blog/localrbac-crypto-rbac.html) — the crypto stack, the
domain layout, and the vendoring pattern ·
[wa-sqlite](https://github.com/rhashimoto/wa-sqlite) (Roy Hashimoto) ·
[@noble/ciphers](https://github.com/paulmillr/noble-ciphers) (Paul Miller) ·
[hash-wasm](https://github.com/Daninet/hash-wasm)
