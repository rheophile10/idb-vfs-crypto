// What this project claims, checked against the real modules:
//
//   * media, documents and a demand-paged SQLite database all encrypted under one key
//   * nothing readable reaches IndexedDB — asserted by scanning the raw records
//   * two ways to hold the key (passcode, session keypair), both on the same vault
//   * everything fails closed: wrong passcode, wrong identity, moved block
//
// The plaintext scans are the tests worth reading. Everything else is plumbing around them.
import './shim.mjs'; // must be first: installs IndexedDB + Web Locks
import assert from 'node:assert/strict';
import test from 'node:test';

const vault = await import('../.build-test/index.js');
const { BlockStore } = await import('idb-vfs-store');

/** Every byte this store would hand to an attacker: raw records, codec bypassed. */
async function rawBytes(idbName) {
  const store = await BlockStore.open(idbName);
  const chunks = [];
  for (const path of await store.paths()) {
    for (const block of await store.rawBlocks(path)) {
      if (block.data instanceof Uint8Array) chunks.push(block.data);
      // Structural fields and anything else on the record count too — a leak in `meta`
      // would be just as bad as a leak in `data`.
      chunks.push(new TextEncoder().encode(JSON.stringify(block, jsonSafe)));
    }
  }
  store.close();
  const total = chunks.reduce((n, c) => n + c.byteLength, 0);
  const out = new Uint8Array(total);
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.byteLength;
  }
  return out;
}

const jsonSafe = (_key, value) =>
  value instanceof Uint8Array ? Array.from(value).join(',') : value;

/** Does the raw store contain this needle anywhere? */
function contains(haystack, needle) {
  const bytes = typeof needle === 'string' ? new TextEncoder().encode(needle) : needle;
  outer: for (let i = 0; i + bytes.length <= haystack.length; i++) {
    for (let j = 0; j < bytes.length; j++) if (haystack[i + j] !== bytes[j]) continue outer;
    return true;
  }
  return false;
}

const PASS = 'correct horse battery staple';

test('a passcode vault round-trips media and documents', async () => {
  const v = await vault.create({ idbName: 'c-basic', passcode: PASS });
  await v.files.write('/media/poem.txt', new TextEncoder().encode('the sea is a wide sea'), {
    type: 'text/plain',
  });
  v.close();

  const reopened = await vault.unlock({ idbName: 'c-basic', passcode: PASS });
  assert.equal(await reopened.files.text('/media/poem.txt'), 'the sea is a wide sea');
  // Metadata survives the round trip through the encrypted `meta` field.
  const stat = await reopened.files.stat('/media/poem.txt');
  assert.equal(stat.type, 'text/plain');
  assert.equal(stat.name, 'poem.txt');
  reopened.close();
});

test('content and metadata are sealed; the path is not', async () => {
  const v = await vault.create({ idbName: 'c-plain', passcode: PASS });
  // The display name deliberately differs from the path segment, so this test measures the
  // metadata encryption rather than accidentally re-measuring the path.
  await v.files.write('/media/00417', new TextEncoder().encode('MERIDIAN is the source'), {
    type: 'application/x-dossier',
    name: 'dossier.txt',
  });
  v.close();

  const raw = await rawBytes('c-plain');
  assert.ok(!contains(raw, 'MERIDIAN is the source'), 'file contents leaked into IndexedDB');
  assert.ok(!contains(raw, 'dossier.txt'), 'the display name leaked out of the encrypted metadata');
  assert.ok(!contains(raw, 'application/x-dossier'), 'the MIME type leaked out of the metadata');

  // What DOES leak, asserted rather than merely commented: the path is the object store's
  // keyPath, so it cannot be encrypted. A file stored under its real name announces that
  // name here no matter how well the metadata is sealed — which is what paths.ts is for.
  assert.ok(contains(raw, '/media/00417'), 'the path is expected to be visible');
  console.log('    content + metadata sealed; path visible, as documented in codec.ts');
});

test('blinded paths leave no readable name in the store', async () => {
  const v = await vault.create({ idbName: 'c-blind', passcode: PASS });
  const blinded = await vault.BlindedVfs.open(v.files, v.dek);
  await blinded.write('/media/dossier.txt', new TextEncoder().encode('MERIDIAN is the source'), {
    type: 'text/plain',
  });
  v.close();

  const raw = await rawBytes('c-blind');
  assert.ok(!contains(raw, 'MERIDIAN is the source'), 'contents leaked');
  assert.ok(!contains(raw, 'dossier.txt'), 'the filename leaked');
  assert.ok(!contains(raw, '/media/'), 'the directory structure leaked');

  // The real names come back, from the encrypted index, for whoever holds the key.
  const reopened = await vault.unlock({ idbName: 'c-blind', passcode: PASS });
  const reblinded = await vault.BlindedVfs.open(reopened.files, reopened.dek);
  assert.equal(await reblinded.text('/media/dossier.txt'), 'MERIDIAN is the source');
  const listed = await reblinded.list();
  assert.deepEqual(listed.map((f) => f.path), ['/media/dossier.txt']);
  assert.equal(listed[0].name, 'dossier.txt');

  await reblinded.remove('/media/dossier.txt');
  assert.deepEqual(await reblinded.list(), []);
  reopened.close();
});

test('wrong passcode fails closed', async () => {
  await vault.create({ idbName: 'c-wrong', passcode: PASS });
  await assert.rejects(
    () => vault.unlock({ idbName: 'c-wrong', passcode: 'not the passcode' }),
    /wrong passcode/,
  );
});

test('a session keypair unlocks a vault, and only the right one does', async () => {
  const alice = await vault.createSessionIdentity('alice');
  const mallory = await vault.createSessionIdentity('mallory');

  const v = await vault.create({
    idbName: 'c-keypair',
    recipients: [vault.publicCard(alice)],
  });
  await v.files.write('/notes/a.txt', new TextEncoder().encode('sealed to alice'));
  v.close();

  const asAlice = await vault.unlockAs({ idbName: 'c-keypair', identity: alice });
  assert.equal(await asAlice.files.text('/notes/a.txt'), 'sealed to alice');
  asAlice.close();

  await assert.rejects(
    () => vault.unlockAs({ idbName: 'c-keypair', identity: mallory }),
    /not sealed to/,
  );
  // A vault with no passcode wrap cannot be opened by guessing one either.
  await assert.rejects(() => vault.unlock({ idbName: 'c-keypair', passcode: PASS }), /wrong passcode/);
});

test('the session private key survives only as a keystore file the user holds', async () => {
  const alice = await vault.createSessionIdentity('alice');
  const v = await vault.create({ idbName: 'c-keystore', recipients: [vault.publicCard(alice)] });
  await v.files.write('/notes/a.txt', new TextEncoder().encode('held, not stored'));
  v.close();

  // The private scalar is nowhere in IndexedDB — that is the whole point of the mode.
  const raw = await rawBytes('c-keystore');
  assert.ok(!contains(raw, alice.xPriv), 'the private key was written to IndexedDB');

  // It round-trips through a downloadable, Argon2id-wrapped file.
  const blob = await vault.exportKeystore(alice, PASS);
  const recovered = await vault.loadKeystore(JSON.parse(JSON.stringify(blob)), PASS);
  assert.equal(recovered.xPub, alice.xPub);
  assert.deepEqual([...recovered.xPriv], [...alice.xPriv]);

  const reopened = await vault.unlockAs({ idbName: 'c-keystore', identity: recovered });
  assert.equal(await reopened.files.text('/notes/a.txt'), 'held, not stored');
  reopened.close();

  await assert.rejects(() => vault.loadKeystore(blob, 'wrong'), /.*/);
});

test('one vault, both unlock methods, and a recipient added later', async () => {
  const alice = await vault.createSessionIdentity('alice');
  const bob = await vault.createSessionIdentity('bob');

  const v = await vault.create({
    idbName: 'c-both',
    passcode: PASS,
    recipients: [vault.publicCard(alice)],
  });
  await v.files.write('/notes/shared.txt', new TextEncoder().encode('two doors, one room'));

  // Granting Bob rewraps the key only — no data is rewritten.
  const store = await BlockStore.open('c-both');
  const before = await store.usage();
  await vault.addRecipient(store, v.dek, vault.publicCard(bob));
  const after = await store.usage();
  store.close();
  v.close();

  assert.equal(before.blocks, after.blocks, 'granting access must not rewrite data blocks');

  for (const open of [
    () => vault.unlock({ idbName: 'c-both', passcode: PASS }),
    () => vault.unlockAs({ idbName: 'c-both', identity: alice }),
    () => vault.unlockAs({ idbName: 'c-both', identity: bob }),
  ]) {
    const opened = await open();
    assert.equal(await opened.files.text('/notes/shared.txt'), 'two doors, one room');
    opened.close();
  }
});

test('a SQLite database in the vault is encrypted at rest and still demand-paged', async () => {
  const v = await vault.create({ idbName: 'c-db', passcode: PASS });
  const db = await v.openDatabase('/main.db');
  await db.exec(`CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)`);
  for (let i = 0; i < 400; i++) {
    await db.query(`INSERT INTO notes(id, body) VALUES (?, ?)`, [
      i,
      `note ${i} ` + 'lorem ipsum dolor sit amet '.repeat(6),
    ]);
  }
  await db.query(`INSERT INTO notes(id, body) VALUES (?, ?)`, [9999, 'CANARY-NEEDLE-VALUE']);
  const pages = Number(await db.scalar(`PRAGMA page_count`));
  assert.ok(pages > 20, `expected a solidly multi-page database, got ${pages}`);
  await db.close();
  v.close();

  // The two things an encrypted database must not leak: its contents, and the fact that
  // it is a SQLite file at all. Every unencrypted SQLite file begins "SQLite format 3".
  const raw = await rawBytes('c-db');
  assert.ok(!contains(raw, 'CANARY-NEEDLE-VALUE'), 'row data leaked into IndexedDB');
  assert.ok(!contains(raw, 'SQLite format 3'), 'the SQLite file header leaked into IndexedDB');
  assert.ok(!contains(raw, 'CREATE TABLE notes'), 'the schema leaked into IndexedDB');

  // Reopen and confirm it is a working database, not just ciphertext.
  const reopened = await vault.unlock({ idbName: 'c-db', passcode: PASS });
  const db2 = await reopened.openDatabase('/main.db');
  assert.equal(Number(await db2.scalar(`SELECT count(*) FROM notes`)), 401);
  assert.equal(await db2.scalar(`SELECT body FROM notes WHERE id = 9999`), 'CANARY-NEEDLE-VALUE');
  await db2.close();
  reopened.close();
  console.log(`    ${pages} encrypted pages; header, schema and rows all sealed`);
});

test('a block moved to another address fails its tag', async () => {
  const v = await vault.create({ idbName: 'c-aad', passcode: PASS });
  await v.files.write('/media/f.bin', new Uint8Array(4096).fill(3), { chunkSize: 1024 });
  v.close();

  // Lift a block and re-file it at a different offset, the way a rollback attacker would.
  const raw = await BlockStore.open('c-aad');
  const blocks = await raw.rawBlocks('/media/f.bin');
  const victim = blocks.find((b) => b.offset === -2048);
  await raw.put([{ ...victim, offset: -1024 }]);
  raw.close();

  const reopened = await vault.unlock({ idbName: 'c-aad', passcode: PASS });
  await assert.rejects(
    () => reopened.files.readRange('/media/f.bin', 1024, 2048),
    /invalid tag|decrypt/i,
    'a block relocated to another offset must not decrypt',
  );
  reopened.close();
});

test('rekey re-encrypts everything and retires the old key', async () => {
  const v = await vault.create({ idbName: 'c-rekey', passcode: PASS });
  await v.files.write('/notes/x.txt', new TextEncoder().encode('survives the rekey'));
  const oldDek = v.dek;

  const rotated = await vault.rekey(v, { passcode: 'a brand new passcode' });
  assert.notDeepEqual([...rotated.dek], [...oldDek], 'rekey must mint a new key');
  assert.equal(await rotated.files.text('/notes/x.txt'), 'survives the rekey');
  rotated.close();

  // The old passcode no longer opens it, and the old key no longer decrypts the blocks.
  await assert.rejects(() => vault.unlock({ idbName: 'c-rekey', passcode: PASS }), /wrong passcode/);

  const stale = await BlockStore.open('c-rekey', vault.createBlockCodec(oldDek));
  await assert.rejects(async () => {
    const block = await stale.get('/notes/x.txt', 0);
    return block;
  }, /invalid tag|decrypt/i);
  stale.close();
});

test('reports the protocols it actually used', () => {
  assert.deepEqual(vault.PROTOCOLS, {
    kdf: 'hash-wasm/argon2id',
    aead: 'webcrypto/aes-256-gcm',
    hash: 'webcrypto/sha256',
    sealing: 'webcrypto/x25519-sealedbox',
    blockcipher: 'noble/xchacha20poly1305',
  });
});
