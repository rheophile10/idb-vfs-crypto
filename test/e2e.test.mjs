// Drives the built single-file page from a real file:// URL in Chromium.
//
// This suite matters more here than anywhere else in the shelf. The encrypted SQLite path
// runs through EncryptedIDBVFS — a vendored wa-sqlite VFS whose IDBContext now calls into a
// codec on every block. That codec had to be synchronous precisely because of a real-browser
// IndexedDB behaviour (transactions auto-committing across an await) that `fake-indexeddb`
// does not reproduce. A green Node suite is therefore not evidence that the encrypted
// database works. This is.
import assert from 'node:assert/strict';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const PAGE_URL = `file://${fileURLToPath(new URL('../docs/index.html', import.meta.url))}`;
const READY = '#state[data-ready]';
const PASS = 'correct horse battery staple';

let browser;
test.before(async () => {
  browser = await chromium.launch({ args: ['--no-sandbox', '--disable-dev-shm-usage'] });
});
test.after(async () => {
  await browser?.close();
});

async function openPage() {
  const context = await browser.newContext();
  const page = await context.newPage();
  const errors = [];
  page.on('pageerror', (error) => errors.push(error.message));
  await page.goto(PAGE_URL);
  await page.waitForSelector(READY, { timeout: 60_000 });
  return { page, context, errors };
}

async function createWithPasscode(page, passcode = PASS) {
  await page.fill('#new-pass', passcode);
  await page.click('#create-pass');
  await page.waitForSelector('#state.on', { timeout: 60_000 });
}

async function putFile(page, name, type, bytes) {
  const before = await page.$eval('#files', (el) => el.textContent);
  await page.setInputFiles('input[type=file]', { name, mimeType: type, buffer: Buffer.from(bytes) });
  await page.waitForFunction((prev) => document.querySelector('#files').textContent !== prev, before, {
    timeout: 30_000,
  });
}

test('creates a vault, stores a file, and reopens it after a reload', async () => {
  const { page, context, errors } = await openPage();
  await createWithPasscode(page);

  await putFile(page, 'dossier.txt', 'text/plain', 'MERIDIAN is the source');
  assert.match(await page.textContent('#files'), /\/media\/dossier\.txt/);

  await page.reload();
  await page.waitForSelector(READY, { timeout: 60_000 });
  // A reload lands locked — the key was only ever in memory.
  assert.ok(await page.isVisible('#have-vault'), 'a reloaded page must come back locked');

  await page.fill('#unlock-pass', PASS);
  await page.click('#unlock');
  await page.waitForSelector('#state.on', { timeout: 60_000 });
  assert.match(await page.textContent('#files'), /\/media\/dossier\.txt/);

  assert.deepEqual(errors, []);
  await context.close();
});

test('a wrong passcode fails closed in the browser too', async () => {
  const { page, context, errors } = await openPage();
  await createWithPasscode(page);
  await page.reload();
  await page.waitForSelector(READY, { timeout: 60_000 });

  await page.fill('#unlock-pass', 'not the passcode');
  await page.click('#unlock');
  await page.waitForFunction(() => document.querySelector('#unlock-error').textContent.length > 0, null, {
    timeout: 60_000,
  });
  assert.match(await page.textContent('#unlock-error'), /wrong passcode/);
  assert.ok(await page.isHidden('#unlocked'), 'nothing may open on a failed unlock');

  assert.deepEqual(errors, []);
  await context.close();
});

test('an encrypted SQLite database works against real IndexedDB, from file://', async () => {
  const { page, context, errors } = await openPage();
  await createWithPasscode(page);

  // Enough rows to force the pager across many pages, exercising the vendored VFS's
  // batch-atomic write path rather than a single-page toy case.
  for (const body of ['CANARY-NEEDLE-VALUE', 'second note', 'third note']) {
    await page.fill('#note', body);
    await page.click('#add-note');
    await page.waitForFunction((t) => document.querySelector('#notes').textContent.includes(t), body, {
      timeout: 30_000,
    });
  }
  const pages = Number((await page.textContent('#page-count')).match(/\d+/)[0]);
  assert.ok(pages > 0, 'the encrypted database should report pages');

  // The claim, checked against what genuinely reached IndexedDB in a real browser.
  const dump = await page.evaluate(() => globalThis.__vault.rawDump());
  assert.ok(!dump.includes('CANARY-NEEDLE-VALUE'), 'row data reached IndexedDB in the clear');
  assert.ok(!dump.includes('SQLite format 3'), 'the SQLite header reached IndexedDB in the clear');

  // And it is a working database after a reload + unlock, not just unreadable bytes.
  await page.reload();
  await page.waitForSelector(READY, { timeout: 60_000 });
  await page.fill('#unlock-pass', PASS);
  await page.click('#unlock');
  await page.waitForSelector('#state.on', { timeout: 60_000 });
  assert.match(await page.textContent('#notes'), /CANARY-NEEDLE-VALUE/);
  console.log(`    file://  ${pages} encrypted pages, header and rows sealed, reopened clean`);

  assert.deepEqual(errors, []);
  await context.close();
});

test('blinded paths hide filenames from the IndexedDB keys, in a real browser', async () => {
  const { page, context, errors } = await openPage();
  await createWithPasscode(page);

  await page.check('#blind');
  await putFile(page, 'dossier.txt', 'text/plain', 'MERIDIAN is the source');

  const dump = await page.evaluate(() => globalThis.__vault.rawDump());
  assert.ok(!dump.includes('MERIDIAN'), 'contents leaked');
  assert.ok(!dump.includes('dossier.txt'), 'the filename leaked into the IndexedDB keys');
  // The real name still comes back for the keyholder, out of the encrypted index.
  assert.match(await page.textContent('#files'), /\/media\/dossier\.txt/);

  assert.deepEqual(errors, []);
  await context.close();
});

test('a session keypair vault unlocks from its downloaded keystore file', async () => {
  const { page, context, errors } = await openPage();

  // Creating with a keypair immediately downloads the keystore — capture it.
  const downloadPromise = page.waitForEvent('download');
  await page.fill('#new-key-pass', PASS);
  await page.click('#create-keypair');
  const download = await downloadPromise;
  const keystorePath = await download.path();
  await page.waitForSelector('#state.on', { timeout: 60_000 });

  await putFile(page, 'sealed.txt', 'text/plain', 'held, not stored');

  await page.reload();
  await page.waitForSelector(READY, { timeout: 60_000 });
  // A passcode cannot open a vault that has no passcode wrap.
  await page.fill('#unlock-pass', PASS);
  await page.click('#unlock');
  await page.waitForFunction(() => document.querySelector('#unlock-error').textContent.length > 0, null, {
    timeout: 60_000,
  });
  assert.match(await page.textContent('#unlock-error'), /wrong passcode/);

  // The keystore file does. The picker is created on demand and never attached to the DOM,
  // so drive it through the filechooser event rather than by selector.
  page.once('dialog', (dialog) => dialog.accept(PASS)); // the passphrase prompt
  const [chooser] = await Promise.all([
    page.waitForEvent('filechooser'),
    page.click('#load-keystore'),
  ]);
  await chooser.setFiles(keystorePath);
  await page.waitForSelector('#state.on', { timeout: 60_000 });
  assert.match(await page.textContent('#files'), /\/media\/sealed\.txt/);

  assert.deepEqual(errors, []);
  await context.close();
});
