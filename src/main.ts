// UI wiring only. The library is vault.ts, keyring.ts, codec.ts and paths.ts.
import { BlockStore, type VfsFile } from 'idb-vfs-store';
import * as vault from './vault.js';
import {
  createSessionIdentity,
  exportKeystore,
  loadKeystore,
  publicCard,
  type KeystoreBlob,
  type SessionIdentity,
} from './keyring.js';
import { BlindedVfs } from './paths.js';
import { PROTOCOLS } from './crypto/index.js';
import type { Db } from './sqlite.js';

const IDB_NAME = 'idb-vfs-crypto-demo';

const $ = <T extends HTMLElement>(id: string): T => document.getElementById(id) as T;

const fmtBytes = (n: number): string =>
  n < 1024 ? `${n} B` : n < 1024 ** 2 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1024 ** 2).toFixed(1)} MB`;

const hex = (bytes: Uint8Array, limit = 96): string => {
  const shown = [...bytes.subarray(0, limit)].map((b) => b.toString(16).padStart(2, '0')).join(' ');
  return shown + (bytes.byteLength > limit ? ` … (${bytes.byteLength} bytes)` : '');
};

/** Printable rendering, so a leak would be legible rather than hidden in hex. */
const asText = (bytes: Uint8Array, limit = 220): string =>
  [...bytes.subarray(0, limit)]
    .map((b) => (b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : '·'))
    .join('') + (bytes.byteLength > limit ? ' …' : '');

let open: vault.Vault | undefined;
let blinded: BlindedVfs | undefined;
let db: Db | undefined;
let identity: SessionIdentity | undefined;
let objectUrl: string | undefined;

const useBlinding = (): boolean => ($('blind') as HTMLInputElement).checked;

async function showLockedState(): Promise<void> {
  const keyring = await vault.inspect(IDB_NAME);
  $('unlocked').hidden = true;
  $('locked-panel').hidden = false;
  $('no-vault').hidden = keyring !== null;
  $('have-vault').hidden = keyring === null;
  $('state').classList.remove('on');
  if (keyring) {
    const kinds = keyring.wraps
      .map((w) => (w.kind === 'passcode' ? 'a passcode' : `${w.label}'s key`))
      .join(', ');
    $('keyring-summary').textContent = `vault ${keyring.fp} opens with: ${kinds}`;
  }
  $('state').setAttribute('data-ready', '1'); // the e2e suite waits on this
}

async function mount(v: vault.Vault): Promise<void> {
  open = v;
  blinded = await BlindedVfs.open(v.files, v.dek);
  db = await v.openDatabase('/main.db');
  await db.exec(
    "CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL DEFAULT '')",
  );
  $('locked-panel').hidden = true;
  $('unlocked').hidden = false;
  $('fp').textContent = `key ${v.keyring.fp}`;
  $('protocols').textContent = `${PROTOCOLS.blockcipher} · ${PROTOCOLS.kdf}`;
  $('download-keystore').hidden = !identity;
  await refresh();
  $('state').classList.add('on');
}

async function lock(): Promise<void> {
  await db?.close();
  open?.close();
  db = undefined;
  open = undefined;
  blinded = undefined;
  await showLockedState();
}

async function refresh(): Promise<void> {
  if (!open || !db) return;
  const files = useBlinding() ? await blinded!.list() : await open.files.list();
  renderFiles(files);
  $('page-count').textContent = `${Number(await db.scalar('PRAGMA page_count')) || 0} encrypted pages`;
  await renderNotes();
}

function renderFiles(files: readonly VfsFile[]): void {
  const body = $('files');
  const visible = files.filter((f) => !f.path.startsWith('/b/index'));
  if (!visible.length) {
    body.innerHTML = '<tr><td colspan="4" class="muted">nothing stored yet</td></tr>';
    return;
  }
  body.replaceChildren(
    ...visible.map((file) => {
      const tr = document.createElement('tr');
      const cell = (text: string, mono = false): HTMLTableCellElement => {
        const td = document.createElement('td');
        td.textContent = text;
        if (mono) td.className = 'mono';
        return td;
      };
      tr.append(cell(file.path, true), cell(file.type || '—'), cell(fmtBytes(file.size)));
      const actions = document.createElement('td');
      const openBtn = document.createElement('button');
      openBtn.textContent = 'open';
      openBtn.onclick = () => void preview(file);
      const del = document.createElement('button');
      del.textContent = 'delete';
      del.style.marginLeft = '.4rem';
      del.onclick = async () => {
        if (useBlinding()) await blinded!.remove(file.path);
        else await open!.files.remove(file.path);
        await refresh();
      };
      actions.append(openBtn, del);
      tr.append(actions);
      return tr;
    }),
  );
}

async function preview(file: VfsFile): Promise<void> {
  $('preview-panel').hidden = false;
  $('preview-name').textContent = file.path;
  const body = $('preview-body');
  body.replaceChildren();
  ($('peek-path') as HTMLInputElement).value = file.path;

  if (objectUrl) URL.revokeObjectURL(objectUrl);
  const blob = useBlinding() ? await blinded!.blob(file.path) : await open!.files.blob(file.path);

  if (file.type.startsWith('image/') || file.type.startsWith('video/')) {
    objectUrl = URL.createObjectURL(blob);
    const el = document.createElement(file.type.startsWith('image/') ? 'img' : 'video');
    el.src = objectUrl;
    if (el instanceof HTMLVideoElement) el.controls = true;
    body.append(el);
    return;
  }
  const pre = document.createElement('pre');
  pre.textContent = (await blob.slice(0, 4096).text()) + (file.size > 4096 ? '\n…' : '');
  body.append(pre);
}

async function ingest(files: readonly File[]): Promise<void> {
  for (const file of files) {
    const path = `/media/${file.name}`;
    const options = { type: file.type, name: file.name };
    if (useBlinding()) await blinded!.write(path, file, options);
    else await open!.files.write(path, file, options);
  }
  await refresh();
}

async function renderNotes(): Promise<void> {
  const rows = await db!.query<{ id: number; body: string }>(
    'SELECT id, body FROM notes ORDER BY id DESC LIMIT 20',
  );
  const body = $('notes');
  if (!rows.length) {
    body.innerHTML = '<tr><td colspan="2" class="muted">no notes yet</td></tr>';
    return;
  }
  body.replaceChildren(
    ...rows.map((row) => {
      const tr = document.createElement('tr');
      const id = document.createElement('td');
      id.className = 'mono';
      id.textContent = String(row.id);
      const text = document.createElement('td');
      text.textContent = row.body;
      tr.append(id, text);
      return tr;
    }),
  );
}

/** Read one block twice — once with the codec bypassed, once through the key. */
async function peek(): Promise<void> {
  const path = ($('peek-path') as HTMLInputElement).value.trim();
  const raw = await BlockStore.open(IDB_NAME);
  try {
    const rawBlock = (await raw.rawBlocks(path))[0];
    if (!rawBlock) {
      $('peek-raw').textContent = 'no such path in the store';
      $('peek-plain').textContent = '—';
      return;
    }
    $('peek-raw').textContent = `${hex(rawBlock.data)}\n\n${asText(rawBlock.data)}`;
    const plain = open!.store.codec.decode(rawBlock);
    $('peek-plain').textContent = `${hex(plain.data)}\n\n${asText(plain.data)}`;
  } catch (error) {
    $('peek-plain').textContent = String(error instanceof Error ? error.message : error);
  } finally {
    raw.close();
  }
}

function download(name: string, data: unknown): void {
  const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

function wireDropZone(): void {
  const drop = $('drop');
  const picker = document.createElement('input');
  picker.type = 'file';
  picker.multiple = true;
  picker.hidden = true;
  document.body.append(picker);

  drop.onclick = () => picker.click();
  picker.onchange = () => void ingest([...(picker.files ?? [])]);
  drop.addEventListener('dragover', (event) => {
    event.preventDefault();
    drop.classList.add('over');
  });
  drop.addEventListener('dragleave', () => drop.classList.remove('over'));
  drop.addEventListener('drop', (event) => {
    event.preventDefault();
    drop.classList.remove('over');
    void ingest([...(event.dataTransfer?.files ?? [])]);
  });
}

async function boot(): Promise<void> {
  wireDropZone();

  $('create-pass').onclick = async () => {
    const passcode = ($('new-pass') as HTMLInputElement).value;
    if (!passcode) return;
    await mount(await vault.create({ idbName: IDB_NAME, passcode }));
  };

  $('create-keypair').onclick = async () => {
    const passphrase = ($('new-key-pass') as HTMLInputElement).value;
    if (!passphrase) return;
    identity = await createSessionIdentity('this session');
    const v = await vault.create({ idbName: IDB_NAME, recipients: [publicCard(identity)] });
    // The private key exists only in this tab until it is downloaded — so download it now,
    // rather than letting someone discover the fact after a reload.
    download('vault-keystore.json', await exportKeystore(identity, passphrase));
    await mount(v);
  };

  $('unlock').onclick = async () => {
    const passcode = ($('unlock-pass') as HTMLInputElement).value;
    $('unlock-error').textContent = '';
    try {
      await mount(await vault.unlock({ idbName: IDB_NAME, passcode }));
    } catch (error) {
      $('unlock-error').textContent = error instanceof Error ? error.message : String(error);
    }
  };

  $('load-keystore').onclick = () => {
    const picker = document.createElement('input');
    picker.type = 'file';
    picker.accept = 'application/json';
    picker.onchange = async () => {
      const file = picker.files?.[0];
      if (!file) return;
      $('unlock-error').textContent = '';
      const passphrase = prompt('passphrase for this keystore file') ?? '';
      try {
        const blob = JSON.parse(await file.text()) as KeystoreBlob;
        identity = await loadKeystore(blob, passphrase);
        await mount(await vault.unlockAs({ idbName: IDB_NAME, identity }));
      } catch (error) {
        $('unlock-error').textContent = error instanceof Error ? error.message : String(error);
      }
    };
    picker.click();
  };

  $('download-keystore').onclick = async () => {
    if (!identity) return;
    const passphrase = prompt('passphrase to wrap the keystore with') ?? '';
    if (passphrase) download('vault-keystore.json', await exportKeystore(identity, passphrase));
  };

  $('add-note').onclick = async () => {
    const input = $('note') as HTMLInputElement;
    if (!input.value.trim() || !db) return;
    await db.query('INSERT INTO notes(body) VALUES (?)', [input.value.trim()]);
    input.value = '';
    await refresh();
  };

  $('lock').onclick = () => void lock();
  $('peek').onclick = () => void peek();
  $('blind').onchange = () => void refresh();
  $('preview-close').onclick = () => {
    $('preview-panel').hidden = true;
  };
  $('destroy').onclick = async () => {
    await lock();
    await vault.destroy(IDB_NAME);
    await showLockedState();
  };

  await showLockedState();
}

void boot();

// Exposed for the e2e suite, which needs to assert on raw IndexedDB contents from inside
// the page — there is no other way to see what actually reached disk.
Object.assign(globalThis as Record<string, unknown>, {
  __vault: {
    async rawDump(): Promise<string> {
      const store = await BlockStore.open(IDB_NAME);
      const parts: string[] = [];
      for (const path of await store.paths()) {
        for (const block of await store.rawBlocks(path)) {
          parts.push(path, JSON.stringify(block, (_k, v) => (v instanceof Uint8Array ? '' : v)));
          if (block.data instanceof Uint8Array) parts.push(asText(block.data, block.data.byteLength));
        }
      }
      store.close();
      return parts.join('\n');
    },
  },
});
