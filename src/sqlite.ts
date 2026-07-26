// A demand-paged SQLite connection whose pages are encrypted at rest.
//
// The database keeps every property the cleartext version has — pages faulted in one at a
// time, no whole-file load, runs from file:// — and adds one: nothing readable ever reaches
// IndexedDB. Plaintext exists only inside wasm memory, for as long as a page is in the
// pager's cache.
//
// Condensed from wa-sqlite-idb-demo/src/db.ts; the only substantive difference is the VFS.
import * as SQLite from '@vlcn.io/wa-sqlite';
import SQLiteFactory from '@vlcn.io/wa-sqlite/dist/crsqlite.mjs';
import type { BlockCodec } from 'idb-vfs-store';
import { EncryptedIDBVFS } from './EncryptedIDBVFS.js';
import { createBlockCodec } from './codec.js';
import { WASM_B64 } from './wasm.js';

export type SqlValue = number | string | Uint8Array | bigint | null;
export type Row = Record<string, SqlValue>;

export interface Db {
  query<T extends object = Row>(sql: string, params?: readonly SqlValue[]): Promise<T[]>;
  exec(sql: string): Promise<void>;
  scalar(sql: string, params?: readonly SqlValue[]): Promise<SqlValue>;
  close(): Promise<void>;
}

function decodeBase64(b64: string): Uint8Array {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

let apiPromise: Promise<SQLiteAPI> | undefined;

function sqliteApi(): Promise<SQLiteAPI> {
  apiPromise ??= (async () => {
    const module = await SQLiteFactory({ wasmBinary: decodeBase64(WASM_B64) });
    return SQLite.Factory(module);
  })();
  return apiPromise;
}

/** Registrations are per-VFS-name and cannot be undone, so each open gets a fresh name. */
let registrationCount = 0;

export interface OpenEncryptedDbOptions {
  idbName: string;
  file?: string;
  /** The vault's 32-byte data-encryption key. */
  key: Uint8Array;
  /** Override the codec (tests, or a different cipher). Defaults to the key's own. */
  codec?: BlockCodec;
  journalMode?: 'MEMORY' | 'DELETE' | 'TRUNCATE' | 'PERSIST' | 'OFF';
}

export async function openEncryptedDatabase({
  idbName,
  file = '/main.db',
  key,
  codec,
  journalMode = 'DELETE',
}: OpenEncryptedDbOptions): Promise<Db> {
  const sqlite3 = await sqliteApi();

  const vfs = new EncryptedIDBVFS(idbName, codec ?? createBlockCodec(key));
  // A VFS name must be unique per registration, and wa-sqlite has no unregister. Reopening
  // the same vault in one page therefore needs a fresh name each time, or the second open
  // silently binds to the first VFS instance — and its key.
  const vfsName = `encvfs-${idbName}-${registrationCount++}`;
  vfs.name = vfsName;
  sqlite3.vfs_register(vfs as unknown as SQLiteVFS, false);

  const handle = await sqlite3.open_v2(
    file,
    SQLite.SQLITE_OPEN_CREATE | SQLite.SQLITE_OPEN_READWRITE,
    vfsName,
  );

  async function runQuery<T extends object = Row>(
    sql: string,
    params: readonly SqlValue[] = [],
  ): Promise<T[]> {
    const rows: T[] = [];
    for await (const stmt of sqlite3.statements(handle, sql)) {
      if (params.length) sqlite3.bind_collection(stmt, params as SQLiteCompatibleType[]);
      const columns = sqlite3.column_names(stmt);
      while ((await sqlite3.step(stmt)) === SQLite.SQLITE_ROW) {
        const row: Row = {};
        columns.forEach((name, i) => (row[name] = sqlite3.column(stmt, i) as SqlValue));
        rows.push(row as T);
      }
    }
    return rows;
  }

  // One Asyncify state machine per connection: two statements in flight desynchronize the
  // pager and abort the wasm. Every statement goes through one queue.
  let tail: Promise<unknown> = Promise.resolve();
  function serialize<T>(work: () => Promise<T>): Promise<T> {
    const result = tail.then(work, work);
    tail = result.catch(() => undefined);
    return result;
  }

  await serialize(() => runQuery(`PRAGMA journal_mode = ${journalMode}`));

  return {
    query: (sql, params) => serialize(() => runQuery(sql, params)),
    exec: (sql) => serialize(async () => void (await runQuery(sql))),
    scalar: (sql, params) =>
      serialize(async () => {
        const first = (await runQuery(sql, params))[0];
        return first ? Object.values(first)[0] ?? null : null;
      }),
    close: () =>
      serialize(async () => {
        // cr-sqlite keeps prepared statements once touched, and close refuses to run while
        // any statement is unfinalized. Harmless on a database that was never a CRR.
        try {
          await runQuery('SELECT crsql_finalize()');
        } catch {
          /* not a crsql database */
        }
        await sqlite3.close(handle);
        await vfs.close();
      }),
  };
}
