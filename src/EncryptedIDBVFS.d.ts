// Types for the vendored EncryptedIDBVFS.js — a wa-sqlite VFS that runs every block
// through a BlockCodec at the IndexedDB boundary.
import type { BlockCodec } from 'idb-vfs-store';

export class EncryptedIDBVFS {
  /**
   * @param idbDatabaseName IndexedDB database name
   * @param codec the same BlockCodec the file layer uses, or null for cleartext
   */
  constructor(idbDatabaseName?: string, codec?: BlockCodec | null, options?: object);
  /** Registration name; may be reassigned before vfs_register. */
  name: string;
  close(): Promise<void>;
}
