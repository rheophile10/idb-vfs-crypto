// Copyright 2022 Roy T. Hashimoto. All Rights Reserved.
// VENDORED from @vlcn.io/wa-sqlite/src/examples/IDBContext.js, by way of localRbac's
// EncryptingIDBContext.js.
//
// Change from upstream: the ObjectStore wrapper runs every block record through a
// BlockCodec on the way INTO IndexedDB and back out again. SQLite thus always sees
// plaintext pages in wasm memory, while only ciphertext pages hit disk.
//
// The codec is THE SAME OBJECT the media layer uses (../src/codec.ts), which is the
// point: a SQLite page and a video chunk are encrypted by one implementation, under
// one key, with the same per-block nonce and address binding. Divergence between "how
// we encrypt the database" and "how we encrypt files" is not possible here, because
// there is only one of them.
//
// WHY the codec must be SYNCHRONOUS: `blocks.put()` below is issued fire-and-forget
// inside a synchronous IndexedDB transaction callback. Awaiting anything between
// opening the transaction and issuing the put lets the transaction auto-commit, and
// the next request throws "transaction inactive". WebCrypto is async-only, which is
// why the block cipher is noble — see ../crypto/blockcipher/noble.ts.
//
// The codec itself is gated on `data instanceof Uint8Array`, so the purge/metadata
// block (whose `data` is a Map) passes through untouched. Structural fields
// (path/offset/version/fileSize) stay cleartext — they are the store's keyPath.

// IndexedDB transactions older than this will be replaced.
const MAX_TRANSACTION_LIFETIME_MILLIS = 5_000;

// ---- per-block encryption, delegated to the shared codec (SYNC) ------------
const encodeBlock = (value, codec) => (codec && value ? codec.encode(value) : value);
const decodeBlock = (value, codec) => (codec && value ? codec.decode(value) : value);

// For debugging.
let nextTxId = 0;
const mapTxToId = new WeakMap();
function log(...args) {
  // console.debug(...args);
}

// This class manages IDBTransaction and IDBRequest instances. It tries
// to reuse transactions to minimize transaction overhead.
export class EncryptingIDBContext {
  /** @type {IDBDatabase} */ #db;
  /** @type {Promise<IDBDatabase>} */ #dbReady;
  #txOptions;
  /** @type {{encode:Function,decode:Function}|null} */ #codec;

  /** @type {IDBTransaction} */ #tx = null;
  #txTimestamp = 0;
  #runChain = Promise.resolve();
  #putChain = Promise.resolve();

  /**
   * @param {IDBDatabase|Promise<IDBDatabase>} idbDatabase
   * @param {object} txOptions
   * @param {{encode:Function,decode:Function}|null} codec block codec, or null for cleartext
   */
  constructor(idbDatabase, txOptions = { durability: 'default' }, codec = null) {
    this.#dbReady = Promise.resolve(idbDatabase).then(db => this.#db = db);
    this.#txOptions = txOptions;
    this.#codec = codec ?? null;
  }

  async close() {
    const db = this.#db ?? await this.#dbReady;
    await this.#runChain;
    await this.sync();
    db.close();
  }
  
  /**
   * Run a function with the provided object stores. The function
   * should be idempotent in case it is passed an expired transaction.
   * @param {IDBTransactionMode} mode
   * @param {(stores: Object.<string, ObjectStore>) => any} f 
   */
  async run(mode, f) {
    // Ensure that functions run sequentially.
    const result = this.#runChain.then(() => this.#run(mode, f));
    this.#runChain = result.catch(() => {});
    return result;
  }

  /**
   * @param {IDBTransactionMode} mode
   * @param {(stores: Object.<string, ObjectStore>) => any} f 
   * @returns 
   */
  async #run(mode, f) {
    const db = this.#db ?? await this.#dbReady;
    if (mode === 'readwrite' && this.#tx?.mode === 'readonly') {
      // Mode requires a new transaction.
      this.#tx = null;
    } else if (performance.now() - this.#txTimestamp > MAX_TRANSACTION_LIFETIME_MILLIS) {
      // Chrome times out transactions after 60 seconds so refresh preemptively.
      try {
        this.#tx?.commit();
      } catch (e) {
        // Explicit commit can fail but this can be ignored if it will
        // auto-commit anyway.
        if (e.name !== 'InvalidStateError') throw e;
      }

      // Skip to the next task to allow processing.
      await new Promise(resolve => setTimeout(resolve));
      this.#tx = null;
    }

    // Run the user function with a retry in case the transaction is invalid.
    for (let i = 0; i < 2; ++i) {
      if (!this.#tx) {
        // @ts-ignore
        this.#tx = db.transaction(db.objectStoreNames, mode, this.#txOptions);
        const timestamp = this.#txTimestamp = performance.now();

        // Chain the result of every transaction. If any transaction is
        // aborted then the next sync() call will throw.
        this.#putChain = this.#putChain.then(() => {
          return new Promise((resolve, reject) => {
            this.#tx.addEventListener('complete', event => {
              resolve();
              if (this.#tx === event.target) {
                this.#tx = null;
              }
              log(`transaction ${mapTxToId.get(event.target)} complete`);
            });
            this.#tx.addEventListener('abort', event => {
              console.warn('tx abort', (performance.now() - timestamp)/1000);
              // @ts-ignore
              const e = event.target.error;
              reject(e);
              if (this.#tx === event.target) {
                this.#tx = null;
              }
              log(`transaction ${mapTxToId.get(event.target)} aborted`, e);
            });
          });
        });

        log(`new transaction ${nextTxId} ${mode}`);
        mapTxToId.set(this.#tx, nextTxId++);
      }

      try {
        const stores = Object.fromEntries(Array.from(db.objectStoreNames, name => {
          return [name, new ObjectStore(this.#tx.objectStore(name), this.#codec)];
        }));
        return await f(stores);
      } catch (e) {
        this.#tx = null;
        if (i) throw e;
        // console.warn('retrying with new transaction');
      }
    }
  }

  async sync() {
    // Wait until all transactions since the previous sync have committed.
    // Throw if any transaction failed.
    await this.#runChain;
    await this.#putChain;
    this.#putChain = Promise.resolve();
  }
}

/**
 * Helper to convert IDBRequest to Promise.
 * @param {IDBRequest} request 
 * @returns {Promise}
 */
function wrapRequest(request) {
  return new Promise((resolve, reject) => {
    request.addEventListener('success', () => resolve(request.result));
    request.addEventListener('error', () => reject(request.error));
  });
}

// IDBObjectStore wrapper passed to IDBContext run functions.
class ObjectStore {
  #objectStore;
  #codec;

  /**
   * @param {IDBObjectStore} objectStore
   * @param {{encode:Function,decode:Function}|null} codec
   */
  constructor(objectStore, codec = null) {
    this.#objectStore = objectStore;
    this.#codec = codec;
  }

  /**
   * @param {IDBValidKey|IDBKeyRange} query
   * @returns {Promise}
   */
  async get(query) {
    log(`get ${this.#objectStore.name}`, query);
    const record = await wrapRequest(this.#objectStore.get(query));
    return decodeBlock(record, this.#codec);
  }

  /**
   * @param {IDBValidKey|IDBKeyRange} query
   * @param {number} [count]
   * @returns {Promise}
   */
   async getAll(query, count) {
    log(`getAll ${this.#objectStore.name}`, query, count);
    const records = await wrapRequest(this.#objectStore.getAll(query, count));
    return Array.isArray(records) ? records.map(r => decodeBlock(r, this.#codec)) : records;
  }

  /**
   * @param {IDBValidKey|IDBKeyRange} query 
   * @returns {Promise<IDBValidKey>}
   */
  getKey(query) {
    log(`getKey ${this.#objectStore.name}`, query);
    const request = this.#objectStore.getKey(query);
    return wrapRequest(request);
  }

  /**
   * @param {IDBValidKey|IDBKeyRange} query 
   * @param {number} [count]
   * @returns {Promise}
   */
   getAllKeys(query, count) {
    log(`getAllKeys ${this.#objectStore.name}`, query, count);
    const request = this.#objectStore.getAllKeys(query, count);
    return wrapRequest(request);
  }

  /**
   * @param {any} value
   * @param {IDBValidKey} [key] 
   * @returns {Promise}
   */
   put(value, key) {
    log(`put ${this.#objectStore.name}`, value, key);
    const request = this.#objectStore.put(encodeBlock(value, this.#codec), key);
    return wrapRequest(request);
  }

  /**
   * @param {IDBValidKey|IDBKeyRange} query 
   * @returns {Promise}
   */
   delete(query) {
    log(`delete ${this.#objectStore.name}`, query);
    const request = this.#objectStore.delete(query);
    return wrapRequest(request);
  }

  clear() {
    log(`clear ${this.#objectStore.name}`);
    const request = this.#objectStore.clear();
    return wrapRequest(request);
  }

  index(name) {
    return new Index(this.#objectStore.index(name));
  }
}

class Index {
  /** @type {IDBIndex} */ #index;

  /**
   * @param {IDBIndex} index 
   */
   constructor(index) {
    this.#index = index;
  }

  /**
   * @param {IDBValidKey|IDBKeyRange} query 
   * @param {number} [count]
   * @returns {Promise<IDBValidKey[]>}
   */
  getAllKeys(query, count) {
    log(`IDBIndex.getAllKeys ${this.#index.objectStore.name}<${this.#index.name}>`, query, count);
    const request = this.#index.getAllKeys(query, count);
    return wrapRequest(request);
  }
}