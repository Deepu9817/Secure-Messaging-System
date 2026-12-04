
import { openDatabase, STORES } from "./indexed-db";

export async function saveExchangePrivateKey(
  exchangeId,
  userId,
  privateKey
) {
  if (!exchangeId || !userId || !privateKey) {
    throw new Error(
      "Exchange ID, user ID and private key are required."
    );
  }

  const db = await openDatabase();

  return new Promise((resolve, reject) => {
    const transaction = db.transaction(
      STORES.EXCHANGE,
      "readwrite"
    );
    const store = transaction.objectStore(STORES.EXCHANGE);
    const request = store.get(exchangeId);

    request.onsuccess = () => {
      const existing = request.result || {
        exchangeId,
        privateKeys: {},
      };

      // Preserve keys saved by the earlier storage format.
      if (existing.userId && existing.privateKey) {
        existing.privateKeys = existing.privateKeys || {};
        existing.privateKeys[existing.userId] = {
          privateKey: new Uint8Array(existing.privateKey),
          createdAt: existing.createdAt || new Date().toISOString(),
        };

        delete existing.userId;
        delete existing.privateKey;
        delete existing.createdAt;
      }

      existing.privateKeys = existing.privateKeys || {};

      existing.privateKeys[userId] = {
        privateKey: new Uint8Array(privateKey),
        createdAt: new Date().toISOString(),
      };

      store.put(existing);
    };

    request.onerror = () => {
      try {
        transaction.abort();
      } catch {}
    };

    transaction.oncomplete = () => {
      db.close();
      resolve(true);
    };

    transaction.onerror = () => {
      db.close();
      reject(
        transaction.error ||
          new Error("Could not save exchange private key.")
      );
    };

    transaction.onabort = () => {
      db.close();
      reject(
        transaction.error ||
          new Error("Exchange-key storage aborted.")
      );
    };
  });
}

export async function getExchangePrivateKey(
  exchangeId,
  userId
) {
  if (!exchangeId || !userId) {
    throw new Error("Exchange ID and user ID are required.");
  }

  const db = await openDatabase();

  return new Promise((resolve, reject) => {
    const transaction = db.transaction(
      STORES.EXCHANGE,
      "readonly"
    );
    const request = transaction
      .objectStore(STORES.EXCHANGE)
      .get(exchangeId);

    request.onsuccess = () => {
      const record = request.result;

      if (!record) {
        resolve(null);
        return;
      }

      // New per-user storage format.
      const userRecord = record.privateKeys?.[userId];

      if (userRecord?.privateKey) {
        resolve(new Uint8Array(userRecord.privateKey));
        return;
      }

      // Backward compatibility with the old format.
      if (
        record.userId === userId &&
        record.privateKey
      ) {
        resolve(new Uint8Array(record.privateKey));
        return;
      }

      resolve(null);
    };

    request.onerror = () => {
      reject(
        request.error ||
          new Error("Could not retrieve exchange private key.")
      );
    };

    transaction.oncomplete = () => db.close();

    transaction.onabort = () => {
      db.close();
      reject(
        transaction.error ||
          new Error("Exchange-key retrieval aborted.")
      );
    };
  });
}

export async function deleteExchangePrivateKey(
  exchangeId,
  userId
) {
  if (!exchangeId || !userId) {
    throw new Error("Exchange ID and user ID are required.");
  }

  const db = await openDatabase();

  return new Promise((resolve, reject) => {
    const transaction = db.transaction(
      STORES.EXCHANGE,
      "readwrite"
    );
    const store = transaction.objectStore(STORES.EXCHANGE);
    const request = store.get(exchangeId);

    request.onsuccess = () => {
      const record = request.result;

      if (!record) return;

      // New per-user storage format.
      if (record.privateKeys) {
        delete record.privateKeys[userId];

        if (Object.keys(record.privateKeys).length === 0) {
          store.delete(exchangeId);
        } else {
          store.put(record);
        }

        return;
      }

      // Legacy format: delete only if owned by this user.
      if (
        record.userId === userId &&
        record.privateKey
      ) {
        store.delete(exchangeId);
      }
    };

    request.onerror = () => {
      try {
        transaction.abort();
      } catch {}
    };

    transaction.oncomplete = () => {
      db.close();
      resolve(true);
    };

    transaction.onerror = () => {
      db.close();
      reject(
        transaction.error ||
          new Error("Could not delete exchange private key.")
      );
    };

    transaction.onabort = () => {
      db.close();
      reject(
        transaction.error ||
          new Error("Exchange-key deletion aborted.")
      );
    };
  });
}
