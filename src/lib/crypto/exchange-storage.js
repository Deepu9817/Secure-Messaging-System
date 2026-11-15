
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
    const transaction = db.transaction(STORES.EXCHANGE, "readwrite");

    transaction.objectStore(STORES.EXCHANGE).put({
      exchangeId,
      userId,
      privateKey: new Uint8Array(privateKey),
      createdAt: new Date().toISOString(),
    });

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

export async function getExchangePrivateKey(exchangeId, userId) {
  if (!exchangeId || !userId) {
    throw new Error("Exchange ID and user ID are required.");
  }

  const db = await openDatabase();

  return new Promise((resolve, reject) => {
    const transaction = db.transaction(STORES.EXCHANGE, "readonly");

    const request = transaction
      .objectStore(STORES.EXCHANGE)
      .get(exchangeId);

    request.onsuccess = () => {
      const record = request.result;

      if (!record || record.userId !== userId) {
        resolve(null);
        return;
      }

      resolve(new Uint8Array(record.privateKey));
    };

    request.onerror = () => {
      reject(
        request.error ||
          new Error("Could not retrieve exchange private key.")
      );
    };

    transaction.oncomplete = () => db.close();
    transaction.onabort = () => db.close();
  });
}

export async function deleteExchangePrivateKey(exchangeId, userId) {
  if (!exchangeId || !userId) {
    throw new Error("Exchange ID and user ID are required.");
  }

  const db = await openDatabase();

  return new Promise((resolve, reject) => {
    const transaction = db.transaction(STORES.EXCHANGE, "readwrite");

    const store = transaction.objectStore(STORES.EXCHANGE);
    const request = store.get(exchangeId);

    request.onsuccess = () => {
      const record = request.result;

      if (record && record.userId === userId) {
        store.delete(exchangeId);
      }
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
  });
}
