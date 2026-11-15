
import { openDatabase, STORES } from "./indexed-db";

export async function saveIdentityPrivateKeys(userId, keys) {
  if (!userId) {
    throw new Error("User ID is required.");
  }

  if (!keys?.x25519PrivateKey || !keys?.ed25519PrivateKey) {
    throw new Error("Both private keys are required.");
  }

  const db = await openDatabase();

  return new Promise((resolve, reject) => {
    const transaction = db.transaction(STORES.IDENTITY, "readwrite");

    transaction.objectStore(STORES.IDENTITY).put({
      userId,
      x25519PrivateKey: new Uint8Array(keys.x25519PrivateKey),
      ed25519PrivateKey: new Uint8Array(keys.ed25519PrivateKey),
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
          new Error("Could not save private keys.")
      );
    };

    transaction.onabort = () => {
      db.close();
      reject(
        transaction.error ||
          new Error("Private-key storage aborted.")
      );
    };
  });
}

export async function getIdentityPrivateKeys(userId) {
  if (!userId) {
    throw new Error("User ID is required.");
  }

  const db = await openDatabase();

  return new Promise((resolve, reject) => {
    const transaction = db.transaction(STORES.IDENTITY, "readonly");
    const request = transaction.objectStore(STORES.IDENTITY).get(userId);

    request.onsuccess = () => {
      const record = request.result;

      if (!record) {
        return;
      }

      resolve({
        x25519PrivateKey: new Uint8Array(record.x25519PrivateKey),
        ed25519PrivateKey: new Uint8Array(record.ed25519PrivateKey),
      });
    };

    request.onerror = () => {
      reject(
        request.error ||
          new Error("Could not retrieve private keys.")
      );
    };

    transaction.oncomplete = () => db.close();
    transaction.onabort = () => db.close();
  });
}

export async function deleteIdentityPrivateKeys(userId) {
  if (!userId) {
    throw new Error("User ID is required.");
  }

  const db = await openDatabase();

  return new Promise((resolve, reject) => {
    const transaction = db.transaction(STORES.IDENTITY, "readwrite");

    transaction.objectStore(STORES.IDENTITY).delete(userId);

    transaction.oncomplete = () => {
      db.close();
      resolve(true);
    };

    transaction.onerror = () => {
      db.close();
      reject(
        transaction.error ||
          new Error("Could not delete private keys.")
      );
    };
  });
}
