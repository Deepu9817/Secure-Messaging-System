
import { openDatabase, STORES } from "./indexed-db";

/* ============================================================
   HELPERS
============================================================ */

function closeDatabase(db) {
  try {
    db?.close();
  } catch (error) {
    console.warn(
      "[CipherChat][KeyStorage] Database close warning:",
      error
    );
  }
}

function toPrivateKeyBytes(value, keyName) {
  if (value instanceof Uint8Array) {
    return new Uint8Array(value);
  }

  if (value instanceof ArrayBuffer) {
    return new Uint8Array(value.slice(0));
  }

  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(
      value.buffer.slice(
        value.byteOffset,
        value.byteOffset + value.byteLength
      )
    );
  }

  if (Array.isArray(value)) {
    return new Uint8Array(value);
  }

  throw new Error(
    `Stored ${keyName} is missing or has an invalid format.`
  );
}

/* ============================================================
   SAVE IDENTITY PRIVATE KEYS
============================================================ */

export async function saveIdentityPrivateKeys(userId, keys) {
  if (!userId) {
    throw new Error("User ID is required.");
  }

  if (
    !keys?.x25519PrivateKey ||
    !keys?.ed25519PrivateKey
  ) {
    throw new Error("Both private keys are required.");
  }

  console.info(
    "[CipherChat][KeyStorage] Opening database to save identity keys."
  );

  const db = await openDatabase();

  console.info(
    "[CipherChat][KeyStorage] Database opened successfully."
  );

  return new Promise((resolve, reject) => {
    let transaction;

    try {
      transaction = db.transaction(
        STORES.IDENTITY,
        "readwrite"
      );

      transaction.objectStore(STORES.IDENTITY).put({
        userId,
        x25519PrivateKey: new Uint8Array(
          keys.x25519PrivateKey
        ),
        ed25519PrivateKey: new Uint8Array(
          keys.ed25519PrivateKey
        ),
        createdAt: new Date().toISOString(),
      });
    } catch (error) {
      closeDatabase(db);
      reject(error);
      return;
    }

    transaction.oncomplete = () => {
      closeDatabase(db);

      console.info(
        "[CipherChat][KeyStorage] Identity keys saved successfully."
      );

      resolve(true);
    };

    transaction.onerror = () => {
      const error =
        transaction.error ||
        new Error("Could not save private keys.");

      closeDatabase(db);

      console.error(
        "[CipherChat][KeyStorage] Save failed:",
        error
      );

      reject(error);
    };

    transaction.onabort = () => {
      const error =
        transaction.error ||
        new Error("Private-key storage aborted.");

      closeDatabase(db);

      console.error(
        "[CipherChat][KeyStorage] Save transaction aborted:",
        error
      );

      reject(error);
    };
  });
}

/* ============================================================
   GET IDENTITY PRIVATE KEYS
============================================================ */

export async function getIdentityPrivateKeys(userId) {
  if (!userId) {
    throw new Error("User ID is required.");
  }

  console.info(
    "[CipherChat][KeyStorage] Opening database to retrieve identity keys."
  );

  const db = await openDatabase();

  console.info(
    "[CipherChat][KeyStorage] Database opened successfully."
  );

  return new Promise((resolve, reject) => {
    let transaction;
    let result = null;
    let readError = null;
    let settled = false;

    function fail(error) {
      if (settled) return;

      settled = true;
      closeDatabase(db);

      console.error(
        "[CipherChat][KeyStorage] Identity-key retrieval failed:",
        error
      );

      reject(error);
    }

    try {
      transaction = db.transaction(
        STORES.IDENTITY,
        "readonly"
      );

      const store = transaction.objectStore(
        STORES.IDENTITY
      );

      console.info(
        "[CipherChat][KeyStorage] Searching for Bob's identity record."
      );

      const request = store.get(userId);

      request.onsuccess = () => {
        const record = request.result;

        if (!record) {
          console.warn(
            "[CipherChat][KeyStorage] No identity-key record found for this user in this browser."
          );

          // Important: allow the transaction to complete,
          // then resolve the Promise with null.
          result = null;
          return;
        }

        try {
          result = {
            x25519PrivateKey: toPrivateKeyBytes(
              record.x25519PrivateKey,
              "X25519 private key"
            ),

            ed25519PrivateKey: toPrivateKeyBytes(
              record.ed25519PrivateKey,
              "Ed25519 private key"
            ),
          };

          console.info(
            "[CipherChat][KeyStorage] Identity-key record found and loaded."
          );
        } catch (error) {
          readError = error;
        }
      };

      request.onerror = () => {
        readError =
          request.error ||
          new Error("Could not retrieve private keys.");
      };

      transaction.oncomplete = () => {
        closeDatabase(db);

        if (settled) return;

        if (readError) {
          fail(readError);
          return;
        }

        settled = true;

        console.info(
          result
            ? "[CipherChat][KeyStorage] Identity-key retrieval completed."
            : "[CipherChat][KeyStorage] Retrieval completed: no record exists."
        );

        resolve(result);
      };

      transaction.onerror = () => {
        fail(
          transaction.error ||
            readError ||
            new Error("Identity-key transaction failed.")
        );
      };

      transaction.onabort = () => {
        fail(
          transaction.error ||
            readError ||
            new Error("Identity-key retrieval was aborted.")
        );
      };
    } catch (error) {
      fail(error);
    }
  });
}

/* ============================================================
   DELETE IDENTITY PRIVATE KEYS
============================================================ */

export async function deleteIdentityPrivateKeys(userId) {
  if (!userId) {
    throw new Error("User ID is required.");
  }

  console.info(
    "[CipherChat][KeyStorage] Opening database to delete identity keys."
  );

  const db = await openDatabase();

  return new Promise((resolve, reject) => {
    let transaction;

    try {
      transaction = db.transaction(
        STORES.IDENTITY,
        "readwrite"
      );

      transaction.objectStore(STORES.IDENTITY).delete(userId);
    } catch (error) {
      closeDatabase(db);
      reject(error);
      return;
    }

    transaction.oncomplete = () => {
      closeDatabase(db);

      console.info(
        "[CipherChat][KeyStorage] Identity keys deleted."
      );

      resolve(true);
    };

    transaction.onerror = () => {
      const error =
        transaction.error ||
        new Error("Could not delete private keys.");

      closeDatabase(db);
      reject(error);
    };

    transaction.onabort = () => {
      const error =
        transaction.error ||
        new Error("Identity-key deletion was aborted.");

      closeDatabase(db);
      reject(error);
    };
  });
}
