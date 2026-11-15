
const DB_NAME = "cipherchat-secure-storage";
const DB_VERSION = 2;

const STORES = {
  IDENTITY: "identity-keys",
  EXCHANGE: "exchange-keys",
};

export function openDatabase() {
  return new Promise((resolve, reject) => {
    if (typeof window === "undefined" || !window.indexedDB) {
      reject(new Error("IndexedDB is not available in this browser."));
      return;
    }

    const request = window.indexedDB.open(DB_NAME, DB_VERSION);

    request.onupgradeneeded = () => {
      const db = request.result;

      if (!db.objectStoreNames.contains(STORES.IDENTITY)) {
        db.createObjectStore(STORES.IDENTITY, {
          keyPath: "userId",
        });
      }

      if (!db.objectStoreNames.contains(STORES.EXCHANGE)) {
        db.createObjectStore(STORES.EXCHANGE, {
          keyPath: "exchangeId",
        });
      }
    };

    request.onsuccess = () => {
      const db = request.result;

      db.onversionchange = () => {
        db.close();
      };

      resolve(db);
    };

    request.onerror = () => {
      reject(
        request.error ||
          new Error("Could not open secure browser storage.")
      );
    };

    request.onblocked = () => {
      reject(
        new Error(
          "Database upgrade is blocked. Close other CipherChat tabs and retry."
        )
      );
    };
  });
}

export { STORES };
