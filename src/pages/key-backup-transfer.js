
import { useEffect, useState } from "react";

import { supabase } from "@/lib/supabase";
import { getSodium } from "@/lib/crypto/sodium";

import {
  getIdentityPrivateKeys,
  saveIdentityPrivateKeys,
  deleteIdentityPrivateKeys,
} from "@/lib/crypto/key-storage";

import {
  getExchangePrivateKey,
  saveExchangePrivateKey,
  deleteExchangePrivateKey,
} from "@/lib/crypto/exchange-storage";

/* ============================================================
   CONFIGURATION
============================================================ */

const FORMAT = "cipherchat-encrypted-key-transfer-v1";

const PBKDF2_ITERATIONS = 310000;
const TRANSFER_AAD = "CipherChat encrypted key transfer v1";

const MIN_PASSWORD_LENGTH = 12;
const MAX_BACKUP_SIZE = 1024 * 1024;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

/* ============================================================
   BYTE / BASE64 HELPERS
============================================================ */

function bytesToBase64(bytes) {
  let binary = "";

  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(
      ...bytes.subarray(i, i + 0x8000)
    );
  }

  return btoa(binary);
}

function base64ToBytes(value) {
  if (typeof value !== "string" || !value) {
    throw new Error("Invalid encrypted backup data.");
  }

  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);

  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }

  return bytes;
}

/**
 * Clear temporary byte arrays.
 * This does not guarantee that all copies of sensitive data
 * are erased from browser memory.
 */
function wipeBytes(value, sodium = null) {
  if (!value) return;

  try {
    if (sodium?.memzero) {
      sodium.memzero(value);
    } else if (ArrayBuffer.isView(value)) {
      value.fill(0);
    }
  } catch (error) {
    console.warn(
      "[CipherChat][KeyTransfer] Memory cleanup warning:",
      error
    );
  }
}

/* ============================================================
   PASSWORD-BASED KEY DERIVATION
============================================================ */

async function deriveTransferKey(password, salt) {
  if (!password || password.length < MIN_PASSWORD_LENGTH) {
    throw new Error(
      "Backup passphrase must contain at least 12 characters."
    );
  }

  const passwordMaterial = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveKey"]
  );

  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt,
      iterations: PBKDF2_ITERATIONS,
      hash: "SHA-256",
    },
    passwordMaterial,
    {
      name: "AES-GCM",
      length: 256,
    },
    false,
    ["encrypt", "decrypt"]
  );
}

/* ============================================================
   ENCRYPT BACKUP
============================================================ */

async function encryptBackup(payload, password) {
  const salt = crypto.getRandomValues(
    new Uint8Array(16)
  );

  const iv = crypto.getRandomValues(
    new Uint8Array(12)
  );

  let plaintext;

  try {
    const key = await deriveTransferKey(
      password,
      salt
    );

    plaintext = encoder.encode(
      JSON.stringify(payload)
    );

    const ciphertext = await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv,
        additionalData: encoder.encode(TRANSFER_AAD),
        tagLength: 128,
      },
      key,
      plaintext
    );

    return {
      format: FORMAT,
      kdf: "PBKDF2-SHA-256",
      iterations: PBKDF2_ITERATIONS,
      cipher: "AES-256-GCM",
      salt: bytesToBase64(salt),
      iv: bytesToBase64(iv),
      ciphertext: bytesToBase64(
        new Uint8Array(ciphertext)
      ),
    };
  } finally {
    wipeBytes(plaintext);
    wipeBytes(salt);
    wipeBytes(iv);
  }
}

/* ============================================================
   DECRYPT BACKUP
============================================================ */

async function decryptBackup(backup, password) {
  if (
    backup?.format !== FORMAT ||
    backup?.kdf !== "PBKDF2-SHA-256" ||
    backup?.cipher !== "AES-256-GCM" ||
    backup?.iterations !== PBKDF2_ITERATIONS
  ) {
    throw new Error(
      "Unsupported or invalid CipherChat backup format."
    );
  }

  let salt;
  let iv;
  let ciphertext;
  let plaintextBytes;

  try {
    salt = base64ToBytes(backup.salt);
    iv = base64ToBytes(backup.iv);
    ciphertext = base64ToBytes(backup.ciphertext);

    if (salt.length !== 16 || iv.length !== 12) {
      throw new Error("Invalid backup encryption parameters.");
    }

    const key = await deriveTransferKey(
      password,
      salt
    );

    const plaintext = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv,
        additionalData: encoder.encode(TRANSFER_AAD),
        tagLength: 128,
      },
      key,
      ciphertext
    );

    plaintextBytes = new Uint8Array(plaintext);

    return JSON.parse(
      decoder.decode(plaintextBytes)
    );
  } catch (error) {
    if (
      error?.message === "Invalid backup encryption parameters."
    ) {
      throw error;
    }

    throw new Error(
      "Backup decryption failed. Check the passphrase or backup file."
    );
  } finally {
    wipeBytes(salt);
    wipeBytes(iv);
    wipeBytes(ciphertext);
    wipeBytes(plaintextBytes);
  }
}

/* ============================================================
   LOAD BOB'S REGISTERED EXCHANGE AND IDENTITY
============================================================ */

async function getBobExchangeContext(userId, exchangeId) {
  const {
    data: exchange,
    error: exchangeError,
  } = await supabase
    .from("key_exchanges")
    .select(`
      id,
      initiator_user_id,
      recipient_user_id,
      recipient_identity_key_id,
      responder_ephemeral_public_key,
      status
    `)
    .eq("id", exchangeId)
    .eq("recipient_user_id", userId)
    .eq("status", "accepted")
    .maybeSingle();

  if (exchangeError) {
    throw exchangeError;
  }

  if (!exchange) {
    throw new Error(
      "No accepted exchange was found for Bob. Check the exchange ID and logged-in account."
    );
  }

  if (!exchange.responder_ephemeral_public_key) {
    throw new Error(
      "The exchange does not contain Bob's responder public key."
    );
  }

  const {
    data: identity,
    error: identityError,
  } = await supabase
    .from("identity_keys")
    .select(`
      id,
      user_id,
      x25519_public_key,
      ed25519_public_key,
      is_active
    `)
    .eq("id", exchange.recipient_identity_key_id)
    .eq("user_id", userId)
    .eq("is_active", true)
    .maybeSingle();

  if (identityError) {
    throw identityError;
  }

  if (!identity) {
    throw new Error(
      "Bob's active registered identity was not found."
    );
  }

  return {
    exchange,
    identity,
  };
}

/* ============================================================
   VERIFY PRIVATE KEYS AGAINST PUBLIC KEYS
============================================================ */

function verifyBobPrivateKeys({
  sodium,
  identity,
  exchange,
  x25519PrivateKey,
  ed25519PrivateKey,
  exchangePrivateKey,
}) {
  if (
    x25519PrivateKey?.length !== 32 ||
    ed25519PrivateKey?.length !== 64 ||
    exchangePrivateKey?.length !== 32
  ) {
    throw new Error(
      "The private-key backup contains invalid key lengths."
    );
  }

  let registeredX25519;
  let registeredEd25519;
  let registeredExchange;

  let derivedX25519;
  let derivedEd25519;
  let derivedExchange;

  try {
    registeredX25519 = sodium.from_base64(
      identity.x25519_public_key,
      sodium.base64_variants.ORIGINAL
    );

    registeredEd25519 = sodium.from_base64(
      identity.ed25519_public_key,
      sodium.base64_variants.ORIGINAL
    );

    registeredExchange = sodium.from_base64(
      exchange.responder_ephemeral_public_key,
      sodium.base64_variants.ORIGINAL
    );

    derivedX25519 = sodium.crypto_scalarmult_base(
      x25519PrivateKey
    );

    derivedEd25519 =
      sodium.crypto_sign_ed25519_sk_to_pk(
        ed25519PrivateKey
      );

    derivedExchange = sodium.crypto_scalarmult_base(
      exchangePrivateKey
    );

    if (
      !sodium.memcmp(
        derivedX25519,
        registeredX25519
      )
    ) {
      throw new Error(
        "Bob's X25519 private key does not match his registered public key."
      );
    }

    if (
      !sodium.memcmp(
        derivedEd25519,
        registeredEd25519
      )
    ) {
      throw new Error(
        "Bob's Ed25519 private key does not match his registered public key."
      );
    }

    if (
      !sodium.memcmp(
        derivedExchange,
        registeredExchange
      )
    ) {
      throw new Error(
        "Bob's exchange private key does not match the accepted exchange."
      );
    }

    return true;
  } finally {
    wipeBytes(registeredX25519, sodium);
    wipeBytes(registeredEd25519, sodium);
    wipeBytes(registeredExchange, sodium);

    wipeBytes(derivedX25519, sodium);
    wipeBytes(derivedEd25519, sodium);
    wipeBytes(derivedExchange, sodium);
  }
}

/* ============================================================
   DOWNLOAD ENCRYPTED BACKUP
============================================================ */

function downloadBackup(backup) {
  const blob = new Blob(
    [JSON.stringify(backup, null, 2)],
    {
      type: "application/json",
    }
  );

  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");

  link.href = url;
  link.download = "cipherchat-bob-encrypted-backup.json";

  document.body.appendChild(link);
  link.click();
  link.remove();

  setTimeout(() => {
    URL.revokeObjectURL(url);
  }, 1000);
}

/* ============================================================
   PAGE
============================================================ */

export default function KeyBackupTransfer() {
  const [user, setUser] = useState(null);

  const [exchangeId, setExchangeId] = useState(
    "8ef1b25d-46fc-4584-8c68-a692630c2bca"
  );

  const [password, setPassword] = useState("");
  const [backupFile, setBackupFile] = useState(null);

  const [loadingUser, setLoadingUser] = useState(true);
  const [busy, setBusy] = useState(false);

  const [status, setStatus] = useState("");
  const [error, setError] = useState("");

  /* ==========================================================
     LOAD AUTHENTICATED USER
  ========================================================== */

  useEffect(() => {
    let active = true;

    async function loadUser() {
      try {
        const {
          data: { user: currentUser },
          error: authError,
        } = await supabase.auth.getUser();

        if (authError) {
          throw authError;
        }

        if (active) {
          setUser(currentUser || null);
        }
      } catch (err) {
        if (active) {
          setError(err.message);
        }
      } finally {
        if (active) {
          setLoadingUser(false);
        }
      }
    }

    loadUser();

    return () => {
      active = false;
    };
  }, []);

  /* ==========================================================
     EXPORT FROM BRAVE
  ========================================================== */

  async function handleExport() {
    setBusy(true);
    setError("");
    setStatus("");

    let sodium = null;
    let identityKeys = null;
    let exchangePrivateKey = null;

    try {
      if (!user) {
        throw new Error(
          "Please sign in as Bob first."
        );
      }

      if (password.length < MIN_PASSWORD_LENGTH) {
        throw new Error(
          "Use a backup passphrase of at least 12 characters."
        );
      }

      if (!exchangeId.trim()) {
        throw new Error("Exchange ID is required.");
      }

      setStatus(
        "Checking Bob's registered exchange..."
      );

      const context = await getBobExchangeContext(
        user.id,
        exchangeId.trim()
      );

      setStatus(
        "Loading Bob's existing local identity keys..."
      );

      identityKeys = await getIdentityPrivateKeys(
        user.id
      );

      if (!identityKeys) {
        throw new Error(
          "Bob's identity private keys are not present in this browser."
        );
      }

      setStatus(
        "Loading Bob's exchange-specific private key..."
      );

      exchangePrivateKey = await getExchangePrivateKey(
        exchangeId.trim(),
        user.id
      );

      if (!exchangePrivateKey) {
        throw new Error(
          "Bob's exchange-specific private key is not present in this browser."
        );
      }

      sodium = await getSodium();

      setStatus(
        "Verifying Bob's private keys against Supabase..."
      );

      verifyBobPrivateKeys({
        sodium,
        identity: context.identity,
        exchange: context.exchange,
        x25519PrivateKey:
          identityKeys.x25519PrivateKey,
        ed25519PrivateKey:
          identityKeys.ed25519PrivateKey,
        exchangePrivateKey,
      });

      setStatus("Encrypting private-key backup...");

      const payload = {
        version: 1,
        userId: user.id,
        exchangeId: exchangeId.trim(),
        createdAt: new Date().toISOString(),

        keys: {
          x25519PrivateKey: bytesToBase64(
            identityKeys.x25519PrivateKey
          ),

          ed25519PrivateKey: bytesToBase64(
            identityKeys.ed25519PrivateKey
          ),

          exchangePrivateKey: bytesToBase64(
            exchangePrivateKey
          ),
        },
      };

      const encryptedBackup = await encryptBackup(
        payload,
        password
      );

      downloadBackup(encryptedBackup);

      setStatus(
        "Encrypted backup created successfully. Import it into Chrome while signed in as Bob."
      );

      console.info(
        "[CipherChat][KeyTransfer] Bob's encrypted backup was created."
      );
    } catch (err) {
      console.error(
        "[CipherChat][KeyTransfer] Export failed:",
        err
      );

      setStatus("");

      setError(
        err.message ||
          "Could not export the key backup."
      );
    } finally {
      if (sodium) {
        wipeBytes(
          identityKeys?.x25519PrivateKey,
          sodium
        );

        wipeBytes(
          identityKeys?.ed25519PrivateKey,
          sodium
        );

        wipeBytes(
          exchangePrivateKey,
          sodium
        );
      }

      setBusy(false);
    }
  }

  /* ==========================================================
     IMPORT INTO CHROME
  ========================================================== */

  async function handleImport() {
    setBusy(true);
    setError("");
    setStatus("");

    let sodium = null;

    let importedIdentityKeys = null;
    let importedExchangeKey = null;

    let identitySaved = false;
    let exchangeSaved = false;

    let storedIdentityKeys = null;
    let storedExchangeKey = null;

    try {
      if (!user) {
        throw new Error(
          "Please sign in as Bob first."
        );
      }

      if (password.length < MIN_PASSWORD_LENGTH) {
        throw new Error(
          "Enter the same backup passphrase used during export."
        );
      }

      if (!backupFile) {
        throw new Error(
          "Choose the encrypted backup file."
        );
      }

      if (backupFile.size > MAX_BACKUP_SIZE) {
        throw new Error(
          "The selected backup file is unexpectedly large."
        );
      }

      if (!exchangeId.trim()) {
        throw new Error("Exchange ID is required.");
      }

      setStatus("Reading encrypted backup...");

      const backupText = await backupFile.text();
      const backup = JSON.parse(backupText);

      setStatus("Decrypting backup...");

      const payload = await decryptBackup(
        backup,
        password
      );

      if (
        payload.version !== 1 ||
        !payload.keys
      ) {
        throw new Error(
          "The backup payload is incomplete or unsupported."
        );
      }

      if (payload.userId !== user.id) {
        throw new Error(
          "This backup belongs to a different account. Sign in as Bob."
        );
      }

      if (
        payload.exchangeId !== exchangeId.trim()
      ) {
        throw new Error(
          "The backup exchange ID does not match the selected exchange."
        );
      }

      importedIdentityKeys = {
        x25519PrivateKey: base64ToBytes(
          payload.keys.x25519PrivateKey
        ),

        ed25519PrivateKey: base64ToBytes(
          payload.keys.ed25519PrivateKey
        ),
      };

      importedExchangeKey = base64ToBytes(
        payload.keys.exchangePrivateKey
      );

      setStatus(
        "Checking Bob's registered identity and exchange..."
      );

      const context = await getBobExchangeContext(
        user.id,
        exchangeId.trim()
      );

      sodium = await getSodium();

      setStatus(
        "Verifying imported keys against registered public keys..."
      );

      verifyBobPrivateKeys({
        sodium,
        identity: context.identity,
        exchange: context.exchange,

        x25519PrivateKey:
          importedIdentityKeys.x25519PrivateKey,

        ed25519PrivateKey:
          importedIdentityKeys.ed25519PrivateKey,

        exchangePrivateKey: importedExchangeKey,
      });

      // ------------------------------------------------------
      // Check for an existing identity before saving.
      // Never overwrite existing local private keys.
      // ------------------------------------------------------

      setStatus(
        "Checking Chrome for an existing identity..."
      );

      const existingIdentity =
        await getIdentityPrivateKeys(user.id);

      if (existingIdentity) {
        wipeBytes(
          existingIdentity.x25519PrivateKey,
          sodium
        );

        wipeBytes(
          existingIdentity.ed25519PrivateKey,
          sodium
        );

        throw new Error(
          "Chrome already contains Bob's identity keys. Import stopped to prevent overwriting them."
        );
      }

      // ------------------------------------------------------
      // Check for an existing exchange private key.
      // ------------------------------------------------------

      const existingExchange =
        await getExchangePrivateKey(
          exchangeId.trim(),
          user.id
        );

      if (existingExchange) {
        wipeBytes(existingExchange, sodium);

        throw new Error(
          "Chrome already contains Bob's exchange private key. Import stopped."
        );
      }

      // ------------------------------------------------------
      // Save identity keys.
      // ------------------------------------------------------

      setStatus(
        "Saving Bob's verified identity keys..."
      );

      await saveIdentityPrivateKeys(user.id, {
        x25519PrivateKey:
          importedIdentityKeys.x25519PrivateKey,

        ed25519PrivateKey:
          importedIdentityKeys.ed25519PrivateKey,
      });

      identitySaved = true;

      // ------------------------------------------------------
      // Save exchange-specific private key.
      // ------------------------------------------------------

      setStatus(
        "Saving Bob's exchange-specific private key..."
      );

      await saveExchangePrivateKey(
        exchangeId.trim(),
        user.id,
        importedExchangeKey
      );

      exchangeSaved = true;

      // ------------------------------------------------------
      // Read back saved keys and verify them again.
      // ------------------------------------------------------

      setStatus(
        "Checking the saved keys in Chrome..."
      );

      storedIdentityKeys =
        await getIdentityPrivateKeys(user.id);

      storedExchangeKey =
        await getExchangePrivateKey(
          exchangeId.trim(),
          user.id
        );

      if (
        !storedIdentityKeys ||
        !storedExchangeKey
      ) {
        throw new Error(
          "The saved private keys could not be retrieved from Chrome."
        );
      }

      verifyBobPrivateKeys({
        sodium,
        identity: context.identity,
        exchange: context.exchange,

        x25519PrivateKey:
          storedIdentityKeys.x25519PrivateKey,

        ed25519PrivateKey:
          storedIdentityKeys.ed25519PrivateKey,

        exchangePrivateKey:
          storedExchangeKey,
      });

      setStatus(
        "Import successful! Bob's original identity keys and exchange private key have been verified and saved in Chrome."
      );

      console.info(
        "[CipherChat][KeyTransfer] Import and post-save verification completed successfully."
      );

      // Prevent rollback after the entire import has passed.
      identitySaved = false;
      exchangeSaved = false;
    } catch (err) {
      console.error(
        "[CipherChat][KeyTransfer] Import failed:",
        err
      );

      // ------------------------------------------------------
      // Roll back only writes made by this import attempt.
      // ------------------------------------------------------

      if (sodium && exchangeSaved) {
        try {
          await deleteExchangePrivateKey(
            exchangeId.trim(),
            user.id
          );

          console.warn(
            "[CipherChat][KeyTransfer] Rolled back imported exchange key."
          );
        } catch (rollbackError) {
          console.error(
            "[CipherChat][KeyTransfer] Exchange-key rollback failed:",
            rollbackError
          );
        }
      }

      if (sodium && identitySaved) {
        try {
          await deleteIdentityPrivateKeys(user.id);

          console.warn(
            "[CipherChat][KeyTransfer] Rolled back imported identity keys."
          );
        } catch (rollbackError) {
          console.error(
            "[CipherChat][KeyTransfer] Identity rollback failed:",
            rollbackError
          );
        }
      }

      setStatus("");

      setError(
        err.message ||
          "Could not import the key backup."
      );
    } finally {
      if (sodium) {
        wipeBytes(
          importedIdentityKeys?.x25519PrivateKey,
          sodium
        );

        wipeBytes(
          importedIdentityKeys?.ed25519PrivateKey,
          sodium
        );

        wipeBytes(
          importedExchangeKey,
          sodium
        );

        wipeBytes(
          storedIdentityKeys?.x25519PrivateKey,
          sodium
        );

        wipeBytes(
          storedIdentityKeys?.ed25519PrivateKey,
          sodium
        );

        wipeBytes(
          storedExchangeKey,
          sodium
        );
      }

      setBusy(false);
    }
  }

  /* ==========================================================
     UI
  ========================================================== */

  return (
    <main className="min-h-screen bg-slate-50 px-4 py-10 text-slate-900 sm:px-8">
      <div className="mx-auto max-w-3xl">

        <header className="mb-8">
          <span className="rounded-full bg-indigo-50 px-3 py-1 text-xs font-semibold text-indigo-700">
            CipherChat · Secure key transfer
          </span>

          <h1 className="mt-4 text-3xl font-bold tracking-tight">
            Transfer Bob's Keys
          </h1>

          <p className="mt-2 text-sm text-slate-500">
            Transfer Bob's existing private keys from Brave to
            Chrome using an encrypted backup.
          </p>
        </header>

        <section className="mb-6 rounded-2xl border border-slate-200 bg-white p-5">
          <p className="text-xs font-semibold uppercase tracking-wide text-slate-400">
            Authenticated account
          </p>

          <p className="mt-2 font-semibold">
            {loadingUser
              ? "Checking session..."
              : user?.email || "Not logged in"}
          </p>

          <p className="mt-1 break-all text-xs text-slate-400">
            User ID: {user?.id || "Unavailable"}
          </p>
        </section>

        <section className="mb-6 rounded-2xl border border-slate-200 bg-white p-6">
          <h2 className="text-lg font-bold">
            Exchange details
          </h2>

          <label className="mb-2 mt-4 block text-sm font-semibold">
            Exchange ID
          </label>

          <input
            value={exchangeId}
            onChange={(event) =>
              setExchangeId(event.target.value)
            }
            disabled={busy}
            className="w-full rounded-xl border border-slate-200 px-4 py-3 font-mono text-xs outline-none focus:border-indigo-500 disabled:opacity-50"
          />

          <label className="mb-2 mt-5 block text-sm font-semibold">
            Backup passphrase
          </label>

          <input
            type="password"
            value={password}
            onChange={(event) =>
              setPassword(event.target.value)
            }
            disabled={busy}
            autoComplete="new-password"
            placeholder="Use at least 12 characters"
            className="w-full rounded-xl border border-slate-200 px-4 py-3 text-sm outline-none focus:border-indigo-500 disabled:opacity-50"
          />

          <p className="mt-2 text-xs text-slate-500">
            Use a strong, unique passphrase. Enter exactly the
            same passphrase in both browsers.
          </p>
        </section>

        <section className="mb-6 rounded-2xl border border-slate-200 bg-white p-6">
          <div className="flex items-center gap-2">
            <span className="flex h-7 w-7 items-center justify-center rounded-full bg-indigo-100 text-sm font-bold text-indigo-700">
              1
            </span>

            <h2 className="text-lg font-bold">
              Export from Brave
            </h2>
          </div>

          <p className="mt-3 text-sm leading-6 text-slate-500">
            Sign in as Bob in Brave. This creates an encrypted
            backup of Bob's identity private keys and the
            exchange-specific private key.
          </p>

          <button
            onClick={handleExport}
            disabled={
              busy ||
              loadingUser ||
              !user ||
              password.length < MIN_PASSWORD_LENGTH ||
              !exchangeId.trim()
            }
            className="mt-5 rounded-xl bg-indigo-600 px-5 py-3 text-sm font-semibold text-white transition hover:bg-indigo-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {busy
              ? "Working..."
              : "Export encrypted backup"}
          </button>
        </section>

        <section className="mb-6 rounded-2xl border border-slate-200 bg-white p-6">
          <div className="flex items-center gap-2">
            <span className="flex h-7 w-7 items-center justify-center rounded-full bg-emerald-100 text-sm font-bold text-emerald-700">
              2
            </span>

            <h2 className="text-lg font-bold">
              Import into Chrome
            </h2>
          </div>

          <p className="mt-3 text-sm leading-6 text-slate-500">
            Sign in as Bob in Chrome. Select the encrypted backup
            downloaded from Brave and enter the same passphrase.
          </p>

          <label className="mb-2 mt-5 block text-sm font-semibold">
            Encrypted backup file
          </label>

          <input
            type="file"
            accept=".json,application/json"
            disabled={busy}
            onChange={(event) =>
              setBackupFile(
                event.target.files?.[0] || null
              )
            }
            className="block w-full text-sm text-slate-600 file:mr-3 file:rounded-lg file:border-0 file:bg-slate-100 file:px-4 file:py-2 file:text-sm file:font-semibold"
          />

          <button
            onClick={handleImport}
            disabled={
              busy ||
              loadingUser ||
              !user ||
              !backupFile ||
              password.length < MIN_PASSWORD_LENGTH ||
              !exchangeId.trim()
            }
            className="mt-5 rounded-xl bg-emerald-600 px-5 py-3 text-sm font-semibold text-white transition hover:bg-emerald-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {busy
              ? "Working..."
              : "Import and verify keys"}
          </button>
        </section>

        {status && (
          <section className="mb-4 rounded-xl border border-blue-200 bg-blue-50 p-4">
            <p className="text-sm font-semibold text-blue-900">
              Transfer status
            </p>

            <p className="mt-2 break-words text-sm text-blue-800">
              {status}
            </p>
          </section>
        )}

        {error && (
          <section className="mb-4 rounded-xl border border-red-200 bg-red-50 p-4">
            <p className="text-sm font-semibold text-red-800">
              Transfer failed
            </p>

            <p className="mt-2 break-words text-sm text-red-700">
              {error}
            </p>
          </section>
        )}

        <section className="rounded-2xl border border-amber-200 bg-amber-50 p-5">
          <h2 className="font-bold text-amber-900">
            Security instructions
          </h2>

          <ul className="mt-3 list-disc space-y-2 pl-5 text-sm text-amber-900">
            <li>
              Use a strong, unique backup passphrase of at least
              12 characters.
            </li>

            <li>
              Never share your passphrase or unencrypted private
              keys.
            </li>

            <li>
              Do not upload the backup to a public location.
            </li>

            <li>
              Keep Brave's original keys untouched until Chrome
              passes the Alice-Bob key-confirmation test.
            </li>

            <li>
              This backup is for this specific exchange. It does
              not transfer other exchanges or Alice's keys.
            </li>

            <li>
              After successful testing, securely remove the
              temporary encrypted backup file.
            </li>
          </ul>
        </section>

        <footer className="mt-8 text-center text-xs text-slate-400">
          CipherChat · Encrypted local key transfer
        </footer>
      </div>
    </main>
  );
}
