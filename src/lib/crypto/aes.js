
const AES_KEY_LENGTH = 256;
const AES_NONCE_LENGTH = 12;
const AES_TAG_LENGTH = 128;

function getCrypto() {
  if (!globalThis.crypto?.subtle) {
    throw new Error("Web Crypto API is not available.");
  }

  return globalThis.crypto;
}

export async function generateAESKey() {
  const crypto = getCrypto();

  return crypto.subtle.generateKey(
    {
      name: "AES-GCM",
      length: AES_KEY_LENGTH,
    },
    false,
    ["encrypt", "decrypt"]
  );
}

export function generateNonce() {
  const crypto = getCrypto();
  return crypto.getRandomValues(new Uint8Array(AES_NONCE_LENGTH));
}

export async function encryptMessage(plaintext, key, additionalData) {
  if (typeof plaintext !== "string") {
    throw new Error("Plaintext must be a string.");
  }

  const crypto = getCrypto();
  const encoder = new TextEncoder();
  const nonce = generateNonce();

  const algorithm = {
    name: "AES-GCM",
    iv: nonce,
    tagLength: AES_TAG_LENGTH,
  };

  if (additionalData) {
    algorithm.additionalData = encoder.encode(additionalData);
  }

  const ciphertext = await crypto.subtle.encrypt(
    algorithm,
    key,
    encoder.encode(plaintext)
  );

  return {
    ciphertext: new Uint8Array(ciphertext),
    nonce,
  };
}

export async function decryptMessage(
  ciphertext,
  nonce,
  key,
  additionalData
) {
  if (!(ciphertext instanceof Uint8Array)) {
    throw new Error("Ciphertext must be a Uint8Array.");
  }

  if (!(nonce instanceof Uint8Array) || nonce.length !== AES_NONCE_LENGTH) {
    throw new Error("AES-GCM nonce must be exactly 12 bytes.");
  }

  const crypto = getCrypto();
  const decoder = new TextDecoder();

  const algorithm = {
    name: "AES-GCM",
    iv: nonce,
    tagLength: AES_TAG_LENGTH,
  };

  if (additionalData) {
    algorithm.additionalData = new TextEncoder().encode(additionalData);
  }

  const plaintext = await crypto.subtle.decrypt(
    algorithm,
    key,
    ciphertext
  );

  return decoder.decode(plaintext);
}
