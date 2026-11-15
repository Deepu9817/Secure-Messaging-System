
const encoder = new TextEncoder();

export async function deriveAESKey(
  sharedSecret,
  salt,
  info = "CipherChat-Session-v1"
) {
  if (!globalThis.crypto?.subtle) {
    throw new Error("Web Crypto API is unavailable.");
  }

  if (sharedSecret.length !== 32) {
    throw new Error("Invalid X25519 shared secret.");
  }

  if (salt.length !== 32) {
    throw new Error("HKDF salt must be 32 bytes.");
  }

  // Import X25519 shared secret as HKDF input material
  const inputKey = await crypto.subtle.importKey(
    "raw",
    sharedSecret,
    "HKDF",
    false,
    ["deriveKey"]
  );

  // Derive a non-extractable AES-256-GCM key
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt,
      info: encoder.encode(info),
    },
    inputKey,
    {
      name: "AES-GCM",
      length: 256,
    },
    false,
    ["encrypt", "decrypt"]
  );
}

// Generate a fresh 32-byte HKDF salt
export function generateHKDFSalt() {
  return crypto.getRandomValues(new Uint8Array(32));
}
