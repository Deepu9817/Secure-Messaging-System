
import { getSodium } from "./sodium";

const encoder = new TextEncoder();

// Generate Ed25519 identity key pair
export async function generateEd25519KeyPair() {
  const sodium = await getSodium();

  const keyPair = sodium.crypto_sign_keypair();

  return {
    publicKey: keyPair.publicKey,
    privateKey: keyPair.privateKey,
  };
}

// Sign a key-exchange message
export async function signMessage(message, privateKey) {
  const sodium = await getSodium();

  const messageBytes =
    typeof message === "string"
      ? encoder.encode(message)
      : message;

  return sodium.crypto_sign_detached(
    messageBytes,
    privateKey
  );
}

// Verify a digital signature
export async function verifySignature(
  message,
  signature,
  publicKey
) {
  const sodium = await getSodium();

  const messageBytes =
    typeof message === "string"
      ? encoder.encode(message)
      : message;

  return sodium.crypto_sign_verify_detached(
    signature,
    messageBytes,
    publicKey
  );
}

// Convert bytes to Base64 for safe transport
export async function toBase64(bytes) {
  const sodium = await getSodium();
  return sodium.to_base64(bytes, sodium.base64_variants.ORIGINAL);
}

// Convert Base64 back to bytes
export async function fromBase64(value) {
  const sodium = await getSodium();
  return sodium.from_base64(
    value,
    sodium.base64_variants.ORIGINAL
  );
}
