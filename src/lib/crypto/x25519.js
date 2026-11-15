
import { getSodium } from "./sodium";

// Generate an X25519 key pair
export async function generateX25519KeyPair() {
  const sodium = await getSodium();

  const keyPair = sodium.crypto_box_keypair();

  return {
    publicKey: keyPair.publicKey,
    privateKey: keyPair.privateKey,
  };
}

// Calculate shared secret using X25519
export async function computeSharedSecret(
  privateKey,
  publicKey
) {
  const sodium = await getSodium();

  if (
    privateKey.length !== sodium.crypto_scalarmult_SCALARBYTES ||
    publicKey.length !== sodium.crypto_scalarmult_BYTES
  ) {
    throw new Error("Invalid X25519 key length");
  }

  return sodium.crypto_scalarmult(
    privateKey,
    publicKey
  );
}

// Compare two byte arrays
export async function compareSecrets(secretA, secretB) {
  const sodium = await getSodium();

  return sodium.memcmp(secretA, secretB);
}

// Test Alice and Bob's key exchange
export async function testX25519() {
  const alice = await generateX25519KeyPair();
  const bob = await generateX25519KeyPair();

  const aliceSecret = await computeSharedSecret(
    alice.privateKey,
    bob.publicKey
  );

  const bobSecret = await computeSharedSecret(
    bob.privateKey,
    alice.publicKey
  );

  const isEqual = await compareSecrets(
    aliceSecret,
    bobSecret
  );

  // Clear temporary shared secrets and private keys
  const sodium = await getSodium();

  sodium.memzero(aliceSecret);
  sodium.memzero(bobSecret);
  sodium.memzero(alice.privateKey);
  sodium.memzero(bob.privateKey);

  if (!isEqual) {
    throw new Error("X25519 key exchange failed");
  }

  return true;
}
