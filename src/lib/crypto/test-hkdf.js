
import { getSodium } from "./sodium";
import { generateX25519KeyPair, computeSharedSecret } from "./x25519";
import { deriveAESKey, generateHKDFSalt } from "./hkdf";

export async function testHKDF() {
  const sodium = await getSodium();

  // Generate Alice and Bob key pairs
  const alice = await generateX25519KeyPair();
  const bob = await generateX25519KeyPair();

  // Establish shared secrets
  const aliceSecret = await computeSharedSecret(
    alice.privateKey,
    bob.publicKey
  );

  const bobSecret = await computeSharedSecret(
    bob.privateKey,
    alice.publicKey
  );

  // Alice generates salt and shares it with Bob
  const salt = generateHKDFSalt();

  // Both derive their AES keys using identical parameters
  const aliceAESKey = await deriveAESKey(aliceSecret, salt);
  const bobAESKey = await deriveAESKey(bobSecret, salt);

  // Alice encrypts a test message
  const message = "Hello Bob! This is encrypted.";
  const nonce = crypto.getRandomValues(new Uint8Array(12));

  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce },
    aliceAESKey,
    new TextEncoder().encode(message)
  );

  // Bob decrypts the message
  const decrypted = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: nonce },
    bobAESKey,
    ciphertext
  );

  const receivedMessage = new TextDecoder().decode(decrypted);

  // Clean up temporary raw secrets
  sodium.memzero(aliceSecret);
  sodium.memzero(bobSecret);
  sodium.memzero(alice.privateKey);
  sodium.memzero(bob.privateKey);

  if (receivedMessage !== message) {
    throw new Error("HKDF/AES key derivation test failed.");
  }

  return {
    success: true,
    receivedMessage,
  };
}
