
import { getSodium } from "./sodium";
import { generateEd25519KeyPair } from "./ed25519";
import {
  generateEphemeralKeyPair,
  createAuthenticatedExchange,
  verifyAuthenticatedExchange,
  deriveAuthenticatedSessionKey,
} from "./exchange";
import {
  encryptMessage,
  decryptMessage,
} from "./aes";

export async function testAuthenticatedExchange() {
  const sodium = await getSodium();

  // 1. Generate Alice and Bob's identity signing keys
  const aliceIdentity = await generateEd25519KeyPair();
  const bobIdentity = await generateEd25519KeyPair();

  // 2. Generate ephemeral X25519 key pairs
  const aliceEphemeral = await generateEphemeralKeyPair();
  const bobEphemeral = await generateEphemeralKeyPair();

  // 3. Generate session information
  const sessionId = crypto.randomUUID();
  const salt = sodium.randombytes_buf(32);

  const saltBase64 = sodium.to_base64(
    salt,
    sodium.base64_variants.ORIGINAL
  );

  const aliceFingerprint = "alice-test-fingerprint";
  const bobFingerprint = "bob-test-fingerprint";

  // 4. Create and sign the exchange transcript
  const exchange = await createAuthenticatedExchange({
    sessionId,
    aliceUserId: "alice-test-user",
    bobUserId: "bob-test-user",
    aliceIdentityFingerprint: aliceFingerprint,
    bobIdentityFingerprint: bobFingerprint,
    aliceEphemeral,
    bobEphemeral,
    aliceSigningPrivateKey: aliceIdentity.privateKey,
    bobSigningPrivateKey: bobIdentity.privateKey,
    salt: saltBase64,
  });

  // 5. Verify both signatures
  const signaturesVerified = await verifyAuthenticatedExchange({
    exchange,
    expectedTranscript: exchange.transcript,
    aliceSigningPublicKey: aliceIdentity.publicKey,
    bobSigningPublicKey: bobIdentity.publicKey,
  });

  if (!signaturesVerified) {
    throw new Error("Exchange signatures could not be verified.");
  }

  // 6. Derive Alice's session key
  const aliceSessionKey = await deriveAuthenticatedSessionKey({
    privateKey: aliceEphemeral.privateKey,
    otherEphemeralPublicKey: bobEphemeral.publicKey,
    salt,
    sessionId,
  });

  // 7. Derive Bob's session key
  const bobSessionKey = await deriveAuthenticatedSessionKey({
    privateKey: bobEphemeral.privateKey,
    otherEphemeralPublicKey: aliceEphemeral.publicKey,
    salt,
    sessionId,
  });

  // 8. Verify matching keys through encryption/decryption
  const originalMessage =
    "Alice and Bob now share an authenticated session key.";

  const encrypted = await encryptMessage(
    originalMessage,
    aliceSessionKey,
    sessionId
  );

  const decrypted = await decryptMessage(
    encrypted.ciphertext,
    encrypted.nonce,
    bobSessionKey,
    sessionId
  );

  if (decrypted !== originalMessage) {
    throw new Error("Alice and Bob derived different session keys.");
  }

  // 9. Test transcript tampering
  const tamperedMessage = {
    ...exchange.aliceSignedMessage,
    transcript: exchange.aliceSignedMessage.transcript.replace(
      sessionId,
      "modified-session-id"
    ),
  };

  const tamperedSignatureAccepted =
    await import("./key-exchange").then(
      ({ verifySignedExchangeMessage }) =>
        verifySignedExchangeMessage({
          signedMessage: tamperedMessage,
          ed25519PublicKey: aliceIdentity.publicKey,
        })
    );

  if (tamperedSignatureAccepted) {
    throw new Error("Tampered exchange transcript was accepted.");
  }

  // 10. Clean up temporary private material
  sodium.memzero(aliceIdentity.privateKey);
  sodium.memzero(bobIdentity.privateKey);
  sodium.memzero(aliceEphemeral.privateKey);
  sodium.memzero(bobEphemeral.privateKey);
  sodium.memzero(salt);

  return {
    success: true,
    signaturesVerified,
    matchingSessionKeys: true,
    encryptionDecryptionSuccessful: true,
    tamperingDetected: !tamperedSignatureAccepted,
    receivedMessage: decrypted,
  };
}
