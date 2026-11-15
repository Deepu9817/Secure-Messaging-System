
import { getSodium } from "./sodium";
import { deriveSessionKey } from "./session";
import {
  createExchangeTranscript,
  verifyExchangeTranscript,
} from "./transcript";
import {
  createSignedExchangeMessage,
  verifySignedExchangeMessage,
} from "./key-exchange";

export async function generateEphemeralKeyPair() {
  const sodium = await getSodium();
  const keyPair = sodium.crypto_box_keypair();

  return {
    publicKey: keyPair.publicKey,
    privateKey: keyPair.privateKey,
  };
}

export async function deriveExchangeSharedSecret(
  privateKey,
  publicKey
) {
  const sodium = await getSodium();

  const sharedSecret = sodium.crypto_scalarmult(
    privateKey,
    publicKey
  );

  if (sharedSecret.every((byte) => byte === 0)) {
    sodium.memzero(sharedSecret);
    throw new Error("Invalid X25519 shared secret.");
  }

  return sharedSecret;
}

export async function createAuthenticatedExchange({
  sessionId,
  aliceUserId,
  bobUserId,
  aliceIdentityFingerprint,
  bobIdentityFingerprint,
  aliceEphemeral,
  bobEphemeral,
  aliceSigningPrivateKey,
  bobSigningPrivateKey,
  salt,
}) {
  const sodium = await getSodium();

  const aliceEphemeralPublicKey = sodium.to_base64(
    aliceEphemeral.publicKey,
    sodium.base64_variants.ORIGINAL
  );

  const bobEphemeralPublicKey = sodium.to_base64(
    bobEphemeral.publicKey,
    sodium.base64_variants.ORIGINAL
  );

  const transcript = createExchangeTranscript({
    sessionId,
    aliceUserId,
    bobUserId,
    aliceIdentityFingerprint,
    bobIdentityFingerprint,
    aliceEphemeralPublicKey,
    bobEphemeralPublicKey,
    salt,
  });

  const aliceSignedMessage = await createSignedExchangeMessage({
    transcript,
    ed25519PrivateKey: aliceSigningPrivateKey,
  });

  const bobSignedMessage = await createSignedExchangeMessage({
    transcript,
    ed25519PrivateKey: bobSigningPrivateKey,
  });

  return {
    transcript,
    aliceSignedMessage,
    bobSignedMessage,
  };
}

export async function verifyAuthenticatedExchange({
  exchange,
  expectedTranscript,
  aliceSigningPublicKey,
  bobSigningPublicKey,
}) {
  const transcriptMatches = verifyExchangeTranscript({
    receivedTranscript: exchange.aliceSignedMessage.transcript,
    expectedTranscript,
  });

  if (!transcriptMatches) {
    throw new Error("Exchange transcript does not match.");
  }

  const aliceValid = await verifySignedExchangeMessage({
    signedMessage: exchange.aliceSignedMessage,
    ed25519PublicKey: aliceSigningPublicKey,
  });

  const bobValid = await verifySignedExchangeMessage({
    signedMessage: exchange.bobSignedMessage,
    ed25519PublicKey: bobSigningPublicKey,
  });

  if (!aliceValid || !bobValid) {
    throw new Error("Exchange signature verification failed.");
  }

  return true;
}

export async function deriveAuthenticatedSessionKey({
  privateKey,
  otherEphemeralPublicKey,
  salt,
  sessionId,
}) {
  const sharedSecret = await deriveExchangeSharedSecret(
    privateKey,
    otherEphemeralPublicKey
  );

  try {
    return await deriveSessionKey(
      sharedSecret,
      salt,
      sessionId
    );
  } finally {
    const sodium = await getSodium();
    sodium.memzero(sharedSecret);
  }
}
