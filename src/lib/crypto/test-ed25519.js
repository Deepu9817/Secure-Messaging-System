
import { getSodium } from "./sodium";

import {
  generateEd25519KeyPair,
  signMessage,
  verifySignature,
} from "./ed25519";

export async function testEd25519() {
  const sodium = await getSodium();

  // Generate Alice's identity key pair
  const alice = await generateEd25519KeyPair();

  // Generate Bob's identity key pair
  const bob = await generateEd25519KeyPair();

  // Alice generates an ephemeral X25519 key pair
  const { generateX25519KeyPair } = await import("./x25519");

  const aliceX25519 = await generateX25519KeyPair();

  // Create a canonical key-exchange transcript.
  // In the real protocol, both identities and both
  // ephemeral public keys must be included.
  const transcript = JSON.stringify({
    protocol: "CipherChat-KeyExchange-v1",
    sender: "alice",
    recipient: "bob",
    algorithm: "X25519",
    aliceEphemeralPublicKey: sodium.to_base64(
      aliceX25519.publicKey
    ),
    bobIdentityPublicKey: sodium.to_base64(
      bob.publicKey
    ),
  });

  // Alice signs the transcript
  const signature = await signMessage(
    transcript,
    alice.privateKey
  );

  // Bob verifies Alice's signature using her
  // previously trusted Ed25519 public key
  const validSignature = await verifySignature(
    transcript,
    signature,
    alice.publicKey
  );

  // Modify the transcript to simulate tampering
  const modifiedTranscript = transcript.replace(
    '"recipient":"bob"',
    '"recipient":"charlie"'
  );

  const tamperedSignatureValid = await verifySignature(
    modifiedTranscript,
    signature,
    alice.publicKey
  );

  // Clean up temporary private keys
  sodium.memzero(alice.privateKey);
  sodium.memzero(bob.privateKey);
  sodium.memzero(aliceX25519.privateKey);

  if (!validSignature) {
    throw new Error("Valid signature was rejected.");
  }

  if (tamperedSignatureValid) {
    throw new Error("Tampered transcript was accepted.");
  }

  return {
    success: true,
    signatureVerified: validSignature,
    tamperingDetected: !tamperedSignatureValid,
  };
}
