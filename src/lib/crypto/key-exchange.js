
import { getSodium } from "./sodium";
import { signMessage, verifySignature } from "./ed25519";

const encoder = new TextEncoder();

export async function signExchangeTranscript(
  transcript,
  ed25519PrivateKey
) {
  if (!transcript || !ed25519PrivateKey) {
    throw new Error("Transcript and signing private key are required.");
  }

  const signature = await signMessage(
    transcript,
    ed25519PrivateKey
  );

  const sodium = await getSodium();

  return sodium.to_base64(
    signature,
    sodium.base64_variants.ORIGINAL
  );
}

export async function verifyExchangeSignature({
  transcript,
  signature,
  ed25519PublicKey,
}) {
  if (!transcript || !signature || !ed25519PublicKey) {
    throw new Error("Transcript, signature, and public key are required.");
  }

  const sodium = await getSodium();

  const signatureBytes = sodium.from_base64(
    signature,
    sodium.base64_variants.ORIGINAL
  );

  if (signatureBytes.length !== sodium.crypto_sign_BYTES) {
    return false;
  }

  return verifySignature(
    transcript,
    signatureBytes,
    ed25519PublicKey
  );
}

export async function createSignedExchangeMessage({
  transcript,
  ed25519PrivateKey,
}) {
  const signature = await signExchangeTranscript(
    transcript,
    ed25519PrivateKey
  );

  return {
    transcript,
    signature,
  };
}

export async function verifySignedExchangeMessage({
  signedMessage,
  ed25519PublicKey,
}) {
  if (!signedMessage?.transcript || !signedMessage?.signature) {
    return false;
  }

  return verifyExchangeSignature({
    transcript: signedMessage.transcript,
    signature: signedMessage.signature,
    ed25519PublicKey,
  });
}
