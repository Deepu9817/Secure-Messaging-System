
import { supabase } from "@/lib/supabase";
import { getSodium } from "./sodium";
import { getIdentityPrivateKeys } from "./key-storage";
import { generateEphemeralKeyPair } from "./exchange";
import { signMessage } from "./ed25519";
import {
  saveExchangePrivateKey,
  deleteExchangePrivateKey,
} from "./exchange-storage";
import { verifyKeyExchangeOffer } from "./verify-offer";

const PROTOCOL = "CipherChat-E2EE-v1";

function createResponseTranscript({
  exchangeId,
  initiatorUserId,
  recipientUserId,
  initiatorIdentityKeyId,
  recipientIdentityKeyId,
  initiatorFingerprint,
  recipientFingerprint,
  initiatorEphemeralPublicKey,
  responderEphemeralPublicKey,
  salt,
  offerSignature,
}) {
  return JSON.stringify({
    protocol: PROTOCOL,
    messageType: "key-exchange-response",
    exchangeId,
    initiatorUserId,
    recipientUserId,
    initiatorIdentityKeyId,
    recipientIdentityKeyId,
    initiatorFingerprint,
    recipientFingerprint,
    initiatorEphemeralPublicKey,
    responderEphemeralPublicKey,
    salt,
    offerSignature,
  });
}

export async function createKeyExchangeResponse({
  exchange,
  expectedInitiatorFingerprint,
}) {
  const sodium = await getSodium();

  if (!exchange?.id || !expectedInitiatorFingerprint) {
    throw new Error(
      "Exchange and independently verified sender fingerprint are required."
    );
  }

  const {
    data: { user },
    error: authError,
  } = await supabase.auth.getUser();

  if (authError || !user) {
    throw new Error(
      "You must be logged in to respond to an exchange."
    );
  }

  if (exchange.recipient_user_id !== user.id) {
    throw new Error(
      "This exchange request is not addressed to you."
    );
  }

  if (
    exchange.initiator_fingerprint.toLowerCase() !==
    expectedInitiatorFingerprint.trim().toLowerCase()
  ) {
    throw new Error(
      "Sender fingerprint mismatch. Verify Alice's identity before continuing."
    );
  }

  // Recheck the current offer, identity records and Alice's signature.
  await verifyKeyExchangeOffer(exchange);

  // Retrieve Bob's active identity.
  const { data: bobIdentity, error: bobError } = await supabase
    .from("identity_keys")
    .select(
      "id, x25519_public_key, ed25519_public_key, fingerprint"
    )
    .eq("user_id", user.id)
    .eq("is_active", true)
    .maybeSingle();

  if (bobError) throw bobError;

  if (
    !bobIdentity ||
    bobIdentity.id !== exchange.recipient_identity_key_id ||
    bobIdentity.fingerprint !== exchange.recipient_fingerprint
  ) {
    throw new Error(
      "Bob's active identity does not match this exchange."
    );
  }

  const identityPrivateKeys =
    await getIdentityPrivateKeys(user.id);

  if (!identityPrivateKeys) {
    throw new Error(
      "Bob's private identity keys are missing from this browser."
    );
  }

  let ephemeral;
  let privateKeySaved = false;

  try {
    // Confirm Bob's local Ed25519 private key matches his identity.
    const registeredEdPublicKey = sodium.from_base64(
      bobIdentity.ed25519_public_key,
      sodium.base64_variants.ORIGINAL
    );

    const derivedEdPublicKey =
      sodium.crypto_sign_ed25519_sk_to_pk(
        identityPrivateKeys.ed25519PrivateKey
      );

    const ed25519Matches = sodium.memcmp(
      derivedEdPublicKey,
      registeredEdPublicKey
    );

    sodium.memzero(derivedEdPublicKey);

    if (!ed25519Matches) {
      throw new Error(
        "Bob's local signing key does not match his registered identity."
      );
    }

    // Generate Bob's exchange-specific ephemeral key pair.
    ephemeral = await generateEphemeralKeyPair();

    const responderEphemeralPublicKey = sodium.to_base64(
      ephemeral.publicKey,
      sodium.base64_variants.ORIGINAL
    );

    const transcript = createResponseTranscript({
      exchangeId: exchange.id,
      initiatorUserId: exchange.initiator_user_id,
      recipientUserId: exchange.recipient_user_id,
      initiatorIdentityKeyId:
        exchange.initiator_identity_key_id,
      recipientIdentityKeyId:
        exchange.recipient_identity_key_id,
      initiatorFingerprint:
        exchange.initiator_fingerprint,
      recipientFingerprint:
        exchange.recipient_fingerprint,
      initiatorEphemeralPublicKey:
        exchange.initiator_ephemeral_public_key,
      responderEphemeralPublicKey,
      salt: exchange.salt,
      offerSignature: exchange.offer_signature,
    });

    // Bob signs the response using his own Ed25519 identity key.
    const signatureBytes = await signMessage(
      transcript,
      identityPrivateKeys.ed25519PrivateKey
    );

    const responseSignature = sodium.to_base64(
      signatureBytes,
      sodium.base64_variants.ORIGINAL
    );

    sodium.memzero(signatureBytes);

    // Save Bob's private ephemeral key locally before submission.
    await saveExchangePrivateKey(
      exchange.id,
      user.id,
      ephemeral.privateKey
    );

    privateKeySaved = true;

    // Submit only public response data through the protected RPC.
    const { data, error } = await supabase.rpc(
      "submit_key_exchange_response",
      {
        p_exchange_id: exchange.id,
        p_responder_ephemeral_public_key:
          responderEphemeralPublicKey,
        p_response_signature: responseSignature,
      }
    );

    if (error) throw error;

    return {
      success: true,
      exchangeId: exchange.id,
      status: "accepted",
      responderEphemeralPublicKey,
      responseSignature,
      submittedAt: new Date().toISOString(),
      rpcResult: data,
    };
  } catch (error) {
    if (privateKeySaved) {
      await deleteExchangePrivateKey(exchange.id, user.id);
    }

    throw error;
  } finally {
    if (ephemeral?.privateKey) {
      sodium.memzero(ephemeral.privateKey);
    }

    sodium.memzero(
      identityPrivateKeys.x25519PrivateKey
    );

    sodium.memzero(
      identityPrivateKeys.ed25519PrivateKey
    );
  }
}
