
import { supabase } from "@/lib/supabase";
import { getSodium } from "./sodium";
import { getExchangePrivateKey } from "./exchange-storage";
import { getIdentityPrivateKeys } from "./key-storage";
import { verifyExchangeSignature } from "./key-exchange";
import { deriveSessionKey } from "./session";

const PROTOCOL = "CipherChat-E2EE-v1";

/**
 * Must match create-offer.js exactly.
 */
function createOfferTranscript({
  exchangeId,
  initiatorUserId,
  recipientUserId,
  initiatorIdentityKeyId,
  recipientIdentityKeyId,
  initiatorFingerprint,
  recipientFingerprint,
  ephemeralPublicKey,
  salt,
}) {
  return JSON.stringify({
    protocol: PROTOCOL,
    messageType: "key-exchange-offer",
    exchangeId,
    initiatorUserId,
    recipientUserId,
    initiatorIdentityKeyId,
    recipientIdentityKeyId,
    initiatorFingerprint,
    recipientFingerprint,
    ephemeralPublicKey,
    salt,
  });
}

/**
 * Must match create-response.js exactly.
 */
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

export async function verifyKeyExchangeResponse(exchangeId) {
  const sodium = await getSodium();

  if (!exchangeId) {
    throw new Error("Exchange ID is required.");
  }

  // 1. Authenticate Alice.
  const {
    data: { user },
    error: authError,
  } = await supabase.auth.getUser();

  if (authError || !user) {
    throw new Error(
      "You must be logged in to verify the response."
    );
  }

  // 2. Load the exchange.
  const { data: exchange, error: exchangeError } =
    await supabase
      .from("key_exchanges")
      .select(`
        id,
        initiator_user_id,
        recipient_user_id,
        initiator_identity_key_id,
        recipient_identity_key_id,
        initiator_fingerprint,
        recipient_fingerprint,
        initiator_ephemeral_public_key,
        offer_signature,
        salt,
        responder_ephemeral_public_key,
        response_signature,
        status,
        created_at,
        expires_at,
        completed_at
      `)
      .eq("id", exchangeId)
      .maybeSingle();

  if (exchangeError) throw exchangeError;

  if (!exchange) {
    throw new Error("Exchange was not found.");
  }

  // Alice must be the initiator for this operation.
  if (exchange.initiator_user_id !== user.id) {
    throw new Error(
      "Only the initiator can verify this response."
    );
  }

  if (exchange.status !== "accepted") {
    throw new Error(
      `Exchange is not accepted. Current status: ${exchange.status}`
    );
  }

  if (
    !exchange.responder_ephemeral_public_key ||
    !exchange.response_signature
  ) {
    throw new Error(
      "Bob's response key or signature is missing."
    );
  }

  if (
    !exchange.initiator_ephemeral_public_key ||
    !exchange.offer_signature ||
    !exchange.salt
  ) {
    throw new Error(
      "The original offer is incomplete."
    );
  }

  // 3. Load both registered identity records.
  const { data: aliceIdentity, error: aliceError } =
    await supabase
      .from("identity_keys")
      .select(`
        id,
        user_id,
        x25519_public_key,
        ed25519_public_key,
        fingerprint
      `)
      .eq("id", exchange.initiator_identity_key_id)
      .eq("is_active", true)
      .maybeSingle();

  if (aliceError) throw aliceError;

  const { data: bobIdentity, error: bobError } =
    await supabase
      .from("identity_keys")
      .select(`
        id,
        user_id,
        x25519_public_key,
        ed25519_public_key,
        fingerprint
      `)
      .eq("id", exchange.recipient_identity_key_id)
      .eq("is_active", true)
      .maybeSingle();

  if (bobError) throw bobError;

  // 4. Confirm exchange records match the registered identities.
  if (
    !aliceIdentity ||
    !bobIdentity ||
    aliceIdentity.user_id !== exchange.initiator_user_id ||
    bobIdentity.user_id !== exchange.recipient_user_id ||
    aliceIdentity.fingerprint !==
      exchange.initiator_fingerprint ||
    bobIdentity.fingerprint !==
      exchange.recipient_fingerprint
  ) {
    throw new Error(
      "The exchange identity records do not match."
    );
  }

  // 5. Verify Alice's original offer signature.
  const aliceEd25519PublicKey = sodium.from_base64(
    aliceIdentity.ed25519_public_key,
    sodium.base64_variants.ORIGINAL
  );

  const offerTranscript = createOfferTranscript({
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
    ephemeralPublicKey:
      exchange.initiator_ephemeral_public_key,
    salt: exchange.salt,
  });

  const offerSignatureIsValid =
    await verifyExchangeSignature({
      transcript: offerTranscript,
      signature: exchange.offer_signature,
      ed25519PublicKey: aliceEd25519PublicKey,
    });

  if (!offerSignatureIsValid) {
    throw new Error(
      "Alice's original offer signature is invalid."
    );
  }

  // 6. Retrieve Alice's local identity private keys.
  const identityPrivateKeys =
    await getIdentityPrivateKeys(user.id);

  if (!identityPrivateKeys) {
    throw new Error(
      "Alice's identity private keys are missing from this browser."
    );
  }

  // 7. Retrieve Alice's exchange-specific ephemeral private key.
  const aliceEphemeralPrivateKey =
    await getExchangePrivateKey(exchange.id, user.id);

  if (!aliceEphemeralPrivateKey) {
    sodium.memzero(
      identityPrivateKeys.x25519PrivateKey
    );
    sodium.memzero(
      identityPrivateKeys.ed25519PrivateKey
    );

    throw new Error(
      "Alice's exchange private key is missing from this browser. Use the browser where Alice created the request."
    );
  }

  let sharedSecret;
  let saltBytes;

  try {
    // 8. Confirm Alice's local identity keys match her registered keys.
    const registeredAliceX25519PublicKey =
      sodium.from_base64(
        aliceIdentity.x25519_public_key,
        sodium.base64_variants.ORIGINAL
      );

    const registeredAliceEd25519PublicKey =
      sodium.from_base64(
        aliceIdentity.ed25519_public_key,
        sodium.base64_variants.ORIGINAL
      );

    const derivedAliceX25519PublicKey =
      sodium.crypto_scalarmult_base(
        identityPrivateKeys.x25519PrivateKey
      );

    const derivedAliceEd25519PublicKey =
      sodium.crypto_sign_ed25519_sk_to_pk(
        identityPrivateKeys.ed25519PrivateKey
      );

    const aliceX25519Matches = sodium.memcmp(
      derivedAliceX25519PublicKey,
      registeredAliceX25519PublicKey
    );

    const aliceEd25519Matches = sodium.memcmp(
      derivedAliceEd25519PublicKey,
      registeredAliceEd25519PublicKey
    );

    sodium.memzero(derivedAliceX25519PublicKey);
    sodium.memzero(derivedAliceEd25519PublicKey);

    if (!aliceX25519Matches || !aliceEd25519Matches) {
      throw new Error(
        "Alice's local identity keys do not match her registered identity."
      );
    }

    // 9. Verify Bob's response signature.
    const responseTranscript = createResponseTranscript({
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
      responderEphemeralPublicKey:
        exchange.responder_ephemeral_public_key,
      salt: exchange.salt,
      offerSignature: exchange.offer_signature,
    });

    const bobEd25519PublicKey = sodium.from_base64(
      bobIdentity.ed25519_public_key,
      sodium.base64_variants.ORIGINAL
    );

    const responseSignatureIsValid =
      await verifyExchangeSignature({
        transcript: responseTranscript,
        signature: exchange.response_signature,
        ed25519PublicKey: bobEd25519PublicKey,
      });

    if (!responseSignatureIsValid) {
      throw new Error(
        "Bob's response signature is invalid."
      );
    }

    // 10. Compute the X25519 shared secret.
    const bobEphemeralPublicKey = sodium.from_base64(
      exchange.responder_ephemeral_public_key,
      sodium.base64_variants.ORIGINAL
    );

    sharedSecret = sodium.crypto_scalarmult(
      aliceEphemeralPrivateKey,
      bobEphemeralPublicKey
    );

    // 11. Decode the HKDF salt.
    saltBytes = sodium.from_base64(
      exchange.salt,
      sodium.base64_variants.ORIGINAL
    );

    // 12. Derive Alice's AES-256-GCM session key.
    const sessionKey = await deriveSessionKey(
      sharedSecret,
      saltBytes,
      exchange.id
    );

    return {
      success: true,
      exchangeId: exchange.id,
      status: "verified",
      offerSignatureVerified: true,
      bobSignatureVerified: true,
      identityRecordsMatch: true,
      sessionKey,
      verifiedAt: new Date().toISOString(),
    };
  } finally {
    if (sharedSecret) {
      sodium.memzero(sharedSecret);
    }

    if (saltBytes) {
      sodium.memzero(saltBytes);
    }

    sodium.memzero(aliceEphemeralPrivateKey);
    sodium.memzero(
      identityPrivateKeys.x25519PrivateKey
    );
    sodium.memzero(
      identityPrivateKeys.ed25519PrivateKey
    );
  }
}
