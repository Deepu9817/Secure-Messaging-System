
import { supabase } from "@/lib/supabase";
import { getSodium } from "./sodium";
import { verifyExchangeSignature } from "./key-exchange";

const PROTOCOL = "CipherChat-E2EE-v1";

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

export async function verifyKeyExchangeOffer(exchange) {
  const sodium = await getSodium();

  if (!exchange?.id) {
    throw new Error("Invalid exchange request.");
  }

  // 1. Authenticate Bob
  const {
    data: { user },
    error: authError,
  } = await supabase.auth.getUser();

  if (authError || !user) {
    throw new Error("You must be logged in to verify this request.");
  }

  if (exchange.recipient_user_id !== user.id) {
    throw new Error("This exchange request is not addressed to you.");
  }

  // 2. Check request status and expiry
  if (exchange.status !== "pending") {
    throw new Error("This exchange request is no longer pending.");
  }

  if (
    !exchange.expires_at ||
    new Date(exchange.expires_at).getTime() <= Date.now()
  ) {
    throw new Error("This exchange request has expired.");
  }

  // 3. Retrieve Alice's registered identity
  const { data: aliceIdentity, error: aliceError } = await supabase
    .from("identity_keys")
    .select(
      "id, user_id, ed25519_public_key, fingerprint, is_active"
    )
    .eq("id", exchange.initiator_identity_key_id)
    .eq("user_id", exchange.initiator_user_id)
    .maybeSingle();

  if (aliceError) throw aliceError;

  if (
    !aliceIdentity ||
    !aliceIdentity.is_active ||
    aliceIdentity.fingerprint !== exchange.initiator_fingerprint
  ) {
    throw new Error(
      "Alice's registered identity does not match the exchange offer."
    );
  }

  // 4. Retrieve Bob's registered identity
  const { data: bobIdentity, error: bobError } = await supabase
    .from("identity_keys")
    .select("id, user_id, fingerprint, is_active")
    .eq("id", exchange.recipient_identity_key_id)
    .eq("user_id", user.id)
    .maybeSingle();

  if (bobError) throw bobError;

  if (
    !bobIdentity ||
    !bobIdentity.is_active ||
    bobIdentity.fingerprint !== exchange.recipient_fingerprint
  ) {
    throw new Error(
      "The recipient identity does not match this exchange offer."
    );
  }

  // 5. Validate the encoded public exchange data
  let ephemeralPublicKey;
  let salt;
  let signature;
  let alicePublicKey;

  try {
    ephemeralPublicKey = sodium.from_base64(
      exchange.initiator_ephemeral_public_key,
      sodium.base64_variants.ORIGINAL
    );

    salt = sodium.from_base64(
      exchange.salt,
      sodium.base64_variants.ORIGINAL
    );

    signature = sodium.from_base64(
      exchange.offer_signature,
      sodium.base64_variants.ORIGINAL
    );

    alicePublicKey = sodium.from_base64(
      aliceIdentity.ed25519_public_key,
      sodium.base64_variants.ORIGINAL
    );
  } catch {
    throw new Error("The exchange contains invalid encoded data.");
  }

  if (
    ephemeralPublicKey.length !== sodium.crypto_scalarmult_BYTES ||
    salt.length !== 32 ||
    signature.length !== sodium.crypto_sign_BYTES ||
    alicePublicKey.length !== sodium.crypto_sign_PUBLICKEYBYTES
  ) {
    throw new Error("The exchange contains invalid cryptographic data.");
  }

  // 6. Reconstruct Alice's exact signed transcript
  const transcript = createOfferTranscript({
    exchangeId: exchange.id,
    initiatorUserId: exchange.initiator_user_id,
    recipientUserId: exchange.recipient_user_id,
    initiatorIdentityKeyId: exchange.initiator_identity_key_id,
    recipientIdentityKeyId: exchange.recipient_identity_key_id,
    initiatorFingerprint: exchange.initiator_fingerprint,
    recipientFingerprint: exchange.recipient_fingerprint,
    ephemeralPublicKey: exchange.initiator_ephemeral_public_key,
    salt: exchange.salt,
  });

  // 7. Verify Alice's Ed25519 signature
  const signatureValid = await verifyExchangeSignature({
    transcript,
    signature: exchange.offer_signature,
    ed25519PublicKey: alicePublicKey,
  });

  if (!signatureValid) {
    throw new Error(
      "Alice's signature is invalid. The exchange may have been modified."
    );
  }

  // 8. Return verified offer information
  return {
    valid: true,
    exchangeId: exchange.id,
    initiatorUserId: exchange.initiator_user_id,
    recipientUserId: exchange.recipient_user_id,
    initiatorFingerprint: aliceIdentity.fingerprint,
    recipientFingerprint: bobIdentity.fingerprint,
    initiatorEphemeralPublicKey:
      exchange.initiator_ephemeral_public_key,
    salt: exchange.salt,
    verifiedAt: new Date().toISOString(),
  };
}
