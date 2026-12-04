
import { supabase } from "@/lib/supabase";
import { getSodium } from "./sodium";
import { getIdentityPrivateKeys } from "./key-storage";
import { getExchangePrivateKey } from "./exchange-storage";
import { verifyExchangeSignature } from "./key-exchange";
import { deriveSessionKey } from "./session";

const PROTOCOL = "CipherChat-E2EE-v1";
const SLOW_STEP_WARNING_MS = 20_000;

/**
 * Report progress without allowing a UI callback error to interrupt
 * the cryptographic operation.
 */
function reportProgress(onProgress, message) {
  if (typeof onProgress !== "function") return;

  try {
    onProgress(message);
  } catch (error) {
    console.warn(
      "[CipherChat][Bob] Progress callback failed:",
      error
    );
  }
}

/**
 * Logs the beginning and completion of each important operation.
 * If an operation takes longer than 20 seconds, a warning is logged
 * and the UI is updated. The operation is not forcibly cancelled.
 */
async function runBobStep(label, operation, onProgress) {
  console.info(`[CipherChat][Bob] START: ${label}`);
  reportProgress(onProgress, `Bob: ${label}...`);

  const warningTimer = setTimeout(() => {
    console.warn(
      `[CipherChat][Bob] STILL WAITING: ${label} has taken more than 20 seconds.`
    );

    reportProgress(
      onProgress,
      `Bob: Still waiting for ${label}. Check the browser Console.`
    );
  }, SLOW_STEP_WARNING_MS);

  try {
    const result = await operation();

    console.info(`[CipherChat][Bob] DONE: ${label}`);

    return result;
  } catch (error) {
    console.error(
      `[CipherChat][Bob] FAILED: ${label}`,
      error
    );

    reportProgress(
      onProgress,
      `Bob: Failed during ${label}: ${
        error?.message || "Unknown error"
      }`
    );

    throw error;
  } finally {
    clearTimeout(warningTimer);
  }
}

/**
 * Safely clear sensitive byte arrays without allowing cleanup
 * errors to hide the original operation error.
 */
function wipeBytes(sodium, value, label) {
  if (!value) return;

  try {
    sodium.memzero(value);
  } catch (error) {
    console.warn(
      `[CipherChat][Bob] Could not clear ${label}:`,
      error
    );
  }
}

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

export async function deriveBobSessionKey({
  exchangeId,
  expectedInitiatorFingerprint,
  onProgress,
}) {
  if (!exchangeId || !expectedInitiatorFingerprint) {
    throw new Error(
      "Exchange ID and independently verified Alice fingerprint are required."
    );
  }

  const sodium = await runBobStep(
    "Loading cryptographic library",
    () => getSodium(),
    onProgress
  );

  let identityPrivateKeys = null;
  let bobEphemeralPrivateKey = null;
  let sharedSecret = null;
  let saltBytes = null;

  try {
    // --------------------------------------------------------
    // 1. Authenticate Bob
    // --------------------------------------------------------

    const authResult = await runBobStep(
      "Checking Supabase authentication",
      () => supabase.auth.getUser(),
      onProgress
    );

    const {
      data: { user },
      error: authError,
    } = authResult;

    if (authError) throw authError;

    if (!user) {
      throw new Error(
        "You must be logged in to derive Bob's session key."
      );
    }

    // --------------------------------------------------------
    // 2. Load accepted exchange
    // --------------------------------------------------------

    const exchangeResult = await runBobStep(
      "Loading accepted exchange",
      () =>
        supabase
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
          .maybeSingle(),
      onProgress
    );

    const {
      data: exchange,
      error: exchangeError,
    } = exchangeResult;

    if (exchangeError) throw exchangeError;

    if (!exchange) {
      throw new Error("Exchange was not found.");
    }

    if (exchange.recipient_user_id !== user.id) {
      throw new Error(
        "This exchange request is not addressed to you."
      );
    }

    if (exchange.status !== "accepted") {
      throw new Error(
        `Exchange is not accepted. Current status: ${exchange.status}`
      );
    }

    if (
      !exchange.initiator_ephemeral_public_key ||
      !exchange.responder_ephemeral_public_key ||
      !exchange.offer_signature ||
      !exchange.response_signature ||
      !exchange.salt
    ) {
      throw new Error(
        "The exchange is missing required signed response data."
      );
    }

    // --------------------------------------------------------
    // 3. Verify Alice's independently trusted fingerprint
    // --------------------------------------------------------

    reportProgress(
      onProgress,
      "Bob: Checking Alice's independently verified fingerprint..."
    );

    console.info(
      "[CipherChat][Bob] Checking independently verified fingerprint"
    );

    if (
      expectedInitiatorFingerprint.trim().toLowerCase() !==
      exchange.initiator_fingerprint.toLowerCase()
    ) {
      throw new Error(
        "Alice's fingerprint does not match the independently verified fingerprint."
      );
    }

    // --------------------------------------------------------
    // 4. Load Alice's registered identity
    // --------------------------------------------------------

    const aliceResult = await runBobStep(
      "Loading Alice's registered identity",
      () =>
        supabase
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
          .maybeSingle(),
      onProgress
    );

    const {
      data: aliceIdentity,
      error: aliceError,
    } = aliceResult;

    if (aliceError) throw aliceError;

    // --------------------------------------------------------
    // 5. Load Bob's registered identity
    // --------------------------------------------------------

    const bobResult = await runBobStep(
      "Loading Bob's registered identity",
      () =>
        supabase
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
          .maybeSingle(),
      onProgress
    );

    const {
      data: bobIdentity,
      error: bobError,
    } = bobResult;

    if (bobError) throw bobError;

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

    // --------------------------------------------------------
    // 6. Verify Alice's original offer signature
    // --------------------------------------------------------

    const aliceEd25519PublicKey = await runBobStep(
      "Decoding Alice's signing public key",
      () =>
        sodium.from_base64(
          aliceIdentity.ed25519_public_key,
          sodium.base64_variants.ORIGINAL
        ),
      onProgress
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

    const offerSignatureIsValid = await runBobStep(
      "Verifying Alice's offer signature",
      () =>
        verifyExchangeSignature({
          transcript: offerTranscript,
          signature: exchange.offer_signature,
          ed25519PublicKey: aliceEd25519PublicKey,
        }),
      onProgress
    );

    if (!offerSignatureIsValid) {
      throw new Error(
        "Alice's original offer signature is invalid."
      );
    }

    // --------------------------------------------------------
    // 7. Verify Bob's signed response
    // --------------------------------------------------------

    const bobEd25519PublicKey = await runBobStep(
      "Decoding Bob's signing public key",
      () =>
        sodium.from_base64(
          bobIdentity.ed25519_public_key,
          sodium.base64_variants.ORIGINAL
        ),
      onProgress
    );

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

    const responseSignatureIsValid = await runBobStep(
      "Verifying Bob's response signature",
      () =>
        verifyExchangeSignature({
          transcript: responseTranscript,
          signature: exchange.response_signature,
          ed25519PublicKey: bobEd25519PublicKey,
        }),
      onProgress
    );

    if (!responseSignatureIsValid) {
      throw new Error(
        "Bob's response signature is invalid."
      );
    }

    // --------------------------------------------------------
    // 8. Load Bob's local identity private keys
    // --------------------------------------------------------

    identityPrivateKeys = await runBobStep(
      "Loading Bob's local identity private keys",
      () => getIdentityPrivateKeys(user.id),
      onProgress
    );

    if (!identityPrivateKeys) {
      throw new Error(
        "Bob's identity private keys are missing from this browser."
      );
    }

    if (
      !identityPrivateKeys.x25519PrivateKey ||
      !identityPrivateKeys.ed25519PrivateKey
    ) {
      throw new Error(
        "Bob's local identity private-key data is incomplete."
      );
    }

    // --------------------------------------------------------
    // 9. Load Bob's exchange-specific ephemeral private key
    // --------------------------------------------------------

    bobEphemeralPrivateKey = await runBobStep(
      "Loading Bob's exchange private key",
      () => getExchangePrivateKey(exchange.id, user.id),
      onProgress
    );

    if (!bobEphemeralPrivateKey) {
      throw new Error(
        "Bob's exchange private key is missing from this browser. Use the browser where Bob accepted the request."
      );
    }

    // --------------------------------------------------------
    // 10. Verify Bob's local identity keys
    // --------------------------------------------------------

    const identityMatches = await runBobStep(
      "Checking Bob's local identity keys",
      () => {
        const registeredBobX25519PublicKey =
          sodium.from_base64(
            bobIdentity.x25519_public_key,
            sodium.base64_variants.ORIGINAL
          );

        const registeredBobEd25519PublicKey =
          sodium.from_base64(
            bobIdentity.ed25519_public_key,
            sodium.base64_variants.ORIGINAL
          );

        const derivedBobX25519PublicKey =
          sodium.crypto_scalarmult_base(
            identityPrivateKeys.x25519PrivateKey
          );

        const derivedBobEd25519PublicKey =
          sodium.crypto_sign_ed25519_sk_to_pk(
            identityPrivateKeys.ed25519PrivateKey
          );

        try {
          const bobX25519Matches = sodium.memcmp(
            derivedBobX25519PublicKey,
            registeredBobX25519PublicKey
          );

          const bobEd25519Matches = sodium.memcmp(
            derivedBobEd25519PublicKey,
            registeredBobEd25519PublicKey
          );

          return (
            bobX25519Matches &&
            bobEd25519Matches
          );
        } finally {
          sodium.memzero(
            derivedBobX25519PublicKey
          );

          sodium.memzero(
            derivedBobEd25519PublicKey
          );

          sodium.memzero(
            registeredBobX25519PublicKey
          );

          sodium.memzero(
            registeredBobEd25519PublicKey
          );
        }
      },
      onProgress
    );

    if (!identityMatches) {
      throw new Error(
        "Bob's local identity keys do not match his registered identity."
      );
    }

    // --------------------------------------------------------
    // 11. Compute X25519 shared secret
    // --------------------------------------------------------

    sharedSecret = await runBobStep(
      "Computing X25519 shared secret",
      () => {
        const aliceEphemeralPublicKey =
          sodium.from_base64(
            exchange.initiator_ephemeral_public_key,
            sodium.base64_variants.ORIGINAL
          );

        try {
          return sodium.crypto_scalarmult(
            bobEphemeralPrivateKey,
            aliceEphemeralPublicKey
          );
        } finally {
          sodium.memzero(aliceEphemeralPublicKey);
        }
      },
      onProgress
    );

    // --------------------------------------------------------
    // 12. Decode exchange salt
    // --------------------------------------------------------

    saltBytes = await runBobStep(
      "Decoding exchange salt",
      () =>
        sodium.from_base64(
          exchange.salt,
          sodium.base64_variants.ORIGINAL
        ),
      onProgress
    );

    // --------------------------------------------------------
    // 13. Derive AES-256-GCM session key
    // --------------------------------------------------------

    const sessionKey = await runBobStep(
      "Deriving Bob's AES-256-GCM session key",
      () =>
        deriveSessionKey(
          sharedSecret,
          saltBytes,
          exchange.id
        ),
      onProgress
    );

    console.info(
      "[CipherChat][Bob] Session-key derivation completed successfully."
    );

    reportProgress(
      onProgress,
      "Bob's session key derived successfully."
    );

    return {
      success: true,
      exchangeId: exchange.id,
      status: "verified",
      offerSignatureVerified: true,
      responseSignatureVerified: true,
      identityRecordsMatch: true,
      sessionKey,
      verifiedAt: new Date().toISOString(),
    };
  } finally {
    // Clear temporary secret material from memory.
    wipeBytes(sodium, sharedSecret, "shared secret");
    wipeBytes(sodium, saltBytes, "exchange salt");
    wipeBytes(
      sodium,
      bobEphemeralPrivateKey,
      "Bob's ephemeral private key"
    );

    if (identityPrivateKeys) {
      wipeBytes(
        sodium,
        identityPrivateKeys.x25519PrivateKey,
        "Bob's X25519 identity private key"
      );

      wipeBytes(
        sodium,
        identityPrivateKeys.ed25519PrivateKey,
        "Bob's Ed25519 identity private key"
      );
    }

    console.info(
      "[CipherChat][Bob] Temporary secret cleanup completed."
    );
  }
}
