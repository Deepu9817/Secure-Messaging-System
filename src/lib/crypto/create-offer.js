
import { supabase } from "@/lib/supabase";
import { getSodium } from "./sodium";
import { getIdentityPrivateKeys } from "./key-storage";
import { generateEphemeralKeyPair } from "./exchange";
import { signMessage } from "./ed25519";
import {
  saveExchangePrivateKey,
  deleteExchangePrivateKey,
} from "./exchange-storage";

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

export async function createKeyExchangeOffer({
  recipientUserId,
  expectedRecipientFingerprint,
}) {
  const sodium = await getSodium();

  if (!recipientUserId || !expectedRecipientFingerprint) {
    throw new Error(
      "Recipient ID and verified recipient fingerprint are required."
    );
  }

  // 1. Authenticate Alice
  const {
    data: { user },
    error: authError,
  } = await supabase.auth.getUser();

  if (authError || !user) {
    throw new Error("You must be logged in to initiate an exchange.");
  }

  if (user.id === recipientUserId) {
    throw new Error("You cannot exchange keys with yourself.");
  }

  // 2. Retrieve Alice's active identity record
  const { data: aliceIdentity, error: aliceError } = await supabase
    .from("identity_keys")
    .select("id, x25519_public_key, ed25519_public_key, fingerprint")
    .eq("user_id", user.id)
    .eq("is_active", true)
    .maybeSingle();

  if (aliceError) throw aliceError;

  if (!aliceIdentity) {
    throw new Error("Alice has no active registered identity.");
  }

  // 3. Retrieve Bob's active public identity record
  const { data: bobIdentity, error: bobError } = await supabase
    .from("identity_keys")
    .select("id, x25519_public_key, ed25519_public_key, fingerprint")
    .eq("user_id", recipientUserId)
    .eq("is_active", true)
    .maybeSingle();

  if (bobError) throw bobError;

  if (!bobIdentity) {
    throw new Error("Bob has no active registered identity.");
  }

  // 4. Require an independently verified fingerprint
  if (
    bobIdentity.fingerprint !== expectedRecipientFingerprint
  ) {
    throw new Error(
      "Bob's fingerprint does not match the independently verified fingerprint."
    );
  }

  // 5. Retrieve Alice's local private identity keys
  const identityPrivateKeys = await getIdentityPrivateKeys(user.id);

  if (!identityPrivateKeys) {
    throw new Error(
      "Alice's private identity keys are missing from this browser."
    );
  }

  const aliceX25519PublicKey = sodium.from_base64(
    aliceIdentity.x25519_public_key,
    sodium.base64_variants.ORIGINAL
  );

  const aliceEd25519PublicKey = sodium.from_base64(
    aliceIdentity.ed25519_public_key,
    sodium.base64_variants.ORIGINAL
  );

  // 6. Confirm local private keys match Alice's registered public keys
  const derivedX25519PublicKey = sodium.crypto_scalarmult_base(
    identityPrivateKeys.x25519PrivateKey
  );

  const derivedEd25519PublicKey = sodium.crypto_sign_ed25519_sk_to_pk(
    identityPrivateKeys.ed25519PrivateKey
  );

  const x25519Matches = sodium.memcmp(
    derivedX25519PublicKey,
    aliceX25519PublicKey
  );

  const ed25519Matches = sodium.memcmp(
    derivedEd25519PublicKey,
    aliceEd25519PublicKey
  );

  sodium.memzero(derivedX25519PublicKey);
  sodium.memzero(derivedEd25519PublicKey);

  if (!x25519Matches || !ed25519Matches) {
    throw new Error(
      "Alice's local private keys do not match her registered identity."
    );
  }

  // 7. Generate exchange-specific ephemeral key pair
  const ephemeral = await generateEphemeralKeyPair();

  // 8. Generate exchange ID and HKDF salt
  const exchangeId = crypto.randomUUID();
  const saltBytes = sodium.randombytes_buf(32);

  const ephemeralPublicKey = sodium.to_base64(
    ephemeral.publicKey,
    sodium.base64_variants.ORIGINAL
  );

  const salt = sodium.to_base64(
    saltBytes,
    sodium.base64_variants.ORIGINAL
  );

  // 9. Create canonical offer transcript
  const transcript = createOfferTranscript({
    exchangeId,
    initiatorUserId: user.id,
    recipientUserId,
    initiatorIdentityKeyId: aliceIdentity.id,
    recipientIdentityKeyId: bobIdentity.id,
    initiatorFingerprint: aliceIdentity.fingerprint,
    recipientFingerprint: bobIdentity.fingerprint,
    ephemeralPublicKey,
    salt,
  });

  let privateKeySaved = false;

  try {
    // 10. Sign the complete offer
    const signatureBytes = await signMessage(
      transcript,
      identityPrivateKeys.ed25519PrivateKey
    );

    const offerSignature = sodium.to_base64(
      signatureBytes,
      sodium.base64_variants.ORIGINAL
    );

    // 11. Save ephemeral private key locally
    await saveExchangePrivateKey(
      exchangeId,
      user.id,
      ephemeral.privateKey
    );

    privateKeySaved = true;

    // 12. Insert public exchange data into Supabase
    const { data, error } = await supabase
      .from("key_exchanges")
      .insert({
        id: exchangeId,
        initiator_user_id: user.id,
        recipient_user_id: recipientUserId,
        initiator_identity_key_id: aliceIdentity.id,
        recipient_identity_key_id: bobIdentity.id,
        initiator_fingerprint: aliceIdentity.fingerprint,
        recipient_fingerprint: bobIdentity.fingerprint,
        initiator_ephemeral_public_key: ephemeralPublicKey,
        offer_signature: offerSignature,
        salt,
        status: "pending",
      })
      .select("id, status, created_at, expires_at")
      .single();

    if (error) throw error;

    return {
      success: true,
      exchangeId: data.id,
      status: data.status,
      createdAt: data.created_at,
      expiresAt: data.expires_at,
    };
  } catch (error) {
    if (privateKeySaved) {
      await deleteExchangePrivateKey(exchangeId, user.id);
    }

    throw error;
  } finally {
    sodium.memzero(ephemeral.privateKey);
    sodium.memzero(saltBytes);
    sodium.memzero(identityPrivateKeys.x25519PrivateKey);
    sodium.memzero(identityPrivateKeys.ed25519PrivateKey);
  }
}
