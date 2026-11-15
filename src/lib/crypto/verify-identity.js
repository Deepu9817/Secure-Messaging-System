
import { supabase } from "@/lib/supabase";
import { getSodium } from "./sodium";
import { getIdentityPrivateKeys } from "./key-storage";

export async function verifyLocalIdentity() {
  const sodium = await getSodium();

  // 1. Get authenticated user
  const {
    data: { user },
    error: authError,
  } = await supabase.auth.getUser();

  if (authError) throw authError;

  if (!user) {
    throw new Error("You must be logged in.");
  }

  // 2. Retrieve registered public identity
  const { data: identity, error: identityError } = await supabase
    .from("identity_keys")
    .select(
      "id, x25519_public_key, ed25519_public_key, fingerprint"
    )
    .eq("user_id", user.id)
    .eq("is_active", true)
    .maybeSingle();

  if (identityError) throw identityError;

  if (!identity) {
    throw new Error("No active identity registered in Supabase.");
  }

  // 3. Retrieve local private keys
  const privateKeys = await getIdentityPrivateKeys(user.id);

  if (!privateKeys) {
    throw new Error(
      "Private identity keys are missing from this browser."
    );
  }

  try {
    // 4. Decode registered public keys
    const registeredX25519PublicKey = sodium.from_base64(
      identity.x25519_public_key,
      sodium.base64_variants.ORIGINAL
    );

    const registeredEd25519PublicKey = sodium.from_base64(
      identity.ed25519_public_key,
      sodium.base64_variants.ORIGINAL
    );

    // 5. Derive public keys from local private keys
    const derivedX25519PublicKey = sodium.crypto_scalarmult_base(
      privateKeys.x25519PrivateKey
    );

    const derivedEd25519PublicKey =
      sodium.crypto_sign_ed25519_sk_to_pk(
        privateKeys.ed25519PrivateKey
      );

    try {
      // 6. Compare both key pairs
      const x25519Matches = sodium.memcmp(
        derivedX25519PublicKey,
        registeredX25519PublicKey
      );

      const ed25519Matches = sodium.memcmp(
        derivedEd25519PublicKey,
        registeredEd25519PublicKey
      );

      if (!x25519Matches || !ed25519Matches) {
        throw new Error(
          "Local private keys do not match the registered public identity."
        );
      }

      return {
        success: true,
        userId: user.id,
        email: user.email,
        identityKeyId: identity.id,
        fingerprint: identity.fingerprint,
        x25519Matches: true,
        ed25519Matches: true,
      };
    } finally {
      sodium.memzero(derivedX25519PublicKey);
      sodium.memzero(derivedEd25519PublicKey);
    }
  } finally {
    sodium.memzero(privateKeys.x25519PrivateKey);
    sodium.memzero(privateKeys.ed25519PrivateKey);
  }
}
