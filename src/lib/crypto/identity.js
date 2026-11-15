
import { supabase } from "@/lib/supabase";
import { getSodium } from "./sodium";
import { generateX25519KeyPair } from "./x25519";
import { generateEd25519KeyPair } from "./ed25519";
import { saveIdentityPrivateKeys } from "./key-storage";

async function createFingerprint(x25519PublicKey, ed25519PublicKey) {
  const sodium = await getSodium();

  const combined = new Uint8Array(
    x25519PublicKey.length + ed25519PublicKey.length
  );

  combined.set(x25519PublicKey, 0);
  combined.set(ed25519PublicKey, x25519PublicKey.length);

  const hash = await crypto.subtle.digest("SHA-256", combined);

  return sodium.to_hex(new Uint8Array(hash));
}

export async function registerIdentityKeys() {
  const sodium = await getSodium();

  // 1. Get authenticated Supabase user
  const {
    data: { user },
    error: authError,
  } = await supabase.auth.getUser();

  if (authError || !user) {
    throw new Error("You must be logged in to register identity keys.");
  }

  // 2. Check for an existing identity
  const { data: existingKey, error: lookupError } = await supabase
    .from("identity_keys")
    .select("id, is_active")
    .eq("user_id", user.id)
    .eq("is_active", true)
    .maybeSingle();

  if (lookupError) {
    throw lookupError;
  }

  if (existingKey) {
    throw new Error(
      "An active identity key already exists. Do not generate another identity."
    );
  }

  // 3. Generate X25519 key pair
  const x25519 = await generateX25519KeyPair();

  // 4. Generate Ed25519 key pair
  const ed25519 = await generateEd25519KeyPair();

  try {
    // 5. Calculate fingerprint
    const fingerprint = await createFingerprint(
      x25519.publicKey,
      ed25519.publicKey
    );

    // 6. Store private keys locally
    await saveIdentityPrivateKeys(user.id, {
      x25519PrivateKey: x25519.privateKey,
      ed25519PrivateKey: ed25519.privateKey,
    });

    // 7. Encode public keys as Base64
    const x25519PublicKey = sodium.to_base64(
      x25519.publicKey,
      sodium.base64_variants.ORIGINAL
    );

    const ed25519PublicKey = sodium.to_base64(
      ed25519.publicKey,
      sodium.base64_variants.ORIGINAL
    );

    // 8. Register public keys in Supabase
    const { data, error } = await supabase
      .from("identity_keys")
      .insert({
        user_id: user.id,
        x25519_public_key: x25519PublicKey,
        ed25519_public_key: ed25519PublicKey,
        fingerprint,
        is_active: true,
      })
      .select()
      .single();

    if (error) {
      throw error;
    }

    return {
      success: true,
      keyId: data.id,
      fingerprint: data.fingerprint,
    };
  } catch (error) {
    sodium.memzero(x25519.privateKey);
    sodium.memzero(ed25519.privateKey);

    throw error;
  } finally {
    sodium.memzero(x25519.privateKey);
    sodium.memzero(ed25519.privateKey);
  }
}
