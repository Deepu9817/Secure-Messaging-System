
import { supabase } from "@/lib/supabase";
import { getSodium } from "./sodium";
import { getIdentityPrivateKeys } from "./key-storage";

import {
  encryptMessage,
  decryptMessage,
  signMessage,
  verifyMessageSignature,
} from "./message-crypto";

const ENCRYPTION_ALGORITHM = "AES-256-GCM";
const MESSAGE_LIMIT = 500;

const MESSAGE_COLUMNS = `
  id,
  conversation_id,
  sender_id,
  sender_key_id,
  ciphertext,
  nonce,
  signature,
  encryption_algorithm,
  sequence_number,
  created_at
`;

/* ============================================================
   HELPERS
============================================================ */

function clearBytes(sodium, bytes) {
  if (!bytes) return;

  try {
    sodium.memzero(bytes);
  } catch (error) {
    console.warn(
      "[CipherChat] Could not clear temporary key bytes:",
      error
    );
  }
}

function createMessageId() {
  if (
    typeof crypto === "undefined" ||
    typeof crypto.randomUUID !== "function"
  ) {
    throw new Error(
      "Secure message ID generation is unavailable in this browser."
    );
  }

  return crypto.randomUUID();
}

/* ============================================================
   AUTHENTICATION
============================================================ */

async function getAuthenticatedUser() {
  const {
    data: { user },
    error,
  } = await supabase.auth.getUser();

  if (error) throw error;

  if (!user) {
    throw new Error(
      "You must be logged in to use encrypted messaging."
    );
  }

  return user;
}

/* ============================================================
   VERIFY LOCAL SENDER IDENTITY
============================================================ */

async function getVerifiedSenderIdentity(userId) {
  const {
    data: identity,
    error: identityError,
  } = await supabase
    .from("identity_keys")
    .select(`
      id,
      user_id,
      ed25519_public_key,
      is_active
    `)
    .eq("user_id", userId)
    .eq("is_active", true)
    .maybeSingle();

  if (identityError) throw identityError;

  if (!identity) {
    throw new Error(
      "No active registered identity was found for this account."
    );
  }

  const privateKeys =
    await getIdentityPrivateKeys(userId);

  if (
    !privateKeys?.ed25519PrivateKey ||
    !privateKeys?.x25519PrivateKey
  ) {
    throw new Error(
      "Your identity private keys are missing from this browser."
    );
  }

  const sodium = await getSodium();

  let registeredPublicKey = null;
  let derivedPublicKey = null;
  let verified = false;

  try {
    registeredPublicKey = sodium.from_base64(
      identity.ed25519_public_key,
      sodium.base64_variants.ORIGINAL
    );

    derivedPublicKey =
      sodium.crypto_sign_ed25519_sk_to_pk(
        privateKeys.ed25519PrivateKey
      );

    const matches = sodium.memcmp(
      registeredPublicKey,
      derivedPublicKey
    );

    if (!matches) {
      throw new Error(
        "Your local signing key does not match your registered public identity."
      );
    }

    verified = true;

    return {
      identity,
      privateKeys,
    };
  } catch (error) {
    if (!verified) {
      clearBytes(
        sodium,
        privateKeys.x25519PrivateKey
      );

      clearBytes(
        sodium,
        privateKeys.ed25519PrivateKey
      );
    }

    throw error;
  } finally {
    clearBytes(sodium, registeredPublicKey);
    clearBytes(sodium, derivedPublicKey);
  }
}

/* ============================================================
   ALLOCATE MESSAGE SEQUENCE
============================================================ */

async function allocateMessageSequence(conversationId) {
  if (!conversationId) {
    throw new Error("Conversation ID is required.");
  }

  const { data, error } = await supabase.rpc(
    "allocate_message_sequence",
    {
      p_conversation_id: conversationId,
    }
  );

  if (error) throw error;

  const sequenceNumber = Number(data);

  if (
    !Number.isSafeInteger(sequenceNumber) ||
    sequenceNumber < 1
  ) {
    throw new Error(
      "Supabase returned an invalid message sequence number."
    );
  }

  return sequenceNumber;
}

/* ============================================================
   SEND ENCRYPTED MESSAGE
============================================================ */

export async function sendMessage({
  sessionKey,
  conversationId,
  plaintext,
}) {
  if (!sessionKey) {
    throw new Error(
      "A verified conversation session key is required."
    );
  }

  if (!conversationId) {
    throw new Error("Conversation ID is required.");
  }

  if (
    typeof plaintext !== "string" ||
    !plaintext.trim()
  ) {
    throw new Error("Message cannot be empty.");
  }

  const user = await getAuthenticatedUser();
  const sodium = await getSodium();

  let privateKeys = null;

  try {
    const sender =
      await getVerifiedSenderIdentity(user.id);

    privateKeys = sender.privateKeys;

    const messageId = createMessageId();

    // Allocate a server-managed sequence number.
    const sequenceNumber =
      await allocateMessageSequence(conversationId);

    // Encrypt the message using AES-256-GCM.
    // The sequence number is bound to the authenticated data.
    const encrypted = await encryptMessage({
      sessionKey,
      plaintext,
      conversationId,
      messageId,
      senderId: user.id,
      senderKeyId: sender.identity.id,
      sequenceNumber,
    });

    const unsignedMessage = {
      id: messageId,
      conversation_id: conversationId,
      sender_id: user.id,
      sender_key_id: sender.identity.id,
      ciphertext: encrypted.ciphertext,
      nonce: encrypted.nonce,
      encryption_algorithm:
        encrypted.encryption_algorithm ||
        ENCRYPTION_ALGORITHM,
      sequence_number: sequenceNumber,
    };

    // Sign the canonical message payload.
    const signature = await signMessage({
      message: unsignedMessage,
      ed25519PrivateKey:
        privateKeys.ed25519PrivateKey,
    });

    // Store ciphertext and metadata only.
    const {
      data: savedMessage,
      error: insertError,
    } = await supabase
      .from("messages")
      .insert({
        ...unsignedMessage,
        signature,
      })
      .select(MESSAGE_COLUMNS)
      .single();

    if (insertError) throw insertError;

    return {
      success: true,
      message: savedMessage,
    };
  } catch (error) {
    console.error(
      "[CipherChat] Sending encrypted message failed:",
      error
    );

    throw error;
  } finally {
    if (privateKeys) {
      clearBytes(
        sodium,
        privateKeys.x25519PrivateKey
      );

      clearBytes(
        sodium,
        privateKeys.ed25519PrivateKey
      );
    }
  }
}

/* ============================================================
   FETCH, VERIFY AND DECRYPT MESSAGES
============================================================ */

export async function getMessages({
  sessionKey,
  conversationId,
}) {
  if (!sessionKey) {
    throw new Error("Session key is required.");
  }

  if (!conversationId) {
    throw new Error("Conversation ID is required.");
  }

  await getAuthenticatedUser();

  const {
    data: messages,
    error: messagesError,
  } = await supabase
    .from("messages")
    .select(MESSAGE_COLUMNS)
    .eq("conversation_id", conversationId)
    .order("created_at", { ascending: true })
    .order("id", { ascending: true })
    .limit(MESSAGE_LIMIT);

  if (messagesError) throw messagesError;

  if (!messages?.length) {
    return [];
  }

  // Detect repeated sequence numbers within the retrieved history.
  // This is an additional consistency check, not complete replay protection.
  const seenSequences = new Set();

  for (const message of messages) {
    if (!message.sender_key_id || !message.signature) {
      throw new Error(
        `Message ${message.id} is missing its sender identity or signature.`
      );
    }

    // Older messages may have a null sequence number.
    if (
      message.sequence_number === null ||
      message.sequence_number === undefined
    ) {
      continue;
    }

    const sequence = Number(message.sequence_number);

    if (
      !Number.isSafeInteger(sequence) ||
      sequence < 1
    ) {
      throw new Error(
        `Invalid sequence number in message ${message.id}.`
      );
    }

    const sequenceKey =
      `${message.sender_id}:${sequence}`;

    if (seenSequences.has(sequenceKey)) {
      throw new Error(
        `Duplicate sequence number detected for sender ${message.sender_id}.`
      );
    }

    seenSequences.add(sequenceKey);
  }

  // Fetch the public signing keys referenced by this history.
  const senderKeyIds = [
    ...new Set(
      messages.map((message) => message.sender_key_id)
    ),
  ];

  const {
    data: identities,
    error: identityError,
  } = await supabase
    .from("identity_keys")
    .select(`
      id,
      user_id,
      ed25519_public_key
    `)
    .in("id", senderKeyIds);

  if (identityError) throw identityError;

  const identityMap = new Map(
    (identities || []).map((identity) => [
      identity.id,
      identity,
    ])
  );

  const sodium = await getSodium();
  const verifiedMessages = [];

  // Verify and decrypt each message independently.
  for (const message of messages) {
    const identity = identityMap.get(
      message.sender_key_id
    );

    if (!identity) {
      throw new Error(
        `Sender identity was not found for message ${message.id}.`
      );
    }

    if (identity.user_id !== message.sender_id) {
      throw new Error(
        `Sender identity does not match message ${message.id}.`
      );
    }

    let publicKey = null;

    try {
      publicKey = sodium.from_base64(
        identity.ed25519_public_key,
        sodium.base64_variants.ORIGINAL
      );

      // Verify the sender's Ed25519 signature before decryption.
      const signatureIsValid =
        await verifyMessageSignature({
          message,
          signature: message.signature,
          ed25519PublicKey: publicKey,
        });

      if (!signatureIsValid) {
        throw new Error(
          `The digital signature for message ${message.id} is invalid.`
        );
      }

      // Decrypt only after signature verification succeeds.
      const plaintext = await decryptMessage({
        sessionKey,
        message,
      });

      verifiedMessages.push({
        ...message,
        plaintext,
        signatureVerified: true,
      });
    } finally {
      clearBytes(sodium, publicKey);
    }
  }

  return verifiedMessages;
}

/* ============================================================
   SUPABASE REALTIME SUBSCRIPTION
============================================================ */

/**
 * Subscribe to INSERT events for one conversation.
 *
 * Realtime payloads are notifications only. The callback does
 * not trust or display the payload. Instead, it reloads the
 * conversation and verifies signatures and decrypts messages
 * through getMessages().
 *
 * Returns an unsubscribe function for React effect cleanup.
 */
export function subscribeToMessages({
  sessionKey,
  conversationId,
  onMessages,
  onError,
  onStatus,
}) {
  if (!sessionKey) {
    throw new Error(
      "Session key is required for Realtime messaging."
    );
  }

  if (!conversationId) {
    throw new Error(
      "Conversation ID is required for Realtime messaging."
    );
  }

  if (typeof onMessages !== "function") {
    throw new Error(
      "An onMessages callback is required."
    );
  }

  let stopped = false;

  // Serialize history refreshes when several events arrive close together.
  let refreshQueue = Promise.resolve();

  const channelName =
    `messages-${conversationId}-${createMessageId()}`;

  const channel = supabase
    .channel(channelName)
    .on(
      "postgres_changes",
      {
        event: "INSERT",
        schema: "public",
        table: "messages",
        filter: `conversation_id=eq.${conversationId}`,
      },
      (payload) => {
        if (stopped || !payload?.new?.id) {
          return;
        }

        console.info(
          "[CipherChat][Realtime] New message notification:",
          payload.new.id
        );

        // Never render the raw Realtime payload.
        // Reload and verify the conversation from Supabase.
        refreshQueue = refreshQueue
          .then(async () => {
            if (stopped) return;

            const verifiedMessages = await getMessages({
              sessionKey,
              conversationId,
            });

            if (!stopped) {
              onMessages(verifiedMessages);
            }
          })
          .catch((error) => {
            console.error(
              "[CipherChat][Realtime] Message refresh failed:",
              error
            );

            if (!stopped && onError) {
              onError(error);
            }
          });
      }
    )
    .subscribe((status, error) => {
      if (stopped) return;

      console.info(
        "[CipherChat][Realtime] Subscription status:",
        status
      );

      if (onStatus) {
        onStatus(status);
      }

      if (
        error &&
        onError &&
        (
          status === "CHANNEL_ERROR" ||
          status === "TIMED_OUT"
        )
      ) {
        onError(error);
      }
    });

  return () => {
    stopped = true;

    console.info(
      "[CipherChat][Realtime] Removing subscription:",
      channelName
    );

    void supabase.removeChannel(channel);
  };
}
