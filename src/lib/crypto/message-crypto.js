
import { getSodium } from "./sodium";

const PROTOCOL = "CipherChat-E2EE-v1";
const ALGORITHM = "AES-256-GCM";
const NONCE_LENGTH = 12;
const TAG_LENGTH = 128;

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", {
  fatal: true,
});

/* ============================================================
   VALIDATION
============================================================ */

function validateMetadata({
  messageId,
  conversationId,
  senderId,
  senderKeyId,
}) {
  if (
    !messageId ||
    !conversationId ||
    !senderId ||
    !senderKeyId
  ) {
    throw new Error(
      "Message ID, conversation ID, sender ID and sender key ID are required."
    );
  }
}

function validateSequenceNumber(sequenceNumber) {
  if (
    !Number.isSafeInteger(sequenceNumber) ||
    sequenceNumber < 1
  ) {
    throw new Error(
      "A valid positive message sequence number is required."
    );
  }
}

function validateSessionKey(sessionKey) {
  if (!globalThis.crypto?.subtle) {
    throw new Error("Web Crypto API is unavailable.");
  }

  if (
    !sessionKey ||
    sessionKey.type !== "secret" ||
    sessionKey.algorithm?.name !== "AES-GCM"
  ) {
    throw new Error("A valid AES-GCM CryptoKey is required.");
  }
}

function validateMessage(message) {
  if (!message || typeof message !== "object") {
    throw new Error("A valid encrypted message is required.");
  }

  validateMetadata({
    messageId: message.id,
    conversationId: message.conversation_id,
    senderId: message.sender_id,
    senderKeyId: message.sender_key_id,
  });

  if (
    message.encryption_algorithm !== ALGORITHM
  ) {
    throw new Error(
      `Unsupported encryption algorithm: ${message.encryption_algorithm}`
    );
  }

  if (!message.ciphertext || !message.nonce) {
    throw new Error(
      "Message ciphertext or nonce is missing."
    );
  }

  // Old messages have NULL sequence_number.
  // New messages must have a valid positive sequence.
  if (message.sequence_number !== null &&
      message.sequence_number !== undefined) {
    validateSequenceNumber(
      Number(message.sequence_number)
    );
  }
}

/* ============================================================
   MEMORY CLEANUP
============================================================ */

function clearBytes(bytes, sodium = null) {
  if (!bytes) return;

  try {
    if (sodium?.memzero) {
      sodium.memzero(bytes);
    } else if (ArrayBuffer.isView(bytes)) {
      bytes.fill(0);
    }
  } catch {
    // Best-effort memory cleanup.
  }
}

/* ============================================================
   BASE64 HELPERS
============================================================ */

export function bytesToBase64(bytes) {
  if (!(bytes instanceof Uint8Array)) {
    throw new Error("Expected a Uint8Array.");
  }

  let binary = "";

  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(
      ...bytes.subarray(i, i + 0x8000)
    );
  }

  return btoa(binary);
}

export function base64ToBytes(value) {
  if (typeof value !== "string" || !value) {
    throw new Error("Invalid Base64 value.");
  }

  let binary;

  try {
    binary = atob(value);
  } catch {
    throw new Error("Invalid Base64 encoding.");
  }

  const bytes = new Uint8Array(binary.length);

  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }

  return bytes;
}

/* ============================================================
   AUTHENTICATED ENCRYPTION METADATA
============================================================ */

/**
 * Sequence number is included for new messages.
 *
 * Legacy messages without a sequence number retain their
 * original AAD format so that they remain decryptable.
 */
function createMessageAAD({
  id,
  conversation_id,
  sender_id,
  sender_key_id,
  sequence_number,
}) {
  const metadata = {
    protocol: PROTOCOL,
    messageType: "encrypted-message",
    messageId: id,
    conversationId: conversation_id,
    senderId: sender_id,
    senderKeyId: sender_key_id,
    encryptionAlgorithm: ALGORITHM,
  };

  if (
    sequence_number !== null &&
    sequence_number !== undefined
  ) {
    metadata.sequenceNumber =
      Number(sequence_number);
  }

  return encoder.encode(
    JSON.stringify(metadata)
  );
}

/* ============================================================
   CANONICAL SIGNATURE PAYLOAD
============================================================ */

/**
 * The signed data includes:
 * - Message ID
 * - Conversation ID
 * - Sender ID
 * - Sender identity key ID
 * - Ciphertext
 * - Nonce
 * - Encryption algorithm
 * - Sequence number for new messages
 *
 * Legacy messages retain their original signed format.
 */
export function createMessageSignaturePayload(message) {
  validateMessage(message);

  const payload = {
    protocol: PROTOCOL,
    messageType: "encrypted-message",
    id: message.id,
    conversation_id: message.conversation_id,
    sender_id: message.sender_id,
    sender_key_id: message.sender_key_id,
    ciphertext: message.ciphertext,
    nonce: message.nonce,
    encryption_algorithm: message.encryption_algorithm,
  };

  if (
    message.sequence_number !== null &&
    message.sequence_number !== undefined
  ) {
    payload.sequence_number =
      Number(message.sequence_number);
  }

  return JSON.stringify(payload);
}

/* ============================================================
   ENCRYPT MESSAGE
============================================================ */

export async function encryptMessage({
  sessionKey,
  plaintext,
  conversationId,
  messageId,
  senderId,
  senderKeyId,
  sequenceNumber,
}) {
  validateSessionKey(sessionKey);

  validateMetadata({
    messageId,
    conversationId,
    senderId,
    senderKeyId,
  });

  validateSequenceNumber(sequenceNumber);

  if (typeof plaintext !== "string") {
    throw new Error("Message plaintext must be a string.");
  }

  if (!plaintext.trim()) {
    throw new Error("Cannot encrypt an empty message.");
  }

  const nonce = crypto.getRandomValues(
    new Uint8Array(NONCE_LENGTH)
  );

  const metadata = {
    id: messageId,
    conversation_id: conversationId,
    sender_id: senderId,
    sender_key_id: senderKeyId,
    sequence_number: sequenceNumber,
  };

  const additionalData = createMessageAAD(metadata);
  const plaintextBytes = encoder.encode(plaintext);

  try {
    const encryptedBuffer = await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: nonce,
        additionalData,
        tagLength: TAG_LENGTH,
      },
      sessionKey,
      plaintextBytes
    );

    const ciphertext = new Uint8Array(
      encryptedBuffer
    );

    try {
      return {
        ciphertext: bytesToBase64(ciphertext),
        nonce: bytesToBase64(nonce),
        encryption_algorithm: ALGORITHM,
      };
    } finally {
      clearBytes(ciphertext);
    }
  } finally {
    clearBytes(plaintextBytes);
    clearBytes(nonce);
    clearBytes(additionalData);
  }
}

/* ============================================================
   NON-THROWING DECRYPTION
============================================================ */

export async function tryDecryptMessage({
  sessionKey,
  message,
}) {
  let nonce = null;
  let ciphertext = null;
  let additionalData = null;
  let plaintextBytes = null;

  try {
    validateSessionKey(sessionKey);
    validateMessage(message);

    nonce = base64ToBytes(message.nonce);
    ciphertext = base64ToBytes(message.ciphertext);

    if (nonce.length !== NONCE_LENGTH) {
      throw new Error("Invalid AES-GCM nonce length.");
    }

    if (ciphertext.length < TAG_LENGTH / 8) {
      throw new Error("Encrypted message is too short.");
    }

    additionalData = createMessageAAD({
      id: message.id,
      conversation_id: message.conversation_id,
      sender_id: message.sender_id,
      sender_key_id: message.sender_key_id,
      sequence_number: message.sequence_number,
    });

    const decryptedBuffer = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: nonce,
        additionalData,
        tagLength: TAG_LENGTH,
      },
      sessionKey,
      ciphertext
    );

    plaintextBytes = new Uint8Array(
      decryptedBuffer
    );

    return {
      success: true,
      plaintext: decoder.decode(plaintextBytes),
      error: null,
    };
  } catch {
    return {
      success: false,
      plaintext: null,
      error:
        "Message authentication or decryption failed. The ciphertext, nonce, metadata, sequence number or session key may be invalid.",
    };
  } finally {
    clearBytes(nonce);
    clearBytes(ciphertext);
    clearBytes(additionalData);
    clearBytes(plaintextBytes);
  }
}

/* ============================================================
   STANDARD DECRYPTION
============================================================ */

export async function decryptMessage({
  sessionKey,
  message,
}) {
  const result = await tryDecryptMessage({
    sessionKey,
    message,
  });

  if (!result.success) {
    throw new Error(result.error);
  }

  return result.plaintext;
}

/* ============================================================
   SIGN MESSAGE
============================================================ */

export async function signMessage({
  message,
  ed25519PrivateKey,
}) {
  if (!ed25519PrivateKey) {
    throw new Error(
      "Ed25519 private signing key is required."
    );
  }

  const sodium = await getSodium();

  const payload = encoder.encode(
    createMessageSignaturePayload(message)
  );

  let signature = null;

  try {
    signature = sodium.crypto_sign_detached(
      payload,
      ed25519PrivateKey
    );

    return sodium.to_base64(
      signature,
      sodium.base64_variants.ORIGINAL
    );
  } finally {
    clearBytes(payload);
    clearBytes(signature, sodium);
  }
}

/* ============================================================
   VERIFY MESSAGE SIGNATURE
============================================================ */

export async function verifyMessageSignature({
  message,
  signature,
  ed25519PublicKey,
}) {
  if (!signature || !ed25519PublicKey) {
    return false;
  }

  const sodium = await getSodium();

  let payload = null;
  let signatureBytes = null;

  try {
    payload = encoder.encode(
      createMessageSignaturePayload(message)
    );

    signatureBytes = sodium.from_base64(
      signature,
      sodium.base64_variants.ORIGINAL
    );

    if (
      signatureBytes.length !== sodium.crypto_sign_BYTES ||
      ed25519PublicKey.length !==
        sodium.crypto_sign_PUBLICKEYBYTES
    ) {
      return false;
    }

    return sodium.crypto_sign_verify_detached(
      signatureBytes,
      payload,
      ed25519PublicKey
    );
  } catch {
    return false;
  } finally {
    clearBytes(payload);
    clearBytes(signatureBytes, sodium);
  }
}
