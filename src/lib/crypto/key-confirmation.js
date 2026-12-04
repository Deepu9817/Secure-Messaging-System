
const PROTOCOL = "CipherChat-E2EE-v1";
const encoder = new TextEncoder();
const decoder = new TextDecoder();

function toBase64Url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);

  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function fromBase64Url(value) {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new Error("Invalid encrypted envelope encoding.");
  }

  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);

  return Uint8Array.from(atob(padded), (char) => char.charCodeAt(0));
}

function makeAad({
  protocol,
  exchangeId,
  conversationId,
  senderId,
  recipientId,
  step,
}) {
  return encoder.encode(
    [
      protocol,
      "key-confirmation",
      exchangeId,
      conversationId,
      senderId,
      recipientId,
      step,
    ].join("|")
  );
}

function validateEnvelope(envelope, expected) {
  if (!envelope || envelope.protocol !== PROTOCOL) {
    throw new Error("Unsupported key-confirmation protocol.");
  }

  for (const field of [
    "exchangeId",
    "conversationId",
    "senderId",
    "recipientId",
    "step",
  ]) {
    if (envelope[field] !== expected[field]) {
      throw new Error(`Key-confirmation context mismatch: ${field}`);
    }
  }

  if (
    typeof envelope.nonce !== "string" ||
    typeof envelope.ciphertext !== "string"
  ) {
    throw new Error("Malformed key-confirmation envelope.");
  }
}

async function seal(sessionKey, context, payload) {
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const aad = makeAad({ protocol: PROTOCOL, ...context });
  const plaintext = encoder.encode(JSON.stringify(payload));

  const encrypted = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv: nonce,
      additionalData: aad,
      tagLength: 128,
    },
    sessionKey,
    plaintext
  );

  return {
    protocol: PROTOCOL,
    ...context,
    nonce: toBase64Url(nonce),
    ciphertext: toBase64Url(new Uint8Array(encrypted)),
  };
}

async function open(sessionKey, envelope, expected) {
  validateEnvelope(envelope, {
    protocol: PROTOCOL,
    ...expected,
  });

  const aad = makeAad({
    protocol: PROTOCOL,
    exchangeId: envelope.exchangeId,
    conversationId: envelope.conversationId,
    senderId: envelope.senderId,
    recipientId: envelope.recipientId,
    step: envelope.step,
  });

  const plaintext = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: fromBase64Url(envelope.nonce),
      additionalData: aad,
      tagLength: 128,
    },
    sessionKey,
    fromBase64Url(envelope.ciphertext)
  );

  return JSON.parse(decoder.decode(plaintext));
}

/**
 * Alice creates a challenge.
 * Keep the returned challenge locally; do not upload it.
 */
export async function createKeyConfirmation({
  sessionKey,
  exchangeId,
  conversationId,
  aliceId,
  bobId,
}) {
  const challenge = toBase64Url(
    crypto.getRandomValues(new Uint8Array(32))
  );

  const envelope = await seal(
    sessionKey,
    {
      exchangeId,
      conversationId,
      senderId: aliceId,
      recipientId: bobId,
      step: "challenge",
    },
    {
      type: "key-confirmation-challenge",
      challenge,
    }
  );

  return { envelope, challenge };
}

/**
 * Bob decrypts Alice's challenge and returns an encrypted response.
 */
export async function respondToKeyConfirmation({
  sessionKey,
  envelope,
  exchangeId,
  conversationId,
  aliceId,
  bobId,
}) {
  const payload = await open(sessionKey, envelope, {
    exchangeId,
    conversationId,
    senderId: aliceId,
    recipientId: bobId,
    step: "challenge",
  });

  if (
    payload?.type !== "key-confirmation-challenge" ||
    typeof payload.challenge !== "string"
  ) {
    throw new Error("Invalid key-confirmation challenge.");
  }

  return seal(
    sessionKey,
    {
      exchangeId,
      conversationId,
      senderId: bobId,
      recipientId: aliceId,
      step: "ack",
    },
    {
      type: "key-confirmation-ack",
      challenge: payload.challenge,
      response: `ack:${payload.challenge}`,
    }
  );
}

/**
 * Alice verifies Bob's encrypted acknowledgment.
 * This is the point where Alice can mark the session confirmed.
 */
export async function verifyKeyConfirmationAck({
  sessionKey,
  envelope,
  challenge,
  exchangeId,
  conversationId,
  aliceId,
  bobId,
}) {
  const payload = await open(sessionKey, envelope, {
    exchangeId,
    conversationId,
    senderId: bobId,
    recipientId: aliceId,
    step: "ack",
  });

  if (
    payload?.type !== "key-confirmation-ack" ||
    payload.challenge !== challenge ||
    payload.response !== `ack:${challenge}`
  ) {
    throw new Error("Session-key confirmation failed.");
  }

  return true;
}
