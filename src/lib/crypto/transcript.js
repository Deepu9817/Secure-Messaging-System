
const PROTOCOL_VERSION = "CipherChat-E2EE-v1";

export function createExchangeTranscript({
  sessionId,
  aliceUserId,
  bobUserId,
  aliceIdentityFingerprint,
  bobIdentityFingerprint,
  aliceEphemeralPublicKey,
  bobEphemeralPublicKey,
  salt,
}) {
  const requiredFields = {
    sessionId,
    aliceUserId,
    bobUserId,
    aliceIdentityFingerprint,
    bobIdentityFingerprint,
    aliceEphemeralPublicKey,
    bobEphemeralPublicKey,
    salt,
  };

  for (const [field, value] of Object.entries(requiredFields)) {
    if (typeof value !== "string" || !value.trim()) {
      throw new Error(`Missing transcript field: ${field}`);
    }
  }

  if (aliceUserId === bobUserId) {
    throw new Error("Alice and Bob must be different users.");
  }

  // Fixed property order gives both parties the same serialization.
  const transcript = {
    protocol: PROTOCOL_VERSION,
    sessionId,
    aliceUserId,
    bobUserId,
    aliceIdentityFingerprint,
    bobIdentityFingerprint,
    aliceEphemeralPublicKey,
    bobEphemeralPublicKey,
    salt,
  };

  return JSON.stringify(transcript);
}

export function verifyExchangeTranscript({
  receivedTranscript,
  expectedTranscript,
}) {
  if (
    typeof receivedTranscript !== "string" ||
    typeof expectedTranscript !== "string"
  ) {
    return false;
  }

  return receivedTranscript === expectedTranscript;
}
