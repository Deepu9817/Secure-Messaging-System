
import { deriveAESKey } from "./hkdf";

export async function deriveSessionKey(
  sharedSecret,
  salt,
  sessionId
) {
  if (!sessionId) {
    throw new Error("Session ID is required.");
  }

  const info = `CipherChat-E2EE-v1:${sessionId}`;

  return deriveAESKey(sharedSecret, salt, info);
}
