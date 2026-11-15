
import {
  generateAESKey,
  encryptMessage,
  decryptMessage,
} from "./aes";

export async function testAES() {
  const key = await generateAESKey();

  const originalMessage = "Hello Bob! This is a secure CipherChat message.";

  const additionalData = JSON.stringify({
    protocol: "CipherChat-v1",
    sender: "alice",
    recipient: "bob",
  });

  // 1. Encrypt
  const encrypted = await encryptMessage(
    originalMessage,
    key,
    additionalData
  );

  // 2. Decrypt
  const decryptedMessage = await decryptMessage(
    encrypted.ciphertext,
    encrypted.nonce,
    key,
    additionalData
  );

  if (decryptedMessage !== originalMessage) {
    throw new Error("Decrypted message does not match original.");
  }

  // 3. Modify ciphertext
  const modifiedCiphertext = new Uint8Array(encrypted.ciphertext);
  modifiedCiphertext[0] ^= 1;

  let ciphertextTamperingDetected = false;

  try {
    await decryptMessage(
      modifiedCiphertext,
      encrypted.nonce,
      key,
      additionalData
    );
  } catch {
    ciphertextTamperingDetected = true;
  }

  // 4. Modify authentication tag
  const modifiedTag = new Uint8Array(encrypted.ciphertext);
  modifiedTag[modifiedTag.length - 1] ^= 1;

  let tagTamperingDetected = false;

  try {
    await decryptMessage(
      modifiedTag,
      encrypted.nonce,
      key,
      additionalData
    );
  } catch {
    tagTamperingDetected = true;
  }

  if (!ciphertextTamperingDetected) {
    throw new Error("Modified ciphertext was accepted.");
  }

  if (!tagTamperingDetected) {
    throw new Error("Modified authentication tag was accepted.");
  }

  return {
    success: true,
    encryptionSuccessful: true,
    decryptionSuccessful: true,
    ciphertextTamperingDetected,
    tagTamperingDetected,
    receivedMessage: decryptedMessage,
    nonceLength: encrypted.nonce.length,
    ciphertextLength: encrypted.ciphertext.length,
  };
}
