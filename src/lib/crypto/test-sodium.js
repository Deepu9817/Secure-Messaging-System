
import { getSodium } from "./sodium";

export async function testSodium() {
  const sodium = await getSodium();

  const keyPair = sodium.crypto_box_keypair();

  console.log("Libsodium initialized:", true);
  console.log("X25519 public key generated:", !!keyPair.publicKey);
  console.log("X25519 private key generated:", !!keyPair.privateKey);

  return true;
}
