
import sodium from "libsodium-wrappers-sumo";

let sodiumPromise;

export async function getSodium() {
  if (!sodiumPromise) {
    sodiumPromise = sodium.ready.then(() => sodium);
  }

  return sodiumPromise;
}
