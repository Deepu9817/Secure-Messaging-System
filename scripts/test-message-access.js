const { createClient } = require("@supabase/supabase-js");
const fs = require("fs");

const URL = process.env.NEXT_PUBLIC_SUPABASE_URL;
const KEY = process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY;

const conversationId = fs
  .readFileSync(".test-conversation-id", "utf8")
  .trim();

function client() {
  return createClient(URL, KEY);
}

async function login(email, password) {
  const supabase = client();

  const { error } = await supabase.auth.signInWithPassword({
    email,
    password,
  });

  if (error) throw error;

  return supabase;
}

async function testMessageAccess() {
  try {
    // 1. Alice sends a test message
    const alice = await login(
      process.env.TEST_ALICE_EMAIL,
      process.env.TEST_ALICE_PASSWORD
    );

    const { data: message, error: insertError } = await alice
      .from("messages")
      .insert({
        conversation_id: conversationId,
        sender_id: (await alice.auth.getUser()).data.user.id,
        ciphertext: "TEST_ENCRYPTED_PAYLOAD",
        nonce: "TEST_NONCE_123456",
        encryption_algorithm: "AES-256-GCM",
      })
      .select("id, ciphertext")
      .single();

    if (insertError) throw insertError;

    console.log("PASS: Alice inserted a message.");

    // 2. Bob retrieves the message
    const bob = await login(
      process.env.TEST_BOB_EMAIL,
      process.env.TEST_BOB_PASSWORD
    );

    const { data: bobMessages, error: bobError } = await bob
      .from("messages")
      .select("id, ciphertext")
      .eq("id", message.id);

    if (bobError) throw bobError;

    if (bobMessages.length !== 1) {
      throw new Error("Bob could not retrieve Alice's message.");
    }

    console.log("PASS: Bob can retrieve Alice's message.");

    // 3. Charlie attempts to retrieve the message
    const charlie = await login(
      process.env.TEST_CHARLIE_EMAIL,
      process.env.TEST_CHARLIE_PASSWORD
    );

    const { data: charlieMessages, error: charlieError } = await charlie
      .from("messages")
      .select("id")
      .eq("id", message.id);

    if (charlieError) throw charlieError;

    if (charlieMessages.length !== 0) {
      throw new Error("Charlie accessed an unauthorized message!");
    }

    console.log("PASS: Charlie cannot retrieve the message.");

    await alice.auth.signOut();
    await bob.auth.signOut();
    await charlie.auth.signOut();

    console.log("\nAll message-access tests passed.");

  } catch (error) {
    console.error("TEST FAILED:", error.message);
    process.exitCode = 1;
  }
}

testMessageAccess();