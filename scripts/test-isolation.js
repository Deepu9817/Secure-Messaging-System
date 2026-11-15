
const { createClient } = require("@supabase/supabase-js");
const fs = require("fs");

const supabase = createClient(
  process.env.NEXT_PUBLIC_SUPABASE_URL,
  process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY
);

async function testIsolation() {
  const conversationId = fs
    .readFileSync(".test-conversation-id", "utf8")
    .trim();

  const { error: loginError } = await supabase.auth.signInWithPassword({
    email: process.env.TEST_CHARLIE_EMAIL,
    password: process.env.TEST_CHARLIE_PASSWORD,
  });

  if (loginError) throw loginError;

  const { data, error } = await supabase
    .from("conversations")
    .select("id")
    .eq("id", conversationId);

  if (error) throw error;

  if (data.length === 0) {
    console.log("PASS: Charlie cannot access Alice and Bob's conversation.");
  } else {
    console.error("FAIL: Unauthorized conversation access!");
    process.exitCode = 1;
  }

  await supabase.auth.signOut();
}

testIsolation().catch((error) => {
  console.error("TEST FAILED:", error.message);
  process.exitCode = 1;
});
