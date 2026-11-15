const { createClient } = require("@supabase/supabase-js");

const supabaseUrl = process.env.NEXT_PUBLIC_SUPABASE_URL;
const publishableKey = process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY;

function createSupabaseClient() {
  return createClient(supabaseUrl, publishableKey);
}

async function testConversation() {
  try {
    // Sign in as Alice
    const alice = createSupabaseClient();

    const { error: aliceError } = await alice.auth.signInWithPassword({
      email: process.env.TEST_ALICE_EMAIL,
      password: process.env.TEST_ALICE_PASSWORD,
    });

    if (aliceError) throw aliceError;

    console.log("Alice signed in successfully.");

    // Find Bob's profile
    const { data: bobProfile, error: profileError } = await alice
      .from("profiles")
      .select("id, display_name")
      .eq("display_name", "Bob")
      .single();

    if (profileError) throw profileError;

    // Create conversation as Alice
    const { data: conversationId, error: conversationError } = await alice.rpc(
      "create_conversation",
      {
        _other_user_id: bobProfile.id,
      },
    );

    if (conversationError) throw conversationError;

    console.log("Conversation created:", conversationId);

    // SAVE CONVERSATION ID HERE
    require("fs").writeFileSync(".test-conversation-id", conversationId);

    console.log("Conversation ID saved successfully.");

    // Verify Alice can see the membership
    const { data: aliceMembers, error: aliceMembersError } = await alice
      .from("conversation_members")
      .select("user_id")
      .eq("conversation_id", conversationId);

    if (aliceMembersError) throw aliceMembersError;

    console.log("Alice can access conversation membership.");

    // Sign in as Bob
    const bob = createSupabaseClient();

    const { error: bobError } = await bob.auth.signInWithPassword({
      email: process.env.TEST_BOB_EMAIL,
      password: process.env.TEST_BOB_PASSWORD,
    });

    if (bobError) throw bobError;

    console.log("Bob signed in successfully.");

    // Verify Bob can access the same conversation
    const { data: bobConversation, error: bobConversationError } = await bob
      .from("conversations")
      .select("id")
      .eq("id", conversationId)
      .single();

    if (bobConversationError) throw bobConversationError;

    console.log("Bob can access the shared conversation.");

    console.log("Participants visible to Alice:", aliceMembers.length);
    console.log("Conversation access test passed.");

    await alice.auth.signOut();
    await bob.auth.signOut();
  } catch (error) {
    console.error("TEST FAILED:", error.message);
    process.exitCode = 1;
  }
}

testConversation();
