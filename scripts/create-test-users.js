
const { createClient } = require("@supabase/supabase-js");

const supabase = createClient(
  process.env.NEXT_PUBLIC_SUPABASE_URL,
  process.env.SUPABASE_SERVICE_ROLE_KEY,
  {
    auth: {
      autoRefreshToken: false,
      persistSession: false,
    },
  }
);

const users = [
  {
    email: "alice@example.com",
    password: "AliceTest@2026!",
    display_name: "Alice",
  },
  {
    email: "bob@example.com",
    password: "BobTest@2026!",
    display_name: "Bob",
  },
  {
  email: "charlie@example.com",
  password: "CharlieTest@2026!",
  display_name: "Charlie",
},
];

async function createTestUsers() {
  for (const user of users) {
    const { data, error } = await supabase.auth.admin.createUser({
      email: user.email,
      password: user.password,
      email_confirm: true,
      user_metadata: {
        display_name: user.display_name,
      },
    });

    if (error) {
      console.error(`Failed: ${user.display_name}`, error.message);
      continue;
    }

    console.log(
      `Created ${user.display_name}: ${data.user.id}`
    );
  }
}

createTestUsers();
