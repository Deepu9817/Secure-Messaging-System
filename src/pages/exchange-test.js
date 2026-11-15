
import { useCallback, useEffect, useState } from "react";
import { supabase } from "@/lib/supabase";
import { createKeyExchangeOffer } from "@/lib/crypto/create-offer";

export default function ExchangeTest() {
  const [currentUser, setCurrentUser] = useState(null);
  const [users, setUsers] = useState([]);
  const [selectedUserId, setSelectedUserId] = useState("");
  const [verifiedFingerprint, setVerifiedFingerprint] = useState("");
  const [confirmationFingerprint, setConfirmationFingerprint] = useState("");
  const [loading, setLoading] = useState(false);
  const [creatingOffer, setCreatingOffer] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState(null);

  const selectedUser = users.find(
    (user) => user.userId === selectedUserId
  );

  const loadUsers = useCallback(async () => {
    setLoading(true);
    setError("");

    try {
      // Get authenticated user
      const {
        data: { user },
        error: authError,
      } = await supabase.auth.getUser();

      if (authError) throw authError;

      if (!user) {
        throw new Error("Please sign in before starting an exchange.");
      }

      setCurrentUser(user);

      // Retrieve registered profiles
      const { data: profiles, error: profileError } = await supabase
        .from("profiles")
        .select("id, username, display_name")
        .neq("id", user.id);

      if (profileError) throw profileError;

      if (!profiles?.length) {
        setUsers([]);
        return;
      }

      // Retrieve active public identities
      const userIds = profiles.map((profile) => profile.id);

      const { data: identities, error: identityError } = await supabase
        .from("identity_keys")
        .select(
          "id, user_id, x25519_public_key, ed25519_public_key, fingerprint"
        )
        .in("user_id", userIds)
        .eq("is_active", true);

      if (identityError) throw identityError;

      // Match profiles with their active identities
      const registeredUsers = profiles
        .map((profile) => {
          const identity = identities?.find(
            (item) => item.user_id === profile.id
          );

          if (!identity) return null;

          return {
            userId: profile.id,
            name:
              profile.display_name ||
              profile.username ||
              "Unnamed user",
            username: profile.username,
            identityKeyId: identity.id,
            fingerprint: identity.fingerprint,
          };
        })
        .filter(Boolean);

      setUsers(registeredUsers);
    } catch (err) {
      setError(err.message || "Could not load registered users.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadUsers();
  }, [loadUsers]);

  function handleUserChange(userId) {
    setSelectedUserId(userId);
    setVerifiedFingerprint("");
    setConfirmationFingerprint("");
    setSuccess(null);
    setError("");
  }

  async function initiateExchange() {
    if (!selectedUser) {
      setError("Please select a recipient.");
      return;
    }

    if (!confirmationFingerprint.trim()) {
      setError("Enter Bob's independently verified fingerprint.");
      return;
    }

    if (
      confirmationFingerprint.trim().toLowerCase() !==
      selectedUser.fingerprint.toLowerCase()
    ) {
      setError(
        "Fingerprint mismatch. Verify Bob's identity before continuing."
      );
      return;
    }

    setCreatingOffer(true);
    setError("");
    setSuccess(null);

    try {
      const result = await createKeyExchangeOffer({
        recipientUserId: selectedUser.userId,
        expectedRecipientFingerprint:
          confirmationFingerprint.trim(),
      });

      setSuccess(result);
      setVerifiedFingerprint(selectedUser.fingerprint);
    } catch (err) {
      setError(err.message || "Could not initiate key exchange.");
    } finally {
      setCreatingOffer(false);
    }
  }

  async function handleLogout() {
    const { error } = await supabase.auth.signOut();

    if (error) {
      setError(error.message);
      return;
    }

    window.location.href = "/login";
  }

  return (
    <main className="min-h-screen bg-slate-50 px-4 py-10 text-slate-900 sm:px-8">
      <div className="mx-auto max-w-4xl">

        {/* Header */}
        <header className="mb-8 flex flex-wrap items-center justify-between gap-4">
          <div>
            <span className="rounded-full bg-indigo-50 px-3 py-1 text-xs font-semibold text-indigo-700">
              CipherChat · Development
            </span>

            <h1 className="mt-4 text-3xl font-bold tracking-tight">
              Secure Key Exchange
            </h1>

            <p className="mt-2 text-sm text-slate-500">
              Initiate an authenticated X25519 key exchange.
            </p>
          </div>

          <button
            onClick={handleLogout}
            className="rounded-xl border border-slate-200 bg-white px-4 py-2 text-sm font-semibold hover:bg-slate-100"
          >
            Sign out
          </button>
        </header>

        {/* Current User */}
        <section className="mb-6 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
          <p className="text-xs font-semibold uppercase tracking-wide text-slate-400">
            Authenticated account
          </p>

          <p className="mt-2 font-semibold">
            {currentUser?.email || "Checking session..."}
          </p>

          <p className="mt-1 break-all text-xs text-slate-400">
            User ID: {currentUser?.id || "Loading"}
          </p>
        </section>

        {/* Recipient Selection */}
        <section className="rounded-2xl border border-slate-200 bg-white p-6 shadow-sm">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-lg font-bold">
                1. Select recipient
              </h2>

              <p className="mt-1 text-sm text-slate-500">
                Registered users with active identities are listed here.
              </p>
            </div>

            <button
              onClick={loadUsers}
              disabled={loading || creatingOffer}
              className="rounded-lg border border-slate-200 px-3 py-2 text-sm font-semibold hover:bg-slate-50 disabled:opacity-50"
            >
              {loading ? "Loading..." : "Refresh users"}
            </button>
          </div>

          <div className="mt-5">
            <label
              htmlFor="recipient"
              className="mb-2 block text-sm font-semibold"
            >
              Recipient
            </label>

            <select
              id="recipient"
              value={selectedUserId}
              onChange={(event) => handleUserChange(event.target.value)}
              disabled={loading || creatingOffer}
              className="w-full rounded-xl border border-slate-200 bg-white px-4 py-3 text-sm outline-none focus:border-indigo-500 focus:ring-2 focus:ring-indigo-100"
            >
              <option value="">Choose a recipient</option>

              {users.map((user) => (
                <option key={user.userId} value={user.userId}>
                  {user.name}
                  {user.username ? ` (@${user.username})` : ""}
                </option>
              ))}
            </select>

            {users.length === 0 && !loading && (
              <p className="mt-3 text-sm text-amber-700">
                No other users with active identity keys were found.
              </p>
            )}
          </div>

          {/* Recipient Identity */}
          {selectedUser && (
            <div className="mt-6 rounded-xl border border-slate-200 bg-slate-50 p-4">
              <div className="flex items-center gap-2">
                <span className="h-2.5 w-2.5 rounded-full bg-emerald-500" />
                <h3 className="font-semibold">
                  Active identity found
                </h3>
              </div>

              <p className="mt-3 text-sm">
                <span className="text-slate-500">Recipient:</span>{" "}
                <strong>{selectedUser.name}</strong>
              </p>

              <p className="mt-3 text-xs font-semibold text-slate-500">
                Public identity fingerprint
              </p>

              <p className="mt-2 break-all rounded-lg bg-white p-3 font-mono text-xs leading-6 text-slate-700">
                {selectedUser.fingerprint}
              </p>
            </div>
          )}

          {/* Fingerprint Verification */}
          {selectedUser && (
            <div className="mt-6">
              <h2 className="text-lg font-bold">
                2. Verify recipient identity
              </h2>

              <p className="mt-2 text-sm leading-6 text-slate-500">
                Compare this fingerprint with Bob through an independent
                trusted channel, such as an in-person comparison or a
                previously authenticated communication channel.
              </p>

              <label
                htmlFor="fingerprint"
                className="mb-2 mt-4 block text-sm font-semibold"
              >
                Enter Bob's independently verified fingerprint
              </label>

              <textarea
                id="fingerprint"
                value={confirmationFingerprint}
                onChange={(event) => {
                  setConfirmationFingerprint(event.target.value);
                  setError("");
                }}
                rows={3}
                placeholder="Paste the fingerprint verified through another channel"
                className="w-full resize-none rounded-xl border border-slate-200 px-4 py-3 font-mono text-xs outline-none focus:border-indigo-500 focus:ring-2 focus:ring-indigo-100"
              />

              <p className="mt-2 text-xs text-slate-400">
                The displayed fingerprint comes from Supabase. Comparing
                it against an independently obtained fingerprint is
                necessary to authenticate Bob's identity.
              </p>
            </div>
          )}

          {/* Initiate */}
          {selectedUser && (
            <div className="mt-6 border-t border-slate-100 pt-6">
              <h2 className="text-lg font-bold">
                3. Initiate key exchange
              </h2>

              <p className="mt-2 text-sm leading-6 text-slate-500">
                Alice will generate an ephemeral X25519 key pair, sign
                the exchange offer using Ed25519, and publish the public
                offer to Supabase.
              </p>

              <button
                onClick={initiateExchange}
                disabled={
                  creatingOffer ||
                  !confirmationFingerprint.trim()
                }
                className="mt-5 w-full rounded-xl bg-indigo-600 px-5 py-3 text-sm font-semibold text-white transition hover:bg-indigo-700 disabled:cursor-not-allowed disabled:opacity-50 sm:w-auto"
              >
                {creatingOffer
                  ? "Creating secure exchange..."
                  : "Initiate Key Exchange"}
              </button>
            </div>
          )}
        </section>

        {/* Error */}
        {error && (
          <section className="mt-6 rounded-xl border border-red-200 bg-red-50 p-4">
            <p className="text-sm font-semibold text-red-800">
              Operation failed
            </p>

            <p className="mt-2 text-sm text-red-700">
              {error}
            </p>
          </section>
        )}

        {/* Success */}
        {success && (
          <section className="mt-6 rounded-2xl border border-emerald-200 bg-emerald-50 p-5">
            <div className="flex items-center gap-2">
              <span className="h-2.5 w-2.5 rounded-full bg-emerald-500" />

              <h2 className="font-bold text-emerald-900">
                Exchange offer created
              </h2>
            </div>

            <p className="mt-3 text-sm text-emerald-800">
              Alice's signed key-exchange offer was saved to Supabase.
              Bob can now retrieve it.
            </p>

            <div className="mt-4 space-y-3 rounded-xl bg-white p-4 text-sm">
              <div>
                <p className="text-xs font-semibold text-slate-400">
                  Exchange ID
                </p>

                <p className="mt-1 break-all font-mono text-xs">
                  {success.exchangeId}
                </p>
              </div>

              <div>
                <p className="text-xs font-semibold text-slate-400">
                  Status
                </p>

                <p className="mt-1 font-semibold text-amber-700">
                  {success.status}
                </p>
              </div>

              <div>
                <p className="text-xs font-semibold text-slate-400">
                  Expires
                </p>

                <p className="mt-1 text-slate-700">
                  {new Date(success.expiresAt).toLocaleString()}
                </p>
              </div>
            </div>
          </section>
        )}

        <footer className="mt-8 text-center text-xs text-slate-400">
          CipherChat · Authenticated key exchange prototype
        </footer>
      </div>
    </main>
  );
}
