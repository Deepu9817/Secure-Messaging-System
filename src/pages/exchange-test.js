
import { useCallback, useEffect, useState } from "react";

import { supabase } from "@/lib/supabase";

import {
  createKeyExchangeOffer,
} from "@/lib/crypto/create-offer";

/* ============================================================
   HELPERS
============================================================ */

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

/**
 * Find an existing conversation shared by exactly two users.
 *
 * Prefer an empty conversation for development testing.
 * Otherwise, prefer the most recently created conversation.
 */
async function findExistingConversation(userA, userB) {
  const { data: memberships, error } = await supabase
    .from("conversation_members")
    .select("conversation_id, user_id")
    .in("user_id", [userA, userB]);

  if (error) throw error;

  const groups = new Map();

  for (const membership of memberships || []) {
    if (!groups.has(membership.conversation_id)) {
      groups.set(membership.conversation_id, new Set());
    }

    groups.get(membership.conversation_id).add(
      membership.user_id
    );
  }

  const candidateIds = [...groups.entries()]
    .filter(([, members]) =>
      members.size === 2 &&
      members.has(userA) &&
      members.has(userB)
    )
    .map(([conversationId]) => conversationId);

  if (!candidateIds.length) {
    return null;
  }

  const [messageResult, conversationResult] =
    await Promise.all([
      supabase
        .from("messages")
        .select("conversation_id")
        .in("conversation_id", candidateIds),

      supabase
        .from("conversations")
        .select("id, created_at")
        .in("id", candidateIds),
    ]);

  if (messageResult.error) {
    throw messageResult.error;
  }

  if (conversationResult.error) {
    throw conversationResult.error;
  }

  const messageCounts = new Map(
    candidateIds.map((id) => [id, 0])
  );

  for (const message of messageResult.data || []) {
    messageCounts.set(
      message.conversation_id,
      (messageCounts.get(message.conversation_id) || 0) + 1
    );
  }

  const conversations = [
    ...(conversationResult.data || []),
  ];

  conversations.sort((a, b) => {
    const difference =
      (messageCounts.get(a.id) || 0) -
      (messageCounts.get(b.id) || 0);

    if (difference !== 0) {
      return difference;
    }

    return (
      new Date(b.created_at).getTime() -
      new Date(a.created_at).getTime()
    );
  });

  return conversations[0]?.id || null;
}

/* ============================================================
   PAGE
============================================================ */

export default function ExchangeTest() {
  const [currentUser, setCurrentUser] = useState(null);

  const [searchTerm, setSearchTerm] = useState("");
  const [users, setUsers] = useState([]);
  const [selectedUser, setSelectedUser] = useState(null);

  const [firstContactAcknowledged, setFirstContactAcknowledged] =
    useState(false);

  const [loadingUser, setLoadingUser] = useState(true);
  const [searching, setSearching] = useState(false);
  const [creatingOffer, setCreatingOffer] = useState(false);

  const [existingConnection, setExistingConnection] =
    useState(null);

  const [existingRequest, setExistingRequest] =
    useState(null);

  const [success, setSuccess] = useState(null);

  const [error, setError] = useState("");
  const [statusMessage, setStatusMessage] = useState("");

  /* ==========================================================
     AUTHENTICATION
  ========================================================== */

  useEffect(() => {
    let active = true;

    async function loadAccount() {
      try {
        const {
          data: { user },
          error: authError,
        } = await supabase.auth.getUser();

        if (authError) throw authError;

        if (!user) {
          window.location.href = "/login";
          return;
        }

        if (active) {
          setCurrentUser(user);
        }
      } catch (err) {
        if (active) {
          setError(
            err.message || "Could not load your account."
          );
        }
      } finally {
        if (active) {
          setLoadingUser(false);
        }
      }
    }

    loadAccount();

    return () => {
      active = false;
    };
  }, []);

  /* ==========================================================
     SEARCH USERS
  ========================================================== */

  const searchUsers = useCallback(
    async (event) => {
      event?.preventDefault();

      if (!currentUser) {
        setError("Please sign in first.");
        return;
      }

      const originalTerm = searchTerm.trim();

      // Allow searches such as @bob123.
      const term = originalTerm.startsWith("@")
        ? originalTerm.slice(1)
        : originalTerm;

      if (term.length < 2) {
        setError(
          "Enter at least two characters to search."
        );
        return;
      }

      const safeTerm = term
        .replace(/[%_]/g, "")
        .slice(0, 80);

      if (!safeTerm) {
        setError("Enter a valid search term.");
        return;
      }

      setSearching(true);
      setError("");
      setStatusMessage("");

      setUsers([]);
      setSelectedUser(null);
      setExistingConnection(null);
      setExistingRequest(null);
      setSuccess(null);

      setFirstContactAcknowledged(false);

      try {
        const pattern = `%${safeTerm}%`;

        const queries = [
          supabase
            .from("profiles")
            .select("id, username, display_name")
            .neq("id", currentUser.id)
            .ilike("display_name", pattern)
            .limit(25),

          supabase
            .from("profiles")
            .select("id, username, display_name")
            .neq("id", currentUser.id)
            .ilike("username", pattern)
            .limit(25),
        ];

        if (UUID_PATTERN.test(safeTerm)) {
          queries.push(
            supabase
              .from("profiles")
              .select("id, username, display_name")
              .neq("id", currentUser.id)
              .eq("id", safeTerm)
              .limit(1)
          );
        }

        const results = await Promise.all(queries);

        const profileMap = new Map();

        for (const result of results) {
          if (result.error) throw result.error;

          for (const profile of result.data || []) {
            profileMap.set(profile.id, profile);
          }
        }

        const profiles = [...profileMap.values()];

        if (!profiles.length) {
          setUsers([]);
          return;
        }

        const userIds = profiles.map(
          (profile) => profile.id
        );

        // Retrieve public active identities.
        const {
          data: identities,
          error: identityError,
        } = await supabase
          .from("identity_keys")
          .select(`
            id,
            user_id,
            fingerprint,
            is_active
          `)
          .in("user_id", userIds)
          .eq("is_active", true);

        if (identityError) throw identityError;

        // Retrieve existing trust records.
        const {
          data: trustedRecords,
          error: trustError,
        } = await supabase
          .from("trusted_identities")
          .select(`
            id,
            trusted_user_id,
            identity_key_id,
            fingerprint,
            trust_level
          `)
          .eq("owner_user_id", currentUser.id)
          .in("trusted_user_id", userIds);

        if (trustError) throw trustError;

        const identityMap = new Map();

        for (const identity of identities || []) {
          if (!identityMap.has(identity.user_id)) {
            identityMap.set(
              identity.user_id,
              identity
            );
          }
        }

        const trustMap = new Map(
          (trustedRecords || []).map((record) => [
            record.trusted_user_id,
            record,
          ])
        );

        const registeredUsers = profiles
          .map((profile) => {
            const identity = identityMap.get(profile.id);

            if (!identity) return null;

            const trustRecord = trustMap.get(profile.id);

            const previouslyTrusted = !!trustRecord;

            const fingerprintMatches =
              previouslyTrusted &&
              trustRecord.fingerprint.toLowerCase() ===
                identity.fingerprint.toLowerCase();

            return {
              userId: profile.id,

              name:
                profile.display_name ||
                profile.username ||
                "Unnamed user",

              username: profile.username || "",

              identityKeyId: identity.id,
              fingerprint: identity.fingerprint,

              trustRecord: trustRecord || null,

              previouslyTrusted,
              fingerprintMatches,

              identityChanged:
                previouslyTrusted &&
                !fingerprintMatches,
            };
          })
          .filter(Boolean);

        setUsers(registeredUsers);

      } catch (err) {
        console.error(
          "[CipherChat][UserSearch] Search failed:",
          err
        );

        setError(
          err.message || "Could not search users."
        );
      } finally {
        setSearching(false);
      }
    },
    [currentUser, searchTerm]
  );

  /* ==========================================================
     SELECT USER
  ========================================================== */

  function selectUser(user) {
    setSelectedUser(user);

    setFirstContactAcknowledged(false);

    setExistingConnection(null);
    setExistingRequest(null);

    setSuccess(null);
    setError("");
    setStatusMessage("");
  }

  /* ==========================================================
     VERIFY AND REMEMBER FIRST-CONTACT IDENTITY
  ========================================================== */

  async function trustFirstContact(user) {
    // Existing contact: check the saved fingerprint.
    if (user.previouslyTrusted) {
      if (!user.fingerprintMatches) {
        throw new Error(
          "This user's identity has changed. Verify the new fingerprint independently before trusting it."
        );
      }

      return;
    }

    if (!firstContactAcknowledged) {
      throw new Error(
        "Confirm the first-contact identity warning before continuing."
      );
    }

    // Recheck the recipient's currently active identity.
    const {
      data: latestIdentity,
      error: identityError,
    } = await supabase
      .from("identity_keys")
      .select("id, user_id, fingerprint, is_active")
      .eq("user_id", user.userId)
      .eq("is_active", true)
      .maybeSingle();

    if (identityError) throw identityError;

    if (
      !latestIdentity ||
      latestIdentity.id !== user.identityKeyId ||
      latestIdentity.fingerprint !== user.fingerprint
    ) {
      throw new Error(
        "The recipient's identity changed during the search. Refresh and review the identity again."
      );
    }

    // Check whether a trust record has appeared since search.
    const {
      data: existingRecord,
      error: existingError,
    } = await supabase
      .from("trusted_identities")
      .select("id, fingerprint, identity_key_id")
      .eq("owner_user_id", currentUser.id)
      .eq("trusted_user_id", user.userId)
      .maybeSingle();

    if (existingError) throw existingError;

    if (existingRecord) {
      if (
        existingRecord.fingerprint.toLowerCase() !==
        user.fingerprint.toLowerCase()
      ) {
        throw new Error(
          "A previously saved trust record has a different fingerprint. Request blocked."
        );
      }

      return;
    }

    const { error: insertError } = await supabase
      .from("trusted_identities")
      .insert({
        owner_user_id: currentUser.id,
        trusted_user_id: user.userId,
        identity_key_id: user.identityKeyId,
        fingerprint: user.fingerprint,
        trust_level: "tofu",
      });

    if (insertError) {
      throw insertError;
    }

    const trustedUser = {
      ...user,
      previouslyTrusted: true,
      fingerprintMatches: true,
      identityChanged: false,
    };

    setSelectedUser(trustedUser);

    setUsers((previous) =>
      previous.map((item) =>
        item.userId === user.userId
          ? trustedUser
          : item
      )
    );
  }

  /* ==========================================================
     CHECK EXISTING EXCHANGES AND CONVERSATIONS
  ========================================================== */

  async function checkExistingConnection(user) {
    // Search in both directions.
    const [
      outgoingResult,
      incomingResult,
    ] = await Promise.all([
      supabase
        .from("key_exchanges")
        .select("id, status, created_at")
        .eq("initiator_user_id", currentUser.id)
        .eq("recipient_user_id", user.userId)
        .in("status", ["pending", "accepted"])
        .order("created_at", { ascending: false }),

      supabase
        .from("key_exchanges")
        .select("id, status, created_at")
        .eq("initiator_user_id", user.userId)
        .eq("recipient_user_id", currentUser.id)
        .in("status", ["pending", "accepted"])
        .order("created_at", { ascending: false }),
    ]);

    if (outgoingResult.error) {
      throw outgoingResult.error;
    }

    if (incomingResult.error) {
      throw incomingResult.error;
    }

    const exchanges = [
      ...(outgoingResult.data || []).map((item) => ({
        ...item,
        direction: "outgoing",
      })),

      ...(incomingResult.data || []).map((item) => ({
        ...item,
        direction: "incoming",
      })),
    ];

    // Accepted connection takes priority over pending requests.
    const acceptedExchange = exchanges
      .filter((item) => item.status === "accepted")
      .sort(
        (a, b) =>
          new Date(b.created_at).getTime() -
          new Date(a.created_at).getTime()
      )[0];

    if (acceptedExchange) {
      const conversationId =
        await findExistingConversation(
          currentUser.id,
          user.userId
        );

      if (!conversationId) {
        throw new Error(
          "An accepted exchange already exists, but no shared conversation was found."
        );
      }

      const connection = {
        exchangeId: acceptedExchange.id,
        conversationId,
        recipientName: user.name,
        recipientUsername: user.username,
      };

      setExistingConnection(connection);

      setStatusMessage(
        `You are already connected with ${user.name}. Your existing conversation is ready.`
      );

      return {
        type: "accepted",
        connection,
      };
    }

    // No accepted exchange. Check pending requests.
    const pendingRequest = exchanges
      .filter((item) => item.status === "pending")
      .sort(
        (a, b) =>
          new Date(b.created_at).getTime() -
          new Date(a.created_at).getTime()
      )[0];

    if (pendingRequest) {
      const request = {
        exchangeId: pendingRequest.id,
        direction: pendingRequest.direction,
        recipientName: user.name,
      };

      setExistingRequest(request);

      if (request.direction === "outgoing") {
        setStatusMessage(
          `Your request to ${user.name} is already pending.`
        );
      } else {
        setStatusMessage(
          `${user.name} has already sent you a request. Open Incoming Requests to review it.`
        );
      }

      return {
        type: "pending",
        request,
      };
    }

    return {
      type: "none",
    };
  }

  /* ==========================================================
     SEND CHAT REQUEST
  ========================================================== */

  async function initiateExchange() {
    if (!selectedUser || !currentUser) {
      setError("Select a recipient first.");
      return;
    }

    if (selectedUser.identityChanged) {
      setError(
        "This contact's fingerprint has changed. The request is blocked."
      );
      return;
    }

    setCreatingOffer(true);
    setError("");
    setSuccess(null);
    setExistingConnection(null);
    setExistingRequest(null);
    setStatusMessage("");

    try {
      if (selectedUser.userId === currentUser.id) {
        throw new Error(
          "You cannot send a request to yourself."
        );
      }

      // First check whether the users are already connected.
      const connectionResult =
        await checkExistingConnection(selectedUser);

      if (connectionResult.type !== "none") {
        return;
      }

      // Only a genuinely new contact needs a new trust decision.
      await trustFirstContact(selectedUser);

      // Create the signed offer using the existing
      // cryptographic implementation.
      const result = await createKeyExchangeOffer({
        recipientUserId: selectedUser.userId,
        expectedRecipientFingerprint:
          selectedUser.fingerprint,
      });

      setSuccess({
        exchangeId: result.exchangeId,
        status: result.status,
        recipientName: selectedUser.name,
        recipientUsername: selectedUser.username,
        createdAt: result.createdAt,
        expiresAt: result.expiresAt,
      });

      setStatusMessage(
        `Chat request sent to ${selectedUser.name}.`
      );

    } catch (err) {
      console.error(
        "[CipherChat][Request] Creation failed:",
        err
      );

      setError(
        err.message || "Could not send chat request."
      );
    } finally {
      setCreatingOffer(false);
    }
  }

  /* ==========================================================
     LOGOUT
  ========================================================== */

  async function handleLogout() {
    const { error: logoutError } =
      await supabase.auth.signOut();

    if (logoutError) {
      setError(logoutError.message);
      return;
    }

    window.location.href = "/login";
  }

  /* ==========================================================
     UI
  ========================================================== */

  return (
    <main className="min-h-screen bg-slate-50 px-4 py-10 text-slate-900 sm:px-8">
      <div className="mx-auto max-w-5xl">

        {/* HEADER */}

        <header className="mb-8 flex flex-wrap items-center justify-between gap-4">
          <div>
            <span className="rounded-full bg-indigo-50 px-3 py-1 text-xs font-semibold text-indigo-700">
              CipherChat · Contacts
            </span>

            <h1 className="mt-4 text-3xl font-bold tracking-tight">
              Find People
            </h1>

            <p className="mt-2 text-sm text-slate-500">
              Search for registered users and start a secure conversation.
            </p>
          </div>

          <div className="flex flex-wrap gap-2">
            <button
              onClick={() =>
                (window.location.href = "/incoming-requests")
              }
              className="rounded-xl border border-slate-200 bg-white px-4 py-2 text-sm font-semibold hover:bg-slate-100"
            >
              Incoming requests
            </button>

            <button
              onClick={handleLogout}
              className="rounded-xl border border-slate-200 bg-white px-4 py-2 text-sm font-semibold hover:bg-slate-100"
            >
              Sign out
            </button>
          </div>
        </header>

        {/* CURRENT USER */}

        <section className="mb-6 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
          <p className="text-xs font-semibold uppercase tracking-wide text-slate-400">
            Signed in as
          </p>

          <p className="mt-2 font-semibold">
            {loadingUser
              ? "Checking session..."
              : currentUser?.email || "Not signed in"}
          </p>

          <p className="mt-1 break-all text-xs text-slate-400">
            User ID: {currentUser?.id || "Unavailable"}
          </p>
        </section>

        {/* USER SEARCH */}

        <section className="rounded-2xl border border-slate-200 bg-white p-6 shadow-sm">
          <h2 className="text-lg font-bold">
            Search CipherChat users
          </h2>

          <p className="mt-2 text-sm leading-6 text-slate-500">
            Search using a username, display name or exact user ID.
            Only users with active registered cryptographic identities
            are displayed.
          </p>

          <form
            onSubmit={searchUsers}
            className="mt-5 flex flex-col gap-3 sm:flex-row"
          >
            <input
              type="search"
              value={searchTerm}
              onChange={(event) =>
                setSearchTerm(event.target.value)
              }
              placeholder="Search username, name or UUID..."
              maxLength={100}
              disabled={loadingUser || searching || creatingOffer}
              className="min-w-0 flex-1 rounded-xl border border-slate-200 px-4 py-3 text-sm outline-none focus:border-indigo-500 focus:ring-2 focus:ring-indigo-100 disabled:opacity-50"
            />

            <button
              type="submit"
              disabled={
                loadingUser ||
                searching ||
                creatingOffer ||
                searchTerm.trim().length < 2
              }
              className="rounded-xl bg-indigo-600 px-6 py-3 text-sm font-semibold text-white hover:bg-indigo-700 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {searching ? "Searching..." : "Search users"}
            </button>
          </form>

          {/* SEARCH RESULTS */}

          {users.length > 0 && (
            <div className="mt-7">
              <div className="mb-4 flex items-center justify-between">
                <h3 className="font-bold">
                  Search results
                </h3>

                <span className="text-xs text-slate-400">
                  {users.length} registered user(s)
                </span>
              </div>

              <div className="space-y-3">
                {users.map((user) => {
                  const selected =
                    selectedUser?.userId === user.userId;

                  return (
                    <button
                      type="button"
                      key={user.userId}
                      onClick={() => selectUser(user)}
                      disabled={creatingOffer}
                      className={`flex w-full items-center gap-4 rounded-xl border p-4 text-left transition ${
                        selected
                          ? "border-indigo-400 bg-indigo-50"
                          : "border-slate-200 bg-white hover:bg-slate-50"
                      }`}
                    >
                      <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-full bg-indigo-100 text-lg font-bold text-indigo-700">
                        {user.name.charAt(0).toUpperCase()}
                      </div>

                      <div className="min-w-0 flex-1">
                        <p className="truncate font-semibold">
                          {user.name}
                        </p>

                        <p className="mt-1 truncate text-sm text-slate-500">
                          {user.username
                            ? `@${user.username}`
                            : "No username"}
                        </p>
                      </div>

                      {user.identityChanged ? (
                        <span className="rounded-full bg-red-100 px-3 py-1 text-xs font-semibold text-red-700">
                          Key changed
                        </span>
                      ) : user.previouslyTrusted ? (
                        <span className="rounded-full bg-emerald-100 px-3 py-1 text-xs font-semibold text-emerald-700">
                          Trusted
                        </span>
                      ) : (
                        <span className="rounded-full bg-amber-100 px-3 py-1 text-xs font-semibold text-amber-700">
                          New contact
                        </span>
                      )}
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          {!searching &&
            users.length === 0 &&
            searchTerm.trim().length >= 2 && (
              <p className="mt-6 rounded-xl bg-slate-50 p-5 text-center text-sm text-slate-500">
                No registered users with active identities were found.
              </p>
            )}
        </section>

        {/* SELECTED USER */}

        {selectedUser && (
          <section className="mt-6 rounded-2xl border border-slate-200 bg-white p-6 shadow-sm">
            <h2 className="text-lg font-bold">
              {selectedUser.name}
            </h2>

            <p className="mt-1 text-sm text-slate-500">
              {selectedUser.username
                ? `@${selectedUser.username}`
                : "CipherChat user"}
            </p>

            <div className="mt-5 rounded-xl bg-slate-50 p-4">
              <p className="text-xs font-semibold uppercase text-slate-400">
                Public identity fingerprint
              </p>

              <p className="mt-2 break-all font-mono text-xs leading-6 text-slate-700">
                {selectedUser.fingerprint}
              </p>
            </div>

            {/* IDENTITY CHANGE WARNING */}

            {selectedUser.identityChanged && (
              <div className="mt-5 rounded-xl border border-red-200 bg-red-50 p-4">
                <h3 className="font-bold text-red-800">
                  <span aria-hidden="true">⚠ </span>
                  Identity change detected
                </h3>

                <p className="mt-2 text-sm leading-6 text-red-700">
                  This fingerprint differs from the one you previously
                  trusted. CipherChat blocks new requests until the
                  changed identity has been independently verified.
                </p>
              </div>
            )}

            {/* FIRST CONTACT */}

            {!selectedUser.previouslyTrusted &&
              !selectedUser.identityChanged && (
                <div className="mt-5 rounded-xl border border-amber-200 bg-amber-50 p-4">
                  <h3 className="font-bold text-amber-900">
                    First-time contact
                  </h3>

                  <p className="mt-2 text-sm leading-6 text-amber-900">
                    This is your first connection with this user.
                    The fingerprint comes from the registered public
                    identity in Supabase. That alone does not
                    independently prove the person's identity.
                  </p>

                  <p className="mt-2 text-sm leading-6 text-amber-900">
                    For stronger protection, compare this fingerprint
                    with Bob through an independent trusted channel
                    or a QR-code verification process.
                  </p>

                  <label className="mt-4 flex items-start gap-3 text-sm text-amber-950">
                    <input
                      type="checkbox"
                      checked={firstContactAcknowledged}
                      onChange={(event) =>
                        setFirstContactAcknowledged(
                          event.target.checked
                        )
                      }
                      disabled={creatingOffer}
                      className="mt-1 h-4 w-4 shrink-0 accent-amber-700"
                    />

                    <span>
                      I understand this is a first contact and choose
                      to pin this public identity for future
                      fingerprint change detection.
                    </span>
                  </label>
                </div>
              )}

            {/* TRUSTED CONTACT */}

            {selectedUser.previouslyTrusted &&
              selectedUser.fingerprintMatches && (
                <div className="mt-5 rounded-xl border border-emerald-200 bg-emerald-50 p-4">
                  <h3 className="font-bold text-emerald-900">
                    <span aria-hidden="true">✓ </span>
                    Previously trusted identity
                  </h3>

                  <p className="mt-2 text-sm text-emerald-800">
                    This public fingerprint matches your saved
                    trust record.
                  </p>
                </div>
              )}

            {/* SEND REQUEST */}

            <div className="mt-6 border-t border-slate-100 pt-5">
              <button
                onClick={initiateExchange}
                disabled={
                  creatingOffer ||
                  selectedUser.identityChanged ||
                  (
                    !selectedUser.previouslyTrusted &&
                    !firstContactAcknowledged
                  )
                }
                className="w-full rounded-xl bg-indigo-600 px-5 py-3 text-sm font-semibold text-white transition hover:bg-indigo-700 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {creatingOffer
                  ? "Processing..."
                  : selectedUser.previouslyTrusted
                    ? "Send chat request"
                    : "Trust identity and send request"}
              </button>
            </div>
          </section>
        )}

        {/* EXISTING CONNECTION */}

        {existingConnection && (
          <section className="mt-6 rounded-2xl border border-emerald-200 bg-emerald-50 p-6">
            <div className="flex items-center gap-2">
              <span className="text-xl text-emerald-700">
                ✓
              </span>

              <h2 className="text-lg font-bold text-emerald-900">
                Already securely connected
              </h2>
            </div>

            <p className="mt-3 text-sm leading-6 text-emerald-800">
              You already have an accepted key exchange with{" "}
              <strong>
                {existingConnection.recipientName}
              </strong>.
              CipherChat found your existing conversation.
              No duplicate request or conversation was created.
            </p>

            <p className="mt-4 text-xs font-semibold text-emerald-700">
              Existing conversation ID
            </p>

            <p className="mt-1 break-all font-mono text-xs text-emerald-800">
              {existingConnection.conversationId}
            </p>

            <button
              onClick={() => {
                window.location.href = "/message-test";
              }}
              className="mt-5 rounded-xl bg-emerald-600 px-5 py-3 text-sm font-semibold text-white hover:bg-emerald-700"
            >
              Open existing conversation
            </button>
          </section>
        )}

        {/* EXISTING PENDING REQUEST */}

        {existingRequest && (
          <section className="mt-6 rounded-2xl border border-amber-200 bg-amber-50 p-6">
            <h2 className="font-bold text-amber-900">
              Request already exists
            </h2>

            <p className="mt-3 text-sm text-amber-900">
              {existingRequest.direction === "outgoing"
                ? `Your request to ${existingRequest.recipientName} is waiting for acceptance.`
                : `${existingRequest.recipientName} has already sent you a request.`}
            </p>

            <p className="mt-3 break-all font-mono text-xs text-amber-800">
              Exchange ID: {existingRequest.exchangeId}
            </p>

            {existingRequest.direction === "incoming" && (
              <button
                onClick={() => {
                  window.location.href = "/incoming-requests";
                }}
                className="mt-5 rounded-xl bg-amber-600 px-5 py-3 text-sm font-semibold text-white hover:bg-amber-700"
              >
                Review incoming request
              </button>
            )}
          </section>
        )}

        {/* SUCCESS */}

        {success && (
          <section className="mt-6 rounded-2xl border border-emerald-200 bg-emerald-50 p-6">
            <h2 className="text-lg font-bold text-emerald-900">
              Chat request sent successfully
            </h2>

            <p className="mt-3 text-sm text-emerald-800">
              Your signed key-exchange offer has been sent to{" "}
              <strong>{success.recipientName}</strong>.
              They can now review it under Incoming Requests.
            </p>

            <p className="mt-4 text-xs font-semibold text-emerald-700">
              Request status: {success.status}
            </p>

            <p className="mt-2 break-all font-mono text-xs text-emerald-800">
              Exchange ID: {success.exchangeId}
            </p>

            {success.expiresAt && (
              <p className="mt-2 text-xs text-emerald-700">
                Expires:{" "}
                {new Date(
                  success.expiresAt
                ).toLocaleString()}
              </p>
            )}

            <button
              onClick={() => {
                window.location.href = "/incoming-requests";
              }}
              className="mt-5 rounded-xl bg-emerald-600 px-5 py-3 text-sm font-semibold text-white hover:bg-emerald-700"
            >
              View requests
            </button>
          </section>
        )}

        {/* STATUS */}

        {statusMessage && (
          <section className="mt-6 rounded-xl border border-blue-200 bg-blue-50 p-4">
            <p className="text-sm text-blue-800">
              {statusMessage}
            </p>
          </section>
        )}

        {/* ERROR */}

        {error && (
          <section className="mt-6 rounded-xl border border-red-200 bg-red-50 p-4">
            <p className="text-sm font-semibold text-red-800">
              Operation failed
            </p>

            <p className="mt-2 break-words text-sm text-red-700">
              {error}
            </p>
          </section>
        )}

        {/* FOOTER */}

        <footer className="mt-10 text-center text-xs text-slate-400">
          CipherChat · Secure contact discovery and key exchange
        </footer>

      </div>
    </main>
  );
}
