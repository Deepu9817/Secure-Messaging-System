
import {
  useCallback,
  useEffect,
  useRef,
  useState,
} from "react";

import { supabase } from "@/lib/supabase";

import {
  verifyKeyExchangeResponse,
} from "@/lib/crypto/verify-response";

import {
  deriveBobSessionKey,
} from "@/lib/crypto/derive-bob-session";

import {
  sendMessage,
  getMessages,
  subscribeToMessages,
} from "@/lib/crypto/message-service";

/* ============================================================
   TEMPORARY TEST CONFIGURATION

   Alice: Brave
   Bob: Chrome

   These IDs are the existing test records.
   They will become dynamic when the final chat UI is built.
============================================================ */

const EXCHANGE_ID =
  "8ef1b25d-46fc-4584-8c68-a692630c2bca";

const CONVERSATION_ID =
  "cac74590-c761-45f9-a5a2-80c4769abcef";

const ALICE_ID =
  "aef9921d-8023-42a9-92ac-1603616b2a1a";

const BOB_ID =
  "fdd355e6-f4ae-4199-8afb-779d249d7782";

/* ============================================================
   PAGE
============================================================ */

export default function MessageTest() {
  const [currentUser, setCurrentUser] = useState(null);
  const [exchange, setExchange] = useState(null);
  const [userRole, setUserRole] = useState(null);

  const [loading, setLoading] = useState(true);
  const [deriving, setDeriving] = useState(false);
  const [sending, setSending] = useState(false);
  const [refreshing, setRefreshing] = useState(false);

  const [fingerprint, setFingerprint] = useState("");
  const [draft, setDraft] = useState("");

  const [keyReady, setKeyReady] = useState(false);
  const [messages, setMessages] = useState([]);

  const [messageLoading, setMessageLoading] = useState(false);
  const [realtimeStatus, setRealtimeStatus] =
    useState("Disconnected");

  const [status, setStatus] = useState("");
  const [error, setError] = useState("");

  // Session key is held in memory only.
  // It is not stored in Supabase or browser storage.
  const sessionKeyRef = useRef(null);

  const mountedRef = useRef(false);

  /* ==========================================================
     INITIALIZE USER, EXCHANGE AND CONVERSATION
  ========================================================== */

  const initialize = useCallback(async () => {
    setLoading(true);
    setError("");
    setStatus("");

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

      if (
        user.id !== ALICE_ID &&
        user.id !== BOB_ID
      ) {
        throw new Error(
          "This test conversation is only available to Alice and Bob."
        );
      }

      const role =
        user.id === ALICE_ID ? "alice" : "bob";

      // Load the accepted key exchange.
      const {
        data: exchangeRecord,
        error: exchangeError,
      } = await supabase
        .from("key_exchanges")
        .select(`
          id,
          initiator_user_id,
          recipient_user_id,
          initiator_fingerprint,
          recipient_fingerprint,
          status,
          created_at,
          completed_at
        `)
        .eq("id", EXCHANGE_ID)
        .maybeSingle();

      if (exchangeError) throw exchangeError;

      if (!exchangeRecord) {
        throw new Error(
          "The test key exchange could not be found."
        );
      }

      if (exchangeRecord.status !== "accepted") {
        throw new Error(
          "The key exchange has not been accepted."
        );
      }

      if (
        exchangeRecord.initiator_user_id !== ALICE_ID ||
        exchangeRecord.recipient_user_id !== BOB_ID
      ) {
        throw new Error(
          "The key exchange participants do not match the test configuration."
        );
      }

      // Verify that the test conversation has exactly Alice and Bob.
      const {
        data: members,
        error: membersError,
      } = await supabase
        .from("conversation_members")
        .select("user_id")
        .eq("conversation_id", CONVERSATION_ID);

      if (membersError) throw membersError;

      const memberIds = [
        ...new Set(
          (members || []).map((member) => member.user_id)
        ),
      ].sort();

      const expectedMemberIds = [
        ALICE_ID,
        BOB_ID,
      ].sort();

      if (
        memberIds.length !== 2 ||
        memberIds[0] !== expectedMemberIds[0] ||
        memberIds[1] !== expectedMemberIds[1]
      ) {
        throw new Error(
          "The test conversation does not contain exactly Alice and Bob."
        );
      }

      if (!mountedRef.current) return;

      setCurrentUser(user);
      setExchange(exchangeRecord);
      setUserRole(role);

      setStatus(
        `Authenticated as ${role === "alice" ? "Alice" : "Bob"}. Derive the session key to open encrypted messages.`
      );
    } catch (err) {
      if (mountedRef.current) {
        setError(
          err.message ||
            "Could not initialize the test conversation."
        );
      }
    } finally {
      if (mountedRef.current) {
        setLoading(false);
      }
    }
  }, []);

  /* ==========================================================
     INITIAL LOAD AND CLEANUP
  ========================================================== */

  useEffect(() => {
    mountedRef.current = true;

    initialize();

    return () => {
      mountedRef.current = false;
      sessionKeyRef.current = null;
    };
  }, [initialize]);

  /* ==========================================================
     LOAD VERIFIED AND DECRYPTED MESSAGE HISTORY
  ========================================================== */

  const loadMessagesWithKey = useCallback(async () => {
    const sessionKey = sessionKeyRef.current;

    if (!sessionKey) {
      throw new Error(
        "Derive the session key before loading messages."
      );
    }

    setMessageLoading(true);

    try {
      const verifiedMessages = await getMessages({
        sessionKey,
        conversationId: CONVERSATION_ID,
      });

      if (mountedRef.current) {
        setMessages(verifiedMessages);
      }

      return verifiedMessages;
    } finally {
      if (mountedRef.current) {
        setMessageLoading(false);
      }
    }
  }, []);

  /* ==========================================================
     DERIVE THE SESSION KEY
  ========================================================== */

  async function deriveSessionKey() {
    if (!currentUser || !userRole) {
      setError("Your authenticated account is not ready.");
      return;
    }

    setDeriving(true);
    setError("");
    setStatus("");
    setKeyReady(false);

    // Remove any previously held key before deriving again.
    sessionKeyRef.current = null;

    try {
      let result;

      if (userRole === "alice") {
        // Alice verifies Bob's signed response and derives her key.
        setStatus(
          "Alice is verifying Bob's signed response and deriving the session key..."
        );

        result = await verifyKeyExchangeResponse(
          EXCHANGE_ID
        );
      } else {
        // Bob must enter Alice's independently verified fingerprint.
        const expectedFingerprint = fingerprint.trim();

        if (!expectedFingerprint) {
          throw new Error(
            "Enter Alice's independently verified fingerprint."
          );
        }

        if (
          expectedFingerprint.toLowerCase() !==
          (
            exchange?.initiator_fingerprint || ""
          ).toLowerCase()
        ) {
          throw new Error(
            "Fingerprint mismatch. Do not derive the session key."
          );
        }

        setStatus(
          "Bob is verifying the exchange signatures and deriving the session key..."
        );

        result = await deriveBobSessionKey({
          exchangeId: EXCHANGE_ID,
          expectedInitiatorFingerprint:
            expectedFingerprint,
        });
      }

      if (!result?.success || !result?.sessionKey) {
        throw new Error(
          "Session-key derivation was not successful."
        );
      }

      // Keep the non-extractable AES key in memory only.
      sessionKeyRef.current = result.sessionKey;

      // Load and verify existing messages before enabling Realtime.
      setStatus(
        "Session key derived. Loading and verifying encrypted message history..."
      );

      await loadMessagesWithKey();

      if (!mountedRef.current) return;

      setKeyReady(true);

      setStatus(
        "Session key is ready. Encrypted messaging is enabled."
      );
    } catch (err) {
      sessionKeyRef.current = null;

      setKeyReady(false);

      setError(
        err.message ||
          "Could not derive the conversation session key."
      );

      setStatus("");
    } finally {
      if (mountedRef.current) {
        setDeriving(false);
      }
    }
  }

  /* ==========================================================
     REALTIME SUBSCRIPTION

     This effect starts only after the session key is ready.
     Each Realtime event causes a verified history refresh.
  ========================================================== */

  useEffect(() => {
    if (!keyReady || !sessionKeyRef.current) {
      setRealtimeStatus("Disconnected");
      return;
    }

    let active = true;

    setRealtimeStatus("Connecting...");

    let unsubscribe;

    try {
      unsubscribe = subscribeToMessages({
        sessionKey: sessionKeyRef.current,
        conversationId: CONVERSATION_ID,

        onMessages: (updatedMessages) => {
          if (!active) return;

          setMessages(updatedMessages);
          setError("");
        },

        onStatus: (subscriptionStatus) => {
          if (!active) return;

          if (subscriptionStatus === "SUBSCRIBED") {
            setRealtimeStatus("Connected");

            // Refresh after subscribing to cover messages
            // that arrived between the initial load and subscription.
            loadMessagesWithKey().catch((err) => {
              if (!active) return;

              setError(
                err.message ||
                  "Could not refresh messages after connecting."
              );
            });
          } else if (
            subscriptionStatus === "CHANNEL_ERROR" ||
            subscriptionStatus === "TIMED_OUT"
          ) {
            setRealtimeStatus("Connection error");
          } else if (
            subscriptionStatus === "CLOSED"
          ) {
            setRealtimeStatus("Disconnected");
          } else {
            setRealtimeStatus(subscriptionStatus);
          }
        },

        onError: (err) => {
          if (!active) return;

          console.error(
            "[CipherChat][Realtime] Subscription error:",
            err
          );

          setError(
            err.message ||
              "A Realtime message update could not be verified."
          );
        },
      });
    } catch (err) {
      setRealtimeStatus("Connection error");

      setError(
        err.message ||
          "Could not start the Realtime subscription."
      );
    }

    return () => {
      active = false;

      if (unsubscribe) {
        unsubscribe();
      }
    };
  }, [keyReady, loadMessagesWithKey]);

  /* ==========================================================
     MANUAL MESSAGE REFRESH
  ========================================================== */

  async function refreshMessages() {
    if (!keyReady) {
      setError(
        "Derive the session key before refreshing messages."
      );
      return;
    }

    setRefreshing(true);
    setError("");

    try {
      await loadMessagesWithKey();
    } catch (err) {
      setError(
        err.message ||
          "Could not refresh the conversation."
      );
    } finally {
      if (mountedRef.current) {
        setRefreshing(false);
      }
    }
  }

  /* ==========================================================
     SEND ENCRYPTED MESSAGE
  ========================================================== */

  async function handleSendMessage(event) {
    event.preventDefault();

    const plaintext = draft.trim();

    if (!plaintext) {
      setError("Enter a message before sending.");
      return;
    }

    if (!keyReady || !sessionKeyRef.current) {
      setError(
        "Derive the session key before sending messages."
      );
      return;
    }

    setSending(true);
    setError("");

    try {
      await sendMessage({
        sessionKey: sessionKeyRef.current,
        conversationId: CONVERSATION_ID,
        plaintext,
      });

      setDraft("");

      // Realtime will also trigger a refresh.
      // This immediate refresh keeps the sender's UI responsive.
      await loadMessagesWithKey();
    } catch (err) {
      setError(
        err.message ||
          "Could not send the encrypted message."
      );
    } finally {
      if (mountedRef.current) {
        setSending(false);
      }
    }
  }

  /* ==========================================================
     LOGOUT
  ========================================================== */

  async function handleLogout() {
    sessionKeyRef.current = null;

    setKeyReady(false);
    setMessages([]);

    const { error: logoutError } =
      await supabase.auth.signOut();

    if (logoutError) {
      setError(logoutError.message);
      return;
    }

    window.location.href = "/login";
  }

  /* ==========================================================
     HELPERS FOR DISPLAY
  ========================================================== */

  function formatMessageTime(timestamp) {
    if (!timestamp) return "";

    return new Date(timestamp).toLocaleTimeString(
      [],
      {
        hour: "2-digit",
        minute: "2-digit",
      }
    );
  }

  function getDisplayName(message) {
    if (message.sender_id === ALICE_ID) {
      return "Alice";
    }

    if (message.sender_id === BOB_ID) {
      return "Bob";
    }

    return "Unknown sender";
  }

  /* ==========================================================
     LOADING SCREEN
  ========================================================== */

  if (loading) {
    return (
      <main className="flex min-h-screen items-center justify-center bg-slate-50 px-4 text-slate-900">
        <div className="rounded-2xl border border-slate-200 bg-white p-8 text-center shadow-sm">
          <div className="mx-auto h-8 w-8 animate-spin rounded-full border-4 border-slate-200 border-t-indigo-600" />

          <p className="mt-4 text-sm font-medium text-slate-600">
            Loading secure conversation...
          </p>
        </div>
      </main>
    );
  }

  /* ============================================================
     MAIN UI
  ============================================================ */

  return (
    <main className="min-h-screen bg-slate-50 px-4 py-10 text-slate-900 sm:px-8">
      <div className="mx-auto max-w-5xl">

        {/* HEADER */}

        <header className="mb-8 flex flex-wrap items-center justify-between gap-4">
          <div>
            <span className="rounded-full bg-indigo-50 px-3 py-1 text-xs font-semibold text-indigo-700">
              CipherChat · Development
            </span>

            <h1 className="mt-4 text-3xl font-bold tracking-tight">
              Encrypted Messaging Test
            </h1>

            <p className="mt-2 text-sm text-slate-500">
              AES-256-GCM encryption, Ed25519 signatures,
              and Supabase Realtime.
            </p>
          </div>

          <div className="flex gap-2">
            <button
              onClick={refreshMessages}
              disabled={!keyReady || refreshing || messageLoading}
              className="rounded-xl border border-slate-200 bg-white px-4 py-2 text-sm font-semibold hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {refreshing || messageLoading
                ? "Refreshing..."
                : "Refresh messages"}
            </button>

            <button
              onClick={handleLogout}
              className="rounded-xl border border-slate-200 bg-white px-4 py-2 text-sm font-semibold hover:bg-slate-100"
            >
              Sign out
            </button>
          </div>
        </header>

        {/* ACCOUNT INFORMATION */}

        <section className="mb-6 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
          <p className="text-xs font-semibold uppercase tracking-wide text-slate-400">
            Authenticated account
          </p>

          <p className="mt-2 font-semibold">
            {currentUser?.email || "Unknown account"}
          </p>

          <p className="mt-1 break-all text-xs text-slate-400">
            User ID: {currentUser?.id}
          </p>

          <div className="mt-4 flex flex-wrap items-center gap-3">
            <span className="rounded-full bg-slate-100 px-3 py-1 text-xs font-semibold text-slate-700">
              Role: {userRole === "alice" ? "Alice" : "Bob"}
            </span>

            <span
              className={`rounded-full px-3 py-1 text-xs font-semibold ${
                keyReady
                  ? "bg-emerald-50 text-emerald-700"
                  : "bg-amber-50 text-amber-700"
              }`}
            >
              {keyReady
                ? "Session key ready"
                : "Session key not derived"}
            </span>
          </div>
        </section>

        {/* CONVERSATION INFORMATION */}

        <section className="mb-6 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
          <h2 className="font-bold">
            Test conversation
          </h2>

          <p className="mt-3 text-xs font-semibold uppercase tracking-wide text-slate-400">
            Conversation ID
          </p>

          <p className="mt-1 break-all font-mono text-xs text-slate-600">
            {CONVERSATION_ID}
          </p>

          <p className="mt-4 text-xs font-semibold uppercase tracking-wide text-slate-400">
            Exchange ID
          </p>

          <p className="mt-1 break-all font-mono text-xs text-slate-600">
            {EXCHANGE_ID}
          </p>

          {exchange && (
            <p className="mt-4 text-sm text-slate-500">
              Exchange status:{" "}
              <span className="font-semibold text-emerald-700">
                {exchange.status}
              </span>
            </p>
          )}
        </section>

        {/* KEY DERIVATION */}

        {!keyReady && (
          <section className="mb-6 rounded-2xl border border-indigo-100 bg-white p-6 shadow-sm">
            <h2 className="text-lg font-bold">
              Derive conversation session key
            </h2>

            <p className="mt-2 text-sm leading-6 text-slate-500">
              Each participant independently derives the same
              AES-256-GCM session key using the accepted
              X25519 key exchange.
            </p>

            {userRole === "bob" && (
              <div className="mt-5">
                <p className="text-xs font-semibold uppercase tracking-wide text-slate-400">
                  Alice's registered fingerprint
                </p>

                <p className="mt-2 break-all rounded-xl bg-slate-50 p-3 font-mono text-xs leading-6 text-slate-700">
                  {exchange?.initiator_fingerprint}
                </p>

                <label
                  htmlFor="alice-fingerprint"
                  className="mb-2 mt-5 block text-sm font-semibold"
                >
                  Alice's independently verified fingerprint
                </label>

                <textarea
                  id="alice-fingerprint"
                  value={fingerprint}
                  onChange={(event) => {
                    setFingerprint(event.target.value);
                    setError("");
                  }}
                  rows={3}
                  placeholder="Enter the fingerprint verified through a separate trusted channel"
                  disabled={deriving}
                  className="w-full resize-none rounded-xl border border-slate-200 bg-white px-4 py-3 font-mono text-xs outline-none focus:border-indigo-500 focus:ring-2 focus:ring-indigo-100 disabled:opacity-50"
                />
              </div>
            )}

            {userRole === "alice" && (
              <p className="mt-5 rounded-xl bg-slate-50 p-4 text-sm leading-6 text-slate-600">
                Alice will verify Bob's signed response,
                verify the exchange identity records, and
                derive her session key locally.
              </p>
            )}

            <button
              onClick={deriveSessionKey}
              disabled={
                deriving ||
                (
                  userRole === "bob" &&
                  !fingerprint.trim()
                )
              }
              className="mt-6 w-full rounded-xl bg-indigo-600 px-5 py-3 text-sm font-semibold text-white transition hover:bg-indigo-700 disabled:cursor-not-allowed disabled:opacity-50 sm:w-auto"
            >
              {deriving
                ? "Verifying and deriving..."
                : "Verify exchange and derive session key"}
            </button>
          </section>
        )}

        {/* REALTIME STATUS */}

        <section className="mb-6 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="font-bold">
                Live connection
              </h2>

              <p className="mt-1 text-sm text-slate-500">
                Automatically receive new messages in this conversation.
              </p>
            </div>

            <span className="flex items-center gap-2 text-sm font-semibold">
              <span
                className={`h-2.5 w-2.5 rounded-full ${
                  realtimeStatus === "Connected"
                    ? "bg-emerald-500"
                    : realtimeStatus === "Connection error"
                      ? "bg-red-500"
                      : "bg-amber-500"
                }`}
              />

              {realtimeStatus}
            </span>
          </div>
        </section>

        {/* MESSAGES */}

        <section className="overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-sm">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-100 p-5">
            <div>
              <h2 className="text-lg font-bold">
                Messages
              </h2>

              <p className="mt-1 text-sm text-slate-500">
                {messages.length} verified message(s)
              </p>
            </div>

            {keyReady && (
              <span className="rounded-full bg-emerald-50 px-3 py-1 text-xs font-semibold text-emerald-700">
                End-to-end encrypted
              </span>
            )}
          </div>

          {!keyReady ? (
            <div className="p-10 text-center">
              <p className="text-sm text-slate-500">
                Derive the session key to view and send messages.
              </p>
            </div>
          ) : (
            <>
              <div className="max-h-[520px] min-h-[260px] space-y-4 overflow-y-auto bg-slate-50 p-4 sm:p-6">
                {messageLoading && messages.length === 0 && (
                  <p className="py-8 text-center text-sm text-slate-500">
                    Loading and verifying messages...
                  </p>
                )}

                {!messageLoading && messages.length === 0 && (
                  <div className="py-12 text-center">
                    <h3 className="font-semibold text-slate-700">
                      No messages yet
                    </h3>

                    <p className="mt-2 text-sm text-slate-500">
                      Send the first encrypted message.
                    </p>
                  </div>
                )}

                {messages.map((message) => {
                  const ownMessage =
                    message.sender_id === currentUser?.id;

                  return (
                    <div
                      key={message.id}
                      className={`flex ${
                        ownMessage
                          ? "justify-end"
                          : "justify-start"
                      }`}
                    >
                      <article
                        className={`max-w-[85%] rounded-2xl px-4 py-3 shadow-sm sm:max-w-[75%] ${
                          ownMessage
                            ? "rounded-br-md bg-indigo-600 text-white"
                            : "rounded-bl-md border border-slate-200 bg-white text-slate-900"
                        }`}
                      >
                        <div className="mb-2 flex flex-wrap items-center justify-between gap-x-4 gap-y-1">
                          <span
                            className={`text-xs font-bold ${
                              ownMessage
                                ? "text-indigo-100"
                                : "text-slate-500"
                            }`}
                          >
                            {ownMessage
                              ? "You"
                              : getDisplayName(message)}
                          </span>

                          <span
                            className={`text-[11px] ${
                              ownMessage
                                ? "text-indigo-200"
                                : "text-slate-400"
                            }`}
                          >
                            {formatMessageTime(
                              message.created_at
                            )}
                          </span>
                        </div>

                        <p className="whitespace-pre-wrap break-words text-sm leading-6">
                          {message.plaintext}
                        </p>

                        <div
                          className={`mt-3 flex flex-wrap items-center gap-2 text-[10px] ${
                            ownMessage
                              ? "text-indigo-200"
                              : "text-slate-400"
                          }`}
                        >
                          <span>
                            {message.signatureVerified
                              ? "Signature verified"
                              : "Signature not verified"}
                          </span>

                          {message.sequence_number !== null &&
                            message.sequence_number !== undefined && (
                              <span>
                                · #{message.sequence_number}
                              </span>
                            )}
                        </div>
                      </article>
                    </div>
                  );
                })}
              </div>

              {/* MESSAGE COMPOSER */}

              <form
                onSubmit={handleSendMessage}
                className="border-t border-slate-100 bg-white p-4 sm:p-5"
              >
                <label
                  htmlFor="message-draft"
                  className="mb-2 block text-sm font-semibold"
                >
                  Write an encrypted message
                </label>

                <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
                  <textarea
                    id="message-draft"
                    value={draft}
                    onChange={(event) => {
                      setDraft(event.target.value);
                      setError("");
                    }}
                    rows={2}
                    maxLength={5000}
                    placeholder="Type your message..."
                    disabled={!keyReady || sending}
                    className="min-h-[52px] flex-1 resize-y rounded-xl border border-slate-200 px-4 py-3 text-sm outline-none transition focus:border-indigo-500 focus:ring-2 focus:ring-indigo-100 disabled:bg-slate-50"
                  />

                  <button
                    type="submit"
                    disabled={
                      !keyReady ||
                      sending ||
                      !draft.trim()
                    }
                    className="rounded-xl bg-indigo-600 px-6 py-3 text-sm font-semibold text-white transition hover:bg-indigo-700 disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    {sending
                      ? "Sending..."
                      : "Send message"}
                  </button>
                </div>

                <p className="mt-3 text-xs text-slate-400">
                  Messages are encrypted in this browser before
                  being stored. Supabase stores ciphertext,
                  nonce, signature, and message metadata.
                </p>
              </form>
            </>
          )}
        </section>

        {/* CURRENT STATUS */}

        {status && (
          <section className="mt-6 rounded-xl border border-blue-200 bg-blue-50 p-4">
            <p className="text-sm font-semibold text-blue-900">
              Status
            </p>

            <p className="mt-2 break-words text-sm text-blue-800">
              {status}
            </p>
          </section>
        )}

        {/* ERRORS */}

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
          CipherChat · End-to-end encrypted messaging test
        </footer>
      </div>
    </main>
  );
}
