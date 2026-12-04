import {
  useCallback,
  useEffect,
  useRef,
  useState,
} from "react";
import Link from "next/link";
import { useRouter } from "next/router";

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

import {
  getAcceptedExchangeForPeer,
} from "@/lib/messaging/conversations";

export default function ConversationPage() {
  const router = useRouter();
  const conversationId =
    typeof router.query.conversationId === "string"
      ? router.query.conversationId
      : null;

  const [currentUser, setCurrentUser] = useState(null);
  const [peer, setPeer] = useState(null);
  const [trust, setTrust] = useState(null);
  const [exchange, setExchange] = useState(null);

  const [messages, setMessages] = useState([]);
  const [draft, setDraft] = useState("");

  const [initializing, setInitializing] = useState(true);
  const [keyReady, setKeyReady] = useState(false);
  const [sending, setSending] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [realtimeStatus, setRealtimeStatus] = useState("Disconnected");
  const [status, setStatus] = useState("Preparing secure conversation...");
  const [error, setError] = useState("");

  const sessionKeyRef = useRef(null);
  const mountedRef = useRef(false);
  const activeConversationRef = useRef(null);

  const loadMessages = useCallback(async () => {
    if (!sessionKeyRef.current || !conversationId) {
      throw new Error("The conversation session key is not ready.");
    }

    const verifiedMessages = await getMessages({
      sessionKey: sessionKeyRef.current,
      conversationId,
    });

    if (mountedRef.current) {
      setMessages(verifiedMessages);
    }

    return verifiedMessages;
  }, [conversationId]);

  /* ==========================================================
     AUTH, MEMBERSHIP, EXCHANGE AND TRUST CHECKS
  ========================================================== */

  useEffect(() => {
    if (!router.isReady || !conversationId) return;

    let cancelled = false;
    mountedRef.current = true;

    async function initializeConversation() {
      if (activeConversationRef.current === conversationId) return;
      activeConversationRef.current = conversationId;

      setInitializing(true);
      setKeyReady(false);
      setMessages([]);
      setPeer(null);
      setTrust(null);
      setExchange(null);
      setError("");
      setStatus("Checking conversation access...");
      sessionKeyRef.current = null;

      try {
        const {
          data: { user },
          error: authError,
        } = await supabase.auth.getUser();

        if (authError) throw authError;
        if (!user) {
          router.replace("/login");
          return;
        }

        // Confirm current user is a participant.
        const {
          data: ownMembership,
          error: ownMembershipError,
        } = await supabase
          .from("conversation_members")
          .select("conversation_id, user_id")
          .eq("conversation_id", conversationId)
          .eq("user_id", user.id)
          .maybeSingle();

        if (ownMembershipError) throw ownMembershipError;
        if (!ownMembership) {
          throw new Error(
            "You are not a member of this conversation."
          );
        }

        const {
          data: members,
          error: membersError,
        } = await supabase
          .from("conversation_members")
          .select("user_id")
          .eq("conversation_id", conversationId);

        if (membersError) throw membersError;

        const memberIds = [
          ...new Set((members || []).map((item) => item.user_id)),
        ];

        if (memberIds.length !== 2 || !memberIds.includes(user.id)) {
          throw new Error(
            "This route supports direct conversations with exactly two members."
          );
        }

        const peerId = memberIds.find((id) => id !== user.id);

        const [profileResult, exchangeRecord] = await Promise.all([
          supabase
            .from("profiles")
            .select("id, username, display_name")
            .eq("id", peerId)
            .maybeSingle(),
          getAcceptedExchangeForPeer(user.id, peerId),
        ]);

        if (profileResult.error) throw profileResult.error;
        if (!profileResult.data) {
          throw new Error("The other participant's profile was not found.");
        }
        if (!exchangeRecord) {
          throw new Error(
            "There is no accepted key exchange for this conversation."
          );
        }

        const {
          data: trustedIdentity,
          error: trustError,
        } = await supabase
          .from("trusted_identities")
          .select(
            "trusted_user_id, identity_key_id, fingerprint, trust_level, updated_at"
          )
          .eq("owner_user_id", user.id)
          .eq("trusted_user_id", peerId)
          .maybeSingle();

        if (trustError) throw trustError;
        if (!trustedIdentity) {
          throw new Error(
            "This contact has no saved identity trust record. Review the contact in the key-exchange page before opening the chat."
          );
        }

        const isInitiator =
          exchangeRecord.initiator_user_id === user.id;

        const expectedPeerFingerprint = isInitiator
          ? exchangeRecord.recipient_fingerprint
          : exchangeRecord.initiator_fingerprint;

        const expectedPeerIdentityKeyId = isInitiator
          ? exchangeRecord.recipient_identity_key_id
          : exchangeRecord.initiator_identity_key_id;

        if (
          trustedIdentity.fingerprint !== expectedPeerFingerprint ||
          trustedIdentity.identity_key_id !== expectedPeerIdentityKeyId
        ) {
          throw new Error(
            "The saved contact fingerprint or identity key no longer matches this exchange. Stop and verify the contact again."
          );
        }

        if (cancelled) return;

        setCurrentUser(user);
        setPeer({
          id: peerId,
          name:
            profileResult.data.display_name ||
            profileResult.data.username ||
            "CipherChat contact",
          username: profileResult.data.username || "",
        });
        setTrust(trustedIdentity);
        setExchange(exchangeRecord);
        setStatus("Verifying the key exchange and deriving your session key...");

        // Each side derives the same key independently.
        const result = isInitiator
          ? await verifyKeyExchangeResponse(exchangeRecord.id)
          : await deriveBobSessionKey({
              exchangeId: exchangeRecord.id,
              expectedInitiatorFingerprint: trustedIdentity.fingerprint,
            });

        if (!result?.success || !result?.sessionKey) {
          throw new Error("Session-key derivation failed.");
        }

        if (cancelled) return;

        sessionKeyRef.current = result.sessionKey;

        setStatus("Session key derived. Verifying encrypted message history...");

        const verifiedMessages = await getMessages({
          sessionKey: result.sessionKey,
          conversationId,
        });

        if (cancelled) return;

        setMessages(verifiedMessages);
        setKeyReady(true);
        setStatus("Secure conversation ready.");
      } catch (err) {
        if (!cancelled) {
          sessionKeyRef.current = null;
          setKeyReady(false);
          setError(err.message || "Could not open this conversation.");
          setStatus("");
        }
      } finally {
        if (!cancelled) setInitializing(false);
      }
    }

    initializeConversation();

    return () => {
      cancelled = true;
      sessionKeyRef.current = null;
      mountedRef.current = false;
      activeConversationRef.current = null;
    };
  }, [router, router.isReady, conversationId]);

  /* ==========================================================
     REALTIME SUBSCRIPTION
  ========================================================== */

  useEffect(() => {
    if (!keyReady || !conversationId || !sessionKeyRef.current) {
      setRealtimeStatus("Disconnected");
      return;
    }

    let active = true;
    setRealtimeStatus("Connecting...");

    const unsubscribe = subscribeToMessages({
      sessionKey: sessionKeyRef.current,
      conversationId,
      onMessages: (updatedMessages) => {
        if (!active) return;
        setMessages(updatedMessages);
        setError("");
      },
      onStatus: (subscriptionStatus) => {
        if (!active) return;

        if (subscriptionStatus === "SUBSCRIBED") {
          setRealtimeStatus("Connected");
          loadMessages().catch((err) => {
            if (active) setError(err.message);
          });
        } else if (
          subscriptionStatus === "CHANNEL_ERROR" ||
          subscriptionStatus === "TIMED_OUT"
        ) {
          setRealtimeStatus("Connection error");
        } else if (subscriptionStatus === "CLOSED") {
          setRealtimeStatus("Disconnected");
        } else {
          setRealtimeStatus(subscriptionStatus);
        }
      },
      onError: (err) => {
        if (!active) return;
        setError(
          err.message || "A live message update could not be verified."
        );
      },
    });

    return () => {
      active = false;
      unsubscribe?.();
    };
  }, [keyReady, conversationId, loadMessages]);

  /* ==========================================================
     SEND / REFRESH / LOGOUT
  ========================================================== */

  async function handleSend(event) {
    event.preventDefault();
    const plaintext = draft.trim();

    if (!plaintext) return;
    if (!sessionKeyRef.current || !keyReady) {
      setError("The secure session is not ready yet.");
      return;
    }

    setSending(true);
    setError("");

    try {
      await sendMessage({
        sessionKey: sessionKeyRef.current,
        conversationId,
        plaintext,
      });
      setDraft("");
      await loadMessages();
    } catch (err) {
      setError(err.message || "Could not send your message.");
    } finally {
      if (mountedRef.current) setSending(false);
    }
  }

  async function handleRefresh() {
    setRefreshing(true);
    setError("");
    try {
      await loadMessages();
    } catch (err) {
      setError(err.message || "Could not refresh messages.");
    } finally {
      setRefreshing(false);
    }
  }

  async function handleLogout() {
    sessionKeyRef.current = null;
    setKeyReady(false);

    const { error: logoutError } = await supabase.auth.signOut();
    if (logoutError) {
      setError(logoutError.message);
      return;
    }

    router.replace("/login");
  }

  function formatTime(value) {
    if (!value) return "";
    return new Date(value).toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
    });
  }

  if (!router.isReady || initializing) {
    return (
      <main className="flex min-h-screen items-center justify-center bg-slate-50 px-4 text-slate-900">
        <div className="rounded-2xl border border-slate-200 bg-white p-8 text-center shadow-sm">
          <div className="mx-auto h-8 w-8 animate-spin rounded-full border-4 border-slate-200 border-t-indigo-600" />
          <p className="mt-4 text-sm font-medium text-slate-600">
            {status || "Opening secure conversation..."}
          </p>
        </div>
      </main>
    );
  }

  return (
    <main className="min-h-screen bg-slate-50 px-4 py-6 text-slate-900 sm:px-8">
      <div className="mx-auto flex min-h-[calc(100vh-3rem)] max-w-5xl flex-col">
        <header className="mb-5 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <Link
              href="/chats"
              aria-label="Back to conversations"
              className="flex h-10 w-10 items-center justify-center rounded-xl border border-slate-200 bg-white text-lg hover:bg-slate-100"
            >
              ←
            </Link>
            <div>
              <p className="text-xs font-semibold uppercase tracking-wide text-indigo-600">
                CipherChat
              </p>
              <h1 className="text-xl font-bold">
                {peer?.name || "Secure conversation"}
              </h1>
              {peer?.username && (
                <p className="text-xs text-slate-500">@{peer.username}</p>
              )}
            </div>
          </div>

          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={handleRefresh}
              disabled={!keyReady || refreshing}
              className="rounded-xl border border-slate-200 bg-white px-4 py-2 text-sm font-semibold hover:bg-slate-100 disabled:opacity-50"
            >
              {refreshing ? "Refreshing..." : "Refresh"}
            </button>
            <button
              type="button"
              onClick={handleLogout}
              className="rounded-xl border border-slate-200 bg-white px-4 py-2 text-sm font-semibold hover:bg-slate-100"
            >
              Sign out
            </button>
          </div>
        </header>

        <section className="mb-4 rounded-2xl border border-slate-200 bg-white p-4 shadow-sm">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <p className="text-sm font-semibold">
                {keyReady ? "End-to-end encryption active" : "Establishing secure session"}
              </p>
              <p className="mt-1 text-xs text-slate-500">
                {trust?.trust_level === "verified"
                  ? "Peer identity is marked verified."
                  : trust?.trust_level === "tofu"
                    ? "Peer identity is pinned using TOFU. First-contact authenticity is not independently guaranteed."
                    : "Checking saved peer identity."}
              </p>
            </div>
            <span className="flex items-center gap-2 text-xs font-semibold text-slate-600">
              <span className={`h-2.5 w-2.5 rounded-full ${realtimeStatus === "Connected" ? "bg-emerald-500" : realtimeStatus === "Connection error" ? "bg-red-500" : "bg-amber-500"}`} />
              Realtime: {realtimeStatus}
            </span>
          </div>
        </section>

        {error && (
          <section className="mb-4 rounded-xl border border-red-200 bg-red-50 p-4">
            <p className="text-sm font-semibold text-red-800">Unable to open or use this chat</p>
            <p className="mt-1 break-words text-sm text-red-700">{error}</p>
            <Link href="/exchange-test" className="mt-3 inline-block text-sm font-semibold text-red-800 underline">
              Review key exchange and identity trust
            </Link>
          </section>
        )}

        <section className="flex min-h-[560px] flex-1 flex-col overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-sm">
          <div className="border-b border-slate-100 px-5 py-4">
            <p className="text-sm font-bold">Messages</p>
            <p className="mt-1 text-xs text-slate-500">
              Conversation ID: <span className="font-mono">{conversationId}</span>
            </p>
          </div>

          <div className="flex-1 space-y-4 overflow-y-auto bg-slate-50 p-4 sm:p-6">
            {!keyReady ? (
              <div className="flex h-full min-h-[300px] items-center justify-center text-center">
                <p className="max-w-sm text-sm leading-6 text-slate-500">
                  {status || "Verifying identity and deriving the session key..."}
                </p>
              </div>
            ) : messages.length === 0 ? (
              <div className="flex h-full min-h-[300px] items-center justify-center text-center">
                <div>
                  <h2 className="font-semibold text-slate-700">No messages yet</h2>
                  <p className="mt-2 text-sm text-slate-500">Send the first encrypted message to start the conversation.</p>
                </div>
              </div>
            ) : (
              messages.map((message) => {
                const ownMessage = message.sender_id === currentUser?.id;

                return (
                  <div key={message.id} className={`flex ${ownMessage ? "justify-end" : "justify-start"}`}>
                    <article className={`max-w-[88%] rounded-2xl px-4 py-3 shadow-sm sm:max-w-[75%] ${ownMessage ? "rounded-br-md bg-indigo-600 text-white" : "rounded-bl-md border border-slate-200 bg-white text-slate-900"}`}>
                      <div className="mb-2 flex items-center justify-between gap-4">
                        <span className={`text-xs font-bold ${ownMessage ? "text-indigo-100" : "text-slate-500"}`}>
                          {ownMessage ? "You" : peer?.name || "Contact"}
                        </span>
                        <span className={`text-[11px] ${ownMessage ? "text-indigo-200" : "text-slate-400"}`}>
                          {formatTime(message.created_at)}
                        </span>
                      </div>
                      <p className="whitespace-pre-wrap break-words text-sm leading-6">
                        {message.plaintext}
                      </p>
                      <div className={`mt-3 flex flex-wrap gap-2 text-[10px] ${ownMessage ? "text-indigo-200" : "text-slate-400"}`}>
                        <span>{message.signatureVerified ? "Signature verified" : "Signature not verified"}</span>
                        {message.sequence_number !== null && message.sequence_number !== undefined && (
                          <span>· #{message.sequence_number}</span>
                        )}
                      </div>
                    </article>
                  </div>
                );
              })
            )}
          </div>

          <form onSubmit={handleSend} className="border-t border-slate-100 bg-white p-4 sm:p-5">
            <label htmlFor="chat-message" className="mb-2 block text-sm font-semibold">
              Message
            </label>
            <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
              <textarea
                id="chat-message"
                value={draft}
                onChange={(event) => setDraft(event.target.value)}
                rows={2}
                maxLength={5000}
                disabled={!keyReady || sending}
                placeholder={keyReady ? "Write an encrypted message..." : "Secure session is not ready"}
                className="min-h-[52px] flex-1 resize-y rounded-xl border border-slate-200 px-4 py-3 text-sm outline-none focus:border-indigo-500 focus:ring-2 focus:ring-indigo-100 disabled:bg-slate-50"
              />
              <button
                type="submit"
                disabled={!keyReady || sending || !draft.trim()}
                className="rounded-xl bg-indigo-600 px-6 py-3 text-sm font-semibold text-white hover:bg-indigo-700 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {sending ? "Sending..." : "Send"}
              </button>
            </div>
            <p className="mt-3 text-xs text-slate-400">
              Plaintext is encrypted and signed in this browser. Supabase receives ciphertext and public metadata only.
            </p>
          </form>
        </section>

        <p className="mt-4 text-center text-xs text-slate-400">
          {status}
        </p>
      </div>
    </main>
  );
}
