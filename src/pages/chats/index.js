import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/router";

import { supabase } from "@/lib/supabase";
import {
  getChatHomeData,
  getOrCreateDirectConversation,
} from "@/lib/messaging/conversations";

export default function ChatsPage() {
  const router = useRouter();

  const [user, setUser] = useState(null);
  const [conversations, setConversations] = useState([]);
  const [contacts, setContacts] = useState([]);
  const [incomingRequests, setIncomingRequests] = useState([]);
  const [outgoingRequests, setOutgoingRequests] = useState([]);
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(true);
  const [openingUserId, setOpeningUserId] = useState(null);
  const [error, setError] = useState("");

  const loadHome = useCallback(async () => {
    setLoading(true);
    setError("");

    try {
      const {
        data: { user: currentUser },
        error: authError,
      } = await supabase.auth.getUser();

      if (authError) throw authError;

      if (!currentUser) {
        router.replace("/login");
        return;
      }

      const home = await getChatHomeData(currentUser.id);

      setUser(currentUser);
      setConversations(home.conversations);
      setContacts(home.contacts);
      setIncomingRequests(home.incomingRequests);
      setOutgoingRequests(home.outgoingRequests);
    } catch (err) {
      setError(err.message || "Could not load your chats.");
    } finally {
      setLoading(false);
    }
  }, [router]);

  useEffect(() => {
    loadHome();
  }, [loadHome]);

  const filteredContacts = useMemo(() => {
    const value = search.trim().toLowerCase();
    if (!value) return contacts;

    return contacts.filter((contact) =>
      `${contact.name} ${contact.username}`
        .toLowerCase()
        .includes(value)
    );
  }, [contacts, search]);

  async function openChat(contact) {
    if (!contact.exchange || !contact.trustMatches) {
      setError(
        "This contact needs an accepted key exchange and a matching saved identity trust record before a chat can be opened."
      );
      return;
    }

    setOpeningUserId(contact.userId);
    setError("");

    try {
      const conversationId =
        await getOrCreateDirectConversation(contact.userId);

      await router.push(`/chat/${conversationId}`);
    } catch (err) {
      setError(
        err.message || "Could not open this conversation."
      );
    } finally {
      setOpeningUserId(null);
    }
  }

  async function handleLogout() {
    const { error: logoutError } = await supabase.auth.signOut();

    if (logoutError) {
      setError(logoutError.message);
      return;
    }

    router.replace("/login");
  }

  function contactAction(contact) {
    if (contact.exchange && contact.trustMatches) {
      return (
        <button
          type="button"
          onClick={() => openChat(contact)}
          disabled={openingUserId === contact.userId}
          className="rounded-xl bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-700 disabled:cursor-not-allowed disabled:opacity-50"
        >
          {openingUserId === contact.userId ? "Opening..." : "Open chat"}
        </button>
      );
    }

    if (contact.incomingRequest) {
      return (
        <Link
          href="/incoming-requests"
          className="rounded-xl border border-amber-200 bg-amber-50 px-4 py-2 text-sm font-semibold text-amber-800 hover:bg-amber-100"
        >
          Review request
        </Link>
      );
    }

    if (contact.outgoingRequest) {
      return (
        <span className="rounded-xl bg-slate-100 px-4 py-2 text-sm font-semibold text-slate-600">
          Request pending
        </span>
      );
    }

    return (
      <Link
        href="/exchange-test"
        className="rounded-xl border border-slate-200 bg-white px-4 py-2 text-sm font-semibold text-slate-700 hover:bg-slate-50"
      >
        Start key exchange
      </Link>
    );
  }

  return (
    <main className="min-h-screen bg-slate-50 px-4 py-8 text-slate-900 sm:px-8">
      <div className="mx-auto max-w-7xl">
        <header className="mb-8 flex flex-wrap items-center justify-between gap-4">
          <div>
            <span className="rounded-full bg-indigo-50 px-3 py-1 text-xs font-semibold text-indigo-700">
              CipherChat
            </span>
            <h1 className="mt-4 text-3xl font-bold tracking-tight">
              Your messages
            </h1>
            <p className="mt-2 text-sm text-slate-500">
              Private conversations protected with end-to-end encryption.
            </p>
          </div>

          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={loadHome}
              disabled={loading}
              className="rounded-xl border border-slate-200 bg-white px-4 py-2 text-sm font-semibold hover:bg-slate-100 disabled:opacity-50"
            >
              {loading ? "Refreshing..." : "Refresh"}
            </button>
            <Link
              href="/incoming-requests"
              className="rounded-xl border border-slate-200 bg-white px-4 py-2 text-sm font-semibold hover:bg-slate-100"
            >
              Requests
              {incomingRequests.length > 0 && (
                <span className="ml-2 rounded-full bg-amber-100 px-2 py-0.5 text-xs text-amber-800">
                  {incomingRequests.length}
                </span>
              )}
            </Link>
            <button
              type="button"
              onClick={handleLogout}
              className="rounded-xl border border-slate-200 bg-white px-4 py-2 text-sm font-semibold hover:bg-slate-100"
            >
              Sign out
            </button>
          </div>
        </header>

        {user && (
          <section className="mb-6 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
            <p className="text-xs font-semibold uppercase tracking-wide text-slate-400">
              Signed in as
            </p>
            <p className="mt-2 font-semibold">
              {user.email || user.id}
            </p>
          </section>
        )}

        {error && (
          <section className="mb-6 rounded-xl border border-red-200 bg-red-50 p-4">
            <p className="text-sm font-semibold text-red-800">Something went wrong</p>
            <p className="mt-1 break-words text-sm text-red-700">{error}</p>
          </section>
        )}

        {loading ? (
          <div className="rounded-2xl border border-slate-200 bg-white p-10 text-center text-sm text-slate-500">
            Loading conversations...
          </div>
        ) : (
          <div className="grid gap-6 lg:grid-cols-[minmax(0,1.2fr)_minmax(340px,0.8fr)]">
            <section className="rounded-2xl border border-slate-200 bg-white shadow-sm">
              <div className="border-b border-slate-100 p-5">
                <h2 className="text-lg font-bold">Conversations</h2>
                <p className="mt-1 text-sm text-slate-500">
                  {conversations.length} contact conversation(s)
                </p>
              </div>

              {conversations.length === 0 ? (
                <div className="p-10 text-center">
                  <h3 className="font-semibold">No conversations yet</h3>
                  <p className="mt-2 text-sm leading-6 text-slate-500">
                    Find a registered contact. Once a key exchange is accepted and their identity is trusted, open a chat. Existing encrypted histories remain separate.
                  </p>
                </div>
              ) : (
                <div className="divide-y divide-slate-100">
                  {conversations.map((conversation) => (
                    <div
                      key={conversation.id}
                      className="flex flex-wrap items-center justify-between gap-4 p-5 transition hover:bg-slate-50"
                    >
                      <div className="min-w-0 flex-1">
                        <p className="truncate font-semibold">
                          {conversation.peerName}
                        </p>
                        {conversation.peerUsername && (
                          <p className="mt-1 text-xs text-slate-500">
                            @{conversation.peerUsername}
                          </p>
                        )}
                        <p className="mt-2 text-sm text-slate-500">
                          {conversation.hasMessages
                            ? "Encrypted conversation"
                            : "Start a conversation"}
                        </p>
                        {conversation.historyCount > 1 && (
                          <div className="mt-2 space-y-1">
                            <p className="text-xs font-medium text-slate-500">
                              {conversation.historyCount} separate encrypted histories. They have not been merged.
                            </p>
                            {conversation.otherHistories.map((history) => (
                              <Link
                                key={history.id}
                                href={`/chat/${history.id}`}
                                className="block break-all text-xs font-medium text-indigo-600 underline-offset-2 hover:underline"
                              >
                                Open older history · {new Date(
                                  history.lastActivityAt || history.createdAt
                                ).toLocaleDateString()}
                              </Link>
                            ))}
                          </div>
                        )}
                        {!conversation.trustMatches && (
                          <p className="mt-1 text-xs font-medium text-amber-700">
                            Identity trust needs attention
                          </p>
                        )}
                      </div>

                      <div className="flex items-center gap-3">
                        <span className="hidden text-xs text-slate-400 sm:inline">
                          {new Date(conversation.lastActivityAt).toLocaleDateString()}
                        </span>
                        {conversation.trustMatches ? (
                          <Link
                            href={`/chat/${conversation.id}`}
                            className="rounded-xl bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-700"
                          >
                            Open
                          </Link>
                        ) : (
                          <Link
                            href="/exchange-test"
                            className="rounded-xl border border-slate-200 px-4 py-2 text-sm font-semibold hover:bg-white"
                          >
                            Verify
                          </Link>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </section>

            <div className="space-y-6">
              <section className="rounded-2xl border border-slate-200 bg-white shadow-sm">
                <div className="border-b border-slate-100 p-5">
                  <h2 className="text-lg font-bold">Find contacts</h2>
                  <p className="mt-1 text-sm text-slate-500">
                    Search registered users with active public identities.
                  </p>
                  <input
                    type="search"
                    value={search}
                    onChange={(event) => setSearch(event.target.value)}
                    placeholder="Search by name or username..."
                    className="mt-4 w-full rounded-xl border border-slate-200 px-4 py-3 text-sm outline-none focus:border-indigo-500 focus:ring-2 focus:ring-indigo-100"
                  />
                </div>

                <div className="max-h-[520px] divide-y divide-slate-100 overflow-y-auto">
                  {filteredContacts.length === 0 ? (
                    <p className="p-6 text-sm text-slate-500">
                      No matching registered contacts found.
                    </p>
                  ) : (
                    filteredContacts.map((contact) => (
                      <div
                        key={contact.userId}
                        className="flex flex-wrap items-center justify-between gap-3 p-4"
                      >
                        <div className="min-w-0 flex-1">
                          <p className="truncate text-sm font-semibold">
                            {contact.name}
                          </p>
                          {contact.username && (
                            <p className="mt-1 text-xs text-slate-500">
                              @{contact.username}
                            </p>
                          )}
                          <p className="mt-1 text-xs text-slate-400">
                            {contact.exchange && contact.trustMatches
                              ? contact.trust?.trust_level === "verified"
                                ? "Verified identity"
                                : "Identity pinned (TOFU)"
                              : contact.incomingRequest
                                ? "Incoming request"
                                : contact.outgoingRequest
                                  ? "Request sent"
                                  : "No accepted connection"}
                          </p>
                        </div>
                        {contactAction(contact)}
                      </div>
                    ))
                  )}
                </div>
              </section>

              {(incomingRequests.length > 0 || outgoingRequests.length > 0) && (
                <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
                  <h2 className="text-lg font-bold">Key-exchange requests</h2>
                  {incomingRequests.length > 0 && (
                    <p className="mt-3 text-sm text-slate-600">
                      <span className="font-semibold">Incoming:</span>{" "}
                      {incomingRequests.length} request(s) waiting for your review.
                    </p>
                  )}
                  {outgoingRequests.length > 0 && (
                    <p className="mt-2 text-sm text-slate-600">
                      <span className="font-semibold">Outgoing:</span>{" "}
                      {outgoingRequests.length} request(s) awaiting a response.
                    </p>
                  )}
                  <div className="mt-4 flex flex-wrap gap-2">
                    {incomingRequests.length > 0 && (
                      <Link
                        href="/incoming-requests"
                        className="rounded-xl bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-700"
                      >
                        Review incoming requests
                      </Link>
                    )}
                    <Link
                      href="/exchange-test"
                      className="rounded-xl border border-slate-200 px-4 py-2 text-sm font-semibold hover:bg-slate-50"
                    >
                      Open key exchange
                    </Link>
                  </div>
                </section>
              )}
            </div>
          </div>
        )}
      </div>
    </main>
  );
}
