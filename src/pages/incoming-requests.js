
import { useCallback, useEffect, useState } from "react";
import { supabase } from "@/lib/supabase";
import { verifyKeyExchangeOffer } from "@/lib/crypto/verify-offer";

export default function IncomingRequests() {
  const [currentUser, setCurrentUser] = useState(null);
  const [requests, setRequests] = useState([]);
  const [loading, setLoading] = useState(true);
  const [verifyingId, setVerifyingId] = useState(null);
  const [verificationResults, setVerificationResults] = useState({});
  const [error, setError] = useState("");

  const loadRequests = useCallback(async () => {
    setLoading(true);
    setError("");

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

      setCurrentUser(user);

      const { data: exchanges, error: exchangeError } =
        await supabase
          .from("key_exchanges")
          .select(`
            id,
            initiator_user_id,
            recipient_user_id,
            initiator_identity_key_id,
            recipient_identity_key_id,
            initiator_fingerprint,
            recipient_fingerprint,
            initiator_ephemeral_public_key,
            offer_signature,
            salt,
            status,
            created_at,
            expires_at
          `)
          .eq("recipient_user_id", user.id)
          .eq("status", "pending")
          .order("created_at", { ascending: false });

      if (exchangeError) throw exchangeError;

      if (!exchanges?.length) {
        setRequests([]);
        setVerificationResults({});
        return;
      }

      const initiatorIds = [
        ...new Set(exchanges.map((item) => item.initiator_user_id)),
      ];

      const { data: profiles, error: profileError } =
        await supabase
          .from("profiles")
          .select("id, username, display_name")
          .in("id", initiatorIds);

      if (profileError) throw profileError;

      const profileMap = new Map(
        (profiles || []).map((profile) => [
          profile.id,
          profile,
        ])
      );

      const enrichedRequests = exchanges.map((exchange) => {
        const profile = profileMap.get(exchange.initiator_user_id);

        return {
          ...exchange,
          initiatorName:
            profile?.display_name ||
            profile?.username ||
            "Unknown user",
          initiatorUsername: profile?.username || "",
        };
      });

      setRequests(enrichedRequests);
      setVerificationResults({});
    } catch (err) {
      setError(err.message || "Could not load incoming requests.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadRequests();
  }, [loadRequests]);

  async function verifyRequest(exchange) {
    setVerifyingId(exchange.id);
    setError("");

    setVerificationResults((previous) => ({
      ...previous,
      [exchange.id]: null,
    }));

    try {
      const result = await verifyKeyExchangeOffer(exchange);

      setVerificationResults((previous) => ({
        ...previous,
        [exchange.id]: {
          valid: true,
          details: result,
        },
      }));
    } catch (err) {
      setVerificationResults((previous) => ({
        ...previous,
        [exchange.id]: {
          valid: false,
          error: err.message || "Verification failed.",
        },
      }));
    } finally {
      setVerifyingId(null);
    }
  }

  async function handleLogout() {
    const { error: logoutError } = await supabase.auth.signOut();

    if (logoutError) {
      setError(logoutError.message);
      return;
    }

    window.location.href = "/login";
  }

  function isExpired(expiresAt) {
    return !expiresAt || new Date(expiresAt).getTime() <= Date.now();
  }

  return (
    <main className="min-h-screen bg-slate-50 px-4 py-10 text-slate-900 sm:px-8">
      <div className="mx-auto max-w-5xl">
        <header className="mb-8 flex flex-wrap items-center justify-between gap-4">
          <div>
            <span className="rounded-full bg-indigo-50 px-3 py-1 text-xs font-semibold text-indigo-700">
              CipherChat · Development
            </span>

            <h1 className="mt-4 text-3xl font-bold tracking-tight">
              Incoming Key Exchanges
            </h1>

            <p className="mt-2 text-sm text-slate-500">
              Review and verify key-exchange offers sent to your account.
            </p>
          </div>

          <div className="flex gap-2">
            <button
              onClick={loadRequests}
              disabled={loading}
              className="rounded-xl border border-slate-200 bg-white px-4 py-2 text-sm font-semibold hover:bg-slate-100 disabled:opacity-50"
            >
              {loading ? "Refreshing..." : "Refresh"}
            </button>

            <button
              onClick={handleLogout}
              className="rounded-xl border border-slate-200 bg-white px-4 py-2 text-sm font-semibold hover:bg-slate-100"
            >
              Sign out
            </button>
          </div>
        </header>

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

        <section>
          <div className="mb-5 flex items-center justify-between">
            <div>
              <h2 className="text-xl font-bold">
                Pending requests
              </h2>
              <p className="mt-1 text-sm text-slate-500">
                {requests.length} request(s) found
              </p>
            </div>
          </div>

          {loading && (
            <div className="rounded-2xl border border-slate-200 bg-white p-8 text-center text-sm text-slate-500">
              Loading incoming requests...
            </div>
          )}

          {!loading && requests.length === 0 && (
            <div className="rounded-2xl border border-slate-200 bg-white p-10 text-center">
              <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-full bg-indigo-50 text-xl text-indigo-600">
                <span>↔</span>
              </div>

              <h3 className="mt-4 font-bold">
                No incoming requests
              </h3>

              <p className="mt-2 text-sm text-slate-500">
                New key-exchange requests will appear here.
              </p>
            </div>
          )}

          <div className="space-y-5">
            {requests.map((request) => {
              const result = verificationResults[request.id];
              const expired = isExpired(request.expires_at);

              return (
                <article
                  key={request.id}
                  className="rounded-2xl border border-slate-200 bg-white p-6 shadow-sm"
                >
                  <div className="flex flex-wrap items-start justify-between gap-4">
                    <div>
                      <h3 className="text-lg font-bold">
                        {request.initiatorName}
                      </h3>

                      {request.initiatorUsername && (
                        <p className="mt-1 text-sm text-slate-500">
                          @{request.initiatorUsername}
                        </p>
                      )}
                    </div>

                    <span
                      className={`rounded-full px-3 py-1 text-xs font-semibold ${
                        expired
                          ? "bg-red-50 text-red-700"
                          : "bg-amber-50 text-amber-700"
                      }`}
                    >
                      {expired ? "Expired" : "Pending"}
                    </span>
                  </div>

                  <div className="mt-5 grid gap-4 sm:grid-cols-2">
                    <div className="rounded-xl bg-slate-50 p-4">
                      <p className="text-xs font-semibold uppercase text-slate-400">
                        Request created
                      </p>
                      <p className="mt-2 text-sm font-medium">
                        {new Date(request.created_at).toLocaleString()}
                      </p>
                    </div>

                    <div className="rounded-xl bg-slate-50 p-4">
                      <p className="text-xs font-semibold uppercase text-slate-400">
                        Expires
                      </p>
                      <p className="mt-2 text-sm font-medium">
                        {request.expires_at
                          ? new Date(request.expires_at).toLocaleString()
                          : "Not specified"}
                      </p>
                    </div>
                  </div>

                  <div className="mt-5">
                    <p className="text-xs font-semibold uppercase text-slate-400">
                      Sender identity fingerprint
                    </p>

                    <p className="mt-2 break-all rounded-xl border border-slate-200 bg-slate-50 p-3 font-mono text-xs leading-6">
                      {request.initiator_fingerprint}
                    </p>
                  </div>

                  <div className="mt-5">
                    <p className="text-xs font-semibold uppercase text-slate-400">
                      Exchange ID
                    </p>

                    <p className="mt-2 break-all font-mono text-xs text-slate-500">
                      {request.id}
                    </p>
                  </div>

                  <div className="mt-6 border-t border-slate-100 pt-5">
                    <button
                      onClick={() => verifyRequest(request)}
                      disabled={
                        verifyingId === request.id ||
                        expired
                      }
                      className="w-full rounded-xl bg-indigo-600 px-5 py-3 text-sm font-semibold text-white transition hover:bg-indigo-700 disabled:cursor-not-allowed disabled:opacity-50 sm:w-auto"
                    >
                      {verifyingId === request.id
                        ? "Verifying signature..."
                        : "Verify exchange offer"}
                    </button>
                  </div>

                  {result && (
                    <div
                      className={`mt-5 rounded-xl border p-4 ${
                        result.valid
                          ? "border-emerald-200 bg-emerald-50"
                          : "border-red-200 bg-red-50"
                      }`}
                    >
                      <h4
                        className={`font-bold ${
                          result.valid
                            ? "text-emerald-800"
                            : "text-red-800"
                        }`}
                      >
                        {result.valid
                          ? "Offer signature verified"
                          : "Verification failed"}
                      </h4>

                      {result.valid ? (
                        <>
                          <p className="mt-2 text-sm text-emerald-700">
                            Alice's Ed25519 signature is valid, and
                            the exchange identity records match.
                          </p>

                          <p className="mt-2 text-xs text-emerald-700">
                            Verified at:{" "}
                            {new Date(
                              result.details.verifiedAt
                            ).toLocaleString()}
                          </p>
                        </>
                      ) : (
                        <p className="mt-2 text-sm text-red-700">
                          {result.error}
                        </p>
                      )}
                    </div>
                  )}

                  {result?.valid && (
                    <div className="mt-4 rounded-xl border border-amber-200 bg-amber-50 p-4">
                      <p className="text-sm font-semibold text-amber-900">
                        Acceptance is not available yet.
                      </p>
                      <p className="mt-1 text-sm text-amber-800">
                        The sender's fingerprint must also be
                        independently verified through a trusted
                        channel. The signed response protocol is
                        still being implemented.
                      </p>
                    </div>
                  )}
                </article>
              );
            })}
          </div>
        </section>

        {error && (
          <section className="mt-6 rounded-xl border border-red-200 bg-red-50 p-4">
            <p className="text-sm font-semibold text-red-800">
              Operation failed
            </p>
            <p className="mt-2 text-sm text-red-700">{error}</p>
          </section>
        )}

        <footer className="mt-10 text-center text-xs text-slate-400">
          CipherChat · Authenticated key exchange prototype
        </footer>
      </div>
    </main>
  );
}
