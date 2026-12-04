
import { useCallback, useEffect, useRef, useState } from "react";
import { supabase } from "@/lib/supabase";
import { verifyKeyExchangeResponse } from "@/lib/crypto/verify-response";

export default function VerifyResponseTest() {
  const [user, setUser] = useState(null);
  const [exchanges, setExchanges] = useState([]);
  const [loading, setLoading] = useState(true);
  const [verifyingId, setVerifyingId] = useState(null);
  const [verifiedExchange, setVerifiedExchange] = useState(null);
  const [error, setError] = useState("");

  // Keep the non-extractable session key in memory only.
  const sessionKeyRef = useRef(null);

  const loadExchanges = useCallback(async () => {
    setLoading(true);
    setError("");

    try {
      const {
        data: { user: currentUser },
        error: authError,
      } = await supabase.auth.getUser();

      if (authError) throw authError;

      if (!currentUser) {
        window.location.href = "/login";
        return;
      }

      setUser(currentUser);

      const { data, error: exchangeError } = await supabase
        .from("key_exchanges")
        .select(
          "id, initiator_user_id, recipient_user_id, status, created_at, expires_at, completed_at"
        )
        .eq("initiator_user_id", currentUser.id)
        .eq("status", "accepted")
        .order("created_at", { ascending: false });

      if (exchangeError) throw exchangeError;

      setExchanges(data || []);
    } catch (err) {
      setError(
        err.message || "Could not load accepted exchanges."
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadExchanges();
  }, [loadExchanges]);

  async function verifyResponse(exchange) {
    setVerifyingId(exchange.id);
    setError("");
    setVerifiedExchange(null);
    sessionKeyRef.current = null;

    try {
      const result = await verifyKeyExchangeResponse(
        exchange.id
      );

      if (!result.success || !result.sessionKey) {
        throw new Error(
          "Response verification did not produce a session key."
        );
      }

      // Do not display, export, or store this key in Supabase.
      sessionKeyRef.current = result.sessionKey;

      setVerifiedExchange({
        exchangeId: result.exchangeId,
        verifiedAt: result.verifiedAt,
        bobSignatureVerified:
          result.bobSignatureVerified,
        identityRecordsMatch:
          result.identityRecordsMatch,
      });
    } catch (err) {
      setError(
        err.message || "Could not verify Bob's response."
      );
    } finally {
      setVerifyingId(null);
    }
  }

  async function handleLogout() {
    const { error: logoutError } =
      await supabase.auth.signOut();

    if (logoutError) {
      setError(logoutError.message);
      return;
    }

    window.location.href = "/login";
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
              Verify Key Exchange Response
            </h1>

            <p className="mt-2 text-sm text-slate-500">
              Alice verifies Bob's signed response and derives
              the local session key.
            </p>
          </div>

          <div className="flex gap-2">
            <button
              onClick={loadExchanges}
              disabled={loading || !!verifyingId}
              className="rounded-xl border border-slate-200 bg-white px-4 py-2 text-sm font-semibold hover:bg-slate-100 disabled:opacity-50"
            >
              {loading ? "Loading..." : "Refresh"}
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
            {user?.email || "Checking session..."}
          </p>

          <p className="mt-1 break-all text-xs text-slate-400">
            User ID: {user?.id || "Loading"}
          </p>
        </section>

        <section>
          <div className="mb-5">
            <h2 className="text-xl font-bold">
              Accepted exchanges
            </h2>

            <p className="mt-1 text-sm text-slate-500">
              {exchanges.length} accepted exchange(s)
            </p>
          </div>

          {loading && (
            <div className="rounded-2xl border border-slate-200 bg-white p-8 text-center text-sm text-slate-500">
              Loading accepted exchanges...
            </div>
          )}

          {!loading && exchanges.length === 0 && (
            <div className="rounded-2xl border border-slate-200 bg-white p-10 text-center">
              <h3 className="font-bold">
                No accepted exchanges found
              </h3>

              <p className="mt-2 text-sm text-slate-500">
                Create a fresh request from Alice and accept it
                from Bob's incoming requests page first.
              </p>
            </div>
          )}

          <div className="space-y-5">
            {exchanges.map((exchange) => (
              <article
                key={exchange.id}
                className="rounded-2xl border border-slate-200 bg-white p-6 shadow-sm"
              >
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <h3 className="text-lg font-bold">
                    Accepted key exchange
                  </h3>

                  <span className="rounded-full bg-emerald-50 px-3 py-1 text-xs font-semibold text-emerald-700">
                    Accepted
                  </span>
                </div>

                <p className="mt-4 text-xs font-semibold uppercase tracking-wide text-slate-400">
                  Exchange ID
                </p>

                <p className="mt-2 break-all font-mono text-xs text-slate-600">
                  {exchange.id}
                </p>

                <p className="mt-4 text-sm text-slate-500">
                  Created:{" "}
                  {new Date(
                    exchange.created_at
                  ).toLocaleString()}
                </p>

                <button
                  onClick={() => verifyResponse(exchange)}
                  disabled={!!verifyingId}
                  className="mt-6 w-full rounded-xl bg-indigo-600 px-5 py-3 text-sm font-semibold text-white transition hover:bg-indigo-700 disabled:cursor-not-allowed disabled:opacity-50 sm:w-auto"
                >
                  {verifyingId === exchange.id
                    ? "Verifying Bob's response..."
                    : "Verify Bob's response and derive session key"}
                </button>
              </article>
            ))}
          </div>
        </section>

        {verifiedExchange && (
          <section className="mt-6 rounded-2xl border border-emerald-200 bg-emerald-50 p-6">
            <h2 className="text-xl font-bold text-emerald-900">
              Response verified successfully
            </h2>

            <ul className="mt-4 space-y-2 text-sm text-emerald-800">
              <li>
                ✓ Bob's Ed25519 response signature is valid.
              </li>
              <li>
                ✓ Exchange identity records match.
              </li>
              <li>
                ✓ Alice computed the X25519 shared secret.
              </li>
              <li>
                ✓ Alice derived the AES-256-GCM session key.
              </li>
            </ul>

            <p className="mt-4 text-xs text-emerald-700">
              Verified at:{" "}
              {new Date(
                verifiedExchange.verifiedAt
              ).toLocaleString()}
            </p>

            <p className="mt-3 break-all font-mono text-xs text-emerald-700">
              Exchange ID: {verifiedExchange.exchangeId}
            </p>

            <p className="mt-4 text-sm font-semibold text-emerald-900">
              Session key remains in browser memory and is not
              displayed or uploaded.
            </p>
          </section>
        )}

        {error && (
          <section className="mt-6 rounded-xl border border-red-200 bg-red-50 p-4">
            <p className="text-sm font-semibold text-red-800">
              Verification failed
            </p>

            <p className="mt-2 break-words text-sm text-red-700">
              {error}
            </p>
          </section>
        )}

        <footer className="mt-10 text-center text-xs text-slate-400">
          CipherChat · Authenticated key exchange prototype
        </footer>
      </div>
    </main>
  );
}
