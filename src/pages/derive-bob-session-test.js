
import { useCallback, useEffect, useRef, useState } from "react";
import { supabase } from "@/lib/supabase";
import { deriveBobSessionKey } from "@/lib/crypto/derive-bob-session";

export default function DeriveBobSessionTest() {
  const [user, setUser] = useState(null);
  const [exchanges, setExchanges] = useState([]);
  const [fingerprints, setFingerprints] = useState({});
  const [loading, setLoading] = useState(true);
  const [derivingId, setDerivingId] = useState(null);
  const [verifiedExchange, setVerifiedExchange] = useState(null);
  const [error, setError] = useState("");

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
        .select(`
          id,
          initiator_user_id,
          recipient_user_id,
          initiator_fingerprint,
          status,
          created_at,
          expires_at,
          completed_at
        `)
        .eq("recipient_user_id", currentUser.id)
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

  async function deriveSession(exchange) {
    const expectedFingerprint =
      fingerprints[exchange.id]?.trim() || "";

    if (!expectedFingerprint) {
      setError(
        "Enter Alice's fingerprint verified through a trusted channel."
      );
      return;
    }

    setDerivingId(exchange.id);
    setError("");
    setVerifiedExchange(null);
    sessionKeyRef.current = null;

    try {
      const result = await deriveBobSessionKey({
        exchangeId: exchange.id,
        expectedInitiatorFingerprint:
          expectedFingerprint,
      });

      if (!result.success || !result.sessionKey) {
        throw new Error(
          "Bob's session-key derivation did not complete."
        );
      }

      // Keep Bob's non-extractable session key in memory only.
      sessionKeyRef.current = result.sessionKey;

      setVerifiedExchange({
        exchangeId: result.exchangeId,
        verifiedAt: result.verifiedAt,
        offerSignatureVerified:
          result.offerSignatureVerified,
        responseSignatureVerified:
          result.responseSignatureVerified,
        identityRecordsMatch:
          result.identityRecordsMatch,
      });
    } catch (err) {
      setError(
        err.message || "Could not derive Bob's session key."
      );
    } finally {
      setDerivingId(null);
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
              Derive Bob's Session Key
            </h1>

            <p className="mt-2 text-sm text-slate-500">
              Verify the exchange and derive the local AES
              session key.
            </p>
          </div>

          <div className="flex gap-2">
            <button
              onClick={loadExchanges}
              disabled={loading || !!derivingId}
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
                Alice must create a request and Bob must accept
                it first.
              </p>
            </div>
          )}

          <div className="space-y-5">
            {exchanges.map((exchange) => {
              const fingerprint =
                fingerprints[exchange.id] || "";

              const fingerprintMatches =
                fingerprint.trim().toLowerCase() ===
                exchange.initiator_fingerprint.toLowerCase();

              return (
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

                  <div className="mt-5">
                    <p className="text-xs font-semibold uppercase tracking-wide text-slate-400">
                      Alice's fingerprint
                    </p>

                    <p className="mt-2 break-all rounded-xl bg-slate-50 p-3 font-mono text-xs leading-6">
                      {exchange.initiator_fingerprint}
                    </p>
                  </div>

                  <label
                    htmlFor={`fingerprint-${exchange.id}`}
                    className="mb-2 mt-5 block text-sm font-semibold"
                  >
                    Independently verified fingerprint
                  </label>

                  <textarea
                    id={`fingerprint-${exchange.id}`}
                    value={fingerprint}
                    onChange={(event) => {
                      setFingerprints((previous) => ({
                        ...previous,
                        [exchange.id]: event.target.value,
                      }));
                      setError("");
                    }}
                    rows={3}
                    placeholder="Enter Alice's fingerprint from a trusted separate channel"
                    disabled={!!derivingId}
                    className="w-full resize-none rounded-xl border border-slate-200 bg-white px-4 py-3 font-mono text-xs outline-none focus:border-indigo-500 focus:ring-2 focus:ring-indigo-100 disabled:opacity-50"
                  />

                  {fingerprint.trim() && (
                    <p
                      className={`mt-2 text-xs font-semibold ${
                        fingerprintMatches
                          ? "text-emerald-700"
                          : "text-red-700"
                      }`}
                    >
                      {fingerprintMatches
                        ? "Fingerprint matches."
                        : "Fingerprint does not match."}
                    </p>
                  )}

                  <button
                    onClick={() => deriveSession(exchange)}
                    disabled={
                      !!derivingId ||
                      !fingerprintMatches
                    }
                    className="mt-5 w-full rounded-xl bg-indigo-600 px-5 py-3 text-sm font-semibold text-white transition hover:bg-indigo-700 disabled:cursor-not-allowed disabled:opacity-50 sm:w-auto"
                  >
                    {derivingId === exchange.id
                      ? "Verifying and deriving..."
                      : "Verify exchange and derive session key"}
                  </button>
                </article>
              );
            })}
          </div>
        </section>

        {verifiedExchange && (
          <section className="mt-6 rounded-2xl border border-emerald-200 bg-emerald-50 p-6">
            <h2 className="text-xl font-bold text-emerald-900">
              Bob's session key derived successfully
            </h2>

            <ul className="mt-4 space-y-2 text-sm text-emerald-800">
              <li>
                ✓ Alice's offer signature is valid.
              </li>
              <li>
                ✓ Bob's response signature is valid.
              </li>
              <li>
                ✓ Exchange identity records match.
              </li>
              <li>
                ✓ Bob computed the X25519 shared secret.
              </li>
              <li>
                ✓ Bob derived the AES-256-GCM session key.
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
              Bob's session key remains in browser memory and
              is not displayed or uploaded.
            </p>
          </section>
        )}

        {error && (
          <section className="mt-6 rounded-xl border border-red-200 bg-red-50 p-4">
            <p className="text-sm font-semibold text-red-800">
              Derivation failed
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
