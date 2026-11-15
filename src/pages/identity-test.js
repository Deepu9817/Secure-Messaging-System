
import { useState } from "react";
import { supabase } from "@/lib/supabase";
import { registerIdentityKeys } from "@/lib/crypto/identity";
import { verifyLocalIdentity } from "@/lib/crypto/verify-identity";

export default function IdentityTest() {
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);

  async function checkUser() {
    setLoading(true);
    setResult(null);

    try {
      const {
        data: { user },
        error,
      } = await supabase.auth.getUser();

      if (error) throw error;
      if (!user) throw new Error("Please log in first.");

      setResult({
        status: "success",
        message: `Authenticated as ${user.email}`,
      });
    } catch (error) {
      setResult({
        status: "error",
        message: error.message,
      });
    } finally {
      setLoading(false);
    }
  }

  async function verifyKeys() {
    setLoading(true);
    setResult(null);

    try {
      const verification = await verifyLocalIdentity();

      setResult({
        status: "success",
        message: "Both local private keys match the registered public keys.",
        details: verification,
      });
    } catch (error) {
      setResult({
        status: "error",
        message: error.message,
      });
    } finally {
      setLoading(false);
    }
  }

  async function registerKeys() {
    setLoading(true);
    setResult(null);

    try {
      const registration = await registerIdentityKeys();

      setResult({
        status: "success",
        message: "Identity keys registered successfully.",
        details: registration,
      });
    } catch (error) {
      setResult({
        status: "error",
        message: error.message,
      });
    } finally {
      setLoading(false);
    }
  }

  return (
    <main className="min-h-screen bg-slate-50 px-4 py-12 text-slate-900 sm:px-8">
      <div className="mx-auto max-w-2xl">
        <div className="mb-8">
          <span className="rounded-full bg-indigo-50 px-3 py-1 text-sm font-semibold text-indigo-700">
            CipherChat · Development
          </span>

          <h1 className="mt-4 text-3xl font-bold">
            Identity Management
          </h1>

          <p className="mt-3 text-sm text-slate-500">
            Verify your registered identity and locally stored private keys.
          </p>
        </div>

        <section className="space-y-5 rounded-2xl border border-slate-200 bg-white p-6 shadow-sm">
          <div>
            <h2 className="font-bold">1. Authentication</h2>
            <button
              onClick={checkUser}
              disabled={loading}
              className="mt-3 rounded-xl bg-indigo-600 px-5 py-2.5 text-sm font-semibold text-white disabled:opacity-50"
            >
              Check logged-in user
            </button>
          </div>

          <div className="border-t border-slate-100 pt-5">
            <h2 className="font-bold">2. Verify local identity keys</h2>
            <p className="mt-2 text-sm text-slate-500">
              Checks whether your local X25519 and Ed25519 private keys
              match the public keys registered in Supabase.
            </p>

            <button
              onClick={verifyKeys}
              disabled={loading}
              className="mt-3 rounded-xl bg-emerald-600 px-5 py-2.5 text-sm font-semibold text-white disabled:opacity-50"
            >
              {loading ? "Verifying..." : "Verify identity keys"}
            </button>
          </div>

          <div className="border-t border-slate-100 pt-5">
            <h2 className="font-bold">3. Register new identity</h2>
            <p className="mt-2 text-sm text-slate-500">
              Only use this if you do not already have an active identity.
            </p>

            <button
              onClick={registerKeys}
              disabled={loading}
              className="mt-3 rounded-xl border border-slate-200 px-5 py-2.5 text-sm font-semibold hover:bg-slate-50 disabled:opacity-50"
            >
              Register identity keys
            </button>
          </div>
        </section>

        {result && (
          <section
            className={`mt-6 rounded-2xl border p-5 ${
              result.status === "success"
                ? "border-emerald-200 bg-emerald-50"
                : "border-red-200 bg-red-50"
            }`}
          >
            <h3 className="font-bold">
              {result.status === "success" ? "Success" : "Error"}
            </h3>

            <p className="mt-2 text-sm">{result.message}</p>

            {result.details && (
              <div className="mt-4 space-y-2 break-all text-xs">
                {result.details.email && (
                  <p>Email: {result.details.email}</p>
                )}

                {result.details.fingerprint && (
                  <p>Fingerprint: {result.details.fingerprint}</p>
                )}

                {result.details.x25519Matches !== undefined && (
                  <p>X25519 private key matches: Yes</p>
                )}

                {result.details.ed25519Matches !== undefined && (
                  <p>Ed25519 private key matches: Yes</p>
                )}
              </div>
            )}
          </section>
        )}
      </div>
    </main>
  );
}
