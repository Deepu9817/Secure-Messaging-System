
import { useState } from "react";
import { testX25519 } from "@/lib/crypto/x25519";
import { testHKDF } from "@/lib/crypto/test-hkdf";
import { testEd25519 } from "@/lib/crypto/test-ed25519";
import { testAES } from "@/lib/crypto/test-aes";
import { testAuthenticatedExchange } from "@/lib/crypto/test-exchange";

const TESTS = [
  {
    id: "x25519",
    title: "X25519 Key Exchange",
    description:
      "Generate Alice and Bob key pairs and verify that both sides derive the same shared secret.",
    algorithm: "X25519",
  },
  {
    id: "hkdf",
    title: "HKDF-SHA-256",
    description:
      "Derive matching AES-256 encryption keys from the shared secret using HKDF-SHA-256.",
    algorithm: "HKDF-SHA-256",
  },
  {
    id: "ed25519",
    title: "Ed25519 Digital Signatures",
    description:
      "Sign a key-exchange transcript, verify the signature, and detect transcript tampering.",
    algorithm: "Ed25519",
  },
  {
    id: "aes",
    title: "AES-256-GCM Encryption",
    description:
      "Encrypt and decrypt messages, then detect modified ciphertext and authentication tags.",
    algorithm: "AES-256-GCM",
  },
  {
    id: "exchange",
    title: "Authenticated Key Exchange",
    description:
      "Verify Alice and Bob's signatures, derive matching AES session keys, exchange an encrypted message, and detect transcript tampering.",
    algorithm: "X25519 + Ed25519 + HKDF",
  },
];

export default function CryptoTest() {
  const [results, setResults] = useState({
    x25519: null,
    hkdf: null,
    ed25519: null,
    aes: null,
    exchange: null,
  });

  const [loading, setLoading] = useState(null);

  async function runTest(type) {
    setLoading(type);

    setResults((previous) => ({
      ...previous,
      [type]: null,
    }));

    try {
      let response;

      if (type === "x25519") {
        const result = await testX25519();

        response = {
          status: "success",
          message: result
            ? "Alice and Bob successfully generated identical shared secrets."
            : "Shared-secret verification failed.",
        };
      }

      if (type === "hkdf") {
        const result = await testHKDF();

        response = {
          status: "success",
          message: result.receivedMessage
            ? `Encryption and decryption successful. Received: "${result.receivedMessage}"`
            : "HKDF or AES-GCM verification failed.",
        };
      }

      if (type === "ed25519") {
        const result = await testEd25519();

        response = {
          status: "success",
          message:
            result.signatureVerified && result.tamperingDetected
              ? "Signature verified successfully. Modified exchange message was rejected."
              : "Signature verification or tampering detection failed.",
        };
      }

      if (type === "aes") {
        const result = await testAES();

        response = {
          status: "success",
          message:
            result.encryptionSuccessful &&
            result.decryptionSuccessful &&
            result.ciphertextTamperingDetected &&
            result.tagTamperingDetected
              ? `Encryption, decryption, and tampering detection passed. Received: "${result.receivedMessage}"`
              : "AES-GCM verification failed.",
        };
      }

      if (type === "exchange") {
        const result = await testAuthenticatedExchange();

        response = {
          status: "success",
          message:
            result.signaturesVerified &&
            result.matchingSessionKeys &&
            result.encryptionDecryptionSuccessful &&
            result.tamperingDetected
              ? `Authenticated exchange passed. Both parties derived matching session keys. Received: "${result.receivedMessage}"`
              : "Authenticated key-exchange verification failed.",
        };
      }

      if (!response) {
        throw new Error("Unknown cryptography test.");
      }

      setResults((previous) => ({
        ...previous,
        [type]: response,
      }));
    } catch (error) {
      console.error(`${type} test failed:`, error);

      setResults((previous) => ({
        ...previous,
        [type]: {
          status: "error",
          message: error.message || "An unexpected error occurred.",
        },
      }));
    } finally {
      setLoading(null);
    }
  }

  const completedTests = Object.values(results).filter(
    (result) => result?.status === "success"
  ).length;

  return (
    <main className="min-h-screen bg-slate-50 px-4 py-10 text-slate-900 sm:px-8">
      <div className="mx-auto max-w-5xl">
        <div className="mb-10">
          <div className="mb-3 inline-flex items-center gap-2 rounded-full bg-indigo-50 px-3 py-1 text-sm font-semibold text-indigo-700">
            <span className="h-2 w-2 rounded-full bg-indigo-500" />
            CipherChat · Development
          </div>

          <h1 className="text-3xl font-bold tracking-tight sm:text-4xl">
            Cryptography Test Lab
          </h1>

          <p className="mt-3 max-w-2xl text-sm leading-6 text-slate-600 sm:text-base">
            Test the cryptographic building blocks used by CipherChat before
            integrating them into the messaging workflow.
          </p>
        </div>

        <section className="mb-8 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <p className="text-sm font-medium text-slate-500">
                Test progress
              </p>
              <p className="mt-1 text-2xl font-bold">
                {completedTests} / {TESTS.length}
              </p>
            </div>

            <span className="rounded-full bg-indigo-50 px-3 py-1.5 text-sm font-semibold text-indigo-700">
              {completedTests === TESTS.length
                ? "All tests passed"
                : "Testing in progress"}
            </span>
          </div>

          <div className="mt-4 h-2 overflow-hidden rounded-full bg-slate-100">
            <div
              className="h-full rounded-full bg-indigo-600 transition-all duration-300"
              style={{
                width: `${(completedTests / TESTS.length) * 100}%`,
              }}
            />
          </div>
        </section>

        <div className="space-y-5">
          {TESTS.map((test, index) => {
            const result = results[test.id];
            const isLoading = loading === test.id;

            return (
              <section
                key={test.id}
                className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm sm:p-6"
              >
                <div className="flex flex-col gap-5 sm:flex-row sm:items-start sm:justify-between">
                  <div className="flex gap-4">
                    <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl bg-indigo-50 text-sm font-bold text-indigo-700">
                      0{index + 1}
                    </div>

                    <div>
                      <h2 className="text-lg font-bold">{test.title}</h2>

                      <span className="mt-1 inline-block rounded-md bg-slate-100 px-2 py-1 text-xs font-semibold text-slate-600">
                        {test.algorithm}
                      </span>

                      <p className="mt-3 max-w-2xl text-sm leading-6 text-slate-600">
                        {test.description}
                      </p>
                    </div>
                  </div>

                  <button
                    type="button"
                    onClick={() => runTest(test.id)}
                    disabled={loading !== null}
                    className="shrink-0 rounded-xl bg-indigo-600 px-5 py-2.5 text-sm font-semibold text-white transition hover:bg-indigo-700 disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    {isLoading ? "Running..." : "Run test"}
                  </button>
                </div>

                {result && (
                  <div
                    className={`mt-5 rounded-xl border p-4 ${
                      result.status === "success"
                        ? "border-emerald-200 bg-emerald-50"
                        : "border-red-200 bg-red-50"
                    }`}
                  >
                    <div className="flex items-center gap-2">
                      <span
                        className={`h-2.5 w-2.5 rounded-full ${
                          result.status === "success"
                            ? "bg-emerald-500"
                            : "bg-red-500"
                        }`}
                      />

                      <p
                        className={`text-sm font-bold ${
                          result.status === "success"
                            ? "text-emerald-800"
                            : "text-red-800"
                        }`}
                      >
                        {result.status === "success"
                          ? "Test completed"
                          : "Test failed"}
                      </p>
                    </div>

                    <p
                      className={`mt-2 text-sm leading-6 ${
                        result.status === "success"
                          ? "text-emerald-700"
                          : "text-red-700"
                      }`}
                    >
                      {result.message}
                    </p>
                  </div>
                )}
              </section>
            );
          })}
        </div>

        <section className="mt-8 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm sm:p-6">
          <h2 className="text-lg font-bold">Test Summary</h2>

          <div className="mt-4 divide-y divide-slate-100">
            {TESTS.map((test) => {
              const result = results[test.id];

              return (
                <div
                  key={test.id}
                  className="flex items-center justify-between gap-3 py-3"
                >
                  <span className="text-sm font-medium text-slate-700">
                    {test.title}
                  </span>

                  <span
                    className={`rounded-full px-3 py-1 text-xs font-semibold ${
                      !result
                        ? "bg-slate-100 text-slate-500"
                        : result.status === "success"
                          ? "bg-emerald-100 text-emerald-700"
                          : "bg-red-100 text-red-700"
                    }`}
                  >
                    {!result
                      ? "Not tested"
                      : result.status === "success"
                        ? "Passed"
                        : "Failed"}
                  </span>
                </div>
              );
            })}
          </div>
        </section>

        <p className="mt-8 text-center text-xs text-slate-400">
          CipherChat · Cryptography development environment
        </p>
      </div>
    </main>
  );
}
