
import { useEffect, useRef, useState } from "react";

import { supabase } from "@/lib/supabase";

import { getSodium } from "@/lib/crypto/sodium";

import {
  verifyKeyExchangeResponse,
} from "@/lib/crypto/verify-response";

import {
  deriveBobSessionKey,
} from "@/lib/crypto/derive-bob-session";

import {
  tryDecryptMessage,
  verifyMessageSignature,
  base64ToBytes,
  bytesToBase64,
} from "@/lib/crypto/message-crypto";

/* ============================================================
   TEST CONFIGURATION
============================================================ */

// Temporary IDs for the current Alice-Bob development test.
// These will become dynamic in the final application.

const EXCHANGE_ID =
  "8ef1b25d-46fc-4584-8c68-a692630c2bca";

const CONVERSATION_ID =
  "cac74590-c761-45f9-a5a2-80c4769abcef";

const MESSAGE_COLUMNS = `
  id,
  conversation_id,
  sender_id,
  sender_key_id,
  ciphertext,
  nonce,
  signature,
  encryption_algorithm,
  created_at
`;

/* ============================================================
   HELPERS
============================================================ */

function clearBytes(sodium, bytes) {
  if (!bytes) return;

  try {
    if (sodium?.memzero) {
      sodium.memzero(bytes);
    } else if (ArrayBuffer.isView(bytes)) {
      bytes.fill(0);
    }
  } catch {
    // Best-effort cleanup.
  }
}

/**
 * Changes one bit in a temporary Base64 value.
 * The original database message is never modified.
 */
function flipBase64Bit(value) {
  const bytes = base64ToBytes(value);

  if (!bytes.length) {
    throw new Error("Cannot modify empty data.");
  }

  bytes[0] ^= 0x01;

  const modified = bytesToBase64(bytes);

  bytes.fill(0);

  return modified;
}

/**
 * Runs an individual test and converts unexpected test errors
 * into a failure result rather than stopping the whole lab.
 */
async function executeTest(name, operation) {
  try {
    const result = await operation();

    return {
      name,
      passed: result.passed === true,
      detail: result.detail || "",
    };
  } catch (error) {
    console.error(
      `[CipherChat][SecurityLab] Test failed: ${name}`,
      error
    );

    return {
      name,
      passed: false,
      detail:
        error?.message ||
        "The security test could not be completed.",
    };
  }
}

/* ============================================================
   PAGE
============================================================ */

export default function SecurityLab() {
  const [user, setUser] = useState(null);
  const [exchange, setExchange] = useState(null);

  const [fingerprint, setFingerprint] = useState("");

  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);

  const [keyReady, setKeyReady] = useState(false);

  const [status, setStatus] = useState("");
  const [error, setError] = useState("");

  const [results, setResults] = useState([]);
  const [testedMessageId, setTestedMessageId] = useState("");

  // Keep the non-extractable session key in browser memory.
  const sessionKeyRef = useRef(null);
  const mountedRef = useRef(true);

  const isAlice =
    exchange?.initiator_user_id === user?.id;

  const isBob =
    exchange?.recipient_user_id === user?.id;

  const passedCount = results.filter(
    (item) => item.passed === true
  ).length;

  const failedCount = results.filter(
    (item) => item.passed === false
  ).length;

  const executedCount = results.filter(
    (item) => item.passed !== null
  ).length;

  /* ==========================================================
     INITIALIZE
  ========================================================== */

  useEffect(() => {
    mountedRef.current = true;

    async function initialize() {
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

        const {
          data: currentExchange,
          error: exchangeError,
        } = await supabase
          .from("key_exchanges")
          .select(`
            id,
            initiator_user_id,
            recipient_user_id,
            initiator_fingerprint,
            status
          `)
          .eq("id", EXCHANGE_ID)
          .eq("status", "accepted")
          .maybeSingle();

        if (exchangeError) throw exchangeError;

        if (!currentExchange) {
          throw new Error(
            "The accepted Alice-Bob exchange was not found."
          );
        }

        const validParticipant =
          currentUser.id ===
            currentExchange.initiator_user_id ||
          currentUser.id ===
            currentExchange.recipient_user_id;

        if (!validParticipant) {
          throw new Error(
            "Your account does not belong to this exchange."
          );
        }

        if (!mountedRef.current) return;

        setUser(currentUser);
        setExchange(currentExchange);

        setStatus(
          "Authenticated account and accepted exchange loaded."
        );
      } catch (err) {
        console.error(
          "[CipherChat][SecurityLab] Initialization failed:",
          err
        );

        if (mountedRef.current) {
          setError(
            err.message ||
              "Could not initialize Security Lab."
          );

          setStatus("");
        }
      } finally {
        if (mountedRef.current) {
          setLoading(false);
        }
      }
    }

    initialize();

    return () => {
      mountedRef.current = false;
      sessionKeyRef.current = null;
    };
  }, []);

  /* ==========================================================
     DERIVE SESSION KEY
  ========================================================== */

  async function handleDeriveKey() {
    if (!user || !exchange) {
      setError(
        "Account or exchange information is unavailable."
      );
      return;
    }

    setBusy(true);
    setError("");
    setStatus("");
    setKeyReady(false);
    setResults([]);
    setTestedMessageId("");

    sessionKeyRef.current = null;

    try {
      let result;

      if (isAlice) {
        setStatus(
          "Alice: Verifying Bob's signed response and deriving the session key..."
        );

        result = await verifyKeyExchangeResponse(
          exchange.id
        );
      } else if (isBob) {
        const trustedFingerprint = fingerprint.trim();

        if (!trustedFingerprint) {
          throw new Error(
            "Enter Alice's independently verified fingerprint."
          );
        }

        if (
          trustedFingerprint.toLowerCase() !==
          exchange.initiator_fingerprint.toLowerCase()
        ) {
          throw new Error(
            "Alice's independently verified fingerprint does not match."
          );
        }

        setStatus(
          "Bob: Verifying exchange and deriving the session key..."
        );

        result = await deriveBobSessionKey({
          exchangeId: exchange.id,
          expectedInitiatorFingerprint:
            trustedFingerprint,

          onProgress: (message) => {
            if (mountedRef.current) {
              setStatus(message);
            }
          },
        });
      } else {
        throw new Error(
          "Your account is not Alice or Bob in this exchange."
        );
      }

      if (!result?.success || !result?.sessionKey) {
        throw new Error(
          "Session-key derivation was unsuccessful."
        );
      }

      sessionKeyRef.current = result.sessionKey;

      setKeyReady(true);

      setStatus(
        "Session key derived successfully. Ready to run security tests."
      );

      console.info(
        "[CipherChat][SecurityLab] Session key derived."
      );
    } catch (err) {
      console.error(
        "[CipherChat][SecurityLab] Key derivation failed:",
        err
      );

      sessionKeyRef.current = null;

      setKeyReady(false);

      setError(
        err.message ||
          "Could not derive the session key."
      );

      setStatus("");
    } finally {
      if (mountedRef.current) {
        setBusy(false);
      }
    }
  }

  /* ==========================================================
     LOAD SAMPLE MESSAGE
  ========================================================== */

  async function loadTestMessage() {
    const {
      data: messages,
      error: messageError,
    } = await supabase
      .from("messages")
      .select(MESSAGE_COLUMNS)
      .eq("conversation_id", CONVERSATION_ID)
      .order("created_at", { ascending: true })
      .limit(25);

    if (messageError) throw messageError;

    if (!messages?.length) {
      throw new Error(
        "No messages were found in the selected test conversation."
      );
    }

    // Use the earliest stored message as a reproducible sample.
    const message = messages[0];

    if (
      !message.signature ||
      !message.sender_key_id
    ) {
      throw new Error(
        "The sample message is missing its signature or sender identity."
      );
    }

    const {
      data: identity,
      error: identityError,
    } = await supabase
      .from("identity_keys")
      .select(`
        id,
        user_id,
        ed25519_public_key
      `)
      .eq("id", message.sender_key_id)
      .maybeSingle();

    if (identityError) throw identityError;

    if (!identity) {
      throw new Error(
        "The sender's registered public identity was not found."
      );
    }

    if (identity.user_id !== message.sender_id) {
      throw new Error(
        "The message sender does not match the registered identity."
      );
    }

    return {
      message,
      identity,
      messageCount: messages.length,
    };
  }

  /* ==========================================================
     RUN SECURITY TESTS
  ========================================================== */

  async function runSecurityTests() {
    const sessionKey = sessionKeyRef.current;

    if (!sessionKey) {
      setError(
        "Derive the session key before running security tests."
      );
      return;
    }

    setBusy(true);
    setError("");
    setStatus("Loading an encrypted sample message...");
    setResults([]);
    setTestedMessageId("");

    let sodium = null;
    let publicKey = null;

    try {
      const {
        message,
        identity,
        messageCount,
      } = await loadTestMessage();

      sodium = await getSodium();

      publicKey = sodium.from_base64(
        identity.ed25519_public_key,
        sodium.base64_variants.ORIGINAL
      );

      console.info(
        "[CipherChat][SecurityLab] Using an in-memory copy of a stored message.",
        {
          messageId: message.id,
          messagesFound: messageCount,
        }
      );

      const collected = [];

      async function recordTest(name, operation, progress) {
        if (mountedRef.current) {
          setStatus(progress);
        }

        const result = await executeTest(
          name,
          operation
        );

        collected.push(result);

        if (mountedRef.current) {
          setResults([...collected]);
        }

        console.info(
          `[CipherChat][SecurityLab] ${name}: ${
            result.passed ? "PASSED" : "FAILED"
          }`
        );

        return result.passed;
      }

      // ------------------------------------------------------
      // TEST 1: ORIGINAL MESSAGE
      // ------------------------------------------------------

      await recordTest(
        "Original message integrity",
        async () => {
          const signatureValid =
            await verifyMessageSignature({
              message,
              signature: message.signature,
              ed25519PublicKey: publicKey,
            });

          const decryption =
            await tryDecryptMessage({
              sessionKey,
              message,
            });

          const passed =
            signatureValid && decryption.success;

          return {
            passed,
            detail: passed
              ? "Original Ed25519 signature verified and AES-GCM decryption succeeded."
              : "The original message failed signature verification or authenticated decryption.",
          };
        },
        "Test 1/6: Checking original message integrity..."
      );

      // ------------------------------------------------------
      // TEST 2: ALTERED CIPHERTEXT
      // ------------------------------------------------------

      await recordTest(
        "Ciphertext tampering",
        async () => {
          const alteredMessage = {
            ...message,
            ciphertext: flipBase64Bit(
              message.ciphertext
            ),
          };

          const signatureValid =
            await verifyMessageSignature({
              message: alteredMessage,
              signature: message.signature,
              ed25519PublicKey: publicKey,
            });

          const decryption =
            await tryDecryptMessage({
              sessionKey,
              message: alteredMessage,
            });

          const passed =
            !signatureValid && !decryption.success;

          return {
            passed,
            detail: passed
              ? "Modified ciphertext was rejected by Ed25519 signature verification and AES-GCM authentication."
              : "Modified ciphertext was not rejected as expected.",
          };
        },
        "Test 2/6: Testing ciphertext tampering..."
      );

      // ------------------------------------------------------
      // TEST 3: ALTERED NONCE
      // ------------------------------------------------------

      await recordTest(
        "Nonce tampering",
        async () => {
          const alteredMessage = {
            ...message,
            nonce: flipBase64Bit(message.nonce),
          };

          const signatureValid =
            await verifyMessageSignature({
              message: alteredMessage,
              signature: message.signature,
              ed25519PublicKey: publicKey,
            });

          const decryption =
            await tryDecryptMessage({
              sessionKey,
              message: alteredMessage,
            });

          const passed =
            !signatureValid && !decryption.success;

          return {
            passed,
            detail: passed
              ? "Modified nonce was rejected by signature verification and AES-GCM authentication."
              : "Modified nonce was not rejected as expected.",
          };
        },
        "Test 3/6: Testing nonce tampering..."
      );

      // ------------------------------------------------------
      // TEST 4: WRONG SESSION KEY
      // ------------------------------------------------------

      await recordTest(
        "Wrong session key",
        async () => {
          const wrongSessionKey =
            await crypto.subtle.generateKey(
              {
                name: "AES-GCM",
                length: 256,
              },
              false,
              ["decrypt"]
            );

          const decryption =
            await tryDecryptMessage({
              sessionKey: wrongSessionKey,
              message,
            });

          return {
            passed: !decryption.success,
            detail: !decryption.success
              ? "An independently generated AES-256-GCM key could not decrypt the original message."
              : "The wrong session key unexpectedly decrypted the message.",
          };
        },
        "Test 4/6: Testing wrong session key..."
      );

      // ------------------------------------------------------
      // TEST 5: ALTERED MESSAGE METADATA
      // ------------------------------------------------------

      await recordTest(
        "Message metadata tampering",
        async () => {
          const alteredMessage = {
            ...message,
            conversation_id: crypto.randomUUID(),
          };

          const signatureValid =
            await verifyMessageSignature({
              message: alteredMessage,
              signature: message.signature,
              ed25519PublicKey: publicKey,
            });

          const decryption =
            await tryDecryptMessage({
              sessionKey,
              message: alteredMessage,
            });

          const passed =
            !signatureValid && !decryption.success;

          return {
            passed,
            detail: passed
              ? "Changing the conversation ID invalidated the signature and AES-GCM authenticated metadata."
              : "Modified message metadata was not rejected as expected.",
          };
        },
        "Test 5/6: Testing message metadata tampering..."
      );

      // ------------------------------------------------------
      // TEST 6: ALTERED SIGNATURE
      // ------------------------------------------------------

      await recordTest(
        "Digital signature tampering",
        async () => {
          const alteredSignature = flipBase64Bit(
            message.signature
          );

          const signatureValid =
            await verifyMessageSignature({
              message,
              signature: alteredSignature,
              ed25519PublicKey: publicKey,
            });

          return {
            passed: !signatureValid,
            detail: !signatureValid
              ? "The modified Ed25519 signature was rejected."
              : "The modified signature was unexpectedly accepted.",
          };
        },
        "Test 6/6: Testing digital signature tampering..."
      );

      // ------------------------------------------------------
      // REPLAY PROTECTION STATUS
      // ------------------------------------------------------

      collected.push({
        name: "Replay protection",
        passed: null,
        detail:
          "Not implemented yet. The current protocol does not enforce per-sender sequence numbers or replay tracking. Re-reading an existing message as part of normal message history is not a replay attack.",
      });

      if (mountedRef.current) {
        setResults([...collected]);
        setTestedMessageId(message.id);

        const passed = collected.filter(
          (item) => item.passed === true
        ).length;

        const failed = collected.filter(
          (item) => item.passed === false
        ).length;

        setStatus(
          `Security tests completed: ${passed} passed, ${failed} failed. Replay protection is still pending.`
        );
      }

      console.info(
        "[CipherChat][SecurityLab] All tests completed.",
        {
          passed: collected.filter(
            (item) => item.passed === true
          ).length,
          failed: collected.filter(
            (item) => item.passed === false
          ).length,
        }
      );
    } catch (err) {
      console.error(
        "[CipherChat][SecurityLab] Test execution failed:",
        err
      );

      if (mountedRef.current) {
        setError(
          err.message ||
            "Security tests could not be completed."
        );

        setStatus("");
      }
    } finally {
      clearBytes(sodium, publicKey);

      if (mountedRef.current) {
        setBusy(false);
      }
    }
  }

  /* ==========================================================
     RESET
  ========================================================== */

  function resetTests() {
    sessionKeyRef.current = null;

    setKeyReady(false);
    setResults([]);
    setTestedMessageId("");
    setError("");

    setStatus(
      "Security tests cleared. Derive the session key again to run another test."
    );
  }

  /* ==========================================================
     LOGOUT
  ========================================================== */

  async function handleLogout() {
    sessionKeyRef.current = null;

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
      <div className="mx-auto max-w-4xl">

        {/* HEADER */}

        <header className="mb-8 flex flex-wrap items-center justify-between gap-4">
          <div>
            <span className="rounded-full bg-indigo-50 px-3 py-1 text-xs font-semibold text-indigo-700">
              CipherChat · Security Lab
            </span>

            <h1 className="mt-4 text-3xl font-bold tracking-tight">
              Cryptographic Security Tests
            </h1>

            <p className="mt-2 text-sm leading-6 text-slate-500">
              Non-destructive tests of message integrity,
              signature verification and AES-GCM authentication.
            </p>
          </div>

          <button
            onClick={handleLogout}
            disabled={busy}
            className="rounded-xl border border-slate-200 bg-white px-4 py-2 text-sm font-semibold hover:bg-slate-100 disabled:opacity-50"
          >
            Sign out
          </button>
        </header>

        {/* ACCOUNT */}

        <section className="mb-6 rounded-2xl border border-slate-200 bg-white p-5">
          <p className="text-xs font-semibold uppercase tracking-wide text-slate-400">
            Authenticated account
          </p>

          <p className="mt-2 font-semibold">
            {loading
              ? "Checking session..."
              : user?.email || "Not signed in"}
          </p>

          <p className="mt-1 break-all text-xs text-slate-400">
            User ID: {user?.id || "Unavailable"}
          </p>

          <p className="mt-3 text-sm text-slate-500">
            Role:{" "}
            <strong>
              {isAlice
                ? "Alice — Initiator"
                : isBob
                  ? "Bob — Recipient"
                  : "Unknown"}
            </strong>
          </p>
        </section>

        {/* CONFIGURATION */}

        <section className="mb-6 rounded-2xl border border-slate-200 bg-white p-5">
          <h2 className="font-bold">
            Test configuration
          </h2>

          <p className="mt-4 text-xs font-semibold uppercase text-slate-400">
            Exchange ID
          </p>

          <p className="mt-1 break-all font-mono text-xs text-slate-600">
            {EXCHANGE_ID}
          </p>

          <p className="mt-4 text-xs font-semibold uppercase text-slate-400">
            Conversation ID
          </p>

          <p className="mt-1 break-all font-mono text-xs text-slate-600">
            {CONVERSATION_ID}
          </p>

          {isBob && (
            <div className="mt-5">
              <label
                htmlFor="alice-fingerprint"
                className="mb-2 block text-sm font-semibold"
              >
                Alice's independently verified fingerprint
              </label>

              <textarea
                id="alice-fingerprint"
                rows={3}
                value={fingerprint}
                onChange={(event) =>
                  setFingerprint(event.target.value)
                }
                disabled={busy || keyReady}
                placeholder="Enter Alice's verified fingerprint"
                className="w-full resize-none rounded-xl border border-slate-200 px-4 py-3 font-mono text-xs outline-none focus:border-indigo-500 disabled:opacity-50"
              />
            </div>
          )}

          <div className="mt-5 flex flex-wrap gap-3">
            <button
              onClick={handleDeriveKey}
              disabled={
                loading ||
                busy ||
                !user ||
                !exchange ||
                keyReady ||
                (isBob && !fingerprint.trim())
              }
              className="rounded-xl bg-indigo-600 px-5 py-3 text-sm font-semibold text-white hover:bg-indigo-700 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {busy
                ? "Working..."
                : keyReady
                  ? "Session key ready"
                  : "Derive session key"}
            </button>

            <button
              onClick={runSecurityTests}
              disabled={!keyReady || busy}
              className="rounded-xl bg-emerald-600 px-5 py-3 text-sm font-semibold text-white hover:bg-emerald-700 disabled:cursor-not-allowed disabled:opacity-50"
            >
              Run security tests
            </button>

            <button
              onClick={resetTests}
              disabled={
                busy ||
                (!keyReady && results.length === 0)
              }
              className="rounded-xl border border-slate-200 bg-white px-5 py-3 text-sm font-semibold hover:bg-slate-100 disabled:opacity-50"
            >
              Reset tests
            </button>
          </div>

          <div className="mt-4 flex items-center gap-2">
            <span
              className={`h-2.5 w-2.5 rounded-full ${
                keyReady
                  ? "bg-emerald-500"
                  : "bg-slate-300"
              }`}
            />

            <p className="text-sm text-slate-600">
              Session key:{" "}
              <strong>
                {keyReady
                  ? "Available in browser memory"
                  : "Not derived"}
              </strong>
            </p>
          </div>
        </section>

        {/* SAFETY NOTICE */}

        <section className="mb-6 rounded-xl border border-blue-200 bg-blue-50 p-4">
          <h2 className="font-bold text-blue-900">
            Non-destructive testing
          </h2>

          <p className="mt-2 text-sm leading-6 text-blue-800">
            All modified messages are temporary in-memory copies.
            No messages are inserted, updated or deleted in Supabase
            by these security tests.
          </p>
        </section>

        {/* RESULTS SUMMARY */}

        {results.length > 0 && (
          <section className="mb-6 rounded-2xl border border-slate-200 bg-white p-5">
            <h2 className="text-lg font-bold">
              Test summary
            </h2>

            <div className="mt-4 grid grid-cols-3 gap-3">
              <div className="rounded-xl bg-slate-50 p-4">
                <p className="text-xs text-slate-500">
                  Passed
                </p>

                <p className="mt-1 text-2xl font-bold text-emerald-700">
                  {passedCount}
                </p>
              </div>

              <div className="rounded-xl bg-slate-50 p-4">
                <p className="text-xs text-slate-500">
                  Failed
                </p>

                <p className="mt-1 text-2xl font-bold text-red-700">
                  {failedCount}
                </p>
              </div>

              <div className="rounded-xl bg-slate-50 p-4">
                <p className="text-xs text-slate-500">
                  Executed
                </p>

                <p className="mt-1 text-2xl font-bold text-slate-900">
                  {executedCount}
                </p>
              </div>
            </div>

            {testedMessageId && (
              <div className="mt-4">
                <p className="text-xs font-semibold uppercase text-slate-400">
                  Sample message ID
                </p>

                <p className="mt-1 break-all font-mono text-xs text-slate-600">
                  {testedMessageId}
                </p>
              </div>
            )}
          </section>
        )}

        {/* DETAILED RESULTS */}

        {results.length > 0 && (
          <section className="rounded-2xl border border-slate-200 bg-white p-5">
            <h2 className="text-lg font-bold">
              Detailed security test results
            </h2>

            <div className="mt-5 space-y-3">
              {results.map((item) => (
                <article
                  key={item.name}
                  className="rounded-xl border border-slate-200 p-4"
                >
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <h3 className="font-semibold">
                      {item.name}
                    </h3>

                    {item.passed === true && (
                      <span className="rounded-full bg-emerald-100 px-3 py-1 text-xs font-semibold text-emerald-700">
                        Passed
                      </span>
                    )}

                    {item.passed === false && (
                      <span className="rounded-full bg-red-100 px-3 py-1 text-xs font-semibold text-red-700">
                        Failed
                      </span>
                    )}

                    {item.passed === null && (
                      <span className="rounded-full bg-amber-100 px-3 py-1 text-xs font-semibold text-amber-700">
                        Not implemented
                      </span>
                    )}
                  </div>

                  <p className="mt-2 text-sm leading-6 text-slate-600">
                    {item.detail}
                  </p>
                </article>
              ))}
            </div>
          </section>
        )}

        {/* REPLAY PROTECTION */}

        <section className="mt-6 rounded-2xl border border-amber-200 bg-amber-50 p-5">
          <h2 className="font-bold text-amber-900">
            Replay protection — remaining work
          </h2>

          <p className="mt-2 text-sm leading-6 text-amber-900">
            The current protocol does not yet enforce per-sender
            sequence numbers, replay windows or duplicate-delivery
            tracking. Re-reading a stored message as part of normal
            history loading is not itself a replay attack. Explicit
            replay protection must be implemented and tested separately.
          </p>
        </section>

        {/* STATUS */}

        {status && (
          <section className="mt-6 rounded-xl border border-blue-200 bg-blue-50 p-4">
            <p className="text-sm font-semibold text-blue-900">
              Current status
            </p>

            <p className="mt-2 break-words text-sm text-blue-800">
              {status}
            </p>
          </section>
        )}

        {/* ERROR */}

        {error && (
          <section className="mt-6 rounded-xl border border-red-200 bg-red-50 p-4">
            <p className="text-sm font-semibold text-red-800">
              Security test failed
            </p>

            <p className="mt-2 break-words text-sm text-red-700">
              {error}
            </p>
          </section>
        )}

        <footer className="mt-10 text-center text-xs text-slate-400">
          CipherChat · Non-destructive cryptographic Security Lab
        </footer>
      </div>
    </main>
  );
}
