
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
  createKeyConfirmation,
  respondToKeyConfirmation,
  verifyKeyConfirmationAck,
} from "@/lib/crypto/key-confirmation";

const TABLE = "key_confirmation_messages";
const POLL_INTERVAL_MS = 1000;
const TIMEOUT_MS = 120_000;

/* ============================================================
   HELPERS
============================================================ */

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function createAttemptId() {
  if (
    typeof crypto === "undefined" ||
    typeof crypto.randomUUID !== "function"
  ) {
    throw new Error(
      "Secure random UUID generation is unavailable in this browser."
    );
  }

  return crypto.randomUUID();
}

function getEnvelope(result) {
  return result?.envelope ?? result;
}

async function insertConfirmationMessage({
  exchangeId,
  attemptId,
  senderId,
  recipientId,
  messageType,
  envelope = null,
}) {
  console.info(
    `[CipherChat] START database insert: ${messageType}`
  );

  const { error } = await supabase
    .from(TABLE)
    .insert({
      exchange_id: exchangeId,
      attempt_id: attemptId,
      sender_id: senderId,
      recipient_id: recipientId,
      message_type: messageType,
      envelope,
    });

  if (error) {
    console.error(
      `[CipherChat] FAILED database insert: ${messageType}`,
      error
    );

    throw error;
  }

  console.info(
    `[CipherChat] DONE database insert: ${messageType}`
  );
}

/**
 * Poll Supabase until a matching row appears or the timeout expires.
 */
async function waitForRow({
  load,
  timeoutMs = TIMEOUT_MS,
  waitingMessage,
  onWaiting,
}) {
  const deadline = Date.now() + timeoutMs;
  let waitingNotified = false;
  let pollCount = 0;

  console.info("[CipherChat] Started database polling.");

  while (Date.now() < deadline) {
    pollCount += 1;

    const { data, error } = await load();

    if (error) {
      console.error(
        "[CipherChat] Database polling failed:",
        error
      );

      throw error;
    }

    if (data) {
      console.info(
        `[CipherChat] Database record found after ${pollCount} poll(s).`
      );

      return data;
    }

    if (!waitingNotified && onWaiting) {
      onWaiting(waitingMessage);
      waitingNotified = true;
    }

    await delay(POLL_INTERVAL_MS);
  }

  console.error(
    "[CipherChat] Database polling timed out:",
    waitingMessage
  );

  throw new Error(
    waitingMessage || "The confirmation operation timed out."
  );
}

function getLatestBobReadyQuery(exchangeId, bobId, aliceId) {
  return supabase
    .from(TABLE)
    .select("id, exchange_id, attempt_id, created_at")
    .eq("exchange_id", exchangeId)
    .eq("sender_id", bobId)
    .eq("recipient_id", aliceId)
    .eq("message_type", "ready")
    .order("created_at", { ascending: false })
    .limit(1)
    .maybeSingle();
}

/* ============================================================
   PAGE
============================================================ */

export default function KeyConfirmationTest() {
  const [user, setUser] = useState(null);
  const [exchanges, setExchanges] = useState([]);
  const [fingerprints, setFingerprints] = useState({});

  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState(null);

  const [status, setStatus] = useState("");
  const [error, setError] = useState("");
  const [completed, setCompleted] = useState(null);

  // Non-extractable session CryptoKey stays in memory only.
  const sessionKeyRef = useRef(null);

  const mountedRef = useRef(true);

  /* ==========================================================
     LOAD ACCEPTED EXCHANGES
  ========================================================== */

  const loadExchanges = useCallback(async () => {
    setLoading(true);
    setError("");
    setStatus("");

    console.info("[CipherChat] Loading accepted exchanges.");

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

      const columns = `
        id,
        initiator_user_id,
        recipient_user_id,
        initiator_fingerprint,
        status,
        created_at,
        expires_at,
        completed_at
      `;

      const [
        initiatedResult,
        receivedResult,
      ] = await Promise.all([
        supabase
          .from("key_exchanges")
          .select(columns)
          .eq("initiator_user_id", currentUser.id)
          .eq("status", "accepted")
          .order("created_at", { ascending: false }),

        supabase
          .from("key_exchanges")
          .select(columns)
          .eq("recipient_user_id", currentUser.id)
          .eq("status", "accepted")
          .order("created_at", { ascending: false }),
      ]);

      if (initiatedResult.error) {
        throw initiatedResult.error;
      }

      if (receivedResult.error) {
        throw receivedResult.error;
      }

      const initiated = (
        initiatedResult.data || []
      ).map((exchange) => ({
        ...exchange,
        role: "alice",
      }));

      const received = (
        receivedResult.data || []
      ).map((exchange) => ({
        ...exchange,
        role: "bob",
      }));

      setExchanges([...initiated, ...received]);

      console.info(
        "[CipherChat] Accepted exchanges loaded:",
        initiated.length + received.length
      );
    } catch (err) {
      console.error(
        "[CipherChat] Could not load accepted exchanges:",
        err
      );

      setError(
        err.message || "Could not load accepted exchanges."
      );
    } finally {
      setLoading(false);
    }
  }, []);

  /* ==========================================================
     INITIAL LOAD / CLEANUP
  ========================================================== */

  useEffect(() => {
    mountedRef.current = true;

    loadExchanges();

    return () => {
      mountedRef.current = false;
      sessionKeyRef.current = null;
    };
  }, [loadExchanges]);

  /* ==========================================================
     BOB: DERIVE KEY, PUBLISH READY, RECEIVE CHALLENGE
  ========================================================== */

  async function startBobConfirmation(exchange) {
    if (!user?.id) {
      setError("Bob's authenticated user session is unavailable.");
      return;
    }

    const expectedFingerprint =
      fingerprints[exchange.id]?.trim() || "";

    if (!expectedFingerprint) {
      setError(
        "Enter Alice's independently verified fingerprint."
      );
      return;
    }

    if (
      expectedFingerprint.toLowerCase() !==
      (exchange.initiator_fingerprint || "").toLowerCase()
    ) {
      setError(
        "Fingerprint mismatch. Do not continue."
      );
      return;
    }

    console.clear();

    console.info(
      "[CipherChat][Bob] Starting key confirmation."
    );

    setBusyId(exchange.id);
    setError("");
    setStatus("Starting Bob's key-confirmation process...");
    setCompleted(null);

    sessionKeyRef.current = null;

    let succeeded = false;

    try {
      // ------------------------------------------------------
      // 1. Verify exchange and derive Bob's session key
      // ------------------------------------------------------

      const result = await deriveBobSessionKey({
        exchangeId: exchange.id,
        expectedInitiatorFingerprint: expectedFingerprint,

        onProgress: (message) => {
          if (mountedRef.current) {
            setStatus(message);
          }
        },
      });

      if (!result.success || !result.sessionKey) {
        throw new Error(
          "Bob's session-key derivation failed."
        );
      }

      console.info(
        "[CipherChat][Bob] Session key derived successfully."
      );

      sessionKeyRef.current = {
        exchangeId: exchange.id,
        key: result.sessionKey,
      };

      setStatus(
        "Bob's session key derived. Preparing readiness message..."
      );

      // ------------------------------------------------------
      // 2. Generate unique attempt ID
      // ------------------------------------------------------

      const attemptId = createAttemptId();

      console.info(
        "[CipherChat][Bob] Confirmation attempt created."
      );

      // ------------------------------------------------------
      // 3. Publish Bob's ready message
      // ------------------------------------------------------

      setStatus(
        "Publishing Bob's ready message to Supabase..."
      );

      console.info(
        "[CipherChat][Bob] Publishing ready message."
      );

      await insertConfirmationMessage({
        exchangeId: exchange.id,
        attemptId,
        senderId: user.id,
        recipientId: exchange.initiator_user_id,
        messageType: "ready",
        envelope: null,
      });

      console.info(
        "[CipherChat][Bob] Ready message published successfully."
      );

      setStatus(
        "Bob's key is ready. Waiting for Alice's encrypted challenge..."
      );

      // ------------------------------------------------------
      // 4. Wait for Alice's challenge for this attempt
      // ------------------------------------------------------

      const challengeRow = await waitForRow({
        load: () =>
          supabase
            .from(TABLE)
            .select(
              "id, attempt_id, sender_id, recipient_id, envelope"
            )
            .eq("exchange_id", exchange.id)
            .eq("attempt_id", attemptId)
            .eq("sender_id", exchange.initiator_user_id)
            .eq("recipient_id", user.id)
            .eq("message_type", "challenge")
            .maybeSingle(),

        waitingMessage:
          "Timed out waiting for Alice's encrypted challenge.",

        onWaiting: setStatus,
      });

      if (!challengeRow.envelope) {
        throw new Error(
          "Alice's challenge envelope is empty."
        );
      }

      console.info(
        "[CipherChat][Bob] Alice's challenge received."
      );

      setStatus(
        "Challenge received. Verifying possession of the session key..."
      );

      // ------------------------------------------------------
      // 5. Decrypt challenge and create acknowledgement
      // ------------------------------------------------------

      console.info(
        "[CipherChat][Bob] Starting challenge verification."
      );

      const response = await respondToKeyConfirmation({
        sessionKey: result.sessionKey,
        envelope: challengeRow.envelope,
        exchangeId: exchange.id,

        // Temporary testing context until conversations exist.
        conversationId: exchange.id,

        aliceId: exchange.initiator_user_id,
        bobId: user.id,
      });

      const ackEnvelope = getEnvelope(response);

      if (!ackEnvelope) {
        throw new Error(
          "Bob could not create an encrypted acknowledgement."
        );
      }

      console.info(
        "[CipherChat][Bob] Encrypted acknowledgement created."
      );

      // ------------------------------------------------------
      // 6. Store encrypted acknowledgement
      // ------------------------------------------------------

      setStatus(
        "Publishing Bob's encrypted acknowledgement..."
      );

      await insertConfirmationMessage({
        exchangeId: exchange.id,
        attemptId,
        senderId: user.id,
        recipientId: exchange.initiator_user_id,
        messageType: "ack",
        envelope: ackEnvelope,
      });

      succeeded = true;

      setCompleted({
        role: "bob",
        exchangeId: exchange.id,
        attemptId,
        verifiedAt: result.verifiedAt,
        offerVerified: result.offerSignatureVerified,
        responseVerified: result.responseSignatureVerified,
      });

      setStatus(
        "Bob decrypted Alice's challenge and stored the encrypted acknowledgement. Alice must now verify it."
      );

      console.info(
        "[CipherChat][Bob] Confirmation response completed."
      );
    } catch (err) {
      console.error(
        "[CipherChat][Bob] Key confirmation failed:",
        err
      );

      sessionKeyRef.current = null;

      setError(
        err.message || "Bob's key confirmation failed."
      );

      setStatus("");
    } finally {
      if (!succeeded) {
        sessionKeyRef.current = null;
      }

      if (mountedRef.current) {
        setBusyId(null);
      }
    }
  }

  /* ==========================================================
     ALICE: DERIVE KEY, SEND CHALLENGE, VERIFY ACK
  ========================================================== */

  async function startAliceConfirmation(exchange) {
    if (!user?.id) {
      setError("Alice's authenticated user session is unavailable.");
      return;
    }

    console.clear();

    console.info(
      "[CipherChat][Alice] Starting key confirmation."
    );

    setBusyId(exchange.id);
    setError("");
    setStatus(
      "Verifying Bob's signed response and deriving Alice's session key..."
    );
    setCompleted(null);

    sessionKeyRef.current = null;

    let succeeded = false;

    try {
      // ------------------------------------------------------
      // 1. Verify Bob's response and derive Alice's session key
      // ------------------------------------------------------

      console.info(
        "[CipherChat][Alice] Verifying Bob's response."
      );

      const result = await verifyKeyExchangeResponse(
        exchange.id
      );

      if (!result.success || !result.sessionKey) {
        throw new Error(
          "Alice's session-key derivation failed."
        );
      }

      sessionKeyRef.current = {
        exchangeId: exchange.id,
        key: result.sessionKey,
      };

      console.info(
        "[CipherChat][Alice] Session key derived successfully."
      );

      // ------------------------------------------------------
      // 2. Wait for Bob's readiness record
      // ------------------------------------------------------

      setStatus(
        "Alice's key is ready. Waiting for Bob's readiness message..."
      );

      const readyRow = await waitForRow({
        load: () =>
          getLatestBobReadyQuery(
            exchange.id,
            exchange.recipient_user_id,
            user.id
          ),

        waitingMessage:
          "Timed out waiting for Bob. Open Bob's page and click 'Derive key and wait for Alice'.",

        onWaiting: setStatus,
      });

      const attemptId = readyRow.attempt_id;

      if (!attemptId) {
        throw new Error(
          "Bob's readiness record has no attempt ID."
        );
      }

      console.info(
        "[CipherChat][Alice] Bob's readiness message received."
      );

      setStatus(
        "Bob is ready. Creating Alice's encrypted challenge..."
      );

      // ------------------------------------------------------
      // 3. Create encrypted challenge
      // ------------------------------------------------------

      const confirmation = await createKeyConfirmation({
        sessionKey: result.sessionKey,
        exchangeId: exchange.id,

        // Temporary testing context until conversations exist.
        conversationId: exchange.id,

        aliceId: user.id,
        bobId: exchange.recipient_user_id,
      });

      if (
        !confirmation?.envelope ||
        !confirmation?.challenge
      ) {
        throw new Error(
          "Alice could not create the encrypted challenge."
        );
      }

      console.info(
        "[CipherChat][Alice] Encrypted challenge created."
      );

      // ------------------------------------------------------
      // 4. Store encrypted challenge
      // ------------------------------------------------------

      await insertConfirmationMessage({
        exchangeId: exchange.id,
        attemptId,
        senderId: user.id,
        recipientId: exchange.recipient_user_id,
        messageType: "challenge",
        envelope: confirmation.envelope,
      });

      setStatus(
        "Encrypted challenge stored. Waiting for Bob's acknowledgement..."
      );

      // ------------------------------------------------------
      // 5. Wait for Bob's acknowledgement
      // ------------------------------------------------------

      const ackRow = await waitForRow({
        load: () =>
          supabase
            .from(TABLE)
            .select(
              "id, attempt_id, sender_id, recipient_id, envelope"
            )
            .eq("exchange_id", exchange.id)
            .eq("attempt_id", attemptId)
            .eq("sender_id", exchange.recipient_user_id)
            .eq("recipient_id", user.id)
            .eq("message_type", "ack")
            .maybeSingle(),

        waitingMessage:
          "Timed out waiting for Bob's encrypted acknowledgement.",

        onWaiting: setStatus,
      });

      if (!ackRow.envelope) {
        throw new Error(
          "Bob's acknowledgement envelope is empty."
        );
      }

      console.info(
        "[CipherChat][Alice] Bob's acknowledgement received."
      );

      // ------------------------------------------------------
      // 6. Verify Bob's acknowledgement
      // ------------------------------------------------------

      setStatus(
        "Verifying Bob's encrypted acknowledgement..."
      );

      const verification = await verifyKeyConfirmationAck({
        sessionKey: result.sessionKey,
        envelope: ackRow.envelope,
        challenge: confirmation.challenge,
        exchangeId: exchange.id,
        conversationId: exchange.id,
        aliceId: user.id,
        bobId: exchange.recipient_user_id,
      });

      if (
        verification === false ||
        verification?.success === false
      ) {
        throw new Error(
          "Bob's acknowledgement did not match Alice's challenge."
        );
      }

      succeeded = true;

      setCompleted({
        role: "alice",
        exchangeId: exchange.id,
        attemptId,
        verifiedAt: result.verifiedAt,
        confirmationVerifiedAt: new Date().toISOString(),
        bobSignatureVerified: result.bobSignatureVerified,
        identityRecordsMatch: result.identityRecordsMatch,
      });

      setStatus(
        "Key confirmation successful. Alice verified Bob's encrypted acknowledgement."
      );

      console.info(
        "[CipherChat][Alice] Key confirmation completed successfully."
      );
    } catch (err) {
      console.error(
        "[CipherChat][Alice] Key confirmation failed:",
        err
      );

      sessionKeyRef.current = null;

      setError(
        err.message || "Alice's key confirmation failed."
      );

      setStatus("");
    } finally {
      if (!succeeded) {
        sessionKeyRef.current = null;
      }

      if (mountedRef.current) {
        setBusyId(null);
      }
    }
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
      <div className="mx-auto max-w-5xl">

        <header className="mb-8 flex flex-wrap items-center justify-between gap-4">
          <div>
            <span className="rounded-full bg-indigo-50 px-3 py-1 text-xs font-semibold text-indigo-700">
              CipherChat · Development
            </span>

            <h1 className="mt-4 text-3xl font-bold tracking-tight">
              Session Key Confirmation
            </h1>

            <p className="mt-2 text-sm text-slate-500">
              Database-backed encrypted challenge and
              acknowledgement test.
            </p>
          </div>

          <div className="flex gap-2">
            <button
              onClick={loadExchanges}
              disabled={loading || !!busyId}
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

        <section className="mb-6 rounded-2xl border border-indigo-100 bg-indigo-50 p-5">
          <h2 className="font-bold text-indigo-950">
            Test sequence
          </h2>

          <ol className="mt-3 list-decimal space-y-2 pl-5 text-sm text-indigo-900">
            <li>
              Start Bob first. He derives his key and stores a
              readiness record.
            </li>
            <li>
              Keep Bob's browser open while it waits for Alice.
            </li>
            <li>
              Start Alice. She derives her key and retrieves
              Bob's latest readiness record.
            </li>
            <li>
              Alice stores an encrypted challenge.
            </li>
            <li>
              Bob retrieves the challenge, decrypts it, and
              stores his encrypted acknowledgement.
            </li>
            <li>
              Alice retrieves and verifies the acknowledgement.
            </li>
          </ol>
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
                Alice must create an exchange and Bob must
                accept it first.
              </p>
            </div>
          )}

          <div className="space-y-5">
            {exchanges.map((exchange) => {
              const isAlice =
                exchange.initiator_user_id === user?.id;

              const fingerprint =
                fingerprints[exchange.id] || "";

              const fingerprintMatches =
                fingerprint.trim().toLowerCase() ===
                (
                  exchange.initiator_fingerprint || ""
                ).toLowerCase();

              return (
                <article
                  key={exchange.id}
                  className="rounded-2xl border border-slate-200 bg-white p-6 shadow-sm"
                >
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <h3 className="text-lg font-bold">
                      {isAlice
                        ? "Alice — Initiator"
                        : "Bob — Recipient"}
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

                  <p className="mt-3 text-sm text-slate-500">
                    Created:{" "}
                    {new Date(
                      exchange.created_at
                    ).toLocaleString()}
                  </p>

                  {!isAlice && (
                    <div className="mt-5">
                      <p className="text-xs font-semibold uppercase tracking-wide text-slate-400">
                        Alice's registered fingerprint
                      </p>

                      <p className="mt-2 break-all rounded-xl bg-slate-50 p-3 font-mono text-xs leading-6">
                        {exchange.initiator_fingerprint}
                      </p>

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
                        disabled={!!busyId}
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
                    </div>
                  )}

                  <button
                    onClick={() =>
                      isAlice
                        ? startAliceConfirmation(exchange)
                        : startBobConfirmation(exchange)
                    }
                    disabled={
                      !!busyId ||
                      (!isAlice && !fingerprintMatches)
                    }
                    className="mt-6 w-full rounded-xl bg-indigo-600 px-5 py-3 text-sm font-semibold text-white transition hover:bg-indigo-700 disabled:cursor-not-allowed disabled:opacity-50 sm:w-auto"
                  >
                    {busyId === exchange.id
                      ? "Working..."
                      : isAlice
                        ? "Verify response and confirm session key"
                        : "Derive key and wait for Alice"}
                  </button>
                </article>
              );
            })}
          </div>
        </section>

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

        {completed && (
          <section className="mt-6 rounded-2xl border border-emerald-200 bg-emerald-50 p-6">
            <h2 className="text-xl font-bold text-emerald-900">
              {completed.role === "alice"
                ? "Alice verified Bob's key confirmation"
                : "Bob sent the encrypted acknowledgement"}
            </h2>

            <ul className="mt-4 space-y-2 text-sm text-emerald-800">
              {completed.role === "alice" ? (
                <>
                  <li>
                    ✓ Bob's signed response was verified.
                  </li>
                  <li>
                    ✓ Alice derived her session key.
                  </li>
                  <li>
                    ✓ Bob decrypted Alice's challenge.
                  </li>
                  <li>
                    ✓ Alice verified Bob's encrypted acknowledgement.
                  </li>
                </>
              ) : (
                <>
                  <li>
                    ✓ Alice's offer signature was verified.
                  </li>
                  <li>
                    ✓ Bob's response signature was verified.
                  </li>
                  <li>
                    ✓ Bob derived his session key.
                  </li>
                  <li>
                    ✓ Bob decrypted Alice's challenge.
                  </li>
                  <li>
                    ✓ Bob stored the encrypted acknowledgement.
                  </li>
                </>
              )}
            </ul>

            <p className="mt-4 text-xs text-emerald-700">
              Key derivation verified at:{" "}
              {new Date(
                completed.verifiedAt
              ).toLocaleString()}
            </p>

            {completed.confirmationVerifiedAt && (
              <p className="mt-2 text-xs text-emerald-700">
                Acknowledgement verified at:{" "}
                {new Date(
                  completed.confirmationVerifiedAt
                ).toLocaleString()}
              </p>
            )}

            <p className="mt-3 break-all font-mono text-xs text-emerald-700">
              Exchange ID: {completed.exchangeId}
            </p>

            <p className="mt-2 break-all font-mono text-xs text-emerald-700">
              Attempt ID: {completed.attemptId}
            </p>

            <p className="mt-4 text-sm font-semibold text-emerald-900">
              Session keys remain in browser memory. They are
              never displayed or uploaded.
            </p>
          </section>
        )}

        {error && (
          <section className="mt-6 rounded-xl border border-red-200 bg-red-50 p-4">
            <p className="text-sm font-semibold text-red-800">
              Test failed
            </p>

            <p className="mt-2 break-words text-sm text-red-700">
              {error}
            </p>
          </section>
        )}

        <footer className="mt-10 text-center text-xs text-slate-400">
          CipherChat · Database-backed key confirmation test
        </footer>
      </div>
    </main>
  );
}
