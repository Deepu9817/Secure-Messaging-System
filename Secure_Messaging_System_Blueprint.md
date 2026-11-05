# Secure Messaging System with End-to-End Encryption

## Optimized Project Blueprint and Flow

**Course:** INSE 6110 --- Foundations of Cryptography\
**Stack:** Next.js Pages Router, Tailwind CSS v4, Supabase
Auth/PostgreSQL/Realtime, Web Crypto API or maintained cryptographic
libraries.

## 1. Project Goal

Build an academic web messaging prototype in which users exchange
messages encrypted in their browsers. Supabase stores and relays
ciphertext and public metadata; it does not receive plaintext, private
keys, or derived session keys.

The project demonstrates: - X25519 key agreement - HKDF-SHA-256 key
derivation - Ed25519 identity signatures - AES-256-GCM message
encryption and integrity - Ciphertext tampering detection - Controlled
Man-in-the-Middle (MITM) simulation - Performance measurements

**Not production-ready:** This project does not implement a full Double
Ratchet, per-message forward secrecy, post-compromise security,
multi-device support, secure backup, or audited key lifecycle.

## 2. Objectives and Research Questions

### Objectives

1.  Design an E2EE messaging architecture.
2.  Keep plaintext and private keys client-side.
3.  Authenticate key-exchange messages.
4.  Detect tampering and reject invalid messages.
5.  Compare unauthenticated and authenticated key exchange under MITM.
6.  Measure cryptographic performance and message-size overhead.

### Research Questions

-   **RQ1:** How effectively does the system protect message
    confidentiality and integrity?
-   **RQ2:** How does authenticating key exchange affect MITM success?
-   **RQ3:** What performance overhead is introduced for different
    message sizes?

## 3. Technology Stack

  -----------------------------------------------------------------------
  Layer                   Technology              Purpose
  ----------------------- ----------------------- -----------------------
  Frontend                Next.js Pages Router    Pages and application
                                                  flow

  Styling                 Tailwind CSS v4         Responsive UI

  Authentication          Supabase Auth           User sign-in

  Database                Supabase PostgreSQL     Public keys,
                                                  conversations,
                                                  ciphertext

  Live updates            Supabase Realtime       New-message
                                                  notifications

  API                     Next.js API Routes      Validated server-side
                                                  operations

  Access control          Supabase RLS            Restrict access to
                                                  conversation members

  Cryptography            Web Crypto API /        Cryptographic
                          maintained library      operations

  Source control          Git, GitHub             Version history

  Deployment              Vercel + Supabase       Hosting
  -----------------------------------------------------------------------

### Cryptographic Suite

-   X25519 for key agreement
-   HKDF-SHA-256 for deriving keys
-   Ed25519 for identity signatures
-   AES-256-GCM for authenticated message encryption
-   Cryptographically secure random generation for nonces and ephemeral
    keys

Use vetted cryptographic APIs/libraries. Do not implement algorithms
manually. Check browser/library compatibility and record versions.

## 4. Security Model

### Assets

Message plaintext, private keys, session keys, sender identity, message
integrity.

### Adversary

An attacker may observe, modify, replace, inject, or replay
database/network records and may attempt public-key substitution during
a controlled MITM test.

### Security goals

-   **Confidentiality:** Observers cannot read encrypted message
    content.
-   **Integrity:** Changed ciphertext or authentication tags fail
    verification.
-   **Authentication:** Signed key-exchange messages and trusted
    fingerprints bind keys to identities.
-   **Authorization:** Only conversation members can access records
    through the application.

### Assumptions and limitations

-   Supabase Auth/RLS alone are not E2EE.
-   A compromised endpoint or malicious frontend script can expose
    plaintext and keys.
-   Fingerprints must be verified through a trusted mechanism; an
    unverified key directory remains vulnerable to key substitution.
-   Metadata such as identities, timing, and message sizes may remain
    visible.
-   The prototype is for controlled academic demonstration only.

## 5. Architecture

``` mermaid
flowchart LR
    A["Alice Browser<br/>Next.js Client"] -->|"Ciphertext + metadata"| S["Next.js API / Supabase"]
    S --> DB[("PostgreSQL<br/>Encrypted messages")]
    S --> RT["Supabase Realtime"]
    RT -->|"New-message notification"| B["Bob Browser<br/>Next.js Client"]
    B -->|"Fetch encrypted record"| S
    A --- AK["Alice local private keys"]
    B --- BK["Bob local private keys"]
```

### Responsibility boundaries

**Client/browser** - Generate and retain private keys. - Verify peer
identity and signatures. - Establish shared secrets and derive keys. -
Encrypt/decrypt messages. - Show plaintext only after successful
verification.

**Server/Supabase** - Authenticate requests and enforce membership. -
Store/relay ciphertext and public metadata. - Broadcast new-message
notifications. - Never decrypt messages or receive private/session keys.

## 6. Suggested Pages and Project Structure

``` text
src/
├── pages/
│   ├── index.js
│   ├── auth/login.js
│   ├── auth/signup.js
│   ├── chats/index.js
│   ├── chats/[conversationId].js
│   ├── security-lab.js
│   ├── experiment.js
│   ├── api/conversations/
│   ├── api/messages/
│   └── _app.js
├── components/
│   ├── layout/
│   ├── chat/
│   ├── security/
│   └── experiment/
├── lib/
│   ├── supabase/
│   ├── crypto/
│   ├── messaging/
│   └── validation/
└── hooks/
```

### Screens

1.  Login/signup
2.  Key setup and fingerprint verification
3.  Conversation list
4.  Chat screen
5.  Security Lab (tampering/MITM)
6.  Experiment dashboard and results export
7.  Methodology and limitations page

## 7. Database Blueprint

### `profiles`

-   `id` UUID, primary key referencing `auth.users.id`
-   `display_name` text
-   `created_at` timestamptz

### `identity_keys`

-   `user_id` UUID, primary key/profile reference
-   `agreement_public_key` text (X25519)
-   `signing_public_key` text (Ed25519)
-   `key_fingerprint` text
-   `key_version` integer
-   `created_at` timestamptz

**Never store private keys in this table.** Local private-key storage
for the prototype must be clearly described as a limitation.

### `conversations`

-   `id` UUID primary key
-   `created_by` UUID
-   `created_at` timestamptz

### `conversation_members`

-   `conversation_id` UUID
-   `user_id` UUID
-   `joined_at` timestamptz
-   Composite primary key: `(conversation_id, user_id)`

### `messages`

-   `id` UUID primary key
-   `conversation_id` UUID
-   `sender_id` UUID
-   `ciphertext` text (encoded AES-GCM output including tag)
-   `nonce` text
-   `signature` text
-   `key_version` integer
-   `client_message_id` UUID (idempotency)
-   `created_at` timestamptz

Bind conversation/sender/recipient/protocol/key-version context into a
canonical envelope and/or AES-GCM Additional Authenticated Data (AAD).
Define canonical serialization before signing; do not assume arbitrary
JSON serialization is stable.

### RLS rules

-   Members can read only their conversations.
-   Inserts require authenticated sender identity and membership.
-   Users cannot modify another user's profile or identity keys.
-   Membership/key updates must follow controlled policies.
-   Test policies using separate authenticated accounts; frontend checks
    are not sufficient.

## 8. Protocol and End-to-End Flow

### A. Identity setup

1.  Alice and Bob sign in.
2.  Each browser generates X25519 and Ed25519 key pairs.
3.  Clients publish public keys and key metadata only.
4.  Users verify peer fingerprints through the demo's trust mechanism.
5.  Private keys remain on clients.

### B. Authenticated key establishment

``` mermaid
sequenceDiagram
    participant A as Alice Browser
    participant S as Next.js / Supabase
    participant B as Bob Browser
    A->>S: Request Bob public-key metadata
    S-->>A: Public keys + fingerprint
    A->>A: Verify Bob identity; create ephemeral X25519 key
    A->>A: Sign canonical exchange envelope
    A->>S: Publish ephemeral public key + signature
    S-->>B: Relay exchange envelope
    B->>B: Verify Alice signature and identity
    A->>A: Compute X25519 shared secret
    B->>B: Compute matching X25519 shared secret
    A->>A: HKDF-SHA-256 derives session key
    B->>B: HKDF-SHA-256 derives matching session key
```

Protocol details: - Sign a canonical, context-bound exchange envelope. -
Include protocol version, sender/recipient IDs, ephemeral public key,
and key identifiers. - Validate key formats and reject unexpected
values. - Use HKDF with explicit salt and context-specific `info`. -
Never use raw X25519 output directly as an AES key. - Bind roles and
identities into the derived-key context.

### C. Message sending and receiving

``` mermaid
sequenceDiagram
    participant A as Alice Browser
    participant DB as Supabase
    participant B as Bob Browser
    A->>A: Compose plaintext
    A->>A: Generate unique AES-GCM nonce
    A->>A: Encrypt with session key + AAD
    A->>A: Sign canonical encrypted envelope
    A->>DB: Send ciphertext, nonce, signature, metadata
    DB-->>B: Realtime notification / encrypted record
    B->>B: Validate context and sender signature
    B->>B: AES-GCM decrypt and authenticate
    B-->>B: Display plaintext only if checks pass
```

### Logical encrypted envelope

``` json
{
  "protocol_version": "1",
  "message_id": "uuid",
  "conversation_id": "uuid",
  "sender_id": "uuid",
  "recipient_id": "uuid",
  "key_version": 1,
  "nonce": "base64url",
  "ciphertext": "base64url",
  "signature": "base64url",
  "created_at": "timestamp"
}
```

This is illustrative. Define exactly which canonical bytes are signed
and which fields are authenticated as AAD. AES-GCM output includes an
authentication tag; encode/store it consistently.

### Recipient verification

1.  Confirm conversation membership.
2.  Validate structure and protocol version.
3.  Resolve sender's trusted signing key.
4.  Verify Ed25519 signature over canonical envelope.
5.  Check sender, recipient, conversation, and key version.
6.  Decrypt using AES-GCM and expected AAD.
7.  Reject message if signature or AEAD authentication fails.
8.  Handle duplicate IDs and consider replay detection.

## 9. Security Demonstrations

### Normal communication

-   Verify identities, establish matching session key, send and decrypt
    a message.
-   **Expected:** Authenticated decryption succeeds and plaintext
    matches.

### Ciphertext tampering

-   Alter a ciphertext bit, nonce, or authentication tag in the Security
    Lab.
-   **Expected:** Signature verification and/or AES-GCM authentication
    fails; plaintext is not displayed.

### MITM without authentication

-   In a controlled test, attacker substitutes keys and establishes
    separate keys with Alice and Bob.
-   **Expected:** Vulnerable unauthenticated flow may permit
    interception and relay.

### MITM with authentication

-   Repeat with identity signatures and verified fingerprints.
-   **Expected:** Key substitution is rejected, assuming the identity
    key is trusted and uncompromised.

Keep this simulation local to the project. Do not intercept real users'
traffic.

## 10. Performance Evaluation

### Synthetic message sizes

64 bytes, 256 bytes, 1 KB, and 4 KB. Use a fixed, documented repetition
count (e.g. 100 trials after warm-up), and record browser, device,
library version, and test environment.

### Metrics

-   Identity/ephemeral key generation time
-   Session establishment time (X25519 + HKDF + checks)
-   Encryption and decryption time
-   End-to-end send latency
-   Payload overhead versus plaintext size
-   Tampering rejection rate
-   MITM success rate without authentication
-   MITM prevention/rejection rate with authentication

Use browser `performance.now()` for local timing. Report mean and
median; optionally standard deviation and p95. Do not claim statistical
significance without suitable analysis.

  --------------------------------------------------------------------------
    Message size     Encryption     Decryption  Session setup   Overhead (%)
                           (ms)           (ms)           (ms) 
  -------------- -------------- -------------- -------------- --------------
            64 B            ---            ---            ---            ---

           256 B            ---            ---            ---            ---

            1 KB            ---            ---            ---            ---

            4 KB            ---            ---            ---            ---
  --------------------------------------------------------------------------

## 11. Development Phases

### Phase 1 --- Foundation

-   Initialize Next.js Pages Router and Tailwind.
-   Set up Git/GitHub and project structure.
-   Configure Supabase and environment variables.
-   **Deliverable:** App runs and connects to Supabase.

### Phase 2 --- Auth and database

-   Implement signup/login/logout.
-   Create schema, indexes, and RLS policies.
-   Implement conversation creation/membership.
-   **Deliverable:** Two users can access only authorized conversations.

### Phase 3 --- Cryptographic identity

-   Generate client-side keys.
-   Publish public keys/fingerprints.
-   Implement peer fingerprint verification.
-   **Deliverable:** Public identity exchange works without uploading
    private keys.

### Phase 4 --- Key establishment

-   Implement X25519 and HKDF.
-   Sign and validate exchange envelopes.
-   Test that both users derive matching keys.
-   **Deliverable:** Authenticated session setup and rejection of
    invalid exchange data.

### Phase 5 --- Encrypted messaging

-   Implement AES-GCM nonce, AAD, encryption, and decryption.
-   Sign encrypted envelopes.
-   Persist encrypted messages and add Realtime updates.
-   **Deliverable:** Two users exchange E2EE messages.

### Phase 6 --- Security Lab

-   Implement tampering tests.
-   Implement unauthenticated MITM and authenticated defense.
-   Record outcomes.
-   **Deliverable:** Repeatable security demonstrations.

### Phase 7 --- Experiments

-   Run performance trials for each message size.
-   Calculate metrics and export results.
-   Create charts and interpret findings.
-   **Deliverable:** Reproducible dataset and evaluation.

### Phase 8 --- Report and presentation

-   Document architecture, threat model, implementation, and results.
-   Discuss limitations and future work.
-   Include accurate AI assistance disclosure per course policy.
-   **Deliverable:** Final report and demo/presentation.

## 12. Testing Checklist

### Functional

-   [ ] Auth works.
-   [ ] Membership checks and RLS work.
-   [ ] Public-key registration/retrieval works.
-   [ ] Alice and Bob derive the same session key.
-   [ ] Valid messages decrypt correctly.
-   [ ] Realtime notification works.
-   [ ] Duplicate notifications do not duplicate messages.

### Security

-   [ ] Plaintext is never sent to API/database.
-   [ ] Private and derived keys are never uploaded.
-   [ ] Non-members cannot read messages.
-   [ ] Invalid signatures are rejected.
-   [ ] Altered ciphertext/tag is rejected.
-   [ ] Unexpected context/key version is rejected.
-   [ ] Authenticated key substitution is rejected.
-   [ ] Logs contain no plaintext or secret key material.

### Evaluation

-   [ ] Test sizes/repetitions/environment are documented.
-   [ ] Timing method is consistent.
-   [ ] Results can be exported and reproduced.
-   [ ] Limitations are stated.

## 13. Recommended Implementation Order

1.  Initialize project and Supabase connection.
2.  Add authentication and RLS.
3.  Define protocol envelope, trust assumptions, and threat model.
4.  Implement and unit-test crypto functions in isolation.
5.  Implement identity keys and fingerprint verification.
6.  Implement authenticated key establishment.
7.  Implement encrypted envelopes and verification.
8.  Add database persistence.
9.  Add Realtime and chat UI.
10. Build tampering and MITM lab.
11. Add performance testing and export.
12. Test, document, deploy, and prepare demo.

## 14. Final Demonstration Sequence

1.  Sign in as Alice and Bob in separate sessions.
2.  Show public-key fingerprints and verify identities.
3.  Establish a secure session and send a normal message.
4.  Show Supabase stores ciphertext, not plaintext.
5.  Tamper with a ciphertext/tag and show rejection.
6.  Demonstrate MITM in the unauthenticated flow.
7.  Show authenticated flow rejecting key substitution.
8.  Run performance trials and present results.
9.  Explain threat assumptions, limitations, and future work.

## 15. AI Assistance Disclosure

AI may assist with understanding concepts, debugging, or documentation
where permitted by the course policy. The author must review and
understand the implementation, cryptographic choices, tests, and
results, and disclose AI assistance accurately as required.

## Definition of Done

The project is complete when two authenticated users exchange encrypted
messages; Supabase stores only encrypted payloads and public metadata;
tampering is rejected; the controlled MITM experiment contrasts
unauthenticated and authenticated key exchange; performance results are
reproducible; and the report explains the architecture, evidence,
assumptions, and limitations.
