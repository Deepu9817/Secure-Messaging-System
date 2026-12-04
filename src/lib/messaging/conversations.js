import { supabase } from "@/lib/supabase";

const PROFILE_COLUMNS = "id, username, display_name";
const IDENTITY_COLUMNS = "id, user_id, fingerprint, is_active";
const EXCHANGE_COLUMNS = `
  id,
  initiator_user_id,
  recipient_user_id,
  initiator_identity_key_id,
  recipient_identity_key_id,
  initiator_fingerprint,
  recipient_fingerprint,
  status,
  created_at,
  completed_at,
  expires_at
`;

function getPeerId(exchange, userId) {
  if (exchange.initiator_user_id === userId) {
    return exchange.recipient_user_id;
  }

  if (exchange.recipient_user_id === userId) {
    return exchange.initiator_user_id;
  }

  return null;
}

function getExpectedPeerIdentity(exchange, userId) {
  if (exchange.initiator_user_id === userId) {
    return {
      fingerprint: exchange.recipient_fingerprint,
      identityKeyId: exchange.recipient_identity_key_id,
    };
  }

  if (exchange.recipient_user_id === userId) {
    return {
      fingerprint: exchange.initiator_fingerprint,
      identityKeyId: exchange.initiator_identity_key_id,
    };
  }

  return null;
}

function sortByRecent(a, b) {
  return (
    new Date(b.lastActivityAt || b.createdAt).getTime() -
    new Date(a.lastActivityAt || a.createdAt).getTime()
  );
}

/**
 * Loads direct conversations, public contacts, exchange requests and
 * locally pinned identity information for the signed-in user.
 * Message previews deliberately never include plaintext.
 */
export async function getChatHomeData(userId) {
  if (!userId) {
    throw new Error("A signed-in user ID is required.");
  }

  const [
    membershipsResult,
    profilesResult,
    identitiesResult,
    exchangesResult,
    trustedResult,
  ] = await Promise.all([
    supabase
      .from("conversation_members")
      .select("conversation_id, user_id")
      .eq("user_id", userId),

    supabase
      .from("profiles")
      .select(PROFILE_COLUMNS)
      .neq("id", userId),

    supabase
      .from("identity_keys")
      .select(IDENTITY_COLUMNS)
      .eq("is_active", true),

    supabase
      .from("key_exchanges")
      .select(EXCHANGE_COLUMNS)
      .or(
        `initiator_user_id.eq.${userId},recipient_user_id.eq.${userId}`
      )
      .order("created_at", { ascending: false })
      .limit(200),

    supabase
      .from("trusted_identities")
      .select(
        "trusted_user_id, identity_key_id, fingerprint, trust_level, updated_at"
      )
      .eq("owner_user_id", userId),
  ]);

  const firstError = [
    membershipsResult.error,
    profilesResult.error,
    identitiesResult.error,
    exchangesResult.error,
    trustedResult.error,
  ].find(Boolean);

  if (firstError) throw firstError;

  const profiles = profilesResult.data || [];
  const identities = identitiesResult.data || [];
  const exchanges = exchangesResult.data || [];
  const trustedIdentities = trustedResult.data || [];

  const profileMap = new Map(
    profiles.map((profile) => [profile.id, profile])
  );

  const identityMap = new Map(
    identities.map((identity) => [identity.user_id, identity])
  );

  const trustMap = new Map(
    trustedIdentities.map((item) => [item.trusted_user_id, item])
  );

  const acceptedExchangeMap = new Map();
  const incomingRequests = [];
  const outgoingRequests = [];

  for (const exchange of exchanges) {
    const peerId = getPeerId(exchange, userId);
    if (!peerId) continue;

    if (exchange.status === "accepted") {
      // Exchanges are ordered newest first, so preserve the first one.
      if (!acceptedExchangeMap.has(peerId)) {
        acceptedExchangeMap.set(peerId, exchange);
      }
    } else if (
      exchange.status === "pending" &&
      exchange.expires_at &&
      new Date(exchange.expires_at).getTime() > Date.now()
    ) {
      // Expired pending rows remain in the database for audit/history,
      // but they are not actionable inbox requests.
      const request = {
        ...exchange,
        peerId,
        peer: profileMap.get(peerId) || null,
      };

      if (exchange.recipient_user_id === userId) {
        incomingRequests.push(request);
      } else {
        outgoingRequests.push(request);
      }
    }
  }

  const memberships = membershipsResult.data || [];
  const conversationIds = [
    ...new Set(memberships.map((row) => row.conversation_id)),
  ];

  let conversations = [];

  if (conversationIds.length) {
    const { data: allMembers, error: allMembersError } =
      await supabase
        .from("conversation_members")
        .select("conversation_id, user_id")
        .in("conversation_id", conversationIds);

    if (allMembersError) throw allMembersError;

    const membersByConversation = new Map();

    for (const member of allMembers || []) {
      const current = membersByConversation.get(member.conversation_id) || [];
      current.push(member.user_id);
      membersByConversation.set(member.conversation_id, current);
    }

    const directPairs = [...membersByConversation.entries()]
      .filter(([conversationId, memberIds]) => {
        const uniqueIds = [...new Set(memberIds)];
        return (
          uniqueIds.length === 2 &&
          uniqueIds.includes(userId)
        );
      })
      .map(([conversationId, memberIds]) => ({
        conversationId,
        peerId: [...new Set(memberIds)].find((id) => id !== userId),
      }))
      .filter((item) => item.peerId);

    if (directPairs.length) {
      const { data: conversationRows, error: conversationError } =
        await supabase
          .from("conversations")
          .select("id, created_by, created_at")
          .in(
            "id",
            directPairs.map((item) => item.conversationId)
          );

      if (conversationError) throw conversationError;

      const pairByConversation = new Map(
        directPairs.map((item) => [item.conversationId, item.peerId])
      );

      const latestMessageRows = await Promise.all(
        directPairs.map(async (item) => {
          const { data, error } = await supabase
            .from("messages")
            .select("id, sender_id, created_at")
            .eq("conversation_id", item.conversationId)
            .order("created_at", { ascending: false })
            .order("id", { ascending: false })
            .limit(1)
            .maybeSingle();

          if (error) throw error;

          return [item.conversationId, data || null];
        })
      );

      const latestMessageMap = new Map(latestMessageRows);

      const conversationEntries = (conversationRows || []).map((conversation) => {
        const peerId = pairByConversation.get(conversation.id);
        const peer = profileMap.get(peerId) || null;
        const identity = identityMap.get(peerId) || null;
        const exchange = acceptedExchangeMap.get(peerId) || null;
        const trust = trustMap.get(peerId) || null;
        const expected = exchange
          ? getExpectedPeerIdentity(exchange, userId)
          : null;
        const trustMatches = Boolean(
          trust &&
          expected &&
          trust.fingerprint === expected.fingerprint &&
          trust.identity_key_id === expected.identityKeyId
        );
        const latestMessage = latestMessageMap.get(conversation.id);

        return {
          id: conversation.id,
          createdAt: conversation.created_at,
          peerId,
          peerName:
            peer?.display_name || peer?.username || "Unknown contact",
          peerUsername: peer?.username || "",
          peerFingerprint: identity?.fingerprint || "",
          exchange,
          trust,
          trustMatches,
          lastActivityAt:
            latestMessage?.created_at || conversation.created_at,
          hasMessages: Boolean(latestMessage),
        };
      });

      // Sort individual conversation records by actual activity first.
      // The newest active record becomes the primary chat for that contact.
      conversationEntries.sort(sortByRecent);

      // Show one inbox row per contact, but retain the other conversation
      // IDs as separate encrypted histories. Never merge their messages:
      // conversation ID is authenticated as part of message encryption.
      const conversationsByPeer = new Map();

      for (const entry of conversationEntries) {
        const existing = conversationsByPeer.get(entry.peerId);

        if (!existing) {
          conversationsByPeer.set(entry.peerId, {
            ...entry,
            historyCount: 1,
            otherHistories: [],
          });
          continue;
        }

        existing.historyCount += 1;
        existing.otherHistories.push({
          id: entry.id,
          createdAt: entry.createdAt,
          lastActivityAt: entry.lastActivityAt,
          hasMessages: entry.hasMessages,
        });
      }

      conversations = [...conversationsByPeer.values()];
      conversations.sort(sortByRecent);
    }
  }

  const contacts = profiles
    .map((profile) => {
      const identity = identityMap.get(profile.id) || null;
      const exchange = acceptedExchangeMap.get(profile.id) || null;
      const trust = trustMap.get(profile.id) || null;
      const expected = exchange
        ? getExpectedPeerIdentity(exchange, userId)
        : null;
      const trustMatches = Boolean(
        trust &&
        expected &&
        trust.fingerprint === expected.fingerprint &&
        trust.identity_key_id === expected.identityKeyId
      );

      return {
        userId: profile.id,
        name: profile.display_name || profile.username || "Unnamed user",
        username: profile.username || "",
        identity,
        exchange,
        trust,
        trustMatches,
        incomingRequest: incomingRequests.find(
          (request) => request.peerId === profile.id
        ) || null,
        outgoingRequest: outgoingRequests.find(
          (request) => request.peerId === profile.id
        ) || null,
      };
    })
    .filter((contact) => contact.identity);

  return {
    conversations,
    contacts,
    incomingRequests,
    outgoingRequests,
  };
}

/**
 * Returns a trusted, accepted exchange between the signed-in user and peer.
 */
export async function getAcceptedExchangeForPeer(userId, peerUserId) {
  if (!userId || !peerUserId || userId === peerUserId) {
    throw new Error("Two different user IDs are required.");
  }

  const { data, error } = await supabase
    .from("key_exchanges")
    .select(EXCHANGE_COLUMNS)
    .eq("status", "accepted")
    .or(
      `and(initiator_user_id.eq.${userId},recipient_user_id.eq.${peerUserId}),and(initiator_user_id.eq.${peerUserId},recipient_user_id.eq.${userId})`
    )
    .order("created_at", { ascending: false })
    .limit(1)
    .maybeSingle();

  if (error) throw error;
  return data || null;
}

/**
 * Atomically creates or returns the existing direct conversation.
 * The database function verifies the accepted key exchange.
 */
export async function getOrCreateDirectConversation(peerUserId) {
  if (!peerUserId) {
    throw new Error("Contact user ID is required.");
  }

  const { data, error } = await supabase.rpc(
    "get_or_create_direct_conversation",
    { p_peer_user_id: peerUserId }
  );

  if (error) throw error;

  const conversationId =
    typeof data === "string" ? data : data?.conversation_id;

  if (!conversationId) {
    throw new Error(
      "Supabase did not return a conversation ID."
    );
  }

  return conversationId;
}
