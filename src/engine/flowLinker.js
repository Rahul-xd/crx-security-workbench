const HIGH_RISK_SINKS = [
  "fetch",
  "XMLHttpRequest",
  "WebSocket",
  "navigator.sendBeacon",
  "chrome.cookies",
  "chrome.scripting",
  "chrome.declarativeNetRequest",
  "chrome.webRequest",
  "chrome.debugger",
  "chrome.proxy",
  "eval",
  "Function",
];

const UNTRUSTED_CONTEXTS = new Set(["CS_MAIN", "CS_ISOLATED", "WAR"]);
const RISK_ORDER = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, INFO: 3 };
const MAX_WILDCARD_EDGES_PER_RECEIVER = 8;

function getDangerousSinks(receiver) {
  return (receiver.nearbySinks ?? []).filter((sink) =>
    HIGH_RISK_SINKS.some((h) => sink === h || sink.startsWith(`${h}.`))
  );
}

function scoreFlow(sender, receiver) {
  const dangerousSinks = getDangerousSinks(receiver);

  if (
    UNTRUSTED_CONTEXTS.has(sender.context) &&
    receiver.context === "SW" &&
    dangerousSinks.length > 0
  ) {
    return {
      risk: "CRITICAL",
      reason: `Untrusted ${sender.context} reaches privileged SW sinks (${dangerousSinks.join(", ")}).`,
    };
  }

  if (sender.channel === "external.message" && dangerousSinks.length > 0) {
    return {
      risk: "CRITICAL",
      reason: `External message triggers privileged sinks (${dangerousSinks.join(", ")}).`,
    };
  }

  if (
    (sender.context === "CS_MAIN" || sender.context === "WAR") &&
    receiver.context === "CS_ISOLATED"
  ) {
    return {
      risk: "HIGH",
      reason: `${sender.context} script bridges into privileged ISOLATED content script.`,
    };
  }

  if (sender.channel === "storage" && receiver.context === "SW" && dangerousSinks.length > 0) {
    return {
      risk: "HIGH",
      reason: `Async storage handoff reaches SW sinks (${dangerousSinks.join(", ")}).`,
    };
  }

  if (sender.context === "SANDBOX" && dangerousSinks.length > 0) {
    return {
      risk: "HIGH",
      reason: `Sandboxed page communicates with handler invoking ${dangerousSinks.join(", ")}.`,
    };
  }

  if (dangerousSinks.length > 0) {
    return {
      risk: "MEDIUM",
      reason: `Cross-context flow terminates near sinks (${dangerousSinks.join(", ")}).`,
    };
  }

  return {
    risk: "INFO",
    reason: `Cross-context handoff (${sender.context} -> ${receiver.context}).`,
  };
}

/**
 * Links 1-hop cross-context sender -> receiver endpoints across all 5 extension channels
 * and sorts results deterministically from CRITICAL down to INFO.
 */
export function linkCrossContextFlows(endpoints) {
  const senders = endpoints.filter((e) => e.role === "sender");
  const receivers = endpoints.filter((e) => e.role === "receiver");

  const edges = [];
  const seen = new Set();
  const wildcardCountByReceiver = new Map();

  for (const s of senders) {
    for (const r of receivers) {
      if (s.channel !== r.channel) continue;
      if (s.file === r.file && s.line === r.line) continue;

      const matchedKeys = s.keys.filter(
        (sk) => sk !== "*" && (r.keys.includes(sk) || r.keys.includes("*"))
      );

      let keysToEmit = matchedKeys;

      // Wildcard fallback: only across distinct contexts, skip noisy storage wildcards, and cap per receiver
      if (
        keysToEmit.length === 0 &&
        s.channel !== "storage" &&
        s.context !== r.context &&
        s.keys.includes("*") &&
        r.keys.includes("*")
      ) {
        const currentCount = wildcardCountByReceiver.get(r.id) ?? 0;
        if (currentCount < MAX_WILDCARD_EDGES_PER_RECEIVER) {
          wildcardCountByReceiver.set(r.id, currentCount + 1);
          keysToEmit = ["*"];
        }
      }

      for (const key of keysToEmit) {
        const dedupeKey = `${s.channel}|${key}|${s.id}|${r.id}`;
        if (seen.has(dedupeKey)) continue;
        seen.add(dedupeKey);

        const { risk, reason } = scoreFlow(s, r);
        edges.push({
          id: "",
          channel: s.channel,
          key,
          risk,
          reason,
          sender: s,
          receiver: r,
        });
      }
    }
  }

  edges.sort((a, b) => {
    const riskDiff = RISK_ORDER[a.risk] - RISK_ORDER[b.risk];
    if (riskDiff !== 0) return riskDiff;
    const keyDiff = a.key.localeCompare(b.key);
    if (keyDiff !== 0) return keyDiff;
    return a.sender.file.localeCompare(b.sender.file);
  });

  for (let i = 0; i < edges.length; i++) {
    edges[i].id = `flow-${i + 1}`;
  }

  return edges;
}