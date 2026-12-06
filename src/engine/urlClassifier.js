export const URL_CATEGORY_PRIORITY = {
  threat: 0,
  flagged: 1,
  script: 2,
  http: 3,
  other: 4,
  safe: 5,
};

const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

// Strictly generic high-risk threat signals (no internal or campaign-specific domains)
const DISCORD_WEBHOOK_RE = /(?:^|\.)discord(?:app)?\.com\/api\/(?:v\d+\/)?webhooks\//i;
const TELEGRAM_BOT_API_RE = /(?:^|\.)api\.telegram\.org\/bot/i;
const EXFIL_PATH_RE =
  /(?:\/|[?&=_-])(?:receive[-_]?mnemonic|import[-_]?wallet|send[-_]?telegram|upload[-_]?to[-_]?s3|seed[-_]?phrase|steal[-_]?seed|dump[-_]?cookies?|exfil(?:trate)?|keylog(?:ger)?|send[-_]?seed|wallet[-_]?drain)(?:\/|[?&=_-]|$)/i;

// XML namespaces & standard schema/license boilerplate
const XML_NAMESPACE_HOSTS = [
  "w3.org",
  "schemas.openxmlformats.org",
  "schemas.microsoft.com",
  "schemas.xmlsoap.org",
  "ns.adobe.com",
  "xfa.org",
  "opengis.net",
  "xml.org",
  "oasis-open.org",
];

const XML_NAMESPACE_URL_PREFIX_RE =
  /^https?:\/\/(?:www\.)?(?:purl\.org\/dc|creativecommons\.org\/ns|xmlns\.com\/foaf|rdfs\.org)/i;

const BOILERPLATE_SAFE_HOSTS = [
  "example.com",
  "example.org",
  "example.net",
  "opensource.org",
  "reactjs.org",
  "fb.me",
];

const BOILERPLATE_SAFE_PATH_RE =
  /^https?:\/\/(?:www\.)?(?:mozilla\.org\/mpl|apache\.org\/licenses|gnu\.org\/licenses|creativecommons\.org\/licenses)/i;

// Generic remote script CDNs & JS script URLs
const SCRIPT_CDN_HOSTS = [
  "cdn.jsdelivr.net",
  "unpkg.com",
  "cdnjs.cloudflare.com",
  "esm.sh",
  "cdn.skypack.dev",
  "code.jquery.com",
  "ajax.googleapis.com",
  "stackpath.bootstrapcdn.com",
  "maxcdn.bootstrapcdn.com",
  "cdn.bootcdn.net",
  "cdn.staticfile.org",
];

const REMOTE_JS_EXT_RE = /\.(?:m?js|cjs)(?:$|[?#])/i;

// Generic flagged verticals (domain/label-bounded to prevent false alarms like "tailwind" or "between")
const CRYPTO_HOST_RE =
  /(?:^|\.)(?:metamask\.io|phantom\.app|solflare\.com|trustwallet\.com|walletconnect\.(?:com|org)|etherscan\.io|bscscan\.com|polygonscan\.com|arbiscan\.io|tronscan\.org|blockchain\.com|infura\.io|alchemy\.com|moralis\.io|quicknode\.com|ankr\.com|helius-rpc\.com|binance\.(?:com|us)|coinbase\.com|okx\.com|bybit\.com|kraken\.com|kucoin\.com|gate\.io|uniswap\.org|pancakeswap\.finance|opensea\.io|raydium\.io|jupiter\.ag|coingecko\.com|coinmarketcap\.com)$/i;

const CRYPTO_LABEL_RE =
  /(?:^|[.-])(?:metamask|web3|walletconnect|etherscan|airdrop|defi|cryptowallet|seedphrase)(?:[.-]|$)/i;

const FINANCE_HOST_RE =
  /(?:^|\.)(?:tradingview\.com|robinhood\.com|etrade\.com|fidelity\.com|schwab\.com|interactivebrokers\.com|paypal\.com|stripe\.com|plaid\.com|wise\.com|revolut\.com|venmo\.com|cash\.app|payoneer\.com|skrill\.com)$/i;

const GAMBLING_LABEL_RE =
  /(?:^|[.-])(?:casino|poker|betting|sportsbook|slots|1xbet|stake|gamble|gambling|roulette|blackjack|bet365|draftkings|fanduel|parimatch|melbet|mostbet)(?:[.-]|$)/i;

const ADULT_LABEL_RE =
  /(?:^|[.-])(?:pornhub|xvideos|xnxx|onlyfans|chaturbate|stripchat|xhamster|redtube|youporn|livejasmin|bongacams|cam4|nsfw)(?:[.-]|$)/i;

function isValidIpv4(host) {
  const m = IPV4_RE.exec(host);
  if (!m) return null;
  const octets = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  if (octets.some((n) => n < 0 || n > 255)) return null;
  return octets;
}

function isLocalhostOrLoopback(hostname, octets) {
  if (
    hostname === "localhost" ||
    hostname.endsWith(".localhost") ||
    hostname === "[::1]" ||
    hostname === "::1" ||
    hostname === "0.0.0.0"
  ) {
    return true;
  }
  if (octets && octets[0] === 127) {
    return true;
  }
  return false;
}

function isPrivateIpv4(octets) {
  if (!octets) return false;
  const [a, b] = octets;
  if (a === 10) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 169 && b === 254) return true;
  return false;
}

function hostMatchesDomain(hostname, domain) {
  return hostname === domain || hostname.endsWith(`.${domain}`);
}

/**
 * Safely parses a URL string (including template placeholders like `${...}`) into
 * protocol, lowercase hostname, pathname, and display segments without throwing.
 */
export function parseUrlParts(rawUrl) {
  const text = String(rawUrl ?? "").trim();
  if (!text) {
    return {
      protocol: "",
      hostname: "",
      pathname: "",
      rest: "",
      valid: false,
    };
  }

  // Replace template placeholders temporarily so URL() can parse hostname cleanly
  const sanitizedForParse = text.replace(/\$\{[^}]*\}/g, "TEMPLATE_VAR");

  try {
    const parsed = new URL(sanitizedForParse);
    const protocol = parsed.protocol.toLowerCase();
    const hostname = parsed.hostname.toLowerCase();
    const protoEnd = text.indexOf("://");
    if (protoEnd !== -1) {
      const afterProto = text.slice(protoEnd + 3);
      const hostStartIdx = protoEnd + 3;
      const slashIdx = afterProto.search(/[/?#]/);
      const authority = slashIdx === -1 ? afterProto : afterProto.slice(0, slashIdx);
      const rest = slashIdx === -1 ? "" : afterProto.slice(slashIdx);
      const protoPrefix = text.slice(0, hostStartIdx);

      return {
        protocol,
        hostname,
        pathname: parsed.pathname || "/",
        protoPrefix,
        authority,
        rest,
        valid: true,
      };
    }

    return {
      protocol,
      hostname,
      pathname: parsed.pathname || "/",
      protoPrefix: `${protocol}//`,
      authority: parsed.host,
      rest: `${parsed.pathname}${parsed.search}${parsed.hash}`,
      valid: true,
    };
  } catch {
    const fallbackMatch = text.match(/^([a-z][a-z0-9+.-]*:\/\/)([^/?#]+)(.*)$/i);
    if (fallbackMatch) {
      const authority = fallbackMatch[2];
      const hostname = authority.replace(/:\d+$/, "").toLowerCase();
      return {
        protocol: fallbackMatch[1].replace("//", "").toLowerCase(),
        hostname,
        pathname: fallbackMatch[3] || "/",
        protoPrefix: fallbackMatch[1],
        authority,
        rest: fallbackMatch[3] || "",
        valid: true,
      };
    }
    return {
      protocol: "",
      hostname: "",
      pathname: "",
      protoPrefix: "",
      authority: "",
      rest: text,
      valid: false,
    };
  }
}

/**
 * Splits a URL into `{ protoPrefix, authority, rest }` for pure-JSX bold hostname rendering.
 */
export function splitUrlForDisplay(rawUrl) {
  const parts = parseUrlParts(rawUrl);
  return {
    protoPrefix: parts.protoPrefix || "",
    authority: parts.authority || "",
    rest: parts.rest || String(rawUrl ?? ""),
  };
}

/**
 * Normalizes a single watchlist/whitelist rule string (strips protocol, leading *. and whitespace).
 */
export function normalizeDomainRule(entry) {
  let clean = String(entry ?? "").trim().toLowerCase();
  if (!clean || clean.startsWith("#")) return "";
  clean = clean.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "");
  clean = clean.replace(/^\*\./, "");
  clean = clean.replace(/\/+$/, "");
  // Keep path if user explicitly entered host/path, otherwise keep host without port
  if (!clean.includes("/")) {
    clean = clean.replace(/:\d+$/, "");
  }
  return clean;
}

/**
 * Parses Watchlist/Whitelist input from either:
 * - JSON object `{ watchlist: [...], whitelist: [...] }`
 * - JSON array `["domain1.com", ...]`
 * - Comma / newline separated plain text
 */
export function parseDomainListInput(input) {
  const dedupeClean = (arr) => {
    const out = [];
    const seen = new Set();
    for (const item of arr ?? []) {
      const norm = normalizeDomainRule(item);
      if (norm && !seen.has(norm)) {
        seen.add(norm);
        out.push(norm);
      }
    }
    return out;
  };

  if (Array.isArray(input)) {
    return { format: "list", items: dedupeClean(input) };
  }

  if (input && typeof input === "object") {
    return {
      format: "schema",
      watchlist: dedupeClean(input.watchlist),
      whitelist: dedupeClean(input.whitelist),
    };
  }

  const text = String(input ?? "").trim();
  if (!text) {
    return { format: "list", items: [] };
  }

  if (text.startsWith("{") || text.startsWith("[")) {
    try {
      const parsed = JSON.parse(text);
      if (Array.isArray(parsed)) {
        return { format: "list", items: dedupeClean(parsed) };
      }
      if (parsed && typeof parsed === "object") {
        return {
          format: "schema",
          watchlist: dedupeClean(parsed.watchlist),
          whitelist: dedupeClean(parsed.whitelist),
        };
      }
    } catch {
      // Fall back to plain-text splitting
    }
  }

  const tokens = text.split(/[\r\n,;]+/);
  return { format: "list", items: dedupeClean(tokens) };
}

function matchesCustomRuleList(rawUrlLower, hostname, rules) {
  if (!Array.isArray(rules) || rules.length === 0) return null;

  for (let i = 0; i < rules.length; i++) {
    const rule = normalizeDomainRule(rules[i]);
    if (!rule) continue;

    if (rule.includes("/")) {
      if (rawUrlLower.includes(rule)) return rule;
    } else if (!rule.includes(".")) {
      if ((hostname && hostname.includes(rule)) || rawUrlLower.includes(rule)) return rule;
    } else if (hostname && hostMatchesDomain(hostname, rule)) {
      return rule;
    }
  }
  return null;
}

function isXmlNamespaceUrl(rawUrl, hostname) {
  if (XML_NAMESPACE_URL_PREFIX_RE.test(rawUrl)) return true;
  if (!hostname) return false;
  for (let i = 0; i < XML_NAMESPACE_HOSTS.length; i++) {
    if (hostMatchesDomain(hostname, XML_NAMESPACE_HOSTS[i])) return true;
  }
  return false;
}

function isBoilerplateSafeUrl(rawUrl, hostname) {
  if (BOILERPLATE_SAFE_PATH_RE.test(rawUrl)) return true;
  if (!hostname) return false;
  for (let i = 0; i < BOILERPLATE_SAFE_HOSTS.length; i++) {
    if (hostMatchesDomain(hostname, BOILERPLATE_SAFE_HOSTS[i])) return true;
  }
  return false;
}

/**
 * Classifies a single URL offline with strict precedence:
 * 1. User Watchlist -> threat (reason: "watchlist")
 * 2. User Whitelist -> safe (reason: "whitelist")
 * 3. Built-in Generic Rules -> threat | flagged | script | http | safe | other
 */
export function classifyUrl(rawUrl, options = {}) {
  const { watchlist = [], whitelist = [] } = options;
  const text = String(rawUrl ?? "").trim();
  const lower = text.toLowerCase();
  const parts = parseUrlParts(text);
  const hostname = parts.hostname;
  const pathname = parts.pathname;
  const protocol = parts.protocol;
  const octets = hostname ? isValidIpv4(hostname) : null;

  // 1. User Watchlist (highest precedence)
  const watchHit = matchesCustomRuleList(lower, hostname, watchlist);
  if (watchHit) {
    return {
      category: "threat",
      label: "Watchlist",
      reason: `Matched watchlist rule "${watchHit}"`,
      safeSubtype: null,
      isWatchlist: true,
      isWhitelist: false,
      hostname,
    };
  }

  // 2. User Whitelist (overrides built-in rules, never overrides Watchlist)
  const whiteHit = matchesCustomRuleList(lower, hostname, whitelist);
  if (whiteHit) {
    return {
      category: "safe",
      label: "Whitelist",
      reason: `Matched whitelist rule "${whiteHit}"`,
      safeSubtype: "whitelist",
      isWatchlist: false,
      isWhitelist: true,
      hostname,
    };
  }

  // 3. Built-in Safe XML Namespaces & Localhost (evaluated before generic HTTP check)
  if (isXmlNamespaceUrl(text, hostname)) {
    return {
      category: "safe",
      label: "XML Schema",
      reason: "Standard XML namespace / schema boilerplate",
      safeSubtype: "xml-namespace",
      isWatchlist: false,
      isWhitelist: false,
      hostname,
    };
  }

  if (isLocalhostOrLoopback(hostname, octets)) {
    return {
      category: "safe",
      label: "Localhost",
      reason: "Loopback / local development address",
      safeSubtype: "localhost",
      isWatchlist: false,
      isWhitelist: false,
      hostname,
    };
  }

  if (isBoilerplateSafeUrl(text, hostname)) {
    return {
      category: "safe",
      label: "Boilerplate",
      reason: "Standard license or placeholder documentation URL",
      safeSubtype: "boilerplate",
      isWatchlist: false,
      isWhitelist: false,
      hostname,
    };
  }

  // 4. Built-in Generic Threats
  if (DISCORD_WEBHOOK_RE.test(text)) {
    return {
      category: "threat",
      label: "Discord Webhook",
      reason: "Discord webhook endpoint (common data exfiltration channel)",
      safeSubtype: null,
      isWatchlist: false,
      isWhitelist: false,
      hostname,
    };
  }

  if (TELEGRAM_BOT_API_RE.test(text)) {
    return {
      category: "threat",
      label: "Telegram Bot",
      reason: "Telegram Bot API endpoint (common exfiltration/C2 channel)",
      safeSubtype: null,
      isWatchlist: false,
      isWhitelist: false,
      hostname,
    };
  }

  if (EXFIL_PATH_RE.test(text)) {
    return {
      category: "threat",
      label: "Exfil Pattern",
      reason: "Suspicious wallet-drain or exfiltration path keyword",
      safeSubtype: null,
      isWatchlist: false,
      isWhitelist: false,
      hostname,
    };
  }

  if (octets && !isPrivateIpv4(octets)) {
    return {
      category: "threat",
      label: "Raw IPv4",
      reason: "Direct public IPv4 address instead of domain name",
      safeSubtype: null,
      isWatchlist: false,
      isWhitelist: false,
      hostname,
    };
  }

  // 5. Built-in Flagged Verticals (Private IP, Crypto, Finance, Gambling, Adult)
  if (octets && isPrivateIpv4(octets)) {
    return {
      category: "flagged",
      label: "Private IP",
      reason: "RFC1918 private/LAN IPv4 address",
      safeSubtype: null,
      isWatchlist: false,
      isWhitelist: false,
      hostname,
    };
  }

  if (hostname && (CRYPTO_HOST_RE.test(hostname) || CRYPTO_LABEL_RE.test(hostname))) {
    return {
      category: "flagged",
      label: "Crypto / Web3",
      reason: "Cryptocurrency wallet, RPC, or exchange endpoint",
      safeSubtype: null,
      isWatchlist: false,
      isWhitelist: false,
      hostname,
    };
  }

  if (hostname && FINANCE_HOST_RE.test(hostname)) {
    return {
      category: "flagged",
      label: "Finance",
      reason: "Trading, brokerage, or payment platform endpoint",
      safeSubtype: null,
      isWatchlist: false,
      isWhitelist: false,
      hostname,
    };
  }

  // Gambling check uses strict label boundaries and explicitly excludes tailwind
  if (
    hostname &&
    !hostname.includes("tailwind") &&
    GAMBLING_LABEL_RE.test(hostname)
  ) {
    return {
      category: "flagged",
      label: "Gambling",
      reason: "Gambling or betting domain keyword",
      safeSubtype: null,
      isWatchlist: false,
      isWhitelist: false,
      hostname,
    };
  }

  if (hostname && ADULT_LABEL_RE.test(hostname)) {
    return {
      category: "flagged",
      label: "Adult",
      reason: "Adult content domain keyword",
      safeSubtype: null,
      isWatchlist: false,
      isWhitelist: false,
      hostname,
    };
  }

  // 6. Remote Scripts / Script CDNs (MV3 Remotely Hosted Code signal)
  const isScriptCdn =
    Boolean(hostname) && SCRIPT_CDN_HOSTS.some((cdn) => hostMatchesDomain(hostname, cdn));
  if (isScriptCdn || REMOTE_JS_EXT_RE.test(pathname)) {
    return {
      category: "script",
      label: isScriptCdn ? "Script CDN" : "Remote JS",
      reason: isScriptCdn
        ? "Public JS/package CDN (check for MV3 Remotely Hosted Code)"
        : "Remote JavaScript file URL (check for MV3 Remotely Hosted Code)",
      safeSubtype: null,
      isWatchlist: false,
      isWhitelist: false,
      hostname,
    };
  }

  // 7. Unencrypted HTTP / WS
  if (protocol === "http:" || protocol === "ws:") {
    return {
      category: "http",
      label: protocol === "ws:" ? "Plain WS" : "Unencrypted HTTP",
      reason: `Cleartext ${protocol.replace(":", "").toUpperCase()} transport`,
      safeSubtype: null,
      isWatchlist: false,
      isWhitelist: false,
      hostname,
    };
  }

  return {
    category: "other",
    label: protocol === "wss:" ? "WSS" : "HTTPS",
    reason: "External endpoint",
    safeSubtype: null,
    isWatchlist: false,
    isWhitelist: false,
    hostname,
  };
}

/**
 * Returns true if a classified URL is XML-namespace / boilerplate noise that should be
 * omitted from Gemini XML exports (never excludes user Watchlist entries).
 */
export function isXmlNamespaceBoilerplate(classified) {
  if (!classified || classified.isWatchlist) return false;
  return (
    classified.safeSubtype === "xml-namespace" ||
    classified.safeSubtype === "boilerplate"
  );
}

/**
 * Classifies and threat-first sorts an array of extracted URL items reactively.
 */
export function classifyUrls(urlItems, options = {}) {
  const results = (urlItems ?? []).map((item) => {
    const classification = classifyUrl(item.url, options);
    return {
      ...item,
      classification,
    };
  });

  results.sort((a, b) => {
    const pDiff =
      (URL_CATEGORY_PRIORITY[a.classification.category] ?? 9) -
      (URL_CATEGORY_PRIORITY[b.classification.category] ?? 9);
    if (pDiff !== 0) return pDiff;
    if (a.classification.isWatchlist !== b.classification.isWatchlist) {
      return a.classification.isWatchlist ? -1 : 1;
    }
    const urlDiff = (a.url || "").localeCompare(b.url || "");
    if (urlDiff !== 0) return urlDiff;
    return (a.file || "").localeCompare(b.file || "");
  });

  return results;
}