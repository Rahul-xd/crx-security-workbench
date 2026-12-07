export const CONTEXT_META = {
  SW: {
    shortLabel: "SW",
    tooltip: "Service Worker / Background — privileged extension execution context",
  },
  OFFSCREEN: {
    shortLabel: "OFF",
    tooltip: "Offscreen Document — hidden DOM execution surface",
  },
  UI: {
    shortLabel: "UI",
    tooltip: "Extension UI Page — popup, options, side panel, devtools, or extension HTML",
  },
  CS_ISOLATED: {
    shortLabel: "CS-ISO",
    tooltip: "Content Script (ISOLATED world) — DOM access + extension messaging",
  },
  CS_MAIN: {
    shortLabel: "CS-MAIN",
    tooltip: "Content Script (MAIN world) — runs in untrusted page JS context",
  },
  SANDBOX: {
    shortLabel: "SBOX",
    tooltip: "Sandboxed Page — relaxed CSP allowing eval / dynamic code",
  },
  WAR: {
    shortLabel: "WAR",
    tooltip: "Web Accessible Resource — exposed to external web pages via manifest web_accessible_resources",
  },
  UNKNOWN: {
    shortLabel: "UNK",
    tooltip: "Unmapped Context — not statically linked to a manifest entrypoint",
  },
};

export function getContextTooltip(ctx) {
  if (typeof ctx === "string" && Object.hasOwn(CONTEXT_META, ctx)) {
    return CONTEXT_META[ctx].tooltip;
  }
  return ctx ? `Execution context: ${ctx}` : CONTEXT_META.UNKNOWN.tooltip;
}