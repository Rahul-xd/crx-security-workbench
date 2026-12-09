import { useEffect } from "react";
import { Keyboard, X } from "lucide-react";
import { useWorkbenchStore } from "../store/useWorkbenchStore.js";

const SHORTCUT_GROUPS = [
  {
    title: "Navigation & Code",
    items: [
      { keys: ["Ctrl+P", "Ctrl+K"], desc: "Fuzzy File Finder" },
      { keys: ["Ctrl+Shift+O", "@"], desc: "Symbol Outline (active file)" },
      { keys: ["m"], desc: "Bookmark / Note current line" },
      { keys: ["Ctrl+Click", "Cmd+Click"], desc: "Go to definition, references, or flow target" },
      { keys: ["Alt+Left", "Alt+Right"], desc: "Jump history back / forward" },
      { keys: ["[", "]"], desc: "Previous / next flagged sink in file" },
      { keys: ["Ctrl+F"], desc: "Find in active file" },
    ],
  },
  {
    title: "Tabs & Panes",
    items: [
      { keys: ["Alt+Z"], desc: "Toggle fullscreen code focus mode" },
      { keys: ["Alt+W"], desc: "Close active tab" },
      { keys: ["Middle-click tab"], desc: "Close clicked tab" },
      { keys: ["Ctrl+B"], desc: "Toggle Package Explorer pane" },
      { keys: ["Ctrl+Alt+B"], desc: "Toggle Triage Panel pane" },
      { keys: ["Ctrl+Shift+F"], desc: "Focus Global Search in Triage Panel" },
    ],
  },
  {
    title: "Workbench",
    items: [
      { keys: ["/"], desc: "Focus Package Explorer filter" },
      { keys: ["Esc"], desc: "Close active modal, popover, or search" },
      { keys: ["?"], desc: "Toggle this shortcuts cheatsheet" },
    ],
  },
];

function KeyCombo({ keys }) {
  return (
    <span className="flex shrink-0 flex-wrap items-center justify-end gap-1">
      {keys.map((key, idx) => (
        <span key={key} className="inline-flex items-center gap-1">
          {idx > 0 && <span className="text-[10px] text-wb-text-muted">/</span>}
          <kbd className="rounded border border-wb-border bg-wb-surface px-1.5 py-0.5 font-mono text-[10px] font-semibold text-wb-text shadow-2xs">
            {key}
          </kbd>
        </span>
      ))}
    </span>
  );
}

export default function ShortcutsModal() {
  const isOpen = useWorkbenchStore((s) => s.shortcutsModalOpen);
  const setShortcutsModalOpen = useWorkbenchStore(
    (s) => s.setShortcutsModalOpen
  );

  // Capture-phase keyboard isolation so background workbench shortcuts never fire while open
  useEffect(() => {
    if (!isOpen) return undefined;

    const onKeyDown = (e) => {
      e.stopPropagation();
      if (e.key === "Escape" || e.key === "?") {
        e.preventDefault();
        setShortcutsModalOpen(false);
      }
    };

    window.addEventListener("keydown", onKeyDown, true);
    return () => {
      window.removeEventListener("keydown", onKeyDown, true);
    };
  }, [isOpen, setShortcutsModalOpen]);

  if (!isOpen) return null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="charlotte-shortcuts-title"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) {
          setShortcutsModalOpen(false);
        }
      }}
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-[1px]"
    >
      <div className="w-full max-w-2xl overflow-hidden rounded-lg border border-wb-border bg-wb-elevated text-wb-text shadow-2xl">
        {/* Header */}
        <div className="flex items-center justify-between border-b border-wb-border bg-wb-chrome px-4 py-2.5">
          <div className="flex items-center gap-2">
            <Keyboard className="h-4 w-4 text-wb-accent-text" />
            <h2
              id="charlotte-shortcuts-title"
              className="text-xs font-bold tracking-wide text-wb-text uppercase"
            >
              Keyboard Shortcuts
            </h2>
          </div>

          <button
            type="button"
            onClick={() => setShortcutsModalOpen(false)}
            aria-label="Close shortcuts modal"
            className="inline-flex h-6 w-6 items-center justify-center rounded text-wb-text-secondary transition-colors hover:bg-wb-surface hover:text-wb-text"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* 2-Column Lazygit-Inspired Grid */}
        <div className="grid grid-cols-1 gap-4 p-4 sm:grid-cols-2">
          {SHORTCUT_GROUPS.map((group) => (
            <section
              key={group.title}
              className={
                group.title === "Workbench"
                  ? "sm:col-span-2 rounded-md border border-wb-border-subtle bg-wb-panel p-3"
                  : "rounded-md border border-wb-border-subtle bg-wb-panel p-3"
              }
            >
              <h3 className="mb-2 border-b border-wb-border-subtle pb-1 font-mono text-[10px] font-bold tracking-wider text-wb-accent-text uppercase">
                {group.title}
              </h3>

              <ul
                className={
                  group.title === "Workbench"
                    ? "grid grid-cols-1 gap-x-6 gap-y-2 sm:grid-cols-2"
                    : "space-y-2"
                }
              >
                {group.items.map((item) => (
                  <li
                    key={item.desc}
                    className="flex items-center justify-between gap-3 text-xs"
                  >
                    <span className="text-wb-text-secondary">{item.desc}</span>
                    <KeyCombo keys={item.keys} />
                  </li>
                ))}
              </ul>
            </section>
          ))}
        </div>

        {/* Footer */}
        <div className="flex items-center justify-between border-t border-wb-border bg-wb-chrome px-4 py-2 font-mono text-[10px] text-wb-text-muted">
          <span>Charlotte v0.4.0 · Analyst Keybindings</span>
          <span>Press Esc or ? to close</span>
        </div>
      </div>
    </div>
  );
}