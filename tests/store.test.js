import { afterEach, describe, expect, it, vi } from "vitest";
import {
  DEFAULT_EXPORT_OPTIONS,
  MAX_BOOKMARKS_PER_PKG,
  MAX_BOOKMARK_PACKAGES,
  useWorkbenchStore,
} from "../src/store/useWorkbenchStore.js";
import {
  buildAnalystNotesXml,
  escapeXmlText,
} from "../src/engine/xmlExporter.js";
import { storageGetJson, storageRemove } from "../src/utils/safeStorage.js";

const REVIEW_NOTES_STORAGE_KEY = "review_notes";
const EXPORT_OPTIONS_STORAGE_KEY = "export_options";

afterEach(() => {
  vi.restoreAllMocks();
  storageRemove(REVIEW_NOTES_STORAGE_KEY);
  storageRemove(EXPORT_OPTIONS_STORAGE_KEY);
  useWorkbenchStore.setState({
    report: null,
    selectedPaths: new Set(),
    tokenStats: { selectedCount: 0, totalChars: 0, approxTokens: 0 },
    activeBookmarks: [],
    savedBookmarkPackageCount: 0,
    paletteMode: null,
    exportOptions: { ...DEFAULT_EXPORT_OPTIONS },
  });
});

describe("workbench review notes and export options", () => {
  it("sanitizes and exports bookmarks, updates token estimates, and toggles palette state", () => {
    const sha256 = "b".repeat(64);
    const file = {
      path: "src/main.js",
      isBinary: false,
      contexts: ["SW"],
      priorityGroup: "core_scripts",
      content: "const value = 1;\n",
    };
    const report = {
      schemaVersion: "0.3.0",
      metadata: { sha256, name: "Test Extension", version: "1.0.0" },
      files: [file],
      flows: [],
      findings: [],
      urls: [],
      cssUrls: [],
    };

    useWorkbenchStore.setState({
      report,
      selectedPaths: new Set([file.path]),
      activeBookmarks: [],
      exportOptions: { ...DEFAULT_EXPORT_OPTIONS },
    });

    const result = useWorkbenchStore.getState().upsertBookmark({
      file: file.path,
      line: 3,
      tag: "invalid",
      note: "  <review & note>\r\n details  ",
      snippet: " const value = 1;\t\n ",
    });

    expect(result.ok).toBe(true);
    expect(result.bookmark).toMatchObject({
      file: file.path,
      line: 3,
      tag: "suspicious",
      note: "<review & note>\n details",
      snippet: "const value = 1;",
    });
    expect(useWorkbenchStore.getState().activeBookmarks).toHaveLength(1);

    const enabledStats = useWorkbenchStore.getState().tokenStats;
    const enabledXml = useWorkbenchStore.getState().buildXmlBundle();
    expect(enabledXml).toContain("<analyst_notes count=\"1\">");
    expect(enabledXml).toContain("&lt;review &amp; note&gt;");
    expect(enabledXml).toContain(
      '<note file="src/main.js" line="3" tag="suspicious" snippet="const value = 1;">&lt;review &amp; note&gt; details</note>'
    );

    useWorkbenchStore.getState().updateExportOptions({
      includeAnalystNotes: false,
    });
    expect(useWorkbenchStore.getState().tokenStats.approxTokens).toBeLessThan(
      enabledStats.approxTokens
    );
    expect(useWorkbenchStore.getState().buildXmlBundle()).not.toContain(
      "<analyst_notes"
    );

    useWorkbenchStore.getState().openPalette("symbols");
    expect(useWorkbenchStore.getState().paletteMode).toBe("symbols");
    useWorkbenchStore.getState().closePalette();
    expect(useWorkbenchStore.getState().paletteMode).toBeNull();
  });

  it("escapes and sanitizes analyst-note XML values", () => {
    expect(escapeXmlText("x\u0000]]> & \"'")).toBe(
      "x]]&gt; &amp; &quot;&apos;"
    );
    expect(
      buildAnalystNotesXml([
        {
          file: " src/main.js\t",
          line: 0,
          tag: "invalid",
          snippet: "a\nb",
          note: " first\r\n second ",
        },
      ])
    ).toContain(
      '<note file="src/main.js" line="1" tag="suspicious" snippet="a b">first second</note>'
    );
  });

  it("enforces bookmark quotas and evicts the least-recently-used package", () => {
    vi.spyOn(Date, "now").mockReturnValue(1000);
    const file = {
      path: "src/main.js",
      isBinary: false,
      content: "const value = 1;\n",
    };

    let firstPackageHash;
    for (let i = 0; i < MAX_BOOKMARK_PACKAGES + 1; i++) {
      const sha256 = String(i + 1).padStart(64, "0");
      if (i === 0) firstPackageHash = sha256;
      useWorkbenchStore.setState({
        report: { metadata: { sha256 }, files: [file] },
        selectedPaths: new Set(),
        activeBookmarks: [],
        exportOptions: { ...DEFAULT_EXPORT_OPTIONS },
      });
      expect(
        useWorkbenchStore.getState().upsertBookmark({
          file: file.path,
          line: i + 1,
        }).ok
      ).toBe(true);
    }

    let saved = storageGetJson(REVIEW_NOTES_STORAGE_KEY, null);
    expect(Object.keys(saved.byPkg)).toHaveLength(MAX_BOOKMARK_PACKAGES);
    expect(Object.hasOwn(saved.byPkg, firstPackageHash)).toBe(false);
    expect(Object.hasOwn(saved.byPkg, String(MAX_BOOKMARK_PACKAGES + 1).padStart(64, "0"))).toBe(true);

    const currentHash = String(MAX_BOOKMARK_PACKAGES + 1).padStart(64, "0");
    const currentReport = { metadata: { sha256: currentHash }, files: [file] };
    useWorkbenchStore.setState({
      report: currentReport,
      selectedPaths: new Set(),
      activeBookmarks: [],
    });

    for (let line = 1; line <= MAX_BOOKMARKS_PER_PKG; line++) {
      expect(
        useWorkbenchStore.getState().upsertBookmark({
          file: file.path,
          line,
        }).ok
      ).toBe(true);
    }
    expect(
      useWorkbenchStore.getState().upsertBookmark({
        file: file.path,
        line: MAX_BOOKMARKS_PER_PKG + 1,
      })
    ).toEqual({ ok: false, reason: "limit_reached" });

    saved = storageGetJson(REVIEW_NOTES_STORAGE_KEY, null);
    expect(saved.byPkg[currentHash].items).toHaveLength(MAX_BOOKMARKS_PER_PKG);
  });
});
