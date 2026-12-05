function escapeXml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/"/g, "&quot;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function wrapCdata(content) {
  const safeContent = String(content ?? "").replace(/\]\]>/g, "]]]]><![CDATA[>");
  return `<![CDATA[\n${safeContent}\n]]>`;
}

/**
 * Rough token estimate (~4 characters per token) for LLM context budgeting.
 */
export function estimateTokens(text) {
  if (!text) return 0;
  return Math.ceil(String(text).length / 4);
}

/**
 * Estimates total tokens for the currently checked text files plus XML header overhead.
 */
export function estimateSelectedTokens(report, selectedPaths) {
  if (!report || !Array.isArray(report.files)) {
    return { selectedCount: 0, totalChars: 0, approxTokens: 0 };
  }

  const pathSet = selectedPaths instanceof Set ? selectedPaths : new Set(selectedPaths ?? []);
  let selectedCount = 0;
  let totalChars = 0;

  for (const file of report.files) {
    if (file.isBinary || !pathSet.has(file.path)) continue;
    selectedCount += 1;
    totalChars += (file.content ?? "").length + 120;
  }

  // Account for metadata, flows, findings, and binary inventory headers
  const headerOverheadChars =
    800 +
    (report.flows?.length ?? 0) * 260 +
    (report.findings?.length ?? 0) * 180;

  const grandTotalChars = selectedCount > 0 ? totalChars + headerOverheadChars : 0;

  return {
    selectedCount,
    totalChars: grandTotalChars,
    approxTokens: Math.ceil(grandTotalChars / 4),
  };
}

/**
 * Builds a CDATA-safe Gemini XML review bundle (.txt) containing manifest metadata,
 * resolved cross-context flows, static findings, binary/WASM asset inventory, and selected files.
 */
export function exportGeminiXml(report, options = {}) {
  const { selectedPaths = null, maxUrls = 200 } = options;
  const pathSet =
    selectedPaths === null
      ? null
      : selectedPaths instanceof Set
        ? selectedPaths
        : new Set(selectedPaths);

  const meta = report.metadata ?? {};
  const flows = report.flows ?? [];
  const findings = report.findings ?? [];
  const urls = report.urls ?? [];
  const binaryFiles = (report.files ?? []).filter((f) => f.isBinary);
  const selectedTextFiles = (report.files ?? []).filter((f) => {
    if (f.isBinary) return false;
    if (pathSet !== null && !pathSet.has(f.path)) return false;
    return true;
  });

  const out = [];
  out.push(`<crx_security_bundle schema="${escapeXml(report.schemaVersion ?? "0.1.0")}">`);

  // 1. Metadata Header
  out.push(`  <metadata>`);
  out.push(`    <name>${escapeXml(meta.name ?? "Unknown")}</name>`);
  if (meta.rawName && meta.rawName !== meta.name) {
    out.push(`    <raw_name>${escapeXml(meta.rawName)}</raw_name>`);
  }
  out.push(`    <version>${escapeXml(meta.version ?? "0.0.0")}</version>`);
  out.push(`    <manifest_version>${escapeXml(meta.manifestVersion ?? "?")}</manifest_version>`);
  out.push(`    <archive_format>${escapeXml(meta.format ?? "UNKNOWN")}</archive_format>`);
  out.push(`    <sha256>${escapeXml(meta.sha256 ?? "")}</sha256>`);
  out.push(`    <permissions>${escapeXml(JSON.stringify(meta.permissions ?? []))}</permissions>`);
  out.push(`    <host_permissions>${escapeXml(JSON.stringify(meta.hostPermissions ?? []))}</host_permissions>`);
  out.push(`  </metadata>`);

  // 2. Cross-Context Flows
  out.push(`  <cross_context_flows count="${flows.length}">`);
  for (const f of flows) {
    out.push(
      `    <flow id="${escapeXml(f.id)}" risk="${escapeXml(f.risk)}" channel="${escapeXml(f.channel)}" key="${escapeXml(f.key)}" reason="${escapeXml(f.reason)}">`
    );
    out.push(
      `      <sender file="${escapeXml(f.sender.file)}" context="${escapeXml(f.sender.context)}" line="${f.sender.line}" api="${escapeXml(f.sender.api)}" />`
    );
    out.push(
      `      <receiver file="${escapeXml(f.receiver.file)}" context="${escapeXml(f.receiver.context)}" line="${f.receiver.line}" api="${escapeXml(f.receiver.api)}" nearby_sinks="${escapeXml((f.receiver.nearbySinks ?? []).join(","))}" />`
    );
    out.push(`    </flow>`);
  }
  out.push(`  </cross_context_flows>`);

  // 3. Static Findings
  out.push(`  <security_findings count="${findings.length}">`);
  for (const item of findings) {
    out.push(
      `    <finding id="${escapeXml(item.id)}" severity="${escapeXml(item.severity)}" rule="${escapeXml(item.ruleId)}" file="${escapeXml(item.file)}" line="${item.line}" context="${escapeXml(item.context)}">${escapeXml(item.message)}</finding>`
    );
  }
  out.push(`  </security_findings>`);

  // 4. Extracted External URLs
  const cappedUrls = urls.slice(0, maxUrls);
  out.push(`  <extracted_urls count="${urls.length}" included="${cappedUrls.length}">`);
  for (const u of cappedUrls) {
    out.push(
      `    <url file="${escapeXml(u.file)}" line="${u.line}" context="${escapeXml(u.context)}">${escapeXml(u.url)}</url>`
    );
  }
  out.push(`  </extracted_urls>`);

  // 5. Binary & WASM Asset Inventory
  out.push(`  <binary_assets count="${binaryFiles.length}">`);
  for (const b of binaryFiles) {
    out.push(
      `    <asset path="${escapeXml(b.path)}" wasm="${b.isWasm ? "true" : "false"}" bytes="${b.bytes}" magic_hex="${escapeXml(b.magicHex)}" />`
    );
  }
  out.push(`  </binary_assets>`);

  // 6. Selected Source Files
  out.push(`  <files count="${selectedTextFiles.length}">`);
  for (const file of selectedTextFiles) {
    out.push(
      `    <file path="${escapeXml(file.path)}" contexts="${escapeXml((file.contexts ?? []).join(","))}" parse_mode="${escapeXml(file.parseMode)}" sinks="${file.sinks?.length ?? 0}" bytes="${file.bytes}">`
    );
    out.push(wrapCdata(file.content ?? ""));
    out.push(`    </file>`);
  }
  out.push(`  </files>`);

  out.push(`</crx_security_bundle>`);
  return out.join("\n");
}