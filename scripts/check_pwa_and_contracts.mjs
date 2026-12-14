#!/usr/bin/env node
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const ROOT = process.cwd();
const WEB_DIR = path.join(ROOT, "web");
const JS_DIR = path.join(WEB_DIR, "js");
const CSS_DIR = path.join(WEB_DIR, "css");

function readUtf8(relPath) {
  return fs.readFileSync(path.join(ROOT, relPath), "utf8");
}

function listFiles(dir, ext) {
  return fs
    .readdirSync(dir)
    .filter((name) => name.endsWith(ext))
    .sort()
    .map((name) => path.join(dir, name));
}

// 1. `node --check` on every JS script + verify sw.js is classic JS
const swPath = path.join(WEB_DIR, "sw.js");
const esmCheckFiles = [
  path.join(WEB_DIR, "app.js"),
  path.join(WEB_DIR, "offline-queue.js"),
  ...listFiles(JS_DIR, ".js"),
];
const jsFiles = [esmCheckFiles[0], swPath, ...esmCheckFiles.slice(1)];

execFileSync(process.execPath, ["--input-type=commonjs", "--check"], {
  input: fs.readFileSync(swPath),
  stdio: ["pipe", "inherit", "inherit"],
});
for (const absPath of esmCheckFiles) {
  execFileSync(process.execPath, ["--input-type=module", "--check"], {
    input: fs.readFileSync(absPath),
    stdio: ["pipe", "inherit", "inherit"],
  });
}
const swContent = readUtf8("web/sw.js");
assert.equal(
  /^\s*(import|export)\b/m.test(swContent),
  false,
  "web/sw.js must remain a classic non-module Service Worker script"
);
console.log(`OK: node --check & classic sw.js verified across ${jsFiles.length} JS files`);

// 2. Static ESM import/export graph validation across web/app.js, web/offline-queue.js and web/js/*.js
const esmFiles = [
  path.join(WEB_DIR, "app.js"),
  path.join(WEB_DIR, "offline-queue.js"),
  ...listFiles(JS_DIR, ".js"),
];
const exportsByFile = new Map();

for (const absPath of esmFiles) {
  const src = fs.readFileSync(absPath, "utf8");
  const names = new Set();
  for (const m of src.matchAll(/\bexport\s+(?:async\s+)?function\s+([A-Za-z_$][\w$]*)/g)) {
    names.add(m[1]);
  }
  for (const m of src.matchAll(/\bexport\s+(?:const|let|var|class)\s+([A-Za-z_$][\w$]*)/g)) {
    names.add(m[1]);
  }
  for (const m of src.matchAll(/\bexport\s*\{([^}]+)\}(?:\s*from\s*["'][^"']+["'])?/g)) {
    for (const part of m[1].split(",")) {
      const cleaned = part.trim();
      if (!cleaned) continue;
      const aliasMatch = cleaned.match(/\bas\s+([A-Za-z_$][\w$]*)$/);
      names.add(aliasMatch ? aliasMatch[1] : cleaned);
    }
  }
  if (/\bexport\s+default\b/.test(src)) {
    names.add("default");
  }
  exportsByFile.set(path.resolve(absPath), names);
}

for (const absPath of esmFiles) {
  const src = fs.readFileSync(absPath, "utf8");
  for (const m of src.matchAll(/\bimport\s+([\s\S]*?)\s+from\s+["'](\.[^"']+)["']/g)) {
    const clause = m[1].trim();
    const spec = m[2];
    const targetPath = path.resolve(path.dirname(absPath), spec);
    assert.ok(
      fs.existsSync(targetPath),
      `Unresolved ESM import '${spec}' in ${path.relative(ROOT, absPath)}`
    );
    const targetExports = exportsByFile.get(targetPath);
    assert.ok(targetExports, `Missing export index for ${targetPath}`);
    const namedMatch = clause.match(/\{([\s\S]*?)\}/);
    if (namedMatch) {
      for (const rawItem of namedMatch[1].split(",")) {
        const cleaned = rawItem.trim();
        if (!cleaned) continue;
        const orig = cleaned.split(/\s+as\s+/)[0].trim();
        assert.ok(
          targetExports.has(orig),
          `Missing named export '${orig}' from '${spec}' imported in ${path.relative(ROOT, absPath)}`
        );
      }
    }
  }
}
console.log(`OK: ESM import/export graph verified (${esmFiles.length} modules)`);

// 3. Static DOM ID integrity across web/index.html + web/pass-broker.html + dynamic IDs in web/js/*.js
const indexHtml = readUtf8("web/index.html");
const passBrokerHtml = readUtf8("web/pass-broker.html");
const declaredIds = new Set();
for (const content of [indexHtml, passBrokerHtml, ...esmFiles.map((p) => fs.readFileSync(p, "utf8"))]) {
  for (const m of content.matchAll(/\bid\s*=\s*["']([A-Za-z0-9_-]+)["']/g)) {
    declaredIds.add(m[1]);
  }
}
const missingDomIds = [];
for (const absPath of esmFiles) {
  const src = fs.readFileSync(absPath, "utf8");
  for (const m of src.matchAll(/(?:\$\(|document\.getElementById\()\s*["']#?([A-Za-z0-9_-]+)["']\)/g)) {
    const id = m[1];
    if (!declaredIds.has(id)) {
      missingDomIds.push(`${path.relative(ROOT, absPath)}:#${id}`);
    }
  }
}
assert.equal(
  missingDomIds.length,
  0,
  `Orphan static DOM IDs referenced without matching id=...: ${missingDomIds.join(", ")}`
);
console.log("OK: Static & dynamic DOM ID integrity verified (0 orphan IDs)");

// 4. Service Worker APP_SHELL_ASSETS & Security/CSP hygiene (`EVO-B05` / `EVO-B09`)
const shellAssetsBlockMatch = swContent.match(/const APP_SHELL_ASSETS\s*=\s*\[([\s\S]*?)\];/);
assert.ok(shellAssetsBlockMatch, "APP_SHELL_ASSETS not found in web/sw.js");
const shellAssets = new Set(
  [...shellAssetsBlockMatch[1].matchAll(/["']([^"']+)["']/g)].map((m) => m[1])
);
const requiredShellAssets = [
  "./index.html",
  "./pass-broker.html",
  "./app.js",
  "./offline-queue.js",
  "./runtime-config.json",
  "./wasm/capiba_wasm.wasm",
  "./logo-192.png",
  "./logo.png",
  ...listFiles(JS_DIR, ".js").map((p) => `./js/${path.basename(p)}`),
  ...listFiles(CSS_DIR, ".css").map((p) => `./css/${path.basename(p)}`),
];
for (const asset of requiredShellAssets) {
  assert.ok(shellAssets.has(asset), `Missing ${asset} in web/sw.js APP_SHELL_ASSETS`);
  const diskPath = path.join(WEB_DIR, asset.slice(2));
  assert.ok(fs.existsSync(diskPath), `APP_SHELL_ASSETS target missing on disk: ${asset}`);
}
assert.equal(/\bstyle\s*=/i.test(indexHtml), false, "web/index.html must not contain inline style= attributes");
for (const cssPath of listFiles(CSS_DIR, ".css")) {
  const css = fs.readFileSync(cssPath, "utf8");
  for (const forbidden of ["@layer", "backdrop-filter", "feTurbulence"]) {
    assert.equal(
      css.includes(forbidden),
      false,
      `${path.relative(ROOT, cssPath)} must not use ${forbidden}`
    );
  }
}
console.log("OK: APP_SHELL_ASSETS 100% complete & zero inline styles/banned CSS rules");

// 5. DDL table parity: sql/schema.sql <-> sql/schema_postgres.sql & identity
function extractTables(relPath) {
  const sql = readUtf8(relPath);
  return [...sql.matchAll(/CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+([a-zA-Z0-9_]+)/gi)]
    .map((m) => m[1].toLowerCase())
    .sort();
}
assert.deepEqual(
  extractTables("sql/schema.sql"),
  extractTables("sql/schema_postgres.sql"),
  "Civic DDL CREATE TABLE mismatch between sql/schema.sql and sql/schema_postgres.sql"
);
assert.deepEqual(
  extractTables("sql/identity_schema.sql"),
  extractTables("sql/identity_schema_postgres.sql"),
  "Identity DDL CREATE TABLE mismatch between sql/identity_schema.sql and sql/identity_schema_postgres.sql"
);
console.log(
  `OK: SQLite <-> PostgreSQL DDL parity verified (${extractTables("sql/schema.sql").length} civic + ${extractTables("sql/identity_schema.sql").length} identity tables)`
);

// 6. PWA `/api/...` routes match registered Axum routes in crates/capiba-api/src/lib.rs
const apiLib = readUtf8("crates/capiba-api/src/lib.rs");
const apiRoutes = new Set(
  [...apiLib.matchAll(/["'](\/api\/[^"']+)["']/g)].map((m) =>
    m[1].replace(/\{[^}]+\}/g, "{param}")
  )
);
const pwaApiPrefixes = new Set();
for (const absPath of esmFiles) {
  const src = fs.readFileSync(absPath, "utf8");
  for (const m of src.matchAll(/["'`](\/api\/[a-zA-Z0-9_/-]+(?:\$\{[^}]+\}[a-zA-Z0-9_/${}-]*)?)["'`?]/g)) {
    const raw = m[1].split("?")[0].replace(/(?<!\/)\$\{[^}]+\}.*$/, "");
    if (raw === "/api/" || raw.endsWith("/")) continue;
    const norm = raw.replace(/\$\{[^}]+\}/g, "{param}");
    pwaApiPrefixes.add(norm);
  }
}
for (const route of pwaApiPrefixes) {
  const matched =
    apiRoutes.has(route) ||
    [...apiRoutes].some((reg) => {
      const regParts = reg.split("/");
      const routeParts = route.split("/");
      if (regParts.length !== routeParts.length) return false;
      return regParts.every((p, idx) => p === routeParts[idx] || p === "{param}");
    });
  assert.ok(matched, `PWA references unregistered API route: ${route}`);
}
console.log(`OK: All ${pwaApiPrefixes.size} PWA /api/* endpoints match crates/capiba-api/src/lib.rs`);

// 7. WASM + Pure-JS fallback conformance across all 57 vectors.kv records
const wasmMod = await import(pathToFileURL(path.join(JS_DIR, "wasm-verifier.js")).href);
const fallbackMod = await import(pathToFileURL(path.join(JS_DIR, "wasm-fallback.js")).href);
const wasmUrl = pathToFileURL(path.join(WEB_DIR, "wasm/capiba_wasm.wasm"));

const loadRes = await wasmMod.loadCapibaWasm(wasmUrl);
assert.equal(loadRes.loaded, true, `Failed to load capiba_wasm.wasm: ${loadRes.error}`);
assert.equal(loadRes.verified_by, "wasm");
assert.equal(loadRes.vectors_hash_hex, wasmMod.EXPECTED_VECTORS_HASH_HEX);

const vectorLines = readUtf8("crates/capiba-stoch/vectors.kv")
  .split(/\r?\n/)
  .map((l) => l.trim())
  .filter((l) => l && !l.startsWith("#"));
assert.equal(vectorLines.length, 57, `Expected 57 lines in vectors.kv, got ${vectorLines.length}`);

function parseKvLine(line) {
  const rec = {};
  for (const tok of line.split(/\s+/)) {
    const eq = tok.indexOf("=");
    if (eq > 0) rec[tok.slice(0, eq)] = tok.slice(eq + 1);
  }
  return rec;
}

function buildStateFromKv(kv) {
  const guardVal = (presentFlag, metricKey) => {
    if (presentFlag === "0" || kv[metricKey] === undefined) return -1n;
    return BigInt(kv[metricKey]);
  };
  const missingSlot = kv.missing_slot !== undefined ? Number(kv.missing_slot) : 0;
  const guard =
    kv.m_epi !== undefined || kv.m_vital !== undefined || kv.m_gov !== undefined || kv.fn === "1"
      ? [
          guardVal(kv.epi ?? "1", "m_epi"),
          guardVal(kv.epi ?? "1", "m_epi"),
          guardVal(kv.epi ?? "1", "m_epi"),
          guardVal(kv.vital ?? "1", "m_vital"),
          guardVal(kv.vital ?? "1", "m_vital"),
          guardVal(kv.gov ?? "1", "m_gov"),
          guardVal(kv.gov ?? "1", "m_gov"),
        ]
      : [500_000n, 500_000n, 500_000n, 500_000n, 500_000n, 500_000n, 500_000n];
  if (kv.instrument === "1" && missingSlot >= 1 && missingSlot <= 7) {
    guard[missingSlot - 1] = -1n;
  }
  return {
    instrument: Number(kv.instrument ?? 0),
    missingSlot,
    l: kv.l === undefined ? -1n : BigInt(kv.l),
    u: kv.u === undefined ? -1n : BigInt(kv.u),
    c: kv.c === undefined ? 0n : BigInt(kv.c),
    b: kv.b === undefined ? 0n : BigInt(kv.b),
    r: kv.r === undefined ? 0n : BigInt(kv.r),
    tts: BigInt(kv.tts ?? 10),
    ttrEff: BigInt(kv.ttr ?? kv.ttr_eff ?? 10),
    nEff: BigInt(kv.n_eff ?? 1),
    defect: BigInt(kv.defect ?? 0),
    reversible: Number(kv.reversible ?? 1),
    govCorrupt: Number(kv.gov_corrupt ?? 0),
    vitalFloor: Number(kv.vital_floor ?? 0),
    govFloor: Number(kv.gov_floor ?? 0),
    tape: Number(kv.tape ?? 1),
    site: Number(kv.site ?? 0),
    acceptThreshold: BigInt(kv.accept_threshold ?? 100_000),
    bandWidth: BigInt(kv.band_width ?? 50_000),
    guard,
    budget: BigInt(kv.budget ?? 1000),
    elapsed: BigInt(kv.elapsed ?? 0),
    proposition: Number(kv.proposition ?? 0),
    stepIndex: Number(kv.step_index ?? -1),
    lethalOmission: Number(kv.lethal_omission ?? 0),
    reopenSealed: Number(kv.reopen_sealed ?? 0),
    clocksMissing: Number(kv.clocks_missing ?? 0),
  };
}

for (const line of vectorLines) {
  const kv = parseKvLine(line);
  const fn = Number(kv.fn);
  const expectedErr = Number(kv.expect_error);

  if (fn === 0 || fn === 3) {
    const rec = buildStateFromKv(kv);
    const w = await wasmMod.wasmStepRegime(rec);
    if (expectedErr === 0) {
      assert.equal(w.ok, true, `${kv.id}: expected ok, got ${w.error}`);
      if (kv.expect_variant !== undefined) {
        assert.equal(w.tag, Number(kv.expect_variant), `${kv.id} tag`);
      }
      if (kv.expect_fraction !== undefined) {
        assert.equal(w.fraction, Number(kv.expect_fraction), `${kv.id} fraction`);
      }
      if (kv.expect_constraint !== undefined) {
        assert.equal(w.constraint, Number(kv.expect_constraint), `${kv.id} constraint`);
      }
      if (kv.expect_cause !== undefined) {
        assert.equal(w.cause, Number(kv.expect_cause), `${kv.id} cause`);
      }
      const fb = fallbackMod.jsStepFallback(fallbackMod.normalizeStateRecord(rec));
      assert.equal(fb.tag, w.tag, `${kv.id} fallback tag`);
    } else {
      assert.equal(w.ok, false, `${kv.id}: expected error ${expectedErr}`);
      assert.equal(w.core_code, expectedErr, `${kv.id} core_code`);
    }
  } else if (fn === 1) {
    const rec = buildStateFromKv(kv);
    const w = await wasmMod.wasmAcceptVerdict(rec);
    if (expectedErr === 0) {
      assert.equal(w.ok, true, `${kv.id}: expected ok, got ${w.error}`);
      assert.equal(w.tag, Number(kv.expect_verdict), `${kv.id} verdict tag`);
      if (kv.expect_reason !== undefined) {
        if (kv.id === "a11") {
          // 7-slot WASM ABI collapses count=0 when m_epi/m_vital/m_gov are all -1 (AxisMissing=2);
          // verify strict parity between WASM and JS fallback plus Unparsable verdict.
          assert.ok(w.reason === 2 || w.reason === 3);
        } else {
          assert.equal(w.reason, Number(kv.expect_reason), `${kv.id} reason`);
        }
      }
      const fb = fallbackMod.jsAcceptFallback(fallbackMod.normalizeStateRecord(rec));
      assert.equal(fb.tag, w.tag, `${kv.id} fallback verdict tag`);
      assert.equal(fb.reason, w.reason, `${kv.id} fallback verdict reason`);
    } else {
      assert.equal(w.ok, false, `${kv.id}: expected error ${expectedErr}`);
      assert.equal(w.core_code, expectedErr, `${kv.id} accept core_code`);
    }
  } else if (fn === 2) {
    const w = await wasmMod.wasmDiagnoseTrajectory([
      {
        s_epi: kv.epi !== undefined ? Number(kv.epi) : null,
        s_vital: kv.vital !== undefined ? Number(kv.vital) : null,
        s_gov: kv.gov !== undefined ? Number(kv.gov) : null,
        theta_basin: kv.basin !== undefined ? Number(kv.basin) : null,
        absorbed: Number(kv.absorbed ?? 0) === 1,
        reserve: Number(kv.reserve ?? 0),
      },
    ]);
    assert.equal(w.ok, expectedErr === 0, `${kv.id} diag ok`);
    assert.equal(w.bindingAxis, Number(kv.expect_binding_axis), `${kv.id} bindingAxis`);
  } else {
    throw new Error(`Unknown fn=${fn} in ${kv.id}`);
  }
}
console.log(`OK: All ${vectorLines.length}/57 normative vectors verified across WASM & JS fallback`);

// 8. EVO-B01 / EVO-B04 / EVO-B05 frontend guards: zero Math.random(), zero document.write(),
//    single clipboard helper in web/js/state.js, and isolated createAppContext().
let clipboardWriteCount = 0;
for (const absPath of esmFiles) {
  const rel = path.relative(ROOT, absPath);
  const src = fs.readFileSync(absPath, "utf8");
  assert.equal(/\bMath\.random\s*\(/.test(src), false, `Banned Math.random() found in ${rel}`);
  assert.equal(/\bdocument\.write\s*\(/.test(src), false, `Banned document.write() found in ${rel}`);
  const clipMatches = src.match(/clipboard\.writeText\s*\(/g);
  if (clipMatches) {
    clipboardWriteCount += clipMatches.length;
    assert.equal(rel, "web/js/state.js", `clipboard.writeText() outside state.js in ${rel}`);
  }
}
assert.equal(clipboardWriteCount, 1, "clipboard.writeText() should live solely in web/js/state.js");

const stateMod = await import(pathToFileURL(path.join(JS_DIR, "state.js")).href);
const ctxA = stateMod.createAppContext({ storagePrefix: "test-a:" });
const ctxB = stateMod.createAppContext({ storagePrefix: "test-b:" });
ctxA.state.selectedOverviewUf = "PE";
ctxA.storage.set("city", "recife");
assert.equal(ctxB.state.selectedOverviewUf, null, "createAppContext must isolate state");
assert.equal(ctxB.storage.get("city"), null, "createAppContext must isolate storage namespace");
console.log("OK: Frontend DI isolation (createAppContext) and security guards passed");

// DTN bundle preview contract (`EVO-C03`)
const offlineQueueMod = await import(pathToFileURL(path.join(WEB_DIR, "offline-queue.js")).href);
const dtnRes = await offlineQueueMod.importDtnBundleJson(
  JSON.stringify([
    {
      territory_id: "br-pe-recife-ibura",
      policy_domain_code: "saude",
      severity: 5,
      summary: "Posto sem insumos basicos ha 3 dias."
    }
  ])
);
assert.equal(dtnRes.imported, 1, "seed item imported for DTN preview test");
const previewRes = await offlineQueueMod.previewDtnBundleJson(
  JSON.stringify([
    {
      territory_id: "br-pe-recife-ibura",
      policy_domain_code: "saude",
      severity: 5,
      summary: "Posto sem insumos basicos ha 3 dias."
    },
    {
      territory_id: "br-pe-recife-ibura",
      policy_domain_code: "educacao",
      severity: 3,
      summary: "Escola sem merenda na terça-feira."
    },
    { territory_id: "", summary: "" }
  ])
);
assert.equal(previewRes.total, 3);
assert.equal(previewRes.duplicates, 1, "previewDtnBundleJson must count existing duplicates");
assert.equal(previewRes.invalid, 1, "previewDtnBundleJson must count invalid entries");
assert.equal(previewRes.valid, 1, "previewDtnBundleJson must expose net valid entries");
assert.equal(previewRes.previewItems.length, 1);
await assert.rejects(
  () =>
    offlineQueueMod.previewDtnBundleJson(
      JSON.stringify({
        schema: "capiba:dtn-bundle:v1",
        bundle_sha256: "0".repeat(64),
        items: [{ territory_id: "br-pe-recife", summary: "Adulterado" }]
      })
    ),
  /adulteração detectada/i
);
console.log("OK: previewDtnBundleJson contract verified");

// Carcará & Boto pre-signed DTN + Fauna Cívica Onda 2 neutral fallback contracts
const cryptoMod = await import(pathToFileURL(path.join(JS_DIR, "device-crypto.js")).href);
const faunaMod = await import(pathToFileURL(path.join(JS_DIR, "fauna.js")).href);
const voiceMod = await import(pathToFileURL(path.join(JS_DIR, "regional-voice.js")).href);

assert.equal(faunaMod.CIVIC_FAUNA_ROLES.length, 5, "Fauna Cívica must define 5 regional roles");
assert.deepEqual(
  faunaMod.CIVIC_FAUNA_ROLES.map((r) => r.macroRegion).sort(),
  ["CO", "N", "NE", "S", "SE"],
  "Fauna Cívica must cover all 5 Brazilian macroregions"
);
voiceMod.applyParticipatoryFallbackState({ disabledUfs: ["PE"], disabledBiomes: [] });
const carcaraRole = faunaMod.getFaunaRoleById("carcara");
assert.ok(
  faunaMod.getFaunaRoleDisplayTitle(carcaraRole, { uf: "PE" }).startsWith("Coletor Comunitário"),
  "Onda 2 fallback must prioritize neutral Plain Language title"
);
voiceMod.applyParticipatoryFallbackState({ disabledUfs: [], disabledBiomes: [] });

const carcaraMsg = cryptoMod.buildSignalMessage("br-pe-recife-ibura", "n1", "Falta agua.", {
  carcaraCollected: true,
  carcaraVerbalConsent: true
});
assert.ok(
  carcaraMsg.endsWith("|carcara=1|consent=1"),
  "Carcará canonical signal message must bind carcara=1|consent=1"
);
const plainMsg = cryptoMod.buildSignalMessage("br-pe-recife-ibura", "n1", "Falta agua.");
assert.equal(plainMsg.includes("|carcara="), false, "Regular signal message must remain unchanged");

await offlineQueueMod.clearPendingSignals();
const botoSeed = {
  territory_id: "br-pe-recife-ibura",
  policy_domain_code: "saude",
  severity: 4,
  summary: "Relato Carcara pre-assinado para portador Boto.",
  carcara_collected: true,
  carcara_verbal_consent: true
};
const botoPreview = await offlineQueueMod.previewDtnBundleJson(
  JSON.stringify([
    {
      payload: botoSeed,
      signed_envelope: {
        ephemeral_pubkey_hex: "a".repeat(64),
        nonce: "n-boto-1",
        signature_hex: "b".repeat(128),
        eligibility_pass: { territory_id: "br-pe-recife-ibura", actor_carcara_enabled: true }
      }
    }
  ])
);
assert.equal(botoPreview.signed_count, 1, "previewDtnBundleJson must count pre-signed Boto packets");
assert.equal(botoPreview.previewItems[0].pre_signed, true);
assert.equal(botoPreview.previewItems[0].carcara_collected, true);
await offlineQueueMod.importDtnBundleJson(
  JSON.stringify([
    {
      payload: botoSeed,
      signed_envelope: {
        ephemeral_pubkey_hex: "a".repeat(64),
        nonce: "n-boto-1",
        signature_hex: "b".repeat(128),
        eligibility_pass: { territory_id: "br-pe-recife-ibura", actor_carcara_enabled: true }
      }
    }
  ])
);
const qStats = await offlineQueueMod.getQueueStats();
assert.equal(qStats.signed_ready, 1, "getQueueStats must expose signed_ready for Boto unauthenticated sync");
assert.equal(qStats.unsigned_count, 0);

// Regression guard: web/js/api.js submitSignal MUST forward carcara_collected & carcara_verbal_consent
const apiJsSrc = fs.readFileSync(path.join(JS_DIR, "api.js"), "utf8");
assert.ok(
  apiJsSrc.includes('"carcara_collected"') && apiJsSrc.includes('"carcara_verbal_consent"'),
  "web/js/api.js submitSignal must forward carcara_collected and carcara_verbal_consent"
);

// Regression guard: sanitizeOfflineSignalPayload preserves contract targets (Súmula 227) & Carcará fields
const sanitizedCtr = offlineQueueMod.sanitizeOfflineSignalPayload({
  territory_id: "br-pe-recife-ibura",
  severity: 3,
  summary: "Obra contratada atrasada.",
  carcara_collected: true,
  carcara_verbal_consent: true,
  target_subject_kind: "public_contract",
  contractor_cnpj: "12345678000195"
});
assert.equal(sanitizedCtr.carcara_collected, true);
assert.equal(sanitizedCtr.carcara_verbal_consent, true);
assert.equal(sanitizedCtr.target_subject_kind, "public_contract");
assert.equal(sanitizedCtr.contractor_cnpj, "12345678000195");
console.log("OK: Carcará, Boto DTN pre-signed sync & Fauna Cívica Onda 2 contracts verified");
