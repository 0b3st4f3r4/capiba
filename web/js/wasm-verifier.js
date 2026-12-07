/* Capiba PWA — Pure-TCB Client-Side WASM Verifier
 *
 * Adapted from `stochology/adapters/ts/adapter.ts` with Capiba extensions:
 * - Strict ABI_VERSION (i64) + compile-time `vectors.kv` SHA-256 digest handshake
 * - Arena pinned above the linear memory floor (zero overlap with statics)
 * - Wrappers for `capiba_sha256`, `capiba_verify_merkle_root`, `audit_ledger` chain, and `step`
 * - Graceful fallback to pure JS (`wasm-fallback.js`) if `.wasm` binary is unavailable
 */

import { bytesToHex, hexToBytes, sha256Bytes } from "./device-crypto.js";
import {
  AbiError,
  BINDING_AXIS_NAMES,
  CODD_STATUS_NAMES,
  MAX_ABS,
  MAX_MERKLE_LEAVES,
  MAX_STEPS,
  SCALE,
  actionSet,
  ctEqHex,
  decodeLevel1PackedByte,
  decodeRegime,
  decodeVerdict,
  jsAcceptFallback,
  jsComputeMerkleRootHex,
  jsDiagnoseFallback,
  jsStepFallback,
  normalizeStateRecord,
  normalizeTriples
} from "./wasm-fallback.js";

export {
  AbiError,
  BINDING_AXIS_NAMES,
  CODD_STATUS_NAMES,
  MAX_ABS,
  MAX_MERKLE_LEAVES,
  MAX_STEPS,
  SCALE,
  actionSet,
  decodeLevel1PackedByte,
  decodeRegime,
  decodeVerdict,
  jsAcceptFallback,
  jsDiagnoseFallback,
  jsStepFallback
};

export const ABI_VERSION = 1n;
export const STATE_REC_BYTES = 256;
export const REGIME_OUT_BYTES = 64;
export const VERDICT_OUT_BYTES = 64;
export const STEP_TRIPLE_BYTES = 40;
export const DIAGNOSIS_OUT_BYTES = 56;
export const ARENA_STEP_BYTES = 320;
export const ARENA_HEADER_BYTES = 472;

const REGIME_OUT_AT = STATE_REC_BYTES;
const VERDICT_OUT_AT = REGIME_OUT_AT + REGIME_OUT_BYTES;
const DIAGNOSIS_AT = VERDICT_OUT_AT + VERDICT_OUT_BYTES;
const DIGEST_AT = DIAGNOSIS_AT + DIAGNOSIS_OUT_BYTES;
const TRIPLES_AT = ARENA_HEADER_BYTES;


export const EXPECTED_VECTORS_HASH_HEX =
  "ec0ebb3b4f67ad5cd812df212ac15bdda7351e2698b8cf57b60eaced87148d40";
export const GENESIS_HASH =
  "0000000000000000000000000000000000000000000000000000000000000000";

const textEncoder = new TextEncoder();


/** The declared `bigint` -> `number` conversion, refusing precision loss. */
export function toSafeNumber(value) {
  const limit = 9007199254740991n;
  if (value > limit || value < -limit) {
    throw new AbiError(
      "E_BIGINT_PRECISION",
      `${value} does not fit a number exactly; keep it a bigint`
    );
  }
  return Number(value);
}

function i64(value, field) {
  if (typeof value !== "bigint") {
    throw new AbiError(
      "E_BIGINT_REQUIRED",
      `${field} must be a bigint; a number cannot carry an i64 exactly`
    );
  }
  return value;
}

/** `align8(__data_end)` of a module, from its data section. */
export function readDataEnd(bytes) {
  let i = 8;
  let end = 0;
  const leb = () => {
    let result = 0;
    let shift = 0;
    for (;;) {
      const byte = bytes[i++];
      result |= (byte & 0x7f) << shift;
      shift += 7;
      if ((byte & 0x80) === 0) return result >>> 0;
    }
  };
  while (i < bytes.length) {
    const id = bytes[i++];
    const size = leb();
    const sectionEnd = i + size;
    if (id === 11) {
      const count = leb();
      for (let k = 0; k < count; k += 1) {
        const flag = leb();
        let offset = 0;
        if (flag === 0) {
          const opcode = bytes[i++];
          if (opcode !== 0x41) {
            throw new AbiError("E_ARENA_BASE", `data segment ${k} has no i32 offset`);
          }
          offset = leb();
          i += 1; // end opcode
        } else if (flag === 2) {
          throw new AbiError("E_ARENA_BASE", `data segment ${k} is memory-indexed`);
        }
        const length = leb();
        const segmentEnd = offset + length;
        if (segmentEnd > end) end = segmentEnd;
        i += length;
      }
    }
    i = sectionEnd;
  }
  return (end + 7) & ~7;
}

export function assertBase(base, floor) {
  if (base < floor) {
    throw new AbiError("E_ARENA_BASE", `base ${base} is below the floor ${floor}`);
  }
  if (base % 8 !== 0) {
    throw new AbiError("E_ARENA_BASE", `base ${base} is not 8-aligned`);
  }
  return base;
}

export function arenaBytes(steps) {
  if (!Number.isInteger(steps) || steps < 0 || steps > MAX_STEPS) {
    throw new AbiError("E_ARENA_OVERFLOW", `${steps} steps is outside 0..=${MAX_STEPS}`);
  }
  return ARENA_HEADER_BYTES + steps * ARENA_STEP_BYTES;
}

export function arenaBase(memoryBytes, steps) {
  const bytes = arenaBytes(steps);
  const base = memoryBytes - bytes - ((memoryBytes - bytes) % 8);
  if (base <= 0) {
    throw new AbiError(
      "E_ARENA_OVERFLOW",
      `an arena of ${bytes} bytes does not fit in ${memoryBytes} bytes`
    );
  }
  return base;
}


const REQUIRED_EXPORTS = [
  "memory",
  "abi_version",
  "vectors_hash",
  "step",
  "accept",
  "diagnose",
  "capiba_sha256",
  "capiba_verify_merkle_root"
];

/** Open the Capiba WASM module, handshake the ABI version, and pin the arena above statics. */
export function open(bytes, expectedVersion = ABI_VERSION) {
  const module = new WebAssembly.Module(bytes);
  const imports = WebAssembly.Module.imports(module);
  if (imports.length !== 0) {
    throw new AbiError(
      "E_IMPORTS_PRESENT",
      `the module declares ${imports.length} import(s): ${imports.map((i) => i.name).join(", ")}`
    );
  }
  const instance = new WebAssembly.Instance(module, {});
  const exports = instance.exports;
  for (const name of REQUIRED_EXPORTS) {
    if (exports[name] === undefined) {
      throw new AbiError("E_MISSING_EXPORT", `the module does not export ${name}`);
    }
  }

  const version = exports.abi_version();
  if (typeof version !== "bigint") {
    throw new AbiError(
      "E_ABI_VERSION",
      `abi_version must be an i64 and therefore a bigint, got ${typeof version}`
    );
  }
  if (version !== expectedVersion) {
    throw new AbiError(
      "E_ABI_VERSION",
      `module speaks ABI ${version}, this adapter speaks ${expectedVersion}`
    );
  }

  const dataEnd = readDataEnd(bytes);
  let view = new DataView(exports.memory.buffer);
  const floor = exports.memory.buffer.byteLength;
  let base = 0;

  const refresh = () => {
    if (exports.memory.buffer !== view.buffer) {
      view = new DataView(exports.memory.buffer);
    }
    return view;
  };

  const ensure = (steps) => {
    const needBytes = arenaBytes(steps);
    const need = floor + needBytes;
    const memoryBytes = exports.memory.buffer.byteLength;
    if (need > memoryBytes) {
      exports.memory.grow(Math.ceil((need - memoryBytes) / 65536));
    }
    refresh();
    base = assertBase(arenaBase(exports.memory.buffer.byteLength, steps), floor);
    return base;
  };

  const ensureBytes = (byteLen) => {
    const aligned = Math.max(8, Math.ceil(byteLen / 8) * 8);
    const need = floor + aligned;
    const memoryBytes = exports.memory.buffer.byteLength;
    if (need > memoryBytes) {
      exports.memory.grow(Math.ceil((need - memoryBytes) / 65536));
    }
    refresh();
    const total = exports.memory.buffer.byteLength;
    const raw = total - aligned;
    base = assertBase(raw - (raw % 8), floor);
    return base;
  };

  const write = (state) => {
    const offset = ensure(1);
    view.setInt32(offset + 0, state.instrument, true);
    view.setInt32(offset + 4, state.missingSlot, true);
    view.setBigInt64(offset + 8, i64(state.l, "l"), true);
    view.setBigInt64(offset + 16, i64(state.u, "u"), true);
    view.setBigInt64(offset + 24, i64(state.c, "c"), true);
    view.setBigInt64(offset + 32, i64(state.b, "b"), true);
    view.setBigInt64(offset + 40, i64(state.r, "r"), true);
    view.setBigInt64(offset + 48, i64(state.tts, "tts"), true);
    view.setBigInt64(offset + 56, i64(state.ttrEff, "ttr_eff"), true);
    view.setBigInt64(offset + 64, i64(state.nEff, "n_eff"), true);
    view.setBigInt64(offset + 72, i64(state.defect, "defect"), true);
    view.setInt32(offset + 80, state.reversible, true);
    view.setInt32(offset + 84, state.govCorrupt, true);
    view.setInt32(offset + 88, state.vitalFloor, true);
    view.setInt32(offset + 92, state.govFloor, true);
    view.setInt32(offset + 96, state.tape, true);
    view.setInt32(offset + 100, state.site, true);
    view.setBigInt64(offset + 104, i64(state.acceptThreshold, "accept_threshold"), true);
    view.setBigInt64(offset + 112, i64(state.bandWidth, "band_width"), true);
    if (state.guard.length !== 7) {
      throw new AbiError("E_CORE", `guard has ${state.guard.length} readings, not 7`);
    }
    for (let k = 0; k < 7; k += 1) {
      view.setBigInt64(offset + 120 + k * 8, i64(state.guard[k], `guard[${k}]`), true);
    }
    view.setBigInt64(offset + 176, i64(state.budget, "budget"), true);
    view.setBigInt64(offset + 184, i64(state.elapsed, "elapsed"), true);
    view.setInt32(offset + 192, state.proposition, true);
    view.setInt32(offset + 196, state.stepIndex, true);
    view.setInt32(offset + 200, state.lethalOmission, true);
    view.setInt32(offset + 204, state.reopenSealed, true);
    view.setInt32(offset + 208, state.clocksMissing ?? 0, true);
    view.setInt32(offset + 212, 0, true);
    for (let k = 216; k < 256; k += 8) {
      view.setBigInt64(offset + k, 0n, true);
    }
    return offset;
  };

  ensure(1);

  const coreFail = (code, what) => {
    throw new AbiError("E_CORE", `${what} refused with core code ${code}`, code);
  };

  const api = {
    version,
    dataEnd,
    get base() {
      return base;
    },
    digest() {
      const at = ensure(1) + DIGEST_AT;
      const status = exports.vectors_hash(at);
      if (status !== 0) coreFail(status, "vectors_hash");
      refresh();
      return new Uint8Array(view.buffer, at, 32).slice();
    },
    digestHex() {
      return bytesToHex(api.digest());
    },
    sha256(inputBytes) {
      const len = inputBytes.length;
      const at = ensureBytes(len + 32);
      const inPtr = at;
      const outPtr = at + ((len + 7) & ~7);
      if (len > 0) {
        new Uint8Array(view.buffer, inPtr, len).set(inputBytes);
      }
      const status = exports.capiba_sha256(inPtr, len, outPtr);
      if (status !== 0) coreFail(status, "capiba_sha256");
      refresh();
      return new Uint8Array(view.buffer, outPtr, 32).slice();
    },
    verifyMerkleRoot(leavesBytes, leafCount, expectedRootBytes) {
      if (leafCount <= 0 || leafCount > MAX_MERKLE_LEAVES) {
        coreFail(-14, "capiba_verify_merkle_root");
      }
      const leavesLen = leafCount * 32;
      const at = ensureBytes(leavesLen + 32);
      const leavesPtr = at;
      const expectedPtr = at + leavesLen;
      new Uint8Array(view.buffer, leavesPtr, leavesLen).set(leavesBytes);
      new Uint8Array(view.buffer, expectedPtr, 32).set(expectedRootBytes);
      const res = exports.capiba_verify_merkle_root(leavesPtr, leafCount, expectedPtr);
      if (res < 0) coreFail(res, "capiba_verify_merkle_root");
      return res === 1;
    },
    step(state) {
      const at = write(state);
      const out = at + REGIME_OUT_AT;
      const tag = exports.step(at, out);
      if (tag < 0) coreFail(tag, "step");
      refresh();
      return decodeRegime(tag, view.getBigInt64(out, true), view.getInt32(out + 8, true));
    },
    accept(state) {
      const at = write(state);
      const out = at + VERDICT_OUT_AT;
      const tag = exports.accept(at, out);
      if (tag < 0) coreFail(tag, "accept");
      refresh();
      return decodeVerdict(tag, {
        proposition: view.getInt32(out, true),
        site: view.getInt32(out + 4, true),
        margin: view.getBigInt64(out + 8, true),
        atStep: view.getBigInt64(out + 16, true),
        reason: view.getInt32(out + 24, true)
      });
    },
    diagnose(triples) {
      if (triples.length > MAX_STEPS) {
        throw new AbiError("E_ARENA_OVERFLOW", `${triples.length} steps exceeds ${MAX_STEPS}`);
      }
      const at = ensure(triples.length);
      const out = at + DIAGNOSIS_AT;
      const stride = at + TRIPLES_AT;
      triples.forEach((triple, index) => {
        const offset = stride + index * STEP_TRIPLE_BYTES;
        view.setBigInt64(offset + 0, i64(triple.sEpi, "s_epi"), true);
        view.setBigInt64(offset + 8, i64(triple.sVital, "s_vital"), true);
        view.setBigInt64(offset + 16, i64(triple.sGov, "s_gov"), true);
        view.setBigInt64(offset + 24, i64(triple.thetaBasin, "theta_basin"), true);
        view.setInt32(offset + 32, triple.absorbed, true);
        view.setInt32(offset + 36, triple.reserve, true);
      });
      const status = exports.diagnose(stride, triples.length, out);
      if (status !== 0) coreFail(status, "diagnose");
      refresh();
      return {
        bindingAxis: view.getInt32(out, true),
        absorbed: view.getInt32(out + 4, true),
        sEpi: view.getBigInt64(out + 8, true),
        sVital: view.getBigInt64(out + 16, true),
        sGov: view.getBigInt64(out + 24, true),
        ruinStep: view.getBigInt64(out + 32, true),
        terminalReserve: view.getBigInt64(out + 40, true),
        thetaBasin: view.getBigInt64(out + 48, true)
      };
    },
    reserve(steps) {
      ensure(steps);
      return exports.memory.buffer.byteLength / 65536;
    },
    memoryBytes() {
      return exports.memory.buffer.byteLength;
    },
    exportNames() {
      return WebAssembly.Module.exports(module).map((entry) => entry.name);
    },
    close() {
      base = 0;
    }
  };
  return api;
}

// ---------------------------------------------------------------------------
// Module state and deterministic JS sync-hash helper
// ---------------------------------------------------------------------------

const wasmState = {
  attempted: false,
  url: null,
  core: null,
  vectorsHashHex: EXPECTED_VECTORS_HASH_HEX,
  abiVersion: Number(ABI_VERSION),
  error: null
};

function statusEnvelope() {
  return {
    verified_by: wasmState.core ? "wasm" : "js-fallback",
    abi_version: wasmState.abiVersion,
    vectors_hash_hex: wasmState.vectorsHashHex
  };
}

function toInputBytes(bytesOrStr) {
  if (typeof bytesOrStr === "string") {
    return textEncoder.encode(bytesOrStr);
  }
  if (bytesOrStr instanceof Uint8Array) {
    return bytesOrStr;
  }
  if (bytesOrStr instanceof ArrayBuffer) {
    return new Uint8Array(bytesOrStr);
  }
  if (ArrayBuffer.isView(bytesOrStr)) {
    return new Uint8Array(bytesOrStr.buffer, bytesOrStr.byteOffset, bytesOrStr.byteLength);
  }
  return textEncoder.encode(String(bytesOrStr ?? ""));
}

async function fetchWasmBytes(urlOrBytes) {
  if (urlOrBytes instanceof Uint8Array) return urlOrBytes;
  if (urlOrBytes instanceof ArrayBuffer) return new Uint8Array(urlOrBytes);
  if (
    typeof URL !== "undefined" &&
    urlOrBytes instanceof URL &&
    urlOrBytes.protocol === "file:" &&
    typeof process !== "undefined" &&
    process.versions?.node
  ) {
    const fs = await import("node:fs/promises");
    return new Uint8Array(await fs.readFile(urlOrBytes));
  }
  if (typeof fetch !== "function") {
    throw new Error("fetch indisponível para carregar binário WASM");
  }
  const response = await fetch(urlOrBytes);
  if (!response.ok) {
    throw new Error(`HTTP ${response.status} ao carregar ${String(urlOrBytes)}`);
  }
  return new Uint8Array(await response.arrayBuffer());
}

async function ensureLoaded() {
  if (!wasmState.attempted) {
    await loadCapibaWasm();
  }
}

function sha256HexSync(inputBytes) {
  if (wasmState.core) {
    return bytesToHex(wasmState.core.sha256(inputBytes));
  }
  return bytesToHex(sha256Bytes(inputBytes));
}


// ---------------------------------------------------------------------------
// Public Capiba Verifier API
// ---------------------------------------------------------------------------

/** Loads the WASM binary and validates ABI + `vectors.kv` digest; falls back gracefully to JS on failure. */
export async function loadCapibaWasm(url = "./wasm/capiba_wasm.wasm") {
  if (wasmState.attempted && wasmState.core && wasmState.url === url) {
    return {
      loaded: true,
      ...statusEnvelope()
    };
  }

  wasmState.attempted = true;
  wasmState.url = url;
  try {
    const bytes = await fetchWasmBytes(url);
    const core = open(bytes, ABI_VERSION);
    const digestHex = core.digestHex();
    if (!ctEqHex(digestHex, EXPECTED_VECTORS_HASH_HEX)) {
      throw new AbiError(
        "E_ABI_VERSION",
        `vectors_hash mismatch: expected ${EXPECTED_VECTORS_HASH_HEX}, got ${digestHex}`
      );
    }
    wasmState.core = core;
    wasmState.vectorsHashHex = digestHex;
    wasmState.abiVersion = Number(core.version);
    wasmState.error = null;
    return {
      loaded: true,
      ...statusEnvelope()
    };
  } catch (err) {
    wasmState.core = null;
    wasmState.vectorsHashHex = EXPECTED_VECTORS_HASH_HEX;
    wasmState.abiVersion = Number(ABI_VERSION);
    wasmState.error = String(err?.message || err);
    return {
      loaded: false,
      error: wasmState.error,
      ...statusEnvelope()
    };
  }
}

/** Verifies the ABI handshake (`abi_version` + `vectors_hash`), using WASM if loaded or reporting JS fallback. */
export async function verifyWasmAbiHandshake() {
  await ensureLoaded();
  if (wasmState.core) {
    const digestHex = wasmState.core.digestHex();
    const ok =
      wasmState.core.version === ABI_VERSION &&
      ctEqHex(digestHex, EXPECTED_VECTORS_HASH_HEX);
    return {
      ok,
      valid: ok,
      exports: wasmState.core.exportNames(),
      data_end: wasmState.core.dataEnd,
      ...statusEnvelope()
    };
  }
  return {
    ok: true,
    valid: true,
    fallback_reason: wasmState.error || "wasm-not-loaded",
    ...statusEnvelope()
  };
}

/** Computes SHA-256 hex digest (via WASM `capiba_sha256` export or JS fallback). */
export async function wasmSha256Hex(bytesOrStr) {
  await ensureLoaded();
  const inputBytes = toInputBytes(bytesOrStr);
  const hex = sha256HexSync(inputBytes);
  return {
    sha256_hex: hex,
    hex,
    ...statusEnvelope()
  };
}

/** Verifies a binary SHA-256 Merkle root bit-for-bit compatible with `capiba_core::ledger::compute_merkle_root`. */
export async function wasmVerifyMerkleRoot(leafHexList, expectedRootHex) {
  await ensureLoaded();
  const env = statusEnvelope();
  if (!Array.isArray(leafHexList) || leafHexList.length === 0) {
    return {
      valid: false,
      leaf_count: 0,
      error: "Lista de folhas Merkle vazia.",
      ...env
    };
  }

  let normalizedExpected;
  let expectedBytes;
  try {
    normalizedExpected = String(expectedRootHex || "").trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(normalizedExpected)) {
      throw new Error("expectedRootHex deve ter 64 caracteres hexadecimais.");
    }
    expectedBytes = hexToBytes(normalizedExpected);
  } catch (err) {
    return {
      valid: false,
      leaf_count: leafHexList.length,
      error: String(err?.message || err),
      ...env
    };
  }

  const normalizedLeaves = [];
  const leafBytesList = [];
  try {
    for (let i = 0; i < leafHexList.length; i += 1) {
      const h = String(leafHexList[i] || "").trim().toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(h)) {
        throw new Error(`Folha Merkle #${i} não é SHA-256 hex de 64 chars.`);
      }
      normalizedLeaves.push(h);
      leafBytesList.push(hexToBytes(h));
    }
  } catch (err) {
    return {
      valid: false,
      leaf_count: leafHexList.length,
      error: String(err?.message || err),
      ...env
    };
  }

  if (wasmState.core && normalizedLeaves.length <= MAX_MERKLE_LEAVES) {
    const packed = new Uint8Array(normalizedLeaves.length * 32);
    for (let i = 0; i < leafBytesList.length; i += 1) {
      packed.set(leafBytesList[i], i * 32);
    }
    const valid = wasmState.core.verifyMerkleRoot(
      packed,
      normalizedLeaves.length,
      expectedBytes
    );
    return {
      valid,
      leaf_count: normalizedLeaves.length,
      expected_root_hex: normalizedExpected,
      ...env
    };
  }

  const computedRoot = jsComputeMerkleRootHex(normalizedLeaves);
  return {
    valid: ctEqHex(computedRoot, normalizedExpected),
    leaf_count: normalizedLeaves.length,
    computed_root_hex: computedRoot,
    expected_root_hex: normalizedExpected,
    verified_by: "js-fallback",
    abi_version: env.abi_version,
    vectors_hash_hex: env.vectors_hash_hex
  };
}

/**
 * Verifies a sequence of `audit_ledger` entries end-to-end.
 * Defaults to genesis (`seq=1`, `GENESIS_HASH`); when `options.allowSlice === true`,
 * audits the contiguous slice `[seq_start..=seq_end]` returned by `/api/ledger/proof/{id}`.
 */
export async function wasmVerifyLedgerChain(entries, expectedLastHash = null, options = {}) {
  await ensureLoaded();
  const env = statusEnvelope();
  if (!Array.isArray(entries)) {
    return {
      valid: false,
      checked_entries: 0,
      last_entry_hash: GENESIS_HASH,
      error: "entries deve ser um array.",
      ...env
    };
  }

  const allowSlice = Boolean(options?.allowSlice);
  const firstSeq = entries.length > 0 ? Number(options?.startSeq ?? entries[0]?.seq ?? 1) : 1;
  let expectedPrev = GENESIS_HASH;
  if (allowSlice && entries.length > 0 && firstSeq > 1) {
    expectedPrev = options?.initialPrevHash
      ? String(options.initialPrevHash).trim().toLowerCase()
      : String(entries[0]?.prev_hash ?? "").trim().toLowerCase();
  }
  let checked = 0;

  for (let idx = 0; idx < entries.length; idx += 1) {
    const r = entries[idx] || {};
    const expectedSeq = (allowSlice && entries.length > 0 ? firstSeq : 1) + idx;
    const seq = Number(r.seq);
    if (seq !== expectedSeq) {
      return {
        valid: false,
        checked_entries: checked,
        last_entry_hash: expectedPrev,
        error: `Quebra de sequência: esperado seq=${expectedSeq}, encontrado seq=${r.seq}.`,
        ...env
      };
    }

    const payloadJson = String(r.payload_json ?? "");
    const recomputedPayload = sha256HexSync(textEncoder.encode(payloadJson));
    const payloadHash = String(r.payload_hash ?? "").toLowerCase();
    if (!ctEqHex(recomputedPayload, payloadHash)) {
      return {
        valid: false,
        checked_entries: checked,
        last_entry_hash: expectedPrev,
        error: `Payload adulterado em seq=${seq}.`,
        ...env
      };
    }

    const prevHash = String(r.prev_hash ?? "").toLowerCase();
    if (!ctEqHex(prevHash, expectedPrev)) {
      return {
        valid: false,
        checked_entries: checked,
        last_entry_hash: expectedPrev,
        error: `Encadeamento prev_hash quebrado em seq=${seq}.`,
        ...env
      };
    }

    const preimage = `${seq}|${r.event_type ?? ""}|${r.entity_id ?? ""}|${payloadHash}|${prevHash}|${r.created_at ?? ""}`;
    const recomputedEntry = sha256HexSync(textEncoder.encode(preimage));
    const entryHash = String(r.entry_hash ?? "").toLowerCase();
    if (!ctEqHex(recomputedEntry, entryHash)) {
      return {
        valid: false,
        checked_entries: checked,
        last_entry_hash: expectedPrev,
        error: `Hash inválido em seq=${seq}.`,
        ...env
      };
    }

    expectedPrev = entryHash;
    checked += 1;
  }

  if (expectedLastHash) {
    const expectedTail = String(expectedLastHash).trim().toLowerCase();
    if (!ctEqHex(expectedPrev, expectedTail)) {
      return {
        valid: false,
        checked_entries: checked,
        last_entry_hash: expectedPrev,
        error: `Hash terminal divergente: esperado ${expectedTail}, calculado ${expectedPrev}.`,
        ...env
      };
    }
  }

  return {
    valid: true,
    checked_entries: checked,
    last_entry_hash: expectedPrev,
    error: null,
    ...env
  };
}

/** Verifies a full `CheckpointProofBundle` from `GET /api/ledger/proof/{checkpoint_id}`. */
export async function wasmVerifyCheckpointProof(proofBundle) {
  await ensureLoaded();
  const env = statusEnvelope();
  const cp = proofBundle?.checkpoint;
  const leafHashes = proofBundle?.leaf_hashes;
  const entries = proofBundle?.entries;

  if (!cp || !Array.isArray(leafHashes) || !Array.isArray(entries) || entries.length === 0) {
    return {
      valid: false,
      checkpoint_id: cp?.id ?? null,
      seq_start: cp?.seq_start ?? null,
      seq_end: cp?.seq_end ?? null,
      entry_count: 0,
      chain: null,
      merkle: null,
      error: "Pacote de prova Merkle incompleto ou vazio.",
      ...env
    };
  }

  if (leafHashes.length !== entries.length) {
    return {
      valid: false,
      checkpoint_id: cp.id,
      seq_start: cp.seq_start,
      seq_end: cp.seq_end,
      entry_count: entries.length,
      chain: null,
      merkle: null,
      error: `Divergência entre folhas Merkle (${leafHashes.length}) e eventos (${entries.length}).`,
      ...env
    };
  }

  for (let i = 0; i < entries.length; i += 1) {
    const leafHex = String(leafHashes[i] || "").trim().toLowerCase();
    const entryHex = String(entries[i]?.entry_hash || "").trim().toLowerCase();
    if (!ctEqHex(leafHex, entryHex)) {
      return {
        valid: false,
        checkpoint_id: cp.id,
        seq_start: cp.seq_start,
        seq_end: cp.seq_end,
        entry_count: entries.length,
        chain: null,
        merkle: null,
        error: `Folha Merkle #${i} diverge de entries[${i}].entry_hash.`,
        ...env
      };
    }
  }

  const seqStart = Number(cp.seq_start);
  const chain = await wasmVerifyLedgerChain(entries, cp.last_entry_hash, {
    allowSlice: seqStart > 1,
    startSeq: seqStart
  });
  const merkle = await wasmVerifyMerkleRoot(leafHashes, cp.merkle_root);
  const valid = Boolean(chain.valid) && Boolean(merkle.valid);
  const error = !chain.valid
    ? chain.error
    : !merkle.valid
      ? merkle.error || "Raiz Merkle divergente."
      : null;

  return {
    valid,
    checkpoint_id: cp.id,
    seq_start: cp.seq_start,
    seq_end: cp.seq_end,
    entry_count: entries.length,
    chain,
    merkle,
    error,
    ...env
  };
}

/** Evaluates a `StateRec` record on the canonical `step` operator (WASM or JS fallback). */
export async function wasmStepRegime(stateRec) {
  await ensureLoaded();
  const env = statusEnvelope();
  try {
    const normalized = normalizeStateRecord(stateRec);
    const regime = wasmState.core
      ? wasmState.core.step(normalized)
      : jsStepFallback(normalized);
    return {
      ok: true,
      ...regime,
      fraction: regime.fraction === null ? null : toSafeNumber(regime.fraction),
      fraction_i64: regime.fraction === null ? null : regime.fraction.toString(),
      action_set: actionSet(regime.tag),
      ...env
    };
  } catch (err) {
    return {
      ok: false,
      error: String(err?.message || err),
      core_code: err instanceof AbiError ? err.coreCode : null,
      ...env
    };
  }
}

/** Judges a `StateRec` record on the canonical `accept` predicate (WASM or JS fallback). */
export async function wasmAcceptVerdict(stateRec) {
  await ensureLoaded();
  const env = statusEnvelope();
  try {
    const normalized = normalizeStateRecord(stateRec);
    const verdict = wasmState.core
      ? wasmState.core.accept(normalized)
      : jsAcceptFallback(normalized);
    return {
      ok: true,
      ...verdict,
      margin: toSafeNumber(verdict.margin),
      margin_i64: verdict.margin.toString(),
      atStep: toSafeNumber(verdict.atStep),
      at_step: toSafeNumber(verdict.atStep),
      ...env
    };
  } catch (err) {
    return {
      ok: false,
      error: String(err?.message || err),
      core_code: err instanceof AbiError ? err.coreCode : null,
      ...env
    };
  }
}

/** Folds a finalized trajectory into the canonical `diagnose` output (WASM or JS fallback). */
export async function wasmDiagnoseTrajectory(triples) {
  await ensureLoaded();
  const env = statusEnvelope();
  try {
    const normalized = normalizeTriples(triples);
    const diag = wasmState.core
      ? wasmState.core.diagnose(normalized)
      : jsDiagnoseFallback(normalized);
    return {
      ok: true,
      bindingAxis: diag.bindingAxis,
      binding_axis: BINDING_AXIS_NAMES[diag.bindingAxis] || "None",
      absorbed: diag.absorbed === 1,
      sEpi: diag.sEpi === -1n ? null : toSafeNumber(diag.sEpi),
      sVital: diag.sVital === -1n ? null : toSafeNumber(diag.sVital),
      sGov: diag.sGov === -1n ? null : toSafeNumber(diag.sGov),
      ruinStep: diag.ruinStep === -1n ? null : toSafeNumber(diag.ruinStep),
      terminalReserve:
        diag.terminalReserve === -1n ? null : toSafeNumber(diag.terminalReserve),
      thetaBasin: diag.thetaBasin === -1n ? null : toSafeNumber(diag.thetaBasin),
      ...env
    };
  } catch (err) {
    return {
      ok: false,
      error: String(err?.message || err),
      core_code: err instanceof AbiError ? err.coreCode : null,
      ...env
    };
  }
}
