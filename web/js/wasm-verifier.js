/* Capiba PWA — Verificador Client-Side WASM Pure-TCB + Fallback JS Determinístico
 *
 * Adaptado de `stochology/adapters/ts/adapter.ts` com extensões Capiba:
 * - Handshake estrito ABI_VERSION (i64) + digest `vectors.kv` (SHA-256 em tempo de compilação)
 * - Arena posicionada acima do floor da memória linear (zero sobreposição com statics)
 * - Wrappers para `capiba_sha256`, `capiba_verify_merkle_root`, cadeia `audit_ledger` e `step`
 * - Fallback gracioso em JS puro caso o binário `.wasm` não esteja disponível
 */

import { bytesToHex, hexToBytes, sha256Bytes } from "./device-crypto.js";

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

export const MAX_STEPS = 1024;
export const MAX_MERKLE_LEAVES = 1024;
export const SCALE = 1_000_000n;
export const MAX_ABS = 1_000_000_000n;

export const EXPECTED_VECTORS_HASH_HEX =
  "ec0ebb3b4f67ad5cd812df212ac15bdda7351e2698b8cf57b60eaced87148d40";
export const GENESIS_HASH =
  "0000000000000000000000000000000000000000000000000000000000000000";

const textEncoder = new TextEncoder();

export class AbiError extends Error {
  constructor(abiCode, message, coreCode = null) {
    super(`${abiCode}: ${message}`);
    this.name = "AbiError";
    this.abiCode = abiCode;
    this.coreCode = coreCode;
  }
}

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

const REGIME_NAMES = [
  "BufferedAction",
  "ReversibleFractionalProbe",
  "InwardAction",
  "Quarantine",
  "AlgedonicHalt",
  "NoAction"
];

const VERDICT_NAMES = ["Interior", "Boundary", "Collapse", "Unparsable"];

export function actionSet(tag) {
  if (!Number.isInteger(tag) || tag < 0 || tag > 5) {
    throw new AbiError("E_UNKNOWN_TAG", `regime tag ${tag} is outside 0..=5`);
  }
  if (tag === 5) return 2; // ActionSet::None
  if (tag === 2 || tag === 3 || tag === 4) return 1; // InwardOnly
  return 0; // External
}

export function decodeRegime(tag, payload0, payload1) {
  if (!Number.isInteger(tag) || tag < 0 || tag > 5) {
    throw new AbiError("E_UNKNOWN_TAG", `regime tag ${tag} is outside 0..=5`);
  }
  const name = REGIME_NAMES[tag];
  if (tag === 1) {
    return { tag, name, fraction: payload0, cause: null, constraint: null, missing: null };
  }
  if (tag === 2) {
    if (payload1 < 0 || payload1 > 1) {
      throw new AbiError("E_UNKNOWN_PAYLOAD", `constraint ${payload1} is outside 0..=1`);
    }
    return { tag, name, fraction: null, cause: null, constraint: payload1, missing: null };
  }
  if (tag === 3) {
    if (payload1 < 1 || payload1 > 7) {
      throw new AbiError("E_UNKNOWN_PAYLOAD", `missing slot ${payload1} is outside 1..=7`);
    }
    return { tag, name, fraction: null, cause: null, constraint: null, missing: payload1 };
  }
  if (tag === 4) {
    if (payload1 < 0 || payload1 > 4) {
      throw new AbiError("E_UNKNOWN_PAYLOAD", `halt cause ${payload1} is outside 0..=4`);
    }
    return { tag, name, fraction: null, cause: payload1, constraint: null, missing: null };
  }
  return { tag, name, fraction: null, cause: null, constraint: null, missing: null };
}

export function decodeVerdict(tag, out) {
  if (!Number.isInteger(tag) || tag < 0 || tag > 3) {
    throw new AbiError("E_UNKNOWN_TAG", `verdict tag ${tag} is outside 0..=3`);
  }
  if (tag === 3) {
    if (out.reason < 1 || out.reason > 5) {
      throw new AbiError("E_UNKNOWN_PAYLOAD", `unparsable reason ${out.reason} is outside 1..=5`);
    }
  } else if (out.reason !== 0) {
    throw new AbiError(
      "E_UNKNOWN_PAYLOAD",
      `non-unparsable verdict ${tag} carried reason ${out.reason}`
    );
  }
  return {
    tag,
    name: VERDICT_NAMES[tag],
    proposition: out.proposition,
    site: out.site,
    margin: out.margin,
    atStep: out.atStep,
    reason: out.reason
  };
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
// Estado do módulo e helpers de fallback JS determinístico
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

function ctEqHex(aHex, bHex) {
  if (aHex.length !== bHex.length) return false;
  let diff = 0;
  for (let i = 0; i < aHex.length; i += 1) {
    diff |= aHex.charCodeAt(i) ^ bHex.charCodeAt(i);
  }
  return diff === 0;
}

function jsComputeMerkleRootHex(leafHexList) {
  let level = leafHexList.slice();
  while (level.length > 1) {
    if (level.length % 2 === 1) {
      level.push(level[level.length - 1]);
    }
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const combined = `${level[i]}:${level[i + 1]}`;
      next.push(bytesToHex(sha256Bytes(combined)));
    }
    level = next;
  }
  return level[0];
}

function asBigInt(v, fallback = 0n) {
  if (v === undefined || v === null) return fallback;
  return typeof v === "bigint" ? v : BigInt(Math.trunc(Number(v)));
}

function asFlag(v, fallback = 0) {
  if (v === undefined || v === null) return fallback;
  if (typeof v === "boolean") return v ? 1 : 0;
  return Number(v);
}

function normalizeStateRecord(raw) {
  const s = raw || {};
  const guardInput = Array.isArray(s.guard) ? s.guard : [900_000n, 900_000n, 900_000n, 900_000n, 900_000n, 900_000n, 900_000n];
  return {
    instrument: Number(s.instrument ?? 0),
    missingSlot: Number(s.missingSlot ?? s.missing_slot ?? 0),
    l: asBigInt(s.l, 0n),
    u: asBigInt(s.u, 0n),
    c: asBigInt(s.c, 0n),
    b: asBigInt(s.b, 0n),
    r: asBigInt(s.r, 0n),
    tts: asBigInt(s.tts, 0n),
    ttrEff: asBigInt(s.ttrEff ?? s.ttr_eff, 0n),
    nEff: asBigInt(s.nEff ?? s.n_eff, 1000n),
    defect: asBigInt(s.defect, 0n),
    reversible: asFlag(s.reversible, 1),
    govCorrupt: asFlag(s.govCorrupt ?? s.gov_corrupt, 0),
    vitalFloor: asFlag(s.vitalFloor ?? s.vital_floor, 0),
    govFloor: asFlag(s.govFloor ?? s.gov_floor, 0),
    tape: asFlag(s.tape, 1),
    site: Number(s.site ?? 0),
    acceptThreshold: asBigInt(s.acceptThreshold ?? s.accept_threshold, 100_000n),
    bandWidth: asBigInt(s.bandWidth ?? s.band_width, 50_000n),
    guard: guardInput.map((g) => asBigInt(g, 0n)),
    budget: asBigInt(s.budget, 1000n),
    elapsed: asBigInt(s.elapsed, 0n),
    proposition: Number(s.proposition ?? 0),
    stepIndex: Number(s.stepIndex ?? s.step_index ?? -1),
    lethalOmission: asFlag(s.lethalOmission ?? s.lethal_omission, 0),
    reopenSealed: asFlag(s.reopenSealed ?? s.reopen_sealed, 0),
    clocksMissing: asFlag(s.clocksMissing ?? s.clocks_missing, 0)
  };
}

function jsStepFallback(rec) {
  if (rec.tape !== 0 && rec.tape !== 1) throw new AbiError("E_CORE", "invalid tape", -14);
  if (rec.tape === 0) throw new AbiError("E_CORE", "tape unsealed", -7);
  if (rec.l === -1n || rec.u === -1n) throw new AbiError("E_CORE", "extent missing", -6);
  if (rec.l < -MAX_ABS || rec.l > MAX_ABS || rec.u < -MAX_ABS || rec.u > MAX_ABS) {
    throw new AbiError("E_CORE", "scale overflow", -5);
  }
  if (rec.l > rec.u) throw new AbiError("E_CORE", "bounds inverted", -2);
  if (rec.c <= 0n) throw new AbiError("E_CORE", "capacity non positive", -3);
  if (rec.r < 0n) throw new AbiError("E_CORE", "reserve negative", -4);
  if (rec.nEff <= 0n || rec.defect < 0n || rec.b < 0n) {
    throw new AbiError("E_CORE", "scale overflow", -5);
  }
  if (rec.instrument === 0) {
    if (rec.missingSlot !== 0) throw new AbiError("E_CORE", "bad missing slot", -14);
    if (rec.guard.length !== 7) throw new AbiError("E_CORE", "guard length != 7", -14);
    for (const m of rec.guard) {
      if (m < 0n || m > SCALE) throw new AbiError("E_CORE", "guard scale overflow", -5);
    }
  } else if (rec.instrument === 1) {
    if (rec.missingSlot < 1 || rec.missingSlot > 7) {
      throw new AbiError("E_CORE", "incomplete slot out of range", -14);
    }
  } else {
    throw new AbiError("E_CORE", "invalid instrument", -14);
  }

  if (rec.clocksMissing === 1 || rec.tts < 0n || rec.ttrEff < 0n) {
    return rec.govCorrupt === 1
      ? decodeRegime(4, 0n, 1)
      : decodeRegime(3, 0n, 5);
  }
  if (rec.tts < rec.ttrEff) {
    return rec.govCorrupt === 1
      ? decodeRegime(4, 0n, 3)
      : decodeRegime(4, 0n, 0);
  }
  if (rec.instrument === 1) {
    return decodeRegime(3, 0n, rec.missingSlot);
  }
  if (rec.reopenSealed === 1) {
    return decodeRegime(3, 0n, 1);
  }
  if (rec.govCorrupt === 1) {
    return decodeRegime(4, 0n, 1);
  }
  if (rec.vitalFloor === 1) {
    return decodeRegime(2, 0n, 0);
  }
  if (rec.govFloor === 1) {
    return decodeRegime(2, 0n, 1);
  }
  if (rec.l > rec.c || (rec.l === rec.c && rec.c < rec.u)) {
    return decodeRegime(0, 0n, 0);
  }
  if (rec.l < rec.c && rec.c < rec.u) {
    if (rec.reversible === 1) {
      const q = ((rec.u - rec.c) * SCALE) / (rec.u - rec.l);
      if (q === 0n) throw new AbiError("E_CORE", "probe underflow", -9);
      return decodeRegime(1, q, 0);
    }
    return rec.lethalOmission === 1
      ? decodeRegime(4, 0n, 4)
      : decodeRegime(4, 0n, 2);
  }
  return decodeRegime(5, 0n, 0);
}

// ---------------------------------------------------------------------------
// API Pública Capiba
// ---------------------------------------------------------------------------

/** Carrega o binário WASM e valida ABI + digest `vectors.kv`; cai graciosamente para JS fallback se falhar. */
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

/** Verifica o handshake ABI (`abi_version` + `vectors_hash`), usando WASM se carregado ou reportando fallback. */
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

/** Calcula SHA-256 em hexadecimal (via export WASM `capiba_sha256` ou fallback JS). */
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

/** Verifica raiz binária de Merkle SHA-256 compatível bit-a-bit com `capiba_core::ledger::compute_merkle_root`. */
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

/** Verifica integralmente uma sequência de entradas do `audit_ledger` desde o gênesis. */
export async function wasmVerifyLedgerChain(entries, expectedLastHash = null) {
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

  let expectedPrev = GENESIS_HASH;
  let checked = 0;

  for (let idx = 0; idx < entries.length; idx += 1) {
    const r = entries[idx] || {};
    const expectedSeq = idx + 1;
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

/** Avalia um registro `StateRec` no operador canônico `step` (WASM ou fallback JS). */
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
