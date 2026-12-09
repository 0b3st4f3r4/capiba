/* Capiba PWA — Deterministic Pure-JS Fallback & Stochology ABI Decoders
 *
 * Bit-for-bit parity with `capiba_stoch::core::{step, accept, diagnose}` and
 * `capiba_core::ledger::compute_merkle_root` when the `.wasm` module is absent.
 */

import { bytesToHex, hexToBytes, sha256Bytes } from "./device-crypto.js";

export const MAX_STEPS = 1024;
export const MAX_MERKLE_LEAVES = 1024;
export const SCALE = 1_000_000n;
export const MAX_ABS = 1_000_000_000n;

export class AbiError extends Error {
  constructor(abiCode, message, coreCode = null) {
    super(`${abiCode}: ${message}`);
    this.name = "AbiError";
    this.abiCode = abiCode;
    this.coreCode = coreCode;
  }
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

export const BINDING_AXIS_NAMES = ["None", "Epistemic", "Vital", "Governance"];
export const CODD_STATUS_NAMES = [
  "Known",
  "ApplicableUnknown",
  "Inapplicable",
  "NotAskable"
];

/**
 * Decodes 1 packed byte of `capiba_stoch::disclosure::Level1Cue` (LSB -> MSB):
 * bits 0..=2: regime (3b), bits 3..=4: binding_axis (2b), bit 5: algedonic (1b), bits 6..=7: codd_status (2b).
 */
export function decodeLevel1PackedByte(packedByte) {
  const b = Number(packedByte);
  if (!Number.isInteger(b) || b < 0 || b > 255) {
    throw new AbiError("E_UNKNOWN_TAG", `packed_byte ${packedByte} is outside 0..=255`);
  }
  const regimeTag = b & 0b111;
  if (regimeTag > 5) {
    throw new AbiError("E_UNKNOWN_TAG", `packed_byte regime tag ${regimeTag} is outside 0..=5`);
  }
  const bindingAxisTag = (b >> 3) & 0b11;
  const algedonic = ((b >> 5) & 0b1) === 1;
  const coddStatusTag = (b >> 6) & 0b11;
  return {
    packed_byte: b,
    bits: 8,
    within_10bps_ceiling: true,
    regime_tag: regimeTag,
    regime: REGIME_NAMES[regimeTag],
    binding_axis_tag: bindingAxisTag,
    binding_axis: BINDING_AXIS_NAMES[bindingAxisTag],
    algedonic,
    codd_status_tag: coddStatusTag,
    codd_status: CODD_STATUS_NAMES[coddStatusTag]
  };
}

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

export function ctEqHex(aHex, bHex) {
  if (aHex.length !== bHex.length) return false;
  let diff = 0;
  for (let i = 0; i < aHex.length; i += 1) {
    diff |= aHex.charCodeAt(i) ^ bHex.charCodeAt(i);
  }
  return diff === 0;
}

export function jsComputeMerkleRootHex(leafHexList) {
  let level = leafHexList.map((leafHex) => {
    const raw = hexToBytes(String(leafHex || "").trim().toLowerCase());
    const preimage = new Uint8Array(1 + raw.length);
    preimage[0] = 0x00;
    preimage.set(raw, 1);
    return sha256Bytes(preimage);
  });
  while (level.length > 1) {
    const pairs = Math.floor(level.length / 2);
    const next = [];
    for (let i = 0; i < pairs; i += 1) {
      const preimage = new Uint8Array(65);
      preimage[0] = 0x01;
      preimage.set(level[2 * i], 1);
      preimage.set(level[2 * i + 1], 33);
      next.push(sha256Bytes(preimage));
    }
    if (level.length % 2 === 1) {
      next.push(level[level.length - 1]);
    }
    level = next;
  }
  return bytesToHex(level[0]);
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

export function normalizeStateRecord(raw) {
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
    nEff: asBigInt(s.nEff ?? s.n_eff, 0n),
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

export function jsStepFallback(rec) {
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
  if (rec.govCorrupt === 1) {
    return decodeRegime(4, 0n, 1);
  }
  if (rec.instrument === 1) {
    return decodeRegime(3, 0n, rec.missingSlot);
  }
  if (rec.reopenSealed === 1) {
    return decodeRegime(3, 0n, 1);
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

function siteAxisTag(siteTag) {
  if (siteTag >= 1 && siteTag <= 3) return 1; // Epistemic (T1..T3)
  if (siteTag === 4 || siteTag === 5) return 2; // Vital (T4..T5)
  if (siteTag === 6 || siteTag === 7) return 3; // Governance (T6..T7)
  return 0;
}

function axisReading(guard, first, last) {
  let count = 0;
  let weakest = null;
  for (let i = first; i <= last; i += 1) {
    const val = guard[i];
    if (val === -1n) continue;
    if (val < 0n || val > SCALE) {
      throw new AbiError("E_CORE", "guard margin overflow", -5);
    }
    count += 1;
    if (weakest === null || val < weakest) weakest = val;
  }
  return { count, weakest };
}

function weakestOnSite(axes, siteTag) {
  const ax = siteAxisTag(siteTag);
  if (ax === 1) return axes[0].weakest;
  if (ax === 2) return axes[1].weakest;
  if (ax === 3) return axes[2].weakest;
  return null;
}

/** Deterministic JS fallback bit-for-bit compatible with `capiba_stoch::core::accept`. */
export function jsAcceptFallback(rec) {
  if (rec.tape !== 0 && rec.tape !== 1) throw new AbiError("E_CORE", "invalid tape", -14);
  if (rec.clocksMissing !== 0 && rec.clocksMissing !== 1) {
    throw new AbiError("E_CORE", "invalid clocks_missing", -14);
  }
  if (rec.reopenSealed !== 0 && rec.reopenSealed !== 1) {
    throw new AbiError("E_CORE", "invalid reopen_sealed", -14);
  }
  if (rec.proposition < 0 || rec.proposition > 3) {
    throw new AbiError("E_CORE", "invalid proposition", -14);
  }
  if (rec.site < 0 || rec.site > 7) {
    throw new AbiError("E_CORE", "invalid site", -14);
  }
  if (rec.stepIndex < -1) {
    throw new AbiError("E_CORE", "invalid step_index", -14);
  }
  if (rec.instrument === 1) {
    if (rec.missingSlot < 1 || rec.missingSlot > 7) {
      throw new AbiError("E_CORE", "incomplete slot out of range", -14);
    }
    if (rec.guard[rec.missingSlot - 1] !== -1n) {
      throw new AbiError("E_CORE", "incomplete instrument carried present missing slot", -14);
    }
  } else if (rec.instrument !== 0 || rec.missingSlot !== 0) {
    throw new AbiError("E_CORE", "invalid instrument", -14);
  }
  if (rec.guard.length !== 7) {
    throw new AbiError("E_CORE", "guard length != 7", -14);
  }

  const axes = [
    axisReading(rec.guard, 0, 2),
    axisReading(rec.guard, 3, 4),
    axisReading(rec.guard, 5, 6)
  ];

  if (rec.l === -1n) throw new AbiError("E_CORE", "extent missing", -6);
  const boundedFields = [
    rec.l,
    rec.u,
    rec.nEff,
    rec.defect,
    rec.c,
    rec.b,
    rec.r,
    rec.budget,
    rec.elapsed,
    rec.acceptThreshold,
    rec.bandWidth
  ];
  for (const q of boundedFields) {
    if (q < -MAX_ABS || q > MAX_ABS) {
      throw new AbiError("E_CORE", "scale overflow", -5);
    }
  }

  if (rec.proposition !== 0 && rec.site !== 0 && rec.proposition !== siteAxisTag(rec.site)) {
    throw new AbiError("E_CORE", "site proposition mismatch", -11);
  }

  const unparsable = (reason) =>
    decodeVerdict(3, { proposition: 0, site: 0, margin: 0n, atStep: -1n, reason });

  // Stage 1: Skeleton
  if (
    rec.tape !== 1 ||
    rec.l > rec.u ||
    rec.c <= 0n ||
    rec.r < 0n ||
    rec.bandWidth <= 0n
  ) {
    return unparsable(1);
  }
  if (rec.elapsed > rec.budget) {
    return unparsable(4);
  }
  if (rec.reopenSealed === 1) {
    return unparsable(5);
  }

  // Stage 2: AxialCoverage
  for (const ax of axes) {
    if (ax.count === 0) return unparsable(2);
  }
  // Stage 3: MarginMissing
  for (const ax of axes) {
    if (ax.weakest === null) return unparsable(3);
  }

  // Stage 4: Fold
  let fold = axes[0].weakest;
  if (axes[1].weakest < fold) fold = axes[1].weakest;
  if (axes[2].weakest < fold) fold = axes[2].weakest;

  if (fold < rec.acceptThreshold) {
    if (
      rec.proposition !== 0 &&
      rec.site !== 0 &&
      rec.stepIndex >= 0 &&
      weakestOnSite(axes, rec.site) === fold
    ) {
      return decodeVerdict(2, {
        proposition: rec.proposition,
        site: rec.site,
        margin: 0n,
        atStep: BigInt(rec.stepIndex),
        reason: 0
      });
    }
    return unparsable(1);
  }

  // Stage 5: Boundary band [threshold, threshold + width)
  const upper = rec.acceptThreshold + rec.bandWidth;
  if (fold < upper) {
    if (rec.site !== 0 && weakestOnSite(axes, rec.site) === fold) {
      return decodeVerdict(1, {
        proposition: 0,
        site: rec.site,
        margin: fold,
        atStep: -1n,
        reason: 0
      });
    }
    return unparsable(1);
  }

  return decodeVerdict(0, { proposition: 0, site: 0, margin: 0n, atStep: -1n, reason: 0 });
}

function foldStepAxis(scores) {
  let best = null;
  for (const score of scores) {
    if (score === -1n) return -1n;
    if (best === null || score < best) best = score;
  }
  return best === null ? -1n : best;
}

export function normalizeTriples(triples) {
  if (!Array.isArray(triples)) {
    throw new AbiError("E_CORE", "triples must be an array", -14);
  }
  if (triples.length > MAX_STEPS) {
    throw new AbiError("E_ARENA_OVERFLOW", `${triples.length} steps exceeds ${MAX_STEPS}`);
  }
  return triples.map((raw) => {
    const t = raw || {};
    const optScore = (val) => (val === undefined || val === null ? -1n : asBigInt(val, -1n));
    const absorbedVal =
      typeof t.absorbed === "boolean" ? (t.absorbed ? 1 : 0) : Number(t.absorbed ?? 0);
    const rawReserve = Number(t.reserve ?? 0);
    const truncReserve = Number.isFinite(rawReserve) ? Math.trunc(rawReserve) : 0;
    const clampedReserve = Math.max(-2_147_483_648, Math.min(2_147_483_647, truncReserve));
    return {
      sEpi: optScore(t.sEpi ?? t.s_epi),
      sVital: optScore(t.sVital ?? t.s_vital),
      sGov: optScore(t.sGov ?? t.s_gov),
      thetaBasin: optScore(t.thetaBasin ?? t.theta_basin),
      absorbed: absorbedVal,
      reserve: clampedReserve
    };
  });
}

/** Deterministic JS fallback bit-for-bit compatible with `capiba_stoch::core::diagnose`. */
export function jsDiagnoseFallback(triples) {
  for (const step of triples) {
    if (step.absorbed !== 0 && step.absorbed !== 1) {
      throw new AbiError("E_CORE", "invalid absorbed flag", -14);
    }
    for (const v of [step.sEpi, step.sVital, step.sGov, step.thetaBasin]) {
      if (v !== -1n && (v < 0n || v > SCALE)) {
        throw new AbiError("E_CORE", "step score scale overflow", -5);
      }
    }
    if (step.absorbed === 1 && step.sVital !== -1n) {
      throw new AbiError("E_CORE", "absorbed step carried vital reading", -14);
    }
  }

  let absorbed = false;
  let ruinStep = -1n;
  for (let i = 0; i < triples.length; i += 1) {
    if (triples[i].absorbed === 1) {
      absorbed = true;
      ruinStep = BigInt(i);
      break;
    }
  }

  const sEpi = foldStepAxis(triples.map((s) => s.sEpi));
  const sVital = foldStepAxis(triples.filter((s) => s.absorbed === 0).map((s) => s.sVital));
  const sGov = foldStepAxis(triples.map((s) => s.sGov));
  const thetaBasin = foldStepAxis(triples.map((s) => s.thetaBasin));
  const terminalReserve =
    triples.length > 0 ? BigInt(triples[triples.length - 1].reserve) : -1n;

  const read = absorbed
    ? [
        [1, sEpi],
        [3, sGov]
      ]
    : [
        [1, sEpi],
        [2, sVital],
        [3, sGov]
      ];
  let bindingAxis = 0;
  let bestVal = null;
  for (const [axisTag, val] of read) {
    if (val === -1n) {
      bindingAxis = 0;
      break;
    }
    if (bestVal === null || val < bestVal) {
      bestVal = val;
      bindingAxis = axisTag;
    }
  }

  return {
    bindingAxis,
    absorbed: absorbed ? 1 : 0,
    sEpi,
    sVital,
    sGov,
    ruinStep,
    terminalReserve,
    thetaBasin
  };
}
