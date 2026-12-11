// BN254 (alt_bn128) scalar field prime, the field Poseidon + the RLN circuit operate in.
export const FIELD =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

export function isWireField(value) {
  return typeof value === "string" && /^(?:0|[1-9][0-9]{0,76})$/.test(value) && BigInt(value) < FIELD;
}

// Version 1 spent snapshots predate strict wire validation. Never use this on the wire.
export function legacyField(value) {
  if (typeof value !== "string") return null;
  // Rust parse_fr trims Unicode White_Space (includes NEL, excludes BOM).
  // Decimal is digits only. After lowercase 0x, num-bigint accepts an optional
  // plus, one hex digit, then hex digits or underscores (including trailing ones).
  const text = value.replace(/^\p{White_Space}+|\p{White_Space}+$/gu, "");
  if (!/^(?:[0-9]+|0x\+?[0-9a-fA-F][0-9a-fA-F_]*)$/.test(text)) return null;
  const n = BigInt(text.replace(/[+_]/g, ""));
  return n < FIELD ? n.toString() : null;
}
