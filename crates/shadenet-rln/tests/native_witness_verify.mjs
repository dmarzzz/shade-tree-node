// Cross-check the actual Rust envelope, not a separately generated JS proof.
import { readFileSync } from "node:fs";
import { verifyEnvelope, EPOCH_SECONDS, cleanUp } from "../../../packages/node/lib/rln.mjs";

const e = JSON.parse(readFileSync(0, "utf8"));
const nowMs = Number(e.proof.epoch) * EPOCH_SECONDS * 1000;
const result = await verifyEnvelope(e, [e.proof.snarkProof.publicSignals.root], nowMs);
const ok = result.ok && result.nullifier === e.nullifier &&
  result.externalNullifier === e.externalNullifier &&
  result.share.x === e.share.x && result.share.y === e.share.y;
console.log("verifyEnvelope:", ok ? "PASS" : result.reason);
cleanUp();
process.exit(ok ? 0 : 1);
