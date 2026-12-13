// Optional for local Node-only runs, mandatory for the Foundry CI gate.
export function unavailable(reason) {
  if (process.env.SHADENET_REQUIRE_FOUNDRY === "1") throw new Error(reason);
  console.log(`  SKIP ${reason}`);
  return "skipped";
}
