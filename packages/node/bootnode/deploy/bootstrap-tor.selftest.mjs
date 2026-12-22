// When does bootstrap.sh restart Tor? (issue #254)
//
// A Tor restart makes the box's onions unreachable for minutes, so a code roll must leave Tor
// alone, and a changed torrc or key must still restart it. This runs the script's own "tor apply"
// block in bash against a temp directory: systemctl, sleep and chown are shell functions that
// record or ignore the call, and `install` drops the ownership flags. No root, Tor or systemd.
//
//   node packages/node/bootnode/deploy/bootstrap-tor.selftest.mjs

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const SOURCE = readFileSync(join(HERE, "bootstrap.sh"), "utf8");
const block = /^# --- tor apply \(begin\)[^\n]*\n([\s\S]*?)^# --- tor apply \(end\) ---$/m.exec(SOURCE)?.[1];
assert.ok(block, "bootstrap.sh carries the marked tor apply block");
assert.equal((SOURCE.match(/systemctl restart tor\b/g) || []).length, 1, "bootstrap.sh restarts Tor in one place");
assert.equal((block.match(/systemctl restart tor\b/g) || []).length, 1, "and that place is the tested block");
assert.match(SOURCE, /^apply_tor_config "\$\{HS_PAIRS\[@\]\}"$/m, "the live path calls it");

const HARNESS = `set -euo pipefail
${block}
TOR_ETC="$ROOT/etc"; TOR_LIB="$ROOT/lib"; TOR_PENDING="$TOR_ETC/.shade-tree-restart-pending"
SHADE_TREE_DIR="$ROOT/app"
render_torrc() { printf '%s\\n' "$TORRC" > "$1"; }
chown() { :; }
install() {
  local args=()
  while [ $# -gt 0 ]; do case "$1" in -o|-g) shift 2 ;; *) args+=("$1"); shift ;; esac; done
  command install "\${args[@]}"
}
# LN_MODE=race: somebody else sets the flag just before ours is linked. LN_MODE=fail: link(2) fails.
ln() {
  printf '%s|%s\\n' "$(cat "$1")" "$([ -e "$2" ] && echo present || echo absent)" > "$ROOT/linked"
  case "$LN_MODE" in race) echo canary > "$2" ;; fail) return 1 ;; esac
  command ln "$@"
}
sleep() { echo "sleep $1 flag=$(cat "$SHADE_TREE_DIR/deploy-state/draining" 2>/dev/null)" >> "$ROOT/calls"; }
systemctl() {
  if [ "$1" = is-active ]; then case " $ACTIVE " in *" $3 "*) return 0 ;; *) return 3 ;; esac; fi
  if [ "$1" = restart ]; then echo "restart $2" >> "$ROOT/calls"; [ "$RESTART_FAILS" = 0 ] || return 1; fi
}
apply_tor_config "$SHADE_TREE_DIR/deploy-state/gateway-hs:shade-tree-gateway"
`;

const roots = [];
function box() {
  const root = mkdtempSync(join(tmpdir(), "shade-tree-tor-apply-"));
  roots.push(root);
  const hs = join(root, "app/deploy-state/gateway-hs");
  mkdirSync(hs, { recursive: true });
  mkdirSync(join(root, "etc"));
  mkdirSync(join(root, "lib"));
  writeFileSync(join(root, "etc/torrc"), "SocksPort 9050\n");
  writeFileSync(join(hs, "hs_ed25519_secret_key"), "secret-1");
  writeFileSync(join(hs, "hs_ed25519_public_key"), "public-1");
  writeFileSync(join(hs, "hostname"), "one.onion\n");
  return {
    root, hs,
    flag: join(root, "app/deploy-state/draining"),
    pending: join(root, "etc/.shade-tree-restart-pending"),
    // Returns the recorded calls; `active` lists the units systemctl reports as running.
    run({ torrc = "HiddenServicePort 80 127.0.0.1:8443", active = "tor@default shade-tree-heartbeat", drain = 0, gateway = 1, restartFails = false, ln = "", status = 0 } = {}) {
      rmSync(join(root, "calls"), { force: true });
      const r = spawnSync("bash", ["-c", HARNESS], {
        encoding: "utf8",
        env: { PATH: process.env.PATH, ROOT: root, TORRC: torrc, ACTIVE: active, SHADE_TREE_TOR_DRAIN_SECONDS: String(drain), WITH_GATEWAY: String(gateway), RESTART_FAILS: restartFails ? "1" : "0", LN_MODE: ln },
      });
      assert.equal(r.status, status, r.stderr);
      return existsSync(join(root, "calls")) ? readFileSync(join(root, "calls"), "utf8").trim().split("\n") : [];
    },
  };
}
const RESTART = ["restart tor"];

try {
  // Fresh box: configured and started once, with nothing to drain.
  const b = box();
  assert.deepEqual(b.run({ active: "", drain: 360 }), RESTART, "first install restarts Tor, no drain wait");
  assert.equal(existsSync(b.flag), false);
  assert.equal(readFileSync(join(b.root, "lib/shade-tree-gateway/hs_ed25519_secret_key"), "utf8"), "secret-1");
  assert.match(readFileSync(join(b.root, "etc/torrc"), "utf8"), /^%include .*torrc\.d-shade-tree$/m);

  // The #254 roll: same torrc, same keys.
  assert.deepEqual(b.run({ drain: 360 }), [], "an unchanged re-run leaves Tor running and does not drain");
  assert.equal(readFileSync(join(b.root, "etc/torrc"), "utf8").match(/%include/g).length, 1, "the include is added once");
  writeFileSync(join(b.root, "lib/shade-tree-gateway/hostname"), "rewritten by tor\n");
  assert.deepEqual(b.run(), [], "the derived hostname file is not a reason to restart");

  // tor.service is a wrapper that is active without a daemon: only tor@default counts.
  assert.deepEqual(b.run({ active: "tor shade-tree-heartbeat", drain: 360 }), RESTART, "a dead daemon is started, without a drain wait");

  // Every input Tor reads at start still restarts it, exactly once.
  const torrc = "HiddenServicePort 80 127.0.0.1:9443";
  assert.deepEqual(b.run({ torrc }), RESTART, "a changed torrc restarts Tor");
  assert.deepEqual(b.run({ torrc }), [], "and the next run does not");
  for (const file of ["hs_ed25519_secret_key", "hs_ed25519_public_key"]) {
    writeFileSync(join(b.hs, file), "rotated");
    assert.deepEqual(b.run({ torrc }), RESTART, `a changed ${file} restarts Tor`);
    assert.equal(readFileSync(join(b.root, "lib/shade-tree-gateway", file), "utf8"), "rotated");
    assert.deepEqual(b.run({ torrc }), []);
  }
  writeFileSync(join(b.root, "etc/torrc"), "SocksPort 9050\n");
  assert.deepEqual(b.run({ torrc }), RESTART, "a lost include line restarts Tor");

  // Only an active %include of exactly our file counts.
  const torrcFile = join(b.root, "etc/torrc");
  const ours = `%include ${join(b.root, "etc/torrc.d-shade-tree")}`;
  const activeLines = () => readFileSync(torrcFile, "utf8").split("\n").filter((l) => l === ours).length;
  for (const [content, why] of [
    [`# ${ours}\n`, "a commented-out include"],
    [`#${ours}`, "a commented-out include without a final newline"],
    [`${ours}.bak\n`, "an include of a longer path"],
    [`${ours.replace("torrc.d-", "torrcxd-")}\n`, "a path that only matches with the dot as a wildcard"],
    ["SocksPort 9050 # see torrc.d-shade-tree\n", "a mention in a comment"],
  ]) {
    writeFileSync(torrcFile, content);
    assert.deepEqual(b.run({ torrc }), RESTART, `${why} is not an include`);
    assert.equal(activeLines(), 1, `${why}: the directive is added on its own line`);
    assert.deepEqual(b.run({ torrc }), [], `${why}: settled on the next run`);
    assert.equal(activeLines(), 1);
  }
  for (const content of [`  ${ours.replace(" ", " \t ")}  # onions\n`, `${ours.replace(" ", ' "')}"\n`]) {
    writeFileSync(torrcFile, content);
    assert.deepEqual(b.run({ torrc }), [], "an active include in another spelling is recognised");
    assert.equal(readFileSync(torrcFile, "utf8"), content);
  }

  // A run that wrote the files but died before the restart must not look settled to the next one.
  const next = "HiddenServicePort 80 127.0.0.1:7443";
  assert.deepEqual(b.run({ torrc: next, restartFails: true, status: 1 }), RESTART);
  assert.equal(existsSync(b.pending), true);
  assert.deepEqual(b.run({ torrc: next }), RESTART, "the pending restart is carried out by the next run");
  assert.equal(existsSync(b.pending), false);
  assert.deepEqual(b.run({ torrc: next }), []);

  // A needed restart on a serving node: flag first, wait, then restart; the flag stays for the caller.
  assert.deepEqual(b.run({ torrc, drain: 360 }), ["sleep 360 flag=roll", "restart tor"], "drain is announced before Tor goes down");
  assert.equal(readFileSync(b.flag, "utf8"), "roll\n");
  const linked = () => readFileSync(join(b.root, "linked"), "utf8");
  const strays = () => readdirSync(dirname(b.flag)).filter((f) => f.startsWith("draining."));
  assert.equal(linked(), "roll|absent\n", "the flag appears only once its content is complete");
  assert.deepEqual(strays(), []);
  writeFileSync(b.flag, "canary\n");
  assert.deepEqual(b.run({ torrc: next, drain: 360 }), ["sleep 360 flag=canary", "restart tor"]);
  assert.equal(readFileSync(b.flag, "utf8"), "canary\n", "a flag somebody else set keeps its content");
  rmSync(b.flag);
  assert.deepEqual(b.run({ torrc, drain: 360, ln: "race" }), ["sleep 360 flag=canary", "restart tor"]);
  assert.equal(linked(), "roll|absent\n");
  assert.equal(readFileSync(b.flag, "utf8"), "canary\n", "a flag set at the same moment is not overwritten");
  assert.deepEqual(strays(), []);
  rmSync(b.flag);
  assert.deepEqual(b.run({ torrc: next, drain: 360, ln: "fail", status: 1 }), [], "no flag, no restart");
  assert.equal(existsSync(b.flag), false);
  assert.equal(existsSync(b.pending), true, "and the restart stays pending");
  assert.deepEqual(strays(), []);
  assert.deepEqual(b.run({ torrc, drain: 0 }), RESTART, "drain is off by default");
  assert.deepEqual(b.run({ torrc: next, drain: 360, gateway: 0 }), RESTART, "an Elder-only box has nothing to drain");
  assert.equal(existsSync(b.flag), false);
} finally {
  for (const root of roots) rmSync(root, { recursive: true, force: true });
}

for (const bad of ["-1", "3601", "6m", "08", "1;id"]) {
  const r = spawnSync("bash", [join(HERE, "bootstrap.sh"), "--render", join(tmpdir(), "shade-tree-never-written")], { encoding: "utf8", env: { PATH: process.env.PATH, SHADE_TREE_TOR_DRAIN_SECONDS: bad } });
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /SHADE_TREE_TOR_DRAIN_SECONDS must be an integer/, `rejects ${bad}`);
}

console.log("PASS: bootstrap tor restart selftest");
