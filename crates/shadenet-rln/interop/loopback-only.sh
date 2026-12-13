#!/usr/bin/env bash
# Run a command where no network but loopback exists.
#
#   bash loopback-only.sh <port> -- <command> [args]
#       the command runs in a new network namespace whose only interface is lo. One way out is
#       left: 127.0.0.1:<port> inside is relayed, through a Unix socket, to 127.0.0.1:<port>
#       outside (the RPC of a local chain the command needs). Every other destination, a
#       public RPC endpoint included, is unreachable for the command and for anything it
#       starts, whatever they are configured with. The exit code is the command's.
#   bash loopback-only.sh --check
#       exit 0 when the caller already is in such a namespace: lo is the only interface that
#       is up or has an address, and a public address cannot be connected to.
#
# Linux only. It needs unshare, ip and setpriv (util-linux, iproute2) and sudo without a
# password, which is what a GitHub-hosted runner has. The namespace is made as root and the
# command runs as the calling user again, with the caller's environment.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SELF="$HERE/$(basename "${BASH_SOURCE[0]}")"

# lo is the only interface that is up or has an address (a kernel may list tunnel devices in
# every namespace; they are down and have none), and a connection to a public address fails.
loopback_only() {
  local up addressed
  up="$(ip -o link show up 2>/dev/null | awk -F': ' '{print $2}' | tr '\n' ' ')" || return 1
  addressed="$(ip -o addr show 2>/dev/null | awk '{print $2}' | sort -u | tr '\n' ' ')" || return 1
  [ "$up" = "lo " ] && [ "$addressed" = "lo " ] || return 1
  node -e '
    const net = require("node:net");
    let left = 2;
    const done = (reached, where) => { if (reached) { console.error(`loopback-only: ${where} was reached`); process.exit(1); } if (--left === 0) process.exit(0); };
    for (const host of ["1.1.1.1", "2606:4700:4700::1111"]) {
      const socket = net.connect({ host, port: 443 });
      socket.setTimeout(4000, () => { socket.destroy(); done(true, `${host} (no refusal within 4 s)`); });
      socket.on("connect", () => { socket.destroy(); done(true, host); });
      socket.on("error", () => done(false, host));
    }
  '
}

if [ "${1:-}" = "--check" ]; then
  loopback_only
  exit $?
fi

if [ "${1:-}" = "--inside" ]; then
  # Inside the namespace, as the calling user: bring up this side of the relay, show that the
  # namespace is what it should be, then run the command.
  PORT="$2"; DIR="$3"; shift 4
  set -a
  # shellcheck disable=SC1091
  . "$DIR/env.sh"
  set +a
  node "$HERE/loopback-relay.mjs" "tcp:127.0.0.1:${PORT}" "unix:${DIR}/relay.sock" > "$DIR/inside.log" 2>&1 &
  INSIDE_PID=$!
  trap 'kill "$INSIDE_PID" 2>/dev/null || true' EXIT
  node "$HERE/wait-log.mjs" "$DIR/inside.log" "relay up" 15000
  loopback_only || { echo "FAIL: loopback-only: this namespace still has a network besides loopback" >&2; exit 1; }
  echo "loopback-only: lo is the only interface that is up here; a public address cannot be reached; 127.0.0.1:${PORT} is relayed to the same port outside"
  status=0
  "$@" || status=$?
  exit "$status"
fi

PORT="${1:-}"
if ! [[ "$PORT" =~ ^[1-9][0-9]{0,4}$ ]] || [ "${2:-}" != "--" ] || [ $# -lt 3 ]; then
  echo "usage: loopback-only.sh <port> -- <command> [args]   |   loopback-only.sh --check" >&2
  exit 2
fi
shift 2
for tool in unshare ip setpriv sudo node; do
  command -v "$tool" >/dev/null 2>&1 || { echo "FAIL: loopback-only: $tool is not on PATH (this needs Linux with util-linux, iproute2 and sudo)" >&2; exit 1; }
done
sudo -n true 2>/dev/null || { echo "FAIL: loopback-only: sudo needs a password here; a network namespace cannot be made" >&2; exit 1; }

DIR="$(mktemp -d)"
OUTSIDE_PID=""
cleanup() {
  [ -n "$OUTSIDE_PID" ] && kill "$OUTSIDE_PID" 2>/dev/null || true
  rm -rf "$DIR"
}
trap cleanup EXIT
# The caller's environment, for the command: sudo resets it, so it is carried in a file that
# only this user can read and is read back inside.
export -p > "$DIR/env.sh"
node "$HERE/loopback-relay.mjs" "unix:${DIR}/relay.sock" "tcp:127.0.0.1:${PORT}" > "$DIR/outside.log" 2>&1 &
OUTSIDE_PID=$!
node "$HERE/wait-log.mjs" "$DIR/outside.log" "relay up" 15000

status=0
sudo -n unshare --net -- bash -c '
  set -e
  ip link set lo up
  exec setpriv --reuid "$1" --regid "$2" --init-groups -- "$3" "$4" --inside "$5" "$6" -- "${@:7}"
' bash "$(id -u)" "$(id -g)" "$(command -v bash)" "$SELF" "$PORT" "$DIR" "$@" || status=$?
exit "$status"
