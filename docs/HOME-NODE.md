# Running a node at home

For an operator who runs a Shade Tree node on a residential connection: what the node does to
that connection, how to set it up so it stays out of the way of the rest of the household, and
what to watch. The general runbook is [OPERATOR.md](OPERATOR.md); every knob is in
[CONFIG.md](CONFIG.md#operator-front-door-shadenet-node). Everything here is for the research
preview on Sepolia; the warning at the top of the [README](../README.md#research-preview) applies.

## What the node does to your connection

- **Your public IP becomes the exit IP** for other members' HTTPS tunnels. Destinations see your
  address, and so does any anti-bot vendor in front of them. That is the service a node
  provides, and it is the one real cost: reputation attached to your IP is shared with your own
  browsing. The [exit-blocking benchmark](exit-blocking-benchmark.md) measured what that looks
  like for Tor exits.
- **Tor runs as a client and an onion service only.** No relay, no exit flag, no inbound port, no
  router change. Your IP never appears on a Tor exit list.
- **Only port 443 by default.** The node sees the destination hostname, port, timing and byte
  counts. It never terminates TLS, so it never sees a URL, a request or a response. Keep
  `allow` at `*:443`; anything wider lets the node read plaintext.
- **Your LAN is fenced off.** The node resolves the destination, refuses loopback, private,
  link-local, carrier-grade NAT (`100.64.0.0/10`), multicast and every other special-purpose
  range, and dials the address it checked, so a DNS rebind cannot slip past. Treat this as one
  layer and add network isolation underneath it (below).
- **Logs and receipts carry no destination.** If a complaint ever arrives, you hold nothing that
  identifies the member or what they fetched.

## Before you start

- **Read your ISP's terms.** Many residential contracts forbid running a proxy service. An abuse
  complaint from a destination goes to your account, not the member's.
- **Use a fresh operator wallet.** The bond links the operator address to every onion it signs,
  and a member can always learn an onion's exit IP (any destination sees it, including one the
  member runs). Fund the wallet in a way you are comfortable having tied to your home address.
- **Put the node on its own network.** A guest Wi-Fi network, a VLAN or a separate device on an
  isolated port, with no route to the rest of the house. The address filter above is a code
  check; isolation is a wire check, and the two together mean a bug in one does not reach your
  router, NAS or printer. A Raspberry Pi or a mini PC on the guest network is enough.
- **Expect it to be quiet.** The network is small. With the settings below your node carries a
  trickle, which is the point.

## The configuration

The front door reads `SHADENET_*` variables or the same keys in `<state>/node.toml`. For a home
connection set the profile and list the services you personally depend on:

```toml
# /state/node.toml
record    = "https://raw.githubusercontent.com/dmarzzz/shade-tree-node/main/network/sepolia/deployment.json"
profile   = "home"
allow     = "*:443"
# deny wins over allow. list the services where a flagged ip would hurt your own account:
# a bank, an identity provider, a game launcher. `*.` matches subdomains only, so list the
# apex as well.
deny      = "yourbank.com:443,*.yourbank.com:443"
# optional: a public hosts-format blocklist (malware, phishing, adult), mounted read-only
# deny_file = "/blocklists/hosts.txt"
metrics   = "off"
```

`profile = "home"` presets five knobs and leaves anything you set yourself alone:

| Knob | Home preset | Node default | What it bounds |
|---|---|---|---|
| `weight` | `10` | `100` | How often canopy selection picks this node, relative to the fleet |
| `conns` | `32` | `1024` | Concurrent tunnels, decided at accept before a byte is read |
| `sessions` | `4` | `256` | Live session-ticket books; each book is paced at 512 KiB/s toward the agent and 64 KiB/s toward the destination |
| `bandwidth` | `2m` | unlimited | Bytes per second across every tunnel in both directions, one shared bucket with a second of burst. This is the hard ceiling on what the node draws from your line; `sessions` and `conns` bound the count, this bounds the rate |
| `canary` | `on` | `off` | The reputation canary below |

Every byte crosses your line twice (destination to node, then node to Tor), so `2m` is about
2 MiB/s of your uplink at most. `shadenet-node check` prints each knob with where it came from
(`profile home`, `env`, `node.toml` or `default`). Set any of them yourself to tune it to your
line; `0` on `conns`, `sessions` or `bandwidth` is unlimited.

Two things stay as the record sets them. The payload allowance per proof slot and the per-book
pacing are part of the signed rate policy clients compare against before choosing a node, so a
node that lowers them is skipped by clients. Leave `SHADE_TREE_TUNNEL_MAX_PAYLOAD_BYTES` alone
and bound volume with `bandwidth`, `sessions` and `conns` instead.

Run the container with the hardening flags from the [operator guide](OPERATOR.md#one-container-one-record-url)
(no privilege escalation, no capabilities, read-only root, a memory cap) and nothing published:

```bash
docker run -d --name shadenet-node --restart unless-stopped \
  --security-opt no-new-privileges:true --cap-drop ALL --read-only --tmpfs /tmp \
  --memory 1g --log-opt max-size=20m \
  -e SHADENET_RECORD=https://raw.githubusercontent.com/dmarzzz/shade-tree-node/main/network/sepolia/deployment.json \
  -e SHADENET_PROFILE=home \
  -e SHADENET_OPERATOR=0x… -e SHADENET_OPERATOR_SIG=0x… \
  -v shadenet-node:/state ghcr.io/dmarzzz/shadenet-node:0.7.5
```

Metrics, when on, bind to loopback inside the container; read them with
`docker exec shadenet-node curl -s 127.0.0.1:9101/metrics`. Nothing needs a published port.

## The reputation canary

The thing a home operator most wants to know is whether their IP has started being scored, and
the first place that shows is not the node's logs but their own browser. The canary looks
before the browser does. With `canary = "on"` the node fetches a couple of pages behind anti-bot
vendors (by default the Cloudflare and DuckDuckGo front pages) from its own address, not through
Tor, every ten minutes. A `403`, a `429` or a Cloudflare challenge page counts as challenged; a
connection failure or a server error counts as nothing. Two challenged rounds in a row set the
drain flag, so the node announces `draining`, clients deprioritise it and open tunnels finish.
Three clean rounds in a row clear the flag again. The canary writes the word `canary` into the
flag and only ever removes a flag with that content, so a flag you set by hand is yours until you
remove it.

`SHADE_TREE_CANARY_URLS` picks other pages; choose ones behind the vendors that front the sites
you care about. `shade_tree_canary_challenged` and `shade_tree_canary_drained` show the state on
the metrics port, and a configured alert webhook gets `CanaryDrained` and `CanaryCleared`.

## If you also use ShadeNet at home

A node exits from its own public IP. If a client in your house picks your node, that client exits
from its own address and the tunnel hides nothing. The node adds its onion to the avoid-nodes file
of the user account it runs under, which covers a client on the same machine. For a client on
another machine behind the same connection, add the onion by hand:

```bash
shadenet-node identity                       # on the node: prints the onion
echo '<onion>' >> ~/.config/shadenet/avoid-nodes   # on the laptop
```

`SHADENET_AVOID_NODES` does the same for one session. Selection fails closed with
`only-own-nodes` rather than exit through a listed node.

## If your network blocks Tor

Some ISPs, campuses and countries block connections to the public Tor relays. The node then
stops at `tor did not bootstrap within the timeout`. Give it bridge lines, which you get from
[bridges.torproject.org](https://bridges.torproject.org/) or from someone who runs a bridge for
you:

```bash
-e SHADENET_BRIDGES='obfs4 192.0.2.8:9001 <fingerprint> cert=<cert> iat-mode=0,obfs4 192.0.2.9:443 <fingerprint> cert=<cert> iat-mode=0'
```

or `bridges = ["obfs4 ...", "obfs4 ..."]` in `node.toml`. Lines are separated by commas, with or
without the leading `Bridge` word. Each one needs a numeric `address:port` and the bridge's
40-character fingerprint; anything else (port 0, `#`, `\`, a control character, or a value
such as `,` that names no line) is refused at start. The node writes `UseBridges 1`, one `Bridge`
line each and one `ClientTransportPlugin` line per distinct helper program (a `lyrebird` that
serves obfs4 and WebTunnel is one line) into its Tor configuration, `<state>/torrc`, which it
replaces atomically through a fresh temporary file and never writes through a symlink. On Unix
the file is created owner-only (0600); on other platforms it takes the directory's default
permissions. `check --probe` starts its temporary Tor with the settings `check` already
verified, never looked up a second time. `shadenet-node check` reports the line count and the
helper program it found, not the lines.

While bridges are configured, the node does not relay Tor's own log text, which can quote a
bridge line in forms a filter cannot be sure to catch. Its log shows only Tor's bootstrap
progress as a percentage (`bootstrapped 50%`), and for
each Tor warning or error a fixed label (`warning (bridge)`, `warning (pluggable transport)`,
`warning (network)`, `warning (other)`). A failed `check` reports the number of Tor warning
lines and their labels. Tor's full text stays in `<state>/tor.log`, which does contain bridge
details; read it there, and treat it like the bridge lines themselves.

Bridges apply only to the Tor the node starts itself, with `SHADENET_RECORD` set. A node on the
advanced layer (no record, a Tor you run yourself) refuses to start when any bridge setting is
present (`SHADENET_BRIDGES`, `SHADENET_BRIDGE_HELPER`, their `SHADE_TREE_*` names, or
`bridges`/`bridge_helper` in `node.toml`), because it cannot put them into your Tor or confirm
that your Tor uses them; configure `UseBridges`, `Bridge` and `ClientTransportPlugin` in that
Tor's own torrc instead. A bridge variable whose value is not valid UTF-8 is an error that names
the variable, never read as unset. Empty declarations count, including an empty environment
value or `bridges = []`. In both node modes the legacy bridge names are errors: use
`SHADENET_BRIDGES` and `SHADENET_BRIDGE_HELPER` instead. On managed nodes an empty list in the
environment inherits file lines; an empty or whitespace-only helper is invalid.

The helper program is run by Tor with your bridge lines. Its path, given or found on PATH, must
be one plain token (no spaces, `#`, `\`, `"` or control characters), and it, its directory and
PATH are trusted inputs: keep them root- or owner-owned.

Which kind of bridge suits a node:

- **obfs4** is the default choice. The traffic looks like random bytes, the bridges are
  long-lived servers with capacity to spare, and the image ships the helper (`obfs4proxy`).
- **WebTunnel** makes the traffic look like HTTPS to an ordinary website and gets through where
  obfs4 is fingerprinted. The image does not ship its helper: install `webtunnel-client` (or
  `lyrebird`, which speaks both) in a derived image and it is found on PATH, or point
  `SHADENET_BRIDGE_HELPER` at its absolute path.
- **A private bridge** (one you or a friend run, never published) is the most reliable: nobody
  else is on it, and it is on no blocklist. A plain line with no transport name works when the
  network blocks only the published relay addresses, and needs no helper.
- **Snowflake is not for a node.** Its proxies are volunteers' browser tabs that come and go
  within minutes and offer little bandwidth each. A person browsing rides that out; a node is a
  long-running onion service that carries other people's tunnels, so every proxy that leaves
  cuts them, and the node would hold capacity that volunteers give for people who have no other
  way out. The image has no Snowflake helper and the node names none.

A bridge sees your IP address and that you speak Tor to it, as a guard relay would. A bridge line
is close to a secret: anyone who has it can use the bridge and can get it blocked, so keep it out
of shared logs and screenshots.

## Pausing and stopping

- **Pause** without losing the onion: create the drain flag. The node announces `draining`,
  clients deprioritise it, and open tunnels finish.

  ```bash
  docker exec shadenet-node touch /state/draining    # pause
  docker exec shadenet-node rm /state/draining       # resume
  ```

- **Stop**: `docker stop shadenet-node`. The node leaves every Elder Tree's directory within the
  15-minute TTL. The identity stays in the volume; `docker volume rm shadenet-node` forgets it.

## What to watch

- **The canary drains the node, or your own browsing starts hitting captchas.** Leave it paused,
  wait a day, and come back with a lower `weight` or a lower `bandwidth`. Reputation scores
  decay; a quiet IP recovers.
- **A complaint from your ISP.** Stop the node and answer honestly: it is a proof-gated Tor
  onion service that forwards HTTPS on port 443, and you do not log destinations. Decide
  afterwards whether your contract allows it at all.
- **A dynamic IP changing.** Nothing to do. The onion is the node's name; the exit address can
  change underneath it.

## What the deny side can and cannot do

The deny list and the blocklist file match hostnames before DNS. They are the right tool for
keeping your own critical services off the node, and for refusing the hosts a maintained
blocklist names: malware, phishing, adult content. `deny_file` takes the hosts format the public
lists publish (`0.0.0.0 host` lines), covers subdomains of every entry, and is re-read within a
minute of the file changing, so a daily refresh of the file is enough. Mount it read-only into
the container.

They are not a content filter. The node cannot see what is fetched from a host it allows, and a
member who wants to know your IP can learn it from any server they control, so blocking IP-echo
sites hides nothing and breaks agents' egress checks. A refused target is `bad-target-policy`:
nothing was spent at your node, and both clients carry the same request to the next node, so a
refusal costs the member a little latency and your node nothing. A refusal everywhere is the
member's problem to solve with a destination that the canopy serves.
