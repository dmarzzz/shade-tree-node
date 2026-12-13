// A byte relay between two local stream endpoints, for loopback-only.sh: a process in a network
// namespace that has only a loopback interface reaches one named port outside it through a
// Unix socket, which is a file and so crosses the namespace boundary. Nothing is parsed.
//
// Usage: node loopback-relay.mjs <listen> <connect>
//   each end is tcp:127.0.0.1:<port> or unix:<path>; no other host is accepted
import { createServer, connect } from "node:net";

function endpoint(spec) {
  const tcp = /^tcp:127\.0\.0\.1:([1-9][0-9]{0,4})$/.exec(spec || "");
  if (tcp && Number(tcp[1]) <= 65535) return { host: "127.0.0.1", port: Number(tcp[1]) };
  const unix = /^unix:(\/.+)$/.exec(spec || "");
  if (unix) return { path: unix[1] };
  console.error(`loopback-relay: "${spec}" is not tcp:127.0.0.1:<port> or unix:</absolute/path>`);
  process.exit(2);
}

const [listen, target] = process.argv.slice(2).map(endpoint);
const server = createServer((inbound) => {
  const outbound = connect(target);
  const close = () => { inbound.destroy(); outbound.destroy(); };
  inbound.on("error", close).on("close", close);
  outbound.on("error", close).on("close", close);
  inbound.pipe(outbound);
  outbound.pipe(inbound);
});
server.on("error", (error) => { console.error(`loopback-relay: ${error.message}`); process.exit(1); });
server.listen(listen, () => console.log(`relay up: ${process.argv[2]} -> ${process.argv[3]}`));
process.on("SIGTERM", () => process.exit(0));
