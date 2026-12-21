#!/usr/bin/env bash
set -euo pipefail

image="${DLI_PROXY_TEST_IMAGE:-dli-egress-proxy:ci}"
network="dli-worker-isolation-${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-1}-${BASHPID}"
proxy="dli-worker-isolation-proxy-${GITHUB_RUN_ID:-local}-${BASHPID}"

cleanup() {
  docker rm -f "$proxy" >/dev/null 2>&1 || true
  docker network rm "$network" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker network create --driver bridge --internal "$network" >/dev/null
docker run -d --name "$proxy" --network "$network" --network-alias dli-proxy "$image" >/dev/null

ready=0
for attempt in {1..20}; do
  if docker exec "$proxy" node -e '
    const socket = require("node:net").connect(3128, "127.0.0.1");
    socket.once("connect", () => { socket.end(); process.exit(0); });
    socket.once("error", () => process.exit(1));
  '; then
    ready=1
    break
  fi
  sleep 1
done
test "$ready" -eq 1

docker run --rm --network "$network" --entrypoint node "$image" -e '
const net = require("node:net");
function connect(host, port, timeoutMs = 2500) {
  return new Promise((resolve) => {
    const socket = net.connect({ host, port });
    const finish = (result) => { socket.destroy(); resolve(result); };
    socket.setTimeout(timeoutMs, () => finish(false));
    socket.once("connect", () => finish(true));
    socket.once("error", () => finish(false));
  });
}
(async () => {
  if (!(await connect("dli-proxy", 3128))) {
    throw new Error("Worker cannot reach the internal egress-proxy listener.");
  }
  if (await connect("1.1.1.1", 443)) {
    throw new Error("Worker unexpectedly reached public IPv4 directly.");
  }
  if (await connect("2606:4700:4700::1111", 443)) {
    throw new Error("Worker unexpectedly reached public IPv6 directly.");
  }
})().catch((error) => { console.error(error.message); process.exit(1); });
'
