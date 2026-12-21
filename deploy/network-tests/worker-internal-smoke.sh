#!/usr/bin/env bash
set -euo pipefail

image="${DLI_PROXY_TEST_IMAGE:-dli-egress-proxy:ci}"
suffix="${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-1}-${BASHPID}"
network="dli-worker-isolation-a-${suffix}"
other_network="dli-worker-isolation-b-${suffix}"
proxy="dli-worker-isolation-proxy-a-${suffix}"
other_proxy="dli-worker-isolation-proxy-b-${suffix}"

cleanup() {
  docker rm -f "$proxy" "$other_proxy" >/dev/null 2>&1 || true
  docker network rm "$network" "$other_network" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker network create --driver bridge --internal "$network" >/dev/null
docker network create --driver bridge --internal "$other_network" >/dev/null
docker run -d --name "$proxy" --network "$network" "$image" >/dev/null
docker run -d --name "$other_proxy" --network "$other_network" "$image" >/dev/null
proxy_ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$proxy")"
other_proxy_ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$other_proxy")"
test -n "$proxy_ip"
test -n "$other_proxy_ip"

for container in "$proxy" "$other_proxy"; do
  ready=0
  for attempt in {1..20}; do
    if docker exec "$container" node -e '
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
done

docker run --rm --network "$network" --dns 127.0.0.1 --entrypoint node \
  -e "DLI_PROXY_IP=$proxy_ip" -e "DLI_OTHER_PROXY_IP=$other_proxy_ip" "$image" -e '
const net = require("node:net");
const dns = require("node:dns/promises");
const dgram = require("node:dgram");

function connect(host, port, timeoutMs = 1500) {
  return new Promise((resolve) => {
    const socket = net.connect({ host, port });
    const finish = (result) => { socket.destroy(); resolve(result); };
    socket.setTimeout(timeoutMs, () => finish(false));
    socket.once("connect", () => finish(true));
    socket.once("error", () => finish(false));
  });
}

function udpNoResponse(host, port, payload, timeoutMs = 1200) {
  return new Promise((resolve, reject) => {
    const socket = dgram.createSocket("udp4");
    const timer = setTimeout(() => { socket.close(); resolve(true); }, timeoutMs);
    socket.once("message", () => {
      clearTimeout(timer);
      socket.close();
      resolve(false);
    });
    socket.once("error", (error) => {
      clearTimeout(timer);
      socket.close();
      if (error.code === "ENETUNREACH" || error.code === "EHOSTUNREACH") resolve(true);
      else reject(error);
    });
    socket.send(payload, port, host, (error) => {
      if (error) {
        clearTimeout(timer);
        socket.close();
        resolve(true);
      }
    });
  });
}

(async () => {
  if (!(await connect(process.env.DLI_PROXY_IP, 3128))) {
    throw new Error("Worker cannot reach its own private egress-proxy listener.");
  }
  if (await connect(process.env.DLI_OTHER_PROXY_IP, 3128)) {
    throw new Error("Worker crossed the per-job network boundary to another job proxy.");
  }
  for (const [host, port, label] of [
    ["1.1.1.1", 443, "public IPv4 TCP"],
    ["2606:4700:4700::1111", 443, "public IPv6 TCP"],
    ["1.1.1.1", 53, "external DNS TCP"],
    ["169.254.169.254", 80, "cloud metadata TCP"],
    ["10.0.0.1", 80, "private IPv4 TCP"]
  ]) {
    if (await connect(host, port)) throw new Error("Worker bypassed proxy via " + label + ".");
  }
  try {
    await dns.lookup("example.com");
    throw new Error("Worker unexpectedly resolved a public hostname directly.");
  } catch (error) {
    if (error.message === "Worker unexpectedly resolved a public hostname directly.") throw error;
  }
  const dnsPacket = Buffer.from([0x12,0x34,0x01,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x07,0x65,0x78,0x61,0x6d,0x70,0x6c,0x65,0x03,0x63,0x6f,0x6d,0x00,0x00,0x01,0x00,0x01]);
  if (!(await udpNoResponse("1.1.1.1", 53, dnsPacket))) {
    throw new Error("Worker received a response from an external UDP DNS resolver.");
  }
  if (!(await udpNoResponse("1.1.1.1", 443, Buffer.from([0xc0,0x00,0x00,0x01])))) {
    throw new Error("Worker received a response from a direct UDP/QUIC destination.");
  }
})().catch((error) => { console.error(error.message); process.exit(1); });
'
