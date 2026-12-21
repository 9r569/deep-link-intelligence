#!/usr/bin/env bash
# Destructive only to a uniquely named temporary Docker network and nft table.
# Refuses to run unless explicitly enabled. Intended for disposable CI hosts.
set -euo pipefail

if [[ "${DLI_ALLOW_HOST_FIREWALL_TEST:-}" != "1" ]]; then
  echo "Refusing to alter host bridge filtering. Set DLI_ALLOW_HOST_FIREWALL_TEST=1 only on a disposable Linux CI host." >&2
  exit 2
fi
[[ "$(uname -s)" == "Linux" ]] || { echo "Linux is required." >&2; exit 2; }
command -v docker >/dev/null
command -v nft >/dev/null
docker info >/dev/null

image="${DLI_PROXY_TEST_IMAGE:-dli-egress-proxy:ci}"
suffix="${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-1}-${BASHPID}"
suffix="$(printf '%s' "$suffix" | tr -cd 'a-zA-Z0-9' | tail -c 10)"
network="dli-host-accept-${suffix}"
proxy="dli-host-proxy-${suffix}"
peer="dli-host-peer-${suffix}"
worker="dli-host-worker-${suffix}"
table="dli_ci_${suffix}"
bridge="brdli${suffix}"
created_table=0

cleanup() {
  docker rm -f "$worker" "$peer" "$proxy" >/dev/null 2>&1 || true
  docker network rm "$network" >/dev/null 2>&1 || true
  if (( created_table )); then
    nft delete table bridge "$table" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

docker network create --driver bridge --opt "com.docker.network.bridge.name=$bridge" "$network" >/dev/null
docker run -d --name "$proxy" --network "$network" "$image" >/dev/null
docker run -d --name "$peer" --network "$network" "$image" >/dev/null
docker run -d --name "$worker" --network "$network" --entrypoint node "$image" -e 'setInterval(() => {}, 60000)' >/dev/null

proxy_ip="$(docker inspect -f "{{with index .NetworkSettings.Networks \"$network\"}}{{.IPAddress}}{{end}}" "$proxy")"
peer_ip="$(docker inspect -f "{{with index .NetworkSettings.Networks \"$network\"}}{{.IPAddress}}{{end}}" "$peer")"
worker_ip="$(docker inspect -f "{{with index .NetworkSettings.Networks \"$network\"}}{{.IPAddress}}{{end}}" "$worker")"
network_ipv6="$(docker network inspect -f '{{.EnableIPv6}}' "$network")"
[[ -n "$proxy_ip" && -n "$peer_ip" && -n "$worker_ip" ]]
[[ "$network_ipv6" == "false" ]] || { echo "Unexpected IPv6 enabled on the test bridge; review policy before proceeding." >&2; exit 1; }

ready=0
for attempt in {1..20}; do
  if docker exec "$proxy" node -e 'const s=require("node:net").connect(3128,"127.0.0.1");s.once("connect",()=>{s.end();process.exit(0)});s.once("error",()=>process.exit(1));'; then
    ready=1
    break
  fi
  sleep 1
done
[[ "$ready" == "1" ]]

# This is a bridge-family forwarding policy, not an inet/DOCKER-USER rule.
# It models the per-job boundary: a worker may reach its own proxy only.
nft -f - <<NFT
add table bridge $table
add chain bridge $table forward { type filter hook forward priority -200; policy accept; }
add rule bridge $table forward iifname "$bridge" ether type ip ip saddr $worker_ip ip daddr != $proxy_ip counter drop
NFT
created_table=1

docker exec "$worker" node -e '
const net=require("node:net");
function probe(host, port, expected, label) {
  return new Promise((resolve,reject) => {
    const socket=net.connect({host,port});
    let done=false;
    const finish=(ok)=>{if(done)return;done=true;socket.destroy();ok?resolve():reject(new Error(label));};
    socket.setTimeout(1500,()=>finish(false));
    socket.once("connect",()=>finish(true));
    socket.once("error",()=>finish(false));
    setTimeout(()=>{if(!done)finish(false);},1700);
  }).then(()=>expected?undefined:Promise.reject(new Error(label)))
    .catch(error=>{if(expected)throw error;});
}
(async()=>{
  await probe(process.env.DLI_PROXY_IP,3128,true,"Worker cannot reach its assigned proxy.");
  await probe(process.env.DLI_PEER_IP,3128,false,"Bridge peer isolation failed: worker reached an unrelated peer.");
})().catch(error=>{console.error(error.message);process.exit(1);});
' -e "DLI_PROXY_IP=$proxy_ip" -e "DLI_PEER_IP=$peer_ip"

# Assert the installed bridge rule has a packet counter, making the kernel
# enforcement observable rather than relying only on application-level tests.
nft list chain bridge "$table" forward | grep -q 'counter packets'

echo "PASS: Linux bridge-family host filtering permits the worker's own proxy and blocks an unrelated same-bridge peer."
echo "PASS: IPv6 is disabled on this test bridge; direct IPv6 egress is covered by worker-internal-smoke.sh."
echo "Scope: disposable GitHub Actions runner only; this does not install policy on a user or production host."
