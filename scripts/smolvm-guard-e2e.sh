#!/usr/bin/env bash
# End-to-end check of smolvm-guard.
#
#   scripts/smolvm-guard-e2e.sh            real smolvm VM (Linux with /dev/kvm)
#   scripts/smolvm-guard-e2e.sh --host-only  no VM: a fake gateway stands in
#
# Both modes build the guard, start a fake api.anthropic.com on loopback, and
# check these flows: an allowed host is spliced by the guard to an address it
# resolves itself (also when the guest dialed another IP), an unlisted host is
# denied, and api.anthropic.com is redirected to the fake upstream with the host-side
# key and an SSE stream that arrives event by event. The VM mode installs the
# pinned smolvm release after a checksum check, and also reports whether the
# guard CA given as extraCaRoots reaches a mediated guest.
#
# Environment: SMOLVM_GUARD_E2E_CACHE (download cache), KEEP=1 (keep the work
# directory). Needs bash, cargo, curl, jq, od, openssl, sha256sum, tar and uv.
set -euo pipefail

SMOLVM_VERSION=1.40.6
# From https://github.com/smol-machines/smolvm/releases/download/v1.40.6/checksums.sha256
SHA256_LINUX_X86_64=2be8b69d23ec70ca6cc858c2e9c6d78cc4e484bcbb45fa386dbb3f03daf44401
SHA256_LINUX_ARM64=38d7e2e76cf20f98a0d3bbcfb552c6e263530396717e0920c36db21ec320a002

mode=vm
case ${1:-} in
  '') ;;
  --host-only) mode=host ;;
  *) echo "usage: $0 [--host-only]" >&2; exit 2 ;;
esac

crate=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
for tool in cargo curl jq od openssl sha256sum tar uv; do
  command -v "$tool" >/dev/null || { echo "Missing host tool: $tool" >&2; exit 1; }
done
if [[ $mode == vm ]]; then
  [[ $(uname -s) == Linux ]] || { echo 'VM mode supports Linux only' >&2; exit 1; }
  [[ -r /dev/kvm && -w /dev/kvm ]] || { echo 'VM mode needs read and write access to /dev/kvm' >&2; exit 1; }
fi

work=$(mktemp -d /tmp/smolvm-guard-e2e-XXXXXXXX)
guard_pid='' upstream_pid='' server_pid='' base='' machine=guard-e2e
cleanup() {
  if [[ -n $server_pid && -n $base ]]; then
    curl -sS --max-time 10 -X POST "$base/$machine/stop" >/dev/null 2>&1 || true
    curl -sS --max-time 10 -X DELETE "$base/$machine" >/dev/null 2>&1 || true
  fi
  for pid in "$server_pid" "$guard_pid" "$upstream_pid"; do
    if [[ -n $pid ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
  done
  if [[ ${KEEP:-0} == 1 ]]; then
    echo "kept $work"
  else
    case $work in /tmp/smolvm-guard-e2e-*) rm -rf "$work" ;; esac
  fi
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  for log in guard.stderr upstream.log server.log; do
    if [[ -s $work/$log ]]; then echo "--- $log" >&2; tail -n 30 "$work/$log" >&2; fi
  done
  exit 1
}
pass() { echo "PASS: $*"; }
port_open() { (: <>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }
pick_port() {
  local port
  while :; do
    port=$((20000 + RANDOM % 35000))
    if ! port_open "$port"; then printf '%s' "$port"; return; fi
  done
}
wait_port() {
  local i
  for ((i = 0; i < 100; i++)); do
    port_open "$1" && return 0
    sleep 0.1
  done
  fail "nothing listens on port $1"
}
hex() { od -An -tx1 -N"$1" /dev/urandom | tr -d ' \n'; }

# 1. Build the guard.
guard_bin=$(cargo build --release --locked --manifest-path "$crate/Cargo.toml" --message-format=json \
  | jq -r 'select(.reason == "compiler-artifact" and .target.name == "smolvm-guard" and .executable != null) | .executable')
[[ -x $guard_bin ]] || fail 'guard build produced no binary'
pass "built $guard_bin"

# 2. Fake upstream for api.anthropic.com, with its own test CA.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
  -subj '/CN=smolvm-guard e2e upstream CA' -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,keyCertSign' -keyout "$work/up-ca.key" -out "$work/up-ca.pem" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj '/CN=api.anthropic.com' \
  -keyout "$work/up.key" -out "$work/up.csr" 2>/dev/null
printf 'subjectAltName=DNS:api.anthropic.com\nextendedKeyUsage=serverAuth\n' >"$work/up.ext"
openssl x509 -req -in "$work/up.csr" -CA "$work/up-ca.pem" -CAkey "$work/up-ca.key" -days 2 \
  -extfile "$work/up.ext" -out "$work/up.pem" 2>/dev/null
up_port=$(pick_port)
uv run python -I "$crate/scripts/e2e-upstream.py" --port "$up_port" --cert "$work/up.pem" \
  --key "$work/up.key" --record "$work/upstream.txt" >"$work/upstream.log" 2>&1 &
upstream_pid=$!
wait_port "$up_port"
pass "fake upstream on 127.0.0.1:$up_port"

# 3. Guard configuration and start.
guard_port=$(pick_port)
token=$(hex 32)
fake_key="sk-e2e-$(hex 12)"
guest_key=guest-placeholder-value
marker=prompt-body-marker
mkdir -m 700 "$work/guard"
(umask 077; printf '%s\n' "$token" >"$work/guard/token"; printf '%s\n' "$fake_key" >"$work/guard/anthropic.key")
# The allow list is a directory of parts that the guard merges at start.
mkdir "$work/guard/allow.d"
printf '# web\nexample.com\n' >"$work/guard/allow.d/10-web.txt"
printf 'example.com\n' >"$work/guard/allow.d/20-again.txt"
printf 'example.org\n' >"$work/guard/allow.d/notes.md"
cat >"$work/guard/guard.toml" <<EOF
listen = "127.0.0.1:$guard_port"
token_file = "token"
allow_file = "allow.d"
log_file = "guard.jsonl"
ca_cert = "ca.pem"
ca_key = "ca-key.pem"
upstream_roots = "$work/up-ca.pem"

[[key]]
host = "api.anthropic.com"
header = "x-api-key"
file = "anthropic.key"

[upstream_override]
"api.anthropic.com" = "127.0.0.1:$up_port"
EOF
"$guard_bin" "$work/guard/guard.toml" 2>"$work/guard.stderr" &
guard_pid=$!
wait_port "$guard_port"
log=$work/guard/guard.jsonl
pass "guard on 127.0.0.1:$guard_port"

request_body="{\"prompt\":\"$marker\"}"
sse_ok() {
  # $1: output with one line per received piece, "<seconds> <text>".
  local one three
  one=$(grep -m1 'data: one' <<<"$1" | cut -d' ' -f1) || true
  three=$(grep -m1 'data: three' <<<"$1" | cut -d' ' -f1) || true
  [[ -n $one && -n $three ]] || return 1
  # The upstream waits 1 s before each later event; buffering joins them.
  awk -v a="$one" -v b="$three" 'BEGIN { exit !(b - a >= 1.5) }'
}

if [[ $mode == host ]]; then
  machine_id=$(hex 16)
  gw() {
    uv run python -I "$crate/scripts/e2e-fake-gateway.py" --guard "127.0.0.1:$guard_port" \
      --token-file "$work/guard/token" --ca "$work/guard/ca.pem" --machine-id "$machine_id" "$@"
  }
  # The guard resolves example.com through the host's DNS and connects to it.
  [[ $(gw --sni example.com --dest 203.0.113.1) == 'verdict 2' ]] || fail 'allowed host not spliced'
  pass 'allowed host dialed at another IP: verdict redirect (splice)'
  bypass_dest=203.0.113.1:443
  [[ $(gw --sni example.org --dest 93.184.215.15) == 'verdict 1' ]] || fail 'unlisted host not denied'
  pass 'unlisted host: verdict deny'
  request=$'POST /v1/messages?beta=true HTTP/1.1\r\nHost: api.anthropic.com\r\n'
  request+="x-api-key: $guest_key"$'\r\nauthorization: Bearer guest-bearer\r\ncontent-type: application/json\r\n'
  request+="content-length: ${#request_body}"$'\r\n\r\n'"$request_body"
  out=$(gw --sni api.anthropic.com --dest 160.79.104.10 --request "$request")
  echo "$out" >"$work/guest.out"
  grep -qx 'verdict 2' <<<"$out" || fail "redirect verdict missing: $out"
  grep -qx 'alpn http/1.1' <<<"$out" || fail "guard did not pick http/1.1: $out"
  sse_ok "$out" || fail "SSE did not arrive event by event: $out"
  pass 'redirected host: SSE events arrived one by one'
  tls_verified=yes
else
  # 4. Pinned smolvm release.
  case $(uname -m) in
    x86_64) asset=linux-x86_64 sha=$SHA256_LINUX_X86_64 ;;
    aarch64) asset=linux-arm64 sha=$SHA256_LINUX_ARM64 ;;
    *) fail "no smolvm release for $(uname -m)" ;;
  esac
  cache=${SMOLVM_GUARD_E2E_CACHE:-$HOME/.cache/smolvm-guard-e2e}
  tarball=smolvm-$SMOLVM_VERSION-$asset.tar.gz
  mkdir -p "$cache"
  if [[ ! -f $cache/$tarball ]]; then
    curl -fL --retry 3 -o "$cache/$tarball.part" \
      "https://github.com/smol-machines/smolvm/releases/download/v$SMOLVM_VERSION/$tarball"
    mv "$cache/$tarball.part" "$cache/$tarball"
  fi
  echo "$sha  $cache/$tarball" | sha256sum -c - || fail "checksum mismatch for $tarball"
  tar -xzf "$cache/$tarball" -C "$work"
  smolvm=$work/smolvm-$SMOLVM_VERSION-$asset/smolvm
  [[ -x $smolvm ]] || fail "missing $smolvm"
  pass "smolvm $SMOLVM_VERSION checksum verified"

  # 5. smolvm API server with its state in the work directory.
  export XDG_CACHE_HOME=$work/cache XDG_DATA_HOME=$work/data XDG_CONFIG_HOME=$work/config
  api_port=$(pick_port)
  base="http://127.0.0.1:$api_port/api/v1/machines"
  "$smolvm" serve start -l "127.0.0.1:$api_port" >"$work/server.log" 2>&1 &
  server_pid=$!
  ready=false
  for ((i = 0; i < 300; i++)); do
    if curl -sS --max-time 1 -f "http://127.0.0.1:$api_port/health" >/dev/null 2>&1; then ready=true; break; fi
    kill -0 "$server_pid" 2>/dev/null || fail 'smolvm API server exited'
    sleep 0.1
  done
  [[ $ready == true ]] || fail 'smolvm API server did not become ready'
  api() {
    local method=$1 path=$2
    local args=(-sS --max-time 180 -o "$work/response.json" -w '%{http_code}' -X "$method" -H 'Content-Type: application/json')
    if (($# == 3)); then args+=(--data-binary "$3"); fi
    status=$(curl "${args[@]}" "$base$path") || fail "$method $path could not reach the API"
    body=$(<"$work/response.json")
  }
  guest() {
    api POST "/$machine/exec" "$(jq -n --arg c "$1" '{command: ["sh", "-c", $c], timeoutSeconds: 120}')"
    [[ $status == 200 ]] || fail "exec returned $status: $body"
  }

  # 6. Mediated machine: every TCP flow goes to the guard. The guard CA goes in
  # as extraCaRoots; the docs do not say whether mediated egress accepts it.
  ca_pem=$(jq -Rs . <"$work/guard/ca.pem")
  rules='[{"transport":"tcp","action":"redirect"}]'
  api POST '' "{\"name\":\"$machine\",\"network\":true,\"egressRules\":$rules,\"extraCaRoots\":$ca_pem}"
  if [[ $status == 200 ]]; then
    extra_ca=accepted
  else
    extra_ca="rejected ($status: $body)"
    api POST '' "{\"name\":\"$machine\",\"network\":true,\"egressRules\":$rules}"
    [[ $status == 200 ]] || fail "machine create returned $status: $body"
  fi
  api POST "/$machine/start" "{\"egressInterceptor\":{\"address\":\"127.0.0.1:$guard_port\",\"token\":\"$token\",\"mediated\":true}}"
  [[ $status == 200 ]] || fail "machine start returned $status: $body"
  machine_id=$(jq -r '.mediationMachineId // empty' <<<"$body")
  [[ -n $machine_id ]] || fail "start response has no mediationMachineId: $body"
  pass "mediated machine started, machine id $machine_id, extraCaRoots $extra_ca"

  # 7. Guest flows.
  guest 'wget -q -T 15 -O /dev/null http://example.com/ && echo ALLOWED || echo FAILED'
  [[ $(jq -r .stdout <<<"$body") == *ALLOWED* ]] || fail "allowed host failed: $body"
  pass 'allowed host reached from the guest through the guard'
  # An allowed name sent to another IP must reach the name, not that IP.
  guest "printf 'GET / HTTP/1.1\\r\\nHost: example.com\\r\\nConnection: close\\r\\n\\r\\n' | nc -w 10 1.1.1.1 80"
  [[ $(jq -r .stdout <<<"$body") == *'Example Domain'* ]] || fail "allowed name at another IP did not reach example.com: $body"
  pass 'allowed name sent to 1.1.1.1 reached example.com, not 1.1.1.1'
  bypass_dest=1.1.1.1:80
  # A flow without a name is denied: no CIDR rule exists.
  guest 'printf ping | nc -w 5 1.1.1.1 9999; true'

  guest 'wget -q -T 15 -O /dev/null http://example.org/ && echo LEAKED || echo BLOCKED'
  [[ $(jq -r .stdout <<<"$body") == *BLOCKED* ]] || fail "unlisted host was reached: $body"
  pass 'unlisted host blocked in the guest'
  guest 'cat /run/smolvm/ca-bundle.pem 2>/dev/null || true'
  guard_ca_line=$(sed -n 2p "$work/guard/ca.pem")
  if [[ $(jq -r .stdout <<<"$body") == *"$guard_ca_line"* ]]; then ca_in_guest=yes; else ca_in_guest=no; fi
  echo "INFO: guard CA in the guest bundle /run/smolvm/ca-bundle.pem: $ca_in_guest"

  # Expanded in the guest shell, not here.
  # shellcheck disable=SC2016
  stamp='while IFS= read -r l; do read up _ </proc/uptime; echo "$up $l"; done'
  post="wget -q -T 30 -O - --header 'x-api-key: $guest_key' --header 'content-type: application/json'"
  post+=" --post-data '$request_body' 'https://api.anthropic.com/v1/messages?beta=true'"
  tls_verified=yes
  guest "SSL_CERT_FILE=/run/smolvm/ca-bundle.pem $post | $stamp"
  out=$(jq -r .stdout <<<"$body")
  if ! sse_ok "$out"; then
    echo "INFO: verified TLS from busybox wget failed: $(jq -c '{exitCode, stderr}' <<<"$body")"
    tls_verified=no
    guest "${post/wget /wget --no-check-certificate } | $stamp"
    out=$(jq -r .stdout <<<"$body")
  fi
  echo "$out" >"$work/guest.out"
  sse_ok "$out" || fail "SSE did not arrive event by event in the guest: $body"
  pass "redirected host: SSE events arrived one by one in the guest (verified TLS: $tls_verified)"
  api GET "/$machine/mediation-events"
  echo "$body" >"$work/mediation-events.json"
fi

# 8. What the upstream saw: the host key once, no guest credential.
[[ -s $work/upstream.txt ]] || fail 'upstream recorded no request'
[[ $(grep -ci '^x-api-key:' "$work/upstream.txt") == 1 ]] || fail "x-api-key count is not 1: $(cat "$work/upstream.txt")"
grep -qi "^x-api-key: $fake_key\$" "$work/upstream.txt" || fail 'upstream did not get the host key'
if grep -q -e "$guest_key" -e guest-bearer "$work/upstream.txt"; then fail 'a guest credential reached the upstream'; fi
pass 'upstream got the host key and no guest credential'

# 9. Guard log: every decision, the request, and no secret.
for _ in $(seq 50); do grep -q '"event":"request_end"' "$log" 2>/dev/null && break; sleep 0.1; done
line() { jq -c "select($1)" "$log" | sed -n 1p; }
[[ $(jq -c 'select(.event == "allow_file") | [.source, .entries]' "$log" | tr -d '\n') == '["allow.d/10-web.txt",1]["allow.d/20-again.txt",1]' ]] \
  || fail "allow parts not logged in name order: $(cat "$log")"
[[ -n $(line '.event == "allow_merged" and .source == "allow.d" and .entries == 1') ]] || fail "no merged total: $(cat "$log")"
pass 'guard merged allow.d/*.txt at start (notes.md skipped) and logged each part'
[[ -n $(line ".verdict == \"redirect\" and .reason == \"allow_list\" and .host == \"example.com\" and .resolved != null and .machine_id == \"$machine_id\"") ]] \
  || fail "no allow line: $(cat "$log")"
[[ -n $(line ".reason == \"allow_list\" and .dest == \"$bypass_dest\" and .resolved != null and .resolved != \"$bypass_dest\"") ]] \
  || fail "allowed name at another IP was not resolved again: $(cat "$log")"
if [[ $mode == vm ]]; then
  [[ -n $(line '.verdict == "deny" and .dest == "1.1.1.1:9999" and .reason == "unknown_protocol"') ]] || fail "nameless flow not denied: $(cat "$log")"
fi
[[ -n $(line '.verdict == "deny" and .host == "example.org" and .reason == "not_allowed"') ]] || fail "no deny line: $(cat "$log")"
[[ -n $(line '.verdict == "redirect" and .host == "api.anthropic.com"') ]] || fail "no redirect line: $(cat "$log")"
[[ -n $(line '.event == "request" and .method == "POST" and .path == "/v1/messages" and .status == 200') ]] \
  || fail "no request line: $(cat "$log")"
[[ -n $(line '.event == "request_end" and .status == 200 and .req_bytes > 0 and .resp_bytes > 0') ]] \
  || fail "no request_end line: $(cat "$log")"
for secret in "$fake_key" "$guest_key" guest-bearer "$marker" beta=true; do
  if grep -qF -- "$secret" "$log"; then fail "guard log contains $secret"; fi
done
pass 'guard log has splice (with resolved address), deny, redirect, request and request_end lines and no secret'

echo
echo "guard log ($log):"
cat "$log"
if [[ $mode == vm ]]; then
  echo
  echo "extraCaRoots with mediated egress: $extra_ca; guard CA in guest bundle: $ca_in_guest; verified guest TLS: $tls_verified"
fi
echo "PASS: smolvm-guard end to end ($mode mode)"
