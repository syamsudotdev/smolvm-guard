#!/usr/bin/env bash
# Tests scripts/smolvm-lib.sh through examples/demo-smolvm.sh with a fake
# smolvm on PATH and the real smolvm-guard binary. The fake records, per call,
# whether the guard process was alive, its argv, and the interceptor token it
# received. Expected argv are literals (the temp paths are the only
# substitutions).
# Run from the repository root: bash tests/smolvm-lib.sh
# SMOLVM_GUARD_BIN names a built guard; otherwise cargo builds it.
set -euo pipefail

root=$(cd -- "$(dirname -- "$0")/.." && pwd)
script=$root/examples/demo-smolvm.sh
tmp=$(mktemp -d "${TMPDIR:-/tmp}/smolvm-lib-test.XXXXXX")
failed=0
# shellcheck disable=SC2329  # called by the EXIT trap
cleanup() {
  if [[ -n ${serve_pid:-} ]]; then kill -9 "$serve_pid" 2>/dev/null || true; fi
  if [[ -n ${busy_pid:-} ]]; then kill "$busy_pid" 2>/dev/null || true; fi
  local f
  for f in "$tmp"/*/run/guard.pid; do
    [[ -f $f ]] && kill "$(cat "$f")" 2>/dev/null || true
  done
  rm -f "${fake:-/nonexistent}/running"
  case $tmp in */smolvm-lib-test.*) rm -rf "$tmp" ;; esac
}
trap cleanup EXIT
pass() { printf 'PASS: %s\n' "$1"; }
fail() { printf 'FAIL: %s\n' "$1"; failed=1; }

guard_bin=${SMOLVM_GUARD_BIN:-}
if [[ -z $guard_bin ]]; then
  guard_bin=$(cargo build --release --locked --manifest-path "$root/Cargo.toml" --message-format=json 2>/dev/null \
    | sed -n 's/.*"executable":"\([^"]*smolvm-guard\)".*/\1/p' | tail -n1)
fi
[[ -x $guard_bin ]] || { echo "no smolvm-guard binary" >&2; exit 2; }

# Free loopback ports for the guard and the web UI.
free_port() {
  local p=$(( 20000 + RANDOM % 30000 ))
  while (: <>/dev/tcp/127.0.0.1/"$p") 2>/dev/null || [[ $p == "${port:-}" ]]; do p=$(( 20000 + RANDOM % 30000 )); done
  printf '%s\n' "$p"
}
port=$(free_port)
addr=127.0.0.1:$port
web_port=$(free_port)

home=$tmp/home project=$tmp/my-project image=$tmp/image.tar fake=$tmp/fake
mkdir -p "$home/guard/allow.d" "$project" "$fake" "$tmp/bin"
: >"$image"
: >"$tmp/kvm"
printf 'github.com\n*.githubusercontent.com\n' >"$home/guard/allow.d/10-a.txt"
cat >"$home/guard/guard.toml" <<EOF
listen = "$addr"
token_file = "token"
allow_file = "allow.d"
log_file = "guard.jsonl"
ca_cert = "ca.pem"
ca_key = "ca-key.pem"
key = []
EOF

# Creates a fresh state folder and the guard config for LISTEN.
setup_state() {
  local state=$1 listen=$2
  mkdir -p "$state/guard/allow.d"
  printf 'github.com\n' >"$state/guard/allow.d/10-a.txt"
  cat >"$state/guard/guard.toml" <<EOF
listen = "$listen"
token_file = "token"
allow_file = "allow.d"
log_file = "guard.jsonl"
ca_cert = "ca.pem"
ca_key = "ca-key.pem"
key = []
EOF
}

# The fake smolvm: one line per call, "<guard up|down>|<argv>|<token>".
cat >"$tmp/bin/smolvm" <<'EOF'
#!/usr/bin/env bash
guard=down
pid=$(cat "$DEMO_SMOLVM_HOME/run/guard.pid" 2>/dev/null) && kill -0 "$pid" 2>/dev/null && guard=up
printf '%s|%s|%s\n' "$guard" "$*" "${SMOLVM_INTERCEPTOR_TOKEN:-}" >>"$FAKE_DIR/calls"
case "$1 $2" in
  "machine status")
    [[ -e $FAKE_DIR/exists ]] || { echo "Error: machine not found" >&2; exit 1; }
    state=stopped; [[ -e $FAKE_DIR/running ]] && state=running
    printf '{"name":"demo","state":"%s"}\n' "$state" ;;
  "machine create") touch "$FAKE_DIR/exists" ;;
  "machine start") [[ -e $FAKE_DIR/exists ]] || exit 1; touch "$FAKE_DIR/running" ;;
  "machine stop") [[ -e $FAKE_DIR/exists ]] || exit 1; rm -f "$FAKE_DIR/running" ;;
  "machine delete") rm -f "$FAKE_DIR/exists" "$FAKE_DIR/running" ;;
  "machine run") printf '%s\n' "$*" >>"$FAKE_DIR/seed-runs" ;;
  "machine exec") [[ -e $FAKE_DIR/running ]] || exit 1 ;;
esac
if [[ "$1 $2" == "machine run" ]]; then
  seed=''
  for arg in "$@"; do [[ $arg == *:/seed:uid=* ]] && seed=${arg%%:/seed:*}; done
  [[ -d $seed ]] || exit 1
  cmd=${*: -1}
  read -r -a words <<<"$cmd"
  for ((i = 1; i < ${#words[@]}; i++)); do
    if [[ ${words[i]} == /seed/*/ ]]; then
      name=${words[i]#/seed/}
      name=${name%/}
      [[ -d $seed/$name ]] || exit 1
      printf 'image\n' >"$seed/$name/.profile"
    fi
  done
  [[ $cmd == *': >/seed/done' ]] && : >"$seed/done"
  exit 0
fi
if [[ "$1 $2" == "machine exec" && " $* " == *" demo web "* ]]; then
  # The demo web command --json: one JSON line, then a server on host
  # loopback that ends with the machine.
  printf '{"url": "http://127.0.0.1:%s/?token=fake-token", "version": "0.1.0"}\n' "$FAKE_WEB_PORT"
  exec uv run --no-project python -I -c '
import os, socket, sys
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1])))
s.listen()
s.settimeout(0.2)
while os.path.exists(sys.argv[2]):
    try:
        s.accept()[0].close()
    except socket.timeout:
        pass
sys.exit(137)' "$FAKE_WEB_PORT" "$FAKE_DIR/running"
fi
exit 0
EOF
chmod +x "$tmp/bin/smolvm"

export PATH="$tmp/bin:$PATH" FAKE_DIR=$fake FAKE_WEB_PORT=$web_port \
  DEMO_SMOLVM_HOME=$home DEMO_SMOLVM_ADDR=$addr DEMO_SMOLVM_IMAGE=$image \
  DEMO_SMOLVM_KVM=$tmp/kvm SMOLVM_GUARD_BIN=$guard_bin DEMO_SMOLVM_WEB_PORT=$web_port \
  DEMO_SMOLVM_NAME=demo
unset SMOLVM_PUBLISH_ADDR DEMO_SMOLVM_SEEDS DEMO_SMOLVM_CREATE_ARGS DEMO_SMOLVM_HOOK_LOG DEMO_SMOLVM_URL_FIXED
run() { (cd "$project" && bash "$script" "$@") >"$tmp/out" 2>&1; }
calls() { cat "$fake/calls" 2>/dev/null || true; }
reset_calls() { : >"$fake/calls"; rm -f "$fake/seed-runs"; }
web_open() { (: <>/dev/tcp/127.0.0.1/"$web_port") 2>/dev/null; }
alive() { kill -0 "$1" 2>/dev/null; }
# shellcheck disable=SC2329  # called through wait_for
web_ready() { [[ -s $home/run/web.url ]] && web_open; }
# shellcheck disable=SC2329  # called through wait_for
serve_gone() { ! alive "$serve_pid"; }
# Waits up to $2 tenths of a second for the function $1 to succeed.
wait_for() { local i; for ((i = 0; i < $2; i++)); do "$1" && return 0; sleep 0.1; done; return 1; }
start_serve() {
  (cd "$project" && exec bash "$script" serve) >"$tmp/serve.out" 2>&1 &
  serve_pid=$!
}

# 1. Preflight: a missing /dev/kvm stops the start before any smolvm call.
reset_calls
if DEMO_SMOLVM_KVM=$tmp/no-kvm run start; then fail "preflight: start ran without /dev/kvm"
elif [[ -n $(calls) ]] || ! grep -q "no-kvm" "$tmp/out"; then fail "preflight: $(cat "$tmp/out") / $(calls)"
else pass "preflight refuses a missing /dev/kvm before any smolvm call"; fi

# 1b. SMOLVM_PUBLISH_ADDR would move published ports off 127.0.0.1.
reset_calls
if SMOLVM_PUBLISH_ADDR=0.0.0.0 run start; then fail "publish address: start ran with SMOLVM_PUBLISH_ADDR=0.0.0.0"
elif [[ -n $(calls) ]] || ! grep -q "SMOLVM_PUBLISH_ADDR" "$tmp/out"; then fail "publish address: $(cat "$tmp/out") / $(calls)"
else pass "preflight refuses SMOLVM_PUBLISH_ADDR before any smolvm call"; fi

# 1c. A machine without run/layout has the old mounts. start refuses with the
#     delete command and seeds nothing.
touch "$fake/exists"
mkdir -p "$home/run" && printf '%s\n' "$project" >"$home/run/project"
reset_calls
if run start; then fail "old machine: start accepted a machine with the old mounts"
elif ! grep -qF "smolvm machine delete --name demo --force" "$tmp/out"; then fail "old machine: no delete command: $(cat "$tmp/out")"
elif calls | grep -q -e 'machine create' -e 'machine start' -e 'machine run' -e 'machine delete'; then fail "old machine: calls: $(calls)"
elif [[ -e $home/home ]]; then fail "old machine: the seed ran"
else pass "old machine: refused with the delete command; no seed, no create"; fi
rm -f "$fake/exists" "$home/run/project"
run stop || true

# 2. First start: guard first, one seed run, create with the expected mounts,
#    start with the token.
reset_calls
if ! run start; then fail "first start failed: $(cat "$tmp/out")"; fi
token=$(cat "$home/guard/token" 2>/dev/null || true)
expected=$(cat <<EOF
up|machine status --name demo --json|
up|machine run --image $image -v $home/seed:/seed:uid=1000,gid=1000 -- sh -c cp -a /home/agent/. /seed/home/ && : >/seed/done|
up|machine create --name demo --image $image --net --net-backend virtio-net --auto-ports --cpus 4 --mem 8192 --extra-ca-roots $home/guard/ca.pem -v $project:/workspace -v $home/home:/home/agent:uid=1000,gid=1000 -v $home/trust:/opt/smolvm-guard:ro -- sh -c while true; do sleep 3600; done|
up|machine start --name demo --mediated-egress --egress-interceptor $addr|$token
EOF
)
if [[ $(calls) == "$expected" && ${#token} == 64 ]]; then pass "start: guard up before every smolvm call; argv, seed run, mounts, --auto-ports as expected"
else fail "start argv: got
$(calls)
want
$expected"; fi
if [[ $(stat -c %a "$home/guard/token") == 600 ]] && cmp -s "$home/trust/ca.pem" "$home/guard/ca.pem"; then
  pass "start: token 0600, guard CA copied for the read-only mount"
else fail "start: token mode or CA copy wrong"; fi
if [[ $(cat "$home/home/.profile" 2>/dev/null) == image && ! -e $home/seed ]]; then
  pass "seed: the image home is in the host folder; no seed folder stays"
else fail "seed: $(ls -A "$home" "$home/home" 2>&1)"; fi
if grep -qx 'guard: allow.d/10-a.txt 2 entries' "$tmp/out" && grep -qx 'guard: 2 unique entries' "$tmp/out"; then
  pass "start: prints the per-file counts of the merge"
else fail "start counts: $(cat "$tmp/out")"; fi

# 3. A changed allow.d applies at the next start: the guard restarts, the
#    running machine is not created or started again.
printf 'registry.npmjs.org\ngithub.com\n' >"$home/guard/allow.d/20-b.txt"
first_pid=$(cat "$home/run/guard.pid")
reset_calls
if ! run start; then fail "second start failed: $(cat "$tmp/out")"; fi
second_pid=$(cat "$home/run/guard.pid")
if grep -qx 'guard: allow.d/10-a.txt 2 entries' "$tmp/out" && grep -qx 'guard: allow.d/20-b.txt 2 entries' "$tmp/out" \
  && grep -qx 'guard: 3 unique entries' "$tmp/out" && [[ $first_pid != "$second_pid" ]] && ! kill -0 "$first_pid" 2>/dev/null; then
  pass "restart: the new allow.d file merges at the next start, the old guard is gone"
else fail "restart: $(cat "$tmp/out") pids $first_pid $second_pid"; fi
if [[ $(calls) == "up|machine status --name demo --json|" ]]; then pass "restart: a running machine is left as it is"
else fail "restart calls: $(calls)"; fi

# 4. login: refuse unless running, then exec with a TTY.
reset_calls
run login || true
if [[ $(calls) == "up|machine status --name demo --json|
up|machine exec --name demo -it -- demo login|" ]]; then pass "login: exec -it demo login in the running machine"
else fail "login calls: $(calls)"; fi

# 5. stop: machine first, then guard.
reset_calls
guard_pid=$(cat "$home/run/guard.pid")
if ! run stop; then fail "stop failed: $(cat "$tmp/out")"; fi
if [[ $(calls) == "up|machine status --name demo --json|
up|machine stop --name demo|" ]] && ! kill -0 "$guard_pid" 2>/dev/null && [[ ! -e $home/run/guard.pid ]]; then
  pass "stop: machine stop while the guard runs, then the guard stops"
else fail "stop: $(calls) guard alive: $(kill -0 "$guard_pid" 2>/dev/null && echo yes || echo no)"; fi

# 6. login refuses a machine that is not running.
reset_calls
if run login; then fail "login ran against a stopped machine"
elif [[ $(calls) == "down|machine status --name demo --json|" ]] && grep -q "not running" "$tmp/out"; then
  pass "login: refuses when the machine is not running"
else fail "login refusal: $(calls) $(cat "$tmp/out")"; fi

# 7. A bad allow line stops the start with the guard's file:line error, and no
#    smolvm call happens.
printf 'http://x\n' >"$home/guard/allow.d/30-bad.txt"
reset_calls
if run start; then fail "start succeeded with a bad allow line"
elif [[ -n $(calls) ]]; then fail "bad allow line: smolvm was called: $(calls)"
elif ! grep -q 'allow.d/30-bad.txt line 1: ' "$tmp/out"; then fail "bad allow line: no file:line error: $(cat "$tmp/out")"
elif [[ -e $home/run/guard.pid ]] && kill -0 "$(cat "$home/run/guard.pid")" 2>/dev/null; then fail "bad allow line: a guard still runs"
else pass "bad allow line: file:line error, non-zero exit, no smolvm call"; fi
rm "$home/guard/allow.d/30-bad.txt"

# 8. Start of a stopped machine: start, no create, no second seed run.
printf 'user\n' >"$home/home/.profile"
mkdir -p "$home/home/.gradle" && printf 'cache\n' >"$home/home/.gradle/kept"
reset_calls
if ! run start; then fail "restart of a stopped machine failed: $(cat "$tmp/out")"; fi
if [[ $(calls) == "up|machine status --name demo --json|
up|machine start --name demo --mediated-egress --egress-interceptor $addr|$token" ]]; then
  pass "start of a stopped machine: start with the same token, no create, no seed run"
else fail "stopped machine start: $(calls)"; fi
if [[ $(cat "$home/home/.profile") == user && $(cat "$home/home/.gradle/kept") == cache ]]; then
  pass "second start: the home folder is not seeded or overwritten again"
else fail "second start overwrote the home folder"; fi
run stop || true

# 9. Another project folder for an existing machine is refused.
mkdir -p "$tmp/other-project"
reset_calls
if run start --project "$tmp/other-project"; then fail "start mounted another project into the existing machine"
elif grep -q "$project" "$tmp/out" && ! calls | grep -q -e 'machine create' -e 'machine start' -e 'machine delete'; then
  pass "another project for an existing machine is refused with the current one named"
else fail "project change: $(calls) $(cat "$tmp/out")"; fi
run stop || true

# 11. serve refuses a web port that is already in use on the host, before any
#     smolvm call.
uv run --no-project python -I -c '
import socket, sys, time
s = socket.socket(); s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen(); time.sleep(60)' "$web_port" &
busy_pid=$!
wait_for web_open 100 || true
reset_calls
if run serve; then fail "serve ran with the web port in use"
elif [[ -n $(calls) ]] || ! grep -qF "127.0.0.1:$web_port is in use" "$tmp/out"; then fail "busy web port: $(cat "$tmp/out") / $(calls)"
else pass "serve: a web port in use on the host stops it before any smolvm call"; fi
kill "$busy_pid" 2>/dev/null || true; wait "$busy_pid" 2>/dev/null || true; busy_pid=''

# 12. serve: guard, machine, then the web UI in the foreground; the URL with
#     the token is in run/web.url (0600) and the port answers on 127.0.0.1.
reset_calls
start_serve
if wait_for web_ready 300; then
  expected=$(cat <<EOF
up|machine status --name demo --json|
up|machine start --name demo --mediated-egress --egress-interceptor $addr|$token
up|machine exec --name demo -w /workspace -- demo web --port $web_port --json|
EOF
)
  if [[ $(calls) == "$expected" ]]; then pass "serve: guard, machine start, then the web command on the web port"
  else fail "serve argv: got
$(calls)
want
$expected"; fi
  run url || true
  if [[ $(cat "$tmp/out") == "http://127.0.0.1:$web_port/?token=fake-token" && $(stat -c %a "$home/run/web.url") == 600 ]]; then
    pass "url: prints the web address with its token from run/web.url (0600)"
  else fail "url: $(cat "$tmp/out") mode $(stat -c %a "$home/run/web.url")"; fi
  if grep -q 'fake-token' "$tmp/serve.out"; then fail "serve printed the token to its output (journal)"
  else pass "serve: the token is not in the service output"; fi
else fail "serve did not become ready: $(cat "$tmp/serve.out") / $(calls)"; fi

# 13. start and stop refuse while serve runs, and call no smolvm command.
reset_calls
if run stop; then fail "stop ran while serve runs"
elif [[ -n $(calls) ]] || ! grep -q 'systemctl --user stop' "$tmp/out"; then fail "stop during serve: $(cat "$tmp/out") / $(calls)"
elif run start; then fail "start ran while serve runs"
elif [[ -n $(calls) ]]; then fail "start during serve: $(calls)"
else pass "start and stop refuse while serve runs"; fi

# 14. The guard dies: serve stops the machine, then ends with status 1.
reset_calls
guard_pid=$(cat "$home/run/guard.pid" 2>/dev/null || true)
[[ -n $guard_pid ]] && kill -9 "$guard_pid"
if wait_for serve_gone 300; then
  wait "$serve_pid" && rc=0 || rc=$?
  if [[ $rc == 1 && $(calls) == "down|machine status --name demo --json|
down|machine stop --name demo|" && ! -e $home/run/guard.pid && ! -e $home/run/web.url ]] && ! web_open; then
    pass "guard crash: serve stops the machine and exits 1"
  else fail "guard crash: rc $rc calls $(calls) $(cat "$tmp/serve.out")"; fi
else fail "guard crash: serve still runs: $(calls)"; kill -9 "$serve_pid" 2>/dev/null || true; fi
serve_pid=''

# 15. SIGTERM (systemctl stop, KillMode=mixed): machine stop while the guard
#     still runs, then the guard stops; exit 0.
start_serve
if wait_for web_ready 300; then
  guard_pid=$(cat "$home/run/guard.pid")
  reset_calls
  kill -TERM "$serve_pid"
  if wait_for serve_gone 300; then
    wait "$serve_pid" && rc=0 || rc=$?
    if [[ $rc == 0 && $(calls) == "up|machine status --name demo --json|
up|machine stop --name demo|" ]] && ! alive "$guard_pid" && [[ ! -e $home/run/guard.pid && ! -e $home/run/serve.pid ]] && ! web_open; then
      pass "SIGTERM: machine stop while the guard runs, then the guard stops; exit 0"
    else fail "SIGTERM: rc $rc calls $(calls) guard alive: $(alive "$guard_pid" && echo yes || echo no)"; fi
  else fail "SIGTERM: serve still runs"; kill -9 "$serve_pid" 2>/dev/null || true; fi
else fail "second serve did not become ready: $(cat "$tmp/serve.out")"; fi
serve_pid=''

# 16. The example unit: serve is the main process, SIGTERM goes to it only.
unit=$root/examples/smolvm-runner.service.example
missing=''
for line in 'Type=exec' 'KillMode=mixed' 'Restart=on-failure' 'WantedBy=default.target' \
  'ExecStart=%h/.local/bin/<product> serve --project %h/Projects/<product>'; do
  grep -qxF "$line" "$unit" 2>/dev/null || missing+=" $line"
done
if [[ -z $missing ]] && ! grep -q '^ExecStop' "$unit"; then pass "example unit: serve as main process, KillMode=mixed, Restart=on-failure"
else fail "example unit misses:$missing"; fi

# 17. The example guard config holds every line the preflight requires.
missing=''
for line in 'listen = "127.0.0.1:43123"' 'token_file = "token"' 'allow_file = "allow.d"' \
  'log_file = "guard.jsonl"' 'ca_cert = "ca.pem"' 'key = []'; do
  grep -qxF "$line" "$root/examples/guard.example.toml" || missing+=" $line"
done
if [[ -z $missing ]]; then pass "example guard config: required lines and subscription mode (key = [])"
else fail "example guard config misses:$missing"; fi

# (e) A redefined svm_web_url decides web.url.
export DEMO_SMOLVM_URL_FIXED="http://127.0.0.1:$web_port/custom"
start_serve
if wait_for web_ready 300; then
  if [[ $(cat "$home/run/web.url") == "$DEMO_SMOLVM_URL_FIXED" && $(stat -c %a "$home/run/web.url") == 600 ]]; then
    pass "(e) a redefined svm_web_url decides web.url"
  else fail "(e) web.url: $(cat "$home/run/web.url" 2>&1)"; fi
  kill -TERM "$serve_pid" 2>/dev/null || true
  wait_for serve_gone 300 || true
  wait "$serve_pid" 2>/dev/null || true
else fail "(e) serve did not become ready: $(cat "$tmp/serve.out")"; kill -9 "$serve_pid" 2>/dev/null || true; fi
serve_pid=''
unset DEMO_SMOLVM_URL_FIXED

# (a) A missing required variable stops svm_init with its name and no smolvm
#     call.
reset_calls
out=$(PATH="$tmp/bin:$PATH" bash -c '. "$1/scripts/smolvm-lib.sh"; SVM_TAG=t; svm_init' _ "$root" 2>&1) && rc=0 || rc=$?
if [[ $rc != 0 && $out == *SVM_HOME* && ! -s $fake/calls ]]; then pass "(a) a missing SVM_HOME stops svm_init with its name and no smolvm call"
else fail "(a) init: rc $rc out $out calls $(calls)"; fi

# (f) Sourcing the lib alone makes no smolvm call and prints nothing.
reset_calls
out=$(PATH="$tmp/bin:$PATH" bash -c '. "$1/scripts/smolvm-lib.sh"' _ "$root" 2>&1)
if [[ -z $out && ! -s $fake/calls ]]; then pass "(f) sourcing the lib alone makes no smolvm call and prints nothing"
else fail "(f) source: out $out calls $(calls)"; fi

# (b) Two SVM_SEEDS entries give one seed run and mounts in array order.
h2=$tmp/h2
addr2=127.0.0.1:$(free_port)
web2=$(free_port)
setup_state "$h2" "$addr2"
rm -f "$fake/exists" "$fake/running"
reset_calls
if DEMO_SMOLVM_HOME=$h2 DEMO_SMOLVM_ADDR=$addr2 DEMO_SMOLVM_WEB_PORT=$web2 DEMO_SMOLVM_NAME=demo2 \
  DEMO_SMOLVM_SEEDS="home:/home/agent sdk:/opt/sdk" run start; then
  seed_runs=$(grep -c -- '|machine run ' "$fake/calls" 2>/dev/null || true)
  seed_line=$(grep -- '|machine run ' "$fake/calls" 2>/dev/null || true)
  create_line=$(grep -- '|machine create ' "$fake/calls" 2>/dev/null || true)
  if [[ $seed_runs == 1 \
    && $seed_line == *'cp -a /home/agent/. /seed/home/ && cp -a /opt/sdk/. /seed/sdk/ && : >/seed/done'* \
    && $create_line == *"-v $h2/home:/home/agent:uid=1000,gid=1000 -v $h2/sdk:/opt/sdk:uid=1000,gid=1000 -v $h2/trust:/opt/smolvm-guard:ro"* \
    && $(cat "$h2/home/.profile" 2>/dev/null) == image && $(cat "$h2/sdk/.profile" 2>/dev/null) == image ]]; then
    pass "(b) two seeds: one seed run, mounts in array order"
  else fail "(b) seeds: runs $seed_runs seed $seed_line create $create_line"; fi
else fail "(b) start failed: $(cat "$tmp/out")"; fi
DEMO_SMOLVM_HOME=$h2 DEMO_SMOLVM_ADDR=$addr2 DEMO_SMOLVM_WEB_PORT=$web2 DEMO_SMOLVM_NAME=demo2 \
  DEMO_SMOLVM_SEEDS="home:/home/agent sdk:/opt/sdk" run stop || true

# (c) SVM_CREATE_ARGS land after the mounts and before `--`.
h3=$tmp/h3
addr3=127.0.0.1:$(free_port)
web3=$(free_port)
setup_state "$h3" "$addr3"
rm -f "$fake/exists" "$fake/running"
reset_calls
if DEMO_SMOLVM_HOME=$h3 DEMO_SMOLVM_ADDR=$addr3 DEMO_SMOLVM_WEB_PORT=$web3 DEMO_SMOLVM_NAME=demo3 \
  DEMO_SMOLVM_CREATE_ARGS="--nested --auto-ports-exclude 5037" run start; then
  create_line=$(grep -- '|machine create ' "$fake/calls" 2>/dev/null || true)
  if [[ $create_line == *"$h3/trust:/opt/smolvm-guard:ro --nested --auto-ports-exclude 5037 -- sh -c"* ]]; then
    pass "(c) SVM_CREATE_ARGS land after the mounts and before --"
  else fail "(c) create args: $create_line"; fi
else fail "(c) start failed: $(cat "$tmp/out")"; fi
DEMO_SMOLVM_HOME=$h3 DEMO_SMOLVM_ADDR=$addr3 DEMO_SMOLVM_WEB_PORT=$web3 DEMO_SMOLVM_NAME=demo3 \
  DEMO_SMOLVM_CREATE_ARGS="--nested --auto-ports-exclude 5037" run stop || true

# (d) Hooks: seeded once with the seed folder, prepare on every start, started
#     only after `machine start`.
h4=$tmp/h4
addr4=127.0.0.1:$(free_port)
web4=$(free_port)
setup_state "$h4" "$addr4"
rm -f "$fake/exists" "$fake/running"
hooks=$tmp/hooks
: >"$hooks"
hook_run() {
  DEMO_SMOLVM_HOME=$h4 DEMO_SMOLVM_ADDR=$addr4 DEMO_SMOLVM_WEB_PORT=$web4 DEMO_SMOLVM_NAME=demo4 \
    DEMO_SMOLVM_HOOK_LOG=$hooks run "$@"
}
count() { grep -c "^$1" "$hooks" 2>/dev/null || true; }
if hook_run start; then
  ok1=0
  [[ $(count seeded) == 1 && $(count prepare) == 1 && $(count started) == 1 ]] && ok1=1
  [[ $(grep '^seeded ' "$hooks" 2>/dev/null || true) == "seeded $h4/seed" ]] || ok1=0
  if hook_run start && [[ $(count prepare) == 2 && $(count started) == 1 ]]; then ok2=1; else ok2=0; fi
  hook_run stop || true
  if hook_run start && [[ $(count prepare) == 3 && $(count started) == 2 && $(count seeded) == 1 ]]; then ok3=1; else ok3=0; fi
  hook_run stop || true
  if [[ $ok1 == 1 && $ok2 == 1 && $ok3 == 1 ]]; then
    pass "(d) hooks: seeded once with the seed folder, prepare on every start, started only after machine start"
  else fail "(d) hooks: ok $ok1 $ok2 $ok3 log: $(cat "$hooks")"; fi
else fail "(d) start failed: $(cat "$tmp/out")"; fi

# (g) A bad start argument calls the product's svm_usage: exit 2, the usage
#     text, and no smolvm call.
reset_calls
run start --bogus && rc=0 || rc=$?
if [[ $rc == 2 && ! -s $fake/calls ]] && grep -qF 'examples/demo-smolvm.sh start [--project DIR]' "$tmp/out"; then
  pass "(g) a bad argument prints the product usage and exits 2 before any smolvm call"
else fail "(g) bad argument: rc $rc out $(cat "$tmp/out") calls $(calls)"; fi

exit "$failed"
