#!/usr/bin/env bash
# shellcheck shell=bash
# shellcheck disable=SC2153  # SVM_GUARD_BIN is config, set by the product
# Generic runner for a smolvm machine behind smolvm-guard.
#
# Source this file, set the SVM_* variables, call svm_init, then dispatch the
# subcommands that you need. Sourcing has no side effects: it defines
# functions and a few read-only paths, and it makes no smolvm call, sets no
# trap and prints nothing.
#
# A thin product script sets the config variables, may define the optional
# hooks (svm_hook_seeded, svm_hook_prepare, svm_hook_started, svm_web_url,
# svm_usage),
# keeps its own usage text and its own `case ${1:-} in ... esac` dispatch.
#
# State below SVM_HOME:
#   guard/   guard.toml, allow.d/, token, ca.pem, guard.jsonl   host only
#   run/     guard.pid, guard.log, project, layout, serve.pid, web.url, web.out
#   trust/   a copy of the guard CA, mounted at /opt/smolvm-guard read-only
#   seed/    a temporary seed folder, removed after a successful seed run
#   <name>/  one folder per SVM_SEEDS entry, mounted at its guest path

# The parent of this file, used only for the default example paths. A relative
# read; no output and no trap.
SVM_LIB_REPO=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)

# Prints a message to stdout.
svm_say() { printf '%s\n' "$*"; }

# Prints an error prefixed with SVM_TAG (or a fallback before SVM_TAG is set)
# to stderr, then exits 1.
svm_die() { printf '%s: %s\n' "${SVM_TAG:-smolvm-lib}" "$*" >&2; exit 1; }

# Calls an optional product hook when it is a function.
_svm_call_hook() {
  local fn=$1
  shift
  if declare -F "$fn" >/dev/null 2>&1; then "$fn" "$@"; fi
}

# Validates the required config, applies the optional defaults and derives the
# state paths.
svm_init() {
  local var
  for var in SVM_TAG SVM_HOME SVM_NAME SVM_IMAGE SVM_GUARD_BIN SVM_ADDR; do
    [[ -n ${!var:-} ]] || svm_die "$var must be set"
  done
  : "${SVM_CPUS:=4}"
  : "${SVM_MEM:=8192}"
  : "${SVM_KVM:=/dev/kvm}"
  : "${SVM_UNIT:=$SVM_TAG}"
  : "${SVM_LAYOUT:=v1}"
  : "${SVM_GUEST_UID:=1000}"
  : "${SVM_GUEST_GID:=1000}"
  : "${SVM_PROJECT_MOUNT:=/workspace}"
  : "${SVM_WEB_LABEL:=the web command}"
  : "${SVM_ALLOW_EXAMPLE:=$SVM_LIB_REPO/allow.example.d}"
  [[ -n ${SVM_SEEDS+x} ]] || SVM_SEEDS=()
  [[ -n ${SVM_CREATE_ARGS+x} ]] || SVM_CREATE_ARGS=()
  [[ -n ${SVM_WEB_CMD+x} ]] || SVM_WEB_CMD=()
  SVM_GUARD_DIR=$SVM_HOME/guard
  SVM_RUN_DIR=$SVM_HOME/run
  SVM_TRUST_DIR=$SVM_HOME/trust
  SVM_SEED_DIR=$SVM_HOME/seed
}

_svm_guard_pid() { cat "$SVM_RUN_DIR/guard.pid" 2>/dev/null || true; }
_svm_serve_pid() { cat "$SVM_RUN_DIR/serve.pid" 2>/dev/null || true; }

# True when the recorded guard process is alive.
svm_guard_alive() {
  local pid
  pid=$(_svm_guard_pid)
  [[ -n $pid ]] && kill -0 "$pid" 2>/dev/null
}

# True when the recorded serve process is alive.
svm_serve_alive() {
  local pid
  pid=$(_svm_serve_pid)
  [[ -n $pid ]] && kill -0 "$pid" 2>/dev/null
}

# True when the guard address accepts a connection.
_svm_port_open() { (: <>/dev/tcp/"${SVM_ADDR%:*}/${SVM_ADDR##*:}") 2>/dev/null; }

# True when the web port is open on host loopback.
_svm_web_open() { (: <>/dev/tcp/127.0.0.1/"$SVM_WEB_PORT") 2>/dev/null; }

# Refuses to run start or stop while the serve process owns the machine.
svm_no_serve() {
  if svm_serve_alive; then
    svm_die "the service runs this machine (serve pid $(_svm_serve_pid)); use: systemctl --user stop $SVM_UNIT"
  fi
}

# Checks everything a start needs, in order, before any smolvm call.
svm_preflight() {
  # smolvm publishes --auto-ports on 127.0.0.1 and [::1] only, and refuses
  # them when SMOLVM_PUBLISH_ADDR names another address
  # (src/network/auto_ports.rs:265-273 at v1.40.6).
  [[ -z ${SMOLVM_PUBLISH_ADDR+x} ]] || svm_die "unset SMOLVM_PUBLISH_ADDR; the web UI stays on 127.0.0.1"
  command -v smolvm >/dev/null || svm_die "smolvm is not on PATH (install smolvm 1.40.6)"
  [[ -x $SVM_GUARD_BIN ]] || svm_die "no guard binary at $SVM_GUARD_BIN; run: cargo build --release --locked --manifest-path $SVM_LIB_REPO/Cargo.toml"
  [[ -f $SVM_GUARD_DIR/guard.toml ]] || svm_die "no $SVM_GUARD_DIR/guard.toml; run: mkdir -p $SVM_GUARD_DIR && cp ${SVM_GUARD_EXAMPLE:-$SVM_LIB_REPO/examples/guard.example.toml} $SVM_GUARD_DIR/guard.toml"
  [[ -d $SVM_GUARD_DIR/allow.d ]] || svm_die "no $SVM_GUARD_DIR/allow.d/; run: cp -r $SVM_ALLOW_EXAMPLE $SVM_GUARD_DIR/allow.d, then delete the parts you do not need"
  [[ -r $SVM_KVM && -w $SVM_KVM ]] || svm_die "no read and write access to $SVM_KVM (smolvm needs KVM)"
  [[ -f $SVM_IMAGE ]] || svm_die "no image archive at $SVM_IMAGE; ${SVM_IMAGE_HINT:-build the image archive}"
  local line
  for line in "listen = \"$SVM_ADDR\"" 'token_file = "token"' 'allow_file = "allow.d"' \
    'log_file = "guard.jsonl"' 'ca_cert = "ca.pem"'; do
    grep -qxF "$line" "$SVM_GUARD_DIR/guard.toml" || svm_die "$SVM_GUARD_DIR/guard.toml must contain the line: $line"
  done
}

# Stops the guard recorded in run/guard.pid, if it is alive.
svm_stop_guard() {
  local pid i
  pid=$(_svm_guard_pid)
  if [[ -n $pid ]] && kill -0 "$pid" 2>/dev/null; then
    kill "$pid"
    for ((i = 0; i < 50; i++)); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
    kill -0 "$pid" 2>/dev/null && kill -9 "$pid"
  fi
  rm -f "$SVM_RUN_DIR/guard.pid"
}

# Creates the token and the CA if needed, restarts the guard, and waits until
# it listens and has logged its allow-list merge.
svm_start_guard() {
  svm_stop_guard
  mkdir -p "$SVM_RUN_DIR"
  if [[ ! -f $SVM_GUARD_DIR/token ]]; then
    (umask 077 && od -An -tx1 -N32 /dev/urandom | tr -d ' \n' >"$SVM_GUARD_DIR/token")
  fi
  local log=$SVM_GUARD_DIR/guard.jsonl before=0 pid i merged=''
  [[ -f $log ]] && before=$(wc -l <"$log")
  : >"$SVM_RUN_DIR/guard.log"
  (cd "$SVM_GUARD_DIR" && exec nohup "$SVM_GUARD_BIN" "$SVM_GUARD_DIR/guard.toml" </dev/null >>"$SVM_RUN_DIR/guard.log" 2>&1) &
  pid=$!
  printf '%s\n' "$pid" >"$SVM_RUN_DIR/guard.pid"
  for ((i = 0; i < 100; i++)); do
    if ! kill -0 "$pid" 2>/dev/null; then
      rm -f "$SVM_RUN_DIR/guard.pid"
      cat "$SVM_RUN_DIR/guard.log" >&2
      svm_die "the guard did not start; no machine was started"
    fi
    merged=$(tail -n +"$((before + 1))" "$log" 2>/dev/null | grep '"event":"allow_merged"' || true)
    if [[ -n $merged ]] && _svm_port_open; then break; fi
    sleep 0.1
  done
  [[ -n $merged ]] || { svm_stop_guard; svm_die "the guard did not become ready on $SVM_ADDR"; }
  tail -n +"$((before + 1))" "$log" | sed -n -E \
    's/.*"event":"allow_file".*"source":"([^"]*)".*"entries":([0-9]+).*/guard: \1 \2 entries/p'
  svm_say "$merged" | sed -n -E 's/.*"entries":([0-9]+).*/guard: \1 unique entries/p'
}

# Prints the machine state, or nothing when the machine does not exist.
svm_machine_state() {
  local out
  out=$(smolvm machine status --name "$SVM_NAME" --json 2>/dev/null) || return 0
  svm_say "$out" | sed -n -E 's/.*"state" *: *"([a-z]+)".*/\1/p' | head -n1
}

# Refuses a bad argument: the product's svm_usage when it is defined (it
# prints the usage and exits), else an error.
_svm_bad_args() {
  _svm_call_hook svm_usage
  svm_die "$1"
}

# Parses [--project DIR] into SVM_PROJECT; the default is the current folder.
svm_parse_project() {
  SVM_PROJECT=$PWD
  while (($#)); do
    case $1 in
      --project)
        [[ $# -ge 2 ]] || _svm_bad_args "no value for --project"
        SVM_PROJECT=$2
        shift 2
        ;;
      *) _svm_bad_args "unknown argument: $1" ;;
    esac
  done
  [[ -d $SVM_PROJECT ]] || svm_die "no project folder $SVM_PROJECT"
  SVM_PROJECT=$(cd "$SVM_PROJECT" && pwd)
}

# Copies the image guest paths of the seeds that do not exist yet into the host
# folders, in one `machine run` in array order. A host folder mounted over a
# guest path hides the image files there; smolvm copies nothing into it
# (crates/smolvm-agent/src/storage.rs:5925-5985 at v1.40.6). So a one-shot
# `machine run` of the image, without network (--net is off by default),
# copies them into a seed folder. The seed folder moves into place only after
# the whole run succeeded, so an existing folder is never seeded or overwritten
# again.
_svm_seed_folders() {
  local spec seed_name guest cmd='' part
  local -a parts=()
  for spec in "${SVM_SEEDS[@]}"; do
    seed_name=${spec%%:*}
    [[ -d $SVM_HOME/$seed_name ]] || parts+=("$seed_name")
  done
  ((${#parts[@]})) || return 0
  rm -rf "$SVM_SEED_DIR"
  (umask 077 && mkdir -p "$SVM_SEED_DIR")
  for spec in "${SVM_SEEDS[@]}"; do
    seed_name=${spec%%:*}
    guest=${spec#*:}
    [[ " ${parts[*]} " == *" $seed_name "* ]] || continue
    mkdir "$SVM_SEED_DIR/$seed_name"
    cmd+="cp -a $guest/. /seed/$seed_name/ && "
  done
  svm_say "seed: copying ${parts[*]} from the image"
  smolvm machine run --image "$SVM_IMAGE" -v "$SVM_SEED_DIR:/seed:uid=$SVM_GUEST_UID,gid=$SVM_GUEST_GID" -- sh -c "$cmd: >/seed/done"
  [[ -f $SVM_SEED_DIR/done ]] || svm_die "the seed run did not finish; nothing was moved"
  _svm_call_hook svm_hook_seeded "$SVM_SEED_DIR"
  for part in "${parts[@]}"; do mv "$SVM_SEED_DIR/$part" "$SVM_HOME/$part"; done
  rm -rf "$SVM_SEED_DIR"
}

# Starts the machine for PROJECT, or leaves a running one as it is. The mounts
# are fixed at create, so an existing machine with another project or another
# layout is refused.
svm_start_machine() {
  local project=$1 state created_for
  state=$(svm_machine_state)
  if [[ -n $state ]]; then
    created_for=$(cat "$SVM_RUN_DIR/project" 2>/dev/null || true)
    if [[ -n $created_for && $created_for != "$project" ]]; then
      svm_die "the machine $SVM_NAME mounts $created_for; stop it and run 'smolvm machine delete --name $SVM_NAME --force' to use $project"
    fi
    if [[ $(cat "$SVM_RUN_DIR/layout" 2>/dev/null || true) != "$SVM_LAYOUT" ]]; then
      svm_die "the machine $SVM_NAME has the mounts of an older version of this script; run: $0 stop && smolvm machine delete --name $SVM_NAME --force, then start again${SVM_LAYOUT_HINT:+ ($SVM_LAYOUT_HINT)}"
    fi
  fi
  mkdir -p "$SVM_TRUST_DIR"
  cp "$SVM_GUARD_DIR/ca.pem" "$SVM_TRUST_DIR/ca.pem"
  _svm_seed_folders
  _svm_call_hook svm_hook_prepare
  if [[ $state == running ]]; then
    svm_say "machine $SVM_NAME is running; it uses the restarted guard"
    return 0
  fi
  if [[ -z $state ]]; then
    # Every TCP flow without an egress rule goes to the decider in mediated
    # mode (smolvm docs/mediated-egress.md, "Configure a machine"); virtio-net
    # is required for it. --auto-ports publishes each guest listener on host
    # 127.0.0.1 and [::1] through the vsock forwarder, which dials guest
    # 127.0.0.1, where the web command listens; this inbound path does not pass
    # the egress decider (smolvm v1.40.6 src/agent/launcher.rs:2044-2090,
    # crates/smolvm-agent/src/port_forward.rs:1-10). `-p` dials the guest's
    # virtio-net address instead (src/cli/port_listen.rs:3-6).
    # The trailing command keeps the container up.
    local spec seed_name guest
    local -a mounts=()
    mounts+=(-v "$project:$SVM_PROJECT_MOUNT")
    for spec in "${SVM_SEEDS[@]}"; do
      seed_name=${spec%%:*}
      guest=${spec#*:}
      mounts+=(-v "$SVM_HOME/$seed_name:$guest:uid=$SVM_GUEST_UID,gid=$SVM_GUEST_GID")
    done
    mounts+=(-v "$SVM_TRUST_DIR:/opt/smolvm-guard:ro")
    smolvm machine create --name "$SVM_NAME" --image "$SVM_IMAGE" --net --net-backend virtio-net --auto-ports \
      --cpus "$SVM_CPUS" --mem "$SVM_MEM" --extra-ca-roots "$SVM_GUARD_DIR/ca.pem" \
      "${mounts[@]}" "${SVM_CREATE_ARGS[@]}" \
      -- sh -c 'while true; do sleep 3600; done'
    printf '%s\n' "$project" >"$SVM_RUN_DIR/project"
    printf '%s\n' "$SVM_LAYOUT" >"$SVM_RUN_DIR/layout"
  fi
  SMOLVM_INTERCEPTOR_TOKEN=$(cat "$SVM_GUARD_DIR/token") \
    smolvm machine start --name "$SVM_NAME" --mediated-egress --egress-interceptor "$SVM_ADDR"
  _svm_call_hook svm_hook_started
}

# The default web URL reader: the JSON "url" field of the web output file.
# A product may redefine this after sourcing.
svm_web_url() { sed -n -E 's/.*"url": *"([^"]*)".*/\1/p' "$1" | head -n1; }

# Runs the web command in the machine in the foreground, waits for its URL and
# its port, and writes the URL to run/web.url with mode 0600.
svm_start_web() {
  local i url=''
  rm -f "$SVM_RUN_DIR/web.url"
  (umask 077 && : >"$SVM_RUN_DIR/web.out")
  smolvm machine exec --name "$SVM_NAME" -w "$SVM_PROJECT_MOUNT" -- "${SVM_WEB_CMD[@]}" \
    </dev/null >"$SVM_RUN_DIR/web.out" &
  _svm_web_pid=$!
  # Up to 120 s: the product start, then the auto-ports scan (about 1 s).
  for ((i = 0; i < 1200; i++)); do
    kill -0 "$_svm_web_pid" 2>/dev/null || svm_die "$SVM_WEB_LABEL ended before it answered"
    svm_guard_alive || svm_die "the guard ended"
    url=$(svm_web_url "$SVM_RUN_DIR/web.out")
    if [[ -n $url ]] && _svm_web_open; then break; fi
    sleep 0.1
  done
  if [[ -z $url ]] || ! _svm_web_open; then svm_die "the web UI did not answer on 127.0.0.1:$SVM_WEB_PORT"; fi
  (umask 077 && printf '%s\n' "$url" >"$SVM_RUN_DIR/web.url")
}

# The EXIT trap of serve: the machine stops while the guard still runs, then
# the guard stops. The exit status stays (0 after SIGTERM, 1 after a failure).
_svm_serve_cleanup() {
  local rc=$?
  trap - EXIT TERM INT
  if [[ -n $(svm_machine_state) ]]; then smolvm machine stop --name "$SVM_NAME" || true; fi
  if [[ -n ${_svm_web_pid:-} ]]; then
    kill "$_svm_web_pid" 2>/dev/null || true
    wait "$_svm_web_pid" 2>/dev/null || true
  fi
  svm_stop_guard || true
  rm -f "$SVM_RUN_DIR/web.url" "$SVM_RUN_DIR/web.out" "$SVM_RUN_DIR/serve.pid"
  exit "$rc"
}

# start [--project DIR]: guard first, then the machine.
svm_cmd_start() {
  svm_parse_project "$@"
  svm_no_serve
  svm_preflight
  svm_start_guard
  svm_start_machine "$SVM_PROJECT"
}

# stop: machine first, then the guard.
svm_cmd_stop() {
  svm_no_serve
  if [[ -n $(svm_machine_state) ]]; then smolvm machine stop --name "$SVM_NAME"; fi
  svm_stop_guard
  svm_say "stopped"
}

# serve [--project DIR]: run as the main process of a service unit.
svm_cmd_serve() {
  svm_parse_project "$@"
  svm_no_serve
  svm_preflight
  # smolvm skips a host port that is in use, without an error
  # (src/network/auto_ports.rs:13-19 at v1.40.6), so check it first.
  if _svm_web_open; then svm_die "127.0.0.1:$SVM_WEB_PORT is in use on the host; free it or set $SVM_WEB_PORT_VAR"; fi
  mkdir -p "$SVM_RUN_DIR"
  printf '%s\n' "$$" >"$SVM_RUN_DIR/serve.pid"
  trap _svm_serve_cleanup EXIT
  trap 'exit 0' TERM INT
  svm_start_guard
  svm_start_machine "$SVM_PROJECT"
  svm_start_web
  svm_say "serve: ready on 127.0.0.1:$SVM_WEB_PORT; the address with its token: $0 url"
  # The guard and the web command are children of this shell. The first one
  # that ends stops the rest, and exit 1 makes the service manager restart it.
  wait -n "$(_svm_guard_pid)" "$_svm_web_pid" || true
  if svm_guard_alive; then svm_say "serve: $SVM_WEB_LABEL ended" >&2; else svm_say "serve: the guard ended" >&2; fi
  exit 1
}

# url: prints the web address with its token.
svm_cmd_url() {
  if svm_serve_alive && [[ -s $SVM_RUN_DIR/web.url ]]; then cat "$SVM_RUN_DIR/web.url"
  else svm_die "the web UI is not running; start the service, or run: $0 serve"; fi
}

# status: guard, machine and serve.
svm_cmd_status() {
  if svm_guard_alive; then svm_say "guard: running (pid $(_svm_guard_pid)) on $SVM_ADDR"; else svm_say "guard: stopped"; fi
  local state
  state=$(svm_machine_state)
  svm_say "machine $SVM_NAME: ${state:-absent}"
  if svm_serve_alive; then svm_say "serve: running (pid $(_svm_serve_pid)); web UI on 127.0.0.1:$SVM_WEB_PORT"; else svm_say "serve: stopped"; fi
}

# Refuses when the machine is not running.
svm_require_running() {
  [[ $(svm_machine_state) == running ]] || svm_die "the machine $SVM_NAME is not running; run: $0 start"
}

# Replaces this shell with `machine exec --name N -it -- CMD...`.
svm_exec_tty() { exec smolvm machine exec --name "$SVM_NAME" -it -- "$@"; }
