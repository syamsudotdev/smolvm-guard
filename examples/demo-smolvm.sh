#!/usr/bin/env bash
# The SVM_* variables are config for the sourced library.
# shellcheck disable=SC2034
# A minimal product script on scripts/smolvm-lib.sh. It runs one demo program
# in a smolvm machine behind smolvm-guard and serves a placeholder web UI.
#
#   examples/demo-smolvm.sh start [--project DIR]   guard, then machine
#   examples/demo-smolvm.sh stop                     machine, then guard
#   examples/demo-smolvm.sh status
#   examples/demo-smolvm.sh login                    a TTY command in the machine
#   examples/demo-smolvm.sh serve [--project DIR]   start, then the web UI
#   examples/demo-smolvm.sh url                      the web UI address with its token
#
# Environment: DEMO_SMOLVM_HOME (state folder), DEMO_SMOLVM_NAME (demo),
# DEMO_SMOLVM_IMAGE (image archive), DEMO_SMOLVM_ADDR (127.0.0.1:43123),
# DEMO_SMOLVM_WEB_PORT (43124), DEMO_SMOLVM_CPUS (4), DEMO_SMOLVM_MEM (MiB,
# 8192), DEMO_SMOLVM_KVM (/dev/kvm), SMOLVM_GUARD_BIN (guard binary),
# DEMO_SMOLVM_SEEDS (space-separated name:/guest/path, default
# "home:/home/agent"), DEMO_SMOLVM_CREATE_ARGS (extra machine create args).
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck disable=SC1091
. "$here/../scripts/smolvm-lib.sh"

SVM_TAG=demo-smolvm
SVM_HOME=${DEMO_SMOLVM_HOME:-${XDG_STATE_HOME:-$HOME/.local/state}/demo-smolvm}
SVM_NAME=${DEMO_SMOLVM_NAME:-demo}
SVM_IMAGE=${DEMO_SMOLVM_IMAGE:-$SVM_HOME/demo.tar}
SVM_GUARD_BIN=${SMOLVM_GUARD_BIN:-$here/../target/release/smolvm-guard}
SVM_ADDR=${DEMO_SMOLVM_ADDR:-127.0.0.1:43123}
SVM_CPUS=${DEMO_SMOLVM_CPUS:-4}
SVM_MEM=${DEMO_SMOLVM_MEM:-8192}
SVM_KVM=${DEMO_SMOLVM_KVM:-/dev/kvm}
SVM_WEB_PORT=${DEMO_SMOLVM_WEB_PORT:-43124}
SVM_WEB_PORT_VAR=DEMO_SMOLVM_WEB_PORT
SVM_WEB_LABEL="demo web"
SVM_GUARD_EXAMPLE=$here/guard.example.toml
SVM_LAYOUT_HINT="the demo machine keeps no state outside its mounts"
SVM_IMAGE_HINT="build it with the demo image builder"
read -r -a SVM_SEEDS <<<"${DEMO_SMOLVM_SEEDS:-home:/home/agent}"
read -r -a SVM_CREATE_ARGS <<<"${DEMO_SMOLVM_CREATE_ARGS:-}"
SVM_WEB_CMD=(demo web --port "$SVM_WEB_PORT" --json)

# The demo program runs under the guest user, so the seed mount and the
# project mount use it too.
svm_init

svm_usage() {
  sed -n '2,13p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
  exit 2
}

# The optional hooks: each logs to DEMO_SMOLVM_HOOK_LOG when it is set, so a
# test can observe when the library calls them.
svm_hook_seeded() {
  [[ -n ${DEMO_SMOLVM_HOOK_LOG:-} ]] && printf 'seeded %s\n' "$1" >>"$DEMO_SMOLVM_HOOK_LOG"
  return 0
}
svm_hook_prepare() {
  [[ -n ${DEMO_SMOLVM_HOOK_LOG:-} ]] && printf 'prepare\n' >>"$DEMO_SMOLVM_HOOK_LOG"
  return 0
}
svm_hook_started() {
  [[ -n ${DEMO_SMOLVM_HOOK_LOG:-} ]] && printf 'started\n' >>"$DEMO_SMOLVM_HOOK_LOG"
  return 0
}

# A fixed URL instead of the JSON "url" field, to show a product override.
if [[ -n ${DEMO_SMOLVM_URL_FIXED:-} ]]; then
  svm_web_url() { printf '%s\n' "$DEMO_SMOLVM_URL_FIXED"; }
fi

case ${1:-} in
  start)
    shift
    svm_cmd_start "$@"
    svm_say "demo: smolvm machine exec --name $SVM_NAME -it -- demo"
    ;;
  stop) svm_cmd_stop ;;
  status) svm_cmd_status ;;
  login)
    svm_require_running
    svm_exec_tty demo login
    ;;
  serve)
    shift
    svm_cmd_serve "$@"
    ;;
  url) svm_cmd_url ;;
  *) svm_usage ;;
esac
