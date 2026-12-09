# smolvm-guard

Prototype host egress guard for [smolvm](https://github.com/smol-machines/smolvm)
mediated egress (decider protocol version 2, smolvm v1.40.6).

smolvm cannot combine mediated egress with its built-in credential
substitution (`docs/mediated-egress.md`, "Availability"). This one host
program does both jobs:

- It decides each guest TCP flow from its first bytes: TLS SNI or HTTP `Host`.
- For a host on the allow list (exact host or `*.suffix`, apex excluded) it
  answers redirect. Then it resolves the name on the host, keeps only
  globally reachable addresses, connects, and splices the raw bytes without
  terminating TLS. The address that the guest dialed is never used, so a
  guest cannot send an allowed name to an address of its choice.
- A flow without a name (no SNI, no `Host`) goes direct only when its
  destination is in an explicit CIDR line of the allow list.
- It redirects hosts that are bound to an API key and denies all other flows.
  It also denies flows that it cannot read.
- On redirect it terminates TLS with its own CA. It removes the
  `authorization`, `proxy-authorization` and `x-api-key` headers that the guest
  sent and sets the bound key. Then it forwards HTTP/1.1 to the real upstream
  over verified TLS (webpki roots) and streams the response without buffering.
- It writes one JSONL line for each decision. For each redirected request it
  writes `request` when the response head arrives and `request_end` with the
  byte counts when the body ends.
  A line never holds a key, a header value, a query string or a body.

The prelude, SNI and host-pattern code comes from the `smolvm-protocol` crate,
the same code that smolvm runs.

## Run

```sh
cargo build --release --locked
target/release/smolvm-guard guard.toml
```

```toml
listen = "127.0.0.1:43123"      # loopback only
token_file = "token"             # 64 hex digits, mode 0600; else SMOLVM_INTERCEPTOR_TOKEN
allow_file = "allow.d"           # a directory of *.txt parts, or one file; host,
                                 # *.suffix or CIDR (10.0.0.0/8) per line, # comments
log_file = "guard.jsonl"
ca_cert = "ca.pem"               # created with ca_key when both are missing
ca_key = "ca-key.pem"            # mode 0600; never give it to the guest
# upstream_roots = "corp.pem"    # extra PEM roots for upstreams

# Without [[key]] tables the defaults apply:
#   api.anthropic.com  x-api-key             from ANTHROPIC_API_KEY
#   api.openai.com     authorization Bearer  from OPENAI_API_KEY
[[key]]
host = "api.anthropic.com"
header = "x-api-key"
env = "ANTHROPIC_API_KEY"        # or file = "anthropic.key"
# Optional per key: format = "raw" (prefix + key, the default) or "basic"
# (Basic base64(user:key), needs user = ...), and paths = ["/prefix/", ...]
# to allow the key on those path prefixes only; unmatched = "deny" (403 and
# a log line, the default) or "anonymous" for any other path.
```

When a key is not set, flows to its host are denied with the reason
`key_unavailable`.

### Claude subscription mode

A Claude subscription login must stay in the guest: the guard must not hold
or set it (<https://code.claude.com/docs/en/legal-and-compliance>). A
key-bound `api.anthropic.com` removes the guest's `authorization` header, so
the login does not work in that mode. For subscription mode, set no key for
`api.anthropic.com`:

```toml
key = []                         # or [[key]] tables without api.anthropic.com
```

Keep `api.anthropic.com`, `claude.ai` and `platform.claude.com` in the allow
list (`allow.example.d/50-ai-and-mcp.txt`). The guard then splices them
without terminating TLS. Remove `key = []` to go back to API key mode.
`tests/allow_example.rs` checks both modes.

### Allow list directory

`allow_file` may name one file or a directory. For a directory, the guard
merges the parts each time it starts, so a part that you add or delete
applies at the next start:

- It reads every `*.txt` file directly in the directory, in byte order of
  the file names (`00-` before `10-`, and `100-` before `20-`). It skips
  hidden files, other extensions and subdirectories.
- An entry in two parts is kept once.
- An error names the part and the line, for example
  `allow.d/10-android-gradle.txt line 4: invalid host pattern ...`.
- A missing directory, a directory without a `*.txt` part, or parts without
  any entry stop the start. The guard does not start with an empty list that
  denies every name.
- The log gets one `allow_file` line per part with its entry count, and one
  `allow_merged` line with the number of unique entries.

`allow.example.d/` is the template, split by context: `00-github.txt`,
`10-android-gradle.txt`, `20-javascript.txt`, `30-rust.txt`,
`40-apple-tools.txt`, `50-ai-and-mcp.txt`, and `90-optional.txt` (all
commented out). Make your own copy, then delete the parts that you do not
need and edit the rest:

```sh
cp -r allow.example.d allow.d
```

`tests/allow_example.rs` checks that each template line parses and that the
parts hold the entries of the former single-file template plus `claude.ai`
and `platform.claude.com`.

## Freehand in smolvm

`scripts/freehand-smolvm.sh` starts the guard and then the Freehand machine,
so the current `allow.d/*.txt` parts merge at every start:

```sh
scripts/freehand-smolvm.sh start [--project DIR]   # guard (restarted), then machine
scripts/freehand-smolvm.sh login                   # claude auth login in the machine
scripts/freehand-smolvm.sh status
scripts/freehand-smolvm.sh stop                    # machine, then guard
smolvm machine exec --name freehand -it -- freehand
scripts/freehand-smolvm.sh serve [--project DIR]   # start, then the web UI; the systemd main process
scripts/freehand-smolvm.sh url                     # the web UI address with its token
```

`start` and `stop` refuse while `serve` runs. Use `systemctl --user stop
freehand-smolvm` for the service.

### One-time setup

The state directory is `~/.local/state/freehand-smolvm` (set
`FREEHAND_SMOLVM_HOME` to change it). On a Linux host with `/dev/kvm` and
smolvm 1.40.6:

```sh
cargo build --release --locked --manifest-path smolvm-guard/Cargo.toml
state=~/.local/state/freehand-smolvm
mkdir -p "$state/guard"
cp smolvm-guard/freehand-guard.example.toml "$state/guard/guard.toml"
cp -r smolvm-guard/allow.example.d "$state/guard/allow.d"   # then delete the parts you do not need
docker build -f freehand-kit/freehand-kit.dockerfile -t freehand-kit:smolvm freehand-kit/
docker save freehand-kit:smolvm -o "$state/freehand-kit.tar"
```

smolvm boots a `docker save` or OCI archive given as `--image ./file.tar`
(smolvm `AGENTS.md`, "Local container images"). `machine create` stores the
image by content hash (`local:<hash>`), so a changed archive does not apply
to an existing machine (smolvm v1.40.6 `src/cli/machine.rs:6243-6260`,
`src/data/image_source.rs:232-243`). To use a new image, run `stop`, then
`smolvm machine delete --name freehand --force`, then `start`. The home
folder, the Android SDK folder and the project are host folders, so they stay.
The example config is subscription mode (`key = []`); its comments show API
key mode.

### What `start` does

1. Preflight: `smolvm`, the guard binary, `guard.toml` (with the fixed
   `listen`, `token_file`, `allow_file`, `log_file`, `ca_cert` lines),
   `allow.d/`, the image archive, and read and write access to `/dev/kvm`.
   A missing part stops with a message and exit code 1.
2. The guard restarts. The script waits until it listens on
   `127.0.0.1:43123` and has logged `allow_merged`, and prints the count of
   each part. A bad line stops the start with the guard's
   `allow.d/<part> line N:` error, and smolvm is not called. The pid and the
   guard's stderr are in `run/`; `guard/token` is created once (0600).
3. Seed, once: when `$state/home` or `$state/android-sdk` does not exist,
   one `smolvm machine run --image ... -v $state/seed:/seed` (no network)
   copies the image's `/home/agent` and `/opt/android-sdk` into
   `$state/seed`. The folders move into place only when the whole run
   succeeded. A host folder mounted over a guest path hides the image files
   there, and smolvm copies nothing into it (smolvm v1.40.6
   `crates/smolvm-agent/src/storage.rs:5925-5985`), so the seed run is
   needed. A later start does not seed or overwrite an existing folder, and
   a new image does not re-seed it.
4. Migration, once: an existing `$state/freehand` (the Claude login and the
   Freehand sessions of the previous version) moves to
   `$state/home/.freehand` with one rename, and replaces the image's copy.
   A machine that the previous version created has the old mounts (no
   `run/layout` file): `start` refuses and prints the
   `smolvm machine delete --name freehand --force` command, and moves
   nothing. Files that the old machine keeps outside its mounts are lost when
   you delete it.
5. The machine is created once (`machine create`, with `--auto-ports`), then
   started with `--mediated-egress --egress-interceptor 127.0.0.1:43123` and
   the token in `SMOLVM_INTERCEPTOR_TOKEN`. A running machine keeps running
   and uses the restarted guard. After start, the script runs the Docker
   Sandboxes lifecycle hooks of `freehand-kit.yaml` by hand: `chown` of
   `/home/agent/.freehand` as root, then `freehand-setup` as `agent`.

The machine has `--net --net-backend virtio-net` and no egress rules: in
mediated mode every TCP flow that matches no rule goes to the guard
(smolvm `docs/mediated-egress.md` line 32;
`crates/smolvm-network/src/tcp_relay.rs:636`), and mediated mode needs
virtio-net. smolvm's CLI has no flag for `egressRules`; the HTTP API does.

| Mount | Host | Guest | Mode |
|---|---|---|---|
| Project | `--project DIR` (default: the current folder) | `/workspace` | read-write |
| Home folder: `~/.freehand` (Freehand state, Claude login), `~/.gradle`, caches, all other home files | `$state/home` (0700), seeded once from the image | `/home/agent` (`uid=1000,gid=1000`) | read-write |
| Android SDK | `$state/android-sdk`, seeded once from the image | `/opt/android-sdk` (`uid=1000,gid=1000`) | read-write |
| Guard CA | `$state/trust/ca.pem` (a copy) | `/opt/smolvm-guard/ca.pem` | read-only |

The mounts are fixed when the machine is created. `start` with another
project refuses and names the mounted one; stop the machine and run
`smolvm machine delete --name freehand --force` to change it. The home and
SDK folders are host folders, as the `opencode-home` and `android-sdk`
volumes of openchamber-isolated are. So the whole home, with Freehand state
and the Claude login, and the SDK packages survive `machine stop`,
`machine delete` and a new image. Like those volumes, an existing folder
hides the image's later changes to `/home/agent` and `/opt/android-sdk`;
`freehand-setup` still refreshes the kit links at each start. To take the
image SDK again, stop, delete the machine, move `$state/android-sdk` away,
and start. `uid=`/`gid=` set the owner that the guest sees for files that
have no recorded owner (smolvm v1.40.6 `src/data/storage.rs:100-106`).

Files outside these mounts are in the machine's container overlay. They
survive `machine stop` and `machine start` and are lost at
`machine delete` (smolvm v1.40.6 `src/cli/vm_common.rs:2180-2184`).

### Web UI

`serve` runs the foreground `freehand web --port 43124 --json` in the
machine, with `-w /workspace`, through the kit wrapper
`/opt/freehand/bin/freehand`. The plugin seam of the Freehand fork loads the
`claude-agent` provider there, and in `freehand web --background` too (see
the root `README.md`). Set `FREEHAND_SMOLVM_WEB_PORT` for another port.

- **Bind and token (Freehand 0.1.4 `freehand/server.py`):** the server
  listens on `127.0.0.1` only (line 1272). Every request needs the token
  that the server makes at each start (`secrets.token_urlsafe(24)`, line
  239). The address `http://127.0.0.1:<port>/?token=...` gives it to the
  page once, and sets no cookie (Freehand #289). The page
  (`freehand/web/auth.js`) keeps the token in the browser storage of this
  origin, removes it from the address bar, and sends it as
  `Authorization: Bearer` with each API request (lines 785-801). Images,
  PDFs and the event stream use path-scoped tickets that end 30 minutes
  after the page last asked (lines 64-65, 251-276). The `Host` header must
  be `127.0.0.1:<port>` or `localhost:<port>` of its own port (lines
  777-783), so the host port must equal the guest port.
- **Port forward:** `machine create --auto-ports`. smolvm's `-p` connects to
  the guest's virtio-net address, so a server on guest `127.0.0.1` gets
  nothing (smolvm v1.40.6 `src/cli/port_listen.rs:3-6`). `--auto-ports`
  uses the vsock port forwarder, which connects to guest `127.0.0.1:<port>`,
  on virtio-net too, and keeps the port number
  (`src/agent/launcher.rs:2044-2090`,
  `crates/smolvm-agent/src/port_forward.rs:1-10`). The host listener binds
  `127.0.0.1` and `[::1]` only; auto-ports refuse to start when
  `SMOLVM_PUBLISH_ADDR` names another address
  (`crates/smolvm-network/src/publish_bind.rs:87-100`,
  `src/network/auto_ports.rs:265-273`). The script also refuses any
  `SMOLVM_PUBLISH_ADDR`.
- **Not through the guard:** the forwarded connection goes host listener,
  vsock, guest agent, guest loopback. It is not a guest TCP flow, so the
  egress decider is not asked. The guard still decides every flow that the
  guest opens.
- **Other guest ports:** `--auto-ports` also publishes every other guest
  listener on port 1024 or higher on host loopback, within about 1 s
  (`crates/smolvm-agent/src/auto_ports.rs:1-30`;
  `src/network/auto_ports.rs:20-23`). smolvm skips a host port that is in
  use, without an error (`src/network/auto_ports.rs:13-19`), so `serve`
  refuses to start when `127.0.0.1:43124` is in use on the host, and waits
  until the port answers.
- **Address:** `scripts/freehand-smolvm.sh url` prints the address with the
  token from `run/web.url` (0600). The token changes at each start of the
  service; open the new address after a restart. A page from before the
  restart says that its server has restarted. After you open the address,
  the browser keeps the token for `http://127.0.0.1:43124` until the next
  restart, so a link to that origin without the token, for example
  `http://127.0.0.1:43124/#<session id>`, also opens. The service output
  (the journal) does not hold the token. `tests/claude-agent-commands.py`
  (L7) checks the address of `freehand web --json` against a real 0.1.4
  server.

### Run as a systemd user service

`scripts/freehand-smolvm.service.example` runs `freehand-smolvm.sh serve`
as the main process (`Type=exec`):

- **Start:** the guard, then the machine (seed and migration on the first
  start), then the web UI.
- **Failure:** `serve` waits on the guard and on the `freehand web` exec,
  which are both its child processes (`wait -n` with process IDs needs
  bash 5.1 or later). When one of them ends (a guard crash,
  a web UI crash, a VM crash), `serve` stops the machine, then the guard,
  and exits 1. `Restart=on-failure` starts it again after 5 s. So the
  machine does not run on without its guard. More than 5 starts in 10
  minutes stop the restarts (`StartLimitBurst=5`).
- **Stop:** `KillMode=mixed` sends SIGTERM to `serve` only. `serve` stops the
  machine while the guard still runs, then the guard, and exits 0. Then
  systemd kills what is left in the unit's cgroup. The smolvm VM process is
  in that cgroup (smolvm v1.40.6 `src/agent/manager.rs:4988-5005`), and
  `machine stop` sends SIGTERM after a graceful flush and SIGKILL after 15
  more seconds (`src/agent/manager.rs:5330-5420`), so `TimeoutStopSec=60`.

Install (edit the paths in the unit first: the repository, the project
folder, and the `PATH` that holds `smolvm`):

```sh
mkdir -p ~/.config/systemd/user
cp scripts/freehand-smolvm.service.example ~/.config/systemd/user/freehand-smolvm.service
systemctl --user daemon-reload
systemctl --user enable --now freehand-smolvm
sudo loginctl enable-linger "$USER"   # start at boot, and keep running after logout
journalctl --user -u freehand-smolvm -f
scripts/freehand-smolvm.sh url
```

The service user needs read and write access to `/dev/kvm` (for example the
`kvm` group).

**Guest trust:** `--extra-ca-roots` puts the guard CA into
`/run/smolvm/ca-bundle.pem` and sets `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`,
`GIT_SSL_CAINFO` and similar for a machine without credentials. smolvm's
source does not reject it with an egress interceptor
(`src/agent/manager.rs:4596-4613`, `src/agent/launcher.rs:3045-3073`,
`src/credentials.rs:2905-2918`). This is read from the source; the VM
journey below confirms it on a real machine. The read-only CA mount is the
fallback: `git config --global http.sslCAInfo /opt/smolvm-guard/ca.pem`.

### Claude login

`scripts/freehand-smolvm.sh login` runs
`smolvm machine exec --name freehand -it -- claude auth login` (`-i`/`-t`:
smolvm `AGENTS.md`, "Key Flags"). It refuses when the machine is not
running. Claude Code keeps the login in
`CLAUDE_CONFIG_DIR=/home/agent/.freehand/claude`, which is on the host
state folder. With `key = []`, the guard splices `api.anthropic.com`,
`claude.ai` and `platform.claude.com`, so the login stays in the machine.

Instead of the login, run `claude setup-token` on a computer with a browser
and pass the token into each Freehand run:

```sh
smolvm machine exec --name freehand -it -e "CLAUDE_CODE_OAUTH_TOKEN=$CLAUDE_CODE_OAUTH_TOKEN" -- freehand
```

### VM journey (manual, on a host with /dev/kvm)

Initial state: the one-time setup is done, `allow.d/` holds the template
parts without changes, no machine `freehand` exists, and a project folder
`~/Projects/demo` exists. Log: `$state/guard/guard.jsonl`.

| # | Action | Expected result | Failure condition |
|---|---|---|---|
| 1 | `cd ~/Projects/demo && scripts/freehand-smolvm.sh start` (path to the script) | `guard: allow.d/... N entries` lines, then smolvm creates and starts the machine; exit 0 | non-zero exit, or no `allow_merged` line in the log |
| 2 | `smolvm machine exec --name freehand -- sh -c 'grep -c BEGIN /run/smolvm/ca-bundle.pem; echo $SSL_CERT_FILE'` | a count of at least 1 more than the image bundle, and `/run/smolvm/ca-bundle.pem` | no bundle or no variable: the extra roots do not work with mediated egress; use the fallback CA mount |
| 3 | `smolvm machine exec --name freehand -- curl -sS -o /dev/null -w '%{http_code}\n' https://registry.npmjs.org/` | `200`; the log has `"host":"registry.npmjs.org","verdict":"redirect","reason":"allow_list"` with `resolved` | no 200, or no log line |
| 4 | `smolvm machine exec --name freehand -- curl -sS -m 10 https://example.org/` | curl fails; the log has `"host":"example.org","verdict":"deny","reason":"not_allowed"` | curl gets a page, or no deny line |
| 5 | `smolvm machine exec --name freehand -- sh -c 'echo from-guest > /workspace/guest-file.txt'`, then `cat ~/Projects/demo/guest-file.txt` on the host | `from-guest` on the host | the file is missing on the host |
| 6 | `scripts/freehand-smolvm.sh login`; open the address in a browser, sign in, paste the code | `claude auth login` reports success; `$state/home/.freehand/claude/` holds the login files on the host | the login fails, or the folder stays empty |
| 7 | `smolvm machine exec --name freehand -it -- freehand --provider claude-agent -p 'Reply with the word ok'` | Freehand answers; the log has `"host":"api.anthropic.com","reason":"allow_list"` (splice, no key) | an auth error, or a `key_bound` line for api.anthropic.com |
| 8 | `scripts/freehand-smolvm.sh stop`, then `scripts/freehand-smolvm.sh start` | stop prints `stopped`; the second start starts the machine without `machine create` | an error, or the guard still runs after stop |
| 9 | Repeat step 7 without `login` | Freehand answers again with the same login | Claude Code asks for a login |
| 10 | Add a part `allow.d/60-test.txt` with `example.org`, then `scripts/freehand-smolvm.sh start`, then step 4 | start prints `guard: allow.d/60-test.txt 1 entries`; curl now gets a page | no line for the part, or curl still fails |
| 11 | `smolvm machine exec --name freehand -- sh -c 'ls -A ~; ls /opt/android-sdk'` | the home has the image files (for example `.bashrc`, `.profile`) and `.freehand`; the SDK has `build-tools`, `platform-tools`, `platforms` | an empty home or SDK: the mount hides the image files and the seed did not work |
| 12 | `smolvm machine exec --name freehand -- sh -c 'mkdir -p ~/.gradle && echo kept > ~/.gradle/journey.txt'`, then `scripts/freehand-smolvm.sh stop`, `scripts/freehand-smolvm.sh start`, then `smolvm machine exec --name freehand -- cat /home/agent/.gradle/journey.txt` | `kept`; `$state/home/.gradle/journey.txt` is on the host; the second start prints no `seed:` line | the file is missing, or the start seeds again |
| 13 | Build and `docker save` the image again (one-time setup), then `scripts/freehand-smolvm.sh stop`, `smolvm machine delete --name freehand --force`, `scripts/freehand-smolvm.sh start`, then the `cat` of step 12 and step 9 | `kept`; no `seed:` line; Freehand answers without a login | the file or the login is gone |
| 14 | On a host of the previous version (a machine and `$state/freehand` with a login): `scripts/freehand-smolvm.sh start` | start refuses and prints `smolvm machine delete --name freehand --force`; `$state/freehand` is unchanged | start creates or starts a machine, or moves the folder |
| 15 | Run the printed commands (`stop`, `machine delete`), then `start`, then step 9 | start prints `seed: copying home android-sdk from the image` and `moved .../freehand to .../home/.freehand`; Freehand answers without a login | a login prompt, or `$state/freehand` still exists |
| 16 | Install the service ("Run as a systemd user service"), then `systemctl --user is-active freehand-smolvm` and `scripts/freehand-smolvm.sh url` | `active`; an address `http://127.0.0.1:43124/?token=...`; `journalctl --user -u freehand-smolvm` has `serve: ready` and no token | `failed`, no address, or the token in the journal |
| 17 | Set `"provider": "claude-agent"` in `$state/home/.freehand/config.json` (the web settings do not offer this provider), then `systemctl --user restart freehand-smolvm`, open the new `url` address in a browser on the host, start a new session, and send `Reply with the word ok` | the Freehand page opens and answers; `guard.jsonl` has the `api.anthropic.com` splice line and no line for port 43124 | no page, no answer, or a guard line for the inbound connection |
| 18 | On the host: `ss -ltn 'sport = :43124'`; from another computer on the network: `curl -m 5 http://<host address>:43124/` | `ss` lists only `127.0.0.1:43124` and `[::1]:43124`; curl fails to connect | a `0.0.0.0`, `*` or other address, or curl gets any HTTP answer |
| 19 | `kill -9 "$(cat $state/run/guard.pid)"`, then after 10 s `systemctl --user show -p NRestarts freehand-smolvm`, `scripts/freehand-smolvm.sh status` and `url` | the journal has `serve: the guard ended`, then the machine stop, then a new `serve: ready`; `NRestarts` is 1 higher; guard, machine and serve run again; `url` prints a new token | the machine runs while no guard runs, or the service stays `failed` |
| 20 | `systemctl --user stop freehand-smolvm`, then `scripts/freehand-smolvm.sh status` and `systemctl --user show -p Result freehand-smolvm` | guard `stopped`, machine `stopped`, serve `stopped`; `Result=success`; the journal has the machine stop before the guard ended | a running guard or machine, or `Result` is not `success` |
| 21 | `systemctl --user start freehand-smolvm`, then reboot the host and do not log in; log in over SSH and run `systemctl --user is-active freehand-smolvm`; then log out and in again and run it again | `active` both times; `url` prints an address that opens the page | `inactive` or `failed`: check `loginctl show-user "$USER" -p Linger` (must be `yes`) |

## GitHub over https

git over SSH has no SNI and the guard denies it. Use https remotes, and let
the guard add a GitHub token on the host, so the VM holds no GitHub
credential. Switch each remote in the guest checkout:

```sh
git remote set-url origin https://github.com/<owner>/<repo>.git
```

Header formats:

- **git smart HTTP on `github.com`:** the token is the HTTP Basic password
  ("enter your personal access token instead of a password",
  <https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens#using-a-personal-access-token-on-the-command-line>;
  `https://x-access-token:TOKEN@github.com/owner/repo.git`,
  <https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/authenticating-as-a-github-app-installation>).
  So the guard sends `Authorization: Basic base64(x-access-token:TOKEN)`
  (RFC 7617).
- **REST API on `api.github.com`:** `Authorization: Bearer TOKEN`
  (<https://docs.github.com/en/rest/authentication/authenticating-to-the-rest-api>).

```toml
[[key]]
host = "github.com"
header = "authorization"
format = "basic"
user = "x-access-token"
file = "github.token"            # mode 0600; or env = "GITHUB_TOKEN"
paths = ["/<owner>/<repo>.git/"]
unmatched = "anonymous"

[[key]]
host = "api.github.com"
header = "authorization"
prefix = "Bearer "
file = "github.token"
paths = ["/repos/<owner>/<repo>/"]   # add "/graphql" only if gh needs it
unmatched = "anonymous"
```

Notes:

- **Token:** create a fine-grained personal access token with **Only select
  repositories** and the smallest permissions: Contents read (fetch) or
  read and write (push); Metadata read is always included. Add Pull
  requests or Issues only for `gh` commands that need them
  (<https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens#creating-a-fine-grained-personal-access-token>,
  <https://docs.github.com/en/rest/authentication/permissions-required-for-fine-grained-personal-access-tokens>).
  Save it with `install -m 600 /dev/null github.token`, then write the token
  into that file.
- **Path rule:** `paths` keeps the token on the listed repositories, even if
  the token can reach more. Prefixes compare without case, because GitHub
  owner and repository names are case-insensitive. Paths with `..`, `//` or
  escaped `.`, `/` or `\` are refused in both modes.
- **Other paths:** a key-bound host is always terminated by the guard.
  `unmatched = "anonymous"` forwards a GET or HEAD outside `paths` without
  the key, and also removes the guest's `Authorization`, `Proxy-Authorization`
  and `Cookie`, so tool downloads such as
  `github.com/<owner>/<repo>/releases/download/...` work as for an anonymous
  user. Other methods outside `paths` get 403 (`anonymous_read_only`), so the
  guest cannot write anywhere with its own credential. The log line has the
  reason `key_skipped_path`. With `unmatched = "deny"` (the default) every
  path outside `paths` gets 403 (`path_not_allowed`).
- **Download redirects:** GitHub redirects these downloads to other hosts,
  which the allow list decides (seen with `curl -sI` on 2026-12-08):
  `releases/download` to `release-assets.githubusercontent.com`, `raw` to
  `raw.githubusercontent.com` (both `*.githubusercontent.com`), and
  `archive` to `codeload.github.com`. `allow.example.d/00-github.txt` lists them.
- **Guest trust:** git uses the system bundle or `SSL_CERT_FILE` /
  `GIT_SSL_CAINFO`. smolvm `--extra-ca-roots ca.pem` appends the guard CA to
  `/run/smolvm/ca-bundle.pem` and sets those variables (smolvm
  `docs/credential-substitution.md`, "Extra CA roots"). With mediated
  egress this is supported per smolvm's source ("Freehand in smolvm", Guest
  trust). Otherwise run
  `git config --global http.sslCAInfo /opt/smolvm-guard/ca.pem` in the guest.
- **gh:** `gh` sends no request without a token, so set a placeholder such
  as `GH_TOKEN=guard-adds-the-token` in the guest. The guard replaces it.
- **Large pushes:** request bodies stream to GitHub without buffering, and
  the guard sets no size cap.

## Test

```sh
cargo test                                   # prelude vectors, verdict table, gateway flow
bash ../tests/freehand-smolvm.sh             # start script with a fake smolvm (repository root: tests/)
scripts/smolvm-guard-e2e.sh --host-only      # built binary, fake gateway, no VM
scripts/smolvm-guard-e2e.sh                  # real smolvm 1.40.6 VM; needs /dev/kvm
```

## Known gaps

- Allowed traffic flows through the guard process, not straight from smolvm.
- The guard's DNS answer can differ from the guest's answer. This is correct
  for the guard but can change which server of a CDN the guest reaches.
- The guard CA has no name constraints.
- Each redirected request opens a new upstream connection.
- Log writes are synchronous. A slow disk slows every decision.
- HTTP/2 to the guest and WebSocket upgrades are not supported. The guard
  offers HTTP/1.1 only.
- `--extra-ca-roots` with mediated egress is supported per smolvm's source,
  not yet confirmed on a VM (step 2 of the VM journey).
- `--auto-ports` publishes every guest listener on port 1024 or higher on
  host loopback, not only the web UI. smolvm v1.40.6 has no option for one
  port; `--auto-ports-exclude PORT` removes single ports.
- The seed, the migration, the web UI and the service are tested with a fake
  smolvm only; steps 11-21 of the VM journey are not yet run.
- `systemd-analyze verify` did not run on the example unit: the development
  environment has no systemd.
