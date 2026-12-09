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

Start the machine with every TCP flow sent to the guard. Give the guest the
guard CA (`ca.pem`) so that it trusts the guard certificates:

Start the guard before the machine. It merges `allow.d/` when it starts, so
restart it to apply a changed part.

```sh
target/release/smolvm-guard guard.toml &
export SMOLVM_INTERCEPTOR_TOKEN=$(cat token)
# machine egressRules: [{"transport":"tcp","action":"redirect"}]
smolvm machine start --name worker --mediated-egress --egress-interceptor 127.0.0.1:43123
```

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
  `docs/credential-substitution.md`, "Extra CA roots"). The smolvm docs do
  not say whether this works with mediated egress (Unknown). Otherwise run
  `git config --global http.sslCAInfo /path/to/guard-ca.pem` in the guest.
- **gh:** `gh` sends no request without a token, so set a placeholder such
  as `GH_TOKEN=guard-adds-the-token` in the guest. The guard replaces it.
- **Large pushes:** request bodies stream to GitHub without buffering, and
  the guard sets no size cap.

## Test

```sh
cargo test                                   # prelude vectors, verdict table, gateway flow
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
- The smolvm docs do not say whether `--extra-ca-roots` works with mediated
  egress. The VM mode of the e2e script records the result.
