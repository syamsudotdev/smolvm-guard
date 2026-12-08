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
allow_file = "allow.txt"         # host, *.suffix or CIDR (10.0.0.0/8) per line, # comments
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
```

When a key is not set, flows to its host are denied with the reason
`key_unavailable`.

`allow.example.txt` is a template allow list for common build, package and
agent hosts. Copy it to `allow.txt` and remove the hosts that you do not use;
`tests/allow_example.rs` checks that each line parses.

Start the machine with every TCP flow sent to the guard. Give the guest the
guard CA (`ca.pem`) so that it trusts the guard certificates:

```sh
export SMOLVM_INTERCEPTOR_TOKEN=$(cat token)
# machine egressRules: [{"transport":"tcp","action":"redirect"}]
smolvm machine start --name worker --mediated-egress --egress-interceptor 127.0.0.1:43123
```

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
