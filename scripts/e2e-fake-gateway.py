"""Stand in for smolvm's gateway and guest for one HTTPS flow (host-only mode
of smolvm-guard-e2e.sh). Standard library only.

It sends the guest ClientHello in a decider protocol version 2 prelude
(smolvm v1.40.6 docs/mediated-egress.md:39), prints the verdict byte, and on
redirect (2) relays the TLS session over the same connection, sends one HTTP
request and prints each response read as "<seconds> <bytes repr>".
"""

import argparse
import ipaddress
import socket
import ssl
import time

parser = argparse.ArgumentParser()
parser.add_argument("--guard", required=True, help="host:port of the decider")
parser.add_argument("--token-file", required=True)
parser.add_argument("--ca", required=True, help="CA the guest trusts")
parser.add_argument("--sni", required=True)
parser.add_argument("--dest", required=True, help="IPv4 address the guest dialed")
parser.add_argument("--port", type=int, default=443)
parser.add_argument("--machine-id", required=True, help="32 hex digits")
parser.add_argument("--request", default="", help="HTTP request to send on redirect; none: stop at the verdict")
args = parser.parse_args()

context = ssl.create_default_context(cafile=args.ca)
context.set_alpn_protocols(["h2", "http/1.1"])
incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
tls = context.wrap_bio(incoming, outgoing, server_hostname=args.sni)
try:
    tls.do_handshake()
except ssl.SSLWantReadError:
    pass
hello = outgoing.read()

with open(args.token_file, encoding="ascii") as token_file:
    token = bytes.fromhex(token_file.read().strip())
prelude = (
    b"SMOLMEG2"
    + token
    + bytes.fromhex(args.machine_id)
    + bytes(16)
    + bytes([4])
    + args.port.to_bytes(2, "big")
    + ipaddress.IPv4Address(args.dest).packed
    + len(hello).to_bytes(2, "big")
    + hello
)
host, port = args.guard.rsplit(":", 1)
sock = socket.create_connection((host, int(port)), timeout=20)
sock.sendall(prelude)
verdict = sock.recv(1)
print(f"verdict {verdict[0] if verdict else 'closed'}", flush=True)
if verdict != b"\x02" or not args.request:
    raise SystemExit(0)


def pump_in():
    data = sock.recv(65536)
    if not data:
        raise EOFError
    incoming.write(data)


while True:
    try:
        tls.do_handshake()
        break
    except ssl.SSLWantReadError:
        sock.sendall(outgoing.read())
        pump_in()
sock.sendall(outgoing.read())
print(f"alpn {tls.selected_alpn_protocol()}", flush=True)

tls.write(args.request.encode("latin-1"))
sock.sendall(outgoing.read())
start = time.monotonic()
while True:
    try:
        chunk = tls.read(65536)
    except ssl.SSLWantReadError:
        try:
            pump_in()
        except EOFError:
            break
        continue
    except ssl.SSLZeroReturnError:
        break
    if not chunk:
        break
    print(f"{time.monotonic() - start:.3f} {chunk!r}", flush=True)
    if chunk.endswith(b"\r\n0\r\n\r\n"):
        break
