"""Fake api.anthropic.com for smolvm-guard-e2e.sh.

Records each request head to --record, then streams three SSE events one
second apart over a close-delimited HTTP/1.0 body. Standard library only.
"""

import argparse
import http.server
import ssl
import time

parser = argparse.ArgumentParser()
parser.add_argument("--port", type=int, required=True)
parser.add_argument("--cert", required=True)
parser.add_argument("--key", required=True)
parser.add_argument("--record", required=True)
args = parser.parse_args()


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def do_POST(self):
        length = int(self.headers.get("content-length", "0"))
        body = self.rfile.read(length)
        with open(args.record, "a", encoding="utf-8") as record:
            record.write(f"{self.requestline}\n{self.headers}body-bytes: {len(body)}\n\n")
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.end_headers()
        for index, name in enumerate(["one", "two", "three"]):
            if index:
                time.sleep(1)
            self.wfile.write(f"data: {name}\n\n".encode())
            self.wfile.flush()

    def log_message(self, *_):
        pass


server = http.server.ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(args.cert, args.key)
server.socket = context.wrap_socket(server.socket, server_side=True)
print("ready", flush=True)
server.serve_forever()
