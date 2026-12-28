"""A minimal MCP server for the tests, over stdio or, with ``http``, over HTTP."""

import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer


def answer(message):
    if message.get("method") == "tools/call":
        text = json.dumps(message["params"]["arguments"], sort_keys=True)
        return {"content": [{"type": "text", "text": f"did {text}"}]}
    return {}


def reply(line):
    message = json.loads(line)
    if "id" not in message:
        return None
    return json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": answer(message)})


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send(200, "text/plain", f"page {self.path}")

    def do_POST(self):
        body = reply(self.rfile.read(int(self.headers["Content-Length"])))
        self.send(200 if body else 202, "application/json", body or "")

    def send(self, status, kind, body):
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *_):
        pass


if __name__ == "__main__":
    if sys.argv[1:] == ["http"]:
        server = HTTPServer(("127.0.0.1", 0), Handler)
        print(server.server_port, flush=True)
        server.serve_forever()
    for line in sys.stdin:
        if out := reply(line):
            print(out, flush=True)
