"""Authenticated loopback HTTP adapter for the read-only protect_me operation."""

import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .mcp import scoped
from .protection import protect_me


def main():
    workspace = os.environ.get("INFOSEC_SDK_WORKSPACE", "")
    token = os.environ.get("INFOSEC_SDK_API_TOKEN", "")
    if not workspace or not Path(workspace).is_dir() or len(token) < 32:
        raise SystemExit("Set INFOSEC_SDK_WORKSPACE and a random INFOSEC_SDK_API_TOKEN of at least 32 characters")
    root = Path(workspace).resolve()

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(10)

        def log_message(self, format, *args):
            pass

        def reply(self, status, data):
            body = json.dumps(data, ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            if self.path != "/protectMe":
                return self.reply(404, {"error": "Not found"})
            if not hmac.compare_digest(self.headers.get("Authorization", "").encode(), ("Bearer " + token).encode()):
                return self.reply(401, {"error": "Unauthorized"})
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= 4096 or self.headers.get_content_type() != "application/json":
                    raise ValueError("Invalid request")
                data = json.loads(self.rfile.read(size))
                if not isinstance(data, dict) or set(data) - {"path", "knowledge"}:
                    raise ValueError("Invalid request")
                source = scoped(root, data["path"])
                policy = scoped(root, "security-policy.json")
                knowledge = scoped(root, data["knowledge"]) if "knowledge" in data else None
                result = protect_me(source, policy, knowledge)
            except (ValueError, KeyError, TypeError, OSError):
                return self.reply(400, {"error": "Invalid workspace, policy or request"})
            return self.reply(200, result)

    ThreadingHTTPServer(("127.0.0.1", 8766), Handler).serve_forever()


if __name__ == "__main__":
    main()
