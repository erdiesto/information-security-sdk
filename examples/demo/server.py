"""Local demonstration server. No real credentials or data."""

from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        status = 401 if self.path == "/private" else 200 if self.path == "/health" else 404
        self.send_response(status)
        self.end_headers()
        self.wfile.write(str(status).encode())


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8765), Handler).serve_forever()
