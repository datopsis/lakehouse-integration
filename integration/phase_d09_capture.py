"""Read-only S3 Fluent audit capture over a local Unix socket, no network listener.

Only an allowlist of request status fields enters evidence. HTTP headers,
credentials, bodies and arbitrary strings are never retained.
"""

import json
import os
import socketserver
import threading
import time


class Capture:
    def __init__(self, path):
        self.path = path
        self.rows = []
        self.errors = []
        self.server = None
        self.thread = None

    def start(self):
        self.path.mkdir(mode=0o755, parents=True)
        capture = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                decoder, data = json.JSONDecoder(), ""
                self.request.settimeout(1)
                while True:
                    try:
                        chunk = self.request.recv(65536)
                    except TimeoutError:
                        if capture.server is None:
                            return
                        continue
                    if not chunk:
                        return
                    data += chunk.decode("utf-8")
                    if len(data) > 1024 * 1024:
                        capture.errors.append("oversized_fluent_record")
                        return
                    while data.strip():
                        try:
                            obj, end = decoder.raw_decode(data.lstrip())
                        except ValueError:
                            break
                        data = data.lstrip()[end:]
                        capture.accept(obj)

        class Server(socketserver.ThreadingUnixStreamServer):
            daemon_threads = True

        self.server = Server(str(self.path / "audit.sock"), Handler)
        os.chmod(self.path / "audit.sock", 0o666)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        (self.path / "config.json").write_text(
            json.dumps(
                {
                    "fluent_network": "unix",
                    "fluent_socket_path": "/audit/audit.sock",
                    "marshal_as_json": True,
                }
            )
        )
        (self.path / "config.json").chmod(0o444)

    def accept(self, obj):
        record = (
            obj[2]
            if isinstance(obj, list) and len(obj) >= 3
            else obj.get("record", {})
            if isinstance(obj, dict)
            else {}
        )
        if not isinstance(record, dict):
            self.errors.append("unknown_fluent_shape")
            return
        status = record.get("status")
        if not isinstance(status, int) or not 100 <= status <= 599:
            self.errors.append("missing_fluent_status")
            return
        # No query strings, user-agent, key IDs or identities in artifacts.
        self.rows.append(
            {
                "captured_at": time.time(),
                "status": status,
                **{
                    k: str(record[k])[:200]
                    for k in ("operation", "bucket", "key", "error_code", "remote_ip")
                    if k in record
                },
            }
        )

    def since(self, timestamp):
        assert not self.errors, self.errors
        return [r for r in self.rows if r["captured_at"] >= float(timestamp)]

    def close(self):
        if self.server:
            server, self.server = self.server, None
            server.shutdown()
            server.server_close()
            self.thread.join(timeout=3)
