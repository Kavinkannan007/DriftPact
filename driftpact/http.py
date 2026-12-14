"""Loopback HTTP endpoints and bounded, asynchronous proxy inspection."""

import http.client
import json
import logging
import queue
import re
import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from . import audit
from .detection import inspect_json
from .store import CUSTOMER_ID, LABEL


CAPTURE_LIMIT = 256 * 1024
CONTROL_LIMIT = 4096
AUDIT_UPLOAD_LIMIT = 8 * 1024 * 1024
JOB_ID = re.compile(r"[a-f0-9]{32}")
AUDIT_HASH = re.compile(r"[a-fA-F0-9]{64}")
ASSET_ROOT = Path(__file__).with_name("web")
ASSETS = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/favicon.svg": ("favicon.svg", "image/svg+xml"),
}
HOP_HEADERS = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade",
}


@dataclass(frozen=True)
class Route:
    service: str
    endpoint: str
    purpose: str
    upstream_host: str
    upstream_port: int
    upstream_path: str


def json_content(headers):
    media_type = headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
    encoding = headers.get("Content-Encoding", "identity").strip().lower()
    return encoding == "identity" and (media_type == "application/json" or media_type.endswith("+json"))


def hop_headers(pairs):
    return HOP_HEADERS | {
        name.strip().lower() for key, value in pairs if key.lower() == "connection"
        for name in value.split(",")
    }


class Capture:
    def __init__(self, enabled):
        self.data = bytearray() if enabled else None

    def append(self, chunk):
        if self.data is not None:
            if len(self.data) + len(chunk) > CAPTURE_LIMIT:
                self.data = None
            else:
                self.data.extend(chunk)


class RequestBody:
    def __init__(self, source, length, capture):
        self.source = source
        self.remaining = length
        self.capture = capture

    def read(self, size):
        if not self.remaining:
            return b""
        chunk = self.source.read(min(size, self.remaining))
        if not chunk:
            raise ConnectionError("Incomplete request body")
        self.remaining -= len(chunk)
        self.capture.append(chunk)
        return chunk


class Inspector:
    def __init__(self, store):
        self.store = store
        self.pending = queue.Queue(maxsize=64)
        self.lock = threading.Lock()
        self.dropped = 0
        self.errors = 0
        self.worker = threading.Thread(target=self.run, name="traffic-inspector", daemon=True)
        self.worker.start()

    def submit(self, route, samples, claim):
        if any(samples.values()):
            try:
                self.pending.put_nowait((route, samples, claim))
            except queue.Full:
                with self.lock:
                    self.dropped += 1

    def run(self):
        while True:
            item = self.pending.get()
            try:
                if item is None:
                    return
                route, samples, claim = item
                inspected = {}
                for direction, body in samples.items():
                    if body:
                        sample = inspect_json(body, self.store.key)
                        if sample is not None:
                            inspected[direction] = sample
                if inspected:
                    self.store.observe(route, inspected, claim)
            except Exception as exc:
                with self.lock:
                    self.errors += 1
                logging.error("Traffic inspection failed (%s)", type(exc).__name__)
            finally:
                self.pending.task_done()

    def status(self):
        with self.lock:
            return {"queued": self.pending.qsize(), "dropped": self.dropped, "errors": self.errors}

    def close(self):
        self.pending.put(None)
        self.worker.join()


class LocalHandler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(10)

    def log_message(self, format, *args):
        # HTTP access logs can contain raw query strings and arbitrary request paths.
        pass

    def send_json(self, status, payload, *, download=None):
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if download:
            self.send_header("Content-Disposition", f'attachment; filename="{download}"')
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def trusted_host(self):
        port = self.server.server_port
        hosts = self.headers.get_all("Host", [])
        return not hosts or (
            len(hosts) == 1 and hosts[0] in {f"127.0.0.1:{port}", f"localhost:{port}"}
        )


class ProxyHandler(LocalHandler):
    def do_GET(self):
        self.dispatch()

    do_POST = do_GET
    do_PUT = do_GET
    do_PATCH = do_GET
    do_DELETE = do_GET
    do_HEAD = do_GET
    do_OPTIONS = do_GET

    def content_length(self):
        lengths = self.headers.get_all("Content-Length", [])
        if self.headers.get("Transfer-Encoding") is not None or len(lengths) > 1:
            raise ValueError("Unsupported body framing")
        if lengths and (len(lengths[0]) > 18 or not lengths[0].isascii() or not lengths[0].isdigit()):
            raise ValueError("Invalid content length")
        return int(lengths[0]) if lengths else None

    def dispatch(self):
        if not self.trusted_host():
            self.send_json(400, {"error": "Invalid Host header"})
            return
        try:
            target = urlsplit(self.path)
            length = self.content_length()
        except ValueError:
            self.send_json(400, {"error": "Invalid request target or body framing"})
            return
        if target.scheme or target.netloc or target.fragment:
            self.send_json(400, {"error": "Use an origin-form request target"})
            return
        route = self.server.routes.get(target.path)
        if route:
            self.forward(route, target.query, length)
        else:
            self.control(target.path, length)

    def control(self, path, length):
        store = self.server.store
        if self.command in {"GET", "HEAD"} and path in ASSETS:
            return self.serve_asset(path)
        if self.command == "GET" and path == "/health":
            return self.send_json(200, {"status": "ok", "inspection": self.server.inspector.status()})
        if self.command == "GET" and path == "/api/drift":
            return self.send_json(200, {"alerts": store.alerts()})
        if self.command == "GET" and path == "/api/dashboard":
            result = store.dashboard(self.server.customer, self.server.services)
            result["customer_id"] = self.server.customer
            result["inspection"] = self.server.inspector.status()
            return self.send_json(200, result)
        if self.command == "GET" and path in {"/api/audit/export", "/api/audit/verify"}:
            try:
                pack = store.audit_pack()
            except audit.CorruptAudit as error:
                result = {"valid": False, "error": str(error), "seq": error.seq}
                return self.send_json(409 if path.endswith("/export") else 200, result)
            if path.endswith("/export"):
                return self.send_json(200, pack, download="driftpact-audit.json")
            return self.send_json(200, audit.verify(pack))
        if self.command == "GET" and path.startswith("/api/lineage/"):
            customer = path.removeprefix("/api/lineage/")
            if CUSTOMER_ID.fullmatch(customer):
                flows = store.lineage(customer)
                if flows is not None:
                    return self.send_json(200, {"customer_id": customer, "flows": flows})
            return self.send_json(404, {"error": "Unknown customer"})
        if self.command == "POST" and path == "/api/consents/revoke":
            return self.revoke(length)
        if self.command == "POST" and path == "/api/audit/verify":
            checkpoint = self.headers.get("X-DriftPact-Expected-Head")
            if checkpoint is not None and not AUDIT_HASH.fullmatch(checkpoint):
                return self.send_json(400, {"error": "Expected a 64-character hexadecimal checkpoint"})
            payload = self.json_request(length, AUDIT_UPLOAD_LIMIT)
            if payload is not None:
                self.send_json(200, audit.verify(payload, checkpoint))
            return
        if self.command == "POST" and path.startswith("/api/partners/"):
            service = path.removeprefix("/api/partners/")
            if service not in self.server.services:
                return self.send_json(404, {"error": "Unknown partner"})
            payload = self.json_request(length)
            if payload is not None:
                online = payload.get("online")
                if type(online) is not bool:
                    return self.send_json(400, {"error": "Expected an online boolean"})
                store.set_partner_status(service, online)
                self.send_json(200, {"service": service, "online": online})
            return
        if self.command == "POST" and (match := re.fullmatch(r"/api/jobs/([a-f0-9]{32})/retry", path)):
            if self.json_request(length) is not None:
                if not store.retry_job(match[1]):
                    return self.send_json(409, {"error": "Only failed jobs can be retried"})
                self.send_json(202, {"job_id": match[1], "status": "PENDING"})
            return
        self.send_json(404, {"error": "Unknown route"})

    def serve_asset(self, path):
        name, media_type = ASSETS[path]
        data = (ASSET_ROOT / name).read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", media_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def json_request(self, length, limit=CONTROL_LIMIT):
        if not json_content(self.headers):
            self.send_json(415, {"error": "Expected an uncompressed JSON body"})
            return None
        if length is None:
            self.send_json(411, {"error": "Content-Length required"})
            return None
        if length > limit:
            self.send_json(413, {"error": "Request too large"})
            return None
        try:
            raw = self.rfile.read(length)
            payload = json.loads(raw) if len(raw) == length else None
        except (ValueError, RecursionError, TimeoutError):
            payload = None
        if not isinstance(payload, dict):
            self.send_json(400, {"error": "Expected a JSON object"})
            return None
        return payload

    def revoke(self, length):
        payload = self.json_request(length)
        if payload is None:
            return
        customer, purpose = payload.get("customer_id"), payload.get("purpose")
        if (not isinstance(customer, str) or not CUSTOMER_ID.fullmatch(customer)
                or not isinstance(purpose, str) or purpose not in self.server.purposes):
            return self.send_json(400, {"error": "Expected a valid customer_id and configured purpose"})
        result = self.server.store.revoke(customer, purpose, self.server.policy)
        if result is None:
            return self.send_json(404, {"error": "Unknown customer"})
        self.send_json(200, result)

    def forward(self, route, query, length):
        headers = self.headers.items()
        excluded = hop_headers(headers) | {"host", "content-length", "expect"}
        request_capture = Capture(length is not None and length <= CAPTURE_LIMIT and json_content(self.headers))
        response_capture = Capture(False)
        upstream = http.client.HTTPConnection(route.upstream_host, route.upstream_port, timeout=5)
        body = RequestBody(self.rfile, length, request_capture) if length else None
        started = False
        try:
            target = route.upstream_path + ("?" + query if query else "")
            upstream.putrequest(self.command, target, skip_accept_encoding=True)
            for name, value in headers:
                if name.lower() not in excluded:
                    upstream.putheader(name, value)
            if length is not None:
                upstream.putheader("Content-Length", str(length))
            upstream.endheaders(body)
            with upstream.getresponse() as response:
                response_headers = response.getheaders()
                excluded = hop_headers(response_headers)
                if response.chunked:
                    excluded.add("content-length")
                response_capture = Capture(
                    200 <= response.status < 300 and json_content(response.headers)
                    and (response.length is None or response.length <= CAPTURE_LIMIT)
                )
                self.send_response_only(response.status)
                for name, value in response_headers:
                    if name.lower() not in excluded:
                        self.send_header(name, value)
                started = True
                self.end_headers()
                while True:
                    chunk = response.read1(64 * 1024)
                    if not chunk:
                        if response.length:
                            response_capture.data = None
                        break
                    response_capture.append(chunk)
                    self.wfile.write(chunk)
        except (OSError, ValueError, http.client.HTTPException):
            response_capture.data = None
            if not started:
                self.send_json(502, {"error": "Upstream unavailable"})
        finally:
            upstream.close()
            claims = self.headers.get_all("X-Customer-ID", [])
            claim = claims[0] if len(claims) == 1 else None
            if request_capture.data is not None and body is not None and body.remaining:
                request_capture.data = None
            self.server.inspector.submit(
                route, {"request": request_capture.data, "response": response_capture.data}, claim
            )


class LocalServer(ThreadingHTTPServer):
    daemon_threads = False
    request_queue_size = 32

    def handle_error(self, request, client_address):
        logging.error("HTTP request failed")


class ProxyServer(LocalServer):
    def __init__(self, port, routes, store, policy, customer):
        self.routes = routes
        self.store = store
        self.policy = policy
        self.customer = customer
        self.services = {route.service: route.purpose for route in routes.values()}
        self.purposes = set(self.services.values())
        if not all(LABEL.fullmatch(purpose) for purpose in self.purposes):
            raise ValueError("Invalid route purpose")
        super().__init__(("127.0.0.1", port), ProxyHandler)
        self.inspector = Inspector(store)

    def server_close(self):
        super().server_close()
        if hasattr(self, "inspector"):
            self.inspector.close()
