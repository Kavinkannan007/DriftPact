"""Vercel request adapter for the synthetic demo and its durable job queue."""

import hmac
import io
import logging
import os
import threading
import time
from email.message import Message
from functools import lru_cache
from pathlib import Path

from flask import Flask, Response, request
from werkzeug.exceptions import HTTPException

from . import audit
from .detection import inspect_json
from .fixtures import CUSTOMER, EMAIL, PAN, SERVICES, DELIVERY_FIELDS, fixture_response, record_receipt
from .http import ASSETS, ProxyHandler, Route
from .postgres import PostgresStore, WorkspaceRegistry, WORKSPACE_SCHEMA
from .remediation import JobProcessor
from .store import Policy


COOKIE = "__Host-driftpact"
DEMO_LIFETIME = 24 * 60 * 60


class FixtureDelivery:
    def __init__(self, store):
        self.store = store

    def deliver(self, job):
        # Hosted synthetic partners share the function, so delivery uses the same receipt
        # transaction without making a network call to a second server.
        payload = {name: job[name] for name in DELIVERY_FIELDS} | {"job_id": job["id"]}
        status, response = record_receipt(self.store, job["service"], payload)
        if status == 200 and response.get("acknowledged"):
            return None, False
        return f"Partner HTTP {status}", status >= 500


class InlineInspector:
    def status(self):
        return {"queued": 0, "dropped": 0, "errors": 0}


class HostedRequest(ProxyHandler):
    """Use the existing dashboard and control API with Flask's request transport."""

    def __init__(self, runtime):
        self.server = runtime
        self.command = request.method
        self.headers = Message()
        for name, value in request.headers.items():
            self.headers[name] = value
        self.rfile = io.BytesIO(request.get_data(cache=False))
        self.wfile = io.BytesIO()
        self.status = 500
        self.response_headers = []

    def send_json(self, status, payload, **options):
        if self.command == "GET" and request.path == "/api/dashboard" and status == 200:
            payload["demo_reset"] = True
        super().send_json(status, payload, **options)

    def send_response(self, code, message=None):
        self.status = code

    def send_header(self, name, value):
        self.response_headers.append((name, value))

    def end_headers(self):
        pass

    def response(self):
        return Response(self.wfile.getvalue(), status=self.status, headers=self.response_headers)

    def project(self, route):
        if self.command != "GET":
            self.send_json(405, {"error": "Use a built-in synthetic fixture"})
            return
        status, payload = fixture_response(self.server.store, route.service, request.args.getlist("leak") == ["1"])
        if status == 200:
            inspected = inspect_json(audit.canonical(payload).encode("utf-8"), self.server.store.key)
            if inspected is not None:
                self.server.store.observe(route, {"response": inspected}, None)
        self.send_json(status, payload)


class Runtime:
    def __init__(self, store_factory, *, seed):
        policy = Policy(Path(__file__).with_name("policy.demo.json"))
        self.store = store_factory(policy)
        if seed:
            self.store.seed_customer(CUSTOMER, [EMAIL, PAN])
        self.policy = policy
        self.customer = CUSTOMER
        self.services = SERVICES
        self.purposes = set(SERVICES.values())
        self.routes = {
            f"/proxy/{service}/record": Route(service, f"/proxy/{service}/record", purpose, "", 0, "")
            for service, purpose in SERVICES.items()
        }
        self.inspector = InlineInspector()
        self.jobs = JobProcessor(self.store, FixtureDelivery(self.store))

    def drain(self, limit):
        for _ in range(limit):
            if not self.jobs.process_one():
                break


class DemoWorkspaces:
    def __init__(self, dsn, key):
        if len(key) != 32:
            raise ValueError("Invalid hosted HMAC key length")
        self.key = key
        self.dsn = dsn
        self.registry = WorkspaceRegistry(dsn)

    def signature(self, value):
        return hmac.new(self.key, f"driftpact:cookie:v1:{value}".encode("ascii"), "sha256").hexdigest()

    def namespace(self, token, now):
        parts = token.split(".")
        if len(parts) != 3:
            return None
        namespace, expires, signature = parts
        if (not WORKSPACE_SCHEMA.fullmatch(namespace) or not expires.isascii()
                or not expires.isdigit() or len(expires) != 10 or not signature.isascii()
                or len(signature) != 64 or int(expires) <= now):
            return None
        expected = self.signature(f"{namespace}.{expires}")
        return namespace if hmac.compare_digest(signature, expected) else None

    def make_store(self, namespace, policy, initialize):
        key = hmac.digest(self.key, f"driftpact:workspace:v1:{namespace}".encode("ascii"), "sha256")
        return PostgresStore(self.dsn, key, policy, namespace, initialize=initialize)

    @lru_cache(maxsize=32)
    def current(self, namespace):
        return Runtime(lambda policy: self.make_store(namespace, policy, False), seed=False)

    def start(self, now):
        expires = now + DEMO_LIFETIME
        namespace = self.registry.allocate(now, expires)
        if namespace is None:
            return None, None
        current = Runtime(lambda policy: self.make_store(namespace, policy, True), seed=True)
        self.registry.ready(namespace)
        value = f"{namespace}.{expires}"
        return current, f"{value}.{self.signature(value)}"

    def reconcile(self, now):
        for namespace in self.registry.active(now):
            try:
                self.current(namespace).drain(6)
            except Exception as error:
                logging.error("Demo reconciliation failed (%s)", type(error).__name__)


def make_app(workspaces=None):
    app = Flask(__name__, static_folder=None)
    app.config["MAX_CONTENT_LENGTH"] = 4 * 1024 * 1024
    lock = threading.Lock()

    def get_workspaces():
        nonlocal workspaces
        if workspaces is None:
            with lock:
                if workspaces is None:
                    url = os.environ.get("DATABASE_URL_UNPOOLED") or os.environ["POSTGRES_URL_NON_POOLING"]
                    workspaces = DemoWorkspaces(url, bytes.fromhex(os.environ["DRIFTPACT_HMAC_KEY"]))
        return workspaces

    @app.route("/", defaults={"path": ""}, methods=["GET", "HEAD", "POST"])
    @app.route("/<path:path>", methods=["GET", "HEAD", "POST"])
    def handle(path):
        path = "/" + path
        if request.headers.get("Sec-Fetch-Site") == "cross-site" and not (
            path == "/" and request.method in {"GET", "HEAD"}
        ):
            return {"error": "Use the DriftPact demo directly"}, 403
        if path in ASSETS and request.method in {"GET", "HEAD"}:
            adapter = HostedRequest(None)
            adapter.serve_asset(path)
            return adapter.response()
        if path == "/health" and request.method == "GET":
            return {"status": "ok"}, 200, {"Cache-Control": "no-store"}
        try:
            now = int(time.time())
            if path == "/api/cron/remediation":
                secret = os.environ.get("CRON_SECRET")
                provided = request.headers.get("Authorization", "").encode("utf-8")
                if not secret or not hmac.compare_digest(provided, f"Bearer {secret}".encode("utf-8")):
                    return {"error": "Authentication required"}, 401
                if request.method != "GET":
                    return {"error": "Method not allowed"}, 405
                get_workspaces().reconcile(now)
                return {"status": "ok"}

            if not path.startswith(("/api/", "/proxy/")):
                return {"error": "Unknown route"}, 404
            demos = get_workspaces()
            namespace = demos.namespace(request.cookies.get(COOKIE, ""), now)
            token = None
            if namespace is None:
                if path != "/api/dashboard" or request.method != "GET":
                    return {"error": "Open the demo dashboard to start a workspace"}, 409, {"Cache-Control": "no-store"}
                current, token = demos.start(now)
                if current is None:
                    return {"error": "The demo is at capacity. Please try again later."}, 503, {"Cache-Control": "no-store"}
            else:
                current = demos.current(namespace)

            adapter = HostedRequest(current)
            if path == "/api/demo/reset" and request.method == "POST":
                payload = adapter.json_request(len(adapter.rfile.getbuffer()))
                if payload is not None:
                    if payload.get("confirm") != "reset synthetic demo":
                        adapter.send_json(400, {"error": "Confirm the synthetic demo reset"})
                    else:
                        current.store.reset_demo()
                        adapter.send_json(200, {"status": "reset"})
            elif path in current.routes:
                adapter.project(current.routes[path])
            else:
                if path == "/api/dashboard" and request.method == "GET":
                    current.drain(6)
                adapter.control(path, len(adapter.rfile.getbuffer()))
            response = adapter.response()
            if token:
                response.set_cookie(COOKIE, token, max_age=DEMO_LIFETIME, secure=True,
                                    httponly=True, samesite="Lax", path="/")
            return response
        except HTTPException:
            raise
        except Exception as error:
            # Configuration, SQL and transport errors can contain connection secrets.
            logging.error("Hosted DriftPact request failed (%s)", type(error).__name__)
            return {"error": "DriftPact backend unavailable"}, 503

    return app
