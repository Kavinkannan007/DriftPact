"""Run the local DriftPact demo with four synthetic services."""

import argparse
import json
import os
import secrets
import tempfile
import threading
from contextlib import contextmanager
from pathlib import Path
from . import audit
from .fixtures import CUSTOMER, EMAIL, PAN, SERVICES, FixtureHandler
from .http import LocalServer, ProxyServer, Route
from .remediation import PartnerDelivery, Worker
from .store import Policy, Store


def local_key(state_dir):
    key_path = state_dir / "hmac.key"
    if not key_path.exists():
        fd, temporary = tempfile.mkstemp(dir=state_dir)
        try:
            with os.fdopen(fd, "wb") as key_file:
                key_file.write(secrets.token_bytes(32))
            try:
                os.link(temporary, key_path)
            except FileExistsError:
                pass
        finally:
            os.unlink(temporary)
    key = key_path.read_bytes()
    if len(key) != 32:
        raise ValueError("Expected a 32-byte local HMAC key")
    return key


@contextmanager
def demo_server(state_dir, port, policy_path, *, worker_options=None):
    policy = Policy(policy_path)
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    store = Store(state_dir / "driftpact.sqlite3", local_key(state_dir), policy)
    store.seed_customer(CUSTOMER, [EMAIL, PAN])
    with LocalServer(("127.0.0.1", 0), FixtureHandler) as fixture:
        fixture.store = store
        fixture_thread = threading.Thread(target=fixture.serve_forever, daemon=True)
        fixture_thread.start()
        try:
            routes = {
                f"/proxy/{name}/record": Route(
                    name, f"/proxy/{name}/record", purpose, "127.0.0.1", fixture.server_port, f"/{name}"
                )
                for name, purpose in SERVICES.items()
            }
            targets = {route.service: route for route in routes.values()}
            delivery = PartnerDelivery(store.key, targets)
            with ProxyServer(port, routes, store, policy, CUSTOMER) as proxy:
                worker = Worker(store, delivery, **(worker_options or {}))
                try:
                    yield proxy
                finally:
                    worker.close()
        finally:
            fixture.shutdown()
            fixture_thread.join()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--state-dir", type=Path, default=Path(".driftpact"))
    parser.add_argument("--policy", type=Path, default=Path(__file__).with_name("policy.demo.json"))
    parser.add_argument("--verify-pack", type=Path, help="Verify an exported audit pack offline")
    parser.add_argument("--expected-head", help="Check the audit pack against a previously trusted head")
    args = parser.parse_args()
    if args.expected_head and not args.verify_pack:
        parser.error("--expected-head requires --verify-pack")
    try:
        if args.verify_pack:
            with args.verify_pack.open("rb") as source:
                result = audit.verify(json.load(source), args.expected_head)
            print(json.dumps(result, indent=2))
            return 0 if result["valid"] else 1
        with demo_server(args.state_dir, args.port, args.policy) as server:
            print(f"DriftPact demo listening on http://127.0.0.1:{server.server_port}", flush=True)
            server.serve_forever()
    except KeyboardInterrupt:
        pass
    except (OSError, ValueError) as error:
        parser.exit(1, f"DriftPact: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
