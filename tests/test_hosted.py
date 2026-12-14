import importlib.util
import os
import secrets
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from driftpact.store import Store


@unittest.skipUnless(importlib.util.find_spec("flask") and importlib.util.find_spec("psycopg"),
                     "Install the hosted dependencies to test the Flask adapter")
class HostedDemoTest(unittest.TestCase):
    def test_public_sessions_outage_recovery_audit_and_reset(self):
        from driftpact.hosted import COOKIE, DemoWorkspaces, make_app

        class Registry:
            def allocate(self, now, expires_at):
                return "drift_demo_" + secrets.token_hex(12)

            def ready(self, namespace):
                pass

            def active(self, now):
                return []

        class TestWorkspaces(DemoWorkspaces):
            def make_store(self, namespace, policy, initialize):
                return Store(Path(folder) / f"{namespace}.sqlite", self.key, policy)

        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, {
            "CRON_SECRET": "test-cron",
        }):
            demos = TestWorkspaces("unused", b"b" * 32)
            demos.registry = Registry()
            app = make_app(demos)
            client = app.test_client()
            visitor = app.test_client()

            def call(path, payload=None):
                response = client.get(path) if payload is None else client.post(path, json=payload)
                self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
                return response.get_json()

            self.assertEqual(client.get("/", headers={"Sec-Fetch-Site": "cross-site"}).status_code, 200)
            self.assertEqual(client.get("/app.js").status_code, 200)
            self.assertEqual(client.get("/api/dashboard", headers={"Sec-Fetch-Site": "cross-site"}).status_code, 403)
            self.assertEqual(client.get("/api/cron/remediation").status_code, 401)
            self.assertEqual(client.get("/api/cron/remediation", headers={"Authorization": "Bearer test-cron"}).status_code, 200)
            self.assertEqual(call("/api/dashboard")["flows"], [])
            cookie = client.get_cookie(COOKIE)
            self.assertTrue(cookie.secure and cookie.http_only)
            self.assertEqual(visitor.get("/api/dashboard").get_json()["flows"], [])

            for service in ("loan", "kyc", "analytics", "insurance"):
                call(f"/proxy/{service}/record")
            call("/proxy/analytics/record?leak=1")
            call("/api/partners/insurance", {"online": False})
            call("/api/consents/revoke", {"customer_id": "cust_demo_001", "purpose": "marketing"})
            state = call("/api/dashboard")
            self.assertEqual(len(state["flows"]), 7)
            self.assertEqual(state["alerts"][0]["category"], "PAN")
            self.assertEqual(sum(row["action"] == "LEGAL_HOLD" for row in state["decisions"]), 2)
            self.assertEqual(next(job for job in state["jobs"] if job["service"] == "insurance")["status"], "RETRYING")
            call("/api/partners/insurance", {"online": True})
            state = call("/api/dashboard")
            self.assertEqual({job["status"] for job in state["jobs"]}, {"ACKNOWLEDGED"})
            self.assertEqual(call("/proxy/insurance/record"), {"contact": {}})
            self.assertEqual(visitor.get("/api/dashboard").get_json()["jobs"], [])
            visitor.set_cookie(COOKIE, cookie.value[:-1] + ("a" if cookie.value[-1] != "a" else "b"))
            self.assertEqual(visitor.get("/api/dashboard").get_json()["flows"], [])
            pack = call("/api/audit/export")
            self.assertTrue(call("/api/audit/verify", pack)["valid"])
            pack["entries"][0]["event"] = "changed"
            self.assertFalse(call("/api/audit/verify", pack)["valid"])

            call("/api/demo/reset", {"confirm": "reset synthetic demo"})
            state = call("/api/dashboard")
            self.assertTrue(state["demo_reset"])
            self.assertEqual(state["audit"]["count"], 0)
            self.assertEqual(state["jobs"], [])
