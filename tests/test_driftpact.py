import copy
import json
import tempfile
import threading
import time
import unittest
from contextlib import closing
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from driftpact import audit
from driftpact.__main__ import CUSTOMER, EMAIL, PAN, demo_server
from driftpact.detection import classify, inspect_json, verhoeff
from driftpact.http import Route
from driftpact.store import Store


POLICY = Path(__file__).resolve().parents[1] / "driftpact" / "policy.demo.json"


class DetectionTests(unittest.TestCase):
    def test_checksums_and_pattern_false_positives(self):
        self.assertEqual(classify("4111 1111 1111 1111")[0], "CARD")
        self.assertIsNone(classify("4111 1111 1111 1112"))
        self.assertIsNone(classify("0000000000000000"))
        base = "23456789012"
        valid = next(base + suffix for suffix in "0123456789" if verhoeff(base + suffix))
        self.assertEqual(classify(valid)[0], "AADHAAR")
        self.assertIsNone(classify(valid[:-1] + str((int(valid[-1]) + 1) % 10)))
        self.assertEqual(classify("zzzPz0000z"), ("PAN", PAN))
        self.assertEqual(classify("ABCD0123XYZ")[0], "IFSC")
        self.assertEqual(classify("fixture@upi")[0], "UPI")
        self.assertEqual(classify("+91 9876543210"), ("PHONE", "9876543210"))
        self.assertEqual(classify("R4Cd07mfk8PL23Zs-weTNVuB", "api_key")[0], "SECRET")
        self.assertIsNone(classify("aaaaaaaaaaaaaaaaaaaaaaaa", "api_key"))
        self.assertIsNone(classify("R4Cd07mfk8PL23Zs-weTNVuB", "value"))

    def test_fingerprints_and_safe_paths(self):
        body = json.dumps({"records": [{EMAIL: {"email": EMAIL.upper()}}]}).encode()
        findings, ids = inspect_json(body, b"a" * 32)
        finding = next(iter(findings))
        self.assertEqual(finding.field_path, "$.records[*].*.email")
        self.assertEqual(finding.category, "EMAIL")
        self.assertFalse(ids)
        self.assertNotIn(EMAIL, repr(finding))
        self.assertNotEqual(findings, inspect_json(body, b"b" * 32)[0])
        self.assertIsNone(inspect_json(b"{", b"a" * 32))


class IdentityTests(unittest.TestCase):
    def test_ambiguous_ownership_and_key_rotation_guard(self):
        with tempfile.TemporaryDirectory() as folder:
            database = Path(folder) / "test.sqlite3"
            store = Store(database, b"a" * 32)
            store.seed_customer(CUSTOMER, [EMAIL])
            store.seed_customer("cust_other", [EMAIL])
            sample = inspect_json(json.dumps({"email": EMAIL}).encode(), store.key)
            store.observe(
                Route("analytics", "/record", "marketing", "127.0.0.1", 80, "/"),
                {"response": sample}, CUSTOMER,
            )
            self.assertEqual(store.lineage(CUSTOMER), [])
            self.assertEqual(store.lineage("cust_other"), [])
            with self.assertRaisesRegex(ValueError, "does not match"):
                Store(database, b"b" * 32)


class DemoCase(unittest.TestCase):
    worker_options = None
    policy_path = POLICY

    def setUp(self):
        self.folder = Path(self.enter_temp_directory())
        self.launch()
        self.addCleanup(self.stop)

    def launch(self):
        self.stack = demo_server(self.folder, 0, self.policy_path, worker_options=self.worker_options)
        self.server = self.stack.__enter__()
        self.thread = threading.Thread(target=self.server.serve_forever)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"

    def stop(self):
        if self.thread is not None:
            self.server.shutdown()
            self.thread.join(5)
            self.thread = None
            self.stack.__exit__(None, None, None)

    def enter_temp_directory(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        return temporary.name

    def call(self, path, payload=None, headers=None):
        request_headers = dict(headers or {})
        body = None
        if payload is not None:
            request_headers["Content-Type"] = "application/json"
            body = json.dumps(payload).encode()
        request = Request(self.base + path, data=body, headers=request_headers)
        with urlopen(request, timeout=3) as response:
            return json.load(response)

    def wait_for(self, read, predicate):
        until = time.monotonic() + 3
        while time.monotonic() < until:
            result = read()
            if predicate(result):
                return result
            time.sleep(0.02)
        self.fail(f"Expected state was not observed. Last response: {result}")


class DemoTests(DemoCase):
    def test_proxy_drift_identity_and_repeatable_consent(self):
        self.assertEqual(self.call("/proxy/analytics/record")["records"][0], {"email": EMAIL})
        lineage = lambda: self.call("/api/lineage/" + CUSTOMER)["flows"]
        self.wait_for(lineage, lambda flows: len(flows) == 1)
        self.assertEqual(self.call("/api/drift"), {"alerts": []})
        self.call("/proxy/analytics/record?leak=1")
        self.call("/proxy/analytics/record?leak=1")
        self.call("/proxy/insurance/record")
        self.call("/proxy/kyc/record")
        self.call("/proxy/loan/record")
        alerts = self.wait_for(lambda: self.call("/api/drift")["alerts"], bool)
        self.assertEqual([(a["service"], a["direction"], a["category"]) for a in alerts],
                         [("analytics", "response", "PAN")])
        flows = self.wait_for(lineage, lambda rows: len(rows) == 7)
        self.assertEqual({flow["service"] for flow in flows}, {"analytics", "insurance", "kyc", "loan"})
        body = {"customer_id": CUSTOMER, "purpose": "marketing"}
        first = self.call("/api/consents/revoke", body)
        self.assertEqual(first, self.call("/api/consents/revoke", body))
        self.assertEqual(len(first["decisions"]), 5)
        for decision in first["decisions"]:
            if decision["service"] == "kyc":
                self.assertEqual(decision["action"], "LEGAL_HOLD")
                self.assertEqual(decision["rule_id"], "demo_kyc_retention")
                self.assertIsNotNone(decision["expires_at"])
            else:
                self.assertEqual(decision["action"], "DELETE")
                self.assertIsNone(decision["expires_at"])
        with closing(self.server.store.connect()) as db:
            dump = "\n".join(db.iterdump())
        self.assertNotIn(EMAIL, dump)
        self.assertNotIn(PAN, dump)
        self.assertNotIn("leak=1", dump)
        self.assertEqual(self.call("/health")["inspection"]["errors"], 0)

    def test_request_body_forwarding_and_direct_header_link(self):
        result = self.call(
            "/proxy/loan/record", {"payment": {"card_number": "4111111111111111"}},
            {"X-Customer-ID": CUSTOMER},
        )
        self.assertEqual(result, {"accepted": True})
        flows = self.wait_for(lambda: self.call("/api/lineage/" + CUSTOMER)["flows"], bool)
        self.assertEqual([(flow["service"], flow["category"]) for flow in flows], [("loan", "CARD")])
        with closing(self.server.store.connect()) as db:
            row = db.execute("SELECT direction, field_path FROM observations").fetchone()
        self.assertEqual(tuple(row), ("request", "$.payment.card_number"))

    def test_outage_recovery_idempotent_delivery_and_audit_tamper(self):
        for partner in ("insurance", "kyc"):
            self.call(f"/proxy/{partner}/record")
        dashboard = lambda: self.call("/api/dashboard")
        self.wait_for(dashboard, lambda data: len(data["flows"]) == 3)
        self.call("/api/partners/insurance", {"online": False})
        revoke = {"customer_id": CUSTOMER, "purpose": "marketing"}
        result = self.call("/api/consents/revoke", revoke)
        self.assertEqual({row["action"] for row in result["decisions"]}, {"DELETE", "LEGAL_HOLD"})
        state = self.wait_for(dashboard, lambda data: data["jobs"] and data["jobs"][0]["status"] == "RETRYING")
        job_id = state["jobs"][0]["id"]

        self.stop()
        self.launch()
        self.assertFalse(next(partner["online"] for partner in dashboard()["partners"]
                              if partner["service"] == "insurance"))
        self.call("/api/partners/insurance", {"online": True})
        state = self.wait_for(dashboard, lambda data: data["jobs"][0]["status"] == "ACKNOWLEDGED")
        self.assertEqual(state["jobs"][0]["id"], job_id)
        self.assertGreaterEqual(state["jobs"][0]["attempts"], 2)
        self.assertEqual(self.call("/proxy/insurance/record"), {"contact": {}})
        self.assertEqual(self.call("/proxy/kyc/record")["customer"]["pan"], PAN)

        route = self.server.routes["/proxy/insurance/record"]
        body = audit.canonical({"job_id": job_id, "customer_id": CUSTOMER, "purpose": "marketing",
                                "service": "insurance", "category": "EMAIL", "action": "DELETE"}).encode()
        headers = {"Content-Type": "application/json", "Idempotency-Key": job_id,
                   "X-DriftPact-Signature": audit.signed_body(self.server.store.key, body)}
        request = Request(f"http://127.0.0.1:{route.upstream_port}/remediation/insurance", body, headers)
        with urlopen(request, timeout=3) as response:
            self.assertEqual(json.load(response), {"job_id": job_id, "acknowledged": True})
        request.add_header("X-DriftPact-Signature", "0" * 64)
        with self.assertRaises(HTTPError) as error:
            urlopen(request, timeout=3)
        with error.exception as response:
            self.assertEqual(response.code, 401)
        with closing(self.server.store.connect()) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM partner_receipts").fetchone()[0], 1)

        pack = self.call("/api/audit/export")
        self.assertTrue(self.call("/api/audit/verify")["valid"])
        self.assertTrue(audit.verify(pack, pack["head"])["valid"])
        self.assertFalse(audit.verify(pack, audit.GENESIS)["valid"])
        self.assertTrue(self.call("/api/audit/verify", pack, {
            "X-DriftPact-Expected-Head": pack["head"].upper(),
        })["checkpoint_checked"])
        changed = copy.deepcopy(pack)
        changed["entries"][0]["event"] = "x" + changed["entries"][0]["event"][1:]
        self.assertEqual(self.call("/api/audit/verify", changed)["seq"], 1)
        with self.server.store.transaction() as db:
            db.execute("UPDATE audit_chain SET event = 'x' || substr(event, 2) WHERE seq = 1")
        self.assertEqual(self.call("/api/audit/verify")["seq"], 1)

    def test_oversized_request_passes_without_inspection(self):
        payload = {"card": "4111111111111111", "padding": "x" * (300 * 1024)}
        result = self.call("/proxy/loan/record", payload, {"X-Customer-ID": CUSTOMER})
        self.assertEqual(result, {"accepted": True})
        self.server.inspector.pending.join()
        self.assertEqual(self.call("/api/lineage/" + CUSTOMER)["flows"], [])


class RecoveryTests(DemoCase):
    worker_options = {"max_attempts": 2, "retry_base": 0.1, "lease_seconds": 0.5}

    def test_dead_letter_requeue_and_expired_lease(self):
        self.call("/proxy/insurance/record")
        dashboard = lambda: self.call("/api/dashboard")
        self.wait_for(dashboard, lambda data: data["flows"])
        self.call("/api/partners/insurance", {"online": False})
        self.call("/api/consents/revoke", {"customer_id": CUSTOMER, "purpose": "marketing"})
        state = self.wait_for(dashboard, lambda data: data["jobs"] and data["jobs"][0]["status"] == "FAILED")
        job_id = state["jobs"][0]["id"]
        self.assertEqual(state["jobs"][0]["attempts"], 2)
        self.stop()

        # Simulate a worker crash after it obtained a lease and before it could send.
        store = self.server.store
        self.assertTrue(store.retry_job(job_id))
        with store.transaction() as db:
            db.execute("""UPDATE remediation_jobs SET status = 'RUNNING', attempts = 1,
                          lease_token = 'stale-worker', lease_until = ? WHERE id = ?""",
                       (time.time() - 1, job_id))
        store.set_partner_status("insurance", True)
        self.launch()
        state = self.wait_for(dashboard, lambda data: data["jobs"][0]["status"] == "ACKNOWLEDGED")
        self.assertEqual(state["jobs"][0]["id"], job_id)
        events = [row["event"] for row in self.call("/api/audit/export")["entries"]]
        self.assertIn("remediation_dead_lettered", events)
        self.assertIn("dead_letter_requeued", events)
        self.assertIn("remediation_lease_expired", events)

    def test_new_matching_lineage_is_evaluated_after_revocation(self):
        body = {"customer_id": CUSTOMER, "purpose": "marketing"}
        self.assertEqual(self.call("/api/consents/revoke", body)["decisions"], [])
        self.call("/proxy/insurance/record")
        state = self.wait_for(lambda: self.call("/api/dashboard"), lambda data: data["jobs"])
        self.assertEqual(state["decisions"][0]["action"], "DELETE")
        self.assertEqual(state["jobs"][0]["service"], "insurance")


class MaskTests(DemoCase):
    def launch(self):
        self.policy_path = self.folder / "mask-policy.json"
        self.policy_path.write_text(json.dumps({
            "rules": [], "default": {"id": "mask_when_revoked", "action": "MASK"},
        }), encoding="utf-8")
        super().launch()

    def test_partner_applies_configured_mask(self):
        self.call("/proxy/insurance/record")
        dashboard = lambda: self.call("/api/dashboard")
        self.wait_for(dashboard, lambda data: data["flows"])
        self.call("/api/consents/revoke", {"customer_id": CUSTOMER, "purpose": "marketing"})
        state = self.wait_for(dashboard, lambda data: data["jobs"] and data["jobs"][0]["status"] == "ACKNOWLEDGED")
        self.assertEqual(state["jobs"][0]["action"], "MASK")
        self.assertEqual(self.call("/proxy/insurance/record"), {"contact": {"email": "***"}})


if __name__ == "__main__":
    unittest.main()
