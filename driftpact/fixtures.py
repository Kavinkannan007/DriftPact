"""Synthetic loopback partners and persistent idempotency receipts."""

import hmac
import json
from contextlib import closing
from urllib.parse import parse_qs, urlsplit

from . import audit
from .detection import classify
from .http import LocalHandler, JOB_ID, json_content


CUSTOMER = "cust_demo_001"
EMAIL = "driftpact-fixture@example.com"
PAN = "ZZZPZ0000Z"
SERVICES = {
    "loan": "loan_processing",
    "kyc": "marketing",
    "insurance": "marketing",
    "analytics": "marketing",
}


def apply_receipts(value, receipts):
    if isinstance(value, dict):
        updated = {}
        for key, child in value.items():
            match = classify(child, key) if isinstance(child, str) else None
            action = receipts.get(match[0]) if match else None
            if action != "DELETE":
                updated[key] = "***" if action == "MASK" else apply_receipts(child, receipts)
        return updated
    if isinstance(value, list):
        return [apply_receipts(child, receipts) for child in value]
    return value


def partner_online(db, service):
    row = db.execute("SELECT online FROM partner_status WHERE service = ?", (service,)).fetchone()
    return row is None or bool(row[0])


def fixture_response(store, service, leak=False):
    fixtures = {
        "loan": {"applicant": {"email": EMAIL, "pan": PAN}},
        "kyc": {"customer": {"email": EMAIL, "pan": PAN}},
        "insurance": {"contact": {"email": EMAIL}},
        "analytics": {"records": [{"email": EMAIL}]},
    }
    with closing(store.connect()) as db:
        if not partner_online(db, service):
            return 503, {"error": "Partner offline"}
        receipts = dict(db.execute(
            """SELECT category, action FROM partner_receipts
               WHERE customer_id = ? AND service = ? AND purpose = ?
               ORDER BY acknowledged_at""", (CUSTOMER, service, SERVICES[service]),
        ))
    if service == "analytics" and leak:
        fixtures[service]["records"][0]["pan"] = PAN
    return 200, apply_receipts(fixtures[service], receipts)


DELIVERY_FIELDS = ("service", "customer_id", "purpose", "category", "action")


def record_receipt(store, service, payload):
    keys = DELIVERY_FIELDS
    job_id = payload["job_id"]
    status = 200
    result = {"job_id": job_id, "acknowledged": True}
    with store.transaction() as db:
        if not partner_online(db, service):
            status, result = 503, {"error": "Partner offline"}
        else:
            job = db.execute("SELECT * FROM remediation_jobs WHERE id = ?", (job_id,)).fetchone()
            if job is None or any(payload[key] != job[key] for key in keys):
                status, result = 409, {"error": "Job and delivery do not match"}
            else:
                db.execute(
                    "INSERT OR IGNORE INTO partner_receipts VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (job_id, *(payload[key] for key in keys), audit.utc_now()),
                )
    return status, result


class FixtureHandler(LocalHandler):
    def do_GET(self):
        if not self.trusted_host():
            self.send_json(400, {"error": "Invalid Host header"})
            return
        target = urlsplit(self.path)
        service = target.path.removeprefix("/")
        if service not in SERVICES:
            self.send_json(404, {"error": "Unknown fixture"})
            return
        status, payload = fixture_response(self.server.store, service, parse_qs(target.query).get("leak") == ["1"])
        self.send_json(status, payload)

    def do_POST(self):
        if not self.trusted_host():
            self.send_json(400, {"error": "Invalid Host header"})
            return
        if self.path.startswith("/remediation/"):
            service = self.path.removeprefix("/remediation/")
            if service in SERVICES:
                self.remediate(service)
                return
        if self.path != "/loan":
            self.send_json(404, {"error": "Unknown fixture"})
            return
        length = self.read_length()
        if length is None:
            return
        if length > 1024 * 1024:
            self.send_json(413, {"error": "Fixture request too large"})
            return
        try:
            payload = json.loads(self.rfile.read(length))
        except (ValueError, RecursionError):
            self.send_json(400, {"error": "Invalid JSON"})
            return
        if not isinstance(payload, dict):
            self.send_json(400, {"error": "Expected a JSON object"})
            return
        with closing(self.server.store.connect()) as db:
            if not partner_online(db, "loan"):
                self.send_json(503, {"error": "Partner offline"})
                return
        self.send_json(200, {"accepted": True})

    def read_length(self):
        lengths = self.headers.get_all("Content-Length", [])
        if (len(lengths) == 1 and self.headers.get("Transfer-Encoding") is None
                and len(lengths[0]) <= 8 and lengths[0].isascii() and lengths[0].isdigit()):
            return int(lengths[0])
        self.send_json(400, {"error": "Expected a fixed-length request body"})
        return None

    def remediate(self, service):
        length = self.read_length()
        if length is None:
            return
        if length > 4096 or not json_content(self.headers):
            self.send_json(400, {"error": "Invalid delivery"})
            return
        raw = self.rfile.read(length)
        signatures = self.headers.get_all("X-DriftPact-Signature", [])
        if (len(raw) != length or len(signatures) != 1 or not signatures[0].isascii()
                or not hmac.compare_digest(signatures[0], audit.signed_body(self.server.store.key, raw))):
            self.send_json(401, {"error": "Invalid signature"})
            return
        try:
            payload = json.loads(raw)
        except (ValueError, RecursionError):
            self.send_json(400, {"error": "Invalid delivery"})
            return
        keys = DELIVERY_FIELDS
        job_id = payload.get("job_id") if isinstance(payload, dict) else None
        if (not isinstance(job_id, str) or not JOB_ID.fullmatch(job_id)
                or self.headers.get_all("Idempotency-Key") != [job_id]
                or payload.get("service") != service
                or any(not isinstance(payload.get(key), str) for key in keys)):
            self.send_json(400, {"error": "Invalid delivery identity"})
            return
        status, result = record_receipt(self.server.store, service, payload)
        self.send_json(status, result)
