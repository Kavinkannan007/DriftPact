"""Durable remediation with leases, backoff, signed delivery, and dead letters."""

import http.client
import json
import logging
import threading
import time
import uuid

from . import audit


SCHEMA = """
CREATE TABLE IF NOT EXISTS remediation_jobs (
    id TEXT PRIMARY KEY,
    customer_id TEXT NOT NULL,
    purpose TEXT NOT NULL,
    service TEXT NOT NULL,
    category TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('DELETE', 'MASK')),
    status TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at REAL NOT NULL,
    lease_until REAL,
    lease_token TEXT,
    last_error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (customer_id, purpose, service, category),
    FOREIGN KEY (customer_id, purpose, service, category) REFERENCES policy_decisions
);
CREATE INDEX IF NOT EXISTS remediation_ready ON remediation_jobs (status, next_attempt_at);
CREATE TABLE IF NOT EXISTS partner_status (
    service TEXT PRIMARY KEY,
    online INTEGER NOT NULL CHECK (online IN (0, 1))
);
CREATE TABLE IF NOT EXISTS partner_receipts (
    job_id TEXT PRIMARY KEY,
    service TEXT NOT NULL,
    customer_id TEXT NOT NULL REFERENCES customers,
    purpose TEXT NOT NULL,
    category TEXT NOT NULL,
    action TEXT NOT NULL,
    acknowledged_at TEXT NOT NULL
);
"""


def enqueue(db, decision, action, now):
    if action == "LEGAL_HOLD":
        return
    job_id = uuid.uuid4().hex
    inserted = db.execute(
        """INSERT OR IGNORE INTO remediation_jobs
           (id, customer_id, purpose, service, category, action, status, next_attempt_at, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, 'PENDING', ?, ?, ?)""",
        (job_id, decision["customer_id"], decision["purpose"], decision["service"],
         decision["category"], action, time.time(), now, now),
    ).rowcount
    if inserted:
        audit.append(db, "remediation_queued", {
            "job_id": job_id, "customer_id": decision["customer_id"],
            "service": decision["service"], "category": decision["category"], "action": action,
        }, now)


class PartnerDelivery:
    """Report retryable and permanent partner failures without recording response bodies."""

    def __init__(self, key, targets):
        self.key = key
        self.targets = targets

    def deliver(self, job):
        route = self.targets.get(job["service"])
        if route is None:
            return "Unknown partner", False
        body = audit.canonical({
            name: job[name] for name in ("customer_id", "purpose", "service", "category", "action")
        } | {"job_id": job["id"]}).encode("utf-8")
        connection = http.client.HTTPConnection(route.upstream_host, route.upstream_port, timeout=3)
        try:
            connection.request("POST", f"/remediation/{route.service}", body, {
                "Content-Type": "application/json",
                "Idempotency-Key": job["id"],
                "X-DriftPact-Signature": audit.signed_body(self.key, body),
            })
            with connection.getresponse() as response:
                if response.status == 200:
                    try:
                        value = json.loads(response.read(4096))
                    except (ValueError, RecursionError):
                        return "Invalid acknowledgment", True
                    if isinstance(value, dict) and value.get("job_id") == job["id"] and value.get("acknowledged") is True:
                        return None, False
                    return "Invalid acknowledgment", True
                retryable = response.status >= 500 or response.status in {408, 425, 429}
                return f"Partner HTTP {response.status}", retryable
        except (OSError, http.client.HTTPException):
            return "Partner unavailable", True
        finally:
            connection.close()


class JobProcessor:
    def __init__(self, store, delivery, max_attempts=8, retry_base=1.0, lease_seconds=15.0):
        self.store = store
        self.delivery = delivery
        self.max_attempts = max_attempts
        self.retry_base = retry_base
        self.lease_seconds = lease_seconds
    def process_one(self):
        job = self.claim()
        if job is None:
            return False
        error, retryable = self.delivery.deliver(job)
        self.finish(job, error, retryable)
        return True

    def claim(self):
        clock, now = time.time(), audit.utc_now()
        with self.store.transaction() as db:
            job = db.execute(
                """SELECT * FROM remediation_jobs
                   WHERE (status IN ('PENDING', 'RETRYING') AND next_attempt_at <= ?)
                      OR (status = 'RUNNING' AND lease_until <= ?)
                   ORDER BY next_attempt_at, created_at LIMIT 1""", (clock, clock),
            ).fetchone()
            if not job:
                return None
            if job["status"] == "RUNNING":
                audit.append(db, "remediation_lease_expired", {"job_id": job["id"], "attempt": job["attempts"]}, now)
            if job["attempts"] >= self.max_attempts:
                self.transition(db, job, "FAILED", "Attempt limit reached", clock, now)
                return None
            lease_token = uuid.uuid4().hex
            attempts = job["attempts"] + 1
            db.execute(
                """UPDATE remediation_jobs SET status = 'RUNNING', attempts = ?, lease_until = ?,
                   lease_token = ?, updated_at = ? WHERE id = ?""",
                (attempts, clock + self.lease_seconds, lease_token, now, job["id"]),
            )
            audit.append(db, "remediation_attempted", {
                "job_id": job["id"], "service": job["service"], "attempt": attempts,
            }, now)
            return dict(job) | {"lease_token": lease_token, "attempts": attempts}

    def finish(self, job, error, retryable):
        now = audit.utc_now()
        next_attempt = time.time()
        if error is None:
            status = "ACKNOWLEDGED"
        elif not retryable or job["attempts"] >= self.max_attempts:
            status = "FAILED"
        else:
            status = "RETRYING"
            next_attempt += min(30, self.retry_base * 2 ** (job["attempts"] - 1))
        with self.store.transaction() as db:
            self.transition(db, job, status, error, next_attempt, now)

    def transition(self, db, job, status, error, next_attempt, now):
        updated = db.execute(
            """UPDATE remediation_jobs SET status = ?, next_attempt_at = ?, lease_until = NULL,
               lease_token = NULL, last_error = ?, updated_at = ?
               WHERE id = ? AND status = 'RUNNING' AND lease_token = ?""",
            (status, next_attempt, error, now, job["id"], job["lease_token"]),
        ).rowcount
        if updated:
            event = {
                "ACKNOWLEDGED": "partner_acknowledged",
                "RETRYING": "remediation_retry_scheduled",
                "FAILED": "remediation_dead_lettered",
            }[status]
            data = {"job_id": job["id"], "service": job["service"], "attempt": job["attempts"]}
            if error:
                data["error"] = error
            if status == "RETRYING":
                data["next_attempt_at"] = next_attempt
            audit.append(db, event, data, now)


class Worker(JobProcessor):
    def __init__(self, store, delivery, **options):
        super().__init__(store, delivery, **options)
        self.stopped = threading.Event()
        self.thread = threading.Thread(target=self.run, name="remediation-worker", daemon=True)
        self.thread.start()

    def run(self):
        while not self.stopped.is_set():
            try:
                if self.process_one():
                    continue
            except Exception as exc:
                logging.error("Remediation worker failed (%s)", type(exc).__name__)
            self.stopped.wait(0.2)

    def close(self):
        self.stopped.set()
        self.thread.join()
