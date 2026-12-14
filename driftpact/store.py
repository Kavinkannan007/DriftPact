"""SQLite persistence for fingerprinted observations, lineage, drift and consent."""

import json
import re
import sqlite3
from contextlib import closing, contextmanager
from datetime import datetime, timedelta

from . import audit, remediation
from .detection import IDENTIFIERS, classify, fingerprint


CUSTOMER_ID = re.compile(r"cust_[A-Za-z0-9_-]{1,80}")
LABEL = re.compile(r"[a-z][a-z0-9_]{0,63}")
SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS customers (customer_id TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS customer_hash_index (
    category TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    customer_id TEXT NOT NULL REFERENCES customers,
    PRIMARY KEY (category, fingerprint, customer_id)
);
CREATE TABLE IF NOT EXISTS observations (
    service TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    direction TEXT NOT NULL,
    field_path TEXT NOT NULL,
    category TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    PRIMARY KEY (service, endpoint, direction, field_path, category, fingerprint)
);
CREATE TABLE IF NOT EXISTS endpoint_baselines (
    service TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    direction TEXT NOT NULL,
    PRIMARY KEY (service, endpoint, direction)
);
CREATE TABLE IF NOT EXISTS endpoint_categories (
    service TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    direction TEXT NOT NULL,
    category TEXT NOT NULL,
    PRIMARY KEY (service, endpoint, direction, category)
);
CREATE TABLE IF NOT EXISTS drift_alerts (
    id INTEGER PRIMARY KEY,
    service TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    direction TEXT NOT NULL,
    category TEXT NOT NULL,
    first_seen_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS data_flow_registry (
    customer_id TEXT NOT NULL REFERENCES customers,
    service TEXT NOT NULL,
    category TEXT NOT NULL,
    purpose TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    PRIMARY KEY (customer_id, service, category, purpose)
);
CREATE TABLE IF NOT EXISTS consent_revocations (
    customer_id TEXT NOT NULL REFERENCES customers,
    purpose TEXT NOT NULL,
    revoked_at TEXT NOT NULL,
    PRIMARY KEY (customer_id, purpose)
);
CREATE TABLE IF NOT EXISTS policy_decisions (
    customer_id TEXT NOT NULL,
    purpose TEXT NOT NULL,
    service TEXT NOT NULL,
    category TEXT NOT NULL,
    action TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    expires_at TEXT,
    decided_at TEXT NOT NULL,
    PRIMARY KEY (customer_id, purpose, service, category),
    FOREIGN KEY (customer_id, purpose) REFERENCES consent_revocations
);
"""


class Policy:
    def __init__(self, path):
        with open(path, encoding="utf-8") as config:
            policy = json.load(config)
        self.default = policy["default"]
        self.rules = policy["rules"]
        if self.default["action"] not in {"DELETE", "MASK"}:
            raise ValueError("Default action must be DELETE or MASK")
        rule_ids = set()
        for rule in [self.default, *self.rules]:
            if not LABEL.fullmatch(rule["id"]) or rule["id"] in rule_ids:
                raise ValueError("Policy rule IDs must be valid and unique")
            rule_ids.add(rule["id"])
            action = rule["action"]
            if action not in {"DELETE", "MASK", "LEGAL_HOLD"}:
                raise ValueError("Unknown policy action")
            if action == "LEGAL_HOLD" and (
                type(rule.get("retention_days")) is not int
                or not 1 <= rule["retention_days"] <= 36500
            ):
                raise ValueError("Legal hold rules require 1 to 36500 retention days")
        for rule in self.rules:
            if not rule.get("match") or set(rule["match"]) - {"service", "category", "purpose"}:
                raise ValueError("A rule must match service, category or purpose")

    def decide(self, flow, now):
        rule = next(
            (rule for rule in self.rules if all(flow[k] == v for k, v in rule["match"].items())),
            self.default,
        )
        expiry = None
        if rule["action"] == "LEGAL_HOLD":
            expiry = (datetime.fromisoformat(now) + timedelta(days=rule["retention_days"])).isoformat()
        return rule["action"], rule["id"], expiry


class Store:
    def __init__(self, path, key, policy=None):
        self.path = path
        self.key = key
        self.policy = policy
        with closing(self.connect()) as db:
            db.execute("PRAGMA journal_mode = WAL")
            db.executescript(SCHEMA + audit.SCHEMA + remediation.SCHEMA)
        with self.transaction() as db:
            self.check_key(db)
            if not db.execute("SELECT 1 FROM audit_chain LIMIT 1").fetchone():
                legacy_count = db.execute("SELECT COUNT(*) FROM observations").fetchone()[0]
                if legacy_count:
                    audit.append(db, "existing_state_imported", {"observation_count": legacy_count})
            for decision in db.execute(
                """SELECT d.* FROM policy_decisions d LEFT JOIN remediation_jobs j
                   USING (customer_id, purpose, service, category)
                   WHERE d.action <> 'LEGAL_HOLD' AND j.id IS NULL"""
            ).fetchall():
                remediation.enqueue(db, decision, decision["action"], audit.utc_now())

    def check_key(self, db):
        verifier = fingerprint(self.key, "KEY_CHECK", "")
        db.execute("INSERT OR IGNORE INTO settings VALUES ('key_check', ?)", (verifier,))
        if db.execute("SELECT value FROM settings WHERE name = 'key_check'").fetchone()[0] != verifier:
            raise ValueError("The HMAC key does not match this database")

    def connect(self):
        db = sqlite3.connect(self.path, timeout=5)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        return db

    @contextmanager
    def transaction(self):
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            yield db

    def seed_customer(self, customer_id, values):
        if not CUSTOMER_ID.fullmatch(customer_id):
            raise ValueError("Invalid synthetic customer ID")
        entries = []
        for value in values:
            match = classify(value)
            if not match or match[0] not in IDENTIFIERS:
                raise ValueError("Unsupported customer identifier")
            category, normalized = match
            entries.append((category, fingerprint(self.key, category, normalized), customer_id))
        with self.transaction() as db:
            db.execute("INSERT OR IGNORE INTO customers VALUES (?)", (customer_id,))
            db.executemany("INSERT OR IGNORE INTO customer_hash_index VALUES (?, ?, ?)", entries)

    def resolve(self, db, claims, findings):
        explicit = set()
        for claim in claims:
            if CUSTOMER_ID.fullmatch(claim) and db.execute(
                "SELECT 1 FROM customers WHERE customer_id = ?", (claim,)
            ).fetchone():
                explicit.add(claim)
        inferred = set()
        for finding in findings:
            if finding.category in IDENTIFIERS:
                rows = db.execute(
                    "SELECT customer_id FROM customer_hash_index WHERE category = ? AND fingerprint = ?",
                    (finding.category, finding.fingerprint),
                )
                inferred.update(row[0] for row in rows)
        candidates = explicit | inferred
        return next(iter(candidates)) if len(candidates) == 1 else None

    def observe(self, route, samples, header_claim):
        now = audit.utc_now()
        claims = {header_claim} if header_claim else set()
        findings = set()
        for sample_findings, sample_claims in samples.values():
            claims.update(sample_claims)
            findings.update(sample_findings)
        with self.transaction() as db:
            owner = self.resolve(db, claims, findings)
            for direction, (sample_findings, _) in samples.items():
                scope = (route.service, route.endpoint, direction)
                baseline_exists = db.execute(
                    "SELECT 1 FROM endpoint_baselines WHERE (service, endpoint, direction) = (?, ?, ?)", scope
                ).fetchone()
                db.execute("INSERT OR IGNORE INTO endpoint_baselines VALUES (?, ?, ?)", scope)
                for category in sorted({finding.category for finding in sample_findings}):
                    result = db.execute(
                        "INSERT OR IGNORE INTO endpoint_categories VALUES (?, ?, ?, ?)", (*scope, category)
                    )
                    if result.rowcount and baseline_exists:
                        db.execute(
                            "INSERT INTO drift_alerts(service, endpoint, direction, category, first_seen_at) VALUES (?, ?, ?, ?, ?)",
                            (*scope, category, now),
                        )
                        audit.append(db, "schema_drift_detected", {
                            "service": route.service, "endpoint": route.endpoint,
                            "direction": direction, "category": category,
                        }, now)
                for finding in sorted(sample_findings, key=lambda item: (item.field_path, item.category, item.fingerprint)):
                    values = (*scope, finding.field_path, finding.category, finding.fingerprint)
                    if db.execute("INSERT OR IGNORE INTO observations VALUES (?, ?, ?, ?, ?, ?, ?)",
                                  (*values, now)).rowcount:
                        audit.append(db, "data_discovered", {
                            "service": route.service, "endpoint": route.endpoint, "direction": direction,
                            "category": finding.category, "field_path": finding.field_path,
                        }, now)
                    else:
                        db.execute(
                            """UPDATE observations SET last_seen_at = ?
                               WHERE (service, endpoint, direction, field_path, category, fingerprint)
                               = (?, ?, ?, ?, ?, ?)""", (now, *values),
                        )
            if owner:
                db.executemany(
                    """INSERT INTO data_flow_registry VALUES (?, ?, ?, ?, ?)
                       ON CONFLICT (customer_id, service, category, purpose)
                       DO UPDATE SET last_seen_at=excluded.last_seen_at""",
                    ((owner, route.service, category, route.purpose, now)
                     for category in {finding.category for finding in findings}),
                )
                if self.policy is not None and db.execute(
                    "SELECT 1 FROM consent_revocations WHERE customer_id = ? AND purpose = ?",
                    (owner, route.purpose),
                ).fetchone():
                    self.record_decisions(db, owner, route.purpose, self.policy, now)

    def lineage(self, customer_id):
        with closing(self.connect()) as db:
            if not db.execute("SELECT 1 FROM customers WHERE customer_id = ?", (customer_id,)).fetchone():
                return None
            return [dict(row) for row in self.flows(db, customer_id)]

    def alerts(self):
        with closing(self.connect()) as db:
            return [dict(row) for row in db.execute("SELECT * FROM drift_alerts ORDER BY id DESC LIMIT 100")]

    def flows(self, db, customer_id, purpose=None):
        query = "SELECT * FROM data_flow_registry WHERE customer_id = ?"
        params = (customer_id,)
        if purpose is not None:
            query += " AND purpose = ?"
            params += (purpose,)
        return db.execute(query + " ORDER BY service, category, purpose", params).fetchall()

    def record_decisions(self, db, customer_id, purpose, policy, now):
        for flow in self.flows(db, customer_id, purpose):
            action, rule_id, expiry = policy.decide(flow, now)
            inserted = db.execute(
                "INSERT OR IGNORE INTO policy_decisions VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (customer_id, purpose, flow["service"], flow["category"], action, rule_id, expiry, now),
            ).rowcount
            if inserted:
                audit.append(db, "legal_hold_recorded" if action == "LEGAL_HOLD" else "policy_decision_recorded", {
                    "customer_id": customer_id, "purpose": purpose, "service": flow["service"],
                    "category": flow["category"], "action": action, "rule_id": rule_id, "expires_at": expiry,
                }, now)
                remediation.enqueue(db, flow, action, now)

    def revoke(self, customer_id, purpose, policy):
        now = audit.utc_now()
        with self.transaction() as db:
            if not db.execute("SELECT 1 FROM customers WHERE customer_id = ?", (customer_id,)).fetchone():
                return None
            if db.execute("INSERT OR IGNORE INTO consent_revocations VALUES (?, ?, ?)",
                          (customer_id, purpose, now)).rowcount:
                audit.append(db, "consent_revoked", {"customer_id": customer_id, "purpose": purpose}, now)
            revoked_at = db.execute(
                "SELECT revoked_at FROM consent_revocations WHERE customer_id = ? AND purpose = ?",
                (customer_id, purpose),
            ).fetchone()[0]
            self.record_decisions(db, customer_id, purpose, policy, now)
            rows = db.execute(
                """SELECT service, category, action, rule_id, expires_at, decided_at FROM policy_decisions
                   WHERE customer_id = ? AND purpose = ? ORDER BY service, category""",
                (customer_id, purpose),
            )
            return {"customer_id": customer_id, "purpose": purpose, "revoked_at": revoked_at,
                    "decisions": [dict(row) for row in rows]}

    def dashboard(self, customer_id, services):
        with closing(self.connect()) as db:
            db.execute("BEGIN")
            jobs = db.execute(
                """SELECT id, customer_id, purpose, service, category, action, status, attempts,
                   next_attempt_at, last_error, updated_at FROM remediation_jobs
                   WHERE customer_id = ? ORDER BY created_at DESC, service, category""", (customer_id,),
            )
            result = {"jobs": [dict(row) for row in jobs]}
            result["flows"] = [dict(row) for row in self.flows(db, customer_id)]
            result["alerts"] = [dict(row) for row in db.execute("SELECT * FROM drift_alerts ORDER BY id DESC LIMIT 100")]
            result["alert_count"] = db.execute("SELECT COUNT(*) FROM drift_alerts").fetchone()[0]
            result["decisions"] = [dict(row) for row in db.execute(
                """SELECT purpose, service, category, action, rule_id, expires_at, decided_at
                   FROM policy_decisions WHERE customer_id = ? ORDER BY purpose, service, category""", (customer_id,),
            )]
            result["revocations"] = [dict(row) for row in db.execute(
                "SELECT purpose, revoked_at FROM consent_revocations WHERE customer_id = ? ORDER BY purpose",
                (customer_id,),
            )]
            status = dict(db.execute("SELECT service, online FROM partner_status"))
            result["partners"] = [{"service": service, "online": bool(status.get(service, True)),
                                   "purpose": purpose} for service, purpose in services.items()]
            result["events"] = [dict(row) for row in db.execute(
                "SELECT seq, event, timestamp, hash FROM audit_chain ORDER BY seq DESC LIMIT 15"
            )]
            head = result["events"][0] if result["events"] else None
            result["audit"] = {"count": head["seq"] if head else 0, "head": head["hash"] if head else audit.GENESIS}
            return result

    def set_partner_status(self, service, online):
        with self.transaction() as db:
            previous = db.execute("SELECT online FROM partner_status WHERE service = ?", (service,)).fetchone()
            if bool(previous[0] if previous else True) != online:
                db.execute("""INSERT INTO partner_status VALUES (?, ?) ON CONFLICT(service)
                              DO UPDATE SET online=excluded.online""", (service, int(online)))
                audit.append(db, "partner_restored" if online else "partner_paused", {"service": service})
                if online:
                    db.execute("""UPDATE remediation_jobs SET next_attempt_at = 0
                                  WHERE service = ? AND status = 'RETRYING'""", (service,))

    def retry_job(self, job_id):
        with self.transaction() as db:
            now = audit.utc_now()
            retried = db.execute(
                """UPDATE remediation_jobs SET status = 'PENDING', attempts = 0, next_attempt_at = 0,
                   last_error = NULL, updated_at = ? WHERE id = ? AND status = 'FAILED'""", (now, job_id),
            ).rowcount
            if retried:
                audit.append(db, "dead_letter_requeued", {"job_id": job_id}, now)
            return bool(retried)

    def audit_pack(self):
        with closing(self.connect()) as db:
            return audit.pack(db)

    def reset_demo(self):
        with self.transaction() as db:
            for table in (
                "partner_receipts", "partner_status", "remediation_jobs", "policy_decisions",
                "consent_revocations", "data_flow_registry", "drift_alerts", "endpoint_categories",
                "endpoint_baselines", "observations", "audit_chain",
            ):
                db.execute(f"DELETE FROM {table}")
