"""Append and independently verify a versioned SHA-256 audit chain."""

import hashlib
import hmac
import json
from datetime import datetime, timezone


GENESIS = "0" * 64
SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_chain (
    seq INTEGER PRIMARY KEY,
    event TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    data TEXT NOT NULL,
    previous_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);
"""


class CorruptAudit(ValueError):
    def __init__(self, seq):
        self.seq = seq
        super().__init__("Entry data differs from canonical storage")


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def digest(record):
    return hashlib.sha256(canonical(record).encode("utf-8")).hexdigest()


def append(db, event, data, timestamp=None):
    tail = db.execute("SELECT seq, hash FROM audit_chain ORDER BY seq DESC LIMIT 1").fetchone()
    record = {
        "seq": tail["seq"] + 1 if tail else 1,
        "event": event,
        "timestamp": timestamp if timestamp is not None else utc_now(),
        "data": data,
        "previous_hash": tail["hash"] if tail else GENESIS,
    }
    db.execute(
        "INSERT INTO audit_chain VALUES (?, ?, ?, ?, ?, ?)",
        (record["seq"], record["event"], record["timestamp"], canonical(data),
         record["previous_hash"], digest(record)),
    )


def pack(db):
    rows = [dict(row) for row in db.execute("SELECT * FROM audit_chain ORDER BY seq")]
    for row in rows:
        stored = row["data"]
        try:
            row["data"] = json.loads(stored)
            if canonical(row["data"]) == stored:
                continue
        except (TypeError, ValueError, RecursionError):
            pass
        raise CorruptAudit(row["seq"])
    return {"version": 1, "count": len(rows), "head": rows[-1]["hash"] if rows else GENESIS, "entries": rows}


def verify(value, expected_head=None):
    def invalid(message, seq=None):
        return {"valid": False, "error": message, "seq": seq}

    if not isinstance(value, dict) or type(value.get("version")) is not int or value["version"] != 1:
        return invalid("Unsupported audit pack version")
    entries = value.get("entries")
    count, head = value.get("count"), value.get("head")
    if not isinstance(entries, list) or type(count) is not int or count != len(entries):
        return invalid("Audit entry count does not match")
    previous = GENESIS
    fields = {"seq", "event", "timestamp", "data", "previous_hash", "hash"}
    for seq, entry in enumerate(entries, 1):
        if not isinstance(entry, dict) or set(entry) != fields:
            return invalid("Invalid entry fields", seq)
        if type(entry["seq"]) is not int or entry["seq"] != seq:
            return invalid("Unexpected sequence number", seq)
        if entry["previous_hash"] != previous:
            return invalid("Previous hash does not match", seq)
        if (not isinstance(entry["event"], str) or not isinstance(entry["timestamp"], str)
                or not isinstance(entry["data"], dict)):
            return invalid("Invalid entry values", seq)
        record = {key: item for key, item in entry.items() if key != "hash"}
        try:
            calculated = digest(record)
        except (TypeError, ValueError, RecursionError):
            return invalid("Entry cannot be serialized", seq)
        if entry["hash"] != calculated:
            return invalid("Entry hash does not match", seq)
        previous = calculated
    if head != previous:
        return invalid("Pack head does not match the last entry")
    if expected_head is not None and expected_head.lower() != previous:
        return invalid("Pack head does not match the trusted checkpoint")
    return {"valid": True, "count": count, "head": previous, "checkpoint_checked": expected_head is not None}


def signed_body(key, body):
    return hmac.new(key, b"driftpact:remediation:v1\x00" + body, hashlib.sha256).hexdigest()
