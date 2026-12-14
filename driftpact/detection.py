"""Deterministic detectors and privacy-preserving JSON field paths."""

import hashlib
import hmac
import json
import math
import re
from collections import Counter
from dataclasses import dataclass


PATTERNS = {
    "PAN": re.compile(r"[A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z]", re.ASCII),
    "IFSC": re.compile(r"[A-Z]{4}0[A-Z0-9]{6}", re.ASCII),
    "EMAIL": re.compile(r"[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9-]+(?:\.[A-Z0-9-]+)*\.[A-Z]{2,63}", re.IGNORECASE | re.ASCII),
    "UPI": re.compile(r"[A-Z0-9._-]{2,100}@[A-Z][A-Z0-9-]{1,63}", re.IGNORECASE | re.ASCII),
}
PHONE = re.compile(r"(?:\+91[ -]?)?[6-9][0-9]{9}")
NUMBER = re.compile(r"[0-9](?:[ -]?[0-9]){11,18}")
SECRET = re.compile(r"[A-Za-z0-9_./+=-]{24,256}")
SECRET_FIELDS = {"access_token", "api_key", "authorization", "password", "refresh_token", "secret", "token"}
SAFE_FIELDS = {
    "account", "aadhaar", "applicant", "card", "card_number", "contact",
    "customer", "customer_id", "email", "id_number", "ifsc", "pan", "payment",
    "phone", "profile", "records", "upi", "upi_id", "value",
} | SECRET_FIELDS
IDENTIFIERS = {"EMAIL", "PAN", "PHONE"}

VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


@dataclass(frozen=True)
class Finding:
    field_path: str
    category: str
    fingerprint: str


def verhoeff(digits):
    checksum = 0
    for index, digit in enumerate(reversed(digits)):
        checksum = VERHOEFF_D[checksum][VERHOEFF_P[index % 8][int(digit)]]
    return checksum == 0


def luhn(digits):
    total = 0
    for index, char in enumerate(reversed(digits)):
        digit = int(char)
        if index % 2:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def classify(text, field=""):
    text = text.strip()
    if SECRET.fullmatch(text) and field in SECRET_FIELDS:
        entropy = -sum(
            (count / len(text)) * math.log2(count / len(text))
            for count in Counter(text).values()
        )
        if entropy >= 3.5:
            return "SECRET", text
    for category, pattern in PATTERNS.items():
        candidate = text.upper() if category in {"PAN", "IFSC"} else text.lower()
        if len(candidate) <= 254 and pattern.fullmatch(candidate):
            return category, candidate
    if PHONE.fullmatch(text):
        return "PHONE", text[-10:]
    if NUMBER.fullmatch(text):
        digits = text.replace(" ", "").replace("-", "")
        if len(digits) == 12 and digits[0] >= "2" and verhoeff(digits):
            return "AADHAAR", digits
        if len(digits) >= 13 and len(set(digits)) >= 2 and luhn(digits):
            return "CARD", digits
    return None


def fingerprint(key, category, value):
    message = f"driftpact:v1:{category}:{value}".encode("utf-8")
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def inspect_json(body, key):
    try:
        payload = json.loads(body)
    except (ValueError, RecursionError):
        return None

    findings = set()
    claimed_ids = set()
    pending = [(payload, "$", "")]
    while pending:
        value, path, field = pending.pop()
        if isinstance(value, dict):
            for name, child in value.items():
                safe_name = f".{name}" if name in SAFE_FIELDS else ".*"
                pending.append((child, path + safe_name, name))
        elif isinstance(value, list):
            pending.extend((child, path + "[*]", field) for child in value)
        elif isinstance(value, str) or type(value) is int:
            if field == "customer_id" and isinstance(value, str):
                claimed_ids.add(value)
                continue
            match = classify(str(value), field)
            if match:
                category, normalized = match
                findings.add(Finding(path, category, fingerprint(key, category, normalized)))
    return findings, claimed_ids
