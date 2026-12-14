# DriftPact

DriftPact is a local full-stack application for monitoring sensitive API traffic, linking observed data to customers, evaluating consent revocations, and tracking partner remediation. Its built-in dashboard uses synthetic FinTech services.

## Run

Requires Python 3.9 or newer. From the project directory:

```sh
python3 -m driftpact
```

Open [DriftPact](http://127.0.0.1:8080). No package installation, external database, or service credentials are required. Use `--port` if 8080 is occupied. The app, partner fixtures, and unauthenticated dashboard are designed for local synthetic-data use.

## Run the end-to-end demo

1. On **Overview**, select **Generate traffic** to establish baselines and populate customer lineage for Loan, KYC, Insurance, and Analytics.
2. Select **Simulate drift**. Analytics adds a synthetic PAN and the proxy records a new category on its response.
3. Pause **Insurance Partner**. Select **Marketing** and **Revoke consent**. Open **Remediation** to see the Insurance job retry with backoff. Analytics receives delete jobs, and KYC retains the matching categories under the demo legal-hold rule.
4. Restore Insurance from **Overview**. The retry becomes eligible immediately. The fixture acknowledges the original job, and its subsequent API responses omit the deleted category.
5. Open **Audit trail** and select **Verify live chain** or **Export audit pack**. Edit an event in a copy of the exported JSON, then upload it under **Verify a file** to see the failing entry.
6. To repeat the first-seen flow with clean state, start the app with a fresh directory, for example `python3 -m driftpact --state-dir .driftpact/rehearsal`.

The fixtures give KYC, Insurance, and Analytics the same declared purpose so the demo exercises both enforcement outcomes in one revocation. Loan has a separate purpose. Demo retention rules are configurable examples.

## Runtime and storage

- **Traffic inspection** runs in a bounded background queue. Uncompressed JSON up to 256 KiB is eligible for inspection. Larger and compressed response bodies pass through without inspection. The proxy accepts fixed-length request bodies. The first complete inspected JSON sample establishes the baseline per endpoint and direction.
- **Customer lineage** uses a registered synthetic ID or HMAC-SHA256 matches over normalized email, phone, and PAN identifiers. Conflicting matches are left unlinked. Stored observations contain keyed fingerprints and metadata. Arbitrary JSON keys become wildcards and query strings are left out of the database.
- **Consent** evaluates [the JSON policy](driftpact/policy.demo.json) in order. A matching rule can delete, mask, or record a legal hold with an expiry. Revocations persist and newly observed service/category pairs for a revoked purpose are evaluated automatically.
- **Remediation jobs** survive restarts in SQLite. Workers lease each job, use signed HTTP requests with durable idempotency receipts, retry transient failures with exponential backoff, and record exhausted jobs as failed. Failed jobs can be requeued from the dashboard. Job acknowledgments represent actions applied in the synthetic fixtures.
- **Audit entries** use canonical JSON and link each hash to the previous entry. Preserve an exported head separately as a trusted checkpoint if you need to detect replacement of the entire pack or truncation at a valid earlier entry.
- **Local state** defaults to `.driftpact/`. Keep the private HMAC key with its database. Supply `--state-dir PATH` to use another directory and `--policy PATH` to replace the default rules.

The application uses Python's standard library, SQLite with WAL, and a browser UI built with HTML, CSS, and JavaScript.

## Hosted demo on Vercel

The Vercel entry point uses Flask and a dedicated Postgres database. Set
`DATABASE_URL_UNPOOLED`, `DRIFTPACT_HMAC_KEY` (a stable 32-byte key encoded as 64
hexadecimal characters), and `CRON_SECRET` in Vercel. The dashboard opens without a login.
Each browser gets an isolated synthetic workspace that expires after 24 hours.

The hosted build inspects fixture traffic in the request. Its simulated partners share
the function and write durable idempotency receipts in Postgres. Dashboard refreshes
process eligible remediation jobs, and a daily authenticated Vercel cron also processes
jobs when nobody is viewing the dashboard. The local runtime continues to use an
independent worker and signed HTTP calls to its fixture server.

Use **Reset synthetic demo** in the hosted dashboard to clear your workspace's demo
history and start the walkthrough again.

## Verify and benchmark

```sh
python3 -m unittest discover -s tests -v
python3 -m driftpact.benchmark --requests 200
```

The benchmark interleaves direct and proxied requests to the same synthetic endpoint and reports p50, p95, and p99 round-trip latency for each path. The measurement uses one local client.

Audit packs can also be verified offline:

```sh
python3 -m driftpact --verify-pack driftpact-audit.json
python3 -m driftpact --verify-pack driftpact-audit.json --expected-head TRUSTED_HEAD
```

## HTTP endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/health` | Inspect capture queue health |
| GET | `/proxy/{service}/record` | Observe a synthetic partner response |
| POST | `/proxy/loan/record` | Forward and inspect a synthetic JSON request |
| GET | `/api/lineage/{customer_id}` | Read observed category and purpose mappings |
| GET | `/api/drift` | List recent schema drift alerts |
| GET | `/api/dashboard` | Read dashboard state |
| POST | `/api/consents/revoke` | Revoke a purpose with `customer_id` and `purpose` |
| POST | `/api/partners/{service}` | Simulate partner availability using an `online` boolean |
| POST | `/api/jobs/{id}/retry` | Requeue a failed job using an empty JSON object |
| GET | `/api/audit/export` | Download the audit pack |
| GET | `/api/audit/verify` | Verify the stored chain |
| POST | `/api/audit/verify` | Verify a supplied audit pack |
