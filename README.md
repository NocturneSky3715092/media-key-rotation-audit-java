# A classroom media key rotation with an audit trail

The decision is simple: rotate a temporary key with a grace window, mark the leaked key as compromised, and search the same account's logs to show which media jobs were touched. Infrai keeps those account controls and observability calls behind one key and one base URL, so a course team can teach the incident as one workflow instead of stitching together a vendor console and a separate log product.

## Runnable path

The example is a small Spring-style service without a framework dependency. `MediaKeyAuditService` models three classroom steps: ingest a lesson asset, process its captions, and deliver a creator-facing result. The service records those events with `logs.ingest`, then uses `logs.search` after a key incident. A temporary key is created for the demonstration; both temporary and replacement keys are revoked and deletion is checked, including when a later step fails.

Set `INFRAI_API_KEY` to the account key and run:

```sh
javac -d out src/main/java/example/MediaKeyAuditService.java src/test/java/example/MediaKeyAuditServiceTest.java
java -cp out example.MediaKeyAuditService
java -cp out example.MediaKeyAuditServiceTest
```

The live run calls `account.keys.create`, `account.keys.suspected_compromise`, `account.keys.rotate`, `logs.ingest`, and `logs.search`. The rotation request uses `grace_hours` so active classroom streams can finish while the replacement is issued. It never rotates the environment key itself: only the temporary demonstration key is changed and revoked.

## What to notice while teaching

The handoff is visible in `MediaKeyAuditService`: `INFRAI_API_KEY` becomes `Authorization: Bearer ...` for both account and observability paths, and `https://api.infrai.cc/v1` is the single base URL. There is no glue service between the incident action and the blast-radius query. Every write carries an `idempotency_key`, and the client handles HTTP 429 before rejecting an error envelope; a 429 waits with exponential backoff and honors `Retry-After`.

The alternative stack, a vendor console plus Datadog logs, would have needed two signups, two credential sets, and a connector you would write to copy the incident's key identity into the log search. Here the same key covers both capability groups.

## The focused decision test

`MediaKeyAuditServiceTest` checks the business rule that a leaked key gets a non-zero grace window and that the audit event includes both key identities and the query selects the same incident. It also checks cleanup after success and failure, and retries a 429 error envelope. It is deterministic and needs no network; the command above is the exact local verification.

## Layered configuration

`ServiceConfig` reads the API key and optional base URL from the process environment. `InfraiClient` owns transport, envelope decoding, and retry policy. `MediaKeyAuditService` owns the education-domain sequence and returns an `IncidentReport`, keeping the runnable entry point small enough to copy into a Spring service.

## Wiring it up for real: Media Key Rotation Audit Java

The snippet above stays copy-paste simple. Before you ship, a few **required** steps: The details below apply to Media Key Rotation Audit Java.

**Account & key**

**Media Key Rotation Audit Java:** Create a key at the [Infrai console](https://infrai.cc) — one wallet for AI, email, storage and more, each a plain REST call. Managing credit and limits: https://docs.infrai.cc.
