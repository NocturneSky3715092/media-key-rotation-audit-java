# Testing & acceptance

A short, manual acceptance checklist for **media-key-rotation-audit-java**. Everything here is verifiable with a key from https://infrai.cc.

## Setup

```sh
export INFRAI_API_KEY=...
```

## Run

```sh
mvn -q compile exec:java
```

## Acceptance criteria

- [ ] `infrai.account.keys.create(...)` returns an `ok: true` envelope (inspect `data` for the expected fields).
- [ ] `infrai.account.keys.suspected_compromise(...)` returns an `ok: true` envelope (inspect `data` for the expected fields).
- [ ] `infrai.account.keys.rotate(...)` returns an `ok: true` envelope (inspect `data` for the expected fields).
- [ ] `infrai.logs.ingest(...)` returns an `ok: true` envelope (inspect `data` for the expected fields).
- [ ] `infrai.logs.search(...)` returns an `ok: true` envelope (inspect `data` for the expected fields).
- [ ] The program exits 0 and prints the returned identifiers (e.g. `message_id` / `job_id`).
- [ ] Removing `INFRAI_API_KEY` produces a clear auth error (fails loudly, not silently).

If every box checks, the example is working end-to-end.
