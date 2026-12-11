# SEC450 testing interface (Team 102, Pod C)

This is our implementation of the course's cross-team testing interface, **version 0.4.2**. Both services run in the `api` container (`sec450/api/testing.py`) and are reached through the Cloudflare tunnel:

| Service | Base URL | Endpoints |
|---|---|---|
| System | `https://seclog.redinbo.win/system` (the bare `https://seclog.redinbo.win` also works) | `POST /test/setup`, `GET /test/report`, plus the SEC450 query API (`/health`, `/v1/...`) |
| Tester | `https://seclog.redinbo.win/tester` | `POST /test/setup`, `POST /test/run`, `GET /test/report` |

The registered system base URL is `https://seclog.redinbo.win/system`, beside the tester at `/tester`. Every system endpoint is served both there and at the bare `https://seclog.redinbo.win`. Through that alias, `/v1` requests are authenticated, rate-limited and audited exactly as usual, and the tester treats both forms of the URL as this deployment. `GET /test` on any base URL lists the endpoints and the interface version.

**OpenAPI descriptions:** `GET /test/openapi.json` (system: the `/test` endpoints and the query API) and `GET /tester/test/openapi.json` (tester). The sources are [`sec450/api/openapi/system.yaml`](../sec450/api/openapi/system.yaml) and [`tester.yaml`](../sec450/api/openapi/tester.yaml).

## Registry row

| Field | Value |
|---|---|
| System base URL | `https://seclog.redinbo.win/system` |
| Tester base URL | `https://seclog.redinbo.win/tester` |
| Intra-pod specification URL | https://github.com/dredinbo15/SEC450/blob/main/docs/testing-interface.md |
| Access / run notes | No credentials for `/test`. Max times: tester setup 30 s, tester run 120 s (including target setup, project calls and coverage retrieval), system setup 5 s. One session at a time. |

## Access

**No credentials are needed for any `/test` endpoint.**
- System setup only registers the session. It never deletes collected logs, because raw lines are immutable and hash-chained (REQ-08).
- When the tester targets this system, it creates a read-only API key for that run and revokes it when the run ends. Its `/v1` calls are therefore authenticated, rate limited and audited like any client's (REQ-09).
- The SEC450 query API itself (`/v1/...`) needs `Authorization: Bearer <key>`. Keys are issued by Team 102 on request.

## Errors

Every error from a `/test` endpoint is JSON `{"message": "...", "source": "tester" | "system" | "communication" | "unknown"}`.

| Status | When |
|---|---|
| `400` | Invalid request (bad body, missing `session_id`, a target that isn't a public `https://` host). An invalid run request does not use up the session. |
| `404` | Unknown session. |
| `409` | Reused session ID on system setup; a second or concurrent tester run, including after an abort; a tester report asked for before the suite ended. |
| `500` | The tester aborted (`tester`); the target couldn't be reached or timed out during setup (`communication`); the target answered setup without confirming the session (`system`). |
| target's status | The target's setup returned an error. Tester setup returns it with the **same status, message and source**. |

## System

- **`POST /test/setup`** with `{"session_id": "<1-128 chars>", "setup": {}}`
  - Returns `201 {"session_id": ...}` once the session is registered (synchronously, so the report never answers `409` for "still preparing").
  - A reused ID gets `409`. A missing or invalid body gets `400`.
  - Data is not reset: the lab's traffic generator keeps producing logs and attacks continuously, and the checks read the live data. Sessions share that data and only read it, so they can't interfere with each other.
- **`GET /test/report?session_id=...`**
  - Returns `200 {"session_id", "coverage": {"code": {"covered": null, "total": null, "basis": "..."}}}`. Line coverage is not instrumented in the deployed service; CI runs the pytest suite on every push.
  - A missing ID gets `400`; an unknown ID gets `404`.
  - Sessions are held in memory and are lost if the container restarts.

## Tester

- **`POST /test/setup`** with `{"target_url": "<system base URL>"}`
  - Creates a UUID session and calls the target's `/test/setup` with `{"session_id", "setup": {}}`.
  - Returns `201 {"session_id"}` only after the target confirms the same ID. Otherwise see [Errors](#errors).
  - Targets must be public `https://` hosts; internal and private addresses are refused with `400`.
- **`POST /test/run`** with `{"session_id": ...}`
  - Runs the suite once and returns the complete report with `200`, including failed tests and system errors.
  - Which suite runs depends on the target. Our system and any target that publishes `/v1/events` get [the SEC450 suite](#the-suite). A target at a `/system` base URL whose `GET /openapi.json` lists `/api/v1/incidents` and not `/v1/events` is the pod's incident API (Team 105) and gets [the incident-API suite](#the-incident-api-suite-team-105). The tester reads that document at the start of the run, and the plan is fixed before the first test.
  - The whole run fits in a 100 s budget, under the registered 120 s limit. Each target request gets at most 20 s and never more than what is left of the budget. A test that would start after the budget runs out is reported as `skip`.
  - If the tester aborts, it returns `500` with source `tester` and stores what it has (see below). A second run gets `409`; an unknown ID gets `404`.
- **`GET /test/report?session_id=...`**
  - Returns the stored report (identical to the run response, or the partial report after an abort), or `409` before the suite has ended. It never starts or repeats tests. Reports are kept until the API restarts.

**After an abort** the stored report still lists every planned test exactly once: recorded outcomes are kept, the test the abort prevented is `error` with source `tester`, and the tests after it are `skip`. Coverage counts only the tests that ran, and each `basis` says so.

### The suite

Tests run in this order. Each one is planned before the run starts, so every report lists them all.

| Test IDs | Checks | Criteria | Requirements |
|---|---|---|---|
| `health` | `GET /health` returns `{"status": "ok"}` | | |
| `system-test-report` | the target's `/test/report` returns this session's `coverage.code` with valid counts | | |
| `auth-missing-key`, `auth-wrong-key` | `401` with `WWW-Authenticate: Bearer` and no data | AC-24 | REQ-09 |
| `auth-valid-key` | `200` with an events list and count | AC-24 | REQ-09 |
| `param-*` (8 invalid) | start after end, 31 days + 1 s, malformed timestamp, invalid IP, bad severity, limit 0 and 1001, unknown parameter → `400` with an error body and no data | AC-14 | REQ-05 |
| `param-*` (4 valid) | exactly 31 days, IPv6, limit 1 and 1000 → `200` | AC-14 | REQ-05 |
| `events-collected` | at least one event in the last 24 h (the pipeline is running) | | REQ-01 |
| `collection-gaps-reported` | query responses carry a `collection_gaps` list | | REQ-07 |
| `filter-source-ip`, `clusters-list`, `filter-severity`, `reports-list` | filters return only matching rows | AC-13 | REQ-05 |
| `ai-assessment-advisory` | triaged clusters from the last 7 days carry the label "AI-generated, advisory only", with the AI's recommendation kept apart from the rule severity | | REQ-04 |
| `report-bad-id` | ids `abc` and `0` → `400`; unknown id → `404` | AC-14 | REQ-05 |
| `report-content` | the latest report has every REQ-06 field, its raw log lines and an integrity result | AC-15 | REQ-06, REQ-08 |
| `tls-plain-http-refused`, `tls-1.2-accepted`, `tls-1.3-accepted` | probed on the API port when the tester runs beside the target; `tls-versions` (skip) otherwise | AC-23 | REQ-09 |
| `integrity-chains` | batch and audit hash chains both verify `intact`, including this run's audited requests | AC-21, AC-26 | REQ-08, REQ-09 |

**Outcomes**
- `pass` or `fail` when the response matches the contract or doesn't. An expected project error (a `400` for a bad parameter, say) is a `pass`.
- `error` with `source: system` for a 5xx from the target, `source: communication` for a timeout or connection failure with no response, `source: tester` for a tester bug or an abort.
- `skip` when a check can't apply or wasn't executed. For another team's system the tester holds no API key there, so the `/v1` checks that need one are skipped and the rest still run.

### Coverage

| Measure | Covered / total | Counted when |
|---|---|---|
| `code` | copied from the target's system report | (the target measures it) |
| `component` | the 8 operations of this interface (`/health`, the five `/v1` reads, system setup and system report) | a test reached the operation and got an answer (`pass`, `fail`, or a 5xx `error` from the system) |
| `system` | acceptance criteria AC-01 to AC-30 (README.md) | a test that evaluated it passed or failed |
| `model` | design requirements REQ-01 to REQ-12 (README.md) | a test that evaluated it passed or failed. **Same-team runs only**; omitted when the tester targets another team's system. |

Unavailable measures have `null` counts and a `basis` saying why; never zero.

### Model coverage

`coverage.model` is reported when our tester targets our own system (required from Phase 5). Its basis names the design version (`DESIGN_VERSION` in `sec450/api/testing.py`, currently **2026-12-03**) and links here. The design requirements are REQ-01 to REQ-12 in README.md. The suite evaluates seven of them:

| Requirement | Evaluated by |
|---|---|
| REQ-01 Collection | `events-collected` |
| REQ-02 Requester and destination | — (needs controlled input; covered by AC-02, AC-04, AC-05 in pytest) |
| REQ-03 Detection | — (needs scripted attacks; AC-06, AC-07, AC-28 in pytest) |
| REQ-04 AI triage | `ai-assessment-advisory` |
| REQ-05 Query endpoint | `param-*`, `filter-source-ip`, `clusters-list`, `filter-severity`, `reports-list`, `report-bad-id` |
| REQ-06 Reports | `report-content` |
| REQ-07 Failure handling | `collection-gaps-reported` |
| REQ-08 Integrity | `report-content`, `integrity-chains` |
| REQ-09 API security | `auth-*`, `tls-*`, `integrity-chains` |
| REQ-10 Performance | — (needs 100,000 seeded events; AC-27 in pytest) |
| REQ-11 Accuracy | — (scenario set; AC-28 in pytest) |
| REQ-12 Startup | — (clean-clone start; AC-29, AC-30 manual) |

When a requirement or this mapping changes, update the table, the `reqs` of the affected checks in `Suite._plan`, and `DESIGN_VERSION`.

### The incident-API suite (Team 105)

When the target is Team 105's system (`https://sec450-incident-api.onrender.com/system`), the tester runs the same 59 checks as our pytest suite for their API, `sec450/pod_tests`. Both run the code in [`sec450/pod105/checks.py`](../sec450/pod105/checks.py), so the two can't drift apart (`test_tester_plan_matches_the_pytest_suite` compares them). The checks follow Team 105's own OpenAPI contract (`/openapi.json` and `/test/openapi.json`) and are listed in the [pod_tests README](../sec450/pod_tests/README.md#what-it-checks). Test IDs are the pytest names without `test_`, in kebab case, with the parameter in brackets, for example `create-rejects-invalid[missing-title]`.

**Where the requests go**
- Everything runs in the course session store that tester setup prepared on their `/system/test/setup`. That session ID is the `X-Test-Session-Id` of every `/api/v1` call.
- **One session per suite.** The tester opens no other session. `team102-integration-incident-is-isolated` needs a second, fresh store (and a read of their production API), so it is a `skip` that says so; `pytest sec450/pod_tests` still runs it. Three checks send a session ID that should be refused: a reused one (`409`) and two that are never set up (`404`).
- The pytest suite's request guard is on: nothing other than a GET outside `/system`, no `.../test/reset`, and no `/system/api/...` request without the session header. Writes go only to their isolated stores, so an incident API at any base URL other than `/system` gets the read-only SEC450 suite instead.

**Outcomes**
- `fail` when the answer differs from their contract, with the difference in the message. A response of the wrong shape (a missing key, say) is a `fail` too.
- `error` with source `system` for a 5xx, `communication` for a timeout or a failed connection, `tester` for a tester bug or a refused request.
- Same 100 s budget, and the same 20 s limit on each request, capped by what is left of the budget. Their free-tier host can take about a minute to wake from idle, but tester setup has already woken it before the run starts. If it sleeps anyway, the affected requests time out as `error`/`communication`, and checks that would start after the budget runs out are `skip`.

**Coverage**

| Measure | Covered / total | Basis |
|---|---|---|
| `code` | copied from their `/test/report` (`report-for-known-session`) | they measure it |
| `component` | Team 105's operations answered in this run, out of the 14 in their two OpenAPI documents (as of 2026-12-11). `POST /api/v1/test/reset` is left out because the tester never calls it. | the basis lists the operations answered |
| `system` | `null` / `null` | the pod has not agreed acceptance criteria for the incident API, so there is nothing to count against |
| `model` | omitted | always a cross-team run |

## Check it like the graders do

```sh
curl -s -X POST https://seclog.redinbo.win/tester/test/setup \
     -H 'Content-Type: application/json' -d '{"target_url": "https://seclog.redinbo.win/system"}'
# -> {"session_id": "<id>"}
curl -s -X POST https://seclog.redinbo.win/tester/test/run \
     -H 'Content-Type: application/json' -d '{"session_id": "<id>"}'
curl -s "https://seclog.redinbo.win/tester/test/report?session_id=<id>"
curl -s "https://seclog.redinbo.win/system/test/report?session_id=<id>"
```

Or run the same sequence and its format checks in one step:

```sh
python -m sec450.crosscheck --tester https://seclog.redinbo.win/tester \
       --target https://seclog.redinbo.win/system --same-team --out self-check.json
```

`tests/test_testing_interface.py` replays this sequence in CI. The format rules live in `sec450/api/report_format.py`, shared by the tests and `sec450.crosscheck`.

## Phase 3 cross-team check

Run at least once in each direction with another team in the pod: our tester against their system, and their tester against ours. `sec450.crosscheck` does one direction per call. It falls back to the stored tester report if the run response is lost or is a `500`, and never resends the run. It prints a summary and writes the full record:

```sh
# Ours -> theirs
python -m sec450.crosscheck --tester https://seclog.redinbo.win/tester \
       --target <their system base URL> --cross-team --out crosscheck-102-to-<team>.json
# Theirs -> ours
python -m sec450.crosscheck --tester <their tester base URL> \
       --target https://seclog.redinbo.win/system --cross-team --out crosscheck-<team>-to-102.json
```

Tests don't need to pass for this check; the interface has to work and the reports have to be well formed (`format problems: none`).

| Date | Tester → target | Session | Results (pass / fail / error / skip) | Problems to fix |
|---|---|---|---|---|
| 2026-12-04 01:30 UTC | Team 102 → Team 105 (`https://sec450-incident-api.onrender.com/system`) | `eab322f8-a850-4403-b1a9-82b354223820` | 2 / 2 / 0 / 24; format problems: none ([record](crosscheck/crosscheck-102-to-105.json)) | Team 105: `GET /api/v1/incidents` answers 200 without a key and with a wrong key (no authentication). Both: 24 checks skip because our suite tests the SEC450 log-query API, not Team 105's incident API; the pod needs one shared specification. A first attempt at 01:19 UTC got Team 105's 503 "Course session capacity reached", which our tester passed on unchanged. |
| 2026-12-04 02:06 UTC | Team 105 (`https://sec450-incident-api.onrender.com/tester`) → Team 102 (`https://seclog.redinbo.win/system`) | `e6da31c9-d6e4-4268-b72d-63b8db16086b` | 0 / 4 / 0 / 42; format problems: none ([record](crosscheck/crosscheck-105-to-102.json)) | Both: their suite tests the pod's incident API (`/api/v1/incidents`, `/api/v1/health`), which our system doesn't implement, so its 4 read checks fail (`health.ok`, `list.read-only`, `list.invalid-state`, `get.unknown`). Of the 42 skips, 32 need an isolated reset target for writes, 5 depend on those failed cases and 5 wait on pod fixtures or plans. Their component and system coverage are `null` until the pod approves its inventories. Same shared-specification gap as the other direction. |
| 2026-12-11 22:48 UTC | Team 102 → Team 105 (`https://sec450-incident-api.onrender.com/system`) | `60a02f0b-9ece-4146-a9a9-040ff16cf90e` | 55 / 3 / 0 / 1; format problems: none ([record](crosscheck/crosscheck-102-to-105-2026-12-11.json)) | First run with [the incident-API suite](#the-incident-api-suite-team-105) (b676c94). Team 105: the three known findings fail (`field` `'9'` on malformed JSON, incidents readable without credentials, duplicates not deduplicated). The isolation check is a skip because it needs a second session. Component coverage 14/14; system coverage `null` until the pod agrees acceptance criteria. |
| 2026-12-11 22:40 UTC | Team 102 → Team 102 (`https://seclog.redinbo.win/system`), same-team | `04383a4d-bbb9-40a5-8369-ed75e5121b5f` | 30 / 0 / 0 / 0; format problems: none ([record](crosscheck/crosscheck-102-to-102-2026-12-11.json)) | None. Component 8/8, system 7/30, model 7/12. |
| 2026-12-11 22:42 UTC | Team 105 (`https://sec450-incident-api.onrender.com/tester`) → Team 102 (`https://seclog.redinbo.win/system`) | `c6ea9b4d-8c9c-4e13-a5db-f3de7372827e` | 10 / 0 / 0 / 0; format problems: none ([record](crosscheck/crosscheck-105-to-102-2026-12-11.json)) | None for Team 102. Their suite now checks our SEC450 API (`health.ok`, `auth.*`, `events.*`, `logs.list`, `reports.*`, `integrity.intact`). Code coverage is `null` (not instrumented in our deployed service); their component and system coverage are `null` until the pod approves its inventories. |

Our tester's two 2026-12-11 runs are also in one file, [team102-tester-runs-2026-12-11.json](crosscheck/team102-tester-runs-2026-12-11.json).

The findings sent to Team 105 on 2026-12-04 are in [crosscheck/team105-findings.md](crosscheck/team105-findings.md).

### Team 105 incident-API suite

`pytest sec450/pod_tests -rA` ([README](../sec450/pod_tests/README.md)) checks Team 105's API against their own OpenAPI contract, in their isolated test sessions. Since 2026-12-11 our tester runs the same checks when it targets their system ([the incident-API suite](#the-incident-api-suite-team-105)). Run on 2026-12-04 at 01:31 UTC: **56 passed, 3 failed** ([full output](crosscheck/pod-tests-105-2026-12-04.txt)).

| Failed test | Problem for Team 105 |
|---|---|
| `test_create_malformed_json_400` | Malformed JSON gets 400, but `ErrorResponse.field` is `'9'` (a character position) instead of a field name or null. |
| `test_finding_incidents_readable_without_authentication` | `GET /api/v1/incidents` without credentials returns 200 with every incident (27). |
| `test_finding_duplicate_submissions_accepted` | An identical second submission returns 201 with a new id; their spec says 200 with the existing incident. |

## Logs for the pod

The other pod can pull our log lines with **`GET https://seclog.redinbo.win/v1/logs`**, using a key from Team 102 (`Authorization: Bearer <key>`). Like every `/v1` read, it is rate limited (60 requests per minute per key) and every request is audited.

- **Parameters** (all optional, same rules as `/v1/events`):
  - `start`, `end`: ISO 8601 timestamps with a UTC offset. The defaults are the last 24 h, and the span is at most 31 days.
  - `source_ip`, `user`: filter by client IP or username.
  - `severity`: only lines in a cluster of that severity.
  - `limit`: 1 to 1000, default 100. Results are newest first.
- **Returns** `200 {"query", "count", "collection_gaps", "logs": [...]}`. Each log entry is `{event_id, raw_id, ts, source, host, client_ip, username, text}`.
  - `ts` is the event time in UTC.
  - `source` is `nginx_access`, `nginx_error`, `ssh_auth` or `app`.
  - `text` is the original log line with credentials masked as `[REDACTED]`: passwords, tokens, API keys, cookies, Authorization headers and long opaque strings. Attack strings are kept.
- **Errors:** `400` for an invalid parameter, and `401` for a missing or wrong key.

```sh
curl -H "Authorization: Bearer <key>" \
  "https://seclog.redinbo.win/v1/logs?start=2026-10-30T00:00:00Z&severity=high&limit=500"
```

## What we send to the pod

The collector posts each high and critical report, and optionally each finished medium cluster, to the pod's incident-management API as `POST /api/v1/incidents` with `{title, log, occurredAt, source}` (DD-18; see README, "Posting incidents to the incident-management API"). Each report is sent once, and the returned incident ID is stored.
