# SEC450 final report: Team 102 draft

Draft written 2026-12-12 from the repository at `43a8a88` (deployed code `b676c94`) and the runs of 2026-12-11. **[TODO]** marks facts the repository doesn't hold: fill them in or correct them before submitting. Links are relative to https://github.com/dredinbo15/SEC450/blob/main/.

---

## Q1.1 Complete-system summary

**Team members, date, identifiers, regulation, system, repository**
- Team members: Brandon Baker, David Redinbo, Kyle Kirkwood, Stephen Corya (Phase 1 report). **[TODO: usernames]**
- Date: 2026-12-12. Team 102, Pod C (pod partner: Team 105, incident-management API).
- Assigned regulation: SEC Cybersecurity Disclosure Rules (Release No. 33-11216): Form 8-K Item 1.05 (17 CFR 249.308) and Regulation S-K Item 106 (17 CFR 229.106), as established in Phase 1.
- System name: SEC450 log analysis and incident reporting system.
- Repository: https://github.com/dredinbo15/SEC450 (branch `main`).

**System purpose, users, and workflows.** SEC450 collects web, SSH and application logs from a lab of Docker servers every 60 s. It stores every raw line unmodified in a SHA-256 hash chain and parses it into a common event schema with the requester and data destination. Four fixed rules flag brute force, 404 scans, injection patterns and large transfers. Flagged clusters of medium or higher severity get an advisory AI assessment from Claude, and high and critical clusters become incident reports. Security analysts use a Streamlit dashboard and the authenticated HTTPS query API to investigate events, clusters and reports. The other pod team and the course graders use the same API (`/v1`) and the course testing interface (`/system`, `/tester`). Every API request is authenticated, rate limited and recorded in a hash-chained audit log.

**Release and specification versions**
- Release: commit `b676c94` (2026-12-11), deployed to the `api` container at 22:40 UTC on 2026-12-11. Later commits up to `43a8a88` change only documentation and test records. No git tag exists **[TODO: optionally tag `b676c94` as `final`]**.
- Our specification: requirements REQ-01 to REQ-12, acceptance criteria AC-01 to AC-30 and design decisions DD-01 to DD-18 in [README.md](README.md), design version 2026-12-03. Interface: course testing interface v0.4.2 plus the SEC450 query API ([sec450/api/openapi/system.yaml](sec450/api/openapi/system.yaml), version 0.4.2).
- Pod: Pod C has not agreed one shared specification. Each team publishes its own API contract (see Q6.1).

**Requirement → status → implementation or validation reference**

| Requirement | Status | Implementation | Validation |
|---|---|---|---|
| REQ-01 Collection every 60 s, parsed to the event schema, UTC | Delivered | `sec450/collector.py`, `sec450/parsers/`, `sec450/worker.py` | AC-01, AC-02, AC-03 (CI) |
| REQ-02 Requester and destination, GeoIP, trusted proxies | Delivered in code; **partial in deployment** | `sec450/parsers/`, `sec450/geoip.py` | AC-02, AC-04, AC-05 (CI, with test GeoIP files). The live host has no GeoLite2 files, so live ASN and country are null (limitation 14). |
| REQ-03 Four configurable rules, flagged within 5 min | Delivered | `sec450/detection.py`, `config.yaml` `detection:` | AC-06, AC-07 (max 59 s), AC-08 (demonstrated 2026-12-04), AC-28 |
| REQ-04 Redacted clusters to the LLM, advisory, fallback "unavailable" | Delivered | `sec450/triage.py`, `sec450/redact.py` | AC-09, AC-10, AC-11 (CI). AC-12 usefulness: 10 of 10 rated reasonable by both raters (Stephen Corya, Kyle Kirkwood, 2026-12-13). |
| REQ-05 HTTPS query endpoint with filters; 400 on bad input | Delivered | `sec450/api/app.py`, `sec450/api/query.py` | AC-13, AC-14 (CI); tester self-run 30/30 |
| REQ-06 Report within 10 min with all fields | Delivered | `sec450/reports.py` | AC-15 (CI); AC-16 readability 12 of 12 (Stephen Corya, 2026-12-13) |
| REQ-07 Quarantine, gaps, clock anomalies | Delivered | `sec450/collector.py`, `sec450/worker.py` | AC-17, AC-18, AC-19 (CI) |
| REQ-08 Immutable raw lines, hash chain, retention | Delivered | `sec450/hashchain.py`, `sec450/verify.py`, `sec450/retention.py`, `sec450/db.py` (update trigger) | AC-20 (signed off), AC-21, AC-22 (CI) |
| REQ-09 TLS 1.2+, hashed keys, 60/min, 401/429, audit log | Delivered | `sec450/api/app.py`, `sec450/api/audit.py`, `sec450/api/ratelimit.py`, `sec450/keys.py` | AC-23, AC-25, AC-26 (CI); AC-24 (signed off) |
| REQ-10 7-day queries p95 ≤ 2 s with 100,000 events | Delivered | indexes in `sec450/db.py`; `sec450/api/query.py` | AC-27: p95 18 ms (in-process, PostgreSQL, 2026-12-04) |
| REQ-11 ≥ 90 % detection, ≤ 10 % false alarms | Delivered (synthetic data) | `sec450/detection.py`; `tests/scenarios.py` | AC-28: 28/28 detected, 0 false alarms, 3 seeds |
| REQ-12 Clean clone starts in < 10 min, one config file | Delivered | `docker-compose.yml`, `config.example.yaml` | AC-29: 291 s on 2026-12-07 (Brandon Baker); AC-30 signed off |

Beyond the requirements: the dashboard (DD-16) is delivered. SIEM push to Wazuh (DD-17) is implemented and tested but turned off in deployment. Incident forwarding to Team 105 (DD-18) is implemented and tested but paused (Q1.2).

---

## Q1.2 Final scope, deviations, and known limitations

**Planned versus delivered scope.** **[TODO: compare with the Phase 2 plan; the plan isn't in the repository.]** Everything in REQ-01 to REQ-12 is delivered, and all 30 acceptance criteria pass. Compared with the original design, the database moved from SQLite to PostgreSQL (DD-06, 2026-11-18). Three integrations were added: the dashboard, the SIEM push and incident forwarding to the pod. The course tester also runs Team 105's incident-API checks (2026-12-11).

**Scope changes reported since Phase 2.** **[TODO: list the changes the team reported to course staff.]** Candidates from the repository history: the PostgreSQL migration (DD-06), the analyst dashboard (DD-16), the SIEM push (DD-17) and incident forwarding (DD-18). These are changes, not incomplete work.

**Gap → affected requirement/workflow → user impact → workaround or remaining work**

| Gap | Affected | User impact | Workaround / remaining work |
|---|---|---|---|
| AI usefulness rated on a small sample | REQ-04 | AC-12 passed (10 of 10), but on 10 explanations of lab attacks rated by two team members; real incidents may differ. The assessment stays advisory (DD-01) | Documented as limitation 24; [ac12-rating-sheet.md](docs/manual-checks/ac12-rating-sheet.md). A larger rating by outside analysts would strengthen it |
| GeoLite2 files missing in deployment | REQ-02 | Live events have null ASN and country | Download GeoLite2-ASN and -Country (MaxMind licence) into `geoip/`; restart the collector |
| Incident forwarding paused | DD-18, pod workflow | Our reports don't reach Team 105's incident API automatically | Team 105's host firewall returns 403 for logs with attack strings; resume with `sec450.incidents skip-backlog` once fixed |
| SIEM push off | DD-17 | No Wazuh alerts | Not used by the team; reports remain available via the API and dashboard |
| No shared pod specification | Pod cross-testing | Each team tests the other against that team's own contract; no common acceptance criteria | Pod agreement needed; our tester reports system coverage `null` against Team 105 |
| Accuracy and latency measured on synthetic or in-process data | REQ-10, REQ-11 | Real traffic may perform worse; network time not included | Documented as limitations 25 to 27 |

All 37 known limitations are in [docs/limitations.md](docs/limitations.md) (updated 2026-12-14).

---

## Q2.1 Completed specification and system models

**Artifact → location/version → purpose**

| Artifact | Location / version | Purpose |
|---|---|---|
| Requirements, acceptance criteria, traceability, design decisions | [README.md](README.md), design version 2026-12-03, commit `43a8a88` | Specification: REQ-01 to REQ-12, AC-01 to AC-30, REQ→AC traceability, DD-01 to DD-18 |
| Domain model | [docs/images/domain_model.jpg](docs/images/domain_model.jpg) (2026-10-13) | Entities and relationships: sources, batches, events, clusters, reports, keys, audit |
| Data model | [docs/images/data_diagram_schema.jpg](docs/images/data_diagram_schema.jpg) (2026-10-13); schema in `sec450/db.py` | Tables and keys of the event store |
| Architecture, deployment topology, dependencies and data flows | [docs/images/architecture-dataflow.svg](docs/images/architecture-dataflow.svg) (2026-12-12, release `b676c94`) | Containers, volumes, networks, external services, data flows and trust boundaries (also the DFD for Q9.1) |
| Deployment configuration | [docker-compose.yml](docker-compose.yml), [config.example.yaml](config.example.yaml) | The running components, their dependencies, health checks and settings |
| Interface model | [sec450/api/openapi/system.yaml](sec450/api/openapi/system.yaml), [tester.yaml](sec450/api/openapi/tester.yaml) (v0.4.2); served at `/test/openapi.json` | Inputs, outputs and status codes of every operation |
| Testing interface and suite | [docs/testing-interface.md](docs/testing-interface.md) | Course interface, test plan, coverage model, requirement→test mapping |
| Behaviour: incident pipeline | README "Running it" and [docs/acceptance.md](docs/acceptance.md) AC-15 | Collect → detect → settle (60 s) → triage → report |
| Fault tree | [docs/images/fault-tree.svg](docs/images/fault-tree.svg) | Q7.2 |

![Architecture, deployment and data flows](docs/images/architecture-dataflow.png)

**Consistency check and supporting references.** The interface model is checked automatically: `test_openapi_descriptions_cover_the_interface` fails if the API serves a `/v1`, `/health` or `/test` route that the OpenAPI document lacks. The data model matches `sec450/db.py`, which creates the schema, and `test_migrate_sqlite.py` compares all 17 tables row by row. The architecture diagram was drawn on 2026-12-12 from `docker-compose.yml` and `docker compose ps` on the live host. The traceability table is checked by hand against the test names in [docs/acceptance.md](docs/acceptance.md).

**Remaining mismatches.**
- The domain and data diagrams date from 2026-10-13 and still show SQLite-era names **[TODO: check them against `sec450/db.py`]**. Since then, tables were added for SIEM delivery, incident delivery and the audit anchor.
- In deployment, the dashboard container runs an image built on 2026-11-01. The dashboard code hasn't changed since then (`git diff 1ef6b27 HEAD -- sec450/dashboard` is empty), so this is not a functional mismatch.

---

## Q2.2 Completed design and engineering records

**Document → location → coverage**

| Document | Location | Coverage |
|---|---|---|
| README | [README.md](README.md) | Build and deploy (`docker compose up`), keys, Cloudflare tunnel, dashboard, SIEM, incident forwarding, backups and restore, SQLite migration, running tests and static checks, requirements, ACs, design decisions (DD-01 to DD-18) |
| Acceptance record | [docs/acceptance.md](docs/acceptance.md) | Per-criterion status, manual procedures, sign-offs, AC-27/28 analysis, migration evidence |
| Known limitations | [docs/limitations.md](docs/limitations.md) | 37 limitations, each tied to a DD, as of 2026-12-11 |
| Testing interface | [docs/testing-interface.md](docs/testing-interface.md) | Endpoints, errors, suites, coverage, cross-team runs |
| SIEM runbook | [docs/siem.md](docs/siem.md) | Wazuh deployment, alert rules, remote access |
| Pod suite | [sec450/pod_tests/README.md](sec450/pod_tests/README.md) | Running the Team 105 checks safely |
| Cross-team records | [docs/crosscheck/](docs/crosscheck/) | Run records and the findings sent to Team 105 |
| CI | [.github/workflows/ci.yml](.github/workflows/ci.yml) | Image build, pytest on PostgreSQL, ruff, mypy, bandit on every push |

**Deploying and monitoring health.**
- Deploy: README "Running it" covers the clean start; redeploy one service with `docker compose up -d --build --no-deps <service>`.
- Liveness: `GET /health` → `{"status":"ok"}`, and `docker compose ps` shows the Compose health checks of postgres, backup, collector, api, dashboard and the lab containers.
- Customer-facing metrics:
  - The API logs one JSON line per request with status, key id and `duration_ms`, plus an `X-Request-ID` returned to the client (`docker compose logs api`).
  - `python -m sec450.usage` counts requests by day, key, path and status from the audit log.
- Internal metrics:
  - Collection gaps and quarantine counts (in query responses and on the dashboard).
  - Triage "unavailable" counts and the daily AI budget.
  - Hash-chain status: `GET /v1/integrity` and `python -m sec450.verify`.
  - Backup age (the backup service turns unhealthy after two missed intervals).
  - Collector batch logs ("batch stored: N lines, M quarantined").

**Updates since Phase 5.** The Phase 5 report (after 2026-11-22) still listed AC-08, the AC-20/AC-24 sign-offs and AC-29 as open. Since then:
- `5c61472`, `b137f72` (2026-12-03/04): AC-08 demonstrated; AC-20, AC-24, AC-27, AC-28, AC-30 signed off; AC-12 and AC-16 materials added.
- `552e65a`: scheduled backups, rate limiting of keyless requests, pruning of audit entries, gaps and clusters.
- `900ff12`: findings sent to Team 105.
- `b850867`: the incident forwarder masks credentials; new `status`, `skip-backlog` and `resend` commands.
- `97f779c`: AC-29 clean-clone start recorded.
- `b676c94`: the tester runs Team 105's incident-API checks; the pod suite moved to `sec450/pod105/checks.py`.
- `4f96e0d` to `6c89ad9`: 2026-12-11 cross-team run records.
- `43a8a88`: limitations brought up to date.
- 2026-12-11: SIEM push turned off in the deployment (Wazuh not used).

**Remaining technical debt → maintenance consequence**

| Debt | Consequence |
|---|---|
| Dependencies pinned with `>=` ranges, no lockfile | A rebuild can pull new major versions and break silently; builds aren't reproducible |
| In-memory rate limiter and test sessions | Reset on every API restart; can't scale past one API process |
| Backups on the same host and volume set | Losing the host loses data and backups together |
| No external uptime monitoring or alerting | An outage of the Cloudflare path or host is noticed only by users |
| Some settings duplicated between Compose and `config.yaml` (limitation 36) | Changing a port or hostname needs edits in several files |
| Hash chain not anchored outside the database (DD-07) | A full-access attacker could rebuild the chain |
| No dependency-vulnerability or secret scanning in CI | Vulnerable dependencies or committed secrets wouldn't be flagged |

---

## Q3.1 Final implementation traceability

**Source / release.** https://github.com/dredinbo15/SEC450, commit `b676c94` (deployed). The image is built from [docker/app.Dockerfile](docker/app.Dockerfile) (Python 3.12) as `sec450-app:local`.

**Core operation → requirement IDs → implementing modules**

| Core operation | Requirements | Modules |
|---|---|---|
| Collect and parse log lines | REQ-01, REQ-02, REQ-07 | `sec450/worker.py` (cycle), `sec450/collector.py`, `sec450/parsers/`, `sec450/geoip.py`, `sec450/timeutil.py` |
| Store immutably with a hash chain | REQ-08 | `sec450/hashchain.py`, `sec450/db.py`, `sec450/verify.py` |
| Detect | REQ-03, REQ-11 | `sec450/detection.py` |
| Redact and triage with the LLM | REQ-04 | `sec450/redact.py`, `sec450/triage.py`, `sec450/mock_llm.py` |
| Generate reports | REQ-06 | `sec450/reports.py` |
| Query API (events, logs, clusters, reports, integrity) | REQ-05, REQ-09, REQ-10 | `sec450/api/app.py`, `sec450/api/query.py`, `sec450/api/audit.py`, `sec450/api/ratelimit.py`, `sec450/keys.py`, `sec450/usage.py` |
| Retention | REQ-08 | `sec450/retention.py` |
| Course testing interface (system and tester) | course interface v0.4.2 | `sec450/api/testing.py`, `sec450/api/report_format.py`, `sec450/pod105/checks.py`, `sec450/crosscheck.py` |
| Dashboard | DD-16 (REQ-05 client) | `sec450/dashboard/` |
| SIEM push, incident forwarding | DD-17, DD-18 | `sec450/siem.py`, `sec450/incidents.py` |

**Major dependencies / versions.** From [requirements.txt](requirements.txt) (minimum versions), as installed in the deployed image:
- Python 3.12.16
- anthropic 2.10.0
- fastapi 0.165.0, with starlette 1.10.0
- uvicorn 0.54.0
- pydantic 2.14.3
- psycopg 3.3.9
- httpx 0.28.1
- geoip2 5.4.0
- streamlit 1.67.0
- PyYAML 6.0.3

Services: PostgreSQL 17.12 (alpine), cloudflared 2024.12.2, Docker Engine 29.9.0, Compose 5.6.0. There is no lockfile (Q2.2). The triage model is `claude-opus-5-5` (`config.yaml`).

**Design choice → engineering record → changes.** DD-06, the database (README, Design decisions). The original choice was one SQLite file in WAL mode, with PostgreSQL named as the fallback. On 2026-11-18 the team moved to PostgreSQL 17, and the live cutover was on 2026-11-19.
- What stayed: timestamps as fixed-width ISO UTC text with the C collation, so the hash chains verify unchanged; advisory locks to serialise writers.
- What was added: a connection pool in the API, and the `migrate_sqlite` tool with row-by-row verification.
- Result: AC-27 p95 moved from 24 ms to 18 ms.

---

## Q3.2 Interface conformance

**Shared interface contract / version.** Our published contract is [system.yaml](sec450/api/openapi/system.yaml) and [tester.yaml](sec450/api/openapi/tester.yaml) (v0.4.2), served at `GET /test/openapi.json` and `GET /tester/test/openapi.json`. The course testing interface is v0.4.2. There is no pod-wide contract (Q1.2).

| Operation | Inputs / outputs | Status / errors | State effects | Evidence | Discrepancy / unverified |
|---|---|---|---|---|---|
| `GET /health` | none → `{"status":"ok"}` | 200 | none | tester `health`; Team 105 `health.ok` | none |
| `GET /v1/events` | start, end (≤ 31 days), source_ip, user, severity, limit 1–1000 → events, count, collection_gaps | 200; 400 bad parameter (no data); 401 + `WWW-Authenticate`; 429 + `Retry-After` | one audit entry per request (all outcomes) | AC-13, AC-14, AC-24, AC-25, AC-26; tester `param-*`, `auth-*`; Team 105 `events.list`, `events.invalid-limit` | none known |
| `GET /v1/logs` | same filters → masked raw lines | 200 / 400 / 401 / 429 | audit entry | `test_api.py`; Team 105 `logs.list` | masking is pattern-based (limitation 22) |
| `GET /v1/clusters` | filters → clusters with rule severity and AI assessment | 200 / 400 / 401 / 429 | audit entry | AC-13; tester `clusters-list`, `filter-severity`, `ai-assessment-advisory` | none |
| `GET /v1/reports` | filters → report list | 200 / 400 / 401 / 429 | audit entry | AC-13, AC-15; tester `reports-list`; Team 105 `reports.list` | none |
| `GET /v1/reports/{id}` | positive integer → report with all REQ-06 fields | 200; 400 (`abc`, `0`); 404 unknown | audit entry | AC-14, AC-15; tester `report-bad-id`, `report-content`; Team 105 `reports.detail`, `reports.invalid-id` | none |
| `GET /v1/integrity` | none → batch and audit chain status | 200 / 401 / 429 | audit entry | AC-21, AC-26; tester `integrity-chains`; Team 105 `integrity.intact` | the check runs over the whole chain on each call (about 1.1 s live, limitation 11 context) |
| `POST /test/setup` (system) | `{session_id, setup}` → `{session_id}` | 201; 400; 409 reused id | registers the session in memory; never deletes logs | `test_system_setup_and_report`; both testers | sessions are lost on restart (limitation 18) |
| `GET /test/report` (system) | `session_id` → coverage.code | 200; 400; 404 | none | same | code coverage `null` (not instrumented) |
| `POST /tester/test/setup` | `{target_url}` → `{session_id}` | 201; 400 (non-public or non-https target); target errors forwarded with the same status, message and source | calls the target's setup | `test_setup_failures_have_the_right_status_and_source`, `test_tester_refuses_internal_targets` | none |
| `POST /tester/test/run` | `{session_id}` → suite report | 200; 400; 404; 409 second run; 500 abort (report stored) | runs once; creates and revokes a key for self-runs | `test_grader_flow_against_own_system`, abort and budget tests; live 2026-12-11 runs | none |
| `GET /tester/test/report` | `session_id` → stored report | 200; 409 before the end; 404 | none | same | reports are lost on restart |

---

## Q4.1 Automated test runner and execution instructions

**Runner location / version.** The course tester is at **https://seclog.redinbo.win/tester**. Source: `sec450/api/testing.py` at `b676c94`, interface v0.4.2. It produces the required output format: every planned test exactly once, outcome pass/fail/error/skip, and coverage code/component/system (model on same-team runs). These rules are checked by `sec450/api/report_format.py`. Supporting runners:
- `python -m sec450.crosscheck`: one grader-style run plus format checks.
- `pytest`: 266 tests, `tests/`.
- `pytest sec450/pod_tests`: the Team 105 checks.

**Prerequisites, setup, and test access**
- The deployed tester needs only `curl` or Python 3.11+ with `httpx`.
- **No credentials are required** for any `/test` or `/tester` endpoint. When the tester targets our system, it creates its own read-only key and revokes it after the run.
- The SEC450 query API (`/v1`) itself needs a key. Graders get one from Team 102 through **[TODO: the course-approved private channel]**. No secret values are in the repository.
- Local tests: Docker, Python 3.11+, `pip install -r requirements-dev.txt`, and a PostgreSQL test server:
  `docker run -d --rm --name sec450-pgtest -p 127.0.0.1:55432:5432 -e POSTGRES_PASSWORD=test --tmpfs /var/lib/postgresql/data postgres:17.12-alpine -c fsync=off`

**Run command and target-URL configuration**
```sh
curl -s -X POST https://seclog.redinbo.win/tester/test/setup -H 'Content-Type: application/json' \
     -d '{"target_url": "https://<target system base URL>"}'          # -> {"session_id": "<id>"}
curl -s -X POST https://seclog.redinbo.win/tester/test/run -H 'Content-Type: application/json' \
     -d '{"session_id": "<id>"}'
curl -s "https://seclog.redinbo.win/tester/test/report?session_id=<id>"
# or, with format checks:
python -m sec450.crosscheck --tester https://seclog.redinbo.win/tester --target <target> --cross-team --out run.json
```
- The target is the `target_url` in the setup body. Our system is `https://seclog.redinbo.win/system`; Team 105's is `https://sec450-incident-api.onrender.com/system`.
- Configuration variables:
  - `SEC450_TEST_DATABASE_URL` (pytest database).
  - `POD105_BASE_URL`, `POD105_PRODUCTION_URL`, `POD105_TIMEOUT`, `POD105_WAKE_SECONDS`, `POD105_SESSION_ID` (pod suite).

**Data preparation/reset, results, format conformance**
- No reset is needed or offered for our system. Raw logs are immutable (REQ-08), and the lab's traffic generator produces fresh traffic and attacks continuously, so the checks read live data.
- Against Team 105, the tester works in the isolated session store its setup created (`X-Test-Session-Id`). It never calls their reset endpoint.
- Results: the run response and `GET /tester/test/report` return `results[]` (test_id, outcome, message, source for errors) and `coverage`. `crosscheck` prints the counts and any format problems; `format problems: none` means the report conforms.

---

## Q4.2 Final functional and system validation

**Acceptance criterion → tests → normal/failure path → level → result**

| AC | Tests (`tests/`) | Normal / failure path | Level | Result |
|---|---|---|---|---|
| AC-01 | `test_req01_collection.py::test_one_cycle_collects_every_source`, `test_interval_bounds` | collect all sources / interval out of range refused | integration | Pass |
| AC-02 | `test_every_field_matches`, `test_fall_back_hour_is_first_occurrence`, `test_parsers.py` | fields parsed / DST and malformed lines | unit | Pass |
| AC-03 | `test_no_loss_or_duplication` | no loss / failed commit retried without duplicates | integration | Pass |
| AC-04 | `test_req02_requester.py::test_requester_and_destination_fields`, `test_lookup` | enrichment / missing GeoIP gives null | integration | Pass |
| AC-05 | `test_forwarded_ip_trust` | trusted proxy / spoofed header ignored | integration | Pass |
| AC-06 | `test_req03_detection.py::test_rule_thresholds_and_windows` (12 cases) | at threshold / one below | integration | Pass |
| AC-07 | `test_detection_latency` (20 runs, max 59 s) | flagged in time | system (real pipeline, simulated clock) | Pass |
| AC-08 | `test_threshold_change_needs_only_config` + live demonstration | change takes effect / — | system (manual) | Pass (2026-12-04) |
| AC-09 | `test_detection_triage.py::test_token_length_boundary`, `test_named_secrets_redacted` | secrets removed / boundary lengths | unit | Pass |
| AC-10 | `test_triage_gating_and_advisory` | medium+ triaged / low not sent; severity unchanged | integration | Pass |
| AC-11 | `test_ac11_llm_failure_path_still_reports` (timeout, HTTP error, bad JSON, missing field) | — / every LLM failure gives "unavailable" and a report | integration | Pass |
| AC-12 | manual: two raters, 10 Claude explanations | explanations rated reasonable / — | inspection (two team members) | Pass, 10 of 10 by both (2026-12-13) |
| AC-13 | `test_api.py::test_filters` | filters return only matches | API | Pass |
| AC-14 | `test_parameter_validation`, `test_ac14_report_by_id_errors` | valid / every invalid parameter → 400, no data | API | Pass |
| AC-15 | `test_thin_slice.py::test_ac15_thin_slice_ssh_bruteforce_to_report`, `test_ac15_medium_done_without_report_high_reported` | brute force → full report / medium gives no report | system (end-to-end thin slice) | Pass |
| AC-16 | manual: who/what/where/when for 3 reports | correct answers / — | inspection (independent reader) | Pass, 12 of 12 (2026-12-13) |
| AC-17 | `test_quarantine_and_health_warning` | — / bad line quarantined, health warns | integration | Pass |
| AC-18 | `test_gap_opens_after_retries_and_closes` | gap closes / source outage after 3 retries | integration | Pass |
| AC-19 | `test_clock_anomaly_boundary` | 5 min ahead not flagged / 5 min + 1 s flagged | integration | Pass |
| AC-20 | `test_raw_line_update_rejected` + inspection | — / UPDATE rejected | integration + inspection | Pass (signed off) |
| AC-21 | `test_tamper_detection`, `test_ac21_verify_command` | intact / edited, deleted, reordered batch found | integration | Pass |
| AC-22 | `test_retention_boundaries` | kept inside / deleted past 30 and 90 days | integration | Pass |
| AC-23 | `test_req09_tls.py::test_tls_enforcement` | TLS 1.2/1.3 accepted / plain HTTP and TLS 1.1 refused | system (real server) | Pass |
| AC-24 | `test_api.py::test_auth` + inspection | valid key / missing, wrong, revoked → 401 | API + inspection | Pass (signed off) |
| AC-25 | `test_rate_limit`, `test_requests_without_a_valid_key_are_rate_limited` | 60 allowed / 61st → 429 | API | Pass |
| AC-26 | `test_audit_chain_and_fail_closed` | every request audited / audit failure → 500, no data | API | Pass |
| AC-27 | `test_req10_performance.py::test_query_performance` | p95 18 ms with 100,800 events | system (in-process) | Pass |
| AC-28 | `test_req11_accuracy.py::test_detection_accuracy` (3 seeds) | 28/28 detected / 0 false alarms on baseline | system (real pipeline, scripted lab) | Pass |
| AC-29 | manual clean clone | started in 291 s | system (manual) | Pass (2026-12-07) |
| AC-30 | inspection | one config file, documented exceptions | inspection | Pass (signed off) |

Assembled-system tests: `test_thin_slice.py` (collect → detect → triage → report → API), AC-07, AC-28 and AC-23 (a real TLS server), and the deployed tester's self-run (30 checks against the live system, below).

**Release / environment / date / command**
- `pytest` on `b676c94`, 2026-12-11.
  - Local: Linux, Python 3.12.3, PostgreSQL 17.12 test container.
  - CI: GitHub Actions `ubuntu-latest`, Python 3.12, PostgreSQL 17.12 service container. Every push from `b676c94` to `43a8a88` passed.
- Live: `python -m sec450.crosscheck --tester https://seclog.redinbo.win/tester --target https://seclog.redinbo.win/system --same-team`, 2026-12-11 22:40 UTC, against the deployed `b676c94`.

**Counts and evidence**
- pytest: **266 passed, 0 failed, 0 skipped** (78 s). CI run for `b676c94`: success.
- Deployed tester self-run: **30 passed, 0 failed, 0 error, 0 skipped**; format problems none ([record](docs/crosscheck/crosscheck-102-to-102-2026-12-11.json)). Coverage: component 8/8, system 7/30, model 7/12.

**Failures, skips, gaps → effect on conclusions**
- No automated failures or skips.
- AC-12 passed on a small sample (10 explanations of lab attacks, two team raters), so it supports AI usefulness in the lab only. No functional behaviour depends on it.
- The live self-run evaluates only 7 of 30 ACs, because the rest need controlled input. Those are covered by pytest, not by the live run.
- AC-27 excludes network time, and AC-28 uses synthetic traffic, so the latency and accuracy conclusions hold for the lab, not for real traffic (limitations 25 to 27).

---

## Q4.3 Regression validation

**Regression suite / earlier behaviour covered.** The full pytest suite (`tests/`, 266 tests) runs in CI on every push and covers every phase:
- collection, parsing and detection (Phase 1–2 thin slice and AC-01 to AC-08);
- triage, reports, failure handling and integrity (AC-09 to AC-22);
- API security and performance (AC-23 to AC-27);
- the Phase 3 testing interface (`test_testing_interface.py`, 40 tests, including a replay of the graders' flow);
- the SQLite → PostgreSQL migration (`test_migrate_sqlite.py`), SIEM push, incident forwarding and the dashboard client.

**Final-release run and evidence.**
- pytest on `b676c94`: 266 passed, 0 failed, 0 skipped. CI (`.github/workflows/ci.yml`) succeeded on `b676c94` and on every later commit.
- The deployed tester's self-run gave 30/30 after the deploy. That is the same as before the release, so the new incident-API suite didn't change our own system's results.

**Failures or gaps / conclusion.** No regression failures. Gaps:
- The live-only behaviours (Cloudflare tunnel, live traffic) are covered only by the self-run and manual checks.
- The dashboard's UI rendering isn't tested; only its API client is.
- The SIEM and incident paths are tested against fakes, not live services.

---

## Q4.4 Static validation

| Tool / check | Scope / configuration | Final-release result | Unresolved findings / limitations |
|---|---|---|---|
| Ruff (lint, import order, bugbear, bandit-style S rules) | `sec450 tests docker`; rules E, W, F, I, B, UP, S; line length 120; S608 and B008 ignored with reasons; asserts allowed in tests ([pyproject.toml](pyproject.toml)) | `All checks passed!` (`b676c94`, local and CI) | Style and common-bug patterns only |
| mypy (types) | `sec450`; Python 3.11 rules, `check_untyped_defs`, pydantic plugin | `Success: no issues found in 45 source files` | `ignore_missing_imports` hides missing stubs; untyped third-party calls aren't checked |
| Bandit (security) | `-r sec450 docker`; excludes `tests`, `sec450/pod_tests`; B608 skipped (SQL built from fixed fragments with placeholders) | No issues | Pattern-based; it doesn't find logic flaws |
| Docker build | `docker compose build` in CI | Success | — |
| OpenAPI conformance | `test_openapi_descriptions_cover_the_interface` | Pass | Checks that routes are present, not response schemas |
| Dependency vulnerability scanning | Not used | — | **Gap**: no pip-audit or Dependabot; `>=` pins make this more important |
| Secret scanning | Not automated; `.env`, `config.yaml`, `secrets/` are gitignored and in `.dockerignore` | — | **Gap**: no automated scanner |
| Frontend/JS checks | Not applicable: the dashboard is Python (Streamlit), there is no JavaScript | — | — |

---

## Q5.1 Final deployment and operation

**Service URL / environment / deployed release**
- System: **https://seclog.redinbo.win/system** (the bare host serves the same API).
- Tester: **https://seclog.redinbo.win/tester**.
- Dashboard: behind Cloudflare Access **[TODO: dashboard hostname]**.
- Environment: one Linux host (kernel 6.8, 4 CPU cores, 7.6 GiB RAM, 233 GB disk) running Docker Engine 29.9.0 and Compose 5.6.0. It is published through Cloudflare Tunnel (cloudflared 2024.12.2) and opens no inbound internet port.
- Deployed release:
  - `api` was built from `b676c94` (image created 2026-12-11 22:31 UTC) and recreated at 22:40:15 UTC.
  - `collector` was built at `b850867` on 2026-12-04 and restarted on 2026-12-11 for the SIEM setting. No collector code changed between `b850867` and `b676c94`.
  - `dashboard` runs an image from 2026-11-01, and the dashboard code is unchanged since then.

**Topology and configuration references**
- [docs/images/architecture-dataflow.svg](docs/images/architecture-dataflow.svg).
- [docker-compose.yml](docker-compose.yml): 12 services, including two cloudflared tunnels; volumes pgdata, pgbackups, certs and the three log volumes; the lab network 172.20.0.0/24.
- [config.example.yaml](config.example.yaml) (the live `config.yaml` is gitignored).
- External dependencies: Cloudflare (DNS, tunnel, Access), Anthropic API (triage), Team 105's API (tester target; forwarding paused).

**Startup or redeployment procedure.**
- Clean start: README "Running it" (`cp config.example.yaml config.yaml`, `cp .env.example .env`, `docker compose up --build -d`, wait until `docker compose ps` shows collector and api healthy).
- Redeploy one service: `docker compose up -d --build --no-deps api`. It is down for about 10 s, so first check `docker compose logs api` for active outside `/test` sessions.
- Config-only change: `docker compose restart collector`.

**Health, diagnostics, and deployment identity**
- Health and diagnostics:
  - `curl https://seclog.redinbo.win/system/health` and `docker compose ps` (health checks).
  - `docker compose logs <service>` (JSON lines with request ids and durations).
  - `python -m sec450.verify` (chains), `python -m sec450.usage` (traffic), and the dashboard.
- Identity evidence: the 2026-12-11 22:40 run proves the deployed API is `b676c94`. In that run against Team 105, the deployed tester ran the 59-check incident suite, which exists only from `b676c94` on. Before the deploy, the same target got the old 28-check plan (2 / 2 / 0 / 24) ([record](docs/crosscheck/crosscheck-102-to-105-2026-12-11.json)). The image creation time (22:31 UTC) matches the commit time (22:31:08 UTC).

---

## Q5.2 Resource-limit inventory

Self-hosted: there is no cloud function platform, so there are no per-function runtime or monthly compute-hour quotas on our side. Container resource limits aren't set (no `mem_limit` or `cpus` in Compose).

| ID | Resource / component | Value / scope | Source | Enforcement / reset |
|---|---|---|---|---|
| L1 | Memory, whole host | 7.6 GiB RAM shared by 12 containers; no per-container limit | `free -h` on host; `docker-compose.yml` | Hard (kernel OOM killer); no reset |
| L2 | Storage, host disk | 233 GB, 191 GB free (14 % used); database 450 MB (550,812 events) on 2026-12-11 | `df -h`; `pg_database_size` | Hard (disk full); no reset |
| L3 | Data retention | events and raw lines 30 days, reports 90 days, audit 1 year, backups newest 7 | `config.yaml` `retention`, `backup` | Hard, by our retention job (hourly) |
| L4 | CPU | 4 cores shared; no per-container limit | `nproc`; Compose | Soft (scheduler contention) |
| L5 | Cloud time per request: Cloudflare proxy | 100 s for the origin to start answering through Cloudflare (HTTP 524) **[TODO: confirm the zone's plan; Free/Pro/Business use 100 s]** | Cloudflare docs, "Connection limits" | Hard, by Cloudflare per request |
| L6 | Tester run time | 100 s suite budget (registered limit 120 s); 20 s per target request | `sec450/api/testing.py` (`SUITE_BUDGET`, `REQUEST_TIMEOUT`); registry row | Hard, by our code; per run |
| L7 | API rate limit | 60 requests/min per key; 60/min per peer without a valid key | `config.yaml` `api.rate_limit_per_minute`; `sec450/config.py` | Hard (429 + Retry-After); rolling minute; resets when the API restarts (in memory) |
| L8 | Query size | span ≤ 31 days; `limit` 1–1000 | `config.yaml` `api` | Hard (400) |
| L9 | LLM API quota (Anthropic) | our budget `triage.max_calls_per_day` = 100; 30 s timeout; 2 retries; ≤ 50 events per call. Anthropic's own rate and spend limits: **unknown** (account tier not recorded) | `config.yaml` `triage`; Anthropic console **[TODO]** | Our budget: hard, resets at 00:00 UTC. Provider limits: unknown |
| L10 | Database connections | PostgreSQL `max_connections` = 100; the API uses one psycopg pool | `SHOW max_connections`; `sec450/api/app.py` | Hard (connection refused) |
| L11 | Bandwidth / upload | No ISP cap known (**unknown**); Cloudflare request body limit 100 MB on Free/Pro **[TODO: confirm plan]** | Cloudflare docs | Hard (413) by Cloudflare |
| L12 | External: Team 105 host (Render free tier) | sleeps after 15 min idle, about 1 min to wake; 750 free instance hours per workspace per month; their course session capacity (value unknown; reached 2026-11-22 to 2026-12-04) | Render docs "Free instances"; our observations | Hard, by Render (monthly reset) and by Team 105's code (no reset; sessions kept) |

Not applicable: per-function runtime and monthly compute-hour quotas on our side (no serverless platform; the host runs always-on containers).

---

## Q5.3 Behavior at each limit and supporting evidence

**L1 Memory**
- Expected behaviour: the kernel OOM-kills the largest process, usually postgres, streamlit or the api.
- Can it continue under the current configuration? Yes after recovery: Docker restarts the killed container (`restart: unless-stopped`). There is no extra charge.
- Effects: requests in flight fail (connection reset or 502/524 through Cloudflare). A collector killed mid-cycle loses no data: it commits per batch and resumes from stored cursors (AC-03).
- Evidence and setup: analysis plus AC-03 (`test_no_loss_or_duplication` simulates a failed commit). Not exercised on the host, because a memory-pressure experiment would disturb the live service the graders use.
- Conclusion and limits: recovery depends on Docker's restart policy. The OOM itself is unverified.

**L2 Disk**
- Expected behaviour: PostgreSQL can't write WAL, so collector batches fail and are retried, and every `/v1` request fails closed with 500 "audit log unavailable", because the audit insert fails (DD-12).
- Can it continue under the current configuration? No, not until space is freed.
- Effects: logs keep accumulating in the lab volumes until space is freed. Lines are lost only if a source rotates twice in that time (limitation 7). Stored data is intact.
- Evidence: AC-26 (`test_audit_chain_and_fail_closed` makes the audit write fail and checks for 500 with no data), plus analysis. The disk itself was not exercised.
- Conclusion and limits: at 14 % used and about 450 MB of data, with 30-day retention, the boundary is distant. There is no free-space alert (FMEA F3).

**L3 Retention**
- Expected behaviour: data past its age is deleted hourly; the hash-chain anchor moves (DD-08) and each deletion is recorded.
- Can it continue? Yes.
- Effects: queries for older periods return nothing.
- Evidence: measurement, AC-22 (`test_retention_boundaries` checks the exact boundary on each side), `test_audit_retention_moves_the_audit_anchor`, and the live log "retention deleted batches up to 48703" (2026-12-11 23:50 UTC).

**L4 CPU**
- Expected behaviour: everything slows; collection cycles and queries take longer.
- Can it continue? Yes.
- Evidence: AC-27 measured p95 18 ms in-process with 100,800 events on this host; AC-07 max latency 59 s against a 300 s limit. Saturation was not exercised.
- Conclusion: there is large headroom on both measures.

**L5 Cloudflare 100 s**
- Expected behaviour: if the origin hasn't answered within 100 s, the client gets HTTP 524 from Cloudflare while the API may still finish.
- Can it continue? Yes. Our longest operation, the tester run, is capped at 100 s by L6, and each request at 20 s.
- Effects: a lost run response doesn't lose the report: it is stored, and `GET /tester/test/report` returns it (`sec450.crosscheck` falls back to it).
- Evidence: documentation (Cloudflare) and configuration. Not exercised: the tester's own budget keeps runs under it. The longest live run, against Team 105, took about 12 s.

**L6 Tester budget**
- Expected behaviour: a test that would start after 100 s is reported as `skip` with "time budget ran out", and the report stays well formed.
- Can it continue? Yes.
- Evidence: measurement, `test_time_budget_skips_the_rest_instead_of_overrunning` and `test_incident_suite_keeps_the_time_budget` (simulated clock).

**L7 Rate limit**
- Expected behaviour: the 61st request in a minute gets 429 with `Retry-After` and no data; the request is still audited.
- Can it continue? Yes; the client waits.
- Evidence: measurement, AC-25 (`test_rate_limit`) and `test_requests_without_a_valid_key_are_rate_limited`.
- Limits: behind Cloudflare, all keyless clients share one peer bucket (limitation 17).

**L8 Query size**
- Expected behaviour: 400 with an error body and no partial data.
- Evidence: measurement, AC-14 and the live tester's `param-span-31-days-plus-1s` and `param-limit-1001` (pass on 2026-12-11).

**L9 LLM budget and timeouts**
- Expected behaviour: past 100 calls in a UTC day, clusters are still reported, with the AI assessment "unavailable" ("daily AI limit reached"); on a timeout, after 2 retries, the same.
- Can it continue? Yes. Anthropic charges per call, so the budget caps cost.
- Evidence: measurement, `test_daily_ai_limit_skips_later_clusters_until_next_utc_day`, `test_daily_ai_limit_counts_a_cluster_once` and AC-11.
- Not verified: Anthropic's own limits (unknown values), which would also show as "unavailable".

**L10 Database connections**
- Expected behaviour: new connections are refused, so API requests that need one fail with 500 and collector cycles retry.
- Evidence: configuration and analysis only. Normal use holds a few connections (one API pool, the collector, backup, dashboard via the API). Not exercised.

**L11 Bandwidth / request size**
- Expected behaviour: Cloudflare answers 413 for bodies over its limit.
- Evidence: documentation only. Our API takes no request bodies on `/v1`; `/test` bodies are a few hundred bytes. Not exercised and not expected.

**L12 Team 105 host**
- Expected behaviour: the first request after 15 min idle can take about a minute. Tester setup (20 s per request) may then fail with 500, source `communication`, and a retry succeeds. When their session capacity is reached, setup returns 503, which our tester passes on unchanged.
- Can it continue? Yes on our side; their capacity needs Team 105.
- Evidence: observation. The 503 "Course session capacity reached" was seen 2026-11-22 to 2026-12-04 (Phase 3 record, 2026-12-04 01:19 UTC). Successful setups on 2026-12-11 (22:40 and 22:48) were 201.

---

## Q6.1 Shared contract and cross-team execution

**Pod teams / agreed specification version.** Pod C has two teams:
- Team 102 (this system, SEC450 log analysis): API contract `system.yaml` v0.4.2.
- Team 105 (incident-management API): their OpenAPI incident API 1.0.0 and test interface 0.1.0, as published at `/system/openapi.json` and `/system/test/openapi.json` on 2026-12-11.

The pod hasn't agreed one shared specification. Both teams implement course testing interface v0.4.2. **[TODO: confirm with Team 105.]**

| Suite (owner / version) | Service (team / release) | Date (UTC) | Pass / fail / error / skip | Evidence |
|---|---|---|---|---|
| Team 102 tester, `b676c94` | Team 102, `b676c94` | 2026-12-11 22:40 | 30 / 0 / 0 / 0 | [crosscheck-102-to-102-2026-12-11.json](docs/crosscheck/crosscheck-102-to-102-2026-12-11.json) |
| Team 102 tester, `b676c94` | Team 105, API 1.0.0 (deployed 2026-12-11) | 2026-12-11 22:48 | 55 / 3 / 0 / 1 | [crosscheck-102-to-105-2026-12-11.json](docs/crosscheck/crosscheck-102-to-105-2026-12-11.json) |
| Team 105 tester (their deployed version, 10 cases) | Team 102, `b676c94` | 2026-12-11 22:42 | 10 / 0 / 0 / 0 | [crosscheck-105-to-102-2026-12-11.json](docs/crosscheck/crosscheck-105-to-102-2026-12-11.json) |
| Team 105 tester (their deployed version) | Team 105, API 1.0.0 | 2026-12-12 17:47 | 41 / 0 / 0 / 5 (coverage code 225/1106, component 7/7, system 23/32, model 7/9); format problems none. Run by Team 102 through their public tester; the 5 skips are their own (shared fixtures, classification labels, CLOSED state, induced 5xx, disclosure quality) | [crosscheck-105-to-105-2026-12-12.json](docs/crosscheck/crosscheck-105-to-105-2026-12-12.json) |
| Earlier: Team 102 tester (pre-`b676c94`) | Team 105 | 2026-12-04 01:30 | 2 / 2 / 0 / 24 | [crosscheck-102-to-105.json](docs/crosscheck/crosscheck-102-to-105.json) |
| Earlier: Team 105 tester | Team 102 | 2026-12-04 02:06 | 0 / 4 / 0 / 42 | [crosscheck-105-to-102.json](docs/crosscheck/crosscheck-105-to-102.json) |
| Team 102 pytest pod suite (59 tests) | Team 105 | 2026-12-04 01:31 | 56 / 3 / 0 / 0 | [pod-tests-105-2026-12-04.txt](docs/crosscheck/pod-tests-105-2026-12-04.txt) |

Execution instructions: Q4.1.

---

## Q6.2 Cross-team findings and disposition

| Finding | Contract clause | Cause | Disposition | Retest evidence |
|---|---|---|---|---|
| F1 Team 105 API has no authentication; `GET /api/v1/incidents` returns all incidents | Their OpenAPI declares no security scheme. Our requirement that incident data be access-controlled (REQ-09 analogue) is not a pod clause: **specification gap** | Implementation (and specification) | Reported 2026-12-04; not fixed | 2026-12-11 22:48: `finding-incidents-readable-without-authentication` fail (26 incidents) |
| F2 Identical resubmission creates a new incident | Their spec: `POST /api/v1/incidents` 200 "Existing Team 102 report incident" | Implementation | Reported; not fixed | 2026-12-11: `finding-duplicate-submissions-accepted` fail (201, new id) |
| F3 `ErrorResponse.field` = `'9'` on malformed JSON | Their `ErrorResponse.field` names the request field | Implementation | Reported; not fixed | 2026-12-11: `create-malformed-json-400` fail |
| F4 Course session capacity exhausted (503 on setup) | Course interface: system setup returns 201 for a new id | Implementation and operations (sessions never deleted); our first pod-suite version contributed by opening about 40 sessions | Capacity restored by 2026-12-11. Our suite now opens ≤ 2 sessions and our tester 1 | Setups 201 on 2026-12-11 |
| F5 Host firewall returns HTML 403 for logs with attack strings | Their spec: `POST /api/v1/incidents` 201 or JSON `ErrorResponse` | Implementation / hosting | Reported; our forwarding paused (DD-18) | Not retested: we don't send attack payloads to their API |
| F6 Headerless `/system/api` request goes to the newest session | Course interface session isolation | Implementation | Reported; our checks always send `X-Test-Session-Id` (guarded) | Not retested |
| F7 Public reset endpoint in production | — (security) | Implementation | Reported; never called | Not retested |
| F8 Each suite tested a different API (Phase 3: our tester 24 skips, theirs 42 skips) | No shared pod specification | **Specification ambiguity** | Fixed on both sides: their tester now tests our SEC450 API; our tester runs our 59 checks of their contract (`b676c94`) | 2026-12-11: 10/10 (theirs → ours), 55/3/1 (ours → theirs) |

**Remaining interoperability limits**
- No shared contract or pod acceptance criteria, so system coverage is `null` in both directions.
- Incident forwarding is paused (F5).
- Our isolation check against Team 105 is skipped in the tester (one session per suite), though the pytest suite runs it.
- Their tester covers 10 of our operations' cases with component and system coverage `null`, pending pod inventories.

---

## Q7.1 Failure mode and effects analysis (FMEA)

**Scope / model references / exclusions.** The scope is the deployed system in [architecture-dataflow.svg](docs/images/architecture-dataflow.svg) and its core workflows: collect → detect → triage → report, and authenticated queries through Cloudflare. Excluded:
- The SIEM push (turned off) and incident forwarding (paused): not in a running workflow.
- The lab servers' own failures: they are synthetic sources, and their outage is handled as a collection gap (F2).
- Cloudflare's internal redundancy: outside our control, treated as one dependency.

| # | Component / dependency | Failure mode | System / user effect | Detection | Existing / proposed mitigation |
|---|---|---|---|---|---|
| F1 | Anthropic API | Timeout, outage, provider limit or our daily budget reached | Triage "unavailable"; reports still produced without the AI assessment | Cluster/report field `ai_assessment` unavailable; collector warning logs; dashboard flags "triage unavailable" | Existing: 30 s timeout, 2 retries, daily cap, rules decide severity (DD-01) |
| F2 | Collector or a log source | Collector stalls or crashes; a source is unreachable | Detection and reports stop or lag; attacks go unflagged until it recovers | Collection gaps recorded after 3 retries (REQ-07) and shown in queries; collector health check; Docker restart | Existing: gap records, health check, restart policy, cursors (no loss on restart). Proposed: alert when no batch for 5 min |
| F3 | PostgreSQL / host disk | Disk full, DB down, or corruption | `/v1` fails closed (500); collection retries; with a host loss, data and backups are lost together | Postgres health check; API 500s; no free-space alert | Existing: retention, 7-backup rotation, fail-closed audit. Proposed: disk-space warning in `/health` (Q7.3); off-host backup copies |
| F4 | Cloudflare tunnel / edge / DNS | Tunnel container down, credentials invalid, edge outage | Outside clients and graders can't reach the API or tester; internal operation continues | None automatic: cloudflared has no health check; noticed by users | Existing: restart policy. Proposed: external uptime probe on `/system/health` |
| F5 | API container | Crash, OOM, redeploy | About 10 s unavailability; in-memory rate limits and test sessions reset | API health check; Docker restart | Existing: restart policy, stored tester reports. Proposed: persist test sessions |
| F6 | Hash chain / stored data | Tampering or silent corruption | Integrity claim false until checked | `/v1/integrity`, `sec450.verify`, reports' integrity field | Existing: SHA-256 chain, update trigger (DD-07). Proposed: periodic external anchor |

**Severity / occurrence / detectability → basis or uncertainty**
- **F1:** severity low (the AI is advisory); occurrence high (measured: 796 of 3,488 finished medium-or-higher clusters stored since 2026-10-14 have no AI assessment, mostly because the daily budget was set as low as 1 call); detectability high (explicit status).
- **F2:** severity high (missed detection is the core failure); occurrence low (cursors and restarts, no observed stall); detectability medium (gaps are recorded per source, but a stalled collector doesn't record its own gap; only the health check shows it).
- **F3:** severity high; occurrence low (14 % disk used, 30-day retention); detectability medium-low (no disk alert). There is uncertainty in growth rate under heavy attack traffic.
- **F4:** severity high for graders and pod clients; occurrence low-medium (external dependency, single route); detectability low (nothing monitors it from outside).
- **F5:** severity medium; occurrence medium (each deploy); detectability high.
- **F6:** severity high; occurrence very low; detectability high when checked, but only on demand.

**Priority failure modes.**
1. F4: high severity and the worst detectability. A grader-visible outage could go unnoticed for hours.
2. F3: high severity, and a host or disk failure is shared by every component (the fault tree's shared dependency), with backups on the same host.
3. F2: silent loss of the core detection function.

---

## Q7.2 Fault-tree analysis (FTA)

**Representative request and successful completion.** An authenticated `GET https://seclog.redinbo.win/v1/events?start=<now-7d>&end=<now>` by a client with a valid key, valid parameters and under its rate limit. Success means HTTP 200 with the matching events and `collection_gaps`, and an audit entry written for the request.

**N and its reference.** N = 2 s. REQ-10 requires 7-day queries to return within 2 s at the 95th percentile with up to 100,000 events.

**Fault tree.** [docs/images/fault-tree.svg](docs/images/fault-tree.svg) (PNG: [fault-tree.png](docs/images/fault-tree.png), attach it to the form). Top event: no 200 within 2 s. OR gate over:
- **G1 Request never reaches the api** (OR): Cloudflare edge or DNS outage; cloudflared tunnel down; origin TLS verification fails (certs volume). The recovery condition "no alternate route" always holds for outside clients, because direct port 443 is LAN only.
- **G2 api cannot serve** (AND): api process unavailable (crash or OOM, or redeploy/restart), AND the restart policy doesn't restore it within 2 s (always true: a restart takes about 10 s).
- **G3 Database can't answer in time** (OR): postgres down or restarting; slow query over 2 s; CPU or IO starvation from the collector or triage.
- **G4 Audit write fails → fail closed with 500** (OR): audit advisory-lock contention; DB read-only or insert error.
- **G5 Valid request refused** (OR): rate-limit bucket reset or shared (429); key revoked or mistyped (401).
- **Shared dependency:** the single host (power, OS, Docker, network, disk) feeds G1, G2, G3 and G4.

![Fault tree](docs/images/fault-tree.png)

**Main assumptions, recovery mechanisms and shared dependencies.**
- The client behaves correctly; G5 covers a valid client being refused.
- AC-27 measured p95 18 ms in-process, so network and Cloudflare time dominate the 2 s.
- Docker's `restart: unless-stopped` is the only automatic recovery. It is too slow to save a single request, so it reduces outage duration, not this top event's probability.
- Reads are concurrent in PostgreSQL. Only writes take advisory locks, and the audit insert has its own lock, separate from the collector's.
- Outside clients have exactly one route: there is no redundancy at G1.
- Not on this path, and excluded: triage, SIEM and incident forwarding.

---

## Q7.3 Reliability decision and validation

**Failure path / effect / FMEA link.** The path is the shared dependency, the host disk filling, into G3/G4. PostgreSQL can't write, the audit insert fails, and every `/v1` request fails closed with 500; collection stops too. This is FMEA F3. It is inadequately controlled: retention bounds normal growth, but nothing warns before the boundary, and backups share the disk.

**Mitigation / mechanism / assumptions / tradeoffs.** Add a free-space check to the collector's cycle and to `GET /health`:
- When free space on the data volume drops below a configured threshold (for example 10 % or 5 GB), `/health` returns `{"status": "degraded", "disk_free_bytes": ...}`, the collector logs a warning every cycle, and the dashboard shows an alert.
- Optionally, retention runs early and deletes the oldest backup beyond the newest 3.

Assumptions: growth is gradual (logs grow per batch), so a warning gives operators hours to days. Tradeoffs:
- A degraded `/health` may make Cloudflare or graders see "not ok" while the service still works. A separate `disk` field avoids changing `status`.
- Early deletion trades retention (REQ-08's 30/90 days) for availability, so it should stay opt-in.

**Implementation status / validation.** **Not implemented; untested proposal.** It would be validated by a reduced-limit experiment: run postgres on a small tmpfs or loop volume (for example 200 MB), drive collection with `tests/scenarios.py`, and check three things:
1. The warning appears before the first failed write.
2. `/health` reports degraded at the threshold.
3. After space is freed, collection resumes with no lost lines (AC-03).

A unit test with a mocked `shutil.disk_usage` would cover the threshold logic in CI.

---

## Q8.1 Regulatory compliance evidence

**Established obligations / references.** Phase 1 established the SEC Cybersecurity Disclosure Rules (Release No. 33-11216): Form 8-K Item 1.05 (17 CFR 249.308) and Regulation S-K Item 106 (17 CFR 229.106). The team's Q8.1 in the Phase Reports doc is the version to submit; this table is a cross-check. Our requirements cite their supporting control sources in README "Requirements": NIST SP 800-53 Rev. 5 (AU-2, AU-3, AU-5 to AU-9, AU-11, AU-12, SI-4, IA-2, AC-3, SC-8, SA-9), NIST SP 800-92, NIST SP 800-61 Rev. 3, NIST SP 800-52 Rev. 2, and FIPS 180-4.

| Obligation and provision | Requirement | Controls / design decisions | Evidence | Status |
|---|---|---|---|---|
| Detect incidents and determine materiality without unreasonable delay (Form 8-K Item 1.05, Instruction 1) | REQ-03, REQ-06 | Four rules flag within 5 min; reports within 10 min with timeline, requester and destination; triage advisory (DD-01) | AC-07 (max 59 s), AC-15, AC-28 | Supported (detection and reporting); the materiality decision itself is Team 105's workflow |
| Escalate incidents to those deciding materiality (disclosure controls; Exchange Act Rule 13a-15) | DD-18 | Reports forwarded to the incident API as `CreateIncident` | `test_incidents.py`; DD-18 | **Partial**: forwarding paused since 2026-10-18 (their host firewall); reports are available via `/v1/reports` and the dashboard |
| Disclose material incidents within four business days (Item 1.05(a)) | — (Team 105) | Our reports supply the facts (timeline, affected systems, data destination) | Report fields, AC-15 | Supported as evidence supplier; disclosure is out of our scope |
| Describe processes to assess, identify and manage cybersecurity risks (Reg S-K Item 106(b)) | REQ-01 to REQ-09 | Logging, detection, integrity, access control and audit are documented processes | README, `docs/acceptance.md`, `docs/limitations.md` | Supported |
| Keep accurate, tamper-evident records supporting disclosures (NIST AU-9(3), AU-11) | REQ-08 | Immutable raw lines (trigger), SHA-256 chain (DD-07), retention 30/90 days with logged deletions (DD-08) | AC-20, AC-21, AC-22 | Supported, with limitation: the chain isn't anchored externally (DD-07) |
| Protect incident data from unauthorized access (NIST AC-3, IA-2, SC-8) | REQ-09 | TLS 1.2+, hashed keys, rate limit, fail-closed audit (DD-11, DD-12); credential masking in `/v1/logs` and the LLM | AC-09, AC-23 to AC-26 | Supported in our system; the pod partner's API has no authentication (Q6.2 F1) |

**Remaining gaps and consequences.**
- Incident forwarding is paused, so escalation into the disclosure workflow depends on a person reading our reports, which delays the materiality determination.
- The pod partner's lack of authentication would expose any incident we forward. That is one reason forwarding stays off.
- The usefulness of the AI assessment decision-makers receive was rated only by two team members on lab data (AC-12, 10 of 10), not by outside analysts. Report readability passed AC-16.

---

## Q9.1 Threat model and security controls

**Final data-flow diagram.** See Q2.1: [docs/images/architecture-dataflow.svg](docs/images/architecture-dataflow.svg). It has trust boundaries TB0 (internet), TB1 (host), TB2 (lab network) and TB3 (core).

**Assets, entry points, trust boundaries, attacker capabilities**
- **Assets:**
  - raw log lines and events, which contain IPs, usernames and attack strings;
  - reports and clusters;
  - API keys (hashes) and the Anthropic API key (`.env`);
  - the hash chains and audit log;
  - service availability;
  - the Cloudflare tunnel credentials.
- **Entry points:**
  - `https://seclog.redinbo.win` `/v1/*` (keyed), `/system/test/*` and `/tester/test/*` (no credentials);
  - the dashboard behind Cloudflare Access;
  - log content written by lab clients, which an attacker controls;
  - the LLM response;
  - host port 443 on the LAN.
- **Attacker capabilities assumed:**
  - Any internet user can send arbitrary HTTPS requests and can control log content by attacking the lab.
  - A pod member holds a valid key.
  - We do not defend against a host administrator or a compromised Cloudflare account.

**Threat → asset and path → requirement → control or gap → rationale**

| Threat | Asset / path | Requirement | Control or gap | Rationale / assumptions |
|---|---|---|---|---|
| T1 Stolen or guessed key used to read logs | logs, reports / `/v1` (TB0→TB3) | REQ-09 | Random keys stored as SHA-256 hashes (DD-11), revocation, 60/min limit, full audit | Guessing is infeasible; a stolen key is limited and traceable. **Gap**: keys never expire and are all-or-nothing |
| T2 Request flooding / brute force | availability / `/v1` | REQ-09 | Per-key and per-peer 429; Cloudflare edge | **Gap**: keyless clients share one bucket behind Cloudflare (limitation 17) |
| T3 SQL or parameter injection | database / query parameters | REQ-05 | Strict parameter validation (400), SQL from fixed fragments with placeholders | No user value is formatted into SQL (ruff S608 note) |
| T4 Tampering with stored logs | integrity / database | REQ-08 | Update trigger, SHA-256 chain, `/v1/integrity` | **Gap**: an attacker with full DB access could rebuild the chain (DD-07, accepted) |
| T5 Repudiation of reads | audit log | REQ-09 | Every request audited, hash-chained, fail closed (DD-12) | Even 401 and 429 outcomes are recorded |
| T6 Secrets in logs leaking to clients or the LLM | credentials in logs / `/v1/logs`, flow 10 | REQ-04 | Pattern-based redaction and masking | **Gap**: unusual secret formats can slip through (limitation 22) |
| T7 Prompt injection through log content | triage result / flow 10 | REQ-04 | AI is advisory only; rules set severity (DD-01); output stored separately, labelled | The AI cannot change what is flagged or how severe it is |
| T8 Downgrade or eavesdropping | data in transit | REQ-09 | TLS 1.2+ only at the origin; Cloudflare TLS; tunnel verifies the origin certificate | Origin verification uses the pinned certificate, not "no verify" |
| T9 SSRF or abuse of the public tester | internal network, third parties / `/tester/test/setup` | — | Targets must be public `https://` hosts (DNS-resolved check); fixed paths; 100 s budget | **Gap**: `/tester` has no authentication or rate limit, so anyone can make our host send a bounded set of requests to a public URL |
| T10 Dashboard exposure | all data / dashboard | DD-16 | Cloudflare Access login; the dashboard reads only through the audited API | **Gap**: no login of its own, so it depends on Access configuration |
| T11 Data exposure through the pod partner | forwarded incidents / flow 11 | DD-18 | Forwarding paused; credentials masked when on | Their API has no authentication (Q6.2 F1) |
| T12 Vulnerable or malicious dependency | the whole process | — | **Gap**: `>=` pins, no lockfile, no dependency scanning | Mitigated only by CI tests on rebuild |

---

## Q9.2 Security evidence and residual risk

**Control → validation method and scope → result → limitations**

| Control | Method / scope | Result / evidence | Limitations |
|---|---|---|---|
| Hashed keys, 401 on missing, wrong or revoked key | Test `test_auth`; inspection AC-24 (no plaintext key stored or logged) | Pass; signed off 2026-12-04; live tester `auth-*` pass; Team 105's `auth.*` pass | Keys don't expire |
| Rate limit | Tests AC-25 (`test_rate_limit`, keyless test) | Pass | In memory; reset on restart |
| Parameter validation | AC-14 tests; live tester `param-*` (12 cases) | Pass 2026-12-11 | — |
| Fail-closed audit, hash chain | AC-26 test; `/v1/integrity` live | Pass; live chains intact (tester `integrity-chains`) | The chain can be rebuilt by a DB admin |
| Raw-line immutability | AC-20 test + inspection | Pass (signed off) | Same |
| TLS 1.2+ | AC-23 against a real TLS server; live tester `tls-*` | Pass | Cloudflare edge settings not inspected **[TODO: check the zone's minimum TLS version]** |
| Redaction | AC-09 tests (boundary lengths, named secrets); `test_forwarded_log_masks_credentials_but_keeps_attack_strings` | Pass | Pattern-based |
| SSRF guard on the tester | `test_tester_refuses_internal_targets` | Pass | DNS rebinding between check and connect not tested |
| Static security analysis | Bandit and ruff S rules on `sec450`, `docker` | No issues | Pattern-based |
| Secrets kept out of git and images | Inspection of `.gitignore`, `.dockerignore` | `.env`, `config.yaml`, `secrets/`, `certs/` excluded | No automated secret scanning |

**Unresolved risk → consequence → proposed treatment**
- Unauthenticated `/tester` (T9): our host can be used to send bounded requests to arbitrary public HTTPS URLs. Treatment: a per-peer rate limit on `/tester/test/setup`, plus an allow-list for the pod's registered systems.
- Non-expiring all-or-nothing keys (T1): a leaked key keeps working until it is noticed. Treatment: expiry dates and scopes, such as logs vs. reports.
- Dependency risk (T12): unknown vulnerabilities. Treatment: a lockfile and pip-audit or Dependabot in CI.
- Dashboard depends on Cloudflare Access (T10). Treatment: document and periodically check the Access policy, or add an app login.
- Hash chain not externally anchored (T4). Treatment: publish the daily chain head off-host.

**Security conclusion.** The query API's authentication, rate limiting, validation, TLS, audit and integrity controls are implemented and verified by automated tests and live runs. This holds under the stated assumptions: the host, its administrator and the Cloudflare account are trusted. The remaining uncertainty is in the controls that depend on configuration outside the repository (Cloudflare Access, edge TLS) and in the gaps listed, which are documented as accepted or proposed treatments, not as verified controls.

---

## Q10.1 Use, oversight, and retained work

**Tools / models and tasks**
- **Claude Code** (Anthropic; Claude Opus models; the current session used Claude Opus 5.5) was used for code, tests, documentation, deployment steps and cross-team analysis. 54 of the repository's 66 commits carry a `Co-Authored-By: Claude` trailer.
- The system itself uses Claude (`claude-opus-5-5`, configurable) at runtime for advisory triage (REQ-04, DD-01, DD-02). That use is bounded by redaction, a daily budget and rules that decide severity.
- **[TODO: add any other tools teammates used, such as ChatGPT or Copilot, and for what.]**

**Affected artifacts and extent.** Most modules under `sec450/` and `tests/`, the docs under `docs/`, and the CI and Compose configuration were drafted or edited with Claude Code. Team members chose the requirements, design decisions and priorities, approved every push and deploy, and ran the manual acceptance steps (AC-08, AC-20, AC-24, AC-27 to AC-30 sign-offs; AC-29 by Brandon Baker).

**Output → verification → acceptance / correction / rejection → human judgement**
1. **Accepted after verification: the tester's Team 105 suite (`b676c94`, 2026-12-11).** Checks:
   - The full test suite passed (266) and the static checks were clean.
   - A fake Team 105 API (`tests/fake_incident_api.py`) reproduced the known results (56 pass / 3 fail).
   - The plan was checked against the pytest suite.
   - After the deploy, live runs gave 30/30 against us and 55/3/1 against Team 105, with format checks.

   The team decided to push and deploy, and when.
2. **Corrected: the first Team 105 pod suite (2026-11-22).** It opened a new course session per test (about 40). That contributed to Team 105's session capacity running out, so the host refused setup for everyone from 2026-11-22 to 2026-12-04. The team corrected it to at most 2 sessions per run (and 1 in the tester), with a request guard against production writes and resets. Judgement: course resources shared with other teams outweigh test isolation.
3. **Corrected: documentation drift.** On 2026-12-11 the limitations document still listed done items (AC-08, AC-29, sign-offs) as open, and it said Team 105 had no test interface. The stale items were found when the team asked for the list of remaining work, and corrected (`43a8a88`).
4. **Rejected: automatic re-enabling of forwarding.** **[TODO: confirm.]** Re-enabling incident forwarding was not accepted while Team 105's firewall blocks attack strings and their API has no authentication. The team kept it paused (DD-18; standing instruction).

---

## Q11.1 Sources and artifact references

- [R1] NIST. *SP 800-53 Rev. 5, Security and Privacy Controls for Information Systems and Organizations*. 2020 (updated 2020-12-10). https://doi.org/10.6028/NIST.SP.800-53r5
- [R2] NIST. *SP 800-92, Guide to Computer Security Log Management*. 2006. https://doi.org/10.6028/NIST.SP.800-92
- [R3] NIST. *SP 800-61 Rev. 3, Incident Response Recommendations and Considerations for Cybersecurity Risk Management*. 2025. https://doi.org/10.6028/NIST.SP.800-61r3
- [R4] NIST. *SP 800-52 Rev. 2, Guidelines for the Selection, Configuration, and Use of TLS Implementations*. 2019. https://doi.org/10.6028/NIST.SP.800-52r2
- [R5] NIST. *FIPS 180-4, Secure Hash Standard*. 2015. https://doi.org/10.6028/NIST.FIPS.180-4
- [R6] IETF. *RFC 9110, HTTP Semantics*. 2022. https://www.rfc-editor.org/rfc/rfc9110
- [R7] IETF. *RFC 6585, Additional HTTP Status Codes*. 2012. https://www.rfc-editor.org/rfc/rfc6585
- [R8] OWASP. *API Security Top 10 2023*. https://owasp.org/API-Security/editions/2023/en/0x11-t10/ (accessed **[TODO]**)
- [R9] U.S. SEC. *Cybersecurity Risk Management, Strategy, Governance, and Incident Disclosure*, Final Rule, Release 33-11216. 2023. https://www.sec.gov/rules/final/2023/33-11216.pdf
- [R10] Cloudflare. *Connection limits* (proxy read timeout 100 s, HTTP 524). https://developers.cloudflare.com/fundamentals/reference/connection-limits/ (accessed **[TODO]**)
- [R11] Cloudflare. *Cloudflare Tunnel* documentation. https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/ (accessed **[TODO]**)
- [R12] Render. *Deploy for Free* (free instance spin-down and monthly hours). https://render.com/docs/free (accessed **[TODO]**)
- [R13] Anthropic. *Claude API documentation* (rate limits, models). https://docs.anthropic.com/ (accessed **[TODO]**)
- [R14] PostgreSQL Global Development Group. *PostgreSQL 17 Documentation*. https://www.postgresql.org/docs/17/
- [R15] FastAPI. https://fastapi.tiangolo.com/ (0.165.0); Docker Compose file reference. https://docs.docker.com/reference/compose-file/
- [R16] MaxMind. *GeoLite2 Free Geolocation Data*. https://dev.maxmind.com/geoip/geolite2-free-geolocation-data
- [R17] Course. *SEC450 cross-team testing interface*, v0.4.2. **[TODO: course URL]**; our implementation notes: https://github.com/dredinbo15/SEC450/blob/main/docs/testing-interface.md
- [R18] Team 105. *Incident-management API OpenAPI* 1.0.0 and test interface 0.1.0. https://sec450-incident-api.onrender.com/system/openapi.json (accessed 2026-12-11)
- [R19] Team 102. SEC450 repository, commit `b676c94` (deployed) and `43a8a88` (documentation). https://github.com/dredinbo15/SEC450
