# SEC450
![Domain model](docs/images/domain_model.jpg)
![Data diagram](docs/images/data_diagram_schema.jpg)

## Running it

**Status:** all four lab sources run: an SSH server (ssh01), nginx (web01) and a small JSON API app (app01) behind nginx, which is the trusted proxy at 172.20.0.10. `traffic-gen` rotates through one attack per rule (SSH brute force, 404 scan, injection probes, a 12 MB download, app login brute force), one every ~22 minutes, with normal browsing in between. Triage uses the mock LLM by default.

**Acceptance criteria:** every automated check passes in CI: the 21 fully automated criteria, plus the automated part of AC-20, AC-24, AC-27 and AC-28. The manual steps are done (AC-08, AC-16, AC-29, AC-30 and the review parts of those four) except AC-12, which still needs two raters. [docs/acceptance.md](docs/acceptance.md) has the per-criterion status, the procedures and the inspection notes. [docs/limitations.md](docs/limitations.md) lists the known limitations.

You need Docker Desktop (or Docker Engine with Compose v2.24+). From the repo root:

```sh
cp config.example.yaml config.yaml     # all settings (PowerShell: copy config.example.yaml config.yaml)
cp .env.example .env                   # secrets: set POSTGRES_PASSWORD; the rest can stay empty while triage.client is "mock"
docker compose up --build -d
docker compose ps                      # wait until collector and api show "healthy"
```

`traffic-gen` starts with a burst of failed SSH logins about 15 s after start. Expect the first report within about 3 minutes: up to 60 s until the next collection, 60 s for the cluster to settle, then triage and the report. Each attack is logged as a `ground_truth` line in `docker compose logs traffic-gen`.

```sh
docker compose exec api python -m sec450.keys create         # prints a key once; only its hash is stored
curl -k -H "Authorization: Bearer <key>" https://localhost/v1/reports        # list reports (last 24 h)
curl -k -H "Authorization: Bearer <key>" https://localhost/v1/reports/1      # one report
curl -k -H "Authorization: Bearer <key>" https://localhost/v1/logs           # raw log lines, credentials masked
docker compose exec collector python -m sec450.verify        # check both hash chains
docker compose exec api python -m sec450.usage               # request counts by day, key, path, status (--days 0 = all time)
docker compose logs -f collector                             # JSON logs
```

`-k` accepts the self-signed certificate created on first start. In Windows PowerShell 5.1, type `curl.exe`, because `curl` is an alias for something else there. To use real Claude triage, set `triage.client: claude` in `config.yaml`, put `ANTHROPIC_API_KEY` in `.env`, and run `docker compose up -d` again. To cap cost, set `triage.max_calls_per_day` (for example `1`): once a UTC day's budget is spent, clusters are still reported, with the AI assessment marked unavailable ("daily AI limit reached"). `docker compose down -v` stops everything and deletes the data volumes.

### Public access through the Cloudflare tunnel

On the host that runs the stack, the optional `cloudflared` service publishes the API at `https://seclog.redinbo.win`. It uses the existing locally managed tunnel (credentials JSON) and opens no ports. On that host:

```sh
mkdir -p secrets
cp ~/.cloudflared/<tunnel-uuid>.json secrets/cloudflared.json
chmod 644 secrets/cloudflared.json      # the cloudflared image runs as a non-root user
```

In `.env`, set `COMPOSE_PROFILES=tunnel` and `CLOUDFLARE_TUNNEL_ID=<tunnel-uuid>`, then run `docker compose up -d`. The hostname comes from the tunnel's DNS route (`cloudflared tunnel route dns <tunnel> seclog.redinbo.win`), and Cloudflare serves its own certificate, so `-k` is not needed:

```sh
curl -H "Authorization: Bearer <key>" https://seclog.redinbo.win/v1/reports
docker compose logs cloudflared          # expect "Registered tunnel connection"
```

### Analyst dashboard

The `dashboard` service (DD-16) is a Streamlit page that reads only through the API with its own key, and puts clusters that need a person at the top (high/critical severity, triage unavailable, or the AI disagreeing with the rule). Create its key and put it in `.env`:

```sh
docker compose exec api python -m sec450.keys create     # copy the key into .env as DASHBOARD_API_KEY
docker compose up -d dashboard
```

It publishes no port. To reach it from a browser, give it its own Cloudflare tunnel (`dashboard-tunnel` profile, `DASHBOARD_TUNNEL_ID` and `secrets/cloudflared-dashboard.json`, set up like the API tunnel above), and protect that hostname with Cloudflare Access first: the dashboard has no login of its own.

To pull from another machine, create a key on the stack host (`docker compose exec api python -m sec450.keys create`) and run the dashboard on the other machine against the API tunnel. That machine needs no Docker, only the venv and a `config.yaml` with:

```yaml
dashboard:
  api_url: https://seclog.redinbo.win
  ca_cert: null                 # Cloudflare's certificate is publicly trusted
```

```sh
export SEC450_API_KEY=<key>      # PowerShell: $env:SEC450_API_KEY = "<key>"
python -m streamlit run sec450/dashboard/app.py
```

### Pushing reports to a SIEM (Wazuh)

The collector can push every report to a Wazuh manager as it is generated (DD-17). It is off by default; see [docs/siem.md](docs/siem.md) for the Wazuh deployment, the alert rules and secure remote access to the dashboard.

### Posting incidents to the incident-management API

With `incidents.enabled: true`, every new report whose severity is in `incidents.severities` is sent to `POST /api/v1/incidents` as `{title, log, occurredAt, source}` (DD-18): the summary, the raw log lines with credentials masked as in `/v1/logs` (attack strings are kept), the first event's time and `sec450 <rule> report <id>`. Each report goes out once; the returned incident id is stored in `incident_delivery`. Medium clusters have no report, so with `medium` in `severities` each finished medium cluster is sent from the cluster instead (`source` is `sec450 <rule> cluster <id>`). With `backfill: false` the reports and clusters that already exist when it is first enabled are not sent.

That only applies the first time. To turn forwarding back on after a pause without sending everything made meanwhile, mark that backlog first, then enable it:

```sh
docker compose exec collector python -m sec450.incidents status          # deliveries by status and the backlog
docker compose exec collector python -m sec450.incidents skip-backlog    # never send what exists now
docker compose exec collector python -m sec450.incidents resend <id>     # optional: send one report again
# set incidents.enabled: true in config.yaml, then:
docker compose restart collector
```

### Course testing interface

The `api` container also serves the course's `/test` endpoints: the system at `https://seclog.redinbo.win/system` (the registered base URL; the bare host serves it too) and the tester at `https://seclog.redinbo.win/tester`. Neither needs credentials. They implement version 0.4.2 of the interface. See [docs/testing-interface.md](docs/testing-interface.md) for the endpoints, the suite, coverage (including model coverage), and how to check it like the graders do. `python -m sec450.crosscheck` runs one tester against one system and checks the report format (the Phase 3 cross-team check).

### Backups

The `backup` service runs `pg_dump` every `backup.interval_hours` (default 24) and keeps the newest `backup.keep` (default 7) dumps on the `pgbackups` volume, as `sec450-<UTC time>.dump` in PostgreSQL's custom format. It uses the same PostgreSQL version as the server and reads its settings from `config.yaml`; it reports unhealthy if the newest dump is older than two intervals. The volume is on the same host, so copy dumps off it:

```sh
docker compose logs backup                                  # "backup written: ..." per dump
docker compose exec backup ls -lh /backups
docker compose cp backup:/backups/<file>.dump .             # copy one off the host
```

To restore, stop the writers and replace the database with a dump. This deletes the current data:

```sh
docker compose stop api collector
docker compose exec backup sh -c 'PGPASSWORD=$POSTGRES_PASSWORD pg_restore -h postgres -U sec450 -d sec450 --clean --if-exists /backups/<file>.dump'
docker compose start collector api
docker compose exec collector python -m sec450.verify       # both chains should be intact
```

### Moving from SQLite

Before 2026-11-18 the system kept everything in one SQLite file on the `db` volume (DD-06). `sec450.migrate_sqlite` copies that file into PostgreSQL once, keeping every id and every stored text, so both hash chains still verify and existing API keys keep working. The volume is left as it was, as a backup. With the new code checked out and `POSTGRES_PASSWORD` set in `.env`:

```sh
docker compose stop api collector         # nothing may write while the copy runs (about 1 minute for 578,000 events)
docker compose build collector api
docker compose run --rm -v sec450_db:/data collector python -m sec450.migrate_sqlite /data/sec450.db
docker compose up -d                      # starts postgres too, if it isn't already running
docker compose exec collector python -m sec450.verify
```

The migration copies in one transaction, then compares every row with the SQLite file and verifies both chains. It prints a JSON summary and exits 1 unless everything matches. It refuses a target database that already holds data; `--replace` empties it first. The source cursors are copied too, so the collector picks up the log lines written while it was stopped.

## Running the tests and checks

The tests need a PostgreSQL server where they can create and drop databases. Each test gets a fresh one. The defaults match this throwaway container; to use another server, set `SEC450_TEST_DATABASE_URL`:

```sh
docker run -d --rm --name sec450-pgtest -p 127.0.0.1:55432:5432 -e POSTGRES_PASSWORD=test --tmpfs /var/lib/postgresql/data postgres:17.12-alpine -c fsync=off
python -m venv .venv
.venv/Scripts/activate            # macOS/Linux: source .venv/bin/activate
pip install -r requirements-dev.txt
pytest                            # all automated acceptance tests, about 65 s
ruff check sec450 tests docker
mypy sec450
bandit -c pyproject.toml -r sec450 docker
```

The other pod's incident API has its own suite in [sec450/pod_tests/](sec450/pod_tests/README.md). It runs against their live host in isolated course sessions with `pytest sec450/pod_tests`, and neither plain `pytest` nor CI runs it. Its checks live in `sec450/pod105/checks.py`, and the course tester runs them too when it targets their system ([docs/testing-interface.md](docs/testing-interface.md#the-incident-api-suite-team-105)).

Test hooks: `sec450/mock_llm.py` (mock LLM: ok, timeout, http_error, bad_json, missing_field), `FixedClock` in `sec450/timeutil.py` (injectable clock), and `tests/fixtures/logs/` (fixture log files). `tests/scenarios.py` generates seeded attack and baseline traffic for AC-07 and AC-28. Add `-s` to print the latency, performance and accuracy numbers.

## Requirements

### Core behavior

| ID | Requirement | Source / need |
|----|-------------|---------------|
| REQ-01 | The system shall collect new entries from each configured lab source (Nginx access and error, SSH auth, application) at a configurable interval, default 60 seconds and never more than 5 minutes, and parse each entry into the common event schema (the `event` table in the data diagram) with timestamps converted to UTC using the source’s configured time zone. | NIST SP 800-92; NIST SP 800-53 AU-2, AU-3, AU-8 |
| REQ-02 | When an event is parsed, the system shall record the requester (client IP, authenticated or attempted username or API key ID if present, and ASN and country from an offline GeoIP database) and the data destination (client IP and bytes sent in the response). Forwarded-IP headers shall be trusted only from configured proxy addresses. | NIST SP 800-53 AU-3; stakeholder need: who made the request and where information went |
| REQ-03 | When events are stored, the system shall evaluate them against configurable detection rules and flag matches within 5 minutes of collection. At minimum: ≥5 failed logins from one source in 5 min (high); ≥20 distinct 404s from one source in 1 min (medium); path traversal or injection patterns (high); >10 MB sent to one client IP in 10 min (critical). | NIST SP 800-53 AU-6, SI-4 |
| REQ-04 | When a rule flags a cluster at medium severity or higher, the system shall remove credentials, cookies, authorization headers, and API keys from it, submit the redacted cluster to the LLM, and store the result labeled as AI-generated and advisory, without changing the rule-assigned severity. If the LLM fails or does not respond within 30 seconds after 2 retries, then the system shall mark triage as “unavailable” and continue. | NIST SP 800-53 SA-9; data minimization; detection must not depend on an external service |
| REQ-05 | The system shall provide an HTTPS query endpoint returning events, clusters, and reports filtered by time range, source IP, user, and severity. If a request has invalid parameters, then the endpoint shall return HTTP 400 with an error body and no partial data. | NIST SP 800-53 AU-7; RFC 9110; stakeholder need: on-demand investigation |
| REQ-06 | When a cluster reaches high or critical severity, the system shall generate a report within 10 minutes containing a summary, requester, data destination, timeline, matched rule, AI assessment, raw log lines, and integrity check result. | NIST SP 800-53 AU-6, AU-7; NIST SP 800-61 Rev. 3 |

### Failures, data, and security

| ID | Requirement | Source / need |
|----|-------------|---------------|
| REQ-07 | If an entry cannot be parsed, then the system shall quarantine it unchanged with the failure reason and continue. If a source is unreachable after 3 retries, then the system shall record a collection gap shown in affected queries and reports. If a timestamp is more than 5 minutes ahead of the collector clock, then the system shall flag a clock anomaly. | NIST SP 800-53 AU-5, AU-8 |
| REQ-08 | The system shall store every raw log line unmodified, linked to its parsed event, with each batch protected by a SHA-256 hash chain whose verification reports “intact” or the first mismatched batch. Events and raw lines shall be retained 30 days and reports 90 days (configurable), then deleted with each deletion recorded. | NIST SP 800-53 AU-9(3), AU-11; FIPS 180-4 |
| REQ-09 | The query endpoint shall accept only TLS 1.2 or later, require a read-only API key (stored only as a hash) on every request, limit each key to 60 requests per minute, return HTTP 401 or 429 on failure, and record every request (key ID, time, parameters, result count) in a hash-chained audit log. | NIST SP 800-53 IA-2, AC-3, SC-8, AU-2, AU-12; NIST SP 800-52 Rev. 2; RFC 9110; RFC 6585; OWASP API2:2023, API4:2023 |

### Quality

| ID | Requirement | Source / need |
|----|-------------|---------------|
| REQ-10 | The query endpoint shall return results for queries spanning up to 7 days within 2 seconds at the 95th percentile, with up to 100,000 stored events, on the reference host (4 CPU cores, 8 GB RAM). | Stakeholder need: usable investigation |
| REQ-11 | On the scripted attack scenario set, rule detection shall identify at least 90% of injected attacks, and no more than 10% of generated clusters shall be false alarms on baseline traffic. | Project evaluation need |
| REQ-12 | The complete system and lab shall start from a clean repository clone with a single docker compose up in under 10 minutes, with all settings in one configuration file. | Maintainability; reproducible grading |

## Acceptance criteria

Thirty criteria (AC-01 to AC-30) cover all 12 requirements. Methods are Test, Demonstration, Inspection and Analysis. **Auto** means the check runs unattended in CI; **Manual** means it needs a person. Timing is measured on the reference host (4 CPU cores, 8 GB RAM). Automated tests rely on three test hooks: a mock LLM, an injectable clock and the reference host.

### Collection and normalization

#### AC-01 · Collection timeliness
*REQ-01 · Test, Auto*
- **Setup:** Lab running, interval 60 s.
- **Action:** Append 100 tagged lines to each of the four sources at T0.
- **Pass:** All 400 lines stored with the correct source by T0 + 70 s.
- **Boundary:** An interval of 300 s starts; 301 s is rejected at startup.

#### AC-02 · Parsing to the event schema
*REQ-01, REQ-02 · Test, Auto*
- **Setup:** 40 fixture lines (10 per format) with hand-written expected events.
- **Pass:** Every field of every event matches exactly.
- **Boundary:** 10:00 local (America/Indiana/Indianapolis, October) is stored as 14:00Z; a line in the fall-back DST hour converts without error.

#### AC-03 · No loss or duplication
*REQ-01, REQ-08 · Test, Auto*
- **Action:** Write 1,000 known lines over 5 cycles; rotate the Nginx log mid-cycle; in a separate run, force one commit failure.
- **Pass:** Every line appears exactly once in both runs.

### Requester and destination

#### AC-04 · Requester and destination fields
*REQ-02 · Test, Auto*
- **Setup:** 20 fixture requests with known values; test GeoIP database.
- **Pass:** All 20 events correct; a known public test IP resolves to the expected ASN and country.
- **Boundary:** A private lab IP gives null ASN and country with no error.

#### AC-05 · Forwarded-IP trust
*REQ-02 · Test, Auto*
- **Action:** 10 requests with X-Forwarded-For from the trusted proxy, 10 from an untrusted peer.
- **Pass:** 20/20 correct; the header IP is used only when the peer is trusted.

### Detection

#### AC-06 · Rule thresholds and windows
*REQ-03 · Test, Auto*
- **Action:** For each rule: below threshold, at threshold, and threshold spread over window + 1 s.
- **Pass:** All 12 cases correct (no cluster, cluster with correct severity, no cluster).
- **Boundary:** R4 at 10,485,760 bytes creates no cluster; 10,485,761 does.

#### AC-07 · Detection latency
*REQ-03 · Test, Auto*
- **Action:** Run each attack script 5 times (20 runs).
- **Pass:** Maximum time from last triggering line to cluster creation ≤ 300 s.

#### AC-08 · Thresholds configurable without code changes
*REQ-03 · Demonstration + Inspection, Manual*
- **Action:** Change R1's count from 5 to 3 in config.yaml, restart, send 3 failed logins.
- **Pass:** A cluster is created, and git diff shows only config.yaml changed.

### AI triage

#### AC-09 · Redaction
*REQ-04 · Test, Auto*
- **Setup:** 50 events seeded with 5 secret types, 10 each; the mock LLM captures payloads.
- **Pass:** 0 seeded secrets in any payload; each payload has ≤ 50 events, only the allowed fields, and no raw lines.
- **Boundary:** A 31-character token is not redacted; 32 characters is.

#### AC-10 · Triage gating and advisory output
*REQ-03, REQ-04 · Test, Auto*
- **Action:** Create low, medium and high clusters; the mock recommends "critical" for all.
- **Pass:** 0 calls for low, 1 each for medium and high; stored severity unchanged; AI recommendation stored separately.

#### AC-11 · LLM failure path
*REQ-04, REQ-06 · Test, Auto*
- **Action:** The mock (a) responds after 35 s, (b) returns HTTP 500, (c) returns non-JSON, (d) returns JSON missing a field.
- **Pass:** Each case makes exactly 3 attempts and ends in TRIAGE_UNAVAILABLE; high clusters still get a report marked "unavailable"; the next batch processes normally.
- **Boundary:** A response at 29 s is accepted.

#### AC-12 · AI assessment usefulness (non-blocking)
*REQ-04 · Inspection, Manual (judgment)*
- **Action:** Two team members independently rate 10 real Claude explanations.
- **Pass:** ≥ 8 of 10 rated reasonable by both. A failure is recorded as a finding, not a blocker.

### Query endpoint

#### AC-13 · Filter correctness
*REQ-05 · Test, Auto*
- **Setup:** 1,000 seeded events.
- **Pass:** 10 predefined queries each return exactly the expected set.

#### AC-14 · Parameter validation
*REQ-05 · Test, Auto*
- **Action:** 14 requests covering bad ranges, a 31-day span and 31 days + 1 s, a malformed timestamp, an invalid IP, a bad severity, limit of 0/1/1000/1001, an unknown parameter, IPv6, and no filters.
- **Pass:** Invalid cases return 400 with an error body and no data; valid boundary cases return 200.

### Reports

#### AC-15 · Report generation, content and timing
*REQ-06, REQ-08 · Test, Auto*
- **Action:** Run brute-force, injection, large-transfer and scan scenarios.
- **Pass:** Each high or critical cluster gets exactly one report within 600 s, with all fields present, raw lines matching byte for byte, and a correct integrity result. The medium scan gets no report.

#### AC-16 · Report readability
*REQ-06 · Inspection, Manual (judgment)*
- **Action:** A teammate who didn't write the report code answers who, what, where and when for the 3 reports.
- **Pass:** All 12 answers correct using only the reports.

### Failure handling

#### AC-17 · Quarantine and health warning
*REQ-07 · Test, Auto*
- **Action:** Three 100-line batches with 4, 5 and 6 malformed lines.
- **Pass:** Malformed lines quarantined with reasons; a health warning appears only for the 6-line batch.

#### AC-18 · Source outage and gap reporting
*REQ-07, REQ-05, REQ-06 · Test, Auto*
- **Action:** Make the SSH log unreadable for 5 minutes during an attack scenario.
- **Pass:** A gap opens after 3 failed retries and closes within one interval of recovery; other sources continue; overlapping queries and reports list the gap.

#### AC-19 · Clock anomaly boundary
*REQ-07 · Test, Auto*
- **Action:** Lines stamped now + 4:59 and now + 5:01.
- **Pass:** The first is not flagged, the second is; both are stored and evaluated.

### Integrity and retention

#### AC-20 · Raw lines immutable
*REQ-08 · Inspection + Test, Manual + Auto*
- **Pass:** No code path updates a raw line, and the database rejects an UPDATE attempt.

#### AC-21 · Tamper detection
*REQ-08 · Test, Auto*
- **Action:** 50 batches; verify; change one character in batch 23 and verify; restore, delete batch 30, and verify.
- **Pass:** intact, then broken at batch 23, then broken at the first mismatch (30 or 31), with the exact batch ID.

#### AC-22 · Retention boundaries
*REQ-08 · Test, Auto*
- **Setup:** Events aged 29 d 23 h and 30 d 1 h; reports aged 89 d 23 h and 90 d 1 h.
- **Pass:** Only the older item in each pair is deleted; one deletion record per type; verification afterward returns intact.

### API security

#### AC-23 · TLS enforcement
*REQ-09 · Test, Auto*
- **Pass:** Plain HTTP, TLS 1.0 and TLS 1.1 fail at connection with no audit entry; TLS 1.2 and 1.3 succeed.

#### AC-24 · Authentication and key storage
*REQ-09 · Test + Inspection, Auto + Manual*
- **Pass:** Missing, wrong and revoked keys get 401; a valid key gets 200; no plaintext key exists in the database or config.

#### AC-25 · Rate limit
*REQ-09 · Test, Auto*
- **Action:** 60 requests in 50 s, a 61st immediately, then one more 61 s after the first.
- **Pass:** The first 60 are not limited, the 61st gets 429 with Retry-After, and the final request is accepted. Tolerance ±1 s.

#### AC-26 · Audit completeness and fail-closed
*REQ-09 · Test, Auto*
- **Action:** 20 requests producing 200, 400, 401, 429 and an induced 500; then make the audit table unwritable and send one valid request.
- **Pass:** Exactly 20 correct audit entries with the chain intact; the final request returns 500 with no data.

### Quality targets

#### AC-27 · Query performance
*REQ-10 · Test + Analysis, Auto + Manual*
- **Setup:** 100,000 events over 30 days on the reference host.
- **Pass:** 200 mixed queries (1 to 7 day spans) with p95 ≤ 2.0 s and zero errors; outliers reviewed for harness problems.

#### AC-28 · Detection accuracy
*REQ-11, REQ-03 · Test + Analysis, Auto + Manual*
- **Setup:** ≥ 28 injected attacks (≥ 7 per rule) in 60 minutes of baseline traffic, with ground truth logged.
- **Pass:** In each of 3 seeded runs, detection rate ≥ 90% and false alarms (clusters matching no attack ÷ all clusters) ≤ 10%.

#### AC-29 · Clean-clone startup
*REQ-12 · Demonstration, Manual*
- **Setup:** A machine with only Docker. The only allowed prep is copying config.example.yaml to config.yaml and adding the Claude API key.
- **Pass:** A teammate who didn't write the deployment files gets all services healthy within 600 s, and the brute-force scenario produces a report.

#### AC-30 · Single configuration file
*REQ-12, REQ-03 · Inspection, Manual*
- **Pass:** Every deployment setting is read from config.yaml; none are hard-coded.

## Traceability

Every requirement has at least one acceptance criterion.

| Requirement | Acceptance criteria |
|-------------|---------------------|
| REQ-01 | AC-01, AC-02, AC-03 |
| REQ-02 | AC-02, AC-04, AC-05 |
| REQ-03 | AC-06, AC-07, AC-08, AC-10, AC-28, AC-30 |
| REQ-04 | AC-09, AC-10, AC-11, AC-12 |
| REQ-05 | AC-13, AC-14, AC-18 |
| REQ-06 | AC-11, AC-15, AC-16, AC-18 |
| REQ-07 | AC-17, AC-18, AC-19 |
| REQ-08 | AC-03, AC-15, AC-20, AC-21, AC-22 |
| REQ-09 | AC-23, AC-24, AC-25, AC-26 |
| REQ-10 | AC-27 |
| REQ-11 | AC-28 |
| REQ-12 | AC-29, AC-30 |

21 criteria are fully automated. Four combine automated runs with a manual step (AC-20, AC-24, AC-27, AC-28). Five are fully manual (AC-08, AC-12, AC-16, AC-29, AC-30), including the two judgment checks AC-12 and AC-16. AC-12 is the only non-blocking criterion.

## Design decisions

| ID | Decision | Choice | Alternative considered | Tradeoff | Affects |
|----|----------|--------|------------------------|----------|---------|
| DD-01 | Rules detect, AI advises | Four fixed rules decide what's flagged and how severe; Claude's assessment is stored separately and never changes severity | Let the LLM classify events and set severity | The AI might catch new attack types, but its answers vary between runs and can't be tested reliably. Rules are predictable and verifiable. | REQ-03, REQ-04, REQ-11; testability, reliability |
| DD-02 | Redacted clusters to a hosted LLM | Only medium-or-higher clusters, at most 50 events, credentials removed | Send full log batches, or run a local model | A local model keeps data in-house but is slow and weaker on lab hardware. Full batches cost more and expose more data. | REQ-04; confidentiality, cost |
| DD-03 | Synthetic Docker lab | All logs come from our own containers and traffic generator | Real servers or public datasets | Real servers raise permission and privacy questions and lack ground truth. The lab gives exact ground truth and a repeatable demo, though accuracy may look better than on real traffic. | REQ-11, REQ-12; testability, ethics |
| DD-04 | Logs from shared folders | The collector reads each lab server's logs from a read-only shared folder | Log-shipping agents or SSH | Those are how real companies do it, but they add setup and failure points. On one machine, shared folders are the simplest option that works. | REQ-01, REQ-12; simplicity |
| DD-05 | 60-second batches | Collect on a fixed interval, one batch per read | Stream lines continuously | Streaming is faster but complicates hash-chaining and exactly-once storage. A minute of delay fits the 5-minute detection limit. | REQ-01, REQ-03, REQ-08; simplicity, integrity |
| DD-06 | PostgreSQL database | One PostgreSQL 17 database (the `postgres` service, `pgdata` volume), shared by the collector and API. Timestamps stay fixed-width ISO 8601 UTC text, and the database uses the C collation, so text order is time order. Each write transaction takes an advisory lock: one for the collector's and analysis writes, a separate one for the audit chain (`sec450/db.py`). | Keep SQLite (the original choice); Neo4j, Elasticsearch | Until 2026-11-18 this was one SQLite file in WAL mode, with Postgres named as the fallback if lock errors appeared or AC-27 failed. Neither happened: AC-27 measured p95 24 ms with 100,800 events. The move was a choice, not a fix for a measured problem. It costs one more service, a password in `.env`, and about 10 ms to open a connection, so the API reuses its connections. Measured after the move: AC-27 p95 20 ms; checking the live batch chain (51,985 batches) takes 1.1 s, against 1.4 s on SQLite. The text timestamps were kept, not switched to `timestamptz`, because the hash chains cover the stored text: the migrated rows verify unchanged ("Moving from SQLite"). | REQ-08, REQ-10, REQ-12; integrity, performance |
| DD-07 | Hash-chained batches | Each batch's SHA-256 hash includes the previous batch's hash: `SHA-256(prev_hash ‖ source ‖ collected_at ‖ SHA-256(lines))`, with `‖` written as `\|` and lines joined by `\n` (`sec450/hashchain.py`) | Digital signatures or write-once storage | Hash-chaining is simple and catches edits, deletions and reordering. Someone with full database write access could rebuild the chain; that attacker is out of scope. | REQ-08, REQ-09; integrity |
| DD-08 | Retention moves the chain anchor | After deleting old batches, record the new starting point and verify from there | Never delete, or restart the chain | Never deleting breaks the retention rule; restarting leaves a window where tampering goes unnoticed. Moving the anchor costs one small table. | REQ-08; integrity |
| DD-09 | Clusters freeze at triage | Once sent to the LLM, a cluster takes no new events; later matches start a linked cluster | Keep extending clusters and re-triage | Extending gives one complete picture but means repeat LLM calls and changing reports. Freezing keeps reports stable, though long attacks may split. | REQ-04, REQ-06; simplicity, cost |
| DD-10 | One HTTPS entry point | Only the API container has a published port; all pod requests enter there | Direct database access, or one combined service | Direct access skips auth and auditing; combining lets an API bug affect collection. Separation keeps the attack surface in one place. | REQ-05, REQ-09; security |
| DD-11 | Hashed API keys | Random read-only keys, stored only as SHA-256 hashes | OAuth 2.0 or mutual TLS | Those are stronger but need infrastructure out of scale for a semester project. Keys are simple to issue and revoke. | REQ-09; security, interoperability |
| DD-12 | Audit logging fails closed | If the audit entry can't be written, the request fails with no data | Answer anyway and log the failure | An audit problem causes downtime, but an unrecorded read is worse for a security tool. | REQ-09; accountability |
| DD-13 | Offline GeoIP | Local GeoLite2 lookups | An online IP-lookup API | Online is more current but adds an outside dependency and shares every IP with a third party. Offline is fast and private but slightly stale. | REQ-02; reliability, privacy |
| DD-14 | Detect and report, never block | No automated blocking | Automatically block flagged IPs | Blocking is useful but a false alarm could cut off real traffic and adds scope. A person stays in control. | REQ-03, REQ-06; safety, scope |
| DD-15 | Python with FastAPI | Python throughout, FastAPI for the API | Go or Node.js | Go is faster, but the whole team knows Python and FastAPI handles validation almost for free. Database indexing, not language, will decide REQ-10. | REQ-05, REQ-10, REQ-12; maintainability |
| DD-16 | Dashboard is an API client | The Streamlit dashboard (`python -m streamlit run sec450/dashboard/app.py`) reads only through /v1 with a read-only key and flags clusters that need a person: high/critical severity, triage unavailable, or AI and rule disagreeing | Read the database directly from the dashboard | Direct reads would be faster and could show quarantined lines, but would bypass authentication, rate limits and the audit log. Responses are cached per refresh to stay under the rate limit. | REQ-05, REQ-09, DD-10, DD-12, DD-14; security, accountability |
| DD-17 | Push reports to a SIEM | The collector sends each report to Wazuh as one JSON line over TCP syslog on a private Docker network, and records delivery so an outage only delays alerts | Have the SIEM poll /v1/reports | Polling needs no new code but adds up to a poll interval of delay and another long-lived API key. Pushing is near real-time; the alert carries only triage fields and a link, so raw log lines stay behind the authenticated, audited API. | REQ-06, DD-10, DD-12; timeliness, reliability |
| DD-18 | Post high/critical reports to the incident-management API | The collector maps each report to the API's CreateIncident shape (title, log, occurredAt, source) and records the result per report; outages are retried, rejections are not | Send the full report JSON | The API rejects extra fields, and its incident workflow (assessment, review, disclosure) needs only the summary and the raw lines; the full report stays behind the audited API, linked by the source field. | REQ-06; interoperability, reliability |
