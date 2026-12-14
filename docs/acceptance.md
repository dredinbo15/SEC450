# Acceptance criteria status

Status of AC-01 to AC-30 from the [README](../README.md#acceptance-criteria), as of 2026-10-31; AC-20, AC-21, AC-22 and AC-27 were rerun on PostgreSQL on 2026-11-18 (DD-06). Automated criteria run in CI on every push (`pytest`), against a PostgreSQL service container. The manual steps need team members. Each section below gives its procedure and a table to fill in.

| AC | Method | Status | Evidence |
|----|--------|--------|----------|
| AC-01 | Test, Auto | Pass | `test_req01_collection.py::test_one_cycle_collects_every_source`, `test_interval_bounds` |
| AC-02 | Test, Auto | Pass | `test_req01_collection.py::test_every_field_matches`, `test_fall_back_hour_is_first_occurrence`, `test_parsers.py` |
| AC-03 | Test, Auto | Pass | `test_req01_collection.py::test_no_loss_or_duplication` |
| AC-04 | Test, Auto | Pass | `test_req02_requester.py::test_requester_and_destination_fields`, `test_lookup` |
| AC-05 | Test, Auto | Pass | `test_req02_requester.py::test_forwarded_ip_trust` |
| AC-06 | Test, Auto | Pass | `test_req03_detection.py::test_rule_thresholds_and_windows` (12 cases) |
| AC-07 | Test, Auto | Pass | `test_req03_detection.py::test_detection_latency`: 20 runs, max 59 s (limit 300 s) |
| AC-08 | Demonstration + Inspection, Manual | Pass; demonstrated 2026-12-04 on the live stack ([record](#ac-08-thresholds-configurable-without-code-changes)) | `test_threshold_change_needs_only_config`; [procedure](#ac-08-thresholds-configurable-without-code-changes) |
| AC-09 | Test, Auto | Pass | `test_detection_triage.py::test_token_length_boundary`, `test_named_secrets_redacted` |
| AC-10 | Test, Auto | Pass | `test_detection_triage.py::test_triage_gating_and_advisory` |
| AC-11 | Test, Auto | Pass | `test_detection_triage.py::test_ac11_llm_failure_path_still_reports` |
| AC-12 | Inspection, Manual (non-blocking) | Pass; 10 of 10 rated reasonable by both on 2026-12-13 (Stephen Corya, Kyle Kirkwood; [rating sheet](manual-checks/ac12-rating-sheet.md)) | [procedure](#ac-12-ai-assessment-usefulness) |
| AC-13 | Test, Auto | Pass | `test_api.py::test_filters` |
| AC-14 | Test, Auto | Pass | `test_api.py::test_parameter_validation`, `test_thin_slice.py::test_ac14_report_by_id_errors` |
| AC-15 | Test, Auto | Pass | `test_thin_slice.py::test_ac15_thin_slice_ssh_bruteforce_to_report`, `test_detection_triage.py::test_ac15_medium_done_without_report_high_reported` |
| AC-16 | Inspection, Manual | Pass; 12 of 12 on 2026-12-13 (Stephen Corya, checked against the key by dredinbo15; [answer sheet](manual-checks/ac16-answer-sheet.md)) | [procedure](#ac-16-report-readability) |
| AC-17 | Test, Auto | Pass | `test_collection_integrity.py::test_quarantine_and_health_warning` |
| AC-18 | Test, Auto | Pass | `test_collection_integrity.py::test_gap_opens_after_retries_and_closes` |
| AC-19 | Test, Auto | Pass | `test_collection_integrity.py::test_clock_anomaly_boundary` |
| AC-20 | Inspection + Test | Pass; signed off 2026-12-04 by dredinbo15 ([sign-offs](#sign-offs)) | `test_raw_line_update_rejected`; [inspection](#ac-20-raw-lines-immutable) |
| AC-21 | Test, Auto | Pass (PostgreSQL, 2026-11-18) | `test_collection_integrity.py::test_tamper_detection`; the migrated live database verifies intact: [migration](#migration-to-postgresql) |
| AC-22 | Test, Auto | Pass (PostgreSQL, 2026-11-18) | `test_collection_integrity.py::test_retention_boundaries` |
| AC-23 | Test, Auto | Pass | `test_req09_tls.py::test_tls_enforcement` |
| AC-24 | Test + Inspection | Pass; signed off 2026-12-04 by dredinbo15 ([sign-offs](#sign-offs)) | `test_api.py::test_auth`; [inspection](#ac-24-key-storage) |
| AC-25 | Test, Auto | Pass | `test_api.py::test_rate_limit` |
| AC-26 | Test, Auto | Pass | `test_api.py::test_audit_chain_and_fail_closed` |
| AC-27 | Test + Analysis | Pass; signed off 2026-12-04 by dredinbo15 ([sign-offs](#sign-offs)) | `test_req10_performance.py::test_query_performance`: p95 18 ms on PostgreSQL on 2026-12-04 (24 ms on SQLite); [analysis](#ac-27-and-ac-28-analysis) |
| AC-28 | Test + Analysis | Pass; signed off 2026-12-04 by dredinbo15 ([sign-offs](#sign-offs)) | `test_req11_accuracy.py::test_detection_accuracy`: 3 seeds, 28/28 detected, 0 false alarms; [analysis](#ac-27-and-ac-28-analysis) |
| AC-29 | Demonstration, Manual | Pass; demonstrated 2026-12-07 | [record](#ac-29-clean-clone-startup) |
| AC-30 | Inspection, Manual | Pass, with the documented exceptions accepted; signed off 2026-12-04 by dredinbo15 ([sign-offs](#sign-offs)) | [inspection](#ac-30-single-configuration-file) |

## How the newer automated tests work

- **AC-07 and AC-28** use [tests/scenarios.py](../tests/scenarios.py). It writes attack and baseline traffic as log lines in the lab servers' formats, then collects them with `worker.collection_cycle`, the same call the collector service makes, while stepping a fixed clock one 60 s interval at a time. Parsing, storage and detection are production code; only the lab servers and the wall clock are simulated. Each attack comes from its own address, so ground truth matches clusters by (rule, client IP). The baseline includes near misses that stay just under each threshold: 4 failed logins, 15 distinct 404s, 8 MB of downloads. Lowering R1 or R4 makes those near misses show up as false alarms, so the scorer can fail.
- **AC-07** measures latency from the line that completes a rule's condition (for example, the 5th failed login) to the cluster's `created_at`.
- **AC-23** serves the API with the service's own uvicorn config (`sec450.api.__main__.server_config`) on a local port. A control server that accepts TLS 1.0 and 1.1 first proves that the local OpenSSL can still offer them. Otherwise the test skips instead of passing vacuously. The test fails if the TLS 1.2 floor is removed.
- **AC-27** seeds 100,800 events over 30 days: one hash-chained batch per source per hour, 439 clusters, and 335 reports for the high and critical ones. It then sends 200 mixed queries through the full `/v1` stack. The rate limit is raised for that test only, because AC-25 covers it separately.

## Manual steps

### AC-08 Thresholds configurable without code changes

On the stack host: in `config.yaml`, set R1's `threshold` from 5 to 3. Then run `docker compose up -d` and send 3 failed SSH logins from one address:

```sh
docker compose exec traffic-gen python -c "import traffic; [traffic.failed_ssh_login('nobody', 'wrong') for _ in range(3)]"
```

The `traffic-gen` container's own bursts also come from that address, so send these right after a `ground_truth` line in `docker compose logs traffic-gen`, while it is quiet. Wait for the next collection, then check `/v1/clusters` for an R1 cluster. `git status` should show no tracked file changed, because `config.yaml` is ignored by git. Set the threshold back afterward.

| Date | Who | Cluster created? | Tracked files changed | Result |
|------|-----|------------------|-----------------------|--------|
| 2026-12-04 01:43–01:45 UTC | Run by Claude Code at dredinbo15's request, on the live stack | Yes: R1 cluster 3258 (high), created 01:44:35, 58 s after the 3 failed logins (user `ac08demo`); it holds exactly those 3 events | None: `git status` and `git diff` empty; `config.yaml` is ignored (`!!`) | Pass |

Steps: R1 `threshold` 5 → 3 in `config.yaml`, `docker compose restart collector` (it then read threshold 3), 3 failed SSH logins sent from `traffic-gen` while no other failed login was in R1's 5-minute window, cluster checked, then `config.yaml` restored byte for byte and the collector restarted (threshold 5 again). Cluster 3258 is a demo cluster; its report and AI assessment are generated like any other.

### AC-12 AI assessment usefulness

Needs `triage.client: claude`; the mock's explanations don't count. Pull clusters that have an `ai_assessment` whose `model` is a Claude model:

```sh
curl -k -H "Authorization: Bearer <key>" "https://localhost/v1/clusters?limit=50"
```

Two team members each rate the same 10 explanations as reasonable or not reasonable, independently. Pass: at least 8 of 10 are rated reasonable by both. A failure is recorded as a finding, not a blocker.

The 10 explanations, chosen at random from the last 7 days' Claude assessments, are in [manual-checks/ac12-rating-sheet.md](manual-checks/ac12-rating-sheet.md), with a column for each rater.

| Date | Rater 1 | Rater 2 | Rated reasonable by both (≥ 8 of 10) | Result |
|------|---------|---------|--------------------------------------|--------|
| 2026-12-13 | Stephen Corya: 10 of 10 | Kyle Kirkwood: 10 of 10 | 10 of 10 | Pass |

### AC-16 Report readability

A teammate who didn't write `sec450/reports.py` gets one brute-force (R1), one injection (R3) and one large-transfer (R4) report from `/v1/reports/<id>`. Using only those reports, they answer who, what, where and when for each. Pass: all 12 answers are correct.

The three reports (R1, R3 and R4, labelled A to C) are in [manual-checks/ac16-reports/](manual-checks/ac16-reports/), with the [answer sheet](manual-checks/ac16-answer-sheet.md). The answer key is kept outside the repo, so the teammate answering can't see it; whoever checks the answers gets it from dredinbo15.

| Date | Answered by | Checked by | Correct | Result |
|------|-------------|------------|---------|--------|
| 2026-12-13 | Stephen Corya (never committed to `sec450/reports.py`) | dredinbo15, against the answer key | 12 of 12 | Pass |

### AC-29 Clean-clone startup

On a machine with only Docker, a teammate who didn't write the deployment files clones the repo. They run `cp config.example.yaml config.yaml`, optionally add `ANTHROPIC_API_KEY` to `.env`, then run `docker compose up --build -d`. They time how long it takes until `docker compose ps` shows collector and api healthy. Then they check for a brute-force report: `docker compose logs traffic-gen` shows the `ssh_bruteforce` ground truth, and `/v1/reports` lists an R1 report.

| Date | Who | Machine | Time to healthy (≤ 600 s) | R1 report? | Result |
|------|-----|---------|---------------------------|------------|--------|
|12/7/26 | Brandon Baker | Windows PC, Docker Desktop | 291 s | Yes, report ID 1 | Pass |

### AC-27 and AC-28 analysis

On the reference host (4 CPU cores, 8 GB RAM), run with `-s` to print the numbers:

```sh
pytest -s tests/test_req10_performance.py tests/test_req11_accuracy.py
```

AC-27 prints p50, p95 and max, plus the 5 slowest queries for the outlier review. AC-28 prints each attack's ground-truth line and a per-seed score. Results on 2026-10-31 on a 4-core, 8 GB host: p95 24 ms, max 73 ms, with `/v1/logs?limit=1000` the slowest kind of query. Each of seeds 1, 2 and 3 gave 28/28 detected and 0/28 false alarms.

AC-27 rerun on PostgreSQL on 2026-11-18, same host and seed (four runs): p50 8 to 9 ms, p95 20 to 21 ms, max 47 to 69 ms. `/v1/logs?limit=1000` is still the slowest kind of query, at 47 to 60 ms. The seed now loads with COPY; the queries, the 100,800 events and the full `/v1` stack are unchanged. Before the API reused its connections, p95 was 69 ms, because each request opened three new connections (~11 ms each).

Rerun on 2026-12-04 on PostgreSQL, same 4-core, 8 GB host: AC-27 p50 8 ms, p95 18 ms, max 45 ms, 200 queries and no errors. AC-28 seeds 1, 2 and 3 each gave 28/28 detected and 0/28 false alarms.

**Outlier review (AC-27):** the 4 slowest queries (42 to 45 ms) were all `/v1/logs?limit=1000` over 1 to 6 days, and the next was `/v1/events?limit=10` at 28 ms. `/v1/logs` returns up to 1,000 raw lines and masks each one, so its time grows with the result size. That's the query's real cost, not a measurement problem, and it is about 45 times under the 2 s limit.

**Analysis (AC-28):** detection is 100% with no false alarms in all three seeded runs. The near-miss clients (4 failed logins, 15 distinct 404s, 8 MB of downloads) stayed under every threshold. Lowering R1 or R4 makes them false alarms, so the scorer can fail. These numbers come from synthetic traffic and are likely optimistic for real traffic (DD-03, [limitations](limitations.md) #25).

### Migration to PostgreSQL

On 2026-11-18, a dry run of `python -m sec450.migrate_sqlite` copied a snapshot of the live SQLite database. It held 51,985 batches, 578,019 raw lines and events, 2,431 clusters, 2,023 reports, 24 API keys and 16,145 audit entries. All 17 tables compared row for row with the source, and both chains verified intact on PostgreSQL. The copy took 43 s and the checks 10 s. A new audit entry written after the copy continued both the id sequence and the chain.

Limits to note in the analysis: the scenario set is synthetic (DD-03), so accuracy on real traffic would likely be lower. The live `traffic-gen` sends everything from one container address, so its `ground_truth` lines can't be scored per address the way the test scores them.

## Sign-offs

Signed off on 2026-12-04 by dredinbo15 (Team 102). Each was rechecked that day against the PostgreSQL build before sign-off:

| AC | Rechecked on 2026-12-04 | Decision |
|----|-------------------------|----------|
| AC-20 | Only the collector's two `INSERT`s write `raw_line`; the `raw_line_no_update` trigger exists in the live database and `test_raw_line_update_rejected` passes | Pass |
| AC-24 | All 33 stored keys (5 active) are 64-character SHA-256 hashes; no audit entry's parameters contain a key; neither `config.yaml` nor `config.example.yaml` holds one | Pass |
| AC-27 | p95 18 ms, max 45 ms; outliers reviewed above (result size, not the harness) | Pass |
| AC-28 | 3 seeds, 28/28 detected, 0 false alarms; analysis above | Pass |
| AC-30 | All application settings come from `config.yaml`; secrets from `.env`. The Compose and lab values in the table below must match it by hand | Pass, with those exceptions accepted as documented |

## Inspections

These were done on 2026-10-31 as input for the team's sign-off, and rechecked on 2026-12-04 (above).

### AC-20 Raw lines immutable

No code path in `sec450/` runs `UPDATE`, or an upsert (`INSERT ... ON CONFLICT`), on `raw_line`. The only writes are the `INSERT` in `collector.py`, the cascading `DELETE` from retention (REQ-08), and the one-time `COPY` in `migrate_sqlite.py`. The `raw_line_no_update` trigger in `db.py` (PL/pgSQL since 2026-11-18) rejects any `UPDATE`, and `test_raw_line_update_rejected` checks it.

### AC-24 Key storage

`keys.py` stores only the SHA-256 hash, and the key is printed once. `config.example.yaml` holds no keys. On the running stack, all 10 rows in `api_key` are 64-character hex hashes, and no audit entry's parameters contain a key. The dashboard's own key is in `.env` (`DASHBOARD_API_KEY`). That is a client credential the dashboard sends (DD-16), not server-side key storage.

### AC-30 Single configuration file

All application settings come from `config.yaml` through `sec450.config.load_config()`. `SEC450_CONFIG` picks the file. Secrets come from `.env` by design: `ANTHROPIC_API_KEY`, `POSTGRES_PASSWORD`, and the dashboard's key as `SEC450_API_KEY`. The `database` section of `config.yaml` names the variable that holds the password (`database.password_env`).

Fixed in this pass: the api healthcheck in `docker-compose.yml` hard-coded port 8443. It now reads `api.port` from `config.yaml`.

Compose and lab values that must match `config.yaml` but can't read it, because Compose doesn't parse YAML config files:

| Value | Where | Must match |
|-------|-------|------------|
| Container port `8443` in `443:8443` | `docker-compose.yml` (api) | `api.port` |
| `https://api:8443` | `docker/cloudflared/config.yml` | `api.port` |
| `172.20.0.10`, `172.20.0.0/24` | `docker-compose.yml` (lab-nginx, lab network) | `collector.trusted_proxies` |
| Hostnames `ssh01`, `web01`, `app01`; `TZ` | `docker-compose.yml` (lab servers) | `sources[].host`, `sources[].timezone` |
| Port `8501` | `docker-compose.yml` (dashboard), `docker/cloudflared/dashboard.yml` | Streamlit command line (not in `config.yaml`) |
| `POSTGRES_DB`/`POSTGRES_USER` `sec450`, host `postgres` | `docker-compose.yml` (postgres) | `database.name`, `database.user`, `database.host` |
| Tunnel IDs, `COMPOSE_PROFILES`, `DASHBOARD_PUBLIC_ORIGIN` | `.env` | Compose-level options, not application settings |

For sign-off, the team should either accept these as documented exceptions or narrow AC-30 to "every application setting".
