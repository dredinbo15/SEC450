# AC-16 answer sheet: report readability

For a teammate who **didn't write the report code** (`sec450/reports.py`). Using only the three reports in [ac16-reports/](ac16-reports/), answer who, what, where and when for each. Don't use the API, the dashboard or the code. Pass: all 12 answers correct (checked against an answer key kept outside the repo).

- **Who:** which client (address, and usernames if any) made the requests
- **What:** what kind of activity it was, and which rule flagged it
- **Where:** which host or service it targeted, and where data went (client and bytes sent)
- **When:** first and last event time (UTC)

| Report | Who | What | Where | When | Correct? |
|---|---|---|---|---|---|
| report-A.json | `172.18.0.6` (private/internal IP); usernames: `admin`, `oracle`, `root`, `test` | SSH/app brute force (8 failed `ssh_login` attempts); flagged by rule **R1** (`SSH/app brute force`, severity `high`) | Targeted host `ssh01`, service `sshd` (`sshd@ssh01`, source `ssh_auth`); data went to `172.18.0.6` (`0` bytes sent) | `2026-12-04T00:36:32.000000Z` to `2026-12-04T00:37:00.000000Z` | 4/4 |
| report-B.json | `172.20.0.3` (no usernames) | Path traversal or injection (9 events: path traversal, SQLi, XSS, and command injection probes); flagged by rule **R3** (`Path traversal or injection`, severity `high`) | Targeted hosts `web01` (`nginx_access` / `nginx_error`) and `app01` (`app` `/api/records`); data went to `172.20.0.3` (`934` bytes sent) | `2026-12-04T01:21:45.000000Z` to `2026-12-04T01:21:50.337604Z` | 4/4 |
| report-C.json | `172.20.0.3` (no usernames) | Large data transfer (3 successful `GET` downloads of `/files/dataset-2026.bin`); flagged by rule **R4** (`Large data transfer`, severity `critical`) | Targeted host `web01` (`nginx_access`); data went to `172.20.0.3` (`12582912` bytes / 12 MiB sent) | `2026-12-01T20:16:51.000000Z` to `2026-12-01T20:16:55.000000Z` | 4/4 |

Answered by: Stephen Corya  Date: 12-13-2026  Checked by: dredinbo15, against the answer key (2026-12-13)  Correct: 12 of 12 → pass
