# AC-12 rating sheet: AI assessment usefulness

Two team members rate the same 10 explanations **independently** (don't compare until both are done). For each, mark **R** (reasonable) or **N** (not reasonable): does the explanation correctly describe what the events show, and is its classification and recommended severity defensible for that rule? Pass: at least 8 of 10 rated reasonable by **both** raters. A failure is recorded as a finding, not a blocker.

Selection: all clusters triaged by Claude (`claude-*`) in the 7 days before 2026-12-04, sampled with seed 12: 3 R1, 2 R2, 3 R3, 2 R4 (pool: R1 126, R2 62, R3 62, R4 62). Mock-LLM assessments are excluded. Each cluster can be looked up with `GET /v1/clusters` for more detail.

| # | Cluster | Rule (rule severity) | Events from | AI classification / recommended severity | Rater 1 | Rater 2 |
|---|---------|------------------------|-------------|-------------------------------------------|---------|---------|
| 1 | 2946 | R4 Large data transfer (critical) | `172.20.0.3`, 3 events, 2026-11-27T01:51:30Z to 01:51:34Z | repeated file download (possible bulk data download) / medium | R | R |
| 2 | 2995 | R3 Path traversal or injection (high) | `172.20.0.3`, 9 events, 2026-11-27T20:14:24Z to 20:14:29Z | automated web attack probe (path traversal, SQLi, XSS, command injection) / medium | R | R |
| 3 | 3032 | R1 SSH/app brute force (high) | `172.20.0.3`, 8 events, 2026-11-28T10:07:10Z to 10:07:17Z | credential brute force / medium | R | R |
| 4 | 3060 | R3 Path traversal or injection (high) | `172.20.0.3`, 9 events, 2026-11-28T20:37:40Z to 20:37:45Z | automated injection/traversal probing (multi-vector scan) / medium | R | R |
| 5 | 3061 | R4 Large data transfer (critical) | `172.20.0.3`, 3 events, 2026-11-28T21:00:05Z to 21:00:09Z | repeated file download (likely benign / low-risk) / low |R| R |
| 6 | 3070 | R3 Path traversal or injection (high) | `172.20.0.3`, 9 events, 2026-11-29T00:22:44Z to 00:22:49Z | web attack probing (traversal/SQLi/XSS/command injection) / medium |R | R |
| 7 | 3097 | R1 SSH/app brute force (high) | `172.20.0.3`, 8 events, 2026-11-29T10:30:13Z to 10:30:20Z | credential brute force / password spraying / medium |R | R |
| 8 | 3114 | R2 404 scan (medium) | `172.20.0.3`, 26 events, 2026-11-29T16:53:15Z to 16:53:19Z | directory scan / medium |R | R |
| 9 | 3157 | R1 SSH/app brute force (high) | `172.20.0.3`, 8 events, 2026-11-30T09:00:49Z to 09:00:56Z | credential brute force (password spraying of default usernames) / medium |R | R |
| 10 | 3159 | R2 404 scan (medium) | `172.20.0.3`, 26 events, 2026-11-30T09:46:09Z to 09:46:13Z | directory scan / medium |R | R |

## Explanations

**1. Cluster 2946** (claude-opus-5-5)

> Internal IP 172.20.0.3 fetched /files/dataset-2026.bin three times in 4s, 4 MiB each (~12 MiB total), all 200 and unauthenticated. Identical sizes on the same file suggest retries, a script, or a health/sync job rather than broad exfiltration. Private IP, small volume, single file and no other suspicious activity point to a likely false positive or low impact. Verify the client and whether this file should be publicly accessible.

**2. Cluster 2995** (claude-opus-5-5)

> One internal IP (172.20.0.3) sent a scripted sequence of classic payloads within 6s: traversal to /etc/passwd and /etc/shadow (400), SQLi on /index.html (200, but a static page of 286 bytes, likely ignored), UNION SELECT and XSS on /search (404), command injection on /api/records (401). Nothing shows a successful exploit. The private-range IP and textbook payload order suggest a scanner or security test. Confirm the source is authorized; escalate if not.

**3. Cluster 3032** (claude-opus-5-5)

> One internal IP (172.20.0.3, private/container range) sent 8 failed /api/login attempts in 7s at a fixed ~1s interval, cycling default usernames admin/root/oracle/test twice. This is automated guessing. All attempts failed (401), with no success seen, so medium rather than high. Because the source is internal, it could be a misconfigured service, health check or security test. It could also be a compromised internal host. Verify what 172.20.0.3 is.

**4. Cluster 3060** (claude-opus-5-5)

> Single internal IP 172.20.0.3 sent 7 distinct payloads in ~5s: path traversal (/etc/passwd, /etc/shadow), SQLi (OR 1=1, UNION SELECT), XSS and command injection. Everything failed (400/404/401) except the SQLi on static /index.html, whose 200 with 286 bytes looks like the normal page, not exploitation. The rapid one-per-second pattern from a private container IP suggests a scripted scanner or security test. No sign of success, so medium unless the scan is unauthorized.

**5. Cluster 3061** (claude-opus-5-5)

> Three successful GETs of the same file /files/dataset-2026.bin from internal IP 172.20.0.3 over 4 seconds, each 4 MiB (~12 MiB total, one unique file). No authentication, no enumeration of other files, and an RFC1918 source. This looks like a client retry, a sync job or a health/test fetch rather than exfiltration. The critical rule severity seems overstated. Verify that the host and file are expected, and check whether the file is sensitive.

**6. Cluster 3070** (claude-opus-5-5)

> One internal IP (172.20.0.3, likely Docker network) sent a scripted sequence of payloads in 6s: path traversal, SQLi, XSS, command injection. All failed (400/404/401) except the SQLi on static /index.html (200, 286 bytes, likely the static page ignoring the param). No sign of success. The internal source and textbook payloads suggest a scanner or security test, a possible false positive. Confirm who owns that host. Medium rather than high since nothing succeeded.

**7. Cluster 3097** (claude-opus-5-5)

> 8 failed /api/login attempts from 172.20.0.3 in ~7s at a steady 1/s pace, cycling common default usernames (admin, root, oracle, test) twice. This is automated guessing, but every attempt failed (401) and nothing shows a success. The source is a private Docker-range IP, so it may be an internal scanner, test harness or compromised container. Check whether it is a known security test. Medium because there is no success. Escalate if this host shows a later successful login.

**8. Cluster 3114** (claude-opus-5-5)

> Within 5 seconds, 172.20.0.3 requested 25 well-known sensitive paths (/.env, /.git/config, /wp-login.php, /phpmyadmin, /shell.php, /actuator, /manager/html, backup and SQL dumps). Every request returned 404, so nothing appears exposed or compromised. This is automated recon, and medium fits. The source is a private, Docker-style address, so it may be an internal vulnerability scanner or a test harness (a possible false positive). It could also be a compromised internal host, so verify what that 

**9. Cluster 3157** (claude-opus-5-5)

> 8 failed /api/login attempts in 7s from 172.20.0.3, cycling admin/root/oracle/test twice at exact 1s intervals. That is automated guessing of default accounts. All attempts failed (401), with no success seen. The source is an internal/container RFC1918 address, which could be a compromised internal host, or a benign health check/test script or misconfigured service. That is a possible false positive. I chose medium rather than high because nothing succeeded. Verify what runs on 172.20.0.3.

**10. Cluster 3159** (claude-opus-5-5)

> Single internal IP 172.20.0.3 requested 25 well-known sensitive paths (/.env, /.git/config, /wp-login.php, /phpmyadmin, /shell.php, /actuator, /manager/html, etc.) in ~4 seconds. This is automated vulnerability/directory scanning. All requests returned 404 with small uniform responses, so nothing was exposed. The source is a private (likely Docker) address, which could be an internal scanner or test tool (possible false positive) or a compromised container. Confirm the host's role.

## Result

| Rater | Name | Date | Reasonable (of 10) |
|---|---|---|---|
| 1 | Stephen Corya | 12/13/2026 | 10 |
| 2 | Kyle Kirkwood | 12/13/2026 | 10 |

Rated reasonable by both: 10 of 10 → pass
