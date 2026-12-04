# Team 102 → Team 105: findings from cross-team testing of the incident API

Sent to Team 105 on 2026-12-04. Tested 2026-10-18 to 2026-12-04 against `https://sec450-incident-api.onrender.com`, with our course tester, our 59-test suite written against Team 105's own OpenAPI contract (`sec450/pod_tests`), and manual requests. All write tests ran in Team 105's isolated `/system` session stores; we never wrote to or reset their production store. Findings 1–3 were rechecked with read-only requests on 2026-12-04.

**What works well:** the course interface (`/system/test/setup` and `/test/report`) and per-session isolation through `X-Test-Session-Id`. Input validation and the assessment → review → link → disclosure workflow behave as the spec says. 56 of our 59 contract tests pass, and both Phase 3 runs produced well-formed reports.

## Findings

Most serious first.

1. **No authentication on any endpoint (high).** The OpenAPI document defines no security scheme. `GET /api/v1/incidents` returns every incident, with full log contents, to anyone: it returned 200 without credentials on 2026-12-04, and our tester's missing-key and wrong-key checks both got 200. By the same spec, anyone can create incidents, assess them, or review them under any `reviewer` name (pushing an incident to `MATERIAL_CONFIRMED`), and draft disclosures. *Suggestion:* require a key or token on `/api/v1/...` and return 401 without it. The course spec allows authentication if you document how testers get access.
2. **Public reset endpoint in production (high).** `POST /api/v1/test/reset` exists on the production API (OPTIONS returns 405, so the route is there) and needs no credentials. We never called it. Anyone could wipe the production data. *Suggestion:* serve reset only inside `/system` test sessions, or protect it.
3. **Duplicate submissions aren't deduplicated (medium; spec mismatch).** The spec says resubmitting a Team 102 report returns 200 with the existing incident ("Existing Team 102 report incident"). On 2026-12-04 an identical second submission returned 201 with a new id. Production holds 4 sets of duplicates, including two copies of `sec450 R1 report 1` created 0.6 s apart.
4. **Course session capacity ran out (high for grading).** From at least 2026-11-22 until 2026-12-04, `POST /system/test/setup` returned `503 Course session capacity reached; existing sessions are retained`, which blocks every tester, the graders' included. Our own runs helped fill it; our suite now opens at most 2 sessions per run. *Suggestion:* expire idle sessions (for example after an hour), or let a session be deleted.
5. **The host's firewall blocks incidents that contain attack strings (medium).** Since 2026-10-18, `POST /api/v1/incidents` returns an HTML "Blocked" page with HTTP 403 when `log` contains strings like `../`, `' OR 1=1` or `<script>`. That isn't a JSON `ErrorResponse` and isn't in the spec. Injection incidents can't be delivered (our report 441), which is why our automatic forwarding is paused. *Suggestion:* a firewall exception for that path, since incident logs will contain attack strings by nature.
6. **Requests without a session header go to the newest session (low).** A `/system/api/...` request without `X-Test-Session-Id` goes to whichever session was created last, so two testers working at once could see each other's data. *Suggestion:* require the header and return 400 without it.
7. **`ErrorResponse.field` holds a parser position (low).** Malformed JSON returns `{"error": "INVALID_REQUEST", "message": "JSON decode error", "field": "9"}`. The spec says `field` names the field or is null.
8. **Test data in production (low; a result of #1).** Production holds three `string`/`string` incidents (Swagger's placeholder values) and a `Test` incident from source `adderall` marked `MATERIAL_CONFIRMED`.
9. **Workflow and size limits (informational).**
   - The disclosure's `final` is fixed to `false`, and no endpoint reaches the `CLOSED` state (Team 105's own tester notes the latter).
   - `log` has no maximum length, and `GET /api/v1/incidents` has no paging.

## Phase 3 results (2026-12-04)

| Direction | Pass / fail / error / skip | Report format | Record |
|---|---|---|---|
| Team 102 tester → Team 105 `/system` | 2 / 2 / 0 / 24 | well-formed | [crosscheck-102-to-105.json](crosscheck-102-to-105.json) |
| Team 105 tester → Team 102 `https://seclog.redinbo.win/system` | 0 / 4 / 0 / 42 | well-formed | [crosscheck-105-to-102.json](crosscheck-105-to-102.json) |

Most checks skip in both directions because the two systems implement different APIs (our log-query API, their incident API). Pod C needs one shared specification.

Our suite's full output: [pod-tests-105-2026-12-04.txt](pod-tests-105-2026-12-04.txt); the suite: [sec450/pod_tests](../../sec450/pod_tests/README.md).
