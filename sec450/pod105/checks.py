"""Team 102 -> Team 105: checks of their incident-management API against their own OpenAPI contract.

Contract: {BASE}/openapi.json (incidents) and {BASE}/test/openapi.json (course interface), base /system.
Each check takes a Pod (the clients and the course session store it works in) and returns a pass
message, raises CheckFailed with the difference spelled out, or raises Skipped. CheckFailed is an
AssertionError and Skipped a unittest.SkipTest, so pytest reports them as a failure and a skip.
Where their behaviour differs from their spec the check fails; we don't bend the expectation to fit.
Checks in FINDINGS record security weaknesses and fail while they exist.

Two runners share these checks: the pytest suite in sec450/pod_tests (run by hand) and the course
tester (sec450/api/testing.py) when it targets their system. Neither writes outside /system, resets a
store, or sends an /api request without X-Test-Session-Id: request_guard refuses those before they
leave the machine. Their host keeps every session and has a capacity limit, so the checks share one
store; only the isolation check needs a second one, and the tester skips it.
"""
from __future__ import annotations

import re
import unittest
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from functools import partial
from typing import Any

import httpx

SESSION_HEADER = "X-Test-Session-Id"
STATES = ("RECEIVED", "UNDER_REVIEW", "POTENTIALLY_MATERIAL", "NOT_MATERIAL", "MATERIAL_CONFIRMED", "CLOSED")
SEED_SOURCE = "team105-candidate-fixtures"   # every new session store starts with two of these
INCIDENT_KEYS = {"id", "title", "log", "occurredAt", "createdAt", "state", "relatedIncidentIds"}   # required
PROTOCOL_SOURCES = {"tester", "system", "communication", "unknown"}
UNKNOWN_ID = "00000000-0000-4000-8000-000000000000"

# A log with none of their materiality indicators, and one with "ransomware" (an indicator, as their seed shows).
QUIET_LOG = "Nov 20 10:00:00 sshd[1]: Failed password for root from 203.0.113.5 port 52114 ssh2"
RANSOM_LOG = "Ransomware note found on file server; shares encrypted"

# The operations in their two OpenAPI documents (checked 2026-12-11), except POST /api/v1/test/reset,
# which these checks never call. Paths are relative to the system base URL.
OPERATIONS = (
    "GET /test", "POST /test/setup", "GET /test/report", "GET /health", "GET /api/v1/health",
    "POST /api/v1/incidents", "GET /api/v1/incidents", "GET /api/v1/incidents/{incidentId}",
    "POST /api/v1/incidents/{incidentId}/assessment", "POST /api/v1/incidents/{incidentId}/review",
    "GET /api/v1/incidents/{incidentId}/reviews", "POST /api/v1/incidents/{incidentId}/related",
    "POST /api/v1/incidents/{incidentId}/disclosure", "GET /api/v1/incidents/{incidentId}/disclosures",
)


class CheckFailed(AssertionError):
    """The target's answer differs from its contract."""


class Skipped(unittest.SkipTest):
    """The check can't apply in this run."""


def ensure(condition: object, message: str) -> None:
    if not condition:
        raise CheckFailed(message)


def request_guard(system_path: str) -> Callable[[httpx.Request], None]:
    """An httpx request hook that refuses requests that could change their production store or land in
    another team's session. system_path is the base path of their course stores ("/system")."""
    def guard(request: httpx.Request) -> None:
        path = request.url.path
        if path.rstrip("/").endswith("/test/reset"):
            raise RuntimeError(f"refusing {request.method} {path}: the checks never reset a store")
        if not path.startswith(system_path + "/") and request.method != "GET":
            raise RuntimeError(f"refusing {request.method} {request.url}: only GETs may go outside {system_path}")
        if path.startswith(system_path + "/api/") and SESSION_HEADER not in request.headers:
            # Headerless /system requests go to whichever session was created last, possibly someone else's.
            raise RuntimeError(f"refusing {request.method} {path} without {SESSION_HEADER}")
    return guard


def operation(method: str, path: str) -> str:
    """The OpenAPI operation of a request path relative to the system base URL:
    POST /api/v1/incidents/<id>/review -> POST /api/v1/incidents/{incidentId}/review."""
    return f"{method} " + re.sub(r"^(/api/v1/incidents)/[^/]+", r"\1/{incidentId}", path)


class Endpoint:
    """A base path on an httpx client, with fixed headers. The tester adds a per-request time limit and a
    response hook (5xx handling and operation coverage); pytest uses the client's own timeout."""

    def __init__(self, client: httpx.Client, prefix: str = "", headers: Mapping[str, str] | None = None,
                 timeout: Callable[[], float] | None = None,
                 on_response: Callable[[httpx.Response], None] | None = None) -> None:
        self.client, self.prefix, self.headers = client, prefix, dict(headers or {})
        self.timeout, self.on_response = timeout, on_response

    def request(self, method: str, path: str, *, params: Mapping[str, str] | None = None, json: Any = None,
                content: bytes | None = None, headers: Mapping[str, str] | None = None) -> httpx.Response:
        r = self.client.request(method, self.prefix + path, params=params, json=json, content=content,
                                headers={**self.headers, **(headers or {})},
                                timeout=self.timeout() if self.timeout else httpx.USE_CLIENT_DEFAULT)
        if self.on_response is not None:
            self.on_response(r)
        return r

    def get(self, path: str, *, params: Mapping[str, str] | None = None,
            headers: Mapping[str, str] | None = None) -> httpx.Response:
        return self.request("GET", path, params=params, headers=headers)

    def post(self, path: str, *, json: Any = None, content: bytes | None = None,
             headers: Mapping[str, str] | None = None) -> httpx.Response:
        return self.request("POST", path, json=json, content=content, headers=headers)


def unprepared_session_id() -> str:
    """An id for requests that must name a session nobody prepared; it is never set up."""
    return f"team102-pytest-{uuid.uuid4().hex}"


@dataclass
class Pod:
    """What a check works with."""
    system: Endpoint                  # {BASE}: /test/..., /health; no session header
    api: Endpoint                     # {BASE}/api/v1, X-Test-Session-Id always set to session_id
    session_id: str                   # the prepared course session store the checks share
    setup_response: httpx.Response | None = None   # the setup that prepared session_id
    no_setup_reason: str = "no setup response was kept for this session"
    open_session: Callable[[], Endpoint] | None = None   # a second fresh store; only the isolation check
    production: Endpoint | None = None                   # their production API; the guard lets only GETs out
    no_isolation_reason: str = "no second session or production client in this run"
    system_report: Any = None         # set by report_for_known_session: the target's GET /test/report body


# --- Response helpers --------------------------------------------------------------------------------------

_OMIT = object()   # payload(field=_OMIT) leaves the field out


def payload(**overrides: Any) -> dict[str, Any]:
    body = {"title": "Team 102 pod test", "log": QUIET_LOG, "occurredAt": "2026-11-20T10:00:00Z",
            "source": "team102-pod-tests"}
    body.update(overrides)
    return {k: v for k, v in body.items() if v is not _OMIT}


def body(r: httpx.Response) -> Any:
    """The JSON body, or a failure that shows what came back instead (their host firewall answers in HTML)."""
    try:
        return r.json()
    except ValueError:
        raise CheckFailed(f"{r.request.method} {r.request.url.path} -> {r.status_code} "
                          f"{r.headers.get('content-type')}, not JSON: {r.text[:300]!r}") from None


def expect(r: httpx.Response, status: int) -> Any:
    ensure(r.status_code == status,
           f"{r.request.method} {r.request.url.path}: expected {status}, got {r.status_code}: {r.text[:400]}")
    return body(r)


def is_datetime(value: Any) -> bool:
    try:
        return isinstance(value, str) and datetime.fromisoformat(value).tzinfo is not None
    except ValueError:
        return False


def as_object(value: Any, what: str) -> dict[str, Any]:
    ensure(isinstance(value, dict), f"{what} should be an object, got {value!r}")
    return value


def check_incident(inc: Any) -> dict[str, Any]:
    """IncidentResponse: required keys present and typed as the spec says."""
    ensure(isinstance(inc, dict), f"IncidentResponse should be an object, got {inc!r}")
    ensure(INCIDENT_KEYS <= inc.keys(), f"IncidentResponse missing {sorted(INCIDENT_KEYS - inc.keys())}")
    ensure(inc["state"] in STATES, f"unknown state {inc['state']!r}")
    ensure(is_datetime(inc["occurredAt"]) and is_datetime(inc["createdAt"]),
           f"timestamps must be date-time: occurredAt {inc['occurredAt']!r}, createdAt {inc['createdAt']!r}")
    ensure(isinstance(inc["relatedIncidentIds"], list), f"relatedIncidentIds is not a list: {inc!r}")
    ensure(inc.get("source") is None or isinstance(inc["source"], str), f"source is not a string: {inc!r}")
    return inc


def check_list(r: httpx.Response) -> list[dict[str, Any]]:
    """200 with a list of IncidentResponse."""
    listed = expect(r, 200)
    ensure(isinstance(listed, list), f"GET {r.request.url.path} should return a list, got {listed!r:.300}")
    return [check_incident(i) for i in listed]


def check_error(r: httpx.Response, status: int, error: str | None = None, field: str | None = None) -> dict:
    """ErrorResponse {error, message, field?} with the expected status, code and field."""
    err = expect(r, status)
    ensure(isinstance(err, dict) and isinstance(err.get("error"), str) and isinstance(err.get("message"), str),
           f"not an ErrorResponse: {err!r}")
    if error is not None:
        ensure(err["error"] == error, f"expected error {error!r}, got {err!r}")
    if field is not None:
        ensure(err.get("field") == field, f"expected field {field!r}, got {err!r}")
    return err


def check_protocol_error(r: httpx.Response, status: int) -> None:
    """ProtocolErrorBody {message, source}, additionalProperties false."""
    err = expect(r, status)
    ensure(isinstance(err, dict) and set(err) == {"message", "source"} and err["message"],
           f"not a ProtocolErrorBody: {err!r}")
    ensure(err["source"] in PROTOCOL_SOURCES, f"source {err['source']!r} not in {sorted(PROTOCOL_SOURCES)}")


def create(api: Endpoint, **overrides: Any) -> dict[str, Any]:
    return check_incident(expect(api.post("/incidents", json=payload(**overrides)), 201))


def get_incident(api: Endpoint, incident_id: str) -> dict[str, Any]:
    return check_incident(expect(api.get(f"/incidents/{incident_id}"), 200))


def assess(api: Endpoint, incident_id: str) -> dict[str, Any]:
    a = expect(api.post(f"/incidents/{incident_id}/assessment"), 200)
    ensure(isinstance(a, dict) and isinstance(a.get("potentiallyMaterial"), bool) and a.get("explanation"),
           f"not an AssessmentResponse: {a!r}")
    ensure(isinstance(a.get("indicators", []), list), f"indicators is not a list: {a!r}")
    return a


def review(api: Endpoint, incident_id: str, decision: str, **extra: Any) -> httpx.Response:
    return api.post(f"/incidents/{incident_id}/review", json={"decision": decision, "reviewer": "Team 102", **extra})


# --- Course interface (/system/test) -------------------------------------------------------------------------

def index_lists_course_endpoints(pod: Pod) -> str:
    """GET /test describes the course interface; graders start here."""
    index = expect(pod.system.get("/test"), 200)
    ensure(isinstance(index, dict) and {"POST /test/setup", "GET /test/report"} <= set(index.get("system", [])),
           f"GET /test does not list the system endpoints: {index!r}")
    return "GET /test lists POST /test/setup and GET /test/report"


def setup_creates_session(pod: Pod) -> str:
    """POST /test/setup with a new id -> 201 SessionResponse echoing the id (the run's shared store)."""
    if pod.setup_response is None:
        raise Skipped(pod.no_setup_reason)
    got = expect(pod.setup_response, 201)
    ensure(got == {"session_id": pod.session_id}, f"setup returned {got!r}, expected {{'session_id': ...}} only")
    return "POST /test/setup -> 201 echoing the session id"


def setup_reused_id_conflicts(pod: Pod) -> str:
    """Preparing the same session id twice -> 409, so one run can't silently take over another's store."""
    check_protocol_error(pod.system.post("/test/setup", json={"session_id": pod.session_id, "setup": {}}), 409)
    return "reusing a session id -> 409 ProtocolErrorBody"


SETUP_BAD_BODIES: list[tuple[str, dict[str, Any]]] = [
    ("no-session-id", {"setup": {}}),                                        # session_id required
    ("empty-session-id", {"session_id": "", "setup": {}}),                   # minLength 1
    ("no-setup", {"session_id": "team102-pytest-no-setup"}),                 # setup required
    ("extra-key", {"session_id": "team102-pytest-extra", "setup": {}, "x": 1}),   # additionalProperties false
]


def setup_rejects_bad_body(pod: Pod, bad: dict[str, Any]) -> str:
    """SystemSetupRequest violations -> 400 ProtocolErrorBody. The ids are fixed, so a target that wrongly
    accepted one would hold at most one extra session, not one per run."""
    check_protocol_error(pod.system.post("/test/setup", json=bad), 400)
    return f"setup body {bad!r} -> 400 ProtocolErrorBody"


def report_for_known_session(pod: Pod) -> str:
    """GET /test/report?session_id= -> 200 SystemReport for a prepared session."""
    sid = pod.session_id
    report = expect(pod.system.get("/test/report", params={"session_id": sid}), 200)
    ensure(isinstance(report, dict) and set(report) == {"session_id", "coverage"} and report["session_id"] == sid,
           f"not a SystemReport for {sid}: {report!r}")
    code = report["coverage"]["code"]
    ensure(isinstance(code, dict) and {"covered", "total", "basis"} == set(code) and code["basis"],
           f"coverage.code should be {{covered, total, basis}}: {code!r}")
    pod.system_report = report
    return "GET /test/report -> 200 SystemReport with coverage.code"


def report_unknown_session_404(pod: Pod) -> str:
    check_protocol_error(pod.system.get("/test/report", params={"session_id": unprepared_session_id()}), 404)
    return "report for an unknown session -> 404 ProtocolErrorBody"


def report_without_session_id_400(pod: Pod) -> str:
    check_protocol_error(pod.system.get("/test/report"), 400)
    return "report without session_id -> 400 ProtocolErrorBody"


def unknown_session_header_404(pod: Pod) -> str:
    """An API request naming a session that was never prepared is refused, not served from another store."""
    r = pod.system.get("/api/v1/incidents", headers={SESSION_HEADER: unprepared_session_id()})
    ensure(r.status_code == 404, f"expected 404 for an unknown session, got {r.status_code}: {r.text[:300]}")
    return "an unknown X-Test-Session-Id -> 404"


def health(pod: Pod) -> str:
    """GET /health and GET /api/v1/health -> 200."""
    expect(pod.system.get("/health"), 200)
    expect(pod.api.get("/health"), 200)
    return "GET /health and GET /api/v1/health -> 200"


# --- Session isolation: the Team 102 -> Team 105 integration test ------------------------------------------

def team102_integration_incident_is_isolated(pod: Pod) -> str:
    """Create our integration incident, read it back, and confirm it exists only in this session's store.

    The second session must start with just their two seed incidents: nothing from ours or from production.
    """
    if pod.open_session is None or pod.production is None:
        raise Skipped(pod.no_isolation_reason)
    sent = payload(title="Team 102 Integration Test", log="Team 102 -> Team 105 integration check",
                   source="Team 102")
    created = check_incident(expect(pod.api.post("/incidents", json=sent), 201))
    got = get_incident(pod.api, created["id"])
    ensure(got["id"] == created["id"], f"read back id {got['id']}, created {created['id']}")
    ensure((got["title"], got["log"], got["source"]) == (sent["title"], sent["log"], sent["source"]),
           f"read back {got!r}, sent {sent!r}")
    ensure(got["state"] == "RECEIVED", f"a new incident should be RECEIVED, got {got['state']}")

    r = pod.production.get(f"/api/v1/incidents/{created['id']}")   # read-only
    ensure(r.status_code == 404, f"session incident visible in production: {r.status_code} {r.text[:300]}")

    other = pod.open_session()
    check_error(other.get(f"/incidents/{created['id']}"), 404, "INCIDENT_NOT_FOUND")
    fresh = check_list(other.get("/incidents"))
    ensure(len(fresh) == 2 and {i["source"] for i in fresh} == {SEED_SOURCE}, f"fresh store holds {fresh}")
    return "the incident is in this session only: 404 in production and in a fresh session"


# --- Create validation ------------------------------------------------------------------------------------

def create_returns_incident(pod: Pod) -> str:
    """POST /incidents -> 201 IncidentResponse: input echoed, state RECEIVED, nothing assessed or linked."""
    sent = payload()
    inc = create(pod.api)
    ensure((inc["title"], inc["log"], inc["source"]) == (sent["title"], sent["log"], sent["source"]),
           f"created {inc!r}, sent {sent!r}")
    ensure(datetime.fromisoformat(inc["occurredAt"]) == datetime.fromisoformat(sent["occurredAt"]),
           f"occurredAt {inc['occurredAt']}, sent {sent['occurredAt']}")
    ensure(inc["state"] == "RECEIVED", f"a new incident should be RECEIVED, got {inc['state']}")
    ensure(inc.get("assessment") is None and inc.get("review") is None and inc["relatedIncidentIds"] == [],
           f"a new incident should have no assessment, review or links: {inc!r}")
    return "POST /incidents -> 201, input echoed, state RECEIVED"


def create_without_source(pod: Pod) -> str:
    """source is optional; the response then carries source null."""
    inc = create(pod.api, source=_OMIT)
    ensure(inc.get("source") is None, f"source should be null when omitted, got {inc.get('source')!r}")
    return "an incident without source -> 201 with source null"


def create_title_at_limit(pod: Pod) -> str:
    """A 200-character title is the maximum and is accepted."""
    ensure(create(pod.api, title="t" * 200)["title"] == "t" * 200, "the 200-character title was not echoed")
    return "a 200-character title -> 201"


CREATE_INVALID: list[tuple[str, dict[str, Any], str]] = [
    ("missing-title", {"title": _OMIT}, "title"),
    ("missing-log", {"log": _OMIT}, "log"),
    ("missing-occurredAt", {"occurredAt": _OMIT}, "occurredAt"),
    ("extra-field", {"severity": "high"}, "severity"),           # additionalProperties false
    ("title-201", {"title": "t" * 201}, "title"),                 # maxLength 200
    ("empty-title", {"title": ""}, "title"),                      # minLength 1
    ("empty-log", {"log": ""}, "log"),                            # minLength 1
    ("bad-occurredAt", {"occurredAt": "yesterday"}, "occurredAt"),   # format date-time
    ("source-101", {"source": "s" * 101}, "source"),              # maxLength 100
]


def create_rejects_invalid(pod: Pod, overrides: dict[str, Any], field: str) -> str:
    """CreateIncident violations -> 400 ErrorResponse naming the offending field; nothing is stored."""
    before = len(check_list(pod.api.get("/incidents")))
    check_error(pod.api.post("/incidents", json=payload(**overrides)), 400, "INVALID_REQUEST", field)
    ensure(len(check_list(pod.api.get("/incidents"))) == before, "a rejected incident was stored")
    return f"400 INVALID_REQUEST naming {field!r}, nothing stored"


NON_JSON_BODIES: list[tuple[str, dict[str, str], bytes]] = [
    ("text-plain", {"Content-Type": "text/plain"}, b'{"title": "x"}'),
    ("form", {"Content-Type": "application/x-www-form-urlencoded"}, b"title=x"),
]


def create_non_json_415(pod: Pod, headers: dict[str, str], content: bytes) -> str:
    """A body that isn't application/json -> 415 ErrorResponse."""
    check_error(pod.api.post("/incidents", headers=headers, content=content), 415)
    return f"{headers['Content-Type']} body -> 415 ErrorResponse"


def create_malformed_json_400(pod: Pod) -> str:
    """Broken JSON -> 400 ErrorResponse. `field` is optional, but when set it should name a request field."""
    err = check_error(pod.api.post("/incidents", headers={"Content-Type": "application/json"}, content=b'{"title":'),
                      400, "INVALID_REQUEST")
    ensure(err.get("field") in (None, "body"),
           f"ErrorResponse.field should be a field name or null, got {err.get('field')!r} (a parser offset?)")
    return "malformed JSON -> 400 INVALID_REQUEST"


# --- Read, list and filter --------------------------------------------------------------------------------

def get_unknown_id_404(pod: Pod) -> str:
    check_error(pod.api.get(f"/incidents/{UNKNOWN_ID}"), 404, "INCIDENT_NOT_FOUND")
    return "unknown id -> 404 INCIDENT_NOT_FOUND"


def list_includes_created(pod: Pod) -> str:
    """GET /incidents returns every incident in the store, the new one included."""
    inc = create(pod.api)
    listed = {i["id"]: i for i in check_list(pod.api.get("/incidents"))}
    ensure(inc["id"] in listed, f"the new incident {inc['id']} is not listed")
    ensure(listed[inc["id"]] == inc, f"listed {listed[inc['id']]!r}, created {inc!r}")
    return f"the list ({len(listed)} incidents) holds the new incident unchanged"


def filter_by_state(pod: Pod, state: str) -> str:
    """?state= returns only incidents in that state; a new incident shows up under RECEIVED only."""
    inc = create(pod.api)
    listed = check_list(pod.api.get("/incidents", params={"state": state}))
    ensure(all(i["state"] == state for i in listed), f"?state={state} returned {[i['state'] for i in listed]}")
    ensure((inc["id"] in {i["id"] for i in listed}) == (state == "RECEIVED"),
           f"the new RECEIVED incident {'is missing from' if state == 'RECEIVED' else 'is in'} ?state={state}")
    return f"?state={state} returned {len(listed)} incidents, all {state}"


UNKNOWN_STATES = ("BOGUS", "received")


def filter_unknown_state_400(pod: Pod, state: str) -> str:
    check_error(pod.api.get("/incidents", params={"state": state}), 400, "INVALID_REQUEST", "state")
    return f"?state={state} -> 400 naming 'state'"


# --- Assessment -> review -> related -> disclosure workflow ---------------------------------------------

def assessment_without_indicators_goes_under_review(pod: Pod) -> str:
    """RECEIVED --assessment--> UNDER_REVIEW when nothing looks material; the assessment is stored on the incident."""
    inc = create(pod.api)
    a = assess(pod.api, inc["id"])
    ensure(a["potentiallyMaterial"] is False, f"a log without indicators was assessed material: {a!r}")
    got = get_incident(pod.api, inc["id"])
    ensure(got["state"] == "UNDER_REVIEW", f"expected UNDER_REVIEW, got {got['state']}")
    ensure(got.get("assessment") == a, f"stored assessment {got.get('assessment')!r}, returned {a!r}")
    return "assessment without indicators -> UNDER_REVIEW, stored on the incident"


def assessment_with_indicator_is_potentially_material(pod: Pod) -> str:
    """RECEIVED --assessment--> POTENTIALLY_MATERIAL when the log holds an indicator (ransomware)."""
    inc = create(pod.api, title="Ransomware on file server", log=RANSOM_LOG)
    a = assess(pod.api, inc["id"])
    ensure(a["potentiallyMaterial"] is True and a.get("indicators"), f"ransomware not assessed material: {a!r}")
    state = get_incident(pod.api, inc["id"])["state"]
    ensure(state == "POTENTIALLY_MATERIAL", f"expected POTENTIALLY_MATERIAL, got {state}")
    return "assessment with ransomware -> POTENTIALLY_MATERIAL"


def second_assessment_409(pod: Pod) -> str:
    inc = create(pod.api)
    assess(pod.api, inc["id"])
    check_error(pod.api.post(f"/incidents/{inc['id']}/assessment"), 409, "INVALID_STATE")
    return "a second assessment -> 409 INVALID_STATE"


def review_before_assessment_409(pod: Pod) -> str:
    """A human review needs an assessment first."""
    inc = create(pod.api)
    check_error(review(pod.api, inc["id"], "MATERIAL"), 409, "INVALID_STATE")
    return "review before assessment -> 409 INVALID_STATE"


def not_material_review(pod: Pod) -> str:
    """UNDER_REVIEW --review NOT_MATERIAL--> NOT_MATERIAL; no disclosure can be drafted from there."""
    inc = create(pod.api)
    assess(pod.api, inc["id"])
    got = check_incident(expect(review(pod.api, inc["id"], "NOT_MATERIAL"), 200))
    ensure(got["state"] == "NOT_MATERIAL", f"expected NOT_MATERIAL, got {got['state']}")
    rev = as_object(got.get("review"), "the incident's review")
    ensure(rev.get("decision") == "NOT_MATERIAL", f"review not stored: {got!r}")
    ensure(rev.get("rationale") is None and is_datetime(rev.get("reviewedAt")),
           f"review should have no rationale and a date-time reviewedAt: {rev!r}")
    check_error(pod.api.post(f"/incidents/{inc['id']}/disclosure"), 409, "INVALID_STATE")
    return "NOT_MATERIAL review -> NOT_MATERIAL; disclosure then 409"


def disclosure_needs_material_review(pod: Pod) -> str:
    """An assessed but unreviewed incident can't get a disclosure draft."""
    inc = create(pod.api)
    assess(pod.api, inc["id"])
    check_error(pod.api.post(f"/incidents/{inc['id']}/disclosure"), 409, "INVALID_STATE")
    return "disclosure before a MATERIAL review -> 409 INVALID_STATE"


def full_workflow(pod: Pod) -> str:
    """assessment -> MATERIAL review -> link related -> disclosure, with the history endpoints.

    RECEIVED -> POTENTIALLY_MATERIAL -> MATERIAL_CONFIRMED; linking and drafting don't change the state.
    """
    api = pod.api
    a = create(api, title="Ransomware on file server", log=RANSOM_LOG)
    b = create(api, title="Related outbound transfer")
    assess(api, a["id"])

    reviewed = check_incident(expect(review(api, a["id"], "MATERIAL", rationale="Encrypted shares"), 200))
    ensure(reviewed["state"] == "MATERIAL_CONFIRMED", f"expected MATERIAL_CONFIRMED, got {reviewed['state']}")
    rev = as_object(reviewed.get("review"), "the incident's review")
    ensure(rev.get("decision") == "MATERIAL" and rev.get("reviewer") == "Team 102"
           and rev.get("rationale") == "Encrypted shares" and is_datetime(rev.get("reviewedAt")),
           f"review not stored as sent: {rev!r}")
    check_error(review(api, a["id"], "NOT_MATERIAL"), 409, "INVALID_STATE")   # one review per incident

    linked = check_incident(expect(api.post(f"/incidents/{a['id']}/related", json={"relatedIncidentId": b["id"]}),
                                   200))
    ensure(linked["relatedIncidentIds"] == [b["id"]] and linked["state"] == "MATERIAL_CONFIRMED",
           f"after linking: related {linked['relatedIncidentIds']}, state {linked['state']}")
    ensure(a["id"] in get_incident(api, b["id"])["relatedIncidentIds"], "link is one-sided")
    check_error(api.post(f"/incidents/{a['id']}/related", json={"relatedIncidentId": b["id"]}), 409,
                "DUPLICATE_RELATION")
    check_error(api.post(f"/incidents/{a['id']}/related", json={"relatedIncidentId": a["id"]}), 409,
                "DUPLICATE_RELATION")

    d = expect(api.post(f"/incidents/{a['id']}/disclosure"), 200)
    ensure(isinstance(d, dict) and d.get("incidentId") == a["id"] and d.get("final") is False and d.get("draft")
           and is_datetime(d.get("generatedAt")), f"not a draft DisclosureResponse for {a['id']}: {d!r}")
    state = get_incident(api, a["id"])["state"]
    ensure(state == "MATERIAL_CONFIRMED", f"drafting changed the state to {state}")

    reviews = expect(api.get(f"/incidents/{a['id']}/reviews"), 200)
    ensure(isinstance(reviews, list) and len(reviews) == 1 and isinstance(reviews[0], dict) and reviews[0].get("id"),
           f"expected one review with an id: {reviews!r}")
    ensure({k: reviews[0].get(k) for k in rev} == rev, f"review history {reviews[0]!r} differs from {rev!r}")
    disclosures = expect(api.get(f"/incidents/{a['id']}/disclosures"), 200)
    ensure(isinstance(disclosures, list) and len(disclosures) == 1 and isinstance(disclosures[0], dict)
           and disclosures[0].get("id"), f"expected one disclosure with an id: {disclosures!r}")
    ensure({k: disclosures[0].get(k) for k in d} == d, f"disclosure history {disclosures[0]!r} differs from {d!r}")
    return "RECEIVED -> POTENTIALLY_MATERIAL -> MATERIAL_CONFIRMED, two-way link, draft disclosure, histories"


REVIEW_INVALID: list[tuple[str, dict[str, Any], str]] = [
    ("bad-decision", {"decision": "MAYBE", "reviewer": "Team 102"}, "decision"),
    ("empty-reviewer", {"decision": "MATERIAL", "reviewer": ""}, "reviewer"),
    ("no-reviewer", {"decision": "MATERIAL"}, "reviewer"),
    ("extra-field", {"decision": "MATERIAL", "reviewer": "Team 102", "x": 1}, "x"),
]


def review_rejects_invalid(pod: Pod, bad: dict[str, Any], field: str) -> str:
    """ReviewRequest violations -> 400 ErrorResponse naming the field."""
    inc = create(pod.api)
    assess(pod.api, inc["id"])
    check_error(pod.api.post(f"/incidents/{inc['id']}/review", json=bad), 400, "INVALID_REQUEST", field)
    return f"400 INVALID_REQUEST naming {field!r}"


def review_non_json_415(pod: Pod) -> str:
    inc = create(pod.api)
    assess(pod.api, inc["id"])
    check_error(pod.api.post(f"/incidents/{inc['id']}/review", headers={"Content-Type": "text/plain"},
                             content=b"x"), 415)
    return "text/plain review -> 415"


def related_validation(pod: Pod) -> str:
    """LinkRequest: empty id -> 400; an id that doesn't exist -> 404."""
    inc = create(pod.api)
    check_error(pod.api.post(f"/incidents/{inc['id']}/related", json={"relatedIncidentId": ""}), 400,
                "INVALID_REQUEST", "relatedIncidentId")
    check_error(pod.api.post(f"/incidents/{inc['id']}/related", json={"relatedIncidentId": UNKNOWN_ID}), 404,
                "INCIDENT_NOT_FOUND")
    return "empty related id -> 400, unknown related id -> 404"


WORKFLOW_REQUESTS: list[tuple[str, str, dict[str, str] | None]] = [
    ("POST", "assessment", None),
    ("POST", "review", {"decision": "MATERIAL", "reviewer": "Team 102"}),
    ("POST", "related", {"relatedIncidentId": "10500000-0000-4000-8000-000000000001"}),
    ("POST", "disclosure", None),
    ("GET", "reviews", None),
    ("GET", "disclosures", None),
]


def workflow_unknown_incident_404(pod: Pod, method: str, path: str, json: dict[str, str] | None) -> str:
    check_error(pod.api.request(method, f"/incidents/{UNKNOWN_ID}/{path}", json=json), 404, "INCIDENT_NOT_FOUND")
    return f"{method} /incidents/<unknown>/{path} -> 404 INCIDENT_NOT_FOUND"


# --- Security findings -------------------------------------------------------------------------------------

def finding_incidents_readable_without_authentication(pod: Pod) -> str:
    """Incident logs (attacker IPs, affected systems) should need credentials to read; their API has none."""
    r = pod.api.get("/incidents")   # no Authorization header; only the course session id
    ensure(r.status_code in (401, 403), (
        f"SECURITY FINDING: GET /api/v1/incidents without credentials returned {r.status_code} with "
        f"{len(body(r))} incidents. The spec declares no security scheme, so anyone can read, file and review "
        "incidents."))
    return f"GET /api/v1/incidents without credentials -> {r.status_code}"


def finding_duplicate_submissions_accepted(pod: Pod) -> str:
    """Resending the same report should return the existing incident (their spec documents a 200 'Existing Team 102
    report incident' response on POST /incidents), not create a second one."""
    sent = payload(title="Team 102 Integration Test", source="Team 102")
    first = check_incident(expect(pod.api.post("/incidents", json=sent), 201))
    r = pod.api.post("/incidents", json=sent)
    second = check_incident(body(r))
    ensure(r.status_code == 200 and second["id"] == first["id"], (
        f"SECURITY FINDING / SPEC MISMATCH: an identical second submission returned {r.status_code} with a new id "
        f"({second['id']} vs {first['id']}); the spec's 200 'Existing Team 102 report incident' did not happen. "
        "Retries and replays duplicate incidents (production already holds duplicates)."))
    return "an identical resubmission -> 200 with the existing incident"


FINDINGS = (finding_incidents_readable_without_authentication, finding_duplicate_submissions_accepted)


# --- The plan the tester runs --------------------------------------------------------------------------------

@dataclass(frozen=True)
class Planned:
    test_id: str
    run: Callable[[Pod], str]


def _name(fn: Callable[..., str]) -> str:
    return fn.__name__.replace("_", "-")


def plan() -> list[Planned]:
    """Every check, in the order of the pytest suite (sec450/pod_tests/test_team105_incidents.py).
    Test ids are the pytest names without test_, in kebab case, with the parameter id in brackets."""
    def one(fn: Callable[[Pod], str]) -> list[Planned]:
        return [Planned(_name(fn), fn)]

    def each(fn: Callable[..., str], rows: Sequence[tuple[Any, ...]], *names: str) -> list[Planned]:
        return [Planned(f"{_name(fn)}[{pid}]", partial(fn, **dict(zip(names, values, strict=True))))
                for pid, *values in rows]

    return [
        *one(index_lists_course_endpoints), *one(setup_creates_session), *one(setup_reused_id_conflicts),
        *each(setup_rejects_bad_body, SETUP_BAD_BODIES, "bad"),
        *one(report_for_known_session), *one(report_unknown_session_404), *one(report_without_session_id_400),
        *one(unknown_session_header_404), *one(health),
        *one(team102_integration_incident_is_isolated),
        *one(create_returns_incident), *one(create_without_source), *one(create_title_at_limit),
        *each(create_rejects_invalid, CREATE_INVALID, "overrides", "field"),
        *each(create_non_json_415, NON_JSON_BODIES, "headers", "content"),
        *one(create_malformed_json_400),
        *one(get_unknown_id_404), *one(list_includes_created),
        *each(filter_by_state, [(s, s) for s in STATES], "state"),
        *each(filter_unknown_state_400, [(s, s) for s in UNKNOWN_STATES], "state"),
        *one(assessment_without_indicators_goes_under_review), *one(assessment_with_indicator_is_potentially_material),
        *one(second_assessment_409), *one(review_before_assessment_409), *one(not_material_review),
        *one(disclosure_needs_material_review), *one(full_workflow),
        *each(review_rejects_invalid, REVIEW_INVALID, "bad", "field"),
        *one(review_non_json_415), *one(related_validation),
        *each(workflow_unknown_incident_404, [(f"{m}-{p}", m, p, j) for m, p, j in WORKFLOW_REQUESTS],
              "method", "path", "json"),
        *[p for fn in FINDINGS for p in one(fn)],
    ]
