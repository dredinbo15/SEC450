"""Course testing interface v0.4.2 (sec450/api/testing.py, docs/testing-interface.md).

test_grader_flow_against_own_system replays the course's grading sequence (tester setup with the
target, run, stored report, system report) and applies the interface's format rules
(sec450/api/report_format.py, also used by sec450.crosscheck).
"""
import subprocess
import sys
from datetime import timedelta
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from sec450.api import testing
from sec450.api.app import create_app
from sec450.api.report_format import report_problems
from sec450.keys import create_key
from sec450.mock_llm import MockLLMClient
from sec450.pod105 import checks as pod105
from sec450.timeutil import iso

from .conftest import insert_events
from .fake_incident_api import FakeIncidentApi
from .test_thin_slice import _run_pipeline

SOURCES = {"tester", "system", "communication", "unknown"}
TARGET = "http://testserver"     # TestClient's own host, so the tester treats it as this deployment
POD_TARGET = "https://pod-incidents.example/system"   # Team 105's registered form, served by FakeIncidentApi


@pytest.fixture
def app(slice_cfg, conn, clock):
    _run_pipeline(slice_cfg, conn, clock, MockLLMClient("ok"))     # one R1 cluster and its report
    app = create_app(slice_cfg, clock)
    app.state.tester_client_factory = lambda target, is_self: TestClient(app, base_url=TARGET)
    app.state.tester_now = clock.now
    app.state.tester_tls_probe = lambda: [("tls-plain-http-refused", "pass", "stub"),
                                          ("tls-1.2-accepted", "pass", "stub"),
                                          ("tls-1.3-accepted", "pass", "stub")]
    return app


@pytest.fixture
def client(app):
    return TestClient(app, base_url=TARGET)


def test_grader_flow_against_own_system(client, conn):
    setup = client.post("/tester/test/setup", json={"target_url": TARGET})
    assert setup.status_code == 201, setup.text
    sid = setup.json()["session_id"]
    run = client.post("/tester/test/run", json={"session_id": sid})
    assert run.status_code == 200, run.text
    stored = client.get("/tester/test/report", params={"session_id": sid})
    assert stored.status_code == 200
    system = client.get("/test/report", params={"session_id": sid})
    assert system.status_code == 200 and "code" in system.json()["coverage"]

    report = stored.json()
    assert run.json() == report
    assert report_problems(report, sid, TARGET, same_team=True) == []
    not_passing = [r for r in report["results"] if r["outcome"] != "pass"]
    assert not_passing == [], not_passing
    assert report["coverage"]["component"]["covered"] == report["coverage"]["component"]["total"] == 8
    assert report["coverage"]["system"]["covered"] >= 6
    # Model coverage on a same-team run: REQ-01, 04, 05, 06, 07, 08 and 09 of REQ-01 to REQ-12.
    model = report["coverage"]["model"]
    assert (model["covered"], model["total"]) == (7, 12)
    assert testing.DESIGN_VERSION in model["basis"] and testing.MODEL_MAPPING_URL in model["basis"]

    # The run's key was revoked afterwards, and its requests were audited with the chain intact.
    assert conn.execute("SELECT COUNT(*) FROM api_key WHERE revoked = 0").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM audit_entry").fetchone()[0] > 20


def test_source_ip_filter_skips_past_events_without_a_client_ip(client, conn, clock):
    """Live data: the newest events are mostly sshd healthcheck disconnects with no requester."""
    insert_events(conn, [{"ts": iso(clock.now() - timedelta(seconds=i)), "source": "ssh_auth", "client_ip": None,
                          "action": "sshd_other", "outcome": "unknown"} for i in range(1, 201)])
    sid = client.post("/tester/test/setup", json={"target_url": TARGET}).json()["session_id"]
    results = {r["test_id"]: r for r in client.post("/tester/test/run", json={"session_id": sid}).json()["results"]}
    assert results["filter-source-ip"]["outcome"] == "pass", results["filter-source-ip"]


def test_system_endpoints_also_served_under_system_prefix(client, conn, clock):
    _, key = create_key(conn, clock)
    assert client.get("/system/health").json() == {"status": "ok"}
    assert client.get("/system/test").json() == client.get("/test").json()
    assert client.post("/system/test/setup", json={"session_id": "alias", "setup": {}}).status_code == 201
    assert client.get("/system/test/report", params={"session_id": "alias"}).status_code == 200
    assert client.get("/system/v1/events").status_code == 401                      # still authenticated
    assert client.get("/system/v1/events", headers={"Authorization": f"Bearer {key}"}).status_code == 200
    assert conn.execute("SELECT path FROM audit_entry ORDER BY entry_id DESC LIMIT 1").fetchone()[0] == "/v1/events"
    assert client.get("/systemx/health").status_code == 404


def test_tester_treats_system_prefix_as_this_deployment(client):
    target = TARGET + "/system"
    sid = client.post("/tester/test/setup", json={"target_url": target}).json()["session_id"]
    report = client.post("/tester/test/run", json={"session_id": sid}).json()
    assert report_problems(report, sid, target) == []
    assert [r for r in report["results"] if r["outcome"] != "pass"] == []     # key checks ran, none skipped


def test_each_session_runs_once_and_reports_need_a_finished_run(client):
    sid = client.post("/tester/test/setup", json={"target_url": TARGET}).json()["session_id"]
    assert client.get("/tester/test/report", params={"session_id": sid}).status_code == 409
    assert client.post("/tester/test/run", json={"session_id": sid}).status_code == 200
    again = client.post("/tester/test/run", json={"session_id": sid})
    assert again.status_code == 409 and again.json()["source"] == "tester"


def test_two_runs_in_a_row_are_not_rate_limited(client):
    for _ in range(3):
        sid = client.post("/tester/test/setup", json={"target_url": TARGET}).json()["session_id"]
        results = client.post("/tester/test/run", json={"session_id": sid}).json()["results"]
        assert all(r["outcome"] == "pass" for r in results), results


@pytest.mark.parametrize("path,body,status", [
    ("/tester/test/setup", {}, 400),
    ("/tester/test/setup", {"target_url": ""}, 400),
    ("/tester/test/setup", {"target_url": "http://example.com"}, 400),     # not https
    ("/tester/test/run", {}, 400),
    ("/tester/test/run", {"session_id": "nope"}, 404),
    ("/test/setup", {}, 400),
    ("/test/setup", {"session_id": "s1", "setup": "x"}, 400),
])
def test_bad_requests_get_problem_bodies(client, path, body, status):
    r = client.post(path, json=body)
    assert r.status_code == status
    assert r.json()["message"] and r.json()["source"] in SOURCES


def test_system_setup_and_report(client):
    assert client.post("/test/setup", json={"session_id": "s1", "setup": {}}).status_code == 201
    assert client.post("/test/setup", json={"session_id": "s1"}).status_code == 409
    r = client.get("/test/report", params={"session_id": "s1"})
    assert r.status_code == 200 and r.json()["coverage"]["code"]["basis"]
    assert client.get("/test/report").status_code == 400
    assert client.get("/test/report", params={"session_id": "other"}).status_code == 404
    assert client.get("/tester/test/report", params={"session_id": "other"}).status_code == 404


def test_tester_refuses_internal_targets(app, client):
    from sec450.api.testing import public_target_guard
    app.state.tester_target_guard = public_target_guard
    for target in ("https://127.0.0.1", "https://localhost:8443", "https://10.0.0.5", "https://user:pw@example.com"):
        r = client.post("/tester/test/setup", json={"target_url": target})
        assert r.status_code == 400, target


def test_external_target_without_key_skips_key_checks(app, client):
    """Another team's system: setup is forwarded to it, and checks needing our key are skipped."""
    app.state.tester_target_guard = lambda target: None
    target = "https://pod-mate.example"
    sid = client.post("/tester/test/setup", json={"target_url": target}).json()["session_id"]
    report = client.post("/tester/test/run", json={"session_id": sid}).json()
    assert report_problems(report, sid, target, same_team=False) == []
    assert "model" not in report["coverage"]          # omitted from cross-team reports
    outcomes = {r["test_id"]: r["outcome"] for r in report["results"]}
    assert outcomes["auth-missing-key"] == "pass"
    assert outcomes["auth-valid-key"] == "skip"
    assert outcomes["tls-versions"] == "skip"


def incident_target(app, fake=None):
    """Point the tester at a fake of Team 105's incident API (tests/fake_incident_api.py)."""
    fake = fake or FakeIncidentApi()
    app.state.tester_target_guard = lambda target: None
    app.state.tester_client_factory = lambda target, is_self: httpx.Client(
        base_url=target, transport=httpx.MockTransport(fake))
    return fake


def run_target(client, target=POD_TARGET):
    sid = client.post("/tester/test/setup", json={"target_url": target}).json()["session_id"]
    return sid, client.post("/tester/test/run", json={"session_id": sid})


def test_incident_api_target_runs_the_pod_checks(app, client):
    """Team 105's system gets the checks of sec450/pod_tests, in the session the tester's setup prepared."""
    fake = incident_target(app)
    sid, run = run_target(client)
    assert run.status_code == 200, run.text
    report = run.json()
    assert report_problems(report, sid, POD_TARGET, same_team=False) == []
    assert [r["test_id"] for r in report["results"]] == [p.test_id for p in pod105.plan()]
    assert len(report["results"]) == 59
    by_outcome = {}
    for row in report["results"]:
        by_outcome.setdefault(row["outcome"], set()).add(row["test_id"])
    # The fake has their three known weaknesses; the isolation check needs a second session.
    assert by_outcome["fail"] == {"create-malformed-json-400", "finding-incidents-readable-without-authentication",
                                  "finding-duplicate-submissions-accepted"}, report["results"]
    assert by_outcome["skip"] == {"team102-integration-incident-is-isolated"}
    assert set(by_outcome) == {"pass", "fail", "skip"}
    isolation = next(r for r in report["results"] if r["test_id"] == "team102-integration-incident-is-isolated")
    assert "one session per suite" in isolation["message"]
    malformed = next(r for r in report["results"] if r["test_id"] == "create-malformed-json-400")
    assert "'9'" in malformed["message"]

    coverage = report["coverage"]
    assert "model" not in coverage
    assert (coverage["component"]["covered"], coverage["component"]["total"]) == (14, 14)
    assert "POST /api/v1/test/reset" in coverage["component"]["basis"]
    assert (coverage["system"]["covered"], coverage["system"]["total"]) == (None, None)
    assert "not agreed" in coverage["system"]["basis"]
    assert (coverage["code"]["covered"], coverage["code"]["total"]) == (412, 530)   # from their system report
    assert list(fake.sessions) == [sid]          # one course session, the tester's own


def test_incident_checks_stay_in_the_tester_session(app, client):
    """No reset, no write outside /system, and every API call names the tester's session (one check names
    a session nobody prepared, and expects a 404)."""
    fake = incident_target(app)
    sid, run = run_target(client)
    assert run.status_code == 200
    paths = [(r.method, r.url.path) for r in fake.requests]
    assert all(path.startswith("/system/") for _, path in paths), paths
    assert not any(path.endswith("/test/reset") for _, path in paths)
    sessions = [r.headers.get(pod105.SESSION_HEADER) for r in fake.requests
                if r.url.path.startswith("/system/api/") and r.url.path != "/system/api/v1/health"]
    assert None not in sessions
    others = [s for s in sessions if s != sid]
    assert len(others) == 1 and others[0].startswith("team102-")
    # The tester's setup, then the reused-id check and the four bad bodies, all refused.
    assert paths.count(("POST", "/system/test/setup")) == 6 and list(fake.sessions) == [sid]


@pytest.mark.parametrize("fault,test_id,source", [
    ({"POST /api/v1/incidents": 503}, "create-returns-incident", "system"),
    ("timeout", "assessment-without-indicators-goes-under-review", "communication"),
])
def test_incident_target_errors_have_the_right_source(app, client, fault, test_id, source):
    """5xx -> error/system, a timeout -> error/communication; the other checks still run."""
    fake = FakeIncidentApi(faults=fault if isinstance(fault, dict) else None)
    if fault == "timeout":
        real = fake

        def fake(request):
            if request.url.path.endswith("/assessment"):
                raise httpx.ReadTimeout("slow", request=request)
            return real(request)
    incident_target(app, fake)
    sid, run = run_target(client)
    assert run.status_code == 200
    report = run.json()
    assert report_problems(report, sid, POD_TARGET, same_team=False) == []
    rows = {r["test_id"]: r for r in report["results"]}
    assert (rows[test_id]["outcome"], rows[test_id]["source"]) == ("error", source)
    assert rows["get-unknown-id-404"]["outcome"] == "pass"


def test_incident_suite_keeps_the_time_budget(app, client):
    incident_target(app)
    ticks = iter(range(0, 100_000, 5))
    app.state.tester_monotonic = lambda: float(next(ticks))
    app.state.tester_budget = 100.0
    sid, run = run_target(client)
    report = run.json()
    assert report_problems(report, sid, POD_TARGET, same_team=False) == []
    assert len(report["results"]) == 59
    skipped = [r for r in report["results"] if "time budget" in r["message"]]
    assert skipped and report["results"][-1] == skipped[-1]


def test_incident_suite_abort_keeps_every_planned_test(app, client, monkeypatch):
    incident_target(app)
    real, calls = testing.Suite.execute, []

    def execute(self, check):
        calls.append(check.test_id)
        if len(calls) > 5:
            raise RuntimeError("tester crashed")
        return real(self, check)

    monkeypatch.setattr(testing.Suite, "execute", execute)
    sid, run = run_target(client)
    assert run.status_code == 500 and run.json()["source"] == "tester"
    report = client.get("/tester/test/report", params={"session_id": sid}).json()
    assert report_problems(report, sid, POD_TARGET, same_team=False) == []
    assert [r["test_id"] for r in report["results"]] == [p.test_id for p in pod105.plan()]
    assert (report["results"][5]["outcome"], report["results"][5]["source"]) == ("error", "tester")
    assert "aborted" in report["coverage"]["component"]["basis"]


def test_incident_api_outside_system_gets_the_read_only_checks(app, client):
    """Writes go only to the pod's isolated stores under /system. An incident API published at another
    path gets the generic, read-only checks, with the list checks on /api/v1/incidents."""
    incident_target(app, FakeIncidentApi(base=""))
    target = "https://pod-incidents.example"
    sid, run = run_target(client, target)
    report = run.json()
    assert report_problems(report, sid, target) == []
    results = {r["test_id"]: r for r in report["results"]}
    assert results["health"]["outcome"] == "pass"
    for test_id in ("auth-missing-key", "auth-wrong-key"):
        assert results[test_id]["outcome"] == "fail"
        assert results[test_id]["message"] == "GET /api/v1/incidents: expected HTTP 401, got 200"
    assert "GET /api/v1/incidents" in report["coverage"]["component"]["basis"]


def test_request_guard_refuses_unsafe_requests():
    guard = pod105.request_guard("/system")
    header = {pod105.SESSION_HEADER: "s"}
    for method, url, headers in [("POST", "https://t/api/v1/incidents", header),      # production write
                                 ("POST", "https://t/system/api/v1/test/reset", header),
                                 ("GET", "https://t/system/api/v1/incidents", {})]:   # no session header
        with pytest.raises(RuntimeError):
            guard(httpx.Request(method, url, headers=headers))
    guard(httpx.Request("GET", "https://t/api/v1/incidents/x"))                       # production read
    guard(httpx.Request("POST", "https://t/system/api/v1/incidents", headers=header))


def test_tester_plan_matches_the_pytest_suite():
    """The tester's incident plan and sec450/pod_tests run the same checks in the same order."""
    out = subprocess.run([sys.executable, "-m", "pytest", "sec450/pod_tests", "--collect-only", "-q",
                          "-p", "no:cacheprovider"], capture_output=True, text=True,
                         cwd=Path(__file__).parents[1], check=True).stdout
    collected = [line.split("::", 1)[1] for line in out.splitlines() if "::" in line]
    assert len(collected) == 59
    tester = [p.test_id for p in pod105.plan()]
    assert [c.split("[")[0].removeprefix("test_").replace("_", "-") for c in collected] == \
        [t.split("[")[0] for t in tester]
    # Parameter ids match too, except the workflow ones, which pytest names after the values.
    assert [c.split("[", 1)[1] for c in collected if "[" in c and "unknown_incident_404" not in c] == \
        [t.split("[", 1)[1] for t in tester if "[" in t and "unknown-incident-404" not in t]


def test_target_setup_failure_is_forwarded(app, client):
    app.state.tester_target_guard = lambda target: None

    class Refusing:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def post(self, *a, **kw):
            import httpx
            return httpx.Response(401, json={"message": "reset token required", "source": "system"})

    app.state.tester_client_factory = lambda target, is_self: Refusing()
    r = client.post("/tester/test/setup", json={"target_url": "https://pod-mate.example"})
    # Same status, message and source as the target's error.
    assert r.json() == {"message": "reset token required", "source": "system"} and r.status_code == 401


def test_server_errors_are_reported_as_system_errors(app, client):
    """A 5xx from the target becomes outcome=error, source=system, not an aborted run."""
    real = app.state.tester_client_factory

    def factory(target, is_self):
        c = real(target, is_self)
        get = c.get

        def flaky(path, *a, **kw):
            if path == "/v1/integrity":
                import httpx
                return httpx.Response(500, text="boom")
            return get(path, *a, **kw)
        c.get = flaky
        return c

    app.state.tester_client_factory = factory
    sid = client.post("/tester/test/setup", json={"target_url": TARGET}).json()["session_id"]
    report = client.post("/tester/test/run", json={"session_id": sid}).json()
    row = next(r for r in report["results"] if r["test_id"] == "integrity-chains")
    assert (row["outcome"], row["source"]) == ("error", "system")


class FakeTarget:
    """A target whose /test/setup answers with a fixed response or raises."""

    def __init__(self, response=None, raises=None):
        self.response, self.raises = response, raises

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def post(self, *a, **kw):
        if self.raises:
            raise self.raises
        return self.response


@pytest.mark.parametrize("fake,status,source", [
    (FakeTarget(raises=httpx.ConnectTimeout("slow")), 500, "communication"),
    (FakeTarget(raises=httpx.ConnectError("refused")), 500, "communication"),
    (FakeTarget(httpx.Response(200, json={"session_id": "someone-else"})), 500, "system"),
    (FakeTarget(httpx.Response(503, text="capacity reached")), 503, "system"),
    (FakeTarget(httpx.Response(409, json={"message": "exists", "source": "unknown"})), 409, "unknown"),
    (FakeTarget(raises=ValueError("bug")), 500, "tester"),
])
def test_setup_failures_have_the_right_status_and_source(app, client, fake, status, source):
    app.state.tester_target_guard = lambda target: None
    app.state.tester_client_factory = lambda target, is_self: fake
    r = client.post("/tester/test/setup", json={"target_url": "https://pod-mate.example"})
    assert (r.status_code, r.json()["source"]) == (status, source)
    assert r.json()["message"]


def _planned_ids(app, target=TARGET):
    is_self = target == TARGET
    return [c.test_id for c in testing.Suite("x", is_self, app.state.tester_tls_probe if is_self else None,
                                             app.state.tester_now()).plan]


def test_abort_before_any_test_keeps_a_report_with_every_planned_test(app, client):
    def broken(target, is_self):
        raise RuntimeError("client factory broke")
    sid = client.post("/tester/test/setup", json={"target_url": TARGET}).json()["session_id"]
    app.state.tester_client_factory = broken
    run = client.post("/tester/test/run", json={"session_id": sid})
    assert run.status_code == 500 and run.json()["source"] == "tester"
    report = client.get("/tester/test/report", params={"session_id": sid}).json()
    assert report_problems(report, sid, TARGET, same_team=True) == []
    assert [r["test_id"] for r in report["results"]] == _planned_ids(app)
    first, *rest = report["results"]
    assert (first["outcome"], first["source"]) == ("error", "tester")
    assert "client factory broke" in first["message"]
    assert {r["outcome"] for r in rest} == {"skip"}
    assert client.post("/tester/test/run", json={"session_id": sid}).status_code == 409   # even after an abort


def test_abort_mid_run_keeps_recorded_outcomes(app, client, monkeypatch):
    real = testing.Suite.execute
    calls = []

    def execute(self, check):
        calls.append(check.test_id)
        if len(calls) > 3:
            raise RuntimeError("tester crashed")
        return real(self, check)

    monkeypatch.setattr(testing.Suite, "execute", execute)
    sid = client.post("/tester/test/setup", json={"target_url": TARGET}).json()["session_id"]
    assert client.post("/tester/test/run", json={"session_id": sid}).status_code == 500
    report = client.get("/tester/test/report", params={"session_id": sid}).json()
    assert report_problems(report, sid, TARGET, same_team=True) == []
    rows = report["results"]
    assert [r["test_id"] for r in rows] == _planned_ids(app)
    assert [r["outcome"] for r in rows[:3]] == ["pass", "pass", "pass"]
    assert (rows[3]["outcome"], rows[3]["source"]) == ("error", "tester")
    assert {r["outcome"] for r in rows[4:]} == {"skip"}
    assert "aborted" in report["coverage"]["system"]["basis"]


def test_time_budget_skips_the_rest_instead_of_overrunning(app, client):
    ticks = iter(range(0, 10_000, 10))        # every clock read is 10 s later
    app.state.tester_monotonic = lambda: float(next(ticks))
    app.state.tester_budget = 30.0
    sid = client.post("/tester/test/setup", json={"target_url": TARGET}).json()["session_id"]
    run = client.post("/tester/test/run", json={"session_id": sid})
    assert run.status_code == 200
    report = run.json()
    assert report_problems(report, sid, TARGET, same_team=True) == []
    skipped = [r for r in report["results"] if "time budget" in r["message"]]
    assert skipped and all(r["outcome"] == "skip" for r in skipped)
    assert report["results"][-1] == skipped[-1]


def test_invalid_run_request_does_not_consume_the_session(client):
    sid = client.post("/tester/test/setup", json={"target_url": TARGET}).json()["session_id"]
    assert client.post("/tester/test/run", content=b"not json").status_code == 400
    assert client.post("/tester/test/run", json={"session_id": sid}).status_code == 200


def test_openapi_descriptions_cover_the_interface(app, client):
    system = client.get("/test/openapi.json").json()
    tester = client.get("/tester/test/openapi.json").json()
    assert client.get("/system/test/openapi.json").json() == system
    assert set(tester["paths"]) == {"/test/setup", "/test/run", "/test/report"}
    served = {route.path for route in app.routes
              if route.path.startswith(("/v1/", "/health")) or route.path in ("/test/setup", "/test/report")}
    assert served <= set(system["paths"]), served - set(system["paths"])
    assert tester["info"]["version"] == system["info"]["version"] == testing.INTERFACE_VERSION
    assert client.get("/test").json()["interface_version"] == testing.INTERFACE_VERSION


def test_report_format_rules_catch_bad_reports():
    good = {"session_id": "s", "target_url": "https://t", "results": [
        {"test_id": "a", "outcome": "pass", "message": "ok"}],
        "coverage": {m: {"covered": None, "total": None, "basis": "n/a"} for m in ("code", "component", "system")}}
    assert report_problems(good, "s", "https://t", same_team=False) == []
    bad = {**good, "results": [{"test_id": "a", "outcome": "error", "message": "x"},
                               {"test_id": "a", "outcome": "maybe", "message": ""}],
           "coverage": {**good["coverage"], "component": {"covered": 3, "total": 2, "basis": "b"},
                        "model": {"covered": 0, "total": 0, "basis": "b"}}}
    problems = " | ".join(report_problems(bad, "s", "https://t", same_team=False))
    for expected in ("repeat", "needs a source", "outcome must be", "message must be nonempty",
                     "coverage.component counts", "coverage.model must be omitted"):
        assert expected in problems, expected


def test_crosscheck_records_a_clean_run(client):
    from sec450.crosscheck import crosscheck, summary
    rec = crosscheck(TARGET + "/tester", TARGET, True, 30, 60, client=client)
    assert rec["problems"] == [], rec["problems"]
    assert rec["setup"]["status"] == 201 and rec["run"]["status"] == 200
    assert rec["system_report"]["status"] == 200
    assert "format problems: none" in summary(rec)
