"""Course testing interface: the system and tester /test endpoints (docs/testing-interface.md).

Implements the course's cross-team testing interface, version 0.4.2.

System (registered base URL https://seclog.redinbo.win/system; the bare host serves it too):
    POST /test/setup   {session_id, setup}  -> 201 {session_id}
    GET  /test/report?session_id=...        -> 200 {session_id, coverage: {code}}
Tester (base URL https://seclog.redinbo.win/tester):
    POST /test/setup   {target_url}         -> 201 {session_id}, after the target's setup confirms it
    POST /test/run     {session_id}         -> 200 suite report (runs once per session), 500 if aborted
    GET  /test/report?session_id=...        -> 200 the stored suite report, 409 before the suite ends
OpenAPI descriptions of both: GET /test/openapi.json and GET /tester/test/openapi.json.

Errors on these endpoints are {"message", "source"}. None of them need an API key: system setup
only registers the session (it never deletes collected logs, which REQ-08 keeps immutable), and
when the tester targets this deployment it creates a read-only key for the run and revokes it
afterwards, so every /v1 call it makes is authenticated, rate limited and audited like any other.
"""
from __future__ import annotations

import ipaddress
import logging
import socket
import ssl
import threading
import time
import uuid
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
import yaml
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from ..config import Config
from ..db import connect
from ..keys import create_key, revoke_key
from ..pod105 import checks as pod105
from .report_format import measure_problems

log = logging.getLogger(__name__)

INTERFACE_VERSION = "0.4.2"
SPEC_URL = "https://github.com/dredinbo15/sec450/blob/main/docs/testing-interface.md"
OPENAPI_DIR = Path(__file__).with_name("openapi")

# The list endpoint the auth and query checks call: ours, or the incident list for targets
# whose OpenAPI document publishes the pod's incident API instead (see detect_events_path).
EVENTS_PATH = "/v1/events"
INCIDENTS_PATH = "/api/v1/incidents"
EVENTS_OP = "GET /v1/events"
# Base path of the pod's isolated course session stores; their production API is the bare host.
INCIDENT_SYSTEM_PATH = "/system"
# The operations of our interface (README REQ-05, REQ-09 and this module) the suite can exercise.
OPERATIONS = ("GET /health", EVENTS_OP, "GET /v1/clusters", "GET /v1/reports",
              "GET /v1/reports/{id}", "GET /v1/integrity", "POST /test/setup", "GET /test/report")
ACCEPTANCE_CRITERIA = 30          # AC-01 to AC-30 in README.md
# Model coverage (same-team runs only): the design requirements of this milestone, REQ-01 to
# REQ-12 in README.md. Bump DESIGN_VERSION whenever that list or the mapping in the doc changes.
DESIGN_REQUIREMENTS = tuple(f"REQ-{i:02d}" for i in range(1, 13))
DESIGN_VERSION = "2026-12-03"
MODEL_MAPPING_URL = SPEC_URL + "#model-coverage"
REPORT_FIELDS = ("summary", "matched_rule", "requester", "data_destination", "timeline",
                 "ai_assessment", "raw_lines", "integrity")       # REQ-06
AI_LABEL = "AI-generated, advisory only"                           # REQ-04, sec450/api/query.py
TLS_TESTS = ("tls-plain-http-refused", "tls-1.2-accepted", "tls-1.3-accepted")
MAX_SESSIONS = 2000               # memory bound; never-run tester sessions are forgotten first
REQUEST_TIMEOUT = 20.0            # per target request
SUITE_BUDGET = 100.0              # seconds for a whole run; the registered tester run limit is 120 s
SOURCES = ("tester", "system", "communication", "unknown")
EVALUATED = ("pass", "fail")      # outcomes that count as evaluating a criterion or requirement

ClientFactory = Callable[[str, bool], httpx.Client]   # (target_url, target_is_this_deployment)
TargetGuard = Callable[[str], str | None]             # returns why a target is refused, or None
TlsProbe = Callable[[], list[tuple[str, str, str]]]   # [(test_id, outcome, message)]


def problem(status: int, message: str, source: str) -> JSONResponse:
    return JSONResponse({"message": message, "source": source}, status_code=status)


async def _json_object(request: Request) -> dict[str, Any] | None:
    try:
        body = await request.json()
    except ValueError:
        return None
    return body if isinstance(body, dict) else None


def _session_id(value: Any) -> str | None:
    return value if isinstance(value, str) and 0 < len(value) <= 128 else None


@dataclass
class TesterSession:
    target_url: str
    is_self: bool
    state: str = "ready"            # ready -> running -> done (finished or aborted)
    report: dict[str, Any] | None = None
    setup_response: httpx.Response | None = None   # the target's answer that confirmed this session


@dataclass
class Registry:
    system: OrderedDict[str, str] = field(default_factory=OrderedDict)          # session_id -> created
    tester: OrderedDict[str, TesterSession] = field(default_factory=OrderedDict)
    lock: threading.Lock = field(default_factory=threading.Lock)

    @staticmethod
    def trim(d: OrderedDict) -> None:
        while len(d) > MAX_SESSIONS:
            d.popitem(last=False)

    def trim_tester(self) -> None:
        """Reports are kept until the instance stops (the course rule); past MAX_SESSIONS the
        oldest sessions that never ran go first, and a stored report only if none is left."""
        while len(self.tester) > MAX_SESSIONS:
            idle = next((sid for sid, s in self.tester.items() if s.state == "ready"), None)
            if idle is None:
                self.tester.popitem(last=False)
            else:
                del self.tester[idle]


def public_target_guard(target_url: str) -> str | None:
    """Refuse targets that are not public HTTPS hosts, so the tester can't be aimed inward (SSRF)."""
    parts = urlsplit(target_url)
    if parts.scheme != "https" or not parts.hostname:
        return "target_url must be an https:// URL"
    if parts.username or parts.password or parts.query or parts.fragment:
        return "target_url must not contain credentials, a query or a fragment"
    try:
        infos = socket.getaddrinfo(parts.hostname, parts.port or 443, proto=socket.IPPROTO_TCP)
    except OSError:
        return f"cannot resolve {parts.hostname}"
    for info in infos:
        if not ipaddress.ip_address(info[4][0]).is_global:
            return "target_url must resolve to public addresses"
    return None


def default_client_factory(cfg: Config) -> ClientFactory:
    def make(target_url: str, is_self: bool) -> httpx.Client:
        if is_self:
            # This deployment: go straight to the api on localhost and verify its own certificate
            # (issued to localhost by docker/entrypoint.sh) instead of hairpinning through Cloudflare.
            ctx = ssl.create_default_context(cafile=str(cfg.api.tls_cert))
            return httpx.Client(base_url=f"https://localhost:{cfg.api.port}", verify=ctx,
                                timeout=REQUEST_TIMEOUT, trust_env=False)
        return httpx.Client(base_url=target_url, timeout=REQUEST_TIMEOUT)
    return make


def default_tls_probe(cfg: Config) -> TlsProbe:
    """AC-23 against this deployment: plain HTTP is refused, TLS 1.2 and 1.3 are accepted."""
    def probe() -> list[tuple[str, str, str]]:
        out: list[tuple[str, str, str]] = []
        try:
            r = httpx.get(f"http://localhost:{cfg.api.port}/health", timeout=5, trust_env=False)
            out.append(("tls-plain-http-refused", "fail" if r.status_code == 200 else "pass",
                        f"plain HTTP got HTTP {r.status_code}"))
        except httpx.TransportError:
            out.append(("tls-plain-http-refused", "pass", "plain HTTP connection was closed without a response"))
        for name, version in (("1.2", ssl.TLSVersion.TLSv1_2), ("1.3", ssl.TLSVersion.TLSv1_3)):
            ctx = ssl.create_default_context(cafile=str(cfg.api.tls_cert))
            ctx.minimum_version = ctx.maximum_version = version
            try:
                with socket.create_connection(("localhost", cfg.api.port), timeout=5) as sock, \
                        ctx.wrap_socket(sock, server_hostname="localhost") as tls:
                    out.append((f"tls-{name}-accepted", "pass", f"handshake completed with {tls.version()}"))
            except (OSError, ssl.SSLError) as exc:
                out.append((f"tls-{name}-accepted", "fail", f"TLS {name} handshake failed: {exc}"))
        return out
    return probe


class _ServerError(Exception):
    pass


@dataclass(frozen=True)
class Check:
    """One planned test. ops, acs and reqs are what it exercises (component coverage) and
    evaluates (system and model coverage); see the mapping table in docs/testing-interface.md."""
    test_id: str
    fn: Callable[[], tuple[str, str]]
    ops: tuple[str, ...] = ()
    acs: tuple[str, ...] = ()
    reqs: tuple[str, ...] = ()
    needs_key: bool = False


class Suite:
    """One run of the checks against a target system base URL.

    The plan is fixed when the suite is built, so every planned test appears in the report
    exactly once: executed, skipped, or marked as prevented when the run aborts.
    """

    def __init__(self, session_id: str, is_self: bool, tls_probe: TlsProbe | None, now: datetime,
                 http: httpx.Client | None = None, key: str | None = None,
                 clock: Callable[[], float] = time.monotonic, budget: float = SUITE_BUDGET) -> None:
        self.session_id, self.is_self, self.tls_probe, self.now = session_id, is_self, tls_probe, now
        self.http, self.key, self.clock = http, key, clock
        self.deadline = clock() + budget
        self.budget = budget
        self.events_path = EVENTS_PATH
        self.results: list[dict[str, Any]] = []
        self.ops: set[str] = {"POST /test/setup"}   # the target's setup confirmed this session
        self.acs: set[str] = set()
        self.reqs: set[str] = set()
        self.aborted: str | None = None
        self._tls_results: dict[str, tuple[str, str]] | None = None
        self.code_coverage: dict[str, Any] = {
            "covered": None, "total": None, "basis": "the target's system report gave no code coverage"}
        self.plan = self._plan()

    @property
    def events_op(self) -> str:
        return f"GET {self.events_path}"

    def _op(self, op: str) -> str:
        return self.events_op if op == EVENTS_OP else op

    @property
    def operations(self) -> tuple[str, ...]:
        return tuple(self._op(op) for op in OPERATIONS)

    # -- helpers -----------------------------------------------------------------------------
    def get(self, path: str, params: dict[str, str] | None = None,
            auth: str | None = "key") -> httpx.Response:
        if self.http is None:
            raise RuntimeError("no HTTP client for the target")
        headers = {}
        if auth == "key" and self.key:
            headers["Authorization"] = f"Bearer {self.key}"
        elif auth not in (None, "key"):
            headers["Authorization"] = auth
        r = self.http.get(path, params=params, headers=headers, timeout=self.request_timeout())
        if r.status_code >= 500:
            raise _ServerError(f"GET {path} returned HTTP {r.status_code}: {r.text[:200]}")
        return r

    def request_timeout(self) -> float:
        """Never let one request outlast the suite's budget (the registered tester run limit)."""
        return max(1.0, min(REQUEST_TIMEOUT, self.deadline - self.clock()))

    @staticmethod
    def ts(dt: datetime) -> str:
        return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    def _record(self, check: Check, outcome: str, message: str, source: str | None = None) -> None:
        row: dict[str, Any] = {"test_id": check.test_id, "outcome": outcome, "message": message or outcome}
        if outcome == "error":
            row["source"] = source if source in SOURCES else "unknown"
        self.results.append(row)
        # Component coverage: the operation was exercised if the target answered (pass, fail, or a
        # 5xx it reported). System and model coverage: only tests that could be evaluated count.
        if outcome in EVALUATED or (outcome == "error" and source == "system"):
            self.ops.update(self._op(op) for op in check.ops)
        if outcome in EVALUATED:
            self.acs.update(check.acs)
            self.reqs.update(check.reqs)

    def execute(self, check: Check) -> None:
        if check.needs_key and not self.key:
            self._record(check, "skip", "the tester holds no API key for this target")
            return
        if self.clock() >= self.deadline:
            self._record(check, "skip", f"not executed: the suite's {self.budget:.0f} s time budget ran out")
            return
        try:
            outcome, message = check.fn()
        except _ServerError as exc:
            self._record(check, "error", str(exc), "system")
        except httpx.TimeoutException:
            self._record(check, "error", "the request timed out; no response was available to evaluate",
                         "communication")
        except httpx.TransportError as exc:
            self._record(check, "error", f"connection failed: {exc}", "communication")
        except Exception as exc:   # a bug in a check must not abort the suite
            log.exception("tester check %s failed", check.test_id)
            self._record(check, "error", f"tester error: {type(exc).__name__}: {exc}", "tester")
        else:
            self._record(check, outcome, message)

    @staticmethod
    def expect(r: httpx.Response, status: int, what: str) -> tuple[str, str]:
        if r.status_code == status:
            return "pass", f"{what}: HTTP {status}"
        return "fail", f"{what}: expected HTTP {status}, got {r.status_code}: {r.text[:200]}"

    def expect_400(self, what: str, params: dict[str, str]) -> tuple[str, str]:
        r = self.get(self.events_path, params)
        if r.status_code != 400:
            return "fail", f"{what}: expected HTTP 400, got {r.status_code}"
        body = r.json()
        if "error" not in body or "events" in body:
            return "fail", f"{what}: 400 body must have an error and no data, got {r.text[:200]}"
        return "pass", f"{what}: HTTP 400 with an error body and no data"

    # -- plan --------------------------------------------------------------------------------
    def _plan(self) -> list[Check]:
        now = self.now
        ev = (EVENTS_OP,)
        plan = [
            Check("health", self._health, ("GET /health",)),
            Check("system-test-report", self._system_report, ("GET /test/report",)),
            Check("auth-missing-key", lambda: self._auth(None), ev, ("AC-24",), ("REQ-09",)),
            Check("auth-wrong-key", lambda: self._auth("Bearer sec450_not_a_real_key"), ev, ("AC-24",), ("REQ-09",)),
            Check("auth-valid-key", self._valid_key, ev, ("AC-24",), ("REQ-09",), needs_key=True),
        ]
        invalid = [
            ("param-start-after-end", {"start": self.ts(now), "end": self.ts(now - timedelta(hours=1))}),
            ("param-span-31-days-plus-1s", {"start": self.ts(now - timedelta(days=31, seconds=1)),
                                            "end": self.ts(now)}),
            ("param-malformed-timestamp", {"start": "yesterday"}),
            ("param-invalid-ip", {"source_ip": "999.1.1.1"}),
            ("param-bad-severity", {"severity": "urgent"}),
            ("param-limit-0", {"limit": "0"}),
            ("param-limit-1001", {"limit": "1001"}),
            ("param-unknown", {"foo": "bar"}),
        ]
        plan += [Check(tid, partial(self.expect_400, tid, params), ev, ("AC-14",), ("REQ-05",), needs_key=True)
                 for tid, params in invalid]
        valid = [
            ("param-span-31-days", {"start": self.ts(now - timedelta(days=31)), "end": self.ts(now)}),
            ("param-ipv6", {"source_ip": "2001:db8::1"}),
            ("param-limit-1", {"limit": "1"}),
            ("param-limit-1000", {"limit": "1000"}),
        ]
        plan += [Check(tid, partial(self._expect_events_200, tid, params), ev, ("AC-14",), ("REQ-05",),
                       needs_key=True) for tid, params in valid]
        plan += [
            Check("events-collected", self._events_collected, ev, (), ("REQ-01",), needs_key=True),
            Check("collection-gaps-reported", self._collection_gaps, ev, (), ("REQ-07",), needs_key=True),
            Check("filter-source-ip", self._filter_source_ip, ev, ("AC-13",), ("REQ-05",), needs_key=True),
            Check("clusters-list", self._clusters, ("GET /v1/clusters",), ("AC-13",), ("REQ-05",), needs_key=True),
            Check("filter-severity", self._filter_severity, ("GET /v1/clusters",), ("AC-13",), ("REQ-05",),
                  needs_key=True),
            Check("ai-assessment-advisory", self._ai_advisory, ("GET /v1/clusters",), (), ("REQ-04",),
                  needs_key=True),
            Check("reports-list", self._reports, ("GET /v1/reports",), ("AC-13",), ("REQ-05",), needs_key=True),
            Check("report-bad-id", self._report_bad_id, ("GET /v1/reports/{id}",), ("AC-14",), ("REQ-05",),
                  needs_key=True),
            Check("report-content", self._report_content, ("GET /v1/reports/{id}",), ("AC-15",),
                  ("REQ-06", "REQ-08"), needs_key=True),
        ]
        if self.tls_probe is None:
            plan.append(Check("tls-versions", lambda: (
                "skip", "TLS versions are only probed when the tester runs beside the target"),
                (), ("AC-23",), ("REQ-09",)))
        else:
            plan += [Check(tid, partial(self._tls, tid), (), ("AC-23",), ("REQ-09",)) for tid in TLS_TESTS]
        # Last, so the audit chain it verifies includes this run's requests.
        plan.append(Check("integrity-chains", self._integrity, ("GET /v1/integrity",), ("AC-21", "AC-26"),
                          ("REQ-08", "REQ-09"), needs_key=True))
        return plan

    # -- run ---------------------------------------------------------------------------------
    def run(self) -> None:
        for check in self.plan[len(self.results):]:
            self.execute(check)

    def abort(self, reason: str) -> None:
        """Keep recorded outcomes; the test the abort prevented is an error with source tester,
        and the tests after it were not executed (skip)."""
        self.aborted = reason
        remaining = self.plan[len(self.results):]
        for i, check in enumerate(remaining):
            if i == 0:
                self._record(check, "error", f"prevented by the tester abort: {reason}", "tester")
            else:
                self._record(check, "skip", "not executed: the tester aborted")

    # -- checks ------------------------------------------------------------------------------
    def _expect_events_200(self, what: str, params: dict[str, str]) -> tuple[str, str]:
        return self.expect(self.get(self.events_path, params), 200, what)

    def _tls(self, test_id: str) -> tuple[str, str]:
        if self._tls_results is None:
            if self.tls_probe is None:
                raise RuntimeError("no TLS probe for this target")
            self._tls_results = {tid: (outcome, message) for tid, outcome, message in self.tls_probe()}
        if test_id not in self._tls_results:
            raise RuntimeError(f"the TLS probe gave no result for {test_id}")
        return self._tls_results[test_id]

    def _health(self) -> tuple[str, str]:
        r = self.get("/health", auth=None)
        if r.status_code == 200 and r.json().get("status") == "ok":
            return "pass", "GET /health returned 200 {status: ok}"
        return "fail", f"GET /health returned {r.status_code}: {r.text[:200]}"

    def _system_report(self) -> tuple[str, str]:
        r = self.get("/test/report", {"session_id": self.session_id}, auth=None)
        if r.status_code != 200:
            return "fail", f"system /test/report returned {r.status_code}: {r.text[:200]}"
        body = r.json()
        if body.get("session_id") != self.session_id:
            return "fail", "system report did not return this session_id"
        code = (body.get("coverage") or {}).get("code")
        if not isinstance(code, dict) or not isinstance(code.get("basis"), str) or not code["basis"]:
            return "fail", "system report has no coverage.code with a basis"
        covered, total = code.get("covered"), code.get("total")
        counts_ok = (covered is None and total is None) or (
            isinstance(covered, int) and isinstance(total, int) and 0 <= covered <= total)
        if not counts_ok:
            return "fail", f"system report coverage.code counts are invalid: covered={covered}, total={total}"
        self.code_coverage = {"covered": covered, "total": total, "basis": code["basis"]}
        return "pass", "system report returned coverage.code"

    def _auth(self, header: str | None) -> tuple[str, str]:
        r = self.get(self.events_path, auth=header or None)
        if r.status_code != 401:
            return "fail", f"{self.events_op}: expected HTTP 401, got {r.status_code}"
        if "bearer" not in r.headers.get("www-authenticate", "").lower():
            return "fail", "401 without a WWW-Authenticate: Bearer header"
        if "events" in r.json():
            return "fail", "401 response contained data"
        return "pass", "HTTP 401 with WWW-Authenticate: Bearer and no data"

    def _valid_key(self) -> tuple[str, str]:
        r = self.get(self.events_path)
        if r.status_code != 200:
            return "fail", f"valid key: expected 200, got {r.status_code}"
        body = r.json()
        if not isinstance(body.get("events"), list) or not isinstance(body.get("count"), int):
            return "fail", "200 response lacks an events list and a count"
        return "pass", f"valid key: HTTP 200 with {body['count']} events"

    def _events_collected(self) -> tuple[str, str]:
        r = self.get(self.events_path, {"limit": "1"})
        if r.status_code != 200:
            return "fail", f"expected 200, got {r.status_code}"
        if r.json()["count"] < 1:
            return "fail", "no events collected in the last 24 hours (is the lab running?)"
        return "pass", f"latest event at {r.json()['events'][0].get('ts')}"

    def _collection_gaps(self) -> tuple[str, str]:
        r = self.get(self.events_path, {"limit": "1"})
        if r.status_code != 200:
            return "fail", f"expected 200, got {r.status_code}"
        gaps = r.json().get("collection_gaps")
        if not isinstance(gaps, list):
            return "fail", "query response has no collection_gaps list (REQ-07)"
        return "pass", f"query response lists {len(gaps)} collection gaps in the last 24 hours"

    def _filter_source_ip(self) -> tuple[str, str]:
        # The newest events are often lines without a requester: sshd healthcheck disconnects
        # arrive every 10 s, so between traffic bursts they fill the latest hundred or more.
        # Filter on the newest event among the latest 1000 (the maximum limit) that has one.
        latest = self.get(self.events_path, {"limit": "1000"}).json().get("events") or []
        ip = next((e["client_ip"] for e in latest if e.get("client_ip")), None)
        if not ip:
            return "skip", "none of the latest 1000 events has a client IP to filter on"
        r = self.get(self.events_path, {"source_ip": ip, "limit": "1000"})
        events = r.json().get("events", []) if r.status_code == 200 else []
        if r.status_code != 200 or not events:
            return "fail", f"source_ip={ip}: expected 200 with that event, got {r.status_code}, {len(events)} events"
        wrong = [e for e in events if e.get("client_ip") != ip]
        if wrong:
            return "fail", f"source_ip={ip} returned {len(wrong)} events from other IPs"
        return "pass", f"source_ip={ip} returned {len(events)} events, all from that IP"

    def _clusters(self) -> tuple[str, str]:
        r = self.get("/v1/clusters")
        if r.status_code != 200 or not isinstance(r.json().get("clusters"), list):
            return "fail", f"expected 200 with a clusters list, got {r.status_code}"
        return "pass", f"HTTP 200 with {r.json()['count']} clusters in the last 24 hours"

    def _filter_severity(self) -> tuple[str, str]:
        r = self.get("/v1/clusters", {"severity": "high", "limit": "1000"})
        if r.status_code != 200:
            return "fail", f"expected 200, got {r.status_code}"
        clusters = r.json().get("clusters", [])
        wrong = [c for c in clusters if c.get("severity") != "high"]
        if wrong:
            return "fail", f"severity=high returned {len(wrong)} clusters of other severities"
        return "pass", f"severity=high returned {len(clusters)} clusters, all high"

    def _ai_advisory(self) -> tuple[str, str]:
        """REQ-04: the AI result is labeled AI-generated and advisory, and kept apart from the
        rule-assigned severity (its recommendation is a separate field)."""
        start = self.ts(self.now - timedelta(days=7))
        r = self.get("/v1/clusters", {"start": start, "limit": "1000"})
        if r.status_code != 200:
            return "fail", f"expected 200, got {r.status_code}"
        triaged = [c for c in r.json().get("clusters", []) if c.get("ai_assessment")]
        if not triaged:
            return "skip", "no cluster in the last 7 days has an AI assessment"
        bad = [c.get("cluster_id") for c in triaged
               if c["ai_assessment"].get("label") != AI_LABEL
               or "recommended_severity" not in c["ai_assessment"] or not c.get("severity")]
        if bad:
            return "fail", f"clusters {bad[:5]} lack the advisory label or a separate rule severity"
        return "pass", f"{len(triaged)} triaged clusters labeled '{AI_LABEL}' with the rule severity kept apart"

    def _reports(self) -> tuple[str, str]:
        r = self.get("/v1/reports")
        if r.status_code != 200 or not isinstance(r.json().get("reports"), list):
            return "fail", f"expected 200 with a reports list, got {r.status_code}"
        return "pass", f"HTTP 200 with {r.json()['count']} reports in the last 24 hours"

    def _report_bad_id(self) -> tuple[str, str]:
        for path, status in (("/v1/reports/abc", 400), ("/v1/reports/0", 400), ("/v1/reports/999999999999", 404)):
            r = self.get(path)
            if r.status_code != status:
                return "fail", f"GET {path}: expected {status}, got {r.status_code}"
        return "pass", "non-numeric and zero ids get 400, an unknown id gets 404"

    def _report_content(self) -> tuple[str, str]:
        start = self.ts(self.now - timedelta(days=7))
        listed = self.get("/v1/reports", {"start": start, "limit": "1"}).json().get("reports") or []
        if not listed:
            return "skip", "no report generated in the last 7 days"
        report_id = listed[0]["report_id"]
        r = self.get(f"/v1/reports/{report_id}")
        if r.status_code != 200:
            return "fail", f"GET /v1/reports/{report_id}: expected 200, got {r.status_code}"
        body = r.json().get("body", {})
        missing = [f for f in REPORT_FIELDS if f not in body]
        if missing:
            return "fail", f"report {report_id} is missing {', '.join(missing)}"
        if not body["raw_lines"] or not all(line.get("text") for line in body["raw_lines"]):
            return "fail", f"report {report_id} has no raw log lines"
        if body["integrity"].get("status") not in ("intact", "broken"):
            return "fail", f"report {report_id} has no integrity result"
        return "pass", f"report {report_id} has all REQ-06 fields and {len(body['raw_lines'])} raw lines"

    def _integrity(self) -> tuple[str, str]:
        r = self.get("/v1/integrity")
        if r.status_code != 200:
            return "fail", f"expected 200, got {r.status_code}"
        body = r.json()
        batches, audit = body.get("batches", {}), body.get("audit", {})
        if batches.get("status") != "intact" or audit.get("status") != "intact":
            return "fail", f"hash chains not intact: batches {batches}, audit {audit}"
        return "pass", (f"batch chain intact ({batches.get('batches')} batches), "
                        f"audit chain intact ({audit.get('entries')} entries)")

    # -- report ------------------------------------------------------------------------------
    def abort_note(self) -> str:
        return f"; the tester aborted ({self.aborted}), so this counts only tests run before it" \
            if self.aborted else ""

    def report(self, target_url: str) -> dict[str, Any]:
        note = self.abort_note()
        coverage: dict[str, Any] = {
            "code": self.code_coverage,
            "component": {"covered": len(self.ops), "total": len(self.operations),
                          "basis": "operations of the SEC450 interface (" + ", ".join(self.operations)
                                   + ") exercised by an executed test" + note},
            "system": {"covered": len(self.acs), "total": ACCEPTANCE_CRITERIA,
                       "basis": "acceptance criteria AC-01 to AC-30 (README.md) evaluated by a test that "
                                "passed or failed: " + (", ".join(sorted(self.acs)) or "none") + note},
        }
        if self.is_self:
            # Same-team runs only (Phase 5 on); omitted from cross-team reports.
            coverage["model"] = {
                "covered": len(self.reqs), "total": len(DESIGN_REQUIREMENTS),
                "basis": (f"design requirements REQ-01 to REQ-12 (README.md, design version {DESIGN_VERSION}) "
                          "evaluated by a test that passed or failed: " + (", ".join(sorted(self.reqs)) or "none")
                          + f"; requirement-to-test mapping: {MODEL_MAPPING_URL}" + note)}
        return {"session_id": self.session_id, "target_url": target_url, "results": self.results,
                "coverage": coverage}


class IncidentSuite(Suite):
    """The pod's incident API (Team 105's system): the checks in sec450/pod105/checks.py, shared with the
    pytest suite in sec450/pod_tests, run in the course session store the tester's setup prepared on the
    target. That session id is the X-Test-Session-Id of every API call.

    The course allows one session per suite, so the isolation check, which needs a second store, is a
    skip. Always a cross-team run, so there is no model coverage.
    """

    def __init__(self, session_id: str, now: datetime, setup_response: httpx.Response | None,
                 clock: Callable[[], float] = time.monotonic, budget: float = SUITE_BUDGET) -> None:
        self.setup_response = setup_response
        self._pod: pod105.Pod | None = None
        super().__init__(session_id, False, None, now, clock=clock, budget=budget)
        self.events_path = INCIDENTS_PATH

    def _plan(self) -> list[Check]:
        return [Check(planned.test_id, partial(self._incident, planned)) for planned in pod105.plan()]

    @property
    def pod(self) -> pod105.Pod:
        if self._pod is None:
            if self.http is None:
                raise RuntimeError("no HTTP client for the target")
            # The same guard as the pytest suite: no write outside /system, no reset, no headerless /api call.
            hooks = self.http.event_hooks
            self.http.event_hooks = {**hooks, "request": [*hooks["request"],
                                                          pod105.request_guard(INCIDENT_SYSTEM_PATH)]}
            endpoint = partial(pod105.Endpoint, self.http, timeout=self.request_timeout, on_response=self._answered)
            self._pod = pod105.Pod(
                system=endpoint(), api=endpoint(prefix="/api/v1", headers={pod105.SESSION_HEADER: self.session_id}),
                session_id=self.session_id, setup_response=self.setup_response,
                no_setup_reason="the tester kept no response from the target's setup",
                no_isolation_reason="needs a second course session store; the course allows one session per "
                                    "suite, so the tester opens no other (pytest sec450/pod_tests runs this check)")
        return self._pod

    def _answered(self, r: httpx.Response) -> None:
        """Component coverage counts an operation once the target answers it; a 5xx is error/system."""
        path = r.request.url.path.removeprefix(INCIDENT_SYSTEM_PATH)
        self.ops.add(pod105.operation(r.request.method, path))
        if r.status_code >= 500:
            raise _ServerError(f"{r.request.method} {path} returned HTTP {r.status_code}: {r.text[:200]}")

    def _incident(self, planned: pod105.Planned) -> tuple[str, str]:
        try:
            return "pass", planned.run(self.pod)
        except pod105.Skipped as exc:
            return "skip", str(exc)
        except pod105.CheckFailed as exc:
            return "fail", str(exc)
        except (KeyError, TypeError, IndexError) as exc:
            # The checks index only into the target's response bodies: an answer of the wrong shape.
            return "fail", f"the response does not have the shape the spec gives ({type(exc).__name__}: {exc})"

    def report(self, target_url: str) -> dict[str, Any]:
        note = self.abort_note()
        system_report = self._pod.system_report if self._pod else None
        if isinstance(system_report, dict):
            code = system_report["coverage"]["code"]
            if not measure_problems("code", code):
                self.code_coverage = {"covered": code["covered"], "total": code["total"], "basis": code["basis"]}
        ops = [op for op in pod105.OPERATIONS if op in self.ops]
        coverage: dict[str, Any] = {
            "code": self.code_coverage,
            "component": {"covered": len(ops), "total": len(pod105.OPERATIONS), "basis": (
                "operations in Team 105's OpenAPI documents (the incident API at /openapi.json and the course "
                "interface at /test/openapi.json, as of 2026-12-11), without POST /api/v1/test/reset, which the "
                "tester never calls; counted when the target answered one in this run: "
                + (", ".join(ops) or "none") + note)},
            "system": {"covered": None, "total": None, "basis": (
                "acceptance criteria for the pod's incident API: the pod has not agreed any, so there is nothing "
                "to count against. The checks follow Team 105's own OpenAPI contract" + note)},
        }
        return {"session_id": self.session_id, "target_url": target_url, "results": self.results,
                "coverage": coverage}


def detect_events_path(http: httpx.Client) -> str:
    """The pod's incident API publishes /api/v1/incidents and no /v1/events in its OpenAPI
    document; point the list checks there. Anything else keeps our /v1/events."""
    try:
        r = http.get("/openapi.json")
        paths = r.json().get("paths", {}) if r.status_code == 200 else {}
    except (httpx.HTTPError, ValueError, AttributeError):
        return EVENTS_PATH
    return INCIDENTS_PATH if INCIDENTS_PATH in paths and EVENTS_PATH not in paths else EVENTS_PATH


def _new_suite(app: FastAPI, sid: str, session: TesterSession, incidents: bool = False) -> Suite:
    if incidents:
        return IncidentSuite(sid, app.state.tester_now(), session.setup_response,
                             clock=app.state.tester_monotonic, budget=app.state.tester_budget)
    return Suite(sid, session.is_self, app.state.tester_tls_probe if session.is_self else None,
                 app.state.tester_now(), clock=app.state.tester_monotonic, budget=app.state.tester_budget)


def _run_suite(app: FastAPI, cfg: Config, sid: str, session: TesterSession) -> Suite:
    """Run the suite. Returns it finished, or aborted with its recorded outcomes kept."""
    suite = _new_suite(app, sid, session)
    key_id = None
    try:
        if session.is_self:
            # A fresh read-only key per run (so repeated runs never share a rate-limit bucket),
            # revoked when the run ends; only its hash is ever stored (DD-11).
            conn = connect(cfg.database)
            try:
                key_id, suite.key = create_key(conn)
            finally:
                conn.close()
        with app.state.tester_client_factory(session.target_url, session.is_self) as http:
            if not session.is_self:
                events_path = detect_events_path(http)
                if events_path == INCIDENTS_PATH and urlsplit(session.target_url).path == INCIDENT_SYSTEM_PATH:
                    # The pod's incident API, at its isolated course stores: its own checks replace the
                    # plan before any test runs, on the same time budget.
                    deadline = suite.deadline
                    suite = _new_suite(app, sid, session, incidents=True)
                    suite.deadline = deadline
                suite.events_path = events_path
            suite.http = http
            suite.run()
    except Exception as exc:
        log.exception("tester run %s aborted", sid)
        suite.abort(f"{type(exc).__name__}: {exc}")
    finally:
        if key_id:
            try:
                conn = connect(cfg.database)
                try:
                    revoke_key(conn, key_id)
                finally:
                    conn.close()
            except Exception:   # the results are complete; a failed revoke is logged, not an abort
                log.exception("could not revoke tester key %s", key_id)
    return suite


def _load_openapi(name: str) -> dict[str, Any]:
    with (OPENAPI_DIR / f"{name}.yaml").open(encoding="utf-8") as f:
        return yaml.safe_load(f)


def install(app: FastAPI, cfg: Config) -> None:
    """Add the system and tester /test endpoints. Hooks on app.state let tests swap the network."""
    reg = Registry()
    app.state.testing_registry = reg
    app.state.tester_client_factory = default_client_factory(cfg)
    app.state.tester_target_guard = public_target_guard
    app.state.tester_tls_probe = default_tls_probe(cfg)
    app.state.tester_now = lambda: datetime.now(UTC)
    app.state.tester_monotonic = time.monotonic
    app.state.tester_budget = SUITE_BUDGET
    openapi = {"system": _load_openapi("system"), "tester": _load_openapi("tester")}

    endpoints = {"interface_version": INTERFACE_VERSION,
                 "system": ["POST /test/setup", "GET /test/report", "GET /test/openapi.json"],
                 "tester": ["POST /tester/test/setup", "POST /tester/test/run", "GET /tester/test/report",
                            "GET /tester/test/openapi.json"],
                 "spec": SPEC_URL}

    @app.get("/test")
    @app.get("/tester/test")
    def index() -> dict:
        return endpoints

    @app.get("/test/openapi.json")
    def system_openapi() -> dict:
        return openapi["system"]

    @app.get("/tester/test/openapi.json")
    def tester_openapi() -> dict:
        return openapi["tester"]

    # -- system --------------------------------------------------------------------------------
    @app.post("/test/setup")
    async def system_setup(request: Request) -> JSONResponse:
        body = await _json_object(request) or {}
        sid = _session_id(body.get("session_id"))
        if sid is None:
            return problem(400, "body must be a JSON object with a session_id string (1-128 chars)", "system")
        if "setup" in body and not isinstance(body["setup"], dict):
            return problem(400, "setup must be a JSON object", "system")
        with reg.lock:
            if sid in reg.system:
                return problem(409, "session_id already used", "system")
            reg.system[sid] = datetime.now(UTC).isoformat()
            reg.trim(reg.system)
        log.info("test session %s set up", sid)
        return JSONResponse({"session_id": sid}, status_code=201)

    @app.get("/test/report")
    def system_report(session_id: str | None = None) -> JSONResponse:
        if not session_id:
            return problem(400, "session_id query parameter is required", "system")
        with reg.lock:
            known = session_id in reg.system
        if not known:
            return problem(404, "unknown session_id", "system")
        return JSONResponse({"session_id": session_id, "coverage": {"code": {
            "covered": None, "total": None,
            "basis": "source lines of the sec450 package; line coverage is not instrumented in the "
                     "deployed service (CI runs the pytest suite, tests/, on every push)"}}})

    # -- tester --------------------------------------------------------------------------------
    @app.post("/tester/test/setup")
    async def tester_setup(request: Request) -> JSONResponse:
        body = await _json_object(request)
        target = body.get("target_url") if body is not None else None
        if not isinstance(target, str) or not target.strip():
            return problem(400, "body must be a JSON object with a target_url string", "tester")
        target = target.strip().rstrip("/")
        parts = urlsplit(target)
        is_self = (parts.netloc.lower() == request.headers.get("host", "").lower()
                   and parts.path in ("", "/", "/system"))
        try:
            if not is_self:
                refused = await run_in_threadpool(app.state.tester_target_guard, target)
                if refused:
                    return problem(400, refused, "tester")
            sid = str(uuid.uuid4())
            try:
                with app.state.tester_client_factory(target, is_self) as http:
                    r = await run_in_threadpool(http.post, "/test/setup", json={"session_id": sid, "setup": {}})
            except httpx.TimeoutException:
                return problem(500, "the target's /test/setup timed out; no response was available", "communication")
            except httpx.TransportError as exc:
                return problem(500, f"cannot reach the target's /test/setup: {exc}", "communication")
            failure = _setup_failure(r, sid)
            if failure is not None:
                return failure
        except Exception as exc:
            log.exception("tester setup failed")
            return problem(500, f"tester setup failed: {type(exc).__name__}", "tester")
        with reg.lock:
            reg.tester[sid] = TesterSession(target, is_self, setup_response=r)
            reg.trim_tester()
        return JSONResponse({"session_id": sid}, status_code=201)

    @app.post("/tester/test/run")
    async def tester_run(request: Request) -> JSONResponse:
        body = await _json_object(request)
        sid = _session_id(body.get("session_id")) if body is not None else None
        if sid is None:
            return problem(400, "body must be a JSON object with a session_id string", "tester")
        with reg.lock:
            session = reg.tester.get(sid)
            if session is None:
                return problem(404, "unknown session_id", "tester")
            if session.state != "ready":
                return problem(409, f"session already {session.state}; each session runs once", "tester")
            session.state = "running"
        try:
            suite = await run_in_threadpool(_run_suite, app, cfg, sid, session)
        except Exception as exc:   # _run_suite handles its own failures; this is the last resort
            log.exception("tester run %s aborted", sid)
            suite = _new_suite(app, sid, session)
            suite.abort(f"{type(exc).__name__}: {exc}")
        report = suite.report(session.target_url)
        with reg.lock:
            session.report, session.state = report, "done"     # stored before responding
        if suite.aborted:
            return problem(500, f"tester aborted ({suite.aborted}); GET /tester/test/report has the "
                                "results recorded before it", "tester")
        return JSONResponse(report)

    @app.get("/tester/test/report")
    def tester_report(session_id: str | None = None) -> JSONResponse:
        if not session_id:
            return problem(400, "session_id query parameter is required", "tester")
        with reg.lock:
            session = reg.tester.get(session_id)
        if session is None:
            return problem(404, "unknown session_id", "tester")
        if session.state != "done" or session.report is None:
            return problem(409, "the suite has not finished for this session; try again later", "tester")
        return JSONResponse(session.report)


def _setup_failure(r: httpx.Response, sid: str) -> JSONResponse | None:
    """None when the target's setup confirmed sid; otherwise the error to return. A target error is
    forwarded with the same status, message and source; anything else that doesn't confirm the
    session is a system failure."""
    try:
        rb = r.json()
    except ValueError:
        rb = None
    if r.status_code == 201 and isinstance(rb, dict) and rb.get("session_id") == sid:
        return None
    if r.status_code >= 400:
        message, source = None, "system"
        if isinstance(rb, dict):
            message = next((rb[k] for k in ("message", "error", "detail") if isinstance(rb.get(k), str) and rb[k]),
                           None)
            source = rb["source"] if rb.get("source") in SOURCES else "system"
        message = message or r.text[:200].strip() or f"the target's /test/setup returned HTTP {r.status_code}"
        return problem(r.status_code, message, source)
    return problem(500, f"the target's /test/setup returned HTTP {r.status_code} without confirming "
                        f"session_id {sid}", "system")
