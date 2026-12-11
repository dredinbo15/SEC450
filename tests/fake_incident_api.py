"""A stand-in for Team 105's incident API (their OpenAPI contract as of 2026-12-11), for tests without network.

Serve it with httpx.MockTransport(FakeIncidentApi()). It keeps one store per course session, seeded with
their two fixture incidents, and reproduces the three weaknesses the pod suite reports: malformed JSON
gets ErrorResponse.field "9", incidents are readable without credentials, and identical submissions
create duplicates. It records every request so tests can check where the tester went.
"""
from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any

import httpx

from sec450.pod105.checks import OPERATIONS, SEED_SOURCE, SESSION_HEADER, STATES

INCIDENT_FIELDS = {"title", "log", "occurredAt", "source"}
REVIEW_FIELDS = {"decision", "reviewer", "rationale"}


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _error(status: int, error: str, message: str, field: str | None = None) -> httpx.Response:
    body = {"error": error, "message": message}
    if field is not None:
        body["field"] = field
    return httpx.Response(status, json=body)


def _protocol_error(status: int, message: str) -> httpx.Response:
    return httpx.Response(status, json={"message": message, "source": "system"})


def _is_datetime(value: Any) -> bool:
    try:
        return isinstance(value, str) and datetime.fromisoformat(value).tzinfo is not None
    except ValueError:
        return False


class FakeIncidentApi:
    """Callable for httpx.MockTransport. base is the course mount ("/system"); anything else is production."""

    def __init__(self, base: str = "/system", faults: dict[str, int] | None = None) -> None:
        self.base = base
        self.faults = faults or {}          # "METHOD /path" (relative to base) -> status to answer instead
        self.sessions: dict[str, dict[str, Any]] = {}
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path
        if not path.startswith(self.base + "/") and self.base:
            return _error(404, "NOT_FOUND", "production is not part of the fake")
        rel = path.removeprefix(self.base)
        fault = self.faults.get(f"{request.method} {rel}")
        if fault:
            return httpx.Response(fault, text="fake fault")
        if rel.startswith("/api/v1/") and rel != "/api/v1/health":
            return self._api(request, rel.removeprefix("/api/v1"))
        return self._course(request, rel)

    # -- course interface ------------------------------------------------------------------------
    def _course(self, request: httpx.Request, rel: str) -> httpx.Response:
        route = f"{request.method} {rel}"
        if route in ("GET /health", "GET /api/v1/health"):
            return httpx.Response(200, json={"status": "ok"})
        if route == "GET /openapi.json":
            return httpx.Response(200, json={"openapi": "3.1.0", "paths": {
                op.split(" ", 1)[1]: {} for op in OPERATIONS if op.split(" ", 1)[1].startswith("/api/")}})
        if route == "GET /test":
            return httpx.Response(200, json={"system": ["POST /test/setup", "GET /test/report"]})
        if route == "POST /test/setup":
            try:
                body = json.loads(request.content)
            except ValueError:
                return _protocol_error(400, "body must be JSON")
            if not isinstance(body, dict) or set(body) != {"session_id", "setup"} \
                    or not isinstance(body["session_id"], str) or not body["session_id"] \
                    or not isinstance(body["setup"], dict):
                return _protocol_error(400, "body must be {session_id, setup}")
            if body["session_id"] in self.sessions:
                return _protocol_error(409, "session_id already used")
            self.sessions[body["session_id"]] = self._seeded()
            return httpx.Response(201, json={"session_id": body["session_id"]})
        if route == "GET /test/report":
            sid = request.url.params.get("session_id")
            if not sid:
                return _protocol_error(400, "session_id is required")
            if sid not in self.sessions:
                return _protocol_error(404, "unknown session_id")
            return httpx.Response(200, json={"session_id": sid, "coverage": {"code": {
                "covered": 412, "total": 530, "basis": "fake: statements of the incident service"}}})
        return _error(404, "NOT_FOUND", f"no route {route}")

    @staticmethod
    def _seeded() -> dict[str, Any]:
        store: dict[str, Any] = {"incidents": {}, "reviews": {}, "disclosures": {}}
        for title in ("Seed: phishing report", "Seed: ransomware on file server"):
            inc = FakeIncidentApi._incident({"title": title, "log": title, "occurredAt": _now(),
                                             "source": SEED_SOURCE})
            store["incidents"][inc["id"]] = inc
        return store

    @staticmethod
    def _incident(body: dict[str, Any]) -> dict[str, Any]:
        return {"id": str(uuid.uuid4()), "title": body["title"], "log": body["log"], "occurredAt": body["occurredAt"],
                "source": body.get("source"), "createdAt": _now(), "state": "RECEIVED", "assessment": None,
                "review": None, "relatedIncidentIds": []}

    # -- incident API ----------------------------------------------------------------------------
    def _api(self, request: httpx.Request, rel: str) -> httpx.Response:
        # Like theirs: a request without the header goes to the session created last.
        sid = request.headers.get(SESSION_HEADER, next(reversed(self.sessions), None))
        if sid is None:
            return _error(400, "INVALID_REQUEST", "no test session")
        store = self.sessions.get(sid)
        if store is None:
            return _error(404, "SESSION_NOT_FOUND", "unknown test session")
        incidents = store["incidents"]
        parts = rel.strip("/").split("/")          # ["incidents"], ["incidents", id], ["incidents", id, action]
        if parts[0] != "incidents" or len(parts) > 3:
            return _error(404, "NOT_FOUND", "no such route")
        if len(parts) == 1:
            if request.method == "POST":
                return self._create(request, incidents)
            state = request.url.params.get("state")
            if state is not None and state not in STATES:
                return _error(400, "INVALID_REQUEST", "unknown state", "state")
            return httpx.Response(200, json=[i for i in incidents.values() if state is None or i["state"] == state])
        inc = incidents.get(parts[1])
        if inc is None:
            return _error(404, "INCIDENT_NOT_FOUND", "no such incident")
        action = parts[2] if len(parts) == 3 else ""
        route = f"{request.method} {action}"
        if route == "GET ":
            return httpx.Response(200, json=inc)
        if route == "POST assessment":
            if inc["state"] != "RECEIVED":
                return _error(409, "INVALID_STATE", "already assessed")
            material = "ransomware" in inc["log"].lower()
            inc["assessment"] = {"potentiallyMaterial": material, "explanation": "keyword screen",
                                 "indicators": ["ransomware"] if material else []}
            inc["state"] = "POTENTIALLY_MATERIAL" if material else "UNDER_REVIEW"
            return httpx.Response(200, json=inc["assessment"])
        if route == "POST review":
            return self._review(request, inc, store)
        if route == "POST related":
            body, problem = self._json(request)
            if problem:
                return problem
            other_id = body.get("relatedIncidentId") if isinstance(body, dict) else None
            if not isinstance(other_id, str) or not other_id:
                return _error(400, "INVALID_REQUEST", "relatedIncidentId is required", "relatedIncidentId")
            if other_id not in incidents:
                return _error(404, "INCIDENT_NOT_FOUND", "no such related incident")
            if other_id == inc["id"] or other_id in inc["relatedIncidentIds"]:
                return _error(409, "DUPLICATE_RELATION", "already related")
            inc["relatedIncidentIds"].append(other_id)
            incidents[other_id]["relatedIncidentIds"].append(inc["id"])
            return httpx.Response(200, json=inc)
        if route == "POST disclosure":
            if inc["state"] != "MATERIAL_CONFIRMED":
                return _error(409, "INVALID_STATE", "needs a MATERIAL review")
            d = {"incidentId": inc["id"], "draft": f"Draft disclosure: {inc['title']}", "final": False,
                 "generatedAt": _now()}
            store["disclosures"].setdefault(inc["id"], []).append({"id": str(uuid.uuid4()), **d})
            return httpx.Response(200, json=d)
        if route in ("GET reviews", "GET disclosures"):
            return httpx.Response(200, json=store[action].get(inc["id"], []))
        return _error(404, "NOT_FOUND", "no such route")

    @staticmethod
    def _json(request: httpx.Request) -> tuple[Any, httpx.Response | None]:
        if request.headers.get("content-type", "").split(";")[0] != "application/json":
            return None, _error(415, "UNSUPPORTED_MEDIA_TYPE", "send application/json")
        try:
            return json.loads(request.content), None
        except ValueError:
            return None, _error(400, "INVALID_REQUEST", "malformed JSON", "9")   # their parser offset

    def _create(self, request: httpx.Request, incidents: dict[str, Any]) -> httpx.Response:
        body, problem = self._json(request)
        if problem:
            return problem
        if not isinstance(body, dict):
            return _error(400, "INVALID_REQUEST", "body must be an object")
        extra = sorted(body.keys() - INCIDENT_FIELDS)
        if extra:
            return _error(400, "INVALID_REQUEST", f"unknown field {extra[0]}", extra[0])
        for name, limit in (("title", 200), ("log", 100_000), ("occurredAt", 64)):
            value = body.get(name)
            if not isinstance(value, str) or not 1 <= len(value) <= limit:
                return _error(400, "INVALID_REQUEST", f"{name} is invalid", name)
        if not _is_datetime(body["occurredAt"]):
            return _error(400, "INVALID_REQUEST", "occurredAt must be date-time", "occurredAt")
        if "source" in body and (not isinstance(body["source"], str) or len(body["source"]) > 100):
            return _error(400, "INVALID_REQUEST", "source is invalid", "source")
        inc = self._incident(body)                 # no duplicate check (their finding)
        incidents[inc["id"]] = inc
        return httpx.Response(201, json=inc)

    def _review(self, request: httpx.Request, inc: dict[str, Any], store: dict[str, Any]) -> httpx.Response:
        body, problem = self._json(request)
        if problem:
            return problem
        if not isinstance(body, dict):
            return _error(400, "INVALID_REQUEST", "body must be an object")
        extra = sorted(body.keys() - REVIEW_FIELDS)
        if extra:
            return _error(400, "INVALID_REQUEST", f"unknown field {extra[0]}", extra[0])
        if body.get("decision") not in ("MATERIAL", "NOT_MATERIAL"):
            return _error(400, "INVALID_REQUEST", "decision is invalid", "decision")
        if not isinstance(body.get("reviewer"), str) or not body["reviewer"]:
            return _error(400, "INVALID_REQUEST", "reviewer is required", "reviewer")
        if inc["state"] not in ("UNDER_REVIEW", "POTENTIALLY_MATERIAL"):
            return _error(409, "INVALID_STATE", "needs an assessment and no review yet")
        inc["review"] = {"decision": body["decision"], "reviewer": body["reviewer"],
                         "rationale": body.get("rationale"), "reviewedAt": _now()}
        inc["state"] = "MATERIAL_CONFIRMED" if body["decision"] == "MATERIAL" else "NOT_MATERIAL"
        store["reviews"].setdefault(inc["id"], []).append({"id": str(uuid.uuid4()), **inc["review"]})
        return httpx.Response(200, json=inc)
