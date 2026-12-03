"""Format rules for the course testing interface (v0.4.2), shared by the tests and sec450.crosscheck.

These check the shape of a report, not whether the target behaved correctly.
"""
from __future__ import annotations

from typing import Any

OUTCOMES = {"pass", "fail", "error", "skip"}
SOURCES = {"tester", "system", "communication", "unknown"}
MEASURES = ("code", "component", "system")


def measure_problems(name: str, m: Any) -> list[str]:
    """covered/total are nonnegative integers with covered <= total, or both null; basis is nonempty."""
    if not isinstance(m, dict) or not isinstance(m.get("basis"), str) or not m["basis"].strip():
        return [f"coverage.{name} needs a nonempty basis"]
    covered, total = m.get("covered"), m.get("total")
    if covered is None and total is None:
        return []
    if not (isinstance(covered, int) and isinstance(total, int)) or isinstance(covered, bool) \
            or isinstance(total, bool) or not 0 <= covered <= total:
        return [f"coverage.{name} counts must be nonnegative integers with covered <= total, or both null"]
    return []


def report_problems(report: Any, session_id: str | None = None, target_url: str | None = None,
                    same_team: bool | None = None) -> list[str]:
    """Problems with a tester suite report (POST /test/run or GET /test/report on a tester).

    same_team: True if the tester and target are one team's (coverage.model may appear),
    False for a cross-team run (coverage.model must be omitted), None to not check.
    """
    if not isinstance(report, dict):
        return ["report is not a JSON object"]
    found = []
    if not isinstance(report.get("session_id"), str) or not report["session_id"]:
        found.append("session_id missing")
    elif session_id is not None and report["session_id"] != session_id:
        found.append(f"session_id is {report['session_id']!r}, expected {session_id!r}")
    if target_url is not None and "target_url" in report and \
            str(report["target_url"]).rstrip("/") != target_url.rstrip("/"):
        found.append(f"target_url is {report['target_url']!r}, expected {target_url!r}")
    results = report.get("results")
    if not isinstance(results, list) or not results:
        found.append("results must be a nonempty list")
        results = []
    ids = [row.get("test_id") if isinstance(row, dict) else None for row in results]
    names = [i for i in ids if isinstance(i, str) and i]
    if len(names) != len(ids):
        found.append("every result needs a nonempty test_id")
    elif len(names) != len(set(names)):
        dupes = sorted({i for i in names if names.count(i) > 1})
        found.append(f"test_id values repeat: {', '.join(dupes)}")
    for row in results:
        if not isinstance(row, dict):
            continue
        tid = row.get("test_id")
        if row.get("outcome") not in OUTCOMES:
            found.append(f"{tid}: outcome must be one of {sorted(OUTCOMES)}")
        if not isinstance(row.get("message"), str) or not row["message"]:
            found.append(f"{tid}: message must be nonempty")
        if row.get("outcome") == "error" and row.get("source") not in SOURCES:
            found.append(f"{tid}: an error needs a source in {sorted(SOURCES)}")
    coverage = report.get("coverage")
    if not isinstance(coverage, dict):
        return [*found, "coverage must be an object"]
    for name in MEASURES:
        found += measure_problems(name, coverage.get(name))
    if "model" in coverage:
        if same_team is False:
            found.append("coverage.model must be omitted from cross-team reports")
        found += measure_problems("model", coverage["model"])
    return found


def system_report_problems(body: Any, session_id: str | None = None) -> list[str]:
    """Problems with a system's GET /test/report body."""
    if not isinstance(body, dict):
        return ["system report is not a JSON object"]
    found = []
    if session_id is not None and body.get("session_id") != session_id:
        found.append(f"session_id is {body.get('session_id')!r}, expected {session_id!r}")
    coverage = body.get("coverage")
    found += measure_problems("code", coverage.get("code") if isinstance(coverage, dict) else None)
    return found


def error_problems(body: Any) -> list[str]:
    """Problems with an error body: a nonempty message and a known source."""
    if not isinstance(body, dict):
        return ["error body is not a JSON object"]
    found = []
    if not isinstance(body.get("message"), str) or not body["message"]:
        found.append("error body needs a nonempty message")
    if body.get("source") not in SOURCES:
        found.append(f"error body needs a source in {sorted(SOURCES)}")
    return found
