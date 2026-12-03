"""Run one tester against one system the way the graders do, and record the result (Phase 3).

    python -m sec450.crosscheck --tester https://seclog.redinbo.win/tester \\
                                --target https://<pod-mate>/system --out crosscheck.json

Steps: tester setup with the target, tester run, and (if the run response is lost or is a 500)
the stored tester report, polled while it answers 409. Then the system's own /test/report.
Every body is checked against the interface's format rules (sec450/api/report_format.py).
Prints a summary and writes the full record as JSON. Exits 0 when nothing broke the format.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter
from datetime import UTC, datetime
from typing import Any

import httpx

from .api.report_format import error_problems, report_problems, system_report_problems


def _body(r: httpx.Response) -> Any:
    try:
        return r.json()
    except ValueError:
        return r.text[:500]


def crosscheck(tester: str, target: str, same_team: bool | None, setup_timeout: float,
               run_timeout: float, poll_seconds: float = 5.0,
               client: httpx.Client | None = None) -> dict[str, Any]:
    tester, target = tester.rstrip("/"), target.rstrip("/")
    rec: dict[str, Any] = {"date": datetime.now(UTC).isoformat(timespec="seconds"), "tester": tester,
                           "target": target, "problems": []}
    with client or httpx.Client(timeout=setup_timeout) as http:
        r = http.post(f"{tester}/test/setup", json={"target_url": target})
        rec["setup"] = {"status": r.status_code, "body": _body(r)}
        if r.status_code != 201:
            rec["problems"] += ["tester setup did not return 201", *error_problems(rec["setup"]["body"])]
            return rec
        sid = rec["session_id"] = r.json().get("session_id")

        report = None
        try:
            r = http.post(f"{tester}/test/run", json={"session_id": sid}, timeout=run_timeout)
            rec["run"] = {"status": r.status_code}
            if r.status_code == 200:
                report = r.json()
            else:
                rec["run"]["body"] = _body(r)
                rec["problems"] += error_problems(rec["run"]["body"])
        except httpx.TransportError as exc:   # includes a timeout: the response was lost
            rec["run"] = {"status": None, "note": f"no response: {type(exc).__name__}"}

        if report is None:   # lost response or abort: read the stored report; never resend run
            deadline = time.monotonic() + run_timeout
            while True:
                r = http.get(f"{tester}/test/report", params={"session_id": sid})
                if r.status_code != 409 or time.monotonic() > deadline:
                    break
                time.sleep(poll_seconds)
            rec["stored_report"] = {"status": r.status_code}
            if r.status_code == 200:
                report = r.json()
            else:
                rec["stored_report"]["body"] = _body(r)
                rec["problems"].append("no stored tester report")

        if report is not None:
            rec["report"] = report
            rec["problems"] += report_problems(report, sid, target, same_team)

        r = http.get(f"{target}/test/report", params={"session_id": sid})
        rec["system_report"] = {"status": r.status_code, "body": _body(r)}
        if r.status_code == 200:
            rec["problems"] += system_report_problems(rec["system_report"]["body"], sid)
        else:
            rec["problems"].append(f"system /test/report returned {r.status_code}")
    return rec


def summary(rec: dict[str, Any]) -> str:
    lines = [f"{rec['date']}  tester {rec['tester']}  ->  target {rec['target']}"]
    lines.append(f"session {rec.get('session_id', '-')}, setup HTTP {rec['setup']['status']}, "
                 f"run HTTP {(rec.get('run') or {}).get('status', '-')}")
    report = rec.get("report")
    if report:
        counts = Counter(row.get("outcome") for row in report.get("results", []))
        lines.append("outcomes: " + ", ".join(f"{k} {counts[k]}" for k in ("pass", "fail", "error", "skip")))
        for row in report.get("results", []):
            if row.get("outcome") in ("fail", "error"):
                src = f" [{row['source']}]" if row.get("source") else ""
                lines.append(f"  {row['outcome']:5} {row['test_id']}{src}: {row.get('message')}")
        for name, m in (report.get("coverage") or {}).items():
            if isinstance(m, dict):
                lines.append(f"coverage.{name}: {m.get('covered')}/{m.get('total')}")
    lines.append("format problems: " + ("; ".join(rec["problems"]) if rec["problems"] else "none"))
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--tester", required=True, help="tester base URL, e.g. https://seclog.redinbo.win/tester")
    p.add_argument("--target", required=True, help="system base URL, e.g. https://seclog.redinbo.win")
    p.add_argument("--out", help="write the full record here as JSON")
    team = p.add_mutually_exclusive_group()
    team.add_argument("--same-team", action="store_true", help="tester and target are one team's")
    team.add_argument("--cross-team", action="store_true", help="coverage.model must be absent")
    p.add_argument("--setup-timeout", type=float, default=60.0)
    p.add_argument("--run-timeout", type=float, default=300.0)
    args = p.parse_args(argv)
    same_team = True if args.same_team else False if args.cross_team else None
    rec = crosscheck(args.tester, args.target, same_team, args.setup_timeout, args.run_timeout)
    print(summary(rec))
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(rec, f, indent=2)
    return 1 if rec["problems"] else 0


if __name__ == "__main__":
    sys.exit(main())
