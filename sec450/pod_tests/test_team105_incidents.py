"""Team 102 -> Team 105: checks of their incident-management API against their own OpenAPI contract.

The checks live in sec450/pod105/checks.py, shared with the course tester (sec450/api/testing.py),
which runs them when it targets Team 105's system. Each test here runs one of them in the session
store from conftest.pod. All tests share one store and the isolation test opens a second: their host
keeps every session and has a capacity limit. Nothing is written to their production store.
Tests marked `finding` record security weaknesses and fail while they exist.
"""
from __future__ import annotations

from collections.abc import Sequence
from typing import Any

import pytest

from sec450.pod105 import checks
from sec450.pod105.checks import Pod


def params(rows: Sequence[tuple[Any, ...]]) -> list[Any]:
    """checks' (id, value, ...) rows as pytest params."""
    return [pytest.param(*values, id=pid) for pid, *values in rows]


# --- Course interface (/system/test) -------------------------------------------------------------------------

def test_index_lists_course_endpoints(pod: Pod) -> None:
    checks.index_lists_course_endpoints(pod)


def test_setup_creates_session(pod: Pod) -> None:
    checks.setup_creates_session(pod)


def test_setup_reused_id_conflicts(pod: Pod) -> None:
    checks.setup_reused_id_conflicts(pod)


@pytest.mark.parametrize("bad", params(checks.SETUP_BAD_BODIES))
def test_setup_rejects_bad_body(pod: Pod, bad: dict) -> None:
    checks.setup_rejects_bad_body(pod, bad)


def test_report_for_known_session(pod: Pod) -> None:
    checks.report_for_known_session(pod)


def test_report_unknown_session_404(pod: Pod) -> None:
    checks.report_unknown_session_404(pod)


def test_report_without_session_id_400(pod: Pod) -> None:
    checks.report_without_session_id_400(pod)


def test_unknown_session_header_404(pod: Pod) -> None:
    checks.unknown_session_header_404(pod)


def test_health(pod: Pod) -> None:
    checks.health(pod)


# --- Session isolation: the Team 102 -> Team 105 integration test ------------------------------------------

def test_team102_integration_incident_is_isolated(pod: Pod) -> None:
    checks.team102_integration_incident_is_isolated(pod)


# --- Create validation ------------------------------------------------------------------------------------

def test_create_returns_incident(pod: Pod) -> None:
    checks.create_returns_incident(pod)


def test_create_without_source(pod: Pod) -> None:
    checks.create_without_source(pod)


def test_create_title_at_limit(pod: Pod) -> None:
    checks.create_title_at_limit(pod)


@pytest.mark.parametrize("overrides, field", params(checks.CREATE_INVALID))
def test_create_rejects_invalid(pod: Pod, overrides: dict, field: str) -> None:
    checks.create_rejects_invalid(pod, overrides, field)


@pytest.mark.parametrize("headers, content", params(checks.NON_JSON_BODIES))
def test_create_non_json_415(pod: Pod, headers: dict, content: bytes) -> None:
    checks.create_non_json_415(pod, headers, content)


def test_create_malformed_json_400(pod: Pod) -> None:
    checks.create_malformed_json_400(pod)


# --- Read, list and filter --------------------------------------------------------------------------------

def test_get_unknown_id_404(pod: Pod) -> None:
    checks.get_unknown_id_404(pod)


def test_list_includes_created(pod: Pod) -> None:
    checks.list_includes_created(pod)


@pytest.mark.parametrize("state", checks.STATES)
def test_filter_by_state(pod: Pod, state: str) -> None:
    checks.filter_by_state(pod, state)


@pytest.mark.parametrize("state", checks.UNKNOWN_STATES)
def test_filter_unknown_state_400(pod: Pod, state: str) -> None:
    checks.filter_unknown_state_400(pod, state)


# --- Assessment -> review -> related -> disclosure workflow ---------------------------------------------

def test_assessment_without_indicators_goes_under_review(pod: Pod) -> None:
    checks.assessment_without_indicators_goes_under_review(pod)


def test_assessment_with_indicator_is_potentially_material(pod: Pod) -> None:
    checks.assessment_with_indicator_is_potentially_material(pod)


def test_second_assessment_409(pod: Pod) -> None:
    checks.second_assessment_409(pod)


def test_review_before_assessment_409(pod: Pod) -> None:
    checks.review_before_assessment_409(pod)


def test_not_material_review(pod: Pod) -> None:
    checks.not_material_review(pod)


def test_disclosure_needs_material_review(pod: Pod) -> None:
    checks.disclosure_needs_material_review(pod)


def test_full_workflow(pod: Pod) -> None:
    checks.full_workflow(pod)


@pytest.mark.parametrize("bad, field", params(checks.REVIEW_INVALID))
def test_review_rejects_invalid(pod: Pod, bad: dict, field: str) -> None:
    checks.review_rejects_invalid(pod, bad, field)


def test_review_non_json_415(pod: Pod) -> None:
    checks.review_non_json_415(pod)


def test_related_validation(pod: Pod) -> None:
    checks.related_validation(pod)


@pytest.mark.parametrize("method, path, json", checks.WORKFLOW_REQUESTS)
def test_workflow_unknown_incident_404(pod: Pod, method: str, path: str, json: dict | None) -> None:
    checks.workflow_unknown_incident_404(pod, method, path, json)


# --- Security findings -------------------------------------------------------------------------------------

@pytest.mark.finding
def test_finding_incidents_readable_without_authentication(pod: Pod) -> None:
    checks.finding_incidents_readable_without_authentication(pod)


@pytest.mark.finding
def test_finding_duplicate_submissions_accepted(pod: Pod) -> None:
    checks.finding_duplicate_submissions_accepted(pod)
