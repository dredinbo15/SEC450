import pytest
from fastapi.testclient import TestClient

from sec450.hashchain import verify_audit
from sec450.keys import create_key, revoke_key

from .conftest import insert_events


@pytest.fixture
def api(cfg, conn, clock):
    from sec450.api.app import create_app
    key_id, key = create_key(conn, clock)
    client = TestClient(create_app(cfg, clock))
    client.headers["Authorization"] = f"Bearer {key}"
    return client, key_id


@pytest.mark.parametrize("query,status", [
    ("", 200),
    ("start=2026-10-08T00:00:00Z&end=2026-10-07T00:00:00Z", 400),
    ("start=2026-09-07T00:00:00Z&end=2026-10-08T00:00:00Z", 200),   # 31 days
    ("start=2026-09-07T00:00:00Z&end=2026-10-08T00:00:01Z", 400),   # 31 days + 1 s
    ("start=yesterday", 400),
    ("source_ip=999.1.1.1", 400),
    ("source_ip=2001:db8::1", 200),
    ("severity=urgent", 400),
    ("limit=0", 400), ("limit=1", 200), ("limit=1000", 200), ("limit=1001", 400),
    ("foo=bar", 400),
])
def test_parameter_validation(api, query, status):  # AC-14
    client, _ = api
    r = client.get(f"/v1/events?{query}")
    assert r.status_code == status
    if status == 400:
        assert "error" in r.json() and "events" not in r.json()


def test_filters(api, conn):  # AC-13
    insert_events(conn, [{"ts": "2026-10-08T13:00:00.000000Z", "client_ip": "198.51.100.1", "username": "a"},
                         {"ts": "2026-10-08T13:01:00.000000Z", "client_ip": "198.51.100.2", "username": "b"}])
    client, _ = api
    assert client.get("/v1/events").json()["count"] == 2
    assert client.get("/v1/events?source_ip=198.51.100.1").json()["count"] == 1
    assert client.get("/v1/events?user=b").json()["events"][0]["client_ip"] == "198.51.100.2"


def test_auth(api, conn):  # AC-24
    client, key_id = api
    assert client.get("/v1/events", headers={"Authorization": ""}).status_code == 401
    assert client.get("/v1/events", headers={"Authorization": "Bearer nope"}).status_code == 401
    assert client.get("/v1/events").status_code == 200
    revoke_key(conn, key_id)
    assert client.get("/v1/events").status_code == 401
    assert conn.execute("SELECT COUNT(*) FROM api_key WHERE key_hash LIKE 'sec450_%'").fetchone()[0] == 0


def test_rate_limit(api, clock):  # AC-25
    client, _ = api
    for _ in range(60):
        assert client.get("/v1/events").status_code == 200
        clock.advance(50 / 60)
    r = client.get("/v1/events")
    assert r.status_code == 429 and int(r.headers["Retry-After"]) >= 1
    clock.advance(61 - 50)
    assert client.get("/v1/events").status_code == 200


def test_requests_without_a_valid_key_are_rate_limited(api, conn, clock):
    """60 per minute per peer get 401; the 61st gets 429. A valid key has its own bucket,
    and every request, 429s included, is audited."""
    client, _ = api
    bad = {"Authorization": "Bearer sec450_not_a_real_key"}
    for i in range(60):
        assert client.get("/v1/events", headers=bad if i % 2 else {"Authorization": ""}).status_code == 401
    r = client.get("/v1/events", headers=bad)
    assert r.status_code == 429 and int(r.headers["Retry-After"]) >= 1 and "events" not in r.json()
    assert client.get("/v1/events").status_code == 200          # the valid key is unaffected
    clock.advance(61)
    assert client.get("/v1/events", headers=bad).status_code == 401
    statuses = [row[0] for row in conn.execute("SELECT status_code FROM audit_entry ORDER BY entry_id")]
    assert statuses == [401] * 60 + [429, 200, 401]
    assert verify_audit(conn)["status"] == "intact"


def test_audit_chain_and_fail_closed(api, conn):  # AC-26
    client, _ = api
    client.get("/v1/events")
    client.get("/v1/events?limit=0")
    client.get("/v1/events", headers={"Authorization": "Bearer bad"})
    statuses = [r[0] for r in conn.execute("SELECT status_code FROM audit_entry ORDER BY entry_id")]
    assert statuses == [200, 400, 401]
    assert verify_audit(conn)["status"] == "intact"

    conn.execute("CREATE FUNCTION block_audit() RETURNS trigger LANGUAGE plpgsql "
                 "AS $$ BEGIN RAISE EXCEPTION 'no'; END $$")
    conn.execute("CREATE TRIGGER block_audit BEFORE INSERT ON audit_entry FOR EACH ROW EXECUTE FUNCTION block_audit()")
    r = client.get("/v1/events")
    assert r.status_code == 500 and "events" not in r.json()


def test_logs(api, conn):  # raw lines for the pod, credentials masked
    insert_events(conn, [{"ts": "2026-10-08T13:00:00.000000Z", "client_ip": "198.51.100.1",
                          "target": "/login?password=hunter2&user=a"},
                         {"ts": "2026-10-08T13:01:00.000000Z", "client_ip": "198.51.100.2", "username": "b"}])
    client, _ = api
    body = client.get("/v1/logs").json()
    assert body["count"] == 2 and set(body["logs"][0]) == {"event_id", "raw_id", "ts", "source", "host",
                                                           "client_ip", "username", "text"}
    line = client.get("/v1/logs?source_ip=198.51.100.1").json()["logs"]
    assert len(line) == 1 and "hunter2" not in line[0]["text"] and "password=[REDACTED]" in line[0]["text"]
    assert client.get("/v1/logs?user=b").json()["logs"][0]["client_ip"] == "198.51.100.2"
    assert client.get("/v1/logs?limit=1").json()["count"] == 1
    assert client.get("/v1/logs?foo=bar").status_code == 400
    assert client.get("/v1/logs", headers={"Authorization": ""}).status_code == 401


def test_usage_counts_every_audited_request(api, conn):
    from sec450.usage import usage
    client, key_id = api
    client.get("/v1/events")
    client.get("/v1/reports")
    client.get("/v1/events?limit=0")
    client.get("/v1/events", headers={"Authorization": "Bearer bad"})
    result = usage(conn)
    assert result["total"] == 4
    assert result["by_key"] == {key_id: 3, "(no valid key)": 1}
    assert result["by_path"] == {"/v1/events": 3, "/v1/reports": 1}
    assert result["by_status"] == {"200": 2, "400": 1, "401": 1}
    assert usage(conn, since="2099-01-01T00:00:00.000000Z")["total"] == 0
