import hashlib
import json
from datetime import timedelta
from pathlib import Path

import pytest
import yaml

from sec450.api.audit import write_audit
from sec450.collector import Collector
from sec450.config import Config
from sec450.geoip import GeoIP
from sec450.hashchain import verify_audit, verify_batches
from sec450.retention import run_retention
from sec450.timeutil import iso

from .conftest import T0, insert_events


def app_line(i: int, ts: str = "2026-10-08T14:00:00Z") -> str:
    return json.dumps({"ts": ts, "event": "view", "outcome": "success", "path": f"/p/{i}"}) + "\n"


def app_source(cfg: Config):
    return next(s for s in cfg.sources if s.name == "app")


def test_quarantine_and_health_warning(cfg, conn, clock):  # AC-17
    src = app_source(cfg)
    collector = Collector(cfg, conn, clock, GeoIP())
    for bad in (4, 5, 6):
        with Path(src.path).open("a", encoding="utf-8") as fh:
            for i in range(100):
                fh.write("{broken\n" if i < bad else app_line(i))
        collector.collect_source(src)
    assert conn.execute("SELECT COUNT(*) FROM raw_line WHERE status = 'quarantined'").fetchone()[0] == 15
    assert [w["quarantined"] for w in collector.health_warnings] == [6]


def test_clock_anomaly_boundary(cfg, conn, clock):  # AC-19
    src = app_source(cfg)
    with Path(src.path).open("a", encoding="utf-8") as fh:
        fh.write(app_line(1, iso(T0 + timedelta(minutes=4, seconds=59))))
        fh.write(app_line(2, iso(T0 + timedelta(minutes=5, seconds=1))))
    Collector(cfg, conn, clock, GeoIP()).collect_source(src)
    assert [r[0] for r in conn.execute("SELECT clock_anomaly FROM event ORDER BY event_id")] == [0, 1]


def test_gap_opens_after_retries_and_closes(cfg, conn, clock):  # AC-18
    src = app_source(cfg)
    collector = Collector(cfg, conn, clock, GeoIP())
    collector.collect_source(src)  # file missing
    assert conn.execute('SELECT COUNT(*) FROM gap WHERE "end" IS NULL').fetchone()[0] == 1
    Path(src.path).write_text(app_line(0), encoding="utf-8")
    clock.advance(60)
    collector.collect_source(src)
    assert conn.execute('SELECT COUNT(*) FROM gap WHERE "end" IS NOT NULL').fetchone()[0] == 1


def test_raw_line_update_rejected(conn):  # AC-20
    insert_events(conn, [{}])
    with pytest.raises(Exception, match="immutable"):
        conn.execute("UPDATE raw_line SET text = 'x'")


def test_ac21_batch_hash_matches_design_formula(conn):
    """DD-07: hash = SHA-256(prev_hash | source | collected_at | SHA-256(lines)), recomputed by hand."""
    insert_events(conn, [{}, {}], source="ssh_auth")
    b = conn.execute("SELECT * FROM batch").fetchone()
    lines = [r[0] for r in conn.execute("SELECT text FROM raw_line WHERE batch_id = %s ORDER BY seq", (b["batch_id"],))]
    lines_hash = hashlib.sha256("\n".join(lines).encode()).hexdigest()
    expected = hashlib.sha256(f"{'0' * 64}|ssh_auth|{b['collected_at']}|{lines_hash}".encode()).hexdigest()
    assert b["prev_hash"] == "0" * 64 and b["hash"] == expected


def test_ac21_source_name_cannot_contain_separator(cfg):
    data = cfg.model_dump(mode="json")
    data["sources"][0]["name"] = "bad|name"
    with pytest.raises(ValueError, match="source name"):
        Config.model_validate(data)


def test_tamper_detection(conn):  # AC-21
    for _ in range(50):
        insert_events(conn, [{}])
    assert verify_batches(conn)["status"] == "intact"

    conn.execute("DROP TRIGGER raw_line_no_update ON raw_line")
    original = conn.execute("SELECT text FROM raw_line WHERE batch_id = 23").fetchone()[0]
    conn.execute("UPDATE raw_line SET text = %s WHERE batch_id = 23", ("X" + original[1:],))
    assert verify_batches(conn) == {"status": "broken", "batch_id": 23, "reason": "content hash mismatch"}

    conn.execute("UPDATE raw_line SET text = %s WHERE batch_id = 23", (original,))
    conn.execute("DELETE FROM batch WHERE batch_id = 30")
    assert verify_batches(conn)["batch_id"] in (30, 31)


def test_ac21_verify_command(cfg, conn, tmp_path, capsys):
    """`python -m sec450.verify` exits 0 when intact and 1 with the broken batch id when not."""
    from sec450 import verify
    config_file = tmp_path / "config.yaml"
    config_file.write_text(yaml.safe_dump(cfg.model_dump(mode="json")), encoding="utf-8")
    for _ in range(3):
        insert_events(conn, [{}])
    assert verify.main(["--config", str(config_file)]) == 0

    conn.execute("DROP TRIGGER raw_line_no_update ON raw_line")
    conn.execute("UPDATE raw_line SET text = 'tampered' WHERE batch_id = 2")
    capsys.readouterr()
    assert verify.main(["--config", str(config_file)]) == 1
    assert json.loads(capsys.readouterr().out)["batches"]["batch_id"] == 2


def test_retention_boundaries(cfg, conn, clock):  # AC-22
    old = insert_events(conn, [{"ts": "x"}], collected_at=iso(T0 - timedelta(days=30, hours=1)))
    insert_events(conn, [{"ts": "y"}], collected_at=iso(T0 - timedelta(days=29, hours=23)))
    conn.execute("INSERT INTO cluster (rule_id, severity, group_key, window_start, window_end, state, created_at) "
                 "VALUES ('R1','high','ip','a','b','REPORTED','c'), ('R1','high','ip2','a','b','REPORTED','c')")
    conn.execute("INSERT INTO report (cluster_id, generated_at, body_json) VALUES (1, %s, '{}'), (2, %s, '{}')",
                 (iso(T0 - timedelta(days=90, hours=1)), iso(T0 - timedelta(days=89, hours=23))))
    run_retention(conn, cfg, clock)
    assert [r[0] for r in conn.execute("SELECT batch_id FROM batch")] == [old + 1]
    assert conn.execute("SELECT COUNT(*) FROM report").fetchone()[0] == 1
    types = sorted(r[0] for r in conn.execute("SELECT object_type FROM deletion_record"))
    assert types == ["batch", "event", "raw_line", "report"]
    assert verify_batches(conn)["status"] == "intact"



def _audit(conn, age: timedelta) -> None:
    write_audit(conn, iso(T0 - age), None, "GET", "/v1/events", {}, 401, 0)


def test_audit_retention_moves_the_audit_anchor(cfg, conn, clock):
    """Entries older than audit_days go, the chain still verifies, and new entries chain on."""
    for age in (timedelta(days=365, hours=2), timedelta(days=365, hours=1), timedelta(days=364, hours=23)):
        _audit(conn, age)
    run_retention(conn, cfg, clock)
    assert [r[0] for r in conn.execute("SELECT entry_id FROM audit_entry")] == [3]
    assert conn.execute("SELECT count FROM deletion_record WHERE object_type = 'audit_entry'").fetchone()[0] == 2
    assert verify_audit(conn) == {"status": "intact", "entries": 1}
    _audit(conn, timedelta(0))
    assert verify_audit(conn) == {"status": "intact", "entries": 2}


def test_audit_retention_keeps_the_newest_entry(cfg, conn, clock):
    """Even when every entry is old, the newest stays, so the chain keeps a first entry."""
    _audit(conn, timedelta(days=400))
    _audit(conn, timedelta(days=399))
    run_retention(conn, cfg, clock)
    assert [r[0] for r in conn.execute("SELECT entry_id FROM audit_entry")] == [2]
    _audit(conn, timedelta(0))
    assert verify_audit(conn)["status"] == "intact"


def test_retention_removes_closed_gaps_and_orphaned_clusters(cfg, conn, clock):
    old, recent = iso(T0 - timedelta(days=30, hours=1)), iso(T0 - timedelta(days=29, hours=23))
    conn.execute('INSERT INTO gap (source, start, "end", reason) VALUES '
                 "('app', %s, %s, 'old'), ('app', %s, %s, 'recent'), ('app', %s, NULL, 'still open')",
                 (old, old, recent, recent, iso(T0 - timedelta(days=40))))
    ids = [conn.execute("INSERT INTO cluster (rule_id, severity, group_key, window_start, window_end, state, "
                        "created_at, prev_cluster_id) VALUES ('R1', 'high', 'ip', %s, %s, 'DONE', %s, %s) "
                        "RETURNING cluster_id", (end, end, end, prev)).fetchone()[0]
           for end, prev in ((old, None), (old, None), (recent, None))]
    conn.execute("UPDATE cluster SET prev_cluster_id = %s WHERE cluster_id = %s", (ids[0], ids[2]))
    conn.execute("INSERT INTO report (cluster_id, generated_at, body_json) VALUES (%s, %s, '{}')", (ids[1], recent))
    run_retention(conn, cfg, clock)
    assert sorted(r[0] for r in conn.execute("SELECT reason FROM gap")) == ["recent", "still open"]
    # The old cluster without events or report goes; the one with a report and the recent one stay.
    assert [r[0] for r in conn.execute("SELECT cluster_id FROM cluster ORDER BY cluster_id")] == ids[1:]
    assert conn.execute("SELECT prev_cluster_id FROM cluster WHERE cluster_id = %s", (ids[2],)).fetchone()[0] is None
    counts = dict(conn.execute("SELECT object_type, count FROM deletion_record").fetchall())
    assert counts == {"gap": 1, "cluster": 1}
