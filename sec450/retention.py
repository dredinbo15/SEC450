"""Retention: delete expired batches, reports, closed gaps, orphaned clusters and audit entries,
record each deletion, and move the chain anchors (REQ-08, DD-08, AC-22)."""
from __future__ import annotations

import logging
from datetime import timedelta

from .config import Config
from .db import AUDIT_LOCK, Connection, Row, one, transaction
from .timeutil import Clock, iso

log = logging.getLogger(__name__)


def _record(c: Connection, now: str, object_type: str, row: Row) -> None:
    if row["n"]:
        c.execute(
            "INSERT INTO deletion_record (deleted_at, object_type, oldest_deleted, newest_deleted, count) "
            "VALUES (%s, %s, %s, %s, %s)", (now, object_type, row["oldest"], row["newest"], row["n"]))


def run_retention(conn: Connection, cfg: Config, clock: Clock) -> None:
    now_dt = clock.now()
    now = iso(now_dt)
    event_cutoff = iso(now_dt - timedelta(days=cfg.retention.event_days))
    report_cutoff = iso(now_dt - timedelta(days=cfg.retention.report_days))

    with transaction(conn) as c:
        expired = "SELECT batch_id FROM batch WHERE collected_at < %(cut)s"
        last = c.execute(
            f"SELECT batch_id, hash FROM batch WHERE batch_id IN ({expired}) ORDER BY batch_id DESC LIMIT 1",
            {"cut": event_cutoff}).fetchone()
        if last:
            _record(c, now, "event", one(c.execute(
                f"SELECT COUNT(*) n, MIN(ts) oldest, MAX(ts) newest FROM event e JOIN raw_line r USING (raw_id) "
                f"WHERE r.batch_id IN ({expired})", {"cut": event_cutoff})))
            _record(c, now, "raw_line", one(c.execute(
                f"SELECT COUNT(*) n, MIN(b.collected_at) oldest, MAX(b.collected_at) newest FROM raw_line r "
                f"JOIN batch b USING (batch_id) WHERE r.batch_id IN ({expired})", {"cut": event_cutoff})))
            _record(c, now, "batch", one(c.execute(
                "SELECT COUNT(*) n, MIN(collected_at) oldest, MAX(collected_at) newest FROM batch "
                "WHERE collected_at < %s", (event_cutoff,))))
            # Cascades remove raw lines, events and cluster memberships.
            c.execute("DELETE FROM batch WHERE batch_id <= %s", (last["batch_id"],))
            # The next retained batch must chain from the last deleted hash (DD-08).
            c.execute(
                "INSERT INTO chain_anchor (chain, first_retained_id, anchor_hash) VALUES ('batch', %s, %s) "
                "ON CONFLICT (chain) DO UPDATE SET first_retained_id = excluded.first_retained_id, "
                "anchor_hash = excluded.anchor_hash", (last["batch_id"] + 1, last["hash"]))
            log.info("retention deleted batches up to %s", last["batch_id"])

        reports = one(c.execute("SELECT COUNT(*) n, MIN(generated_at) oldest, MAX(generated_at) newest "
                                "FROM report WHERE generated_at < %s", (report_cutoff,)))
        if reports["n"]:
            _record(c, now, "report", reports)
            c.execute("DELETE FROM report WHERE generated_at < %s", (report_cutoff,))
            log.info("retention deleted %d reports", reports["n"])

        # Closed gaps describe collection the deleted batches covered; open gaps stay.
        gaps = one(c.execute('SELECT COUNT(*) n, MIN(start) oldest, MAX("end") newest FROM gap '
                             'WHERE "end" IS NOT NULL AND "end" < %s', (event_cutoff,)))
        if gaps["n"]:
            _record(c, now, "gap", gaps)
            c.execute('DELETE FROM gap WHERE "end" IS NOT NULL AND "end" < %s', (event_cutoff,))

        # A cluster is gone once its events and its report are: nothing left to show for it.
        orphan = ("SELECT cluster_id FROM cluster cl WHERE cl.window_end < %(cut)s "
                  "AND NOT EXISTS (SELECT 1 FROM cluster_event ce WHERE ce.cluster_id = cl.cluster_id) "
                  "AND NOT EXISTS (SELECT 1 FROM report r WHERE r.cluster_id = cl.cluster_id)")
        clusters = one(c.execute(f"SELECT COUNT(*) n, MIN(window_start) oldest, MAX(window_end) newest "
                                 f"FROM cluster WHERE cluster_id IN ({orphan})", {"cut": event_cutoff}))
        if clusters["n"]:
            _record(c, now, "cluster", clusters)
            c.execute(f"UPDATE cluster SET prev_cluster_id = NULL WHERE prev_cluster_id IN ({orphan})",
                      {"cut": event_cutoff})
            c.execute(f"DELETE FROM cluster WHERE cluster_id IN ({orphan})", {"cut": event_cutoff})
            log.info("retention deleted %d clusters", clusters["n"])

    _prune_audit(conn, now, iso(now_dt - timedelta(days=cfg.retention.audit_days)))


def _prune_audit(conn: Connection, now: str, cutoff: str) -> None:
    """Delete audit entries older than the cutoff, always keeping the newest, and anchor the
    chain at the first retained entry (DD-08). The audit lock keeps API writes out meanwhile."""
    with transaction(conn, lock=AUDIT_LOCK) as c:
        last = c.execute(
            "SELECT entry_id, hash FROM audit_entry WHERE ts < %s "
            "AND entry_id < (SELECT MAX(entry_id) FROM audit_entry) ORDER BY entry_id DESC LIMIT 1",
            (cutoff,)).fetchone()
        if last is None:
            return
        _record(c, now, "audit_entry", one(c.execute(
            "SELECT COUNT(*) n, MIN(ts) oldest, MAX(ts) newest FROM audit_entry WHERE entry_id <= %s",
            (last["entry_id"],))))
        c.execute("DELETE FROM audit_entry WHERE entry_id <= %s", (last["entry_id"],))
        first = one(c.execute("SELECT MIN(entry_id) FROM audit_entry"))[0]
        c.execute(
            "INSERT INTO chain_anchor (chain, first_retained_id, anchor_hash) VALUES ('audit', %s, %s) "
            "ON CONFLICT (chain) DO UPDATE SET first_retained_id = excluded.first_retained_id, "
            "anchor_hash = excluded.anchor_hash", (first, last["hash"]))
        log.info("retention deleted audit entries up to %s", last["entry_id"])
