"""Portable worker state for installations without the native extension."""

from contextlib import contextmanager

from ..common import SESSION_ID, ReplayError


class WorkerJournal:
    def __init__(self, db, org):
        self.db = db
        self.org = org

    @contextmanager
    def _atomic(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise

    def bind(self, worker):
        with self._atomic():
            if self.db.execute("SELECT 1 FROM owned WHERE org<>? LIMIT 1", (self.org,)).fetchone():
                raise ReplayError(
                    "identity_mismatch", "Leases belong to a different organization.", 409
                )
            pair = worker, self.org
            self.db.execute("INSERT OR IGNORE INTO binding VALUES(1,?,?)", pair)
            if not self.db.execute(
                "SELECT 1 FROM binding WHERE slot=1 AND worker=? AND org=?", pair
            ).fetchone():
                raise ReplayError(
                    "identity_mismatch", "Use this worker's original identity and journal.", 409
                )

    def recover(self, failure):
        self.db.execute("UPDATE receipts SET status=503,body=? WHERE status IS NULL", (failure,))

    def owns(self, sid, provider):
        return (
            self.db.execute(
                "SELECT 1 FROM owned WHERE sid=? AND provider=? AND org=?",
                (sid, provider, self.org),
            ).fetchone()
            is not None
        )

    def mobile(self):
        return (
            self.db.execute(
                "SELECT 1 FROM owned WHERE org=? AND provider IN ('ios','android') LIMIT 1",
                (self.org,),
            ).fetchone()
            is not None
        )

    def release(self, sid):
        self.db.execute("DELETE FROM owned WHERE sid=? AND org=?", (sid, self.org))

    def claim(self, jid, now):
        return bool(
            self.db.execute(
                "INSERT OR IGNORE INTO receipts(id,created) VALUES(?,?)", (jid, now)
            ).rowcount
        )

    def authorize(self, job):
        if job.org != self.org:
            raise ReplayError(
                "wrong_organization", "This assignment belongs to another organization.", 403
            )
        if job.path not in ("sessions", "prewarm"):
            sid = job.path.partition("/")[2].partition("/")[0]
            if not SESSION_ID.fullmatch(sid) or not self.owns(sid, job.provider):
                raise ReplayError(
                    "unowned_session", "No local receipt for this worker and session.", 409
                )

    def complete(self, job, response, now):
        status, body, sha = response.status_code, response.content, response.headers.get("x-sha256")
        prewarmed, deleted = False, None
        with self._atomic():
            if job.path == "sessions" and status == 201:
                info = response.json()
                sid = info.get("id")
                if not isinstance(sid, str) or not SESSION_ID.fullmatch(sid):
                    raise ReplayError("invalid_session", "Unexpected lease ID.", 502)
                self.db.execute(
                    "INSERT INTO owned VALUES(?,?,?,?)", (sid, job.provider, self.org, now)
                )
                prewarmed = info.get("prewarmed") is True
            elif job.method == "DELETE" and status in (200, 404):
                sid = job.path.removeprefix("sessions/")
                if job.path.startswith("sessions/") and SESSION_ID.fullmatch(sid):
                    self.release(sid)
                    deleted = sid
            if not self.db.execute(
                "UPDATE receipts SET status=?,body=?,sha=? WHERE id=? AND status IS NULL",
                (status, body, sha, job.id),
            ).rowcount:
                raise ReplayError("invalid_job", "No pending local intent.", 409)
        return prewarmed, deleted

    def failed(self, jid, failure):
        self.db.execute(
            "UPDATE receipts SET status=503,body=? WHERE id=? AND status IS NULL", (failure, jid)
        )

    def pending(self):
        return [
            r["id"]
            for r in self.db.execute(
                "SELECT id FROM receipts WHERE acknowledged IS NULL AND status IS NOT NULL"
            ).fetchall()
        ]

    def receipt(self, jid):
        return self.db.execute(
            "SELECT status,body,sha FROM receipts WHERE id=? AND acknowledged IS NULL AND status IS NOT NULL",
            (jid,),
        ).fetchone()

    def acknowledge(self, jid, state, now):
        if state in ("done", "unknown", "cancelled"):
            self.db.execute(
                "UPDATE receipts SET body=NULL,acknowledged=? WHERE id=? AND status IS NOT NULL AND acknowledged IS NULL",
                (now, jid),
            )
